//! Installed apps for the rail (#448): which names the apps folder holds, read through the
//! shell's names-only capability (`Grant::AppNames`), and the listing that reads them.
//!
//! The shell sees the folder's names and lengths and nothing else: it cannot read an install
//! record or a package. Every name and length the listing returns is untrusted (another
//! process wrote the folder), so [`installed_names`] shows a name only when the kernel's loader
//! (`kernel/src/service/package_launch.rs`) could start it as far as names and lengths tell:
//!
//! - `NAME.app` is a file of exactly [`INSTALL_RECORD_BYTES`] bytes (an empty record is an
//!   install that claimed the name and has not finished, or one that stopped part way);
//! - `NAME.csapp` is a file of 1 to [`APPS_MAX_BYTES`] bytes;
//! - `NAME` is an installable name (`apps::valid_app_name`) and not a reserved one
//!   (`apps::reserved_app_name`), compared ignoring ASCII case;
//! - no other install record has the same name ignoring case (the loader refuses both).
//!
//! A record that is there but does not decode still shows; the kernel refuses the start, audits
//! it, and the rail says so. Names are shown in ASCII case-insensitive order, so a listing in
//! another order shows the same rail.
//!
//! [`AppsLister`] lists the folder a page at a time without blocking the shell for long: each
//! poll waits until a deadline the caller gives, and a page not served by then is polled
//! again later, under the same request. [`LIST_MIN_INTERVAL_NS`] says when the shell lists.
//!
//! [`PendingRun`] starts an installed app with a queued start (#578): the kernel loads and
//! checks the package while the shell goes on serving its compositor connection, and sets a
//! work-set bit whenever the start may have moved on.

use alloc::vec::Vec;

use clean_slate_native_abi::apps::{
    app_of_package_file, app_of_record_file, reserved_app_name, same_app_name, APPS_MAX_BYTES,
    INSTALL_RECORD_BYTES,
};
use clean_slate_native_abi::launcher::AppName;
use clean_slate_native_abi::object::{
    FolderEntryKind, FolderRecord, ObjectSubmitAt, FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_LIST, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_native_abi::status::STATUS_EIO;
use clean_slate_runtime::port::{Deadline, WorkSet};
use clean_slate_runtime::process::{spawn_queued, Child, QueuedStart};
use clean_slate_runtime::{Error, Syscalls};

/// The shortest time between two listings the shell starts. There is no notification of a
/// change to a folder, so the shell lists the apps folder when it is ready and again each time
/// the pointer comes onto the rail, at most once a second: the rail is current when a person
/// reaches for it, and an idle desktop makes no requests (each listing is an audited
/// authorization and a serial line).
pub const LIST_MIN_INTERVAL_NS: u64 = 1_000_000_000;
/// How long one poll of a listing page may block the shell.
pub const LIST_WAIT_NS: u64 = 20_000_000;
/// When a page is not served within [`LIST_WAIT_NS`], how long the shell waits before polling
/// it again, under the same request.
pub const LIST_RETRY_NS: u64 = 250_000_000;
/// Polls of an unserved page before the shell stops retrying (5 s); the next listing it starts
/// polls the same request again.
pub const LIST_RETRIES_MAX: u32 = 20;
/// Most pages one listing reads: the folder holds at most 33 objects (5 pages); a listing that
/// goes on longer is cut off and counts as failed.
pub const LIST_PAGES_MAX: usize = 6;
/// #578: how often the shell asks after a queued start whose work-set bit could not be bound
/// (it never is otherwise: the kernel sets the bit whenever the start may have moved on).
pub const RUN_POLL_NS: u64 = LIST_RETRY_NS;
/// Listings that fail in a row before the shell stops listing until it restarts.
pub const LIST_FAILURES_MAX: u32 = 3;

/// The names the rail may show, from one whole listing of the apps folder, in ASCII
/// case-insensitive order (the rules are in the module docs).
pub fn installed_names(records: &[FolderRecord]) -> Vec<AppName> {
    let files = || {
        records
            .iter()
            .filter(|record| record.kind == FolderEntryKind::File)
    };
    let mut names: Vec<AppName> = Vec::new();
    for record in files() {
        let Some(name) = app_of_record_file(record.name()) else {
            continue;
        };
        if record.len != INSTALL_RECORD_BYTES as u64 || reserved_app_name(name) {
            continue;
        }
        let packaged = files().any(|package| {
            app_of_package_file(package.name()) == Some(name)
                && (1..=APPS_MAX_BYTES).contains(&package.len)
        });
        let records_named = files()
            .filter_map(|other| app_of_record_file(other.name()))
            .filter(|other| same_app_name(other, name))
            .count();
        if !packaged || records_named != 1 {
            continue;
        }
        if let Some(name) = AppName::new(name) {
            names.push(name);
        }
    }
    names.sort_by(|a, b| {
        let lower = |name: &AppName| {
            let mut out = [0u8; clean_slate_native_abi::launcher::LAUNCHER_NAME_MAX];
            for (to, from) in out.iter_mut().zip(name.as_bytes()) {
                *to = from.to_ascii_lowercase();
            }
            (out, name.as_bytes().len())
        };
        lower(a).cmp(&lower(b)).then(a.as_bytes().cmp(b.as_bytes()))
    });
    names
}

/// One step of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listing {
    /// The whole folder, every page read.
    Done(Vec<FolderRecord>),
    /// A page is not served yet; its request stays queued and is polled again next time. Or
    /// (#665) the kernel's request queue had no slot for the page: it is submitted again next
    /// time, and the pages read so far are kept.
    Waiting,
    /// The listing failed (a refused request, a malformed or over-long listing); the next
    /// one starts from the first page.
    Failed(Error),
}

/// Lists the apps folder through `handle`, a page per request, with bounded polls.
#[derive(Clone, Debug)]
pub struct AppsLister {
    handle: u64,
    folder: u64,
    /// The page request in flight, if any.
    request: Option<u64>,
    /// The first record of the page in flight.
    cursor: u64,
    pages: usize,
    records: Vec<FolderRecord>,
}

impl AppsLister {
    /// A lister of folder `folder` (the apps folder's fixed id) through capability `handle`.
    pub const fn new(handle: u64, folder: u64) -> Self {
        Self {
            handle,
            folder,
            request: None,
            cursor: 0,
            pages: 0,
            records: Vec::new(),
        }
    }

    /// Whether a listing is under way (a page is queued or some pages are read).
    pub fn in_progress(&self) -> bool {
        self.request.is_some() || self.pages > 0
    }

    /// Goes on with the listing: submits the next page when none is queued, and polls the
    /// queued one until `deadline`.
    pub fn step<S: Syscalls>(&mut self, sys: &mut S, deadline: Deadline) -> Listing {
        loop {
            let request = match self.request {
                Some(request) => request,
                None => match self.submit(sys) {
                    Ok(request) => {
                        self.request = Some(request);
                        request
                    }
                    // #665: the kernel's request queue has no slot for the page now (other
                    // clients hold them): nothing was queued, and the next step submits it
                    // again, a retry like an unserved page's, not a failed listing.
                    Err(Error::WouldBlock) => return Listing::Waiting,
                    Err(error) => return self.fail(error),
                },
            };
            let mut page = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
            let read = match sys.call(
                SYSCALL_NR_CAP_OBJECT,
                [
                    OBJECT_SUBOP_POLL,
                    request,
                    page.len() as u64,
                    page.as_mut_ptr() as u64,
                    deadline.raw(),
                    0,
                ],
            ) {
                Ok(read) => read,
                Err(Error::TimedOut) => return Listing::Waiting,
                Err(error) => return self.fail(error),
            };
            self.request = None;
            self.pages += 1;
            let Some(bytes) = usize::try_from(read).ok().and_then(|read| page.get(..read)) else {
                return self.fail(Error::Failed(STATUS_EIO));
            };
            if bytes.len() % FOLDER_RECORD_BYTES != 0 {
                return self.fail(Error::Failed(STATUS_EIO));
            }
            for chunk in bytes.chunks_exact(FOLDER_RECORD_BYTES) {
                let Some(record) = FolderRecord::decode(chunk) else {
                    return self.fail(Error::Failed(STATUS_EIO));
                };
                self.records.push(record);
            }
            let count = bytes.len() / FOLDER_RECORD_BYTES;
            if count < FOLDER_LIST_RECORDS {
                let records = core::mem::take(&mut self.records);
                self.reset();
                return Listing::Done(records);
            }
            if self.pages >= LIST_PAGES_MAX {
                return self.fail(Error::Failed(STATUS_EIO));
            }
            self.cursor += count as u64;
        }
    }

    fn submit<S: Syscalls>(&self, sys: &mut S) -> Result<u64, Error> {
        let descriptor = ObjectSubmitAt {
            op: OBJECT_OP_LIST,
            object_id: self.folder,
            offset: self.cursor,
            ..ObjectSubmitAt::default()
        }
        .encode();
        sys.call(
            SYSCALL_NR_CAP_OBJECT,
            [
                OBJECT_SUBOP_SUBMIT_AT,
                self.handle,
                descriptor.as_ptr() as u64,
                OBJECT_SUBMIT_AT_BYTES as u64,
                0,
                0,
            ],
        )
    }

    fn fail(&mut self, error: Error) -> Listing {
        self.reset();
        Listing::Failed(error)
    }

    fn reset(&mut self) {
        self.request = None;
        self.cursor = 0;
        self.pages = 0;
        self.records.clear();
    }
}

/// What a step of a [`PendingRun`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStep {
    /// The kernel is still loading or waiting for its loader.
    Pending,
    /// The app is running.
    Started(Child),
    /// The kernel refused or failed the start, as syscall 30's START would have.
    Refused(Error),
}

/// #578: an installed app the shell asked the kernel to start, until the kernel answers.
#[derive(Clone, Copy, Debug)]
pub struct PendingRun {
    name: AppName,
    start: QueuedStart,
    /// Whether the kernel sets a work-set bit when the start may have moved on; without it
    /// the shell asks every [`RUN_POLL_NS`].
    bound: bool,
}

impl PendingRun {
    /// Asks the kernel to start installed app `name` without blocking, with the console grant
    /// alone (#448: the kernel refuses, and audits, an app asking for more), and to set `bit` of
    /// `work_set` when the start may have moved on. The bit is set once at once.
    pub fn start<S: Syscalls>(
        sys: &mut S,
        name: AppName,
        work_set: WorkSet,
        bit: u32,
    ) -> Result<Self, Error> {
        let start = spawn_queued(sys, name.as_str(), &[] as &[&str], SpawnGrants::CONSOLE)?;
        let bound = start.bind_wake(sys, work_set, bit).is_ok();
        Ok(Self { name, start, bound })
    }

    /// The app being started.
    pub const fn name(&self) -> AppName {
        self.name
    }

    /// Whether the kernel wakes the shell for it; otherwise ask every [`RUN_POLL_NS`].
    pub const fn is_bound(&self) -> bool {
        self.bound
    }

    /// Takes the start's next step; once it is not [`RunStep::Pending`], the start is over.
    pub fn step<S: Syscalls>(&self, sys: &mut S) -> RunStep {
        match self.start.result(sys) {
            Ok(None) => RunStep::Pending,
            Ok(Some(child)) => RunStep::Started(child),
            Err(error) => RunStep::Refused(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    use clean_slate_native_abi::status::{STATUS_ENOSPC, STATUS_ETIMEDOUT};
    use clean_slate_runtime::fake::FakeKernel;

    fn file(name: &str, len: u64) -> FolderRecord {
        FolderRecord::new(0x60_0000, 1, len, FolderEntryKind::File, name.as_bytes())
    }

    fn app(name: &str) -> [FolderRecord; 2] {
        [
            file(&format!("{name}.csapp"), 21_046),
            file(&format!("{name}.app"), INSTALL_RECORD_BYTES as u64),
        ]
    }

    fn shown(records: &[FolderRecord]) -> Vec<String> {
        installed_names(records)
            .iter()
            .map(|name| String::from(name.as_str()))
            .collect()
    }

    #[test]
    fn an_installed_app_is_a_whole_record_beside_its_package() {
        assert!(shown(&[]).is_empty());
        assert_eq!(shown(&app("greeter")), ["greeter"]);
        let mut several = Vec::new();
        for name in ["zeta", "Alpha", "beta"] {
            several.extend(app(name));
        }
        several.push(file("programs.next", 16));
        assert_eq!(
            shown(&several),
            ["Alpha", "beta", "zeta"],
            "case-insensitive order"
        );
    }

    #[test]
    fn a_half_installed_or_damaged_name_is_not_shown() {
        // A claimed name: the record is still empty.
        assert!(shown(&[file("greeter.csapp", 10), file("greeter.app", 0)]).is_empty());
        // A record of the wrong length, a package without a record, a record without one.
        assert!(shown(&[file("greeter.csapp", 10), file("greeter.app", 127)]).is_empty());
        assert!(shown(&[file("greeter.csapp", 10)]).is_empty());
        assert!(shown(&[file("greeter.app", 128)]).is_empty());
        // An empty package, or one longer than the folder may hold.
        assert!(shown(&[file("greeter.csapp", 0), file("greeter.app", 128)]).is_empty());
        let over = APPS_MAX_BYTES + 1;
        assert!(shown(&[file("greeter.csapp", over), file("greeter.app", 128)]).is_empty());
        // A folder by the right names is no app.
        let folder = FolderRecord::new(1, 1, 128, FolderEntryKind::Folder, b"greeter.app");
        assert!(shown(&[file("greeter.csapp", 10), folder]).is_empty());
    }

    #[test]
    fn names_the_loader_refuses_are_not_shown() {
        // Reserved names, in any case: a built-in's name cannot reach the rail as an app's.
        for reserved in ["terminal", "Terminal", "SETTINGS", "hello", "desktop-shell"] {
            assert!(shown(&app(reserved)).is_empty(), "{reserved}");
        }
        // Two records whose names differ only in case: the loader refuses both, so neither.
        let mut twins = Vec::new();
        twins.extend(app("greeter"));
        twins.extend(app("Greeter"));
        twins.extend(app("other"));
        assert_eq!(shown(&twins), ["other"]);
        // A listing that names one record twice is not trusted either.
        let mut repeated = app("greeter").to_vec();
        repeated.push(file("greeter.app", 128));
        assert!(shown(&repeated).is_empty());
        // Names a package could not have: too long, or not a program name.
        let long = "x".repeat(27);
        assert!(shown(&[
            file(&format!("{long}.csapp"), 9),
            file(&format!("{long}.app"), 128)
        ])
        .is_empty());
        assert!(shown(&[file(".csapp", 9), file(".app", 128)]).is_empty());
    }

    const HANDLE: u64 = 0x4B;

    fn kernel_with(names: &[&str]) -> FakeKernel {
        let mut sys = FakeKernel::new();
        sys.grant_directory(HANDLE, APPS_DIRECTORY_ID);
        sys.fixed_folder(APPS_DIRECTORY_ID);
        let apps = clean_slate_runtime::storage::Folder::new(HANDLE, APPS_DIRECTORY_ID);
        for name in names {
            apps.create_file(&mut sys, name.as_bytes()).unwrap();
        }
        sys
    }

    #[test]
    fn a_listing_reads_every_page_of_the_folder() {
        let names: Vec<String> = (0..20).map(|i| format!("app{i:02}.app")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut sys = kernel_with(&refs);
        let mut lister = AppsLister::new(HANDLE, APPS_DIRECTORY_ID);
        assert!(!lister.in_progress());
        let Listing::Done(records) = lister.step(&mut sys, Deadline::at(1)) else {
            panic!("one step lists a folder whose pages are served at once");
        };
        let listed: Vec<&[u8]> = records.iter().map(FolderRecord::name).collect();
        let expected: Vec<&[u8]> = refs.iter().map(|name| name.as_bytes()).collect();
        assert_eq!(listed, expected);
        assert!(!lister.in_progress());
        // Three pages (8, 8, 4), each its own request, each from where the last one ended.
        let lists: Vec<u64> = sys
            .object_requests()
            .iter()
            .filter(|request| request.0 == OBJECT_OP_LIST)
            .map(|request| request.2)
            .collect();
        assert_eq!(lists, [0, 8, 16]);
    }

    #[test]
    fn a_listing_that_does_not_end_is_cut_off() {
        let names: Vec<String> = (0..LIST_PAGES_MAX * FOLDER_LIST_RECORDS)
            .map(|i| format!("f{i}"))
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut sys = kernel_with(&refs);
        let mut lister = AppsLister::new(HANDLE, APPS_DIRECTORY_ID);
        assert_eq!(
            lister.step(&mut sys, Deadline::at(1)),
            Listing::Failed(Error::Failed(STATUS_EIO))
        );
        assert!(!lister.in_progress());
    }

    /// #665: a page the kernel's request queue has no slot for (`EAGAIN`) is a retry, not a
    /// failed listing: three busy queues in a row no longer stop the rail's listing. The next
    /// step submits the page again and the listing completes; any other refusal still fails.
    #[test]
    fn a_page_the_busy_queue_refused_is_submitted_again() {
        use clean_slate_native_abi::status::STATUS_EAGAIN;
        let mut sys = kernel_with(&["greeter.csapp", "greeter.app"]);
        let mut lister = AppsLister::new(HANDLE, APPS_DIRECTORY_ID);
        for _ in 0..LIST_FAILURES_MAX + 1 {
            sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EAGAIN);
            assert_eq!(lister.step(&mut sys, Deadline::at(1)), Listing::Waiting);
            assert!(!lister.in_progress(), "nothing queued");
        }
        assert!(matches!(
            lister.step(&mut sys, Deadline::at(1)),
            Listing::Done(records) if records.len() == 2
        ));
        sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_ENOSPC);
        assert_eq!(
            lister.step(&mut sys, Deadline::at(1)),
            Listing::Failed(Error::Failed(STATUS_ENOSPC))
        );
    }

    #[test]
    fn a_listing_without_the_folder_capability_fails() {
        let mut sys = FakeKernel::new();
        let mut lister = AppsLister::new(HANDLE, APPS_DIRECTORY_ID);
        assert!(matches!(
            lister.step(&mut sys, Deadline::at(1)),
            Listing::Failed(_)
        ));
    }

    /// A storage service that has not served the page by the deadline: the request stays
    /// queued and the next step polls it again, submitting nothing new.
    #[test]
    fn a_page_not_served_by_the_deadline_is_polled_again_under_the_same_request() {
        struct Slow {
            submits: u32,
            polls: u32,
            served_after: u32,
        }
        impl Syscalls for Slow {
            fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
                assert_eq!(nr, SYSCALL_NR_CAP_OBJECT);
                match args[0] {
                    OBJECT_SUBOP_SUBMIT_AT => {
                        self.submits += 1;
                        7
                    }
                    OBJECT_SUBOP_POLL => {
                        assert_eq!(args[1], 7);
                        self.polls += 1;
                        if self.polls <= self.served_after {
                            return STATUS_ETIMEDOUT;
                        }
                        // An empty folder: a page of no records.
                        0
                    }
                    other => panic!("unexpected op {other}"),
                }
            }
        }
        let mut sys = Slow {
            submits: 0,
            polls: 0,
            served_after: 2,
        };
        let mut lister = AppsLister::new(HANDLE, APPS_DIRECTORY_ID);
        assert_eq!(lister.step(&mut sys, Deadline::at(1)), Listing::Waiting);
        assert!(lister.in_progress());
        assert_eq!(lister.step(&mut sys, Deadline::at(1)), Listing::Waiting);
        assert_eq!(
            lister.step(&mut sys, Deadline::at(1)),
            Listing::Done(Vec::new()),
            "served on the third poll"
        );
        assert!(!lister.in_progress());
        assert_eq!((sys.submits, sys.polls), (1, 3));
    }
}
