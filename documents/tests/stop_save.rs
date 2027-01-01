//! #823: the rescue save of a stop beside programs that keep storage busy, over the runtime's
//! fake object store and a clock of its own: few large writes, a refused request sent again
//! until shortly before the kernel ends the app, and never one whose outcome is unclear.

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_DELEGATE;
use clean_slate_capability::{ResourceClass, Rights};
use clean_slate_documents::stop::{CLEANUP_MARGIN_NS, EXIT_MARGIN_NS, RENAME_MARGIN_NS, RETRY_NS};
use clean_slate_documents::store::{DocStore, Name, Store, SAVE_TEMP};
use clean_slate_documents::App;
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;
use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, FOLDER_ID_BASE};
use clean_slate_native_abi::object::{
    ObjectSubmitAt, OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE,
    OBJECT_OP_LOOKUP, OBJECT_OP_REMOVE, OBJECT_OP_RENAME, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE_AT,
    OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::picker::CAPABILITY_LIST_OP;
use clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS;
use clean_slate_native_abi::status::{
    STATUS_EAGAIN, STATUS_EINVAL, STATUS_EIO, STATUS_ENOSPC, STATUS_ETIMEDOUT,
};
use clean_slate_native_abi::work_set::{SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT};
use clean_slate_native_abi::{SHARED_BUFFER_SUBOP_ALLOCATE, SYSCALL_NR_SHARED_BUFFER};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::port::WorkSet;
use clean_slate_runtime::storage::{Directory, Folder, Object};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_ui::editor::Limits;

const DOCS: u64 = 0x48;
const ELSEWHERE: u64 = 0x0004_0011;
const ELSEWHERE_ID: u64 = (1 << 63) + 0x900;
const COPY: u64 = 0x0004_0012;
const COPY_ID: u64 = (1 << 63) + 0xA00;
const IDLE_BIT: u32 = 2;
const MS: u64 = 1_000_000;
const PIECE: usize = OBJECT_MAX_BUFFER_PAYLOAD_BYTES;
const MIB: usize = 1 << 20;
/// What `notes.unsaved` holds from an earlier stop.
const EARLIER: &[u8] = b"rescued the last time\n";

/// How a request that was queued fails when its poll leaves its outcome open.
#[derive(Clone, Copy, Debug)]
enum Unclear {
    CarriedOut,
    NotCarriedOut,
}

/// A request storage took: its op, its bytes, and whether they came through a shared buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Taken {
    op: u64,
    len: u64,
    buffer: bool,
}

/// The fake kernel with a clock, and with other programs in its request queue.
struct Sim {
    kernel: FakeKernel,
    now_ns: u64,
    /// How long a request takes.
    cost_ns: u64,
    taken: Vec<Taken>,
    /// From this request on (counted from 1), no place until this time.
    busy: Option<(usize, u64)>,
    /// The first refusal at or after this time is the last one.
    last_refusal_ns: u64,
    refused: usize,
    /// Refusals since the last sleep.
    refused_at_once: usize,
    sleeps: usize,
    sleep_fails: bool,
    unclear: Vec<(usize, Unclear)>,
    unclear_id: Option<u64>,
    no_buffers: bool,
}

impl Sim {
    fn submit(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        // SAFETY: the runtime passes a live descriptor of `OBJECT_SUBMIT_AT_BYTES` bytes.
        let bytes: [u8; OBJECT_SUBMIT_AT_BYTES] =
            unsafe { *(args[2] as *const [u8; OBJECT_SUBMIT_AT_BYTES]) };
        let submit = ObjectSubmitAt::decode(&bytes).unwrap();
        let number = self.taken.len() + 1;
        if self
            .busy
            .is_some_and(|(from, until)| number >= from && self.now_ns < until)
        {
            // Each step of a save that gives up is refused once more: not a loop.
            self.refused_at_once += 1;
            assert!(self.refused_at_once <= 4, "request {number}: no sleep");
            self.refused += 1;
            if self.now_ns >= self.last_refusal_ns {
                self.busy = None;
            }
            return STATUS_EAGAIN;
        }
        self.taken.push(Taken {
            op: submit.op,
            len: submit.len,
            buffer: submit.buffer != 0,
        });
        self.now_ns += self.cost_ns;
        let unclear = self.unclear.iter().copied().find(|(at, _)| *at == number);
        if let Some((_, Unclear::NotCarriedOut)) = unclear {
            self.unclear_id = Some(u64::MAX / 2);
            return u64::MAX / 2;
        }
        let request = self.kernel.syscall(nr, args);
        if unclear.is_some() {
            self.unclear_id = Some(request);
        }
        request
    }

    fn poll(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        if self.unclear_id == Some(args[1]) {
            let _ = self.kernel.syscall(nr, args);
            return STATUS_EIO;
        }
        self.kernel.syscall(nr, args)
    }

    /// The app's own capability table, as `verified_file` lists it.
    fn listed(&mut self, args: [u64; 6]) -> u64 {
        let class = u64::from(ResourceClass::PersistentObject.as_u8());
        let read = Rights::READ;
        let rows = [
            [ELSEWHERE, class, u64::from(read.bits()), 1],
            [COPY, class, u64::from(read.union(Rights::WRITE).bits()), 1],
        ];
        let Some(row) = rows.get(args[1] as usize) else {
            return 0;
        };
        // SAFETY: `verified_file` passes a live buffer of four `u64`.
        unsafe { *(args[2] as *mut [u64; 4]) = *row };
        args[1] + 1
    }
}

impl Syscalls for Sim {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_AT) => self.submit(nr, args),
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_POLL) => self.poll(nr, args),
            (SYSCALL_NR_CLOCK, _) => self.now_ns,
            (SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT) if self.sleep_fails => STATUS_EINVAL,
            (SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT) => {
                assert_eq!(args[2], 1 << IDLE_BIT, "sleeps on the idle bit alone");
                assert!(args[3] >= self.now_ns + RETRY_NS, "a sleep, not a spin");
                self.sleeps += 1;
                self.refused_at_once = 0;
                self.now_ns = args[3];
                STATUS_ETIMEDOUT
            }
            (SYSCALL_NR_SHARED_BUFFER, SHARED_BUFFER_SUBOP_ALLOCATE) if self.no_buffers => {
                STATUS_ENOSPC
            }
            (SYSCALL_NR_CAP_DELEGATE, CAPABILITY_LIST_OP) => self.listed(args),
            _ => self.kernel.syscall(nr, args),
        }
    }
}

/// Which of the two rescue saves a stop makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rescue {
    /// A Documents file's text, to `notes.unsaved`.
    Own,
    /// The text of a file from elsewhere, to `notes.other.unsaved`.
    Other,
}

const RESCUES: [Rescue; 2] = [Rescue::Own, Rescue::Other];

impl Rescue {
    const fn name(self) -> &'static str {
        match self {
            Self::Own => "notes.unsaved",
            Self::Other => "notes.other.unsaved",
        }
    }

    /// The requests of a save of `len` bytes: two lookups, the temporary file, its length, the
    /// writes and the rename; for a file from elsewhere also the file made for it.
    const fn requests(self, len: usize) -> usize {
        5 + len.div_ceil(PIECE)
            + match self {
                Self::Own => 0,
                Self::Other => 1,
            }
    }
}

fn text(len: usize) -> String {
    (0..len)
        .map(|at| match at % 64 {
            63 => '\n',
            _ => char::from(b'a' + ((at + at / 977) % 26) as u8),
        })
        .collect()
}

/// An app over its folder, with `len` bytes of text not saved yet.
struct Setup {
    app: App,
    store: DocStore<Sim>,
    rescue: Rescue,
    text: String,
    deadline_ns: u64,
}

fn sim() -> Sim {
    let mut kernel = FakeKernel::new();
    kernel.grant_directory(DOCS, DOCUMENTS_DIRECTORY_ID);
    Sim {
        kernel,
        now_ns: 5_000 * MS,
        cost_ns: MS,
        taken: Vec::new(),
        busy: None,
        last_refusal_ns: u64::MAX,
        refused: 0,
        refused_at_once: 0,
        sleeps: 0,
        sleep_fails: false,
        unclear: Vec::new(),
        unclear_id: None,
        no_buffers: false,
    }
}

fn store_over(sim: Sim) -> DocStore<Sim> {
    DocStore::new(sim, Directory::new(DOCS, DOCUMENTS_DIRECTORY_ID))
}

/// Puts a committed file in the Documents folder.
fn plant(kernel: &mut FakeKernel, name: &[u8], bytes: &[u8]) {
    let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
    let file = docs.create_file(kernel, name).unwrap();
    docs.file(&file).write_at(kernel, 0, bytes).unwrap();
    docs.commit(kernel).unwrap();
}

fn setup_with(rescue: Rescue, len: usize, buffers: bool) -> Setup {
    let text = text(len);
    // All of the text but its last byte is in the file already; a file for an empty text has one.
    let old = if len == 0 { "x" } else { &text[..len - 1] };
    let mut sim = sim();
    sim.no_buffers = !buffers;
    plant(&mut sim.kernel, b"notes", old.as_bytes());
    plant(&mut sim.kernel, b"notes.unsaved", EARLIER);
    sim.kernel.grant_object(ELSEWHERE, ELSEWHERE_ID, true);
    let file = Object::new(ELSEWHERE, ELSEWHERE_ID);
    // An object no one wrote to does not exist, so an empty file needs the truncate.
    file.truncate(&mut sim.kernel, 0).unwrap();
    file.write_at(&mut sim.kernel, 0, old.as_bytes()).unwrap();
    file.commit(&mut sim.kernel).unwrap();
    sim.kernel.grant_object(ELSEWHERE, ELSEWHERE_ID, false);
    sim.kernel.grant_object(COPY, COPY_ID, true);

    let mut store = store_over(sim);
    store.use_large_writes();
    let mut app = App::new(Limits::DOCUMENT);
    app.refresh(&mut store);
    match rescue {
        Rescue::Own => app.open(Name::new(b"notes"), &mut store),
        Rescue::Other => {
            let file = PickedFile::new(ELSEWHERE, ELSEWHERE_ID, false, b"notes").unwrap();
            app.open_handed(&file, &mut store);
        }
    }
    let editor = app.editor_mut();
    if len == 0 {
        editor.select_all();
        assert!(editor.backspace());
    } else {
        editor.set_cursor(len - 1, false);
        editor.type_text(&text[len - 1..]).unwrap();
    }
    assert!(app.is_dirty());
    assert_eq!(app.editor().text(), text);
    app.take_lines();
    let sim = store.sys_mut();
    sim.taken.clear();
    let deadline_ns = sim.now_ns + SERVICE_STOP_GRACE_NS;
    Setup {
        app,
        store,
        rescue,
        text,
        deadline_ns,
    }
}

fn setup(rescue: Rescue, len: usize) -> Setup {
    setup_with(rescue, len, true)
}

impl Setup {
    /// What `bin/documents.rs` does at the stop notice; whether the text was saved.
    fn stop(&mut self) -> bool {
        let work = WorkSet::create(self.store.sys_mut()).unwrap();
        assert!(self.store.stop_by(Some(self.deadline_ns), work, IDLE_BIT));
        let saved = self.app.stop(&mut self.store) == 1;
        assert!(self.sim().now_ns < self.deadline_ns, "over before the end");
        saved
    }

    fn sim(&self) -> &Sim {
        self.store.sys()
    }

    /// The bytes of the folder's file `name`, as of the store's last commit.
    fn file(&self, name: &[u8]) -> Option<Vec<u8>> {
        let kernel = &self.sim().kernel;
        let child = |folder, name: &[u8]| {
            kernel
                .folder_children(folder)
                .into_iter()
                .find(|record| record.name() == name)
        };
        let docs = child(child(FOLDER_ID_BASE, b"home")?.id, b"Documents")?;
        let id = child(docs.id, name)?.id;
        // A file nothing was written to has no object yet.
        Some(kernel.object_committed(id).unwrap_or_default().to_vec())
    }

    /// Another program commits: what the save staged becomes durable.
    fn others_commit(&mut self) {
        let kernel = &mut self.store.sys_mut().kernel;
        let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
        docs.commit(kernel).unwrap();
    }

    fn assert_saved(&self, when: &str) {
        let rescue = self.rescue;
        assert!(
            self.file(rescue.name().as_bytes()).as_deref() == Some(self.text.as_bytes()),
            "{rescue:?} {when}: saved whole"
        );
        assert_eq!(self.file(SAVE_TEMP), None, "{rescue:?} {when}");
    }

    /// Storage and the app start again: the whole text is in the list as `name`, and opens.
    fn assert_next_start_shows(&mut self, name: &str) {
        let rescue = self.rescue;
        assert_eq!(self.file(SAVE_TEMP).as_deref(), Some(self.text.as_bytes()));
        self.restart();
        let moved = self.store.recover_leftover().unwrap();
        assert_eq!(moved, Some(name), "{rescue:?}");
        assert_eq!(self.file(SAVE_TEMP), None, "{rescue:?}");
        let mut app = App::new(Limits::DOCUMENT);
        app.refresh(&mut self.store);
        let name = Name::new(name.as_bytes());
        assert!(app.files().iter().any(|file| file.name == name));
        app.open(name, &mut self.store);
        assert!(app.editor().text() == self.text, "{rescue:?}");
    }

    /// The system starts again: what was not committed is gone.
    fn restart(&mut self) {
        let mut kernel = std::mem::take(&mut self.store.sys_mut().kernel);
        kernel.restart_storage();
        self.store = store_over(Sim { kernel, ..sim() });
    }

    /// Every file that was there before the stop is as it was.
    fn assert_old_files_whole(&self, when: &str) {
        let len = self.text.len();
        let old = if len == 0 { "x" } else { &self.text[..len - 1] };
        assert!(
            self.file(b"notes").as_deref() == Some(old.as_bytes()),
            "{when}"
        );
        assert_eq!(
            self.file(b"notes.unsaved").as_deref(),
            Some(EARLIER),
            "{when}"
        );
    }
}

fn writes(sim: &Sim) -> Vec<(u64, bool)> {
    sim.taken
        .iter()
        .filter(|taken| taken.op == OBJECT_OP_WRITE_AT)
        .map(|taken| (taken.len, taken.buffer))
        .collect()
}

#[test]
fn a_rescue_of_1_mib_is_thirteen_requests_eight_of_them_writes_of_128_kib() {
    let mut own = setup(Rescue::Own, MIB);
    assert!(own.stop());
    own.assert_saved("quiet");
    let ops: Vec<u64> = own.sim().taken.iter().map(|taken| taken.op).collect();
    let mut expected = vec![
        OBJECT_OP_LOOKUP,
        OBJECT_OP_LOOKUP,
        OBJECT_OP_CREATE_FILE,
        OBJECT_OP_TRUNCATE,
    ];
    expected.extend([OBJECT_OP_WRITE_AT; 8]);
    expected.push(OBJECT_OP_RENAME);
    assert_eq!(ops, expected);
    assert_eq!(writes(own.sim()), [(128 << 10, true); 8]);
    assert_eq!(own.sim().sleeps, 0);

    let mut other = setup(Rescue::Other, MIB);
    assert!(other.stop());
    other.assert_saved("quiet");
    assert_eq!(other.sim().taken.len(), 14);
    assert_eq!(writes(other.sim()), [(128 << 10, true); 8]);
    other.assert_old_files_whole("quiet");
}

#[test]
fn a_rescue_of_any_size_is_saved_whole() {
    for rescue in RESCUES {
        for (len, pieces) in [
            (0, vec![]),
            (1, vec![1]),
            (PIECE, vec![PIECE]),
            (PIECE + 1, vec![PIECE, 1]),
            (MIB, vec![PIECE; 8]),
        ] {
            let mut setup = setup(rescue, len);
            assert!(setup.stop(), "{rescue:?} {len}");
            setup.assert_saved("quiet");
            let pieces: Vec<_> = pieces.iter().map(|&len| (len as u64, true)).collect();
            assert_eq!(writes(setup.sim()), pieces, "{rescue:?} {len}");
            assert_eq!(setup.sim().taken.len(), rescue.requests(len));
        }
    }
}

/// Refused at any one request for a while: only that request is sent again, asleep in between,
/// and nothing storage took is sent twice.
#[test]
fn a_rescue_refused_at_any_request_goes_on_from_there() {
    for rescue in RESCUES {
        let requests = rescue.requests(MIB);
        for n in 1..=requests {
            let mut setup = setup(rescue, MIB);
            let until = setup.sim().now_ns + 1_000 * MS;
            setup.store.sys_mut().busy = Some((n, until));
            assert!(setup.stop(), "{rescue:?} request {n}");
            setup.assert_saved(&format!("request {n}"));
            let sim = setup.sim();
            assert!(sim.refused > 900, "request {n}: {}", sim.refused);
            assert_eq!(sim.sleeps, sim.refused, "one sleep for each refusal");
            assert_eq!(sim.taken.len(), requests, "request {n}");
        }
    }
}

/// Refused from any request up to the last write on, until the save must give up. When a place
/// comes while there is still time, what the save made is removed again: part of a text is never
/// kept as if it were whole.
#[test]
fn a_rescue_that_cannot_finish_removes_what_it_made() {
    for rescue in RESCUES {
        for n in 1..rescue.requests(MIB) {
            let mut setup = setup(rescue, MIB);
            let until = setup.deadline_ns - CLEANUP_MARGIN_NS + 50 * MS;
            setup.store.sys_mut().busy = Some((n, until));
            assert!(!setup.stop(), "{rescue:?} request {n}");
            let when = format!("{rescue:?} request {n}");
            for committed in [false, true] {
                if committed {
                    setup.others_commit();
                }
                setup.assert_old_files_whole(&when);
                assert_eq!(setup.file(SAVE_TEMP), None, "{when}");
                assert_eq!(setup.file(b"notes.other.unsaved"), None, "{when}");
                assert_eq!(setup.file(b"recovered-save"), None, "{when}");
            }
            let lines = setup.app.take_lines();
            assert!(lines[0].ends_with("status=would-block\n"), "{lines:?}");
            assert_eq!(lines[1], "[DOC ] stop saved=0\n");
        }
    }
}

/// The rename is refused until it is given up on, then a place comes: the whole text is made
/// durable first, and the next start shows it. The empty file made for the text of a file from
/// elsewhere goes after that.
#[test]
fn a_rescue_that_only_lacks_its_name_is_kept_for_the_next_start() {
    for (rescue, line) in [
        (
            Rescue::Own,
            "[DOC ] error op=recover kept=recovered-save bytes=1048576\n",
        ),
        (
            Rescue::Other,
            "[DOC ] error op=recover-other kept=recovered-save bytes=1048576\n",
        ),
    ] {
        let rename = rescue.requests(MIB);
        for earlier_left_over in [false, true] {
            let mut setup = setup(rescue, MIB);
            if earlier_left_over {
                plant(
                    &mut setup.store.sys_mut().kernel,
                    b"recovered-save",
                    b"earlier\n",
                );
            }
            let until = setup.deadline_ns - CLEANUP_MARGIN_NS + 50 * MS;
            setup.store.sys_mut().busy = Some((rename, until));
            assert!(!setup.stop(), "{rescue:?}");
            let mut after = vec![OBJECT_OP_COMMIT];
            if rescue == Rescue::Other {
                after.extend([OBJECT_OP_LOOKUP, OBJECT_OP_REMOVE]);
            }
            let ops: Vec<u64> = setup.sim().taken.iter().map(|taken| taken.op).collect();
            assert_eq!(ops[rename - 1..], after, "{rescue:?}");
            let lines = setup.app.take_lines();
            assert_eq!(lines, [line, "[DOC ] stop saved=0\n"]);
            assert!(line.len() <= CONSOLE_LINE_BYTES);
            setup.assert_old_files_whole("given up");
            assert_eq!(setup.file(b"notes.other.unsaved"), None);
            setup.assert_next_start_shows(if earlier_left_over {
                "recovered-save-2"
            } else {
                "recovered-save"
            });
        }
    }
}

/// The rename certainly failed, or was refused, and the commit that keeps the text is refused or
/// its answer is unclear: it is not repeated, and the text is not removed.
#[test]
fn a_text_whose_last_commit_fails_is_left_in_place() {
    for rescue in RESCUES {
        let rename = rescue.requests(MIB);
        for unclear in [
            None,
            Some(Unclear::CarriedOut),
            Some(Unclear::NotCarriedOut),
        ] {
            for rename_fails in [false, true] {
                let when = format!("{rescue:?} {unclear:?} rename_fails={rename_fails}");
                let mut setup = setup(rescue, MIB);
                let until = setup.deadline_ns - CLEANUP_MARGIN_NS + 50 * MS;
                let sim = setup.store.sys_mut();
                // The commit follows a refused rename at once, a failed one after the lookup.
                let commit = if rename_fails {
                    sim.unclear.push((rename, Unclear::NotCarriedOut));
                    rename + 2
                } else {
                    sim.busy = Some((rename, until));
                    rename
                };
                match unclear {
                    Some(unclear) => sim.unclear.push((commit, unclear)),
                    None => sim.busy = Some((commit, u64::MAX)),
                }
                assert!(!setup.stop(), "{when}");
                let commits = setup
                    .sim()
                    .taken
                    .iter()
                    .filter(|taken| taken.op == OBJECT_OP_COMMIT)
                    .count();
                assert_eq!(commits, usize::from(unclear.is_some()), "{when}");
                let lines = setup.app.take_lines();
                assert!(lines[0].contains(" status="), "{when}: {lines:?}");
                setup.others_commit();
                setup.assert_old_files_whole(&when);
                setup.assert_next_start_shows("recovered-save");
            }
        }
    }
}

/// A stop noticed too late to send requests again keeps the whole text as well, when the commit
/// finds a place, and does not begin another try then. (When the commit is refused as well, the
/// whole save is tried again, and the text may end up there twice.)
#[test]
fn a_late_stop_keeps_a_whole_text_too() {
    for rescue in RESCUES {
        for known in [false, true] {
            let mut setup = setup(rescue, MIB);
            let sim = setup.store.sys_mut();
            sim.now_ns = setup.deadline_ns - RENAME_MARGIN_NS;
            sim.busy = Some((rescue.requests(MIB), u64::MAX));
            sim.last_refusal_ns = 0;
            let work = WorkSet::create(sim).unwrap();
            let deadline = known.then_some(setup.deadline_ns);
            assert!(!setup.store.stop_by(deadline, work, IDLE_BIT));
            assert_eq!(setup.app.stop(&mut setup.store), 0);
            assert_eq!(writes(setup.sim()).len(), 8, "{rescue:?}");
            setup.assert_next_start_shows("recovered-save");
        }
    }
}

/// Outside a stop the text is still in the editor: a save whose rename is refused or fails
/// removes its temporary file, as before.
#[test]
fn outside_a_stop_a_save_without_its_rename_removes_the_temporary_file() {
    let rename = Rescue::Own.requests(MIB);
    for refused in [true, false] {
        let mut setup = setup(Rescue::Own, MIB);
        let sim = setup.store.sys_mut();
        if refused {
            sim.busy = Some((rename, u64::MAX));
            sim.last_refusal_ns = 0;
        } else {
            sim.unclear = vec![(rename, Unclear::NotCarriedOut)];
        }
        assert!(!setup.app.save(&mut setup.store));
        assert!(setup.app.is_dirty());
        assert_eq!(setup.file(SAVE_TEMP), None);
        let mut after = vec![OBJECT_OP_LOOKUP, OBJECT_OP_REMOVE];
        if !refused {
            after.splice(0..0, [OBJECT_OP_RENAME, OBJECT_OP_LOOKUP]);
        }
        let ops: Vec<u64> = setup.sim().taken.iter().map(|taken| taken.op).collect();
        assert_eq!(ops[rename - 1..][..after.len()], after);
        setup.others_commit();
        setup.assert_old_files_whole("outside a stop");
    }
}

/// No place ever again from any request on: the files there are whole, the app is done before
/// the kernel ends it, and a temporary file left is kept aside at the next start, as before.
#[test]
fn a_rescue_never_given_a_place_leaves_the_old_files_whole() {
    for rescue in RESCUES {
        let requests = rescue.requests(MIB);
        for n in 1..=requests {
            let mut setup = setup(rescue, MIB);
            setup.store.sys_mut().busy = Some((n, u64::MAX));
            assert!(!setup.stop(), "{rescue:?} request {n}");
            let when = format!("{rescue:?} request {n}");
            let sim = setup.sim();
            assert!(sim.now_ns >= setup.deadline_ns - RENAME_MARGIN_NS, "{when}");
            assert!(
                sim.now_ns <= setup.deadline_ns - EXIT_MARGIN_NS + RETRY_NS,
                "{when}"
            );
            assert_eq!(sim.taken.len(), n - 1, "{when}");
            setup.others_commit();
            setup.assert_old_files_whole(&when);
            let left = setup.file(SAVE_TEMP);
            // The temporary file is made ten requests before the last.
            assert_eq!(left.is_some(), n > requests - 10, "{when}");
            // So can the empty file made for the text of a file from elsewhere.
            let made = (rescue == Rescue::Other && n > 1).then(Vec::new);
            assert_eq!(setup.file(b"notes.other.unsaved"), made, "{when}");
            if n == requests {
                assert!(
                    left.as_deref() == Some(setup.text.as_bytes()),
                    "{when}: whole"
                );
            }
            setup.restart();
            let found = setup.store.recover_leftover().unwrap();
            assert_eq!(found, left.is_some().then_some("recovered-save"), "{when}");
            assert!(setup.file(b"recovered-save") == left, "{when}");
            setup.assert_old_files_whole(&when);
        }
    }
}

/// An answer that leaves open whether a request was carried out is never followed by the same
/// request: what follows is what the save does about a failure at that step, and no more.
#[test]
fn an_unclear_answer_is_never_repeated() {
    use Unclear::{CarriedOut, NotCarriedOut};
    use OBJECT_OP_COMMIT as COMMIT;
    use OBJECT_OP_CREATE_FILE as CREATE;
    use OBJECT_OP_LOOKUP as LOOKUP;
    use OBJECT_OP_REMOVE as REMOVE;
    use OBJECT_OP_RENAME as RENAME;
    use OBJECT_OP_TRUNCATE as TRUNCATE;
    use OBJECT_OP_WRITE_AT as WRITE;
    const SAVE: [u64; 7] = [LOOKUP, LOOKUP, CREATE, TRUNCATE, WRITE, WRITE, RENAME];
    // The unclear request of the save, what follows it, whether the text is saved, and whether
    // the temporary file is left: when the save cannot know that it made one, and when it holds
    // the whole text.
    let steps: [(usize, Unclear, &[u64], bool, bool); 14] = [
        (1, CarriedOut, &[], false, false),
        (1, NotCarriedOut, &[], false, false),
        // The old file's length is one a save can do without.
        (2, CarriedOut, &SAVE[2..], true, false),
        (2, NotCarriedOut, &SAVE[2..], true, false),
        (3, CarriedOut, &[], false, true),
        (3, NotCarriedOut, &[], false, false),
        (4, CarriedOut, &[LOOKUP, REMOVE], false, false),
        (4, NotCarriedOut, &[LOOKUP, REMOVE], false, false),
        (5, CarriedOut, &[LOOKUP, REMOVE], false, false),
        (5, NotCarriedOut, &[LOOKUP, REMOVE], false, false),
        (6, CarriedOut, &[LOOKUP, REMOVE], false, false),
        (6, NotCarriedOut, &[LOOKUP, REMOVE], false, false),
        (7, CarriedOut, &[LOOKUP, COMMIT], true, false),
        (7, NotCarriedOut, &[LOOKUP, COMMIT], false, true),
    ];
    for rescue in RESCUES {
        for (n, unclear, then, saved, temporary_left) in steps {
            let when = format!("{rescue:?} request {n} {unclear:?}");
            // For a file from elsewhere, the file made for it comes first, and is removed last.
            let mut expected = Vec::new();
            if rescue == Rescue::Other {
                expected.push(CREATE);
            }
            expected.extend(&SAVE[..n]);
            let at = expected.len();
            expected.extend(then);
            if rescue == Rescue::Other && !saved {
                expected.extend([LOOKUP, REMOVE]);
            }
            let mut setup = setup(rescue, PIECE + 1);
            setup.store.sys_mut().unclear = vec![(at, unclear)];
            assert_eq!(setup.stop(), saved, "{when}");
            let ops: Vec<u64> = setup.sim().taken.iter().map(|taken| taken.op).collect();
            assert_eq!(ops, expected, "{when}");
            assert_eq!(setup.sim().sleeps, 0, "{when}");
            if saved {
                setup.assert_saved(&when);
            } else {
                setup.assert_old_files_whole(&when);
                assert_eq!(setup.file(b"notes.other.unsaved"), None, "{when}");
                assert_eq!(setup.file(SAVE_TEMP).is_some(), temporary_left, "{when}");
            }
        }
    }
    // The file made for the text of a file from elsewhere: no save begins.
    for unclear in [CarriedOut, NotCarriedOut] {
        let mut setup = setup(Rescue::Other, PIECE + 1);
        setup.store.sys_mut().unclear = vec![(1, unclear)];
        assert!(!setup.stop(), "{unclear:?}");
        assert_eq!(setup.sim().taken.len(), 1, "{unclear:?}");
        setup.assert_old_files_whole("the first request");
    }
}

/// The rename's outcome is unclear and the queue is busy after it: the save finds out which way
/// it went, or says that it does not know. It removes nothing.
#[test]
fn an_unclear_rename_beside_busy_programs_is_looked_up_not_repeated() {
    let rename = Rescue::Own.requests(1);
    for (unclear, saved) in [(Unclear::CarriedOut, true), (Unclear::NotCarriedOut, false)] {
        for place_comes in [true, false] {
            let when = format!("{unclear:?} place_comes={place_comes}");
            let mut setup = setup(Rescue::Own, 1);
            let until = if place_comes {
                setup.sim().now_ns + 500 * MS
            } else {
                u64::MAX
            };
            let sim = setup.store.sys_mut();
            sim.unclear = vec![(rename, unclear)];
            sim.busy = Some((rename + 1, until));
            assert_eq!(setup.stop(), saved && place_comes, "{when}");
            let count = |op| setup.sim().taken.iter().filter(|t| t.op == op).count();
            assert_eq!(count(OBJECT_OP_RENAME), 1, "{when}");
            assert_eq!(count(OBJECT_OP_REMOVE), 0, "{when}");
            assert_eq!(count(OBJECT_OP_COMMIT), usize::from(place_comes), "{when}");
            assert_eq!(setup.file(SAVE_TEMP).is_some(), !saved, "{when}");
            let now = setup.file(b"notes.unsaved");
            let expected = if saved { b"a".as_slice() } else { EARLIER };
            assert_eq!(now.as_deref(), Some(expected), "{when}");
            if !place_comes {
                let lines = setup.app.take_lines();
                assert_eq!(lines[0], "[DOC ] error op=recover status=pending\n");
            }
        }
    }
}

/// #822: when the save of a file from elsewhere could not be confirmed, the file made for it may
/// hold the whole text, and be its only copy: it is kept.
#[test]
fn a_rescue_not_confirmed_keeps_the_file_that_may_hold_the_text() {
    let rename = Rescue::Other.requests(MIB);
    let not_confirmed = [
        "[DOC ] error op=recover-other status=pending\n",
        "[DOC ] stop saved=0\n",
    ];
    // The rename is staged and its commit fails. Then the second commit, after the lookup, fails
    // as well, or the queue has no place for the lookup or for that commit until the save has
    // just given up on it: a delete would find one.
    for (also_unclear, busy_from) in [(true, None), (false, Some(1)), (false, Some(2))] {
        let when = format!("also_unclear={also_unclear} busy_from={busy_from:?}");
        let mut setup = setup(Rescue::Other, MIB);
        let sim = setup.store.sys_mut();
        sim.unclear = vec![(rename, Unclear::CarriedOut)];
        if also_unclear {
            sim.unclear.push((rename + 2, Unclear::NotCarriedOut));
        }
        sim.busy = busy_from.map(|after| (rename + after, u64::MAX));
        sim.last_refusal_ns = setup.deadline_ns - EXIT_MARGIN_NS;
        assert!(!setup.stop(), "{when}");
        assert_eq!(setup.app.take_lines(), not_confirmed, "{when}");
        assert!(setup.sim().busy.is_none(), "{when}");
        setup.others_commit();
        setup.assert_saved(&when);
        setup.assert_old_files_whole(&when);
    }
}

/// #822: a save that failed for certain leaves no empty file, when there is a place in time.
#[test]
fn a_rescue_refused_for_certain_leaves_no_empty_file() {
    // From the file made for it to the rename: storage fails the request, or never takes it.
    for n in 2..=Rescue::Other.requests(MIB) {
        for refused in [false, true] {
            let when = format!("request {n} refused={refused}");
            let mut setup = setup(Rescue::Other, MIB);
            let until = setup.deadline_ns - CLEANUP_MARGIN_NS + 50 * MS;
            let sim = setup.store.sys_mut();
            if refused {
                sim.busy = Some((n, until));
            } else {
                sim.unclear = vec![(n, Unclear::NotCarriedOut)];
            }
            let saved = setup.stop();
            // The third is the lookup of the old file's length, which a save can do without.
            assert_eq!(saved, n == 3 && !refused, "{when}");
            setup.others_commit();
            if saved {
                setup.assert_saved(&when);
            } else {
                assert_eq!(setup.file(b"notes.other.unsaved"), None, "{when}");
                // All but the rename done: the whole text is kept.
                let whole = n == Rescue::Other.requests(MIB);
                assert_eq!(setup.file(SAVE_TEMP).is_some(), whole, "{when}");
            }
            setup.assert_old_files_whole(&when);
        }
    }
}

#[test]
fn without_a_shared_buffer_files_are_written_512_bytes_at_a_time() {
    for rescue in RESCUES {
        let mut setup = setup_with(rescue, PIECE + 1, false);
        setup.store.sys_mut().cost_ns = 0;
        assert!(setup.stop());
        setup.assert_saved("no buffer");
        let mut expected = vec![(512, false); 256];
        expected.push((1, false));
        assert_eq!(writes(setup.sim()), expected);
    }
    // One that comes free later is used from the next save on.
    let mut setup = setup_with(Rescue::Own, PIECE, false);
    assert!(setup.app.save(&mut setup.store));
    assert_eq!(writes(setup.sim()).len(), 256);
    let sim = setup.store.sys_mut();
    sim.no_buffers = false;
    sim.taken.clear();
    for name in [b"one", b"two"] {
        setup.store.write(name, setup.text.as_bytes()).unwrap();
    }
    assert_eq!(writes(setup.sim()), [(PIECE as u64, true); 2]);
    assert_eq!(setup.sim().kernel.live_buffers(), 1);
}

/// A save that is never refused and still too slow stops in time to remove its file.
#[test]
fn a_rescue_too_slow_to_finish_removes_its_temporary_file() {
    let mut setup = setup_with(Rescue::Own, MIB, false);
    setup.store.sys_mut().cost_ns = 8 * MS;
    assert!(!setup.stop());
    assert_eq!(setup.sim().refused, 0);
    setup.others_commit();
    setup.assert_old_files_whole("too slow");
    assert_eq!(setup.file(SAVE_TEMP), None);
}

/// The rename is still sent again after the time in which the writes are, and a write is not
/// begun so late that it takes the rename's time.
#[test]
fn the_rename_has_time_of_its_own() {
    let requests = Rescue::Own.requests(MIB);
    for (n, margin_ns, saved) in [
        (requests, CLEANUP_MARGIN_NS + 5 * MS, true),
        (requests, CLEANUP_MARGIN_NS - 5 * MS, false),
        (requests - 1, RENAME_MARGIN_NS + 5 * MS, true),
        (requests - 1, RENAME_MARGIN_NS - 5 * MS, false),
    ] {
        let mut setup = setup(Rescue::Own, MIB);
        setup.store.sys_mut().busy = Some((n, setup.deadline_ns - margin_ns));
        assert_eq!(setup.stop(), saved, "request {n} margin {margin_ns}");
        let whole = !saved && n == requests;
        assert_eq!(setup.file(SAVE_TEMP).is_some(), whole);
    }
}

/// The stop is asked for while an ordinary save is under way. The save is refused at once, as
/// before; the rescue then has what is left of the kernel's time, not a new 2 s.
#[test]
fn a_stop_during_an_ordinary_save_rescues_the_text_in_the_time_left() {
    let requests = Rescue::Own.requests(MIB);
    for n in 1..=requests {
        let mut setup = setup(Rescue::Own, MIB);
        let started = setup.sim().now_ns;
        // The notice comes with the save's first request; each takes 40 ms.
        let sim = setup.store.sys_mut();
        sim.cost_ns = 40 * MS;
        sim.busy = Some((n, started + 800 * MS));
        let saved = setup.app.save(&mut setup.store);
        assert_eq!(
            setup.sim().sleeps,
            0,
            "request {n}: no waiting before a stop"
        );
        // The lookup of the old file's length is one a save can do without, but the next request
        // is refused as well.
        assert!(!saved, "request {n}");
        assert!(setup.app.is_dirty());
        let taken = setup.sim().taken.len();
        assert_eq!(taken, n - 1, "request {n}");
        let sim = setup.store.sys_mut();
        let until = sim.now_ns.max(started + 800 * MS);
        sim.taken.clear();
        sim.refused_at_once = 0;
        sim.busy = Some((1, until));
        assert!(setup.stop(), "request {n}");
        setup.assert_saved(&format!("request {n}"));
    }
    // Nothing is left to rescue after a save that worked.
    let mut setup = setup(Rescue::Own, MIB);
    assert!(setup.app.save(&mut setup.store));
    setup.store.sys_mut().taken.clear();
    assert!(!setup.stop());
    assert!(setup.sim().taken.is_empty());

    // Too late to wait for a place: the store says so, and a refusal is an error at once.
    let mut setup = self::setup(Rescue::Own, 1);
    let sim = setup.store.sys_mut();
    sim.now_ns = setup.deadline_ns - RENAME_MARGIN_NS;
    let work = WorkSet::create(sim).unwrap();
    assert!(!setup.store.stop_by(Some(setup.deadline_ns), work, IDLE_BIT));
    setup.store.sys_mut().busy = Some((1, u64::MAX));
    let refused = setup.store.write(b"one", b"x");
    assert_eq!(refused, Err(Error::WouldBlock));
    assert_eq!((setup.sim().refused, setup.sim().sleeps), (1, 0));
    setup.store.sys_mut().busy = None;
    assert_eq!(setup.app.stop(&mut setup.store), 1);
    setup.assert_saved("late");
}

/// A sleep the kernel refuses ends the retries: they never turn into a loop without one.
#[test]
fn a_refused_sleep_ends_the_retries() {
    let mut setup = setup(Rescue::Own, 1);
    let sim = setup.store.sys_mut();
    sim.sleep_fails = true;
    sim.busy = Some((1, u64::MAX));
    assert!(!setup.stop());
    assert_eq!(setup.sim().refused, 1);
}

/// Save copy writes through the buffer as well.
#[test]
fn a_copy_is_written_in_large_pieces() {
    let mut setup = setup(Rescue::Own, PIECE + 1);
    let copy = PickedFile::new(COPY, COPY_ID, true, b"copy").unwrap();
    setup
        .store
        .write_picked(&copy, setup.text.as_bytes())
        .unwrap();
    assert_eq!(writes(setup.sim()), [(PIECE as u64, true), (1, true)]);
    let copied = setup.sim().kernel.object_committed(COPY_ID);
    assert!(copied == Some(setup.text.as_bytes()));
}
