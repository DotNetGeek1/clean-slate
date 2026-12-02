//! #446 starting a native program from an installed package: the checks between the bytes the
//! kernel read from the apps folder (`clean_slate_native_abi::apps`, #447) and a process.
//!
//! An installed app `NAME` is two files in the apps folder: its install record `NAME.app`,
//! which the installer wrote, and its package `NAME.csapp`. [`check_install`] is the whole
//! decision, and it is pure, so it is host-tested against every truncation and bit flip of
//! both files. It runs, in order:
//!
//! 1. the record decodes ([`InstallRecord::decode`]): exact length, magic, version, reserved
//!    bytes, an installable name, a program number in the installed range, known grant bits
//!    with the allowed ones requested and installable, a bounded package length;
//! 2. the record is for the app the caller named (the file it was read from is `NAME.app`),
//!    no program-table program has that name in any case, and no other record in the folder
//!    that decodes has the same program number or the same name in any case;
//! 3. the package is exactly the length the record states;
//! 4. the package parses (`clean_slate_package::Package::parse`: bounded header and sections,
//!    SHA-256 over the file, manifest, load table, segments inside the image);
//! 5. the package's SHA-256 is the one the installer recorded, so no byte of it changed since
//!    it was installed;
//! 6. the manifest names the same app and asks for exactly the grants the record says it
//!    requested;
//! 7. every grant the manifest asks for is one the installer allowed; otherwise the launch is
//!    refused and audited ([`PackageRefusal::GrantNotAllowed`]);
//! 8. every grant is one a program started by syscall 30 can hold, and not both console kinds;
//! 9. it is a console program: no window, linked at the program address, and its image ends
//!    below its launch page, as a program-table image must ([`PROGRAM_IMAGE_SPAN`]);
//! 10. no running program has its number under another name, or its name under another number.
//!
//! Only then does the kernel map the image ([`PackagePlan`]). The image's memory budget is the
//! manifest's heap pages, which the package format bounds by the native memory limit, and the
//! kernel applies it as it does a program-table row's.

use clean_slate_native_abi::apps::{
    reserved_app_name, same_app_name, InstallRecord, RecordError, INSTALLABLE_GRANTS,
    INSTALL_RECORD_BYTES,
};
use clean_slate_native_abi::spawn::{SpawnGrants, PROGRAM_LAUNCH_PAGE_ADDRESS};
use clean_slate_package::{GrantId, Package, PackageError, MAX_SEGMENTS};
use clean_slate_service_fixtures::native_programs::NATIVE_PROGRAMS;

/// Where a program's image is linked and mapped (`SERVICE_USER_CODE_ADDRESS`,
/// `programs/userspace.ld`).
pub(crate) const PROGRAM_LOAD_BASE: u64 = 0x0000_4000_0000_0000;
/// Most bytes a program's image spans from its load base, zero fill included: up to its launch
/// page, as for a program-table image.
pub(crate) const PROGRAM_IMAGE_SPAN: u64 = PROGRAM_LAUNCH_PAGE_ADDRESS - PROGRAM_LOAD_BASE;

/// Why an installed package was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageRefusal {
    /// The install record is malformed.
    Record(RecordError),
    /// The record is for another app.
    RecordName,
    /// The name is a program-table name or another installed app's, in another case.
    NameClash,
    /// Another installed app's record has the same program number.
    ProgramShared,
    /// The package is not the length the record states.
    PackageLength,
    /// The package is malformed or damaged.
    Package(PackageError),
    /// The package is not the one the installer recorded.
    HashMismatch,
    /// The manifest names another app.
    ManifestName,
    /// The manifest asks for other grants than the record says it requested.
    RequestedMismatch,
    /// The manifest asks for grants the installer did not allow: `missing` as package grant id
    /// bits, `program` the number the record gives the app (for the audit record).
    GrantNotAllowed { missing: u64, program: u16 },
    /// The manifest asks for grants a program started by syscall 30 cannot hold (package grant
    /// id bits).
    GrantUnsupported(u64),
    /// Both a console port stream and the console session: one console port record per holder.
    ConsoleClientAndSession,
    /// A windowed app: syscall 30 starts console programs only.
    Window,
    /// Not linked at [`PROGRAM_LOAD_BASE`].
    LoadBase,
    /// The image reaches the launch page.
    ImageSpan,
    /// A running program has this number under another name, or this name under another
    /// number.
    ProgramNumberInUse,
}

impl PackageRefusal {
    /// Short name for the kernel log.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Record(_) => "record",
            Self::RecordName => "record-name",
            Self::NameClash => "name-clash",
            Self::ProgramShared => "program-number-shared",
            Self::PackageLength => "package-length",
            Self::Package(PackageError::HashMismatch) => "package-hash",
            Self::Package(PackageError::Truncated) => "package-truncated",
            Self::Package(_) => "package",
            Self::HashMismatch => "not-installed-package",
            Self::ManifestName => "manifest-name",
            Self::RequestedMismatch => "requested-grants",
            Self::GrantNotAllowed { .. } => "grant-not-allowed",
            Self::GrantUnsupported(_) => "grant-unsupported",
            Self::ConsoleClientAndSession => "console-client-and-session",
            Self::Window => "window",
            Self::LoadBase => "load-base",
            Self::ImageSpan => "image-span",
            Self::ProgramNumberInUse => "program-number-in-use",
        }
    }
}

/// One segment to map, as `mm::image_loader::EmbeddedSegment` takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlannedSegment {
    pub(crate) offset_from_base: u64,
    pub(crate) file_offset: u64,
    pub(crate) filesz: u64,
    pub(crate) memsz: u64,
    pub(crate) flags: u8,
}

/// A checked package, ready to map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PackagePlan<'a> {
    /// The manifest's name: what the kernel reports the program as.
    pub(crate) name: &'a str,
    pub(crate) program: u16,
    /// The grants the child holds: exactly the manifest's.
    pub(crate) grants: SpawnGrants,
    /// The manifest's grants as package grant id bits.
    pub(crate) manifest_grants: u64,
    pub(crate) image: &'a [u8],
    segments: [PlannedSegment; MAX_SEGMENTS],
    segment_count: usize,
    pub(crate) entry_offset: u64,
    pub(crate) stack_pages: u64,
    pub(crate) heap_pages: u64,
}

impl PackagePlan<'_> {
    pub(crate) fn segments(&self) -> &[PlannedSegment] {
        &self.segments[..self.segment_count]
    }
}

/// The spawn grant a package grant stands for, if a program can hold it.
const fn spawn_grant(grant: GrantId) -> Option<SpawnGrants> {
    match grant {
        GrantId::Console => Some(SpawnGrants::CONSOLE),
        GrantId::ConsoleClient => Some(SpawnGrants::CONSOLE_CLIENT),
        GrantId::ConsoleSession => Some(SpawnGrants::CONSOLE_SESSION),
        GrantId::NetworkClient => Some(SpawnGrants::NETWORK_CLIENT),
        GrantId::Spawn => Some(SpawnGrants::SPAWN),
        GrantId::NetworkStats
        | GrantId::GraphicsAppRole
        | GrantId::HomeDirectory
        | GrantId::DocumentsDirectory
        | GrantId::SystemObserver
        | GrantId::LedgerReader => None,
    }
}

/// Checks the install record `record` and package `package` the kernel read for the app
/// `name`. `in_use(program, name)` says whether a running program holds `program` under
/// another name, or `name` under another number. See the module comment for the order of the
/// checks.
pub(crate) fn check_install<'a>(
    record: &[u8],
    package: &'a [u8],
    name: &[u8],
    others: &[[u8; INSTALL_RECORD_BYTES]],
    in_use: impl FnOnce(u16, &[u8]) -> bool,
) -> Result<PackagePlan<'a>, PackageRefusal> {
    let record = InstallRecord::decode(record).map_err(PackageRefusal::Record)?;
    if record.name() != name {
        return Err(PackageRefusal::RecordName);
    }
    // Built-ins are found first by exact name; one that differs only in case is refused too,
    // so an installed app can never pass for a program-table program.
    // The installer's reserved names (#447) are refused here too, so a record written past
    // the installer cannot take one.
    if reserved_app_name(name)
        || NATIVE_PROGRAMS
            .iter()
            .any(|program| same_app_name(program.name.as_bytes(), name))
    {
        return Err(PackageRefusal::NameClash);
    }
    // Every other record that decodes is an installed app: none may share the number, or the
    // name in any case. A record that does not decode installs nothing.
    for other in others
        .iter()
        .filter_map(|bytes| InstallRecord::decode(bytes).ok())
    {
        if other.program == record.program {
            return Err(PackageRefusal::ProgramShared);
        }
        if same_app_name(other.name(), name) {
            return Err(PackageRefusal::NameClash);
        }
    }
    if usize::try_from(record.package_len) != Ok(package.len()) {
        return Err(PackageRefusal::PackageLength);
    }
    let package = Package::parse(package).map_err(PackageRefusal::Package)?;
    if package.sha256() != record.package_sha256 {
        return Err(PackageRefusal::HashMismatch);
    }
    if package.name().as_bytes() != name {
        return Err(PackageRefusal::ManifestName);
    }
    let mut manifest_grants = 0u64;
    let mut unsupported = 0u64;
    let mut grants = SpawnGrants::empty();
    for grant in package.grants() {
        let bit = 1u64 << grant.id();
        manifest_grants |= bit;
        match spawn_grant(grant) {
            Some(spawn) => grants = grants.union(spawn),
            None => unsupported |= bit,
        }
    }
    if manifest_grants != record.requested {
        return Err(PackageRefusal::RequestedMismatch);
    }
    let not_allowed = manifest_grants & !record.allowed;
    if not_allowed != 0 {
        return Err(PackageRefusal::GrantNotAllowed {
            missing: not_allowed,
            program: record.program,
        });
    }
    if unsupported != 0 || manifest_grants & !INSTALLABLE_GRANTS != 0 {
        return Err(PackageRefusal::GrantUnsupported(
            unsupported | (manifest_grants & !INSTALLABLE_GRANTS),
        ));
    }
    if grants.contains(SpawnGrants::CONSOLE_CLIENT) && grants.contains(SpawnGrants::CONSOLE_SESSION)
    {
        return Err(PackageRefusal::ConsoleClientAndSession);
    }
    if package.has_window() {
        return Err(PackageRefusal::Window);
    }
    if package.load_base() != PROGRAM_LOAD_BASE {
        return Err(PackageRefusal::LoadBase);
    }
    let mut segments = [PlannedSegment::default(); MAX_SEGMENTS];
    let mut segment_count = 0;
    for segment in package.segments() {
        // `Package::parse` bounds the count by MAX_SEGMENTS and each end by its image span.
        let slot = segments
            .get_mut(segment_count)
            .ok_or(PackageRefusal::Package(PackageError::SegmentCount))?;
        let end = segment
            .offset_from_base
            .checked_add(u64::from(segment.memsz))
            .ok_or(PackageRefusal::ImageSpan)?;
        if end > PROGRAM_IMAGE_SPAN {
            return Err(PackageRefusal::ImageSpan);
        }
        *slot = PlannedSegment {
            offset_from_base: segment.offset_from_base,
            file_offset: segment.file_offset,
            filesz: u64::from(segment.filesz),
            memsz: u64::from(segment.memsz),
            flags: segment.flags,
        };
        segment_count += 1;
    }
    if segment_count != package.segment_count() {
        return Err(PackageRefusal::Package(PackageError::LoadLength));
    }
    if in_use(record.program, name) {
        return Err(PackageRefusal::ProgramNumberInUse);
    }
    Ok(PackagePlan {
        name: package.name(),
        program: record.program,
        grants,
        manifest_grants,
        image: package.image(),
        segments,
        segment_count,
        entry_offset: package.entry_offset(),
        stack_pages: u64::from(package.stack_pages()),
        heap_pages: u64::from(package.heap_pages()),
    })
}

/// Package grant id bits of the grants `grants` gives a program: what the launch line compares
/// with the manifest's.
pub(crate) fn grant_bits_of(grants: SpawnGrants) -> u64 {
    GrantId::ALL
        .iter()
        .filter(|grant| spawn_grant(**grant).is_some_and(|spawn| grants.contains(spawn)))
        .fold(0, |bits, grant| bits | 1 << grant.id())
}

#[cfg(clean_slate_native_spawn)]
pub(crate) use kernel::{forget_load_of, load_install, release_install, Loaded};

/// The live side: reading an app's two files from the apps folder through the storage service,
/// on the syscall 30 caller's thread.
///
/// The kernel reads the folder itself, with no capability of the caller's: the caller needs
/// only the spawn grant, never the installer grant (`Grant::AppInstaller`). Each request names
/// the apps folder as its directory (the storage service serves a store id only inside it) and
/// is unledgered (starting an app is not a file access of the caller's). The kernel looks up
/// `NAME.app` and reads it, then looks up `NAME.csapp` and reads it, one object request of at
/// most `OBJECT_MAX_PAYLOAD_BYTES` at a time; while a request is pending the caller blocks and
/// its syscall restarts when the request completes, so the load is a small state machine that
/// the restarted syscall picks up where it stopped. One load runs at a time, system wide, into
/// one buffer of `APPS_MAX_BYTES`. The caller's teardown drops its load ([`forget_load_of`])
/// and the object queue reclaims its request.
#[cfg(clean_slate_native_spawn)]
mod kernel {
    use crate::arch::x86_64::cpu::without_interrupts;
    use crate::arch::x86_64::interrupt_context::SyscallContext;
    use crate::capability::object::{
        apps_read_poll, apps_read_submit, object_request_wait_key, object_service_available,
        SyscallQueueError,
    };
    use crate::diagnostics::qemu::fatal_kernel_error;
    use crate::sched::wait::{block_current_thread_with_resume, BlockedResume};
    use crate::sync::global_cell::GlobalCell;
    use clean_slate_capability::HolderId;
    use clean_slate_native_abi::apps::{
        app_of_record_file, package_file_name, record_file_name, AppFileName, APPS_MAX_BYTES,
        APPS_MAX_INSTALLED, INSTALL_RECORD_BYTES,
    };
    use clean_slate_native_abi::object::{
        FolderEntryKind, FolderRecord, FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES,
        OBJECT_MAX_PAYLOAD_BYTES, OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT,
        OBJECT_STATUS_PENDING,
    };
    use clean_slate_native_abi::spawn::{PROGRAM_NAME_MAX, SYSCALL_NR_SPAWN};
    use clean_slate_native_abi::status::STATUS_EAGAIN;

    const PACKAGE_MAX: usize = APPS_MAX_BYTES as usize;
    const _: () = assert!(INSTALL_RECORD_BYTES <= OBJECT_MAX_PAYLOAD_BYTES);
    const _: () = assert!(FOLDER_RECORD_BYTES <= OBJECT_MAX_PAYLOAD_BYTES);

    /// How a load ended.
    pub(crate) enum Loaded {
        /// The record and the package, in the loader's buffers until [`release_install`].
        Installed {
            record: &'static [u8],
            package: &'static [u8],
            /// Every other `.app` file in the folder, as read (zeros for one that could not be
            /// read whole, which decodes as no record).
            others: &'static [[u8; INSTALL_RECORD_BYTES]],
        },
        /// No record of that name: the app is not installed, or there is no store to read.
        NotInstalled,
        /// Another load is running, or the object queue is full.
        Busy,
        /// The record is there but a file cannot be read whole: no package, a record or
        /// package of the wrong size, a short read, or a store error.
        Unreadable(&'static str),
    }

    #[derive(Clone, Copy)]
    enum Phase {
        FindRecord,
        ReadRecord {
            object: u64,
        },
        /// Listing the folder from its `start`th child, for the other records.
        List {
            start: usize,
        },
        /// Reading the `index`th other record.
        ReadOther {
            index: usize,
        },
        FindPackage,
        ReadPackage {
            object: u64,
            len: usize,
        },
    }

    struct Loader {
        /// The caller the load is for; 0 when idle.
        owner: u64,
        name: [u8; PROGRAM_NAME_MAX],
        name_len: usize,
        phase: Phase,
        /// The outstanding request, 0 for none.
        request: u64,
        /// Bytes of the package read so far.
        read: usize,
        /// The other `.app` files the listing found, by store id.
        others: [u64; APPS_MAX_INSTALLED],
        other_count: usize,
    }

    const IDLE: Loader = Loader {
        owner: 0,
        name: [0; PROGRAM_NAME_MAX],
        name_len: 0,
        phase: Phase::FindRecord,
        request: 0,
        read: 0,
        others: [0; APPS_MAX_INSTALLED],
        other_count: 0,
    };

    static LOADER: GlobalCell<Loader> = GlobalCell::new(IDLE);
    static RECORD: GlobalCell<[u8; INSTALL_RECORD_BYTES]> =
        GlobalCell::new([0; INSTALL_RECORD_BYTES]);
    static OTHERS: GlobalCell<[[u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED]> =
        GlobalCell::new([[0; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED]);
    static PACKAGE: GlobalCell<[u8; PACKAGE_MAX]> = GlobalCell::new([0; PACKAGE_MAX]);

    enum Next {
        Done(Loaded),
        Lookup(AppFileName),
        List {
            start: usize,
        },
        Read {
            object: u64,
            offset: u64,
            len: usize,
        },
        Poll(u64),
    }

    fn with_loader<R>(f: impl FnOnce(&mut Loader) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *LOADER.get() }))
    }

    /// The file a lookup returned, if it is a file of at most `max` bytes.
    fn file_of(bytes: &[u8], max: usize) -> Option<(u64, usize)> {
        let record = FolderRecord::decode(bytes)?;
        let len = usize::try_from(record.len).ok()?;
        (record.kind == FolderEntryKind::File && len <= max).then_some((record.id, len))
    }

    impl Loader {
        fn name(&self) -> &[u8] {
            &self.name[..self.name_len]
        }

        fn next(&mut self, caller: u64, name: &[u8]) -> Next {
            if self.owner == 0 {
                if !object_service_available() {
                    return Next::Done(Loaded::NotInstalled);
                }
                *self = IDLE;
                *unsafe { &mut *OTHERS.get() } = [[0; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED];
                self.owner = caller;
                self.name[..name.len()].copy_from_slice(name);
                self.name_len = name.len();
            } else if self.owner != caller || self.name() != name {
                return Next::Done(Loaded::Busy);
            }
            if self.request != 0 {
                return Next::Poll(self.request);
            }
            let file = match self.phase {
                Phase::FindRecord => record_file_name(self.name()),
                Phase::FindPackage => package_file_name(self.name()),
                Phase::ReadRecord { object } => {
                    return Next::Read {
                        object,
                        offset: 0,
                        len: INSTALL_RECORD_BYTES,
                    }
                }
                Phase::List { start } => return Next::List { start },
                Phase::ReadOther { index } => {
                    return Next::Read {
                        object: self.others[index],
                        offset: 0,
                        len: INSTALL_RECORD_BYTES,
                    }
                }
                Phase::ReadPackage { object, len } => {
                    return Next::Read {
                        object,
                        offset: self.read as u64,
                        len: (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES),
                    }
                }
            };
            match file {
                Some(file) => Next::Lookup(file),
                None => Next::Done(Loaded::NotInstalled),
            }
        }

        /// The outstanding request returned `bytes`; `Some` when the load is over.
        fn took(&mut self, bytes: &[u8]) -> Option<Loaded> {
            self.request = 0;
            match self.phase {
                Phase::FindRecord => match file_of(bytes, INSTALL_RECORD_BYTES) {
                    Some((object, INSTALL_RECORD_BYTES)) => {
                        self.phase = Phase::ReadRecord { object };
                        None
                    }
                    _ => Some(Loaded::Unreadable("install record size")),
                },
                Phase::ReadRecord { .. } => {
                    if bytes.len() != INSTALL_RECORD_BYTES {
                        return Some(Loaded::Unreadable("short install record"));
                    }
                    unsafe { &mut *RECORD.get() }.copy_from_slice(bytes);
                    self.phase = Phase::List { start: 0 };
                    None
                }
                Phase::List { start } => {
                    if bytes.len() % FOLDER_RECORD_BYTES != 0 {
                        return Some(Loaded::Unreadable("apps listing"));
                    }
                    let own = record_file_name(self.name());
                    for child in bytes.chunks_exact(FOLDER_RECORD_BYTES) {
                        let Some(child) = FolderRecord::decode(child) else {
                            return Some(Loaded::Unreadable("apps listing"));
                        };
                        let is_other_record = child.kind == FolderEntryKind::File
                            && app_of_record_file(child.name()).is_some()
                            && own.is_some_and(|own| own.as_bytes() != child.name());
                        if !is_other_record {
                            continue;
                        }
                        if self.other_count == APPS_MAX_INSTALLED {
                            return Some(Loaded::Unreadable("too many install records"));
                        }
                        self.others[self.other_count] = child.id;
                        self.other_count += 1;
                    }
                    let listed = bytes.len() / FOLDER_RECORD_BYTES;
                    self.phase = if listed == FOLDER_LIST_RECORDS {
                        Phase::List {
                            start: start + listed,
                        }
                    } else {
                        self.next_other(0)
                    };
                    None
                }
                Phase::ReadOther { index } => {
                    let slot = &mut unsafe { &mut *OTHERS.get() }[index];
                    if bytes.len() == INSTALL_RECORD_BYTES {
                        slot.copy_from_slice(bytes);
                    }
                    self.phase = self.next_other(index + 1);
                    None
                }
                Phase::FindPackage => match file_of(bytes, PACKAGE_MAX) {
                    Some((_, 0)) | None => Some(Loaded::Unreadable("package size")),
                    Some((object, len)) => {
                        self.phase = Phase::ReadPackage { object, len };
                        self.read = 0;
                        None
                    }
                },
                Phase::ReadPackage { len, .. } => {
                    let expected = (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES);
                    if bytes.len() != expected {
                        return Some(Loaded::Unreadable("short package"));
                    }
                    let package: &'static mut [u8; PACKAGE_MAX] = unsafe { &mut *PACKAGE.get() };
                    package[self.read..self.read + expected].copy_from_slice(bytes);
                    self.read += expected;
                    let record: &'static [u8; INSTALL_RECORD_BYTES] = unsafe { &*RECORD.get() };
                    let others: &'static [[u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED] =
                        unsafe { &*OTHERS.get() };
                    (self.read == len).then(|| Loaded::Installed {
                        record,
                        package: &package[..len],
                        others: &others[..self.other_count],
                    })
                }
            }
        }

        /// The phase after the other records before `index` are read.
        fn next_other(&self, index: usize) -> Phase {
            if index < self.other_count {
                Phase::ReadOther { index }
            } else {
                Phase::FindPackage
            }
        }

        /// The outstanding request completed with a store status; `Some` when the load is over.
        fn failed(&mut self) -> Option<Loaded> {
            self.request = 0;
            match self.phase {
                // No record: not installed, whatever else the folder holds.
                Phase::FindRecord => Some(Loaded::NotInstalled),
                Phase::FindPackage => Some(Loaded::Unreadable("no package")),
                // Another record that cannot be read installs nothing: its slot stays zeros.
                Phase::ReadOther { index } => {
                    self.phase = self.next_other(index + 1);
                    None
                }
                Phase::ReadRecord { .. } | Phase::List { .. } | Phase::ReadPackage { .. } => {
                    Some(Loaded::Unreadable("read failed"))
                }
            }
        }
    }

    /// Reads the install record and the package of `name` for `caller`. Blocks (the syscall
    /// restarts) while a request is pending. Only [`Loaded::Installed`] keeps the loader; the
    /// caller gives it back with [`release_install`] once it is done with the bytes.
    pub(crate) fn load_install(frame: &mut SyscallContext, caller: u64, name: &[u8]) -> Loaded {
        if record_file_name(name).is_none() {
            return Loaded::NotInstalled;
        }
        loop {
            let step = with_loader(|loader| loader.next(caller, name));
            let submitted = match step {
                Next::Done(loaded) => return loaded,
                Next::Lookup(file) => {
                    apps_read_submit(HolderId(caller), OBJECT_OP_LOOKUP, 0, 0, file.as_bytes())
                }
                Next::List { start } => {
                    apps_read_submit(HolderId(caller), OBJECT_OP_LIST, 0, start as u64, &[])
                }
                Next::Read {
                    object,
                    offset,
                    len,
                } => {
                    let ask = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
                    apps_read_submit(
                        HolderId(caller),
                        OBJECT_OP_READ_AT,
                        object,
                        offset,
                        &ask[..len],
                    )
                }
                Next::Poll(request) => {
                    let done = poll(frame, caller, request);
                    if let Some(loaded) = done {
                        return finish(loaded);
                    }
                    continue;
                }
            };
            match submitted {
                Ok(request) => with_loader(|loader| loader.request = request),
                Err(_) => return finish(Loaded::Busy),
            }
        }
    }

    /// Polls `request`; blocks while it is pending. `Some` when the load is over.
    fn poll(frame: &mut SyscallContext, caller: u64, request: u64) -> Option<Loaded> {
        let mut chunk = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
        match apps_read_poll(HolderId(caller), request, &mut chunk) {
            Ok(OBJECT_STATUS_PENDING) => {
                block_until_done(frame, request);
                None
            }
            Ok(read) => match usize::try_from(read).ok().and_then(|n| chunk.get(..n)) {
                Some(bytes) => with_loader(|loader| loader.took(bytes)),
                None => Some(Loaded::Unreadable("oversized read")),
            },
            Err(SyscallQueueError::CompletionStatus(_)) => with_loader(Loader::failed),
            Err(_) => Some(Loaded::Busy),
        }
    }

    /// Ends a load: every outcome but [`Loaded::Installed`] gives the loader back now.
    fn finish(loaded: Loaded) -> Loaded {
        if !matches!(loaded, Loaded::Installed { .. }) {
            with_loader(|loader| *loader = IDLE);
        }
        loaded
    }

    /// Blocks the caller until `request` completes; the woken syscall starts again from the
    /// top and finds its load here.
    fn block_until_done(frame: &mut SyscallContext, request: u64) {
        if let Err(message) = block_current_thread_with_resume(
            frame as *mut SyscallContext,
            object_request_wait_key(request),
            None,
            BlockedResume::RestartSyscall {
                nr: SYSCALL_NR_SPAWN,
                timeout_rax: STATUS_EAGAIN,
            },
        ) {
            fatal_kernel_error(message);
        }
    }

    /// Gives back the loader [`load_install`] kept for `caller`'s files.
    pub(crate) fn release_install(caller: u64) {
        with_loader(|loader| {
            if loader.owner == caller {
                *loader = IDLE;
            }
        });
    }

    /// `pid` is being torn down: a load it was waiting for is dropped, and the object queue
    /// reclaims its request.
    pub(crate) fn forget_load_of(pid: u64) {
        release_install(pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::apps::{INSTALL_RECORD_BYTES, PROGRAM_INSTALLED_MIN};
    use clean_slate_package::{
        encode, LoadSpec, ManifestSpec, Segment, Version, HASH_OFFSET, HEADER_SIZE, SEGMENT_R,
        SEGMENT_W, SEGMENT_X,
    };

    const PROGRAM: u16 = PROGRAM_INSTALLED_MIN + 2;

    fn package(name: &str, grants: &[GrantId], window: bool, base: u64, span: u32) -> Vec<u8> {
        let image: Vec<u8> = (0..96u8).collect();
        let segments = [
            Segment {
                offset_from_base: 0,
                file_offset: 0,
                filesz: 64,
                memsz: 64,
                flags: SEGMENT_R | SEGMENT_X,
            },
            Segment {
                offset_from_base: 0x1000,
                file_offset: 64,
                filesz: 32,
                memsz: span,
                flags: SEGMENT_R | SEGMENT_W,
            },
        ];
        encode(
            &ManifestSpec {
                name,
                version: Version::default(),
                has_window: window,
                heap_pages: 2,
                grants,
            },
            &LoadSpec {
                load_base: base,
                entry_offset: 8,
                stack_pages: 4,
                segments: &segments,
            },
            &image,
        )
        .unwrap()
    }

    fn bits(grants: &[GrantId]) -> u64 {
        grants.iter().fold(0, |bits, grant| bits | 1 << grant.id())
    }

    /// The record the installer writes for `package`, allowing `allowed` of what it asks.
    fn record_for(name: &str, package: &[u8], allowed: u64) -> Vec<u8> {
        let parsed = Package::parse(package).unwrap();
        let requested = parsed
            .grants()
            .fold(0, |bits, grant| bits | 1 << grant.id());
        let hash: [u8; 32] = package[HASH_OFFSET..HEADER_SIZE].try_into().unwrap();
        InstallRecord::new(
            name.as_bytes(),
            PROGRAM,
            [0; 3],
            requested,
            allowed & requested,
            package.len() as u32,
            hash,
        )
        .unwrap()
        .encode()
        .to_vec()
    }

    fn good() -> (Vec<u8>, Vec<u8>) {
        let package = package(
            "hellopkg",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x2000,
        );
        (
            record_for("hellopkg", &package, bits(&[GrantId::Console])),
            package,
        )
    }

    fn free(_: u16, _: &[u8]) -> bool {
        false
    }

    #[test]
    fn a_good_install_gives_its_manifest_grants_and_image() {
        let (record, package) = good();
        let plan = check_install(&record, &package, b"hellopkg", &[], free).unwrap();
        assert_eq!(plan.name, "hellopkg");
        assert_eq!(plan.program, PROGRAM);
        assert_eq!(plan.grants, SpawnGrants::CONSOLE);
        assert_eq!(plan.manifest_grants, bits(&[GrantId::Console]));
        assert_eq!(grant_bits_of(plan.grants), plan.manifest_grants);
        assert_eq!(plan.image.len(), 96);
        assert_eq!(plan.segments().len(), 2);
        assert_eq!(plan.segments()[1].memsz, 0x2000);
        assert_eq!(
            (plan.entry_offset, plan.stack_pages, plan.heap_pages),
            (8, 4, 2)
        );
    }

    #[test]
    fn a_grant_the_installer_did_not_allow_refuses_the_launch() {
        let asked = [GrantId::Console, GrantId::NetworkClient];
        let package = package("netpkg", &asked, false, PROGRAM_LOAD_BASE, 0x1000);
        let record = record_for("netpkg", &package, bits(&[GrantId::Console]));
        assert_eq!(
            check_install(&record, &package, b"netpkg", &[], free),
            Err(PackageRefusal::GrantNotAllowed {
                missing: bits(&[GrantId::NetworkClient]),
                program: PROGRAM
            })
        );
        let record = record_for("netpkg", &package, bits(&asked));
        let plan = check_install(&record, &package, b"netpkg", &[], free).unwrap();
        assert_eq!(
            plan.grants,
            SpawnGrants::CONSOLE.union(SpawnGrants::NETWORK_CLIENT)
        );
    }

    #[test]
    fn the_manifest_must_ask_for_what_the_record_says_it_requested() {
        let package = package("p", &[GrantId::Console], false, PROGRAM_LOAD_BASE, 0x1000);
        let hash: [u8; 32] = package[HASH_OFFSET..HEADER_SIZE].try_into().unwrap();
        let record = InstallRecord::new(
            b"p",
            PROGRAM,
            [0; 3],
            bits(&[GrantId::Console, GrantId::Spawn]),
            bits(&[GrantId::Console]),
            package.len() as u32,
            hash,
        )
        .unwrap()
        .encode();
        assert_eq!(
            check_install(&record, &package, b"p", &[], free),
            Err(PackageRefusal::RequestedMismatch)
        );
    }

    #[test]
    fn grants_a_program_cannot_hold_are_refused() {
        // The record never allows them (`INSTALLABLE_GRANTS`), so they are refused as not
        // allowed, before the kernel's own check.
        for grant in [
            GrantId::NetworkStats,
            GrantId::GraphicsAppRole,
            GrantId::HomeDirectory,
            GrantId::DocumentsDirectory,
            GrantId::SystemObserver,
            GrantId::LedgerReader,
        ] {
            let package = package("p", &[grant], false, PROGRAM_LOAD_BASE, 0x1000);
            let record = record_for("p", &package, u64::MAX & !1 & !(1 << grant.id()));
            assert!(matches!(
                check_install(&record, &package, b"p", &[], free),
                Err(PackageRefusal::GrantNotAllowed { .. })
            ));
        }
        let both = [GrantId::ConsoleClient, GrantId::ConsoleSession];
        let package = package("p", &both, false, PROGRAM_LOAD_BASE, 0x1000);
        let record = record_for("p", &package, bits(&both));
        assert_eq!(
            check_install(&record, &package, b"p", &[], free),
            Err(PackageRefusal::ConsoleClientAndSession)
        );
    }

    #[test]
    fn only_console_programs_that_fit_below_the_launch_page_start() {
        let console = bits(&[GrantId::Console]);
        let check = |package: &[u8]| {
            check_install(&record_for("w", package, console), package, b"w", &[], free).map(|_| ())
        };
        let windowed = package("w", &[GrantId::Console], true, PROGRAM_LOAD_BASE, 0x1000);
        assert_eq!(check(&windowed), Err(PackageRefusal::Window));
        let elsewhere = package("w", &[GrantId::Console], false, 0x40_0000, 0x1000);
        assert_eq!(check(&elsewhere), Err(PackageRefusal::LoadBase));
        // The second segment starts at 0x1000; its zero fill may reach the launch page and
        // no further.
        let fits = (PROGRAM_IMAGE_SPAN - 0x1000) as u32;
        let at_limit = package("w", &[GrantId::Console], false, PROGRAM_LOAD_BASE, fits);
        assert_eq!(check(&at_limit), Ok(()));
        let over = package("w", &[GrantId::Console], false, PROGRAM_LOAD_BASE, fits + 1);
        assert_eq!(check(&over), Err(PackageRefusal::ImageSpan));
    }

    #[test]
    fn the_record_and_the_manifest_must_name_the_app_asked_for() {
        let (record, package) = good();
        assert_eq!(
            check_install(&record, &package, b"other", &[], free),
            Err(PackageRefusal::RecordName)
        );
        // A record for `other` beside a package that calls itself `hellopkg`.
        let record = record_for("other", &package, bits(&[GrantId::Console]));
        assert_eq!(
            check_install(&record, &package, b"other", &[], free),
            Err(PackageRefusal::ManifestName)
        );
    }

    /// Review rule 5: a name that is a program-table name in another case, or another installed
    /// app's in any case, is refused, and so is a number another record holds. A record that
    /// does not decode installs nothing and blocks nothing.
    #[test]
    fn names_and_numbers_clash_with_built_ins_and_other_records() {
        let console = bits(&[GrantId::Console]);
        let hello = package(
            "HELLO",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x1000,
        );
        let record = record_for("HELLO", &hello, console);
        assert_eq!(
            check_install(&record, &hello, b"HELLO", &[], free),
            Err(PackageRefusal::NameClash)
        );
        let (record, package) = good();
        let other = |name: &str, program: u16| -> [u8; INSTALL_RECORD_BYTES] {
            InstallRecord::new(name.as_bytes(), program, [0; 3], 0, 0, 1, [0; 32])
                .unwrap()
                .encode()
        };
        assert_eq!(
            check_install(&record, &package, b"hellopkg", &[other("x", PROGRAM)], free),
            Err(PackageRefusal::ProgramShared)
        );
        assert_eq!(
            check_install(
                &record,
                &package,
                b"hellopkg",
                &[other("HelloPkg", PROGRAM + 1)],
                free
            ),
            Err(PackageRefusal::NameClash)
        );
        let others = [other("x", PROGRAM + 1), [0; INSTALL_RECORD_BYTES]];
        assert!(check_install(&record, &package, b"hellopkg", &others, free).is_ok());
    }

    /// Review rules 1, 2 and 6: the record must be the named app's, and a package is never
    /// run on its own: no record bytes, or a damaged record, refuse it.
    #[test]
    fn a_package_without_a_good_record_never_runs() {
        let (record, package) = good();
        assert!(matches!(
            check_install(&[], &package, b"hellopkg", &[], free),
            Err(PackageRefusal::Record(_))
        ));
        let mut damaged = record.clone();
        damaged[0] ^= 1;
        assert!(matches!(
            check_install(&damaged, &package, b"hellopkg", &[], free),
            Err(PackageRefusal::Record(_))
        ));
        assert!(matches!(
            check_install(&record, &[], b"hellopkg", &[], free),
            Err(PackageRefusal::PackageLength)
        ));
    }

    #[test]
    fn a_program_number_in_use_under_another_name_is_refused() {
        let (record, package) = good();
        let mut seen = None;
        assert_eq!(
            check_install(&record, &package, b"hellopkg", &[], |program, name| {
                seen = Some((program, name.to_vec()));
                true
            }),
            Err(PackageRefusal::ProgramNumberInUse)
        );
        assert_eq!(seen, Some((PROGRAM, b"hellopkg".to_vec())));
    }

    #[test]
    fn a_package_that_is_not_the_installed_one_is_refused() {
        let (record, installed) = good();
        // A valid package with different code, the same length, beside the same record.
        let other = package(
            "hellopkg",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x3000,
        );
        assert_eq!(other.len(), installed.len());
        assert_eq!(
            check_install(&record, &other, b"hellopkg", &[], free),
            Err(PackageRefusal::HashMismatch)
        );
    }

    /// What runs: the image, segments, grants and entry point.
    fn what_runs(plan: &PackagePlan<'_>) -> (Vec<u8>, Vec<PlannedSegment>, SpawnGrants, u64) {
        (
            plan.image.to_vec(),
            plan.segments().to_vec(),
            plan.grants,
            plan.entry_offset,
        )
    }

    fn reseal(package: &mut [u8]) {
        if package.len() < HEADER_SIZE {
            return;
        }
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&package[..HASH_OFFSET]);
        hasher.update(&package[HEADER_SIZE..]);
        let hash: [u8; 32] = hasher.finalize().into();
        package[HASH_OFFSET..HEADER_SIZE].copy_from_slice(&hash);
    }

    /// Fault injection over the classes the checker covers: every truncation of the record and
    /// of the package, every single-bit flip of each, every package flip again with the
    /// package's own hash recomputed (so the structural checks and the recorded hash are what
    /// refuse it), and a package longer than recorded. None panics; none starts different
    /// code or with other grants.
    #[test]
    fn every_truncation_and_bit_flip_is_refused_or_changes_nothing_that_runs() {
        let (record, package) = good();
        let expected =
            what_runs(&check_install(&record, &package, b"hellopkg", &[], free).unwrap());
        for len in 0..record.len() {
            assert!(check_install(&record[..len], &package, b"hellopkg", &[], free).is_err());
        }
        for len in 0..package.len() {
            assert!(
                check_install(&record, &package[..len], b"hellopkg", &[], free).is_err(),
                "package cut to {len}"
            );
        }
        let mut longer = package.clone();
        longer.push(0);
        assert_eq!(
            check_install(&record, &longer, b"hellopkg", &[], free),
            Err(PackageRefusal::PackageLength)
        );
        for at in 0..INSTALL_RECORD_BYTES {
            for bit in 0..8 {
                let mut flipped = record.clone();
                flipped[at] ^= 1 << bit;
                if let Ok(plan) = check_install(&flipped, &package, b"hellopkg", &[], free) {
                    // Only the record's program number (10..12) or app version (12..18) may
                    // differ: what runs is the same.
                    assert!(
                        (10..18).contains(&at),
                        "record byte {at} bit {bit} accepted"
                    );
                    assert_eq!(what_runs(&plan), expected);
                }
            }
        }
        for at in 0..package.len() {
            for bit in 0..8 {
                for resealed in [false, true] {
                    let mut flipped = package.clone();
                    flipped[at] ^= 1 << bit;
                    if resealed {
                        reseal(&mut flipped);
                        if flipped == package {
                            // The flip was in the package's own hash, which resealing rewrote.
                            continue;
                        }
                    }
                    assert!(
                        check_install(&record, &flipped, b"hellopkg", &[], free).is_err(),
                        "package byte {at} bit {bit} resealed={resealed} accepted"
                    );
                }
            }
        }
    }
}
