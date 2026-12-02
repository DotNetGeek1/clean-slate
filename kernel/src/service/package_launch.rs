//! #446 starting a native program from an installed package: the checks between the bytes the
//! kernel read from the apps directory (`clean_slate_native_abi::apps`) and a process.
//!
//! An apps-directory entry is the installer's [`InstallRecord`] followed by the app's package.
//! [`check_entry`] is the whole decision, and it is pure, so it is host-tested against every
//! truncation and bit flip of an entry. It runs, in order:
//!
//! 1. the record decodes ([`InstallRecord::decode`]): magic, version, reserved bytes, a valid
//!    app name, a program number above the program table's, a bounded package length;
//! 2. the record is for the app the caller named;
//! 3. the entry is exactly the record and the package length it states;
//! 4. the package parses (`clean_slate_package::Package::parse`: bounded header and sections,
//!    SHA-256 over the file, manifest, load table, segments inside the image);
//! 5. the package's SHA-256 is the one the installer recorded, so no byte of it changed since
//!    it was installed;
//! 6. the manifest names the same app;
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

use clean_slate_native_abi::apps::{InstallRecord, InstallRecordError, INSTALL_RECORD_BYTES};
use clean_slate_native_abi::spawn::{SpawnGrants, PROGRAM_LAUNCH_PAGE_ADDRESS};
use clean_slate_package::{GrantId, Package, PackageError, MAX_SEGMENTS};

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
    Record(InstallRecordError),
    /// The record is for another app.
    RecordName,
    /// The entry is not exactly the record and the package length it states.
    EntryLength,
    /// The package is malformed or damaged.
    Package(PackageError),
    /// The package is not the one the installer recorded.
    HashMismatch,
    /// The manifest names another app.
    ManifestName,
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
            Self::EntryLength => "entry-length",
            Self::Package(PackageError::HashMismatch) => "package-hash",
            Self::Package(PackageError::Truncated) => "package-truncated",
            Self::Package(_) => "package",
            Self::HashMismatch => "not-installed-package",
            Self::ManifestName => "manifest-name",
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

/// Checks the apps-directory entry `entry` for the app `name`. `in_use(program, name)` says
/// whether a running program holds `program` under another name, or `name` under another
/// number. See the module comment for the order of the checks.
pub(crate) fn check_entry<'a>(
    entry: &'a [u8],
    name: &[u8],
    in_use: impl FnOnce(u16, &[u8]) -> bool,
) -> Result<PackagePlan<'a>, PackageRefusal> {
    let record = InstallRecord::decode(entry).map_err(PackageRefusal::Record)?;
    if record.name() != name {
        return Err(PackageRefusal::RecordName);
    }
    if entry.len() != record.entry_len() {
        return Err(PackageRefusal::EntryLength);
    }
    let package =
        Package::parse(&entry[INSTALL_RECORD_BYTES..]).map_err(PackageRefusal::Package)?;
    if package.sha256() != record.package_hash {
        return Err(PackageRefusal::HashMismatch);
    }
    if package.name().as_bytes() != name {
        return Err(PackageRefusal::ManifestName);
    }
    let mut manifest_grants = 0u64;
    let mut not_allowed = 0u64;
    let mut unsupported = 0u64;
    let mut grants = SpawnGrants::empty();
    for grant in package.grants() {
        let bit = 1u64 << grant.id();
        manifest_grants |= bit;
        if !record.allows(grant.id()) {
            not_allowed |= bit;
        }
        match spawn_grant(grant) {
            Some(spawn) => grants = grants.union(spawn),
            None => unsupported |= bit,
        }
    }
    if not_allowed != 0 {
        return Err(PackageRefusal::GrantNotAllowed {
            missing: not_allowed,
            program: record.program,
        });
    }
    if unsupported != 0 {
        return Err(PackageRefusal::GrantUnsupported(unsupported));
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
pub(crate) use kernel::{forget_load_of, load_entry, release_entry, Loaded};

/// The live side: reading an app's entry from the apps directory through the storage service,
/// on the syscall 30 caller's thread.
///
/// One load runs at a time, system wide, into one buffer of `APP_ENTRY_MAX_BYTES`. Each read is
/// one object request of at most `OBJECT_MAX_PAYLOAD_BYTES`; while it is pending the caller
/// blocks and its syscall restarts when the request completes, so the load is a small state
/// machine that the restarted syscall picks up where it stopped. The caller's teardown drops
/// its load ([`forget_load_of`]) and the object queue reclaims its request.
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
    use clean_slate_native_abi::apps::{valid_app_name, APPS_DIRECTORY_ID, APP_ENTRY_MAX_BYTES};
    use clean_slate_native_abi::directory::{
        entry_object_id, DirectoryTable, DIRECTORY_TABLE_BYTES,
    };
    use clean_slate_native_abi::object::{OBJECT_MAX_PAYLOAD_BYTES, OBJECT_STATUS_PENDING};
    use clean_slate_native_abi::spawn::{PROGRAM_NAME_MAX, SYSCALL_NR_SPAWN};
    use clean_slate_native_abi::status::STATUS_EAGAIN;

    const _: () = assert!(DIRECTORY_TABLE_BYTES <= OBJECT_MAX_PAYLOAD_BYTES);

    /// How a load ended.
    pub(crate) enum Loaded {
        /// The whole entry, in the loader's buffer until [`release_entry`].
        Entry(&'static [u8]),
        /// No app by that name is installed, or there is no store to read.
        NotInstalled,
        /// Another load is running, or the object queue is full.
        Busy,
        /// The directory names the entry but it cannot be read whole: oversized, empty,
        /// shorter than the table says, or a store error.
        Unreadable(&'static str),
    }

    #[derive(Clone, Copy)]
    enum Phase {
        Table,
        Entry { object: u64, len: usize },
    }

    struct Loader {
        /// The caller the load is for; 0 when idle.
        owner: u64,
        name: [u8; PROGRAM_NAME_MAX],
        name_len: usize,
        phase: Phase,
        /// The outstanding read, 0 for none.
        request: u64,
        /// Bytes of the entry read so far.
        read: usize,
    }

    const IDLE: Loader = Loader {
        owner: 0,
        name: [0; PROGRAM_NAME_MAX],
        name_len: 0,
        phase: Phase::Table,
        request: 0,
        read: 0,
    };

    static LOADER: GlobalCell<Loader> = GlobalCell::new(IDLE);
    static ENTRY: GlobalCell<[u8; APP_ENTRY_MAX_BYTES]> = GlobalCell::new([0; APP_ENTRY_MAX_BYTES]);

    enum Next {
        Done(Loaded),
        Submit {
            object: u64,
            offset: u64,
            len: usize,
        },
        Poll(u64),
    }

    fn with_loader<R>(f: impl FnOnce(&mut Loader) -> R) -> R {
        without_interrupts(|| f(unsafe { &mut *LOADER.get() }))
    }

    impl Loader {
        fn next(&mut self, caller: u64, name: &[u8]) -> Next {
            if self.owner == 0 {
                if !object_service_available() {
                    return Next::Done(Loaded::NotInstalled);
                }
                *self = IDLE;
                self.owner = caller;
                self.name[..name.len()].copy_from_slice(name);
                self.name_len = name.len();
            } else if self.owner != caller || &self.name[..self.name_len] != name {
                return Next::Done(Loaded::Busy);
            }
            if self.request != 0 {
                return Next::Poll(self.request);
            }
            match self.phase {
                Phase::Table => Next::Submit {
                    object: APPS_DIRECTORY_ID,
                    offset: 0,
                    len: DIRECTORY_TABLE_BYTES,
                },
                Phase::Entry { object, len } => Next::Submit {
                    object,
                    offset: self.read as u64,
                    len: (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES),
                },
            }
        }

        /// The outstanding read returned `bytes`; `Some` when the load is over.
        fn took(&mut self, bytes: &[u8]) -> Option<Loaded> {
            self.request = 0;
            match self.phase {
                Phase::Table => {
                    let Ok(table) = DirectoryTable::decode(bytes) else {
                        return Some(Loaded::Unreadable("apps table"));
                    };
                    let Some(slot) = table.find(&self.name[..self.name_len]) else {
                        return Some(Loaded::NotInstalled);
                    };
                    let len = table.entry(slot).map_or(0, |entry| entry.len as usize);
                    if len == 0 {
                        return Some(Loaded::Unreadable("empty entry"));
                    }
                    if len > APP_ENTRY_MAX_BYTES {
                        return Some(Loaded::Unreadable("oversized entry"));
                    }
                    self.phase = Phase::Entry {
                        object: entry_object_id(APPS_DIRECTORY_ID, slot),
                        len,
                    };
                    None
                }
                Phase::Entry { len, .. } => {
                    let expected = (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES);
                    if bytes.len() != expected {
                        return Some(Loaded::Unreadable("short entry"));
                    }
                    let buffer: &'static mut [u8; APP_ENTRY_MAX_BYTES] =
                        unsafe { &mut *ENTRY.get() };
                    buffer[self.read..self.read + expected].copy_from_slice(bytes);
                    self.read += expected;
                    (self.read == len).then(|| Loaded::Entry(&buffer[..len]))
                }
            }
        }

        /// The outstanding read completed with a store status.
        fn failed(&mut self) -> Loaded {
            self.request = 0;
            match self.phase {
                // No table: nothing was ever installed.
                Phase::Table => Loaded::NotInstalled,
                Phase::Entry { .. } => Loaded::Unreadable("entry read failed"),
            }
        }
    }

    /// Reads the apps-directory entry of `name` for `caller`. Blocks (the syscall restarts)
    /// while a read is pending. Only a [`Loaded::Entry`] keeps the loader; the caller gives it
    /// back with [`release_entry`] once it is done with the bytes.
    pub(crate) fn load_entry(frame: &mut SyscallContext, caller: u64, name: &[u8]) -> Loaded {
        if !valid_app_name(name) {
            return Loaded::NotInstalled;
        }
        loop {
            let step = with_loader(|loader| loader.next(caller, name));
            let done = match step {
                Next::Done(loaded) => return loaded,
                Next::Submit {
                    object,
                    offset,
                    len,
                } => match apps_read_submit(HolderId(caller), object, offset, len) {
                    Ok(request) => {
                        with_loader(|loader| loader.request = request);
                        None
                    }
                    Err(_) => Some(Loaded::Busy),
                },
                Next::Poll(request) => {
                    let mut chunk = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
                    match apps_read_poll(HolderId(caller), request, &mut chunk) {
                        Ok(OBJECT_STATUS_PENDING) => {
                            block_until_read(frame, request);
                            None
                        }
                        Ok(read) => match usize::try_from(read).ok().and_then(|n| chunk.get(..n)) {
                            Some(bytes) => with_loader(|loader| loader.took(bytes)),
                            None => Some(Loaded::Unreadable("oversized read")),
                        },
                        Err(SyscallQueueError::CompletionStatus(_)) => {
                            Some(with_loader(Loader::failed))
                        }
                        Err(_) => Some(Loaded::Busy),
                    }
                }
            };
            if let Some(loaded) = done {
                if !matches!(loaded, Loaded::Entry(_)) {
                    with_loader(|loader| *loader = IDLE);
                }
                return loaded;
            }
        }
    }

    /// Blocks the caller until `request` completes; the woken syscall starts again from the
    /// top and finds its load here.
    fn block_until_read(frame: &mut SyscallContext, request: u64) {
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

    /// Gives back the loader [`load_entry`] kept for `caller`'s entry.
    pub(crate) fn release_entry(caller: u64) {
        with_loader(|loader| {
            if loader.owner == caller {
                *loader = IDLE;
            }
        });
    }

    /// `pid` is being torn down: a load it was waiting for is dropped, and the object queue
    /// reclaims its request.
    pub(crate) fn forget_load_of(pid: u64) {
        release_entry(pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    use clean_slate_native_abi::spawn::PROGRAM_BUILTIN_MAX;
    use clean_slate_package::{
        encode, LoadSpec, ManifestSpec, Segment, Version, HASH_OFFSET, HEADER_SIZE, SEGMENT_R,
        SEGMENT_W, SEGMENT_X,
    };

    const PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 3;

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

    fn entry_for(name: &str, allowed: u64, package: &[u8]) -> Vec<u8> {
        let hash: [u8; 32] = package[HASH_OFFSET..HEADER_SIZE].try_into().unwrap();
        let record = InstallRecord::new(
            name.as_bytes(),
            PROGRAM,
            allowed,
            package.len() as u32,
            hash,
        )
        .unwrap();
        let mut entry = record.encode().to_vec();
        entry.extend_from_slice(package);
        entry
    }

    fn bits(grants: &[GrantId]) -> u64 {
        grants.iter().fold(0, |bits, grant| bits | 1 << grant.id())
    }

    fn good() -> Vec<u8> {
        let package = package(
            "hellopkg",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x2000,
        );
        entry_for("hellopkg", bits(&[GrantId::Console]), &package)
    }

    fn free(_: u16, _: &[u8]) -> bool {
        false
    }

    #[test]
    fn a_good_entry_gives_its_manifest_grants_and_image() {
        let entry = good();
        let plan = check_entry(&entry, b"hellopkg", free).unwrap();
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
        // The apps directory is a fixed id the kernel reads, never a folder handle.
        assert!(!clean_slate_native_abi::directory::is_folder_directory(
            APPS_DIRECTORY_ID
        ));
    }

    #[test]
    fn a_grant_the_installer_did_not_allow_refuses_the_launch() {
        let asked = [GrantId::Console, GrantId::NetworkClient];
        let package = package("netpkg", &asked, false, PROGRAM_LOAD_BASE, 0x1000);
        let entry = entry_for("netpkg", bits(&[GrantId::Console]), &package);
        assert_eq!(
            check_entry(&entry, b"netpkg", free),
            Err(PackageRefusal::GrantNotAllowed {
                missing: bits(&[GrantId::NetworkClient]),
                program: PROGRAM
            })
        );
        // Allowing more than the manifest asks gives only what it asks.
        let entry = entry_for("netpkg", bits(&GrantId::ALL), &package);
        let plan = check_entry(&entry, b"netpkg", free).unwrap();
        assert_eq!(
            plan.grants,
            SpawnGrants::CONSOLE.union(SpawnGrants::NETWORK_CLIENT)
        );
    }

    #[test]
    fn grants_a_program_cannot_hold_are_refused_even_when_allowed() {
        for grant in [
            GrantId::NetworkStats,
            GrantId::GraphicsAppRole,
            GrantId::HomeDirectory,
            GrantId::DocumentsDirectory,
            GrantId::SystemObserver,
            GrantId::LedgerReader,
        ] {
            let package = package("p", &[grant], false, PROGRAM_LOAD_BASE, 0x1000);
            let entry = entry_for("p", bits(&GrantId::ALL), &package);
            assert_eq!(
                check_entry(&entry, b"p", free),
                Err(PackageRefusal::GrantUnsupported(bits(&[grant])))
            );
        }
        let both = [GrantId::ConsoleClient, GrantId::ConsoleSession];
        let package = package("p", &both, false, PROGRAM_LOAD_BASE, 0x1000);
        let entry = entry_for("p", bits(&GrantId::ALL), &package);
        assert_eq!(
            check_entry(&entry, b"p", free),
            Err(PackageRefusal::ConsoleClientAndSession)
        );
    }

    #[test]
    fn only_console_programs_that_fit_below_the_launch_page_start() {
        let console = bits(&[GrantId::Console]);
        let windowed = package("w", &[GrantId::Console], true, PROGRAM_LOAD_BASE, 0x1000);
        assert_eq!(
            check_entry(&entry_for("w", console, &windowed), b"w", free),
            Err(PackageRefusal::Window)
        );
        let elsewhere = package("w", &[GrantId::Console], false, 0x40_0000, 0x1000);
        assert_eq!(
            check_entry(&entry_for("w", console, &elsewhere), b"w", free),
            Err(PackageRefusal::LoadBase)
        );
        // The second segment starts at 0x1000; its zero fill may reach the launch page and
        // no further.
        let fits = (PROGRAM_IMAGE_SPAN - 0x1000) as u32;
        let at_limit = package("w", &[GrantId::Console], false, PROGRAM_LOAD_BASE, fits);
        assert!(check_entry(&entry_for("w", console, &at_limit), b"w", free).is_ok());
        let over = package("w", &[GrantId::Console], false, PROGRAM_LOAD_BASE, fits + 1);
        assert_eq!(
            check_entry(&entry_for("w", console, &over), b"w", free),
            Err(PackageRefusal::ImageSpan)
        );
    }

    #[test]
    fn the_record_and_the_manifest_must_name_the_app_asked_for() {
        let entry = good();
        assert_eq!(
            check_entry(&entry, b"other", free),
            Err(PackageRefusal::RecordName)
        );
        // A record for `other` around a package that calls itself `hellopkg`.
        let package = package(
            "hellopkg",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x1000,
        );
        let entry = entry_for("other", bits(&[GrantId::Console]), &package);
        assert_eq!(
            check_entry(&entry, b"other", free),
            Err(PackageRefusal::ManifestName)
        );
    }

    #[test]
    fn a_program_number_in_use_under_another_name_is_refused() {
        let entry = good();
        let mut seen = None;
        assert_eq!(
            check_entry(&entry, b"hellopkg", |program, name| {
                seen = Some((program, name.to_vec()));
                true
            }),
            Err(PackageRefusal::ProgramNumberInUse)
        );
        assert_eq!(seen, Some((PROGRAM, b"hellopkg".to_vec())));
    }

    #[test]
    fn a_package_that_is_not_the_installed_one_is_refused() {
        let installed = good();
        // A valid package with different code under the same record.
        let other = package(
            "hellopkg",
            &[GrantId::Console],
            false,
            PROGRAM_LOAD_BASE,
            0x3000,
        );
        assert_eq!(other.len(), installed.len() - INSTALL_RECORD_BYTES);
        let mut entry = installed[..INSTALL_RECORD_BYTES].to_vec();
        entry.extend_from_slice(&other);
        assert_eq!(
            check_entry(&entry, b"hellopkg", free),
            Err(PackageRefusal::HashMismatch)
        );
    }

    /// The plan with what a record mutation may change (its number and allowance) cleared.
    fn what_runs(plan: &PackagePlan<'_>) -> (Vec<u8>, Vec<PlannedSegment>, SpawnGrants, u64) {
        (
            plan.image.to_vec(),
            plan.segments().to_vec(),
            plan.grants,
            plan.entry_offset,
        )
    }

    /// Fault injection over the classes the checker covers: every truncation, every single-bit
    /// flip of the record and the package (the package hash catches a flip in the package; a
    /// flip in the record is caught by its own checks or by the recorded hash), every flip
    /// again with the package's own hash recomputed (so the structural checks behind the hash
    /// are what refuses it), and growth past the stated length. None panics; none starts
    /// different code or with other grants.
    #[test]
    fn every_truncation_and_bit_flip_is_refused_or_changes_nothing_that_runs() {
        let entry = good();
        let expected = what_runs(&check_entry(&entry, b"hellopkg", free).unwrap());
        for len in 0..entry.len() {
            assert!(
                check_entry(&entry[..len], b"hellopkg", free).is_err(),
                "truncated to {len}"
            );
        }
        let mut longer = entry.clone();
        longer.push(0);
        assert_eq!(
            check_entry(&longer, b"hellopkg", free),
            Err(PackageRefusal::EntryLength)
        );
        let reseal = |bytes: &mut [u8]| {
            let package = &mut bytes[INSTALL_RECORD_BYTES..];
            if package.len() < HEADER_SIZE {
                return;
            }
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(&package[..HASH_OFFSET]);
            hasher.update(&package[HEADER_SIZE..]);
            let hash: [u8; 32] = hasher.finalize().into();
            package[HASH_OFFSET..HEADER_SIZE].copy_from_slice(&hash);
        };
        for at in 0..entry.len() {
            for bit in 0..8 {
                for resealed in [false, true] {
                    let mut bytes = entry.clone();
                    bytes[at] ^= 1 << bit;
                    if resealed {
                        reseal(&mut bytes);
                        if bytes == entry {
                            // The flip was in the package's own hash, which resealing rewrote.
                            continue;
                        }
                    }
                    match check_entry(&bytes, b"hellopkg", free) {
                        Err(_) => {}
                        Ok(plan) => {
                            // Only the record's program number and allowance may differ.
                            assert!(at < INSTALL_RECORD_BYTES, "byte {at} bit {bit} accepted");
                            assert!(
                                (12..14).contains(&at) || (16..24).contains(&at),
                                "record byte {at} bit {bit} accepted"
                            );
                            assert_eq!(what_runs(&plan), expected);
                        }
                    }
                }
            }
        }
    }
}
