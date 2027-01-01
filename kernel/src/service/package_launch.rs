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
//! 10. it asks for at most [`INSTALLED_HEAP_PAGES_MAX`] heap pages and
//!     [`INSTALLED_STACK_PAGES_MAX`] stack pages, and (#563) for a version 2 record at most
//!     the heap and stack pages the record approved ([`PackageRefusal::MemoryNotApproved`],
//!     audited); a version 1 record approved no figure and is held to those caps alone;
//! 11. no running program has its number under another name, or its name under another number.
//!
//! Only then does the kernel map the image ([`PackagePlan`]). The image's memory budget is the
//! manifest's heap pages, which the package format bounds by the native memory limit, and the
//! kernel applies it as it does a program-table row's.

use clean_slate_native_abi::apps::{
    app_of_record_file, package_file_name, record_file_name, reserved_app_name, same_app_name,
    valid_app_name, AppFileName, InstallRecord, RecordError, APPROVED_HEAP_PAGES_MAX,
    APPROVED_STACK_PAGES_MAX, APPS_MAX_INSTALLED, APPS_MAX_OBJECTS, INSTALLABLE_GRANTS,
    INSTALL_RECORD_BYTES,
};
use clean_slate_native_abi::object::{
    FolderEntryKind, FolderRecord, FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES,
    OBJECT_MAX_PAYLOAD_BYTES, OBJECT_STATUS_NOT_FOUND,
};
use clean_slate_native_abi::spawn::{
    package_refusal, SpawnGrants, PROGRAM_LAUNCH_PAGE_ADDRESS, PROGRAM_NAME_MAX,
};
use clean_slate_package::{GrantId, Package, PackageError, MAX_SEGMENTS};
use clean_slate_service_fixtures::native_programs::NATIVE_PROGRAMS;

/// Where a program's image is linked and mapped (`SERVICE_USER_CODE_ADDRESS`,
/// `programs/userspace.ld`).
pub(crate) const PROGRAM_LOAD_BASE: u64 = 0x0000_4000_0000_0000;
/// Most bytes a program's image spans from its load base, zero fill included: up to its launch
/// page, as for a program-table image.
pub(crate) const PROGRAM_IMAGE_SPAN: u64 = PROGRAM_LAUNCH_PAGE_ADDRESS - PROGRAM_LOAD_BASE;
/// Most heap pages (native memory budget) an installed app may ask for: 1 MiB
/// (`APPROVED_HEAP_PAGES_MAX`). The program table's programs have none; the package format
/// alone would allow 64 MiB, and six running children could then hold 384 MiB. A package
/// asking for more is refused, not clamped.
pub(crate) const INSTALLED_HEAP_PAGES_MAX: u64 = APPROVED_HEAP_PAGES_MAX as u64;
/// Most user stack pages an installed app may ask for: 64 KiB (`APPROVED_STACK_PAGES_MAX`),
/// twice the program table's largest (`hostile`, 8 pages).
pub(crate) const INSTALLED_STACK_PAGES_MAX: u64 = APPROVED_STACK_PAGES_MAX as u64;
const _: () = assert!(INSTALLED_HEAP_PAGES_MAX == 256 && INSTALLED_STACK_PAGES_MAX == 16);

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
    /// More heap pages than [`INSTALLED_HEAP_PAGES_MAX`].
    HeapTooLarge,
    /// More stack pages than [`INSTALLED_STACK_PAGES_MAX`].
    StackTooLarge,
    /// More heap or stack pages than the install record approved (#563).
    MemoryNotApproved,
    /// A running program has this number under another name, or this name under another
    /// number.
    ProgramNumberInUse,
}

impl PackageRefusal {
    /// The audit record's `count` for this refusal (`clean_slate_native_abi::spawn::
    /// package_refusal`), or for [`Self::GrantNotAllowed`] the missing grant bits.
    pub(crate) const fn audit_count(self) -> u64 {
        match self {
            Self::GrantNotAllowed { missing, .. } => missing,
            Self::Record(_) => package_refusal::RECORD,
            Self::RecordName => package_refusal::RECORD_NAME,
            Self::NameClash => package_refusal::NAME_CLASH,
            Self::ProgramShared => package_refusal::PROGRAM_SHARED,
            Self::PackageLength => package_refusal::PACKAGE_LENGTH,
            Self::Package(_) => package_refusal::PACKAGE,
            Self::HashMismatch => package_refusal::HASH_MISMATCH,
            Self::ManifestName => package_refusal::MANIFEST_NAME,
            Self::RequestedMismatch => package_refusal::REQUESTED_MISMATCH,
            Self::GrantUnsupported(_) => package_refusal::GRANT_UNSUPPORTED,
            Self::ConsoleClientAndSession => package_refusal::CONSOLE_CLIENT_AND_SESSION,
            Self::Window => package_refusal::WINDOW,
            Self::LoadBase => package_refusal::LOAD_BASE,
            Self::ImageSpan => package_refusal::IMAGE_SPAN,
            Self::HeapTooLarge => package_refusal::HEAP,
            Self::StackTooLarge => package_refusal::STACK,
            Self::MemoryNotApproved => package_refusal::MEMORY_NOT_APPROVED,
            Self::ProgramNumberInUse => package_refusal::PROGRAM_IN_USE,
        }
    }

    /// Short name for the kernel log.
    #[cfg(clean_slate_native_spawn)]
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
            Self::HeapTooLarge => "heap-too-large",
            Self::StackTooLarge => "stack-too-large",
            Self::MemoryNotApproved => "memory-not-approved",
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
    //
    // What this rests on (review L5): `others` is what the storage service's paged listing
    // and reads gave the loader. A record that reads short counts as absent; one the service
    // could not read has already refused the start ([`LoadOutcome::OtherUnreadable`]). Only
    // the installer grant's holder (the native shell) and the storage service can write the
    // apps folder, and both are trusted; a running program's number is held apart by
    // `in_use` below whatever the folder says.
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
    if u64::from(package.heap_pages()) > INSTALLED_HEAP_PAGES_MAX {
        return Err(PackageRefusal::HeapTooLarge);
    }
    if u64::from(package.stack_pages()) > INSTALLED_STACK_PAGES_MAX {
        return Err(PackageRefusal::StackTooLarge);
    }
    // #563: a version 2 record states what the person installing approved; a version 1
    // record approved no figure and is held to the caps above alone.
    if let Some(approved) = record.memory {
        if package.heap_pages() > u32::from(approved.heap_pages)
            || package.stack_pages() > u32::from(approved.stack_pages)
        {
            return Err(PackageRefusal::MemoryNotApproved);
        }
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

/// Longest a whole load may take (#446): every lookup, listing page and read of one start.
/// A storage service that stalls, or answers slowly enough to pass it, ends the start with
/// `STATUS_ETIMEDOUT` and frees the loader for the next caller.
pub(crate) const LOAD_TIMEOUT_NS: u64 = 10_000_000_000;
/// Most listing pages a load reads: as many as the apps folder's object limit fills, and one
/// more for the short page that ends the listing. A service that answers more is refused.
pub(crate) const LIST_PAGES_MAX: usize = APPS_MAX_OBJECTS.div_ceil(FOLDER_LIST_RECORDS) + 1;

/// Most callers waiting for the loader at once (#563). One more gets `STATUS_EAGAIN` at once.
pub(crate) const LOADER_QUEUE_MAX: usize = 8;
/// Most places one manifest row's processes (an instance and the programs it started) hold in
/// the line at once: half of it, so one row's spawner and its children never fill it.
pub(crate) const LOADER_ROW_MAX: usize = LOADER_QUEUE_MAX / 2;
/// Longest a caller waits for the loader (#563): its turn comes after at most
/// `LOADER_QUEUE_MAX - 1` callers ahead of it and the load in progress, each bounded by
/// [`LOAD_TIMEOUT_NS`] (80 s), and one more load's time is slack for the starts and checks
/// between loads. The wait covers reaching the loader only: the caller's own load then has a
/// deadline of its own. A place's deadline is also at least `2 * LOADER_STALE_NS` after the one
/// before it ([`LoaderQueue::turn`]), so the last of eight waits at most 106 s. Past it the
/// start ends with `STATUS_ETIMEDOUT`.
pub(crate) const LOADER_WAIT_NS: u64 = LOAD_TIMEOUT_NS * (LOADER_QUEUE_MAX as u64 + 1);
/// How long past its deadline a place may stay before any caller's turn takes it away (#563
/// review M2): a waiter blocks until its deadline and then asks again itself, so a place still
/// there this long after it is one nobody will come back for.
pub(crate) const LOADER_STALE_NS: u64 = LOAD_TIMEOUT_NS / 10;

/// What a caller asking for the loader does ([`LoaderQueue::turn`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// The loader is the caller's: begin its load now.
    Begin,
    /// Wait in line until the loader is freed or `deadline_ns`, then ask again. The deadline
    /// is the caller's own, or sooner, when the place ahead of it would turn stale first
    /// ([`LoaderQueue::turn`]).
    Wait { deadline_ns: u64 },
    /// The line, or the caller's row's share of it, is full: `STATUS_EAGAIN`.
    Full,
    /// The caller waited [`LOADER_WAIT_NS`] without its turn: `STATUS_ETIMEDOUT`.
    TimedOut,
}

/// A [`LoaderQueue::turn`]: what the caller does, and whether places were given up, so the
/// line must be woken to ask again (when the loader is free).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) turn: Turn,
    pub(crate) wake_line: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiter {
    caller: u64,
    /// The manifest row the caller counts as ([`LOADER_ROW_MAX`]).
    row: u64,
    deadline_ns: u64,
}

const NO_WAITER: Waiter = Waiter {
    caller: 0,
    row: 0,
    deadline_ns: 0,
};

/// The callers waiting for the one loader (#563), in arrival order. There is still one load
/// at a time and one set of buffers; a caller that finds the loader busy, or another caller
/// ahead of it in line, waits instead of failing, and the loader goes to the first in line
/// once it is free. So a caller that starts installed apps in a loop asks again behind
/// everyone who arrived during its load: another caller's start begins after at most as many
/// loads as there were callers ahead of it when it arrived, and one more (the load in
/// progress). It holds no memory of its own and does no I/O, so it is host-tested.
///
/// One place per caller; at most [`LOADER_ROW_MAX`] per manifest row. Every place ends: the
/// caller's turn ([`Turn::Begin`]), its own deadline ([`Turn::TimedOut`]), [`Self::leave`]
/// (each START that returns without blocking, and teardown), or, for one nobody came back for,
/// [`LOADER_STALE_NS`] past its deadline at anyone's turn. A turn that gives up places says so
/// ([`Answer::wake_line`]), so whoever is next is woken rather than left to its deadline.
///
/// A waiter also wakes on its own when the first place would turn stale (#561 review N2), so a
/// place nobody comes back for never holds up the line until someone else asks. Each place's
/// own deadline is at least `2 * LOADER_STALE_NS` after the one before it, so the waiter
/// behind a stale place reaches that moment before its own deadline.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoaderQueue {
    waiting: [Waiter; LOADER_QUEUE_MAX],
    len: usize,
}

impl LoaderQueue {
    pub(crate) const fn new() -> Self {
        Self {
            waiting: [NO_WAITER; LOADER_QUEUE_MAX],
            len: 0,
        }
    }

    fn position(&self, caller: u64) -> Option<usize> {
        self.waiting[..self.len]
            .iter()
            .position(|waiter| waiter.caller == caller)
    }

    fn remove(&mut self, index: usize) {
        self.waiting.copy_within(index + 1..self.len, index);
        self.len -= 1;
        self.waiting[self.len] = NO_WAITER;
    }

    /// Takes away the places of callers other than `caller` that stayed [`LOADER_STALE_NS`]
    /// past their deadline; whether any went.
    fn purge_stale(&mut self, caller: u64, now_ns: u64) -> bool {
        let mut purged = false;
        let mut index = 0;
        while index < self.len {
            let waiter = self.waiting[index];
            if waiter.caller != caller
                && now_ns >= waiter.deadline_ns.saturating_add(LOADER_STALE_NS)
            {
                self.remove(index);
                purged = true;
            } else {
                index += 1;
            }
        }
        purged
    }

    /// When the waiter at `index` blocks until: its own deadline, or, behind the first place,
    /// the moment that place turns stale, whichever comes first.
    fn block_deadline(&self, index: usize) -> u64 {
        let own = self.waiting[index].deadline_ns;
        if index == 0 {
            return own;
        }
        own.min(self.waiting[0].deadline_ns.saturating_add(LOADER_STALE_NS))
    }

    /// `caller`, of manifest row `row`, asks for the loader at `now_ns`, with a load in
    /// progress (`busy`) or not.
    pub(crate) fn turn(&mut self, caller: u64, row: u64, now_ns: u64, busy: bool) -> Answer {
        let mut wake_line = self.purge_stale(caller, now_ns);
        let position = self.position(caller);
        let turn = match position {
            Some(index) if now_ns >= self.waiting[index].deadline_ns => {
                self.remove(index);
                wake_line = true;
                Turn::TimedOut
            }
            Some(0) if !busy => {
                self.remove(0);
                Turn::Begin
            }
            None if !busy && self.len == 0 => Turn::Begin,
            Some(index) => Turn::Wait {
                deadline_ns: self.block_deadline(index),
            },
            None if self.len == LOADER_QUEUE_MAX
                || self.waiting[..self.len]
                    .iter()
                    .filter(|waiter| waiter.row == row)
                    .count()
                    >= LOADER_ROW_MAX =>
            {
                Turn::Full
            }
            None => {
                // After the last place's, with room to find it stale before its own.
                let after_last = match self.len {
                    0 => 0,
                    len => self.waiting[len - 1]
                        .deadline_ns
                        .saturating_add(2 * LOADER_STALE_NS),
                };
                let deadline_ns = now_ns.saturating_add(LOADER_WAIT_NS).max(after_last);
                self.waiting[self.len] = Waiter {
                    caller,
                    row,
                    deadline_ns,
                };
                self.len += 1;
                Turn::Wait {
                    deadline_ns: self.block_deadline(self.len - 1),
                }
            }
        };
        Answer { turn, wake_line }
    }

    /// `caller` no longer waits; `true` when it held a place.
    pub(crate) fn leave(&mut self, caller: u64) -> bool {
        match self.position(caller) {
            Some(index) => {
                self.remove(index);
                true
            }
            None => false,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether `caller` holds a place.
    pub(crate) fn holds(&self, caller: u64) -> bool {
        self.position(caller).is_some()
    }

    /// The caller first in line, if any.
    pub(crate) fn first(&self) -> Option<u64> {
        (self.len > 0).then(|| self.waiting[0].caller)
    }

    /// #578: `caller`'s place ends by `deadline_ns` at the latest; its deadline now, if it holds
    /// one. A place only ever ends sooner, so the places behind it stay as far apart as
    /// [`Self::turn`] put them.
    #[cfg(clean_slate_native_spawn)]
    pub(crate) fn end_place_by(&mut self, caller: u64, deadline_ns: u64) -> Option<u64> {
        let index = self.position(caller)?;
        let waiter = &mut self.waiting[index];
        waiter.deadline_ns = waiter.deadline_ns.min(deadline_ns);
        Some(waiter.deadline_ns)
    }

    /// The deadline of `caller`'s place, if it holds one (#578: a queued start keeps it, so a
    /// place taken away as stale is not given a new one).
    pub(crate) fn deadline_of(&self, caller: u64) -> Option<u64> {
        self.position(caller)
            .map(|index| self.waiting[index].deadline_ns)
    }
}

/// One request the loader asks the storage service, in the apps folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadRequest {
    /// `LOOKUP` of a file name in the folder.
    Lookup(AppFileName),
    /// `LIST` of the folder from its `start`th child.
    List { start: u64 },
    /// `READ_AT` of `len` bytes at `offset` of store file `object`.
    Read {
        object: u64,
        offset: u64,
        len: usize,
    },
}

/// How a load ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadOutcome {
    /// The record, `other_count` other records and `package_len` package bytes are in the
    /// buffers.
    Installed {
        package_len: usize,
        other_count: usize,
    },
    /// No record of that name: not installed, whatever else the folder holds.
    NotInstalled,
    /// The storage service answered the record's lookup with this object status, which is not
    /// "not found": whether the app is installed is not known.
    StorageFailed(u64),
    /// The record is there but a file cannot be read whole.
    Unreadable(&'static str),
    /// The `index`th other install record cannot be read, so the name and number checks
    /// cannot be made. [`other_app_name`] says whose it is.
    OtherUnreadable { index: usize },
    /// The load passed [`LOAD_TIMEOUT_NS`].
    TimedOut,
    /// The storage service went away during the load.
    ServiceGone,
    /// The object queue had no room for a request, or lost one. Only the kernel's driver of
    /// the load sees the queue.
    #[cfg(clean_slate_native_spawn)]
    QueueFull,
}

/// What the loader needs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadStep {
    Submit(LoadRequest),
    /// Poll the outstanding request.
    Poll(u64),
    Done(LoadOutcome),
}

/// Where a load puts what it reads: kernel memory, so the bytes checked are the bytes mapped.
pub(crate) struct LoadBuffers<'a> {
    pub(crate) record: &'a mut [u8; INSTALL_RECORD_BYTES],
    pub(crate) others: &'a mut [[u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED],
    /// At least the package; its length is the largest package the load takes. The package is
    /// read last: until then the buffer holds the other records' app names
    /// ([`other_app_name`]).
    pub(crate) package: &'a mut [u8],
}

/// The app whose record is the `index`th other one of the load that filled `package`
/// ([`LoadBuffers::package`]), for the kernel log; `"?"` when there is none. Only for a load
/// that ended before it read its package.
pub(crate) fn other_app_name(package: &[u8], index: usize) -> &str {
    package
        .chunks_exact(PROGRAM_NAME_MAX)
        .nth(index)
        .and_then(|slot| slot.split(|byte| *byte == 0).next())
        .filter(|name| valid_app_name(name))
        .and_then(|name| core::str::from_utf8(name).ok())
        .unwrap_or("?")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    FindRecord,
    ReadRecord { object: u64 },
    List { start: u64 },
    ReadOther { index: usize },
    FindPackage,
    ReadPackage { object: u64, len: usize },
}

/// One start's reading of an app's files, as a state machine the kernel drives across syscall
/// restarts (`native_spawn`): it says what to ask the storage service next, takes each answer,
/// and ends with a [`LoadOutcome`]. It holds no memory of its own and does no I/O, so every
/// path through it is host-tested. Each step first checks the deadline and that the storage
/// service is live.
///
/// It looks up and reads `NAME.app`, lists the folder (at most [`LIST_PAGES_MAX`] pages) and
/// reads every other `.app` file it holds (at most `APPS_MAX_INSTALLED`), then looks up and
/// reads `NAME.csapp`, one request of at most `OBJECT_MAX_PAYLOAD_BYTES` at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Load {
    name: [u8; PROGRAM_NAME_MAX],
    name_len: usize,
    phase: Phase,
    /// The outstanding request, 0 for none.
    request: u64,
    /// Package bytes read so far.
    read: usize,
    others: [u64; APPS_MAX_INSTALLED],
    other_count: usize,
    pages: usize,
    deadline_ns: u64,
}

/// The deadline of a load begun at `now_ns` ([`LOAD_TIMEOUT_NS`] later), or `None` with no
/// calibrated clock: then no load may begin, since nothing would bound it (review L-a).
pub(crate) fn load_deadline(now_ns: Option<u64>) -> Option<u64> {
    now_ns.map(|now| now.saturating_add(LOAD_TIMEOUT_NS))
}

impl Load {
    /// A load of app `name`, which must end by `deadline_ns` ([`load_deadline`]); `None` when
    /// `name` cannot be installed.
    pub(crate) fn new(name: &[u8], deadline_ns: u64) -> Option<Self> {
        record_file_name(name)?;
        let mut stored = [0; PROGRAM_NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Some(Self {
            name: stored,
            name_len: name.len(),
            phase: Phase::FindRecord,
            request: 0,
            read: 0,
            others: [0; APPS_MAX_INSTALLED],
            other_count: 0,
            pages: 0,
            deadline_ns,
        })
    }

    pub(crate) fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    pub(crate) fn deadline_ns(&self) -> u64 {
        self.deadline_ns
    }

    /// The request in flight, which whoever ends the load must withdraw.
    pub(crate) fn outstanding(&self) -> Option<u64> {
        (self.request != 0).then_some(self.request)
    }

    /// What to do next at `now_ns`, with the storage service live or not.
    pub(crate) fn step(&self, now_ns: u64, service_live: bool) -> LoadStep {
        if now_ns >= self.deadline_ns {
            return LoadStep::Done(LoadOutcome::TimedOut);
        }
        if !service_live {
            return LoadStep::Done(LoadOutcome::ServiceGone);
        }
        if self.request != 0 {
            return LoadStep::Poll(self.request);
        }
        let file = match self.phase {
            Phase::FindRecord => record_file_name(self.name()),
            Phase::FindPackage => package_file_name(self.name()),
            Phase::ReadRecord { object } => {
                return LoadStep::Submit(LoadRequest::Read {
                    object,
                    offset: 0,
                    len: INSTALL_RECORD_BYTES,
                })
            }
            Phase::List { start } => return LoadStep::Submit(LoadRequest::List { start }),
            Phase::ReadOther { index } => {
                return LoadStep::Submit(LoadRequest::Read {
                    object: self.others[index],
                    offset: 0,
                    len: INSTALL_RECORD_BYTES,
                })
            }
            Phase::ReadPackage { object, len } => {
                return LoadStep::Submit(LoadRequest::Read {
                    object,
                    offset: self.read as u64,
                    len: (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES),
                })
            }
        };
        match file {
            Some(file) => LoadStep::Submit(LoadRequest::Lookup(file)),
            None => LoadStep::Done(LoadOutcome::NotInstalled),
        }
    }

    /// The request just submitted is `request`.
    pub(crate) fn submitted(&mut self, request: u64) {
        self.request = request;
    }

    fn next_other(&self, index: usize) -> Phase {
        if index < self.other_count {
            Phase::ReadOther { index }
        } else {
            Phase::FindPackage
        }
    }

    /// The outstanding request returned `bytes`; `Some` when the load is over.
    pub(crate) fn took(
        &mut self,
        bytes: &[u8],
        buffers: &mut LoadBuffers<'_>,
    ) -> Option<LoadOutcome> {
        self.request = 0;
        let unreadable = |why| Some(LoadOutcome::Unreadable(why));
        match self.phase {
            Phase::FindRecord => match file_of(bytes, INSTALL_RECORD_BYTES) {
                Some((object, INSTALL_RECORD_BYTES)) => {
                    self.phase = Phase::ReadRecord { object };
                    None
                }
                _ => unreadable("install record size"),
            },
            Phase::ReadRecord { .. } => {
                if bytes.len() != INSTALL_RECORD_BYTES {
                    return unreadable("short install record");
                }
                buffers.record.copy_from_slice(bytes);
                self.phase = Phase::List { start: 0 };
                None
            }
            Phase::List { start } => {
                self.pages += 1;
                if self.pages > LIST_PAGES_MAX {
                    return unreadable("apps listing too long");
                }
                if bytes.len() % FOLDER_RECORD_BYTES != 0
                    || bytes.len() > FOLDER_LIST_RECORDS * FOLDER_RECORD_BYTES
                {
                    return unreadable("apps listing");
                }
                let own = record_file_name(self.name());
                for child in bytes.chunks_exact(FOLDER_RECORD_BYTES) {
                    let Some(child) = FolderRecord::decode(child) else {
                        return unreadable("apps listing");
                    };
                    let other_record = app_of_record_file(child.name()).filter(|_| {
                        child.kind == FolderEntryKind::File
                            && own.is_some_and(|own| own.as_bytes() != child.name())
                    });
                    let Some(app) = other_record else {
                        continue;
                    };
                    if self.other_count == APPS_MAX_INSTALLED {
                        return unreadable("too many install records");
                    }
                    self.others[self.other_count] = child.id;
                    // Kept for the log line of a record that cannot be read.
                    if let Some(slot) = buffers
                        .package
                        .chunks_exact_mut(PROGRAM_NAME_MAX)
                        .nth(self.other_count)
                    {
                        slot.fill(0);
                        slot[..app.len()].copy_from_slice(app);
                    }
                    self.other_count += 1;
                }
                let listed = bytes.len() / FOLDER_RECORD_BYTES;
                self.phase = if listed == FOLDER_LIST_RECORDS {
                    Phase::List {
                        start: start + listed as u64,
                    }
                } else {
                    *buffers.others = [[0; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED];
                    self.next_other(0)
                };
                None
            }
            Phase::ReadOther { index } => {
                // A record that is not whole stays zeros, which decodes as no record.
                if bytes.len() == INSTALL_RECORD_BYTES {
                    buffers.others[index].copy_from_slice(bytes);
                }
                self.phase = self.next_other(index + 1);
                None
            }
            Phase::FindPackage => match file_of(bytes, buffers.package.len()) {
                Some((_, 0)) | None => unreadable("package size"),
                Some((object, len)) => {
                    self.phase = Phase::ReadPackage { object, len };
                    self.read = 0;
                    None
                }
            },
            Phase::ReadPackage { len, .. } => {
                let expected = (len - self.read).min(OBJECT_MAX_PAYLOAD_BYTES);
                if bytes.len() != expected {
                    return unreadable("short package");
                }
                buffers.package[self.read..self.read + expected].copy_from_slice(bytes);
                self.read += expected;
                (self.read == len).then_some(LoadOutcome::Installed {
                    package_len: len,
                    other_count: self.other_count,
                })
            }
        }
    }

    /// The outstanding request completed with the object status `status`, not OK; `Some` when
    /// the load is over. Only `OBJECT_STATUS_NOT_FOUND` means that a file is not there.
    pub(crate) fn failed_with(&mut self, status: u64) -> Option<LoadOutcome> {
        self.request = 0;
        let not_found = status == OBJECT_STATUS_NOT_FOUND;
        match self.phase {
            Phase::FindRecord if not_found => Some(LoadOutcome::NotInstalled),
            Phase::FindRecord => Some(LoadOutcome::StorageFailed(status)),
            Phase::FindPackage if not_found => Some(LoadOutcome::Unreadable("no package")),
            // Another record removed since the listing installs nothing: its slot stays zeros.
            Phase::ReadOther { index } if not_found => {
                self.phase = self.next_other(index + 1);
                None
            }
            Phase::ReadOther { index } => Some(LoadOutcome::OtherUnreadable { index }),
            Phase::FindPackage
            | Phase::ReadRecord { .. }
            | Phase::List { .. }
            | Phase::ReadPackage { .. } => Some(LoadOutcome::Unreadable("read failed")),
        }
    }

    /// [`Self::failed_with`] for a file that is not there.
    #[cfg(test)]
    pub(crate) fn failed(&mut self) -> Option<LoadOutcome> {
        self.failed_with(OBJECT_STATUS_NOT_FOUND)
    }
}

/// The file a lookup returned, if it is a file of at most `max` bytes.
fn file_of(bytes: &[u8], max: usize) -> Option<(u64, usize)> {
    let record = FolderRecord::decode(bytes)?;
    let len = usize::try_from(record.len).ok()?;
    (record.kind == FolderEntryKind::File && len <= max).then_some((record.id, len))
}

/// What a syscall 30 call by a caller with a load in progress does (#446 M1). The caller's
/// thread is blocked in START while it loads, so the only call it can make is that START
/// restarted with the same registers: that one continues the load. Anything else (another op,
/// or START with other registers) abandons the load: the kernel never reads the request from
/// user memory again once the load has begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// No load is the caller's: an ordinary call.
    Fresh,
    Continue,
    Abandon,
}

/// [`Resume`] for a call with op `op` and argument registers `registers` (`rsi`, `rdx`, `r10`,
/// `r8`, `r9`), when the load in progress is `owner`'s, begun with `begun`.
pub(crate) fn resume_for(
    load: Option<(u64, [u64; 5])>,
    caller: u64,
    op: u64,
    registers: [u64; 5],
) -> Resume {
    match load {
        Some((owner, begun)) if owner == caller => {
            if op == clean_slate_native_abi::spawn::SPAWN_OP_START && begun == registers {
                Resume::Continue
            } else {
                Resume::Abandon
            }
        }
        _ => Resume::Fresh,
    }
}

#[cfg(clean_slate_native_spawn)]
pub(crate) use kernel::{load_buffers, loaded};

/// The loader's buffers: kernel memory no process maps. One load runs at a time, system wide
/// (`native_spawn` owns it), so one set is enough.
#[cfg(clean_slate_native_spawn)]
mod kernel {
    use super::LoadBuffers;
    use crate::sync::global_cell::GlobalCell;
    use clean_slate_native_abi::apps::{APPS_MAX_BYTES, APPS_MAX_INSTALLED, INSTALL_RECORD_BYTES};

    const PACKAGE_MAX: usize = APPS_MAX_BYTES as usize;
    // Room for every other record's app name ([`super::other_app_name`]).
    const _: () = assert!(APPS_MAX_INSTALLED * super::PROGRAM_NAME_MAX <= PACKAGE_MAX);

    static RECORD: GlobalCell<[u8; INSTALL_RECORD_BYTES]> =
        GlobalCell::new([0; INSTALL_RECORD_BYTES]);
    static OTHERS: GlobalCell<[[u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED]> =
        GlobalCell::new([[0; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED]);
    static PACKAGE: GlobalCell<[u8; PACKAGE_MAX]> = GlobalCell::new([0; PACKAGE_MAX]);

    /// The buffers, for the one load in progress.
    ///
    /// The `'static` borrows here and in [`loaded`] are sound only because every caller runs
    /// inside a syscall with interrupts masked on the one CPU, holds the borrow only until that
    /// syscall blocks or returns, and only one load exists at a time: no two borrows are ever
    /// live together. A second CPU, or a borrow kept across a block, would break this.
    pub(crate) fn load_buffers() -> LoadBuffers<'static> {
        LoadBuffers {
            record: unsafe { &mut *RECORD.get() },
            others: unsafe { &mut *OTHERS.get() },
            package: unsafe { &mut *PACKAGE.get() },
        }
    }

    /// The record, the other records and the package of a load that ended
    /// [`super::LoadOutcome::Installed`]. Sound under the invariant of [`load_buffers`]: the
    /// caller reads them within the START that ended the load, before it blocks or returns.
    pub(crate) fn loaded(
        package_len: usize,
        other_count: usize,
    ) -> (
        &'static [u8],
        &'static [[u8; INSTALL_RECORD_BYTES]],
        &'static [u8],
    ) {
        let record: &'static [u8; INSTALL_RECORD_BYTES] = unsafe { &*RECORD.get() };
        let others: &'static [[u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED] =
            unsafe { &*OTHERS.get() };
        let package: &'static [u8; PACKAGE_MAX] = unsafe { &*PACKAGE.get() };
        (
            record,
            &others[..other_count.min(APPS_MAX_INSTALLED)],
            &package[..package_len.min(PACKAGE_MAX)],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::apps::{
        ApprovedMemory, INSTALL_RECORD_BYTES, PROGRAM_INSTALLED_MIN,
    };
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

    /// A version 1 record (#447, before approved memory) for `package`, allowing `allowed` of
    /// what it asks.
    fn record_v1_for(name: &str, package: &[u8], allowed: u64) -> InstallRecord {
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
    }

    /// The record the installer writes for `package` (version 2, #563): allowing `allowed` of
    /// what it asks, and approving the memory its manifest asks for, capped as the installer
    /// caps it.
    fn record_for(name: &str, package: &[u8], allowed: u64) -> Vec<u8> {
        let parsed = Package::parse(package).unwrap();
        let memory = ApprovedMemory {
            heap_pages: parsed.heap_pages().min(u32::from(APPROVED_HEAP_PAGES_MAX)) as u16,
            stack_pages: parsed
                .stack_pages()
                .min(u32::from(APPROVED_STACK_PAGES_MAX)) as u16,
        };
        record_v1_for(name, package, allowed)
            .with_memory(memory)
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

    /// Review L1: an installed app may not ask for more heap or stack than the stated caps.
    #[test]
    fn heap_and_stack_over_the_installed_caps_are_refused() {
        let console = bits(&[GrantId::Console]);
        let with = |heap_pages: u32, stack_pages: u32| {
            let segments = [Segment {
                offset_from_base: 0,
                file_offset: 0,
                filesz: 16,
                memsz: 16,
                flags: SEGMENT_R | SEGMENT_X,
            }];
            let package = encode(
                &ManifestSpec {
                    name: "p",
                    version: Version::default(),
                    has_window: false,
                    heap_pages,
                    grants: &[GrantId::Console],
                },
                &LoadSpec {
                    load_base: PROGRAM_LOAD_BASE,
                    entry_offset: 0,
                    stack_pages,
                    segments: &segments,
                },
                &[0; 16],
            )
            .unwrap();
            let record = record_for("p", &package, console);
            check_install(&record, &package, b"p", &[], free).map(|_| ())
        };
        let heap = INSTALLED_HEAP_PAGES_MAX as u32;
        let stack = INSTALLED_STACK_PAGES_MAX as u32;
        assert_eq!(with(heap, stack), Ok(()));
        assert_eq!(with(heap + 1, 4), Err(PackageRefusal::HeapTooLarge));
        assert_eq!(with(0, stack + 1), Err(PackageRefusal::StackTooLarge));
        assert_eq!(
            PackageRefusal::HeapTooLarge.audit_count(),
            package_refusal::HEAP
        );
    }

    /// #563: a manifest asking for more heap or stack than its version 2 record approved is
    /// refused, with its own audit code; one asking for no more starts with the manifest's
    /// figures. A version 1 record approved no figure: it starts within the caps alone.
    #[test]
    fn memory_beyond_what_the_record_approved_is_refused() {
        let (_, package) = good();
        let console = bits(&[GrantId::Console]);
        // The manifest asks for 2 heap pages and 4 stack pages.
        let approving = |heap_pages, stack_pages| {
            record_v1_for("hellopkg", &package, console)
                .with_memory(ApprovedMemory {
                    heap_pages,
                    stack_pages,
                })
                .unwrap()
                .encode()
        };
        let check = |record: &[u8]| check_install(record, &package, b"hellopkg", &[], free);
        for (heap, stack) in [(1, 4), (2, 3), (0, 0)] {
            assert_eq!(
                check(&approving(heap, stack)),
                Err(PackageRefusal::MemoryNotApproved),
                "{heap} {stack}"
            );
        }
        for (heap, stack) in [(2, 4), (3, 16), (256, 4)] {
            let plan = check(&approving(heap, stack)).unwrap();
            assert_eq!(
                (plan.heap_pages, plan.stack_pages),
                (2, 4),
                "{heap} {stack}"
            );
        }
        let v1 = record_v1_for("hellopkg", &package, console).encode();
        assert_eq!(v1[8], 1);
        assert_eq!(check(&v1).map(|plan| plan.heap_pages), Ok(2));
        assert_eq!(
            PackageRefusal::MemoryNotApproved.audit_count(),
            package_refusal::MEMORY_NOT_APPROVED
        );
    }

    // --- the loader (review M1, M3) ---

    use clean_slate_native_abi::object::{FolderEntryKind, FolderRecord};

    /// A storage service for the loader: files in the apps folder, and how it misbehaves.
    struct FakeFolder {
        files: Vec<(Vec<u8>, u64, Vec<u8>)>,
        /// Never answers.
        stalled: bool,
        /// Answers every listing with a full page of files that are not records.
        babbling: bool,
    }

    impl FakeFolder {
        fn with(files: &[(&str, &[u8])]) -> Self {
            Self {
                files: files
                    .iter()
                    .enumerate()
                    .map(|(index, (name, bytes))| {
                        (name.as_bytes().to_vec(), 100 + index as u64, bytes.to_vec())
                    })
                    .collect(),
                stalled: false,
                babbling: false,
            }
        }

        fn record_of(&self, id: u64, name: &[u8], len: usize) -> Vec<u8> {
            FolderRecord::new(id, 1, len as u64, FolderEntryKind::File, name)
                .encode()
                .to_vec()
        }

        /// The answer to `request`: `Ok(bytes)`, `Err(())` for a store status, `None` while
        /// it stalls.
        fn answer(&self, request: LoadRequest) -> Option<Result<Vec<u8>, ()>> {
            if self.stalled {
                return None;
            }
            Some(match request {
                LoadRequest::Lookup(file) => self
                    .files
                    .iter()
                    .find(|(name, _, _)| name == file.as_bytes())
                    .map(|(name, id, bytes)| self.record_of(*id, name, bytes.len()))
                    .ok_or(()),
                LoadRequest::List { start } => {
                    if self.babbling {
                        return Some(Ok((0..FOLDER_LIST_RECORDS)
                            .flat_map(|index| self.record_of(index as u64 + 1, b"noise", 0))
                            .collect()));
                    }
                    Ok(self
                        .files
                        .iter()
                        .skip(start as usize)
                        .take(FOLDER_LIST_RECORDS)
                        .flat_map(|(name, id, bytes)| self.record_of(*id, name, bytes.len()))
                        .collect())
                }
                LoadRequest::Read {
                    object,
                    offset,
                    len,
                } => self
                    .files
                    .iter()
                    .find(|(_, id, _)| *id == object)
                    .map(|(_, _, bytes)| {
                        let start = (offset as usize).min(bytes.len());
                        bytes[start..(start + len).min(bytes.len())].to_vec()
                    })
                    .ok_or(()),
            })
        }
    }

    struct Ended {
        outcome: LoadOutcome,
        /// The request in flight when it ended, which the kernel withdraws.
        outstanding: Option<u64>,
        record: [u8; INSTALL_RECORD_BYTES],
        others: Vec<[u8; INSTALL_RECORD_BYTES]>,
        package: Vec<u8>,
        steps: usize,
    }

    /// Drives a load of `name` against `folder` as the kernel does, one millisecond per step;
    /// the service goes away after `live_steps` steps.
    fn drive(folder: &FakeFolder, name: &[u8], live_steps: usize) -> Ended {
        let mut load = Load::new(name, LOAD_TIMEOUT_NS).unwrap();
        let mut record = [0u8; INSTALL_RECORD_BYTES];
        let mut others = [[0u8; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED];
        let mut package = vec![0u8; clean_slate_native_abi::apps::APPS_MAX_BYTES as usize];
        let mut pending = None;
        let mut next_id = 1;
        for step in 0.. {
            let now = step as u64 * 1_000_000;
            let outcome = match load.step(now, step < live_steps) {
                LoadStep::Done(outcome) => Some(outcome),
                LoadStep::Submit(request) => {
                    pending = Some(request);
                    load.submitted(next_id);
                    next_id += 1;
                    None
                }
                LoadStep::Poll(_) => match folder.answer(pending.unwrap()) {
                    None => None,
                    Some(answer) => {
                        let mut buffers = LoadBuffers {
                            record: &mut record,
                            others: &mut others,
                            package: &mut package,
                        };
                        match answer {
                            Ok(bytes) => load.took(&bytes, &mut buffers),
                            Err(()) => load.failed(),
                        }
                    }
                },
            };
            if let Some(outcome) = outcome {
                let (package_len, other_count) = match outcome {
                    LoadOutcome::Installed {
                        package_len,
                        other_count,
                    } => (package_len, other_count),
                    _ => (0, 0),
                };
                return Ended {
                    outcome,
                    outstanding: load.outstanding(),
                    record,
                    others: others[..other_count].to_vec(),
                    package: package[..package_len].to_vec(),
                    steps: step,
                };
            }
        }
        unreachable!()
    }

    #[test]
    fn a_load_reads_the_record_every_other_record_and_the_package_once() {
        let (record, package) = good();
        let other = InstallRecord::new(b"other", PROGRAM + 1, [0; 3], 0, 0, 1, [0; 32])
            .unwrap()
            .encode();
        let folder = FakeFolder::with(&[
            ("hellopkg.csapp", &package),
            ("hellopkg.app", &record),
            ("other.app", &other),
            ("programs.next", &[0; 16]),
        ]);
        let ended = drive(&folder, b"hellopkg", usize::MAX);
        assert_eq!(
            ended.outcome,
            LoadOutcome::Installed {
                package_len: package.len(),
                other_count: 1
            }
        );
        assert_eq!(ended.outstanding, None);
        assert_eq!(&ended.record[..], &record[..]);
        assert_eq!(&ended.others[0][..], &other[..]);
        assert_eq!(ended.package, package);
        // What was read is what the checks pass.
        assert!(check_install(
            &ended.record,
            &ended.package,
            b"hellopkg",
            &ended.others,
            free
        )
        .is_ok());
    }

    /// Review rule 6 at the loader: no record is not installed, a record without a package is
    /// refused, and a record of the wrong size is refused; none falls back to a bare package.
    #[test]
    fn a_load_without_a_whole_record_or_a_package_installs_nothing() {
        let (record, package) = good();
        let bare = FakeFolder::with(&[("hellopkg.csapp", &package)]);
        assert_eq!(
            drive(&bare, b"hellopkg", usize::MAX).outcome,
            LoadOutcome::NotInstalled
        );
        let no_package = FakeFolder::with(&[("hellopkg.app", &record)]);
        assert_eq!(
            drive(&no_package, b"hellopkg", usize::MAX).outcome,
            LoadOutcome::Unreadable("no package")
        );
        let empty_record = FakeFolder::with(&[("hellopkg.app", b""), ("hellopkg.csapp", &package)]);
        assert_eq!(
            drive(&empty_record, b"hellopkg", usize::MAX).outcome,
            LoadOutcome::Unreadable("install record size")
        );
        assert!(Load::new(b"no/slash", 1).is_none());
    }

    /// Drives a load of `hellopkg` against `folder`, whose storage service answers each request
    /// `fails` gives a status with that status. Returns how it ended, the other records and the
    /// package buffer, which starts full of an earlier load's bytes.
    fn drive_failing(
        folder: &FakeFolder,
        fails: impl Fn(LoadRequest) -> Option<u64>,
    ) -> (LoadOutcome, Vec<[u8; INSTALL_RECORD_BYTES]>, Vec<u8>) {
        let mut load = Load::new(b"hellopkg", LOAD_TIMEOUT_NS).unwrap();
        let mut record = [0u8; INSTALL_RECORD_BYTES];
        let mut others = [[0xa5; INSTALL_RECORD_BYTES]; APPS_MAX_INSTALLED];
        let mut package = vec![b'z'; clean_slate_native_abi::apps::APPS_MAX_BYTES as usize];
        loop {
            let LoadStep::Submit(request) = load.step(0, true) else {
                panic!("nothing is outstanding")
            };
            load.submitted(1);
            let outcome = match fails(request) {
                Some(status) => load.failed_with(status),
                None => load.took(
                    &folder.answer(request).unwrap().unwrap(),
                    &mut LoadBuffers {
                        record: &mut record,
                        others: &mut others,
                        package: &mut package,
                    },
                ),
            };
            assert_eq!(load.outstanding(), None);
            if let Some(outcome) = outcome {
                return (outcome, others.to_vec(), package);
            }
        }
    }

    fn other_record(name: &str, program: u16) -> [u8; INSTALL_RECORD_BYTES] {
        InstallRecord::new(name.as_bytes(), program, [0; 3], 0, 0, 1, [0; 32])
            .unwrap()
            .encode()
    }

    /// #550: in every phase, "not found" and a storage error. Only the first means that the
    /// app is not installed, that its package is missing, or that another app was removed.
    #[test]
    fn a_storage_error_is_not_a_missing_file_in_any_phase() {
        use clean_slate_native_abi::object::OBJECT_STATUS_STORE_ERROR;
        let (record, package) = good();
        let folder = FakeFolder::with(&[
            ("hellopkg.app", &record),
            ("hellopkg.csapp", &package),
            ("other.app", &other_record("other", PROGRAM + 1)),
            ("third.app", &other_record("third", PROGRAM + 2)),
        ]);
        let lookup = |name: &[u8], file: fn(&[u8]) -> Option<AppFileName>| {
            LoadRequest::Lookup(file(name).unwrap())
        };
        let read = |object, len| LoadRequest::Read {
            object,
            offset: 0,
            len,
        };
        let installed = LoadOutcome::Installed {
            package_len: package.len(),
            other_count: 2,
        };
        let read_failed = LoadOutcome::Unreadable("read failed");
        // The request that fails, its outcome when not found, and on a storage error.
        let cases = [
            (
                lookup(b"hellopkg", record_file_name),
                LoadOutcome::NotInstalled,
                LoadOutcome::StorageFailed(OBJECT_STATUS_STORE_ERROR),
            ),
            (read(100, INSTALL_RECORD_BYTES), read_failed, read_failed),
            (LoadRequest::List { start: 0 }, read_failed, read_failed),
            (
                read(102, INSTALL_RECORD_BYTES),
                installed,
                LoadOutcome::OtherUnreadable { index: 0 },
            ),
            (
                read(103, INSTALL_RECORD_BYTES),
                installed,
                LoadOutcome::OtherUnreadable { index: 1 },
            ),
            (
                lookup(b"hellopkg", package_file_name),
                LoadOutcome::Unreadable("no package"),
                read_failed,
            ),
            (read(101, package.len()), read_failed, read_failed),
        ];
        for (failing, not_found, store_error) in cases {
            for (status, expected) in [
                (OBJECT_STATUS_NOT_FOUND, not_found),
                (OBJECT_STATUS_STORE_ERROR, store_error),
            ] {
                let (outcome, ..) =
                    drive_failing(&folder, |request| (request == failing).then_some(status));
                assert_eq!(outcome, expected, "{failing:?} status {status}");
            }
        }
    }

    /// #550: another app's record that cannot be read ends the load, and the log can name the
    /// app, whatever an earlier load left in the buffer. One removed after the listing counts
    /// as no record, and the package that is then read replaces the names.
    #[test]
    fn another_apps_unreadable_record_is_named_and_a_removed_one_is_skipped() {
        use clean_slate_native_abi::object::OBJECT_STATUS_STORE_ERROR;
        let (record, package) = good();
        // As many others as the folder holds, the longest name last.
        let mut names: Vec<String> = (1..APPS_MAX_INSTALLED).map(|n| format!("app{n}")).collect();
        names.push("n".repeat(clean_slate_native_abi::apps::APP_NAME_MAX));
        let mut folder =
            FakeFolder::with(&[("hellopkg.app", &record), ("hellopkg.csapp", &package)]);
        for (index, name) in names.iter().enumerate() {
            folder.files.push((
                format!("{name}.app").into_bytes(),
                200 + index as u64,
                other_record(name, PROGRAM + 1 + index as u16).to_vec(),
            ));
        }
        let failing = |index: usize, status| {
            drive_failing(&folder, |request| {
                matches!(request, LoadRequest::Read { object, .. } if object == 200 + index as u64)
                    .then_some(status)
            })
        };
        for (index, name) in names.iter().enumerate() {
            let (outcome, _, buffer) = failing(index, OBJECT_STATUS_STORE_ERROR);
            assert_eq!(outcome, LoadOutcome::OtherUnreadable { index });
            assert_eq!(other_app_name(&buffer, index), name);

            let (outcome, others, buffer) = failing(index, OBJECT_STATUS_NOT_FOUND);
            assert_eq!(
                outcome,
                LoadOutcome::Installed {
                    package_len: package.len(),
                    other_count: names.len(),
                }
            );
            assert_eq!(others[index], [0; INSTALL_RECORD_BYTES]);
            assert_eq!(&buffer[..package.len()], &package[..]);
            assert!(check_install(
                &record,
                &buffer[..package.len()],
                b"hellopkg",
                &others,
                free
            )
            .is_ok());
        }
        // No such slot, or no name in it.
        assert_eq!(other_app_name(&[b'a'; 40], 1), "?");
        assert_eq!(other_app_name(&[b'a'; PROGRAM_NAME_MAX], 0), "?");
        assert_eq!(other_app_name(&[0; PROGRAM_NAME_MAX], 0), "?");
        let mut unsafe_name = [0; PROGRAM_NAME_MAX];
        unsafe_name[..3].copy_from_slice(b"a\nb");
        assert_eq!(other_app_name(&unsafe_name, 0), "?");
    }

    /// Review M3: a service that never answers ends the load at its deadline, with the request
    /// in flight handed back for the kernel to withdraw.
    #[test]
    fn a_stalled_service_times_the_load_out() {
        let (record, package) = good();
        let mut folder =
            FakeFolder::with(&[("hellopkg.app", &record), ("hellopkg.csapp", &package)]);
        folder.stalled = true;
        let ended = drive(&folder, b"hellopkg", usize::MAX);
        assert_eq!(ended.outcome, LoadOutcome::TimedOut);
        assert_eq!(ended.outstanding, Some(1));
        assert_eq!(ended.steps as u64, LOAD_TIMEOUT_NS / 1_000_000);
    }

    /// Review M3: a service that goes away ends the load at the next step.
    #[test]
    fn a_service_that_goes_away_ends_the_load() {
        let (record, package) = good();
        let folder = FakeFolder::with(&[("hellopkg.app", &record), ("hellopkg.csapp", &package)]);
        let ended = drive(&folder, b"hellopkg", 3);
        assert_eq!(ended.outcome, LoadOutcome::ServiceGone);
        assert_eq!(ended.steps, 3);
    }

    /// Review M3: a service that answers every listing with a full page is refused after the
    /// most pages the folder's object limit can fill.
    #[test]
    fn a_babbling_listing_is_cut_off() {
        let (record, package) = good();
        let mut folder =
            FakeFolder::with(&[("hellopkg.app", &record), ("hellopkg.csapp", &package)]);
        folder.babbling = true;
        let ended = drive(&folder, b"hellopkg", usize::MAX);
        assert_eq!(
            ended.outcome,
            LoadOutcome::Unreadable("apps listing too long")
        );
        assert_eq!(LIST_PAGES_MAX, 6);
        // Lookup, read, then LIST_PAGES_MAX + 1 listings, each a submit and a poll.
        assert_eq!(ended.steps, 2 * (2 + LIST_PAGES_MAX + 1) - 1);
    }

    // --- the loader's line (#563) ---

    const ROW_A: u64 = 0x5400;
    const ROW_B: u64 = 0x5401;

    /// What the kernel's START does with an answer (`native_spawn::begin_package`): waits on
    /// `Wait`, wakes the line when told and the loader is free.
    fn ask(queue: &mut LoaderQueue, caller: u64, row: u64, now: u64, busy: bool) -> Turn {
        queue.turn(caller, row, now, busy).turn
    }

    /// #563 acceptance: caller A loops on installed-app starts, asking again the moment each
    /// of its loads ends (before anyone else runs); callers that arrive during A's loads still
    /// begin theirs, each after at most as many of A's loads as there were callers ahead of it,
    /// plus the one in progress.
    #[test]
    fn a_looping_caller_cannot_keep_another_from_the_loader() {
        const A: u64 = 10;
        let others = [(11u64, ROW_B), (12, ROW_B), (13, ROW_A)];
        let mut queue = LoaderQueue::new();
        let mut now = 0;
        assert_eq!(ask(&mut queue, A, ROW_A, now, false), Turn::Begin);
        let mut owner = A;
        // The others arrive, in this order, during A's first load.
        for (ahead, (other, row)) in others.iter().enumerate() {
            assert!(matches!(
                ask(&mut queue, *other, *row, now, true),
                Turn::Wait { .. }
            ));
            assert_eq!(queue.position(*other), Some(ahead));
        }
        let mut a_loads = 0;
        let mut began: Vec<(u64, usize)> = Vec::new();
        while began.len() < others.len() {
            // The load in progress ends; its owner (A, or another that is done) asks first.
            now += LOAD_TIMEOUT_NS / 4;
            if owner == A {
                a_loads += 1;
            }
            let mut owner_next = None;
            if ask(&mut queue, A, ROW_A, now, false) == Turn::Begin {
                owner_next = Some(A);
            }
            // Then every waiting caller runs again, last in line first (the worst order).
            for (other, row) in others.iter().rev() {
                if began.iter().any(|(done, _)| done == other) || owner_next.is_some() {
                    continue;
                }
                if ask(&mut queue, *other, *row, now, false) == Turn::Begin {
                    owner_next = Some(*other);
                    began.push((*other, a_loads));
                }
            }
            owner = owner_next.expect("the loader is free, so someone begins");
            if owner != A {
                // While the other loads, A is in line, and waits.
                assert!(matches!(
                    ask(&mut queue, A, ROW_A, now, true),
                    Turn::Wait { .. }
                ));
            }
        }
        let order: Vec<u64> = began.iter().map(|(caller, _)| *caller).collect();
        assert_eq!(order, [11, 12, 13], "arrival order");
        for (ahead, (_, loads)) in began.iter().enumerate() {
            assert!(*loads <= ahead + 1, "{began:?}");
        }
    }

    /// #563: the line is bounded, overall and per row; a caller waits no longer than its
    /// deadline; and one that leaves gives up its place.
    #[test]
    fn the_line_is_bounded_and_every_place_in_it_ends() {
        let mut queue = LoaderQueue::new();
        assert_eq!(ask(&mut queue, 1, ROW_A, 0, false), Turn::Begin);
        assert!(
            queue.is_empty(),
            "a caller that begins at once never queues"
        );
        // One row holds half the line at most.
        for caller in 0..LOADER_ROW_MAX as u64 {
            assert!(matches!(
                ask(&mut queue, 100 + caller, ROW_A, 5, true),
                Turn::Wait { .. }
            ));
        }
        assert_eq!(ask(&mut queue, 199, ROW_A, 5, true), Turn::Full);
        for caller in 0..(LOADER_QUEUE_MAX - LOADER_ROW_MAX) as u64 {
            assert!(matches!(
                ask(&mut queue, 200 + caller, ROW_B + caller, 5, true),
                Turn::Wait { .. }
            ));
        }
        assert_eq!(ask(&mut queue, 999, 0x5500, 5, true), Turn::Full);
        // Each place's own deadline is at least its wait, and two stale periods after the one
        // before it; the last is bounded.
        let deadlines: Vec<u64> = queue.waiting[..queue.len]
            .iter()
            .map(|waiter| waiter.deadline_ns)
            .collect();
        assert_eq!(deadlines[0], 5 + LOADER_WAIT_NS);
        for pair in deadlines.windows(2) {
            assert!(pair[1] >= pair[0] + 2 * LOADER_STALE_NS, "{deadlines:?}");
        }
        assert!(
            deadlines[LOADER_QUEUE_MAX - 1]
                <= 5 + LOADER_WAIT_NS + 2 * LOADER_STALE_NS * (LOADER_QUEUE_MAX as u64)
        );
        // Asking again keeps the place and the deadline.
        let again = ask(&mut queue, 103, ROW_A, 7, false);
        assert_eq!(again, ask(&mut queue, 103, ROW_A, 8, false));
        assert!(matches!(again, Turn::Wait { .. }));
        // The first in line leaves: the next one is first.
        assert!(queue.leave(100));
        assert!(!queue.leave(100));
        assert_eq!(ask(&mut queue, 101, ROW_A, 8, false), Turn::Begin);
        assert_eq!(LOADER_WAIT_NS, 90_000_000_000);
        // Slack: the last place's turn comes after at most `LOADER_QUEUE_MAX` loads.
        const { assert!(LOAD_TIMEOUT_NS * (LOADER_QUEUE_MAX as u64) < LOADER_WAIT_NS) };
    }

    /// #563 review M2(b): a caller at its deadline leaves the line, and the answer says to wake
    /// the line, so the next in line asks again now instead of sleeping to its own deadline.
    #[test]
    fn a_timed_out_place_wakes_the_line() {
        let mut queue = LoaderQueue::new();
        assert!(matches!(
            ask(&mut queue, 1, ROW_A, 0, true),
            Turn::Wait { .. }
        ));
        assert!(matches!(
            ask(&mut queue, 2, ROW_B, 1, true),
            Turn::Wait { .. }
        ));
        let answer = queue.turn(1, ROW_A, LOADER_WAIT_NS, false);
        assert_eq!(
            answer,
            Answer {
                turn: Turn::TimedOut,
                wake_line: true
            }
        );
        assert_eq!(
            ask(&mut queue, 2, ROW_B, LOADER_WAIT_NS, false),
            Turn::Begin
        );
        // An ordinary turn wakes no one.
        assert!(!queue.turn(3, ROW_A, LOADER_WAIT_NS, true).wake_line);
    }

    /// #563 review M2(a): a place nobody comes back for (its owner's retried START returned
    /// without reaching the line, before `leave` existed on every return, say) is taken away
    /// at anyone's turn once it is `LOADER_STALE_NS` past its deadline, and the line is woken;
    /// before that it holds. A caller's own expired place is its timeout, never a purge.
    #[test]
    fn a_stale_place_is_purged_at_anyones_turn() {
        let mut queue = LoaderQueue::new();
        assert!(matches!(
            ask(&mut queue, 1, ROW_A, 0, true),
            Turn::Wait { .. }
        ));
        let stale = LOADER_WAIT_NS + LOADER_STALE_NS;
        let early = queue.turn(2, ROW_B, stale - 1, false);
        // 2 blocks only until 1's place turns stale, not to its own deadline.
        assert_eq!(early.turn, Turn::Wait { deadline_ns: stale });
        assert!(!early.wake_line);
        assert!(queue.leave(2));
        let answer = queue.turn(2, ROW_B, stale, false);
        assert_eq!(
            answer,
            Answer {
                turn: Turn::Begin,
                wake_line: true
            }
        );
        assert_eq!(queue.position(1), None);
    }

    /// #563 review M2(a): every START that returns without blocking gives up its place
    /// (`native_spawn::handle_syscall` calls `leave` after each), so a retried START that
    /// fails early (its name became a built-in, its delegation is refused) never leaves a
    /// place blocking the line.
    #[test]
    fn a_start_that_returns_gives_up_its_place_and_wakes_the_next() {
        let mut queue = LoaderQueue::new();
        assert!(matches!(
            ask(&mut queue, 1, ROW_A, 0, true),
            Turn::Wait { .. }
        ));
        assert!(matches!(
            ask(&mut queue, 2, ROW_B, 0, true),
            Turn::Wait { .. }
        ));
        // 1's retried START is refused before it reaches the line: its return leaves.
        assert!(queue.leave(1), "the kernel then wakes the line");
        assert_eq!(ask(&mut queue, 2, ROW_B, 1, false), Turn::Begin);
        assert!(queue.is_empty());
    }

    /// #561 review N2: the first place's owner never comes back and nobody else asks. The one
    /// waiter behind it blocks only until that place turns stale, wakes on its own, purges it
    /// and takes its turn, shortly after the first place's deadline and before its own.
    #[test]
    fn a_waiter_behind_a_stale_place_wakes_itself_and_takes_its_turn() {
        let mut queue = LoaderQueue::new();
        assert!(matches!(
            ask(&mut queue, 1, ROW_A, 0, true),
            Turn::Wait { .. }
        ));
        // 2 arrives at once: its own deadline would come before 1's place is stale, so it is
        // set past that.
        let Turn::Wait { deadline_ns: wake } = ask(&mut queue, 2, ROW_B, 0, true) else {
            panic!()
        };
        assert_eq!(wake, LOADER_WAIT_NS + LOADER_STALE_NS);
        let own = queue.waiting[1].deadline_ns;
        assert!(wake < own, "{wake} {own}");
        // The load in progress has ended; 2's block runs out and it asks again, alone.
        let answer = queue.turn(2, ROW_B, wake, false);
        assert_eq!(
            answer,
            Answer {
                turn: Turn::Begin,
                wake_line: true
            }
        );
        assert!(queue.is_empty());
    }

    /// #578: what the kernel reads of the line for a queued start: who is first (the one it
    /// begins at once when the loader is freed), whether a caller holds a place, and its
    /// deadline, which the start keeps once its place is gone.
    #[test]
    fn the_line_says_who_is_first_and_each_place_deadline() {
        let mut queue = LoaderQueue::new();
        assert_eq!((queue.first(), queue.holds(1)), (None, false));
        ask(&mut queue, 1, ROW_A, 0, true);
        ask(&mut queue, 2, ROW_B, 5, true);
        assert_eq!(queue.first(), Some(1));
        assert!(queue.holds(2) && !queue.holds(3));
        assert_eq!(queue.deadline_of(1), Some(LOADER_WAIT_NS));
        assert_eq!(queue.deadline_of(2), Some(queue.waiting[1].deadline_ns));
        assert_eq!(queue.deadline_of(3), None);
        assert!(queue.leave(1));
        assert_eq!(queue.first(), Some(2));
    }

    /// Review L-a: without a calibrated clock there is no deadline, and so no load begins.
    #[test]
    fn no_load_begins_without_a_clock() {
        assert_eq!(load_deadline(None), None);
        assert_eq!(load_deadline(Some(5)), Some(5 + LOAD_TIMEOUT_NS));
        assert_eq!(load_deadline(Some(u64::MAX)), Some(u64::MAX));
        // Every load has a deadline, and reaching it ends the load.
        let load = Load::new(b"hellopkg", 7).unwrap();
        assert_eq!(load.deadline_ns(), 7);
        assert_eq!(load.step(7, true), LoadStep::Done(LoadOutcome::TimedOut));
    }

    /// Review M1: once a load is a caller's, only the same START restarted continues it;
    /// another op, or START with any other register (so another name or argument block),
    /// abandons it. Other callers are unaffected by it.
    #[test]
    fn only_the_same_start_continues_a_load() {
        use clean_slate_native_abi::spawn::{SPAWN_OP_START, SPAWN_OP_STOP, SPAWN_OP_WAIT};
        let begun = [0x1000, 8, 0x2000, 4, 1];
        let load = Some((7, begun));
        assert_eq!(resume_for(load, 7, SPAWN_OP_START, begun), Resume::Continue);
        for register in 0..5 {
            let mut changed = begun;
            changed[register] ^= 1;
            assert_eq!(
                resume_for(load, 7, SPAWN_OP_START, changed),
                Resume::Abandon,
                "register {register}"
            );
        }
        for op in [SPAWN_OP_WAIT, SPAWN_OP_STOP, 99] {
            assert_eq!(resume_for(load, 7, op, begun), Resume::Abandon);
        }
        assert_eq!(resume_for(load, 8, SPAWN_OP_START, begun), Resume::Fresh);
        assert_eq!(resume_for(None, 7, SPAWN_OP_START, begun), Resume::Fresh);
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

    /// What runs: the image, segments, grants, entry point, and stack and heap pages.
    #[allow(clippy::type_complexity)]
    fn what_runs(
        plan: &PackagePlan<'_>,
    ) -> (Vec<u8>, Vec<PlannedSegment>, SpawnGrants, u64, u64, u64) {
        (
            plan.image.to_vec(),
            plan.segments().to_vec(),
            plan.grants,
            plan.entry_offset,
            plan.stack_pages,
            plan.heap_pages,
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
        // #563: the current record (version 2, approving memory) and a version 1 record of
        // the same install, each cut and flipped.
        let v1 = record_v1_for("hellopkg", &package, bits(&[GrantId::Console]))
            .encode()
            .to_vec();
        assert_eq!((record[8], v1[8]), (2, 1));
        for record in [&record, &v1] {
            for len in 0..record.len() {
                assert!(check_install(&record[..len], &package, b"hellopkg", &[], free).is_err());
            }
            for at in 0..INSTALL_RECORD_BYTES {
                for bit in 0..8 {
                    let mut flipped = record.clone();
                    flipped[at] ^= 1 << bit;
                    if let Ok(plan) = check_install(&flipped, &package, b"hellopkg", &[], free) {
                        // Only the record's program number (10..12), app version (12..18) or,
                        // in version 2, approved memory (44..48: approving more than the
                        // manifest asks) may differ: what runs is the same.
                        let memory = record[8] == 2 && (44..48).contains(&at);
                        assert!(
                            (10..18).contains(&at) || memory,
                            "version {} record byte {at} bit {bit} accepted",
                            record[8]
                        );
                        assert_eq!(what_runs(&plan), expected);
                    }
                }
            }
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
