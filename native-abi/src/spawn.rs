//! Syscall 30 `SPAWN` (#389): a native process starts an embedded native program by name,
//! passes it an explicit subset of its own grants and a bounded argument block, waits for it to
//! end, and can stop it.
//!
//! The kernel keeps a table of the programs a process may start (`clean_slate_service_fixtures::
//! native_programs`), built into the image like the service images (#245). Only a caller that
//! holds the spawn grant may call `START`: a manifest row with `Grant::NativeSpawn`, or a child
//! started with [`SpawnGrants::SPAWN`]. Every grant the call names must be one the caller holds
//! itself; the kernel refuses the call otherwise and records the refusal in the capability audit
//! log (`PolicyRefusal::GrantNotHeld`, the missing grant bits in the record's `count`).
//!
//! A child lives only as long as its parent: when the parent ends for any reason, the kernel
//! tears down every child it started that is still running, and their children too.
//!
//! ```text
//! | Register | START (rdi = 0)      | WAIT (rdi = 1) | BIND_WAKE (rdi = 2) | STOP (rdi = 3) |
//! | rsi      | program name pointer | child handle   | child handle        | child handle   |
//! | rdx      | program name length  | 0              | work-set id         | 0              |
//! | r10      | argument block ptr   | 0              | work-set bit 0..=31 | 0              |
//! | r8       | argument block len   | 0              | 0                   | 0              |
//! | r9       | `SpawnGrants` bits   | 0              | 0                   | 0              |
//! ```
//!
//! | Result | Meaning |
//! |--------|---------|
//! | START: a [`ChildHandle`] | the child is running |
//! | WAIT: a [`ChildStatus`] word | [`ChildStatus::Running`], or how it ended; an ended child's handle is then released |
//! | BIND_WAKE, STOP: `0` | done (STOP: the child is ended; WAIT reports [`ChildStatus::Stopped`]) |
//! | `STATUS_ENOENT` | START: no program by that name, in the table or installed |
//! | `STATUS_EIO` | START: no program by that name in the table, and whether an app of that name is installed is not known: the storage service failed to look up its install record, or has run but is not running now (not audited) |
//! | `STATUS_EACCES` | START: the caller may not spawn, or lacks a grant it names or the installed app would get, or the installed app asks for a grant its installer did not allow (each audited) |
//! | `STATUS_EAGAIN` | START: the kernel's child table or scheduler is full, another installed app is loading, or a running program has the installed app's number under another name |
//! | `STATUS_ETIMEDOUT` | START: reading the installed app took longer than the kernel allows (10 s) |
//! | `STATUS_EBADF` | WAIT, BIND_WAKE, STOP: not a handle of a child the caller started, or already released |
//! | `STATUS_EINVAL` | an unknown op or grant bit, a reserved register non-zero, a malformed name or argument block; START: an installed app whose record or package fails the kernel's checks, or cannot be read, or any app while another installed app's record cannot be read |
//!
//! **Installed apps (#446).** A name the program table does not have is looked up in the apps
//! folder ([`crate::apps`]). The kernel reads the app's install record and package itself,
//! checks them, and starts the app with the grants its package's manifest asks for, every one
//! of which its install record must allow, the caller must hold, and (#448) the caller must name
//! in the grant bits it passes: those bound what the app may get, and the app gets only what its
//! manifest asks for within them. A manifest grant outside them refuses the start (audited,
//! `grant-not-held`); none is silently dropped. Its program number is
//! its install record's, above [`PROGRAM_BUILTIN_MAX`]. While the kernel reads, START blocks.
//!
//! **Queued start (#578).** A caller that must not block (the desktop shell, which has to keep
//! reading its compositor connection) asks with `START_QUEUED` instead. It takes START's
//! registers, and the kernel copies and checks them, makes every refusal and audit record START
//! makes, and takes a place in the loader's line exactly as START does; but it returns at once,
//! with a refusal or a [`LoadTicket`]. `BIND_LOAD` has the kernel set a work-set bit when the ticket's outcome
//! is known, or might have moved on (a read of the package completed, the loader became free,
//! the storage service went away, a deadline passed), and at once if it already is.
//! `LOAD_RESULT` takes the next step of the start without blocking and answers
//! [`SPAWN_LOAD_PENDING`], or what START would have returned: a [`ChildHandle`] or a status. The
//! ticket is released once it has answered anything but pending. A caller holds at most
//! [`SPAWN_TICKETS_PER_CALLER`] ticket at a time, and while it holds one that is pending it may
//! not also START an installed app (`STATUS_EAGAIN`); a ticket is withdrawn, with its place in
//! the line and its load, when its caller ends.
//!
//! ```text
//! | Register | START_QUEUED (rdi = 4) | BIND_LOAD (rdi = 5) | LOAD_RESULT (rdi = 6) |
//! | rsi      | as START               | ticket              | ticket                |
//! | rdx      | as START               | work-set id         | 0                     |
//! | r10      | as START               | work-set bit 0..=31 | 0                     |
//! | r8       | as START               | 0                   | 0                     |
//! | r9       | as START               | 0                   | 0                     |
//! ```
//!
//! START_QUEUED makes START's first checks before it issues a ticket, and a refusal there is
//! its answer, with START's status and audit record and no ticket:
//!
//! - `STATUS_EINVAL`: an unknown grant bit, a malformed name or argument block, or both console
//!   stream grants named;
//! - `STATUS_EACCES`: the caller may not spawn, or names a grant it does not hold (audited).
//!
//! Then it returns `STATUS_EAGAIN` when the caller already holds a ticket or is in a START of an
//! installed app, or as many tickets are pending as the loader's line has places (8, at most 4
//! for one manifest row). Otherwise it returns a ticket. Every other outcome START has arrives
//! through LOAD_RESULT, with START's status and audit record: a [`ChildHandle`] (a program-table
//! program is started at once, and its handle waits there), `STATUS_ENOENT`, `STATUS_EIO`,
//! `STATUS_EAGAIN`, `STATUS_ETIMEDOUT`, `STATUS_EINVAL` for an installed app's record or package
//! or another app's unreadable record, and `STATUS_EACCES` for its grants. Each time a queued
//! start asks for the loader, the kernel checks again what a waiting START checks when it asks
//! again (the caller may still pass on the grants it named, the child table has room, the storage
//! service is there) and refuses it the same way. A queued start's load begins only in its
//! caller's own LOAD_RESULT: when the loader frees with it first in line, the kernel keeps the
//! turn for it and sets its bit. The kept turn and the load share one load's time: the load must
//! end 10 s after the loader freed. A turn not taken by then is given up, and the start ends with
//! `STATUS_ETIMEDOUT` there and then. A ticket whose outcome is known but unread holds no place in
//! the line and counts toward neither bound; it is released when read or when its caller ends.
//!
//! BIND_LOAD returns 0. LOAD_RESULT and BIND_LOAD return `STATUS_EBADF` for a ticket that is not
//! the caller's or has been released.
//!
//! The child reads its pid, its console handle and its arguments from the
//! [`ProgramLaunchPage`] the kernel maps at [`PROGRAM_LAUNCH_PAGE_ADDRESS`]. It ends with the
//! native exit trap (`int 0x80`), with its exit code in `rdi`.

use crate::status::is_status;

pub const SYSCALL_NR_SPAWN: u64 = 30;

/// `rdi` op: start a program.
pub const SPAWN_OP_START: u64 = 0;
/// `rdi` op: how a child is doing; releases the handle of an ended child.
pub const SPAWN_OP_WAIT: u64 = 1;
/// `rdi` op: set a work-set bit when a child ends.
pub const SPAWN_OP_BIND_WAKE: u64 = 2;
/// `rdi` op: end a running child.
pub const SPAWN_OP_STOP: u64 = 3;
/// `rdi` op (#578): START without blocking; returns a [`LoadTicket`].
pub const SPAWN_OP_START_QUEUED: u64 = 4;
/// `rdi` op (#578): set a work-set bit when a ticket's start may have moved on.
pub const SPAWN_OP_BIND_LOAD: u64 = 5;
/// `rdi` op (#578): the next step of a ticket's start, without blocking.
pub const SPAWN_OP_LOAD_RESULT: u64 = 6;

/// What LOAD_RESULT answers while a queued start has no outcome yet (#578): the `Pending`
/// status, which START itself never returns.
pub const SPAWN_LOAD_PENDING: u64 = crate::status::Status::Pending.raw();

/// Most tickets (#578) one caller holds at a time.
pub const SPAWN_TICKETS_PER_CALLER: usize = 1;

/// Names one queued start for the process that asked for it (#578): the kernel's serial for
/// the start, never 0. A ticket is the caller's alone; another process gets `STATUS_EBADF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LoadTicket(u32);

impl LoadTicket {
    /// `None` for 0.
    pub const fn new(serial: u32) -> Option<Self> {
        if serial == 0 {
            None
        } else {
            Some(Self(serial))
        }
    }

    /// `None` for a status or a value no [`Self::new`] makes.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        if raw > u32::MAX as u64 {
            return None;
        }
        Self::new(raw as u32)
    }

    pub const fn raw(self) -> u64 {
        self.0 as u64
    }
}

/// Longest program name, in bytes: printable ASCII without spaces.
pub const PROGRAM_NAME_MAX: usize = 32;

// --- program identity (#478) -------------------------------------------------------------
//
// A spawned program carries its own identity in the audit log and the privacy ledger, as well
// as the manifest row that started it (its root ancestor's). The kernel stamps it from its own
// spawn record; a program cannot name or change it.
//
// What identifies a program is its name: the program-table name today
// (`clean_slate_service_fixtures::native_programs`, [`valid_program_name`]), and the package
// name once apps are installed from disk (#446). Records carry it as a program number. Within
// one image a number names exactly one program: a table entry's number is fixed with its name
// in the table ([`PROGRAM_BUILTIN_MAX`] and below); an installed package will be given one
// above it when it is installed, kept with its package name. Across images the ledger does not
// rely on a number keeping its name (#525): the audit service keeps the name next to the
// number in the ledger index, and when the program table names a number differently from the
// summary it has, it closes that summary (its activity stays under the old name) and files the
// number's new activity in a summary under the new name.
//
// The number travels in the app word every ledger record already carries (the kernel-attested
// app, `TrustedCaller::domain`): the row id in bits 0..32, the program number in bits 32..48,
// and bits 48..64 zero. A row's own instance has program 0, so its app is its row id exactly
// as before. An app word with any of bits 48..64 set (the self-test app, `u64::MAX`) is opaque:
// it has no row or program part.

/// #446: why the kernel refused to start an installed app, as the `count` of its audit record.
///
/// Every refused start of an installed app is audited once, charged to the caller: kind
/// `Authorize`, actor the caller, resource the caller's own process, and `handle` the app word
/// the app would have run as (the caller's row and the app's program number, or the row alone
/// when no record gave a number). A grant the install record did not allow, or one the caller
/// does not hold, is refused `grant-not-held` with the missing package grant id bits as
/// `count`; every other refusal is `invalid-request` with one of these codes as `count`.
pub mod package_refusal {
    /// The install record does not decode.
    pub const RECORD: u64 = 1;
    /// The record names another app.
    pub const RECORD_NAME: u64 = 2;
    /// The name is reserved, a program-table name, or another installed app's, in any case.
    pub const NAME_CLASH: u64 = 3;
    /// Another install record has the same program number.
    pub const PROGRAM_SHARED: u64 = 4;
    /// The package is not the length the record states.
    pub const PACKAGE_LENGTH: u64 = 5;
    /// The package checker refused the package (truncated, damaged hash, bad layout).
    pub const PACKAGE: u64 = 6;
    /// The package's hash is not the one the record states.
    pub const HASH_MISMATCH: u64 = 7;
    /// The manifest names another app.
    pub const MANIFEST_NAME: u64 = 8;
    /// The manifest asks for other grants than the record says it requested.
    pub const REQUESTED_MISMATCH: u64 = 9;
    /// A grant no installed program can hold.
    pub const GRANT_UNSUPPORTED: u64 = 10;
    /// Both a console port stream and the console session.
    pub const CONSOLE_CLIENT_AND_SESSION: u64 = 11;
    /// A windowed app.
    pub const WINDOW: u64 = 12;
    /// Not linked at the program address.
    pub const LOAD_BASE: u64 = 13;
    /// The image reaches the launch page.
    pub const IMAGE_SPAN: u64 = 14;
    /// More heap pages than an installed app may have.
    pub const HEAP: u64 = 15;
    /// More stack pages than an installed app may have.
    pub const STACK: u64 = 16;
    /// A running program has the number under another name.
    pub const PROGRAM_IN_USE: u64 = 17;
    /// The record is there but a file could not be read whole, or another installed app's
    /// record could not be read, so the name and number checks could not be made.
    pub const UNREADABLE: u64 = 18;
    /// The manifest asks for more heap or stack pages than the install record approved (#563).
    pub const MEMORY_NOT_APPROVED: u64 = 19;
}

/// Highest program number a program-table entry may have; installed packages (#446) are given
/// numbers above it.
pub const PROGRAM_BUILTIN_MAX: u16 = 0x7fff;

const APP_PROGRAM_SHIFT: u32 = 32;
const APP_ROW_MASK: u64 = 0xffff_ffff;

/// Whether `app` has the row and program parts described above.
const fn app_is_structured(app: u64) -> bool {
    app >> 48 == 0
}

/// The app word of program `program` started (directly or through other programs) by an
/// instance of the manifest row `row`; `row` itself when `program` is 0. A row id that does not
/// fit 32 bits is returned as it is.
pub const fn app_with_program(row: u64, program: u16) -> u64 {
    if row > APP_ROW_MASK {
        return row;
    }
    row | ((program as u64) << APP_PROGRAM_SHIFT)
}

/// The manifest row part of `app`: what per-row policy (the network policy, #221 stage E) is
/// keyed by.
pub const fn app_row(app: u64) -> u64 {
    if app_is_structured(app) {
        app & APP_ROW_MASK
    } else {
        app
    }
}

/// The program number in `app`, or 0 for a row's own instance or an opaque app.
pub const fn app_program(app: u64) -> u16 {
    if app_is_structured(app) {
        (app >> APP_PROGRAM_SHIFT) as u16
    } else {
        0
    }
}
/// Most arguments one child is given.
pub const SPAWN_ARGS_MAX: usize = 16;
/// Largest argument block, in bytes, terminators included.
pub const SPAWN_ARGV_MAX_BYTES: usize = 1024;

/// Grants a caller passes on to a child. Each bit stands for one manifest grant and gives the
/// child exactly what that grant gives a row; a caller may name only bits it holds itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SpawnGrants(u64);

impl SpawnGrants {
    /// `Grant::Console`: a kernel console line capability, written into the launch page.
    pub const CONSOLE: Self = Self(1 << 0);
    /// `Grant::ConsoleClient`: a console stream framed on serial.
    pub const CONSOLE_CLIENT: Self = Self(1 << 1);
    /// `Grant::ConsoleSession`: console streams that belong to the console session, so the
    /// child's output goes to the session's front end (the terminal) with the caller's.
    pub const CONSOLE_SESSION: Self = Self(1 << 2);
    /// `Grant::NativeNetworkClient`: network client authority; the child counts as the
    /// caller's app for the per-app network policy.
    pub const NETWORK_CLIENT: Self = Self(1 << 3);
    /// `Grant::NativeSpawn`: the child may start programs too.
    pub const SPAWN: Self = Self(1 << 4);

    const ALL: u64 = (1 << 5) - 1;

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    /// `None` when `bits` names a grant this ABI does not define.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !Self::ALL != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The bits of `self` that `held` does not have.
    pub const fn missing_from(self, held: Self) -> Self {
        Self(self.0 & !held.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Names a child for the process that started it: the child's pid in the low 32 bits and the
/// kernel's serial for the start, never 0, above them. A handle is the caller's alone; another
/// process gets `STATUS_EBADF` for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChildHandle(u64);

impl ChildHandle {
    /// Largest serial; keeps every handle below the status range.
    pub const MAX_SERIAL: u32 = 0x7fff_ffff;

    /// `None` for a pid above `u32::MAX` or a serial of 0 or above [`Self::MAX_SERIAL`].
    pub const fn new(pid: u64, serial: u32) -> Option<Self> {
        if pid > u32::MAX as u64 || serial == 0 || serial > Self::MAX_SERIAL {
            return None;
        }
        Some(Self(((serial as u64) << 32) | pid))
    }

    /// `None` for a status or a value no [`Self::new`] makes.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        if is_status(raw) {
            return None;
        }
        Self::new(raw & 0xffff_ffff, (raw >> 32) as u32)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn pid(self) -> u64 {
        self.0 & 0xffff_ffff
    }

    pub const fn serial(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// A child's state, as WAIT returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildStatus {
    /// Still running.
    Running,
    /// Ended through the exit trap with this code.
    Exited(u32),
    /// Ended by a CPU exception with this vector (6 for `ud2`, 14 for a page fault).
    Faulted(u8),
    /// Ended by STOP.
    Stopped,
}

const STATUS_TAG_SHIFT: u32 = 40;
const TAG_RUNNING: u64 = 1;
const TAG_EXITED: u64 = 2;
const TAG_FAULTED: u64 = 3;
const TAG_STOPPED: u64 = 4;

impl ChildStatus {
    pub const fn encode(self) -> u64 {
        match self {
            Self::Running => TAG_RUNNING << STATUS_TAG_SHIFT,
            Self::Exited(code) => (TAG_EXITED << STATUS_TAG_SHIFT) | code as u64,
            Self::Faulted(vector) => (TAG_FAULTED << STATUS_TAG_SHIFT) | vector as u64,
            Self::Stopped => TAG_STOPPED << STATUS_TAG_SHIFT,
        }
    }

    /// `None` for a status or any other value.
    pub const fn decode(raw: u64) -> Option<Self> {
        if is_status(raw) {
            return None;
        }
        let payload = raw & ((1 << STATUS_TAG_SHIFT) - 1);
        match raw >> STATUS_TAG_SHIFT {
            TAG_RUNNING if payload == 0 => Some(Self::Running),
            TAG_EXITED if payload <= u32::MAX as u64 => Some(Self::Exited(payload as u32)),
            TAG_FAULTED if payload <= u8::MAX as u64 => Some(Self::Faulted(payload as u8)),
            TAG_STOPPED if payload == 0 => Some(Self::Stopped),
            _ => None,
        }
    }
}

/// Where the kernel maps a child's [`ProgramLaunchPage`]: 1 MiB above the code address, as the
/// service images' bootstrap pages.
pub const PROGRAM_LAUNCH_PAGE_ADDRESS: u64 = 0x0000_4000_0010_0000;
/// `console_handle` when the child was not given [`SpawnGrants::CONSOLE`].
pub const PROGRAM_NO_CONSOLE: u64 = u64::MAX;

/// What a child reads at [`PROGRAM_LAUNCH_PAGE_ADDRESS`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramLaunchPage {
    pub self_pid: u64,
    /// `IPC_SEND` handle on the kernel console, or [`PROGRAM_NO_CONSOLE`].
    pub console_handle: u64,
    /// The grants the child was given.
    pub grants: u64,
    /// Arguments in `argv`.
    pub argc: u64,
    /// Bytes of `argv` in use.
    pub argv_len: u64,
    /// The argument block: each argument followed by one NUL.
    pub argv: [u8; SPAWN_ARGV_MAX_BYTES],
}

const _: () = assert!(core::mem::size_of::<ProgramLaunchPage>() <= 4096);

impl ProgramLaunchPage {
    /// A page for `pid` with `argv`, which [`validate_argv`] has accepted.
    pub fn new(pid: u64, console_handle: u64, grants: SpawnGrants, argv: &[u8]) -> Option<Self> {
        let argc = validate_argv(argv).ok()?;
        let mut page = Self {
            self_pid: pid,
            console_handle,
            grants: grants.bits(),
            argc: argc as u64,
            argv_len: argv.len() as u64,
            argv: [0; SPAWN_ARGV_MAX_BYTES],
        };
        page.argv[..argv.len()].copy_from_slice(argv);
        Some(page)
    }

    /// The argument block, or an empty one if the page is inconsistent.
    pub fn argv_block(&self) -> &[u8] {
        let len = usize::try_from(self.argv_len).unwrap_or(usize::MAX);
        match self.argv.get(..len) {
            Some(block) if validate_argv(block).is_ok() => block,
            _ => &[],
        }
    }

    pub fn args(&self) -> Args<'_> {
        Args::new(self.argv_block())
    }

    pub const fn console(&self) -> Option<u64> {
        if self.console_handle == PROGRAM_NO_CONSOLE {
            None
        } else {
            Some(self.console_handle)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgvError {
    /// More than [`SPAWN_ARGV_MAX_BYTES`].
    TooLong,
    /// More than [`SPAWN_ARGS_MAX`] arguments.
    TooMany,
    /// The block does not end with a NUL.
    Unterminated,
    /// An argument holds a NUL (when encoding).
    InteriorNul,
}

/// The number of arguments in `block`, each followed by one NUL. An empty block has none.
pub const fn validate_argv(block: &[u8]) -> Result<usize, ArgvError> {
    if block.len() > SPAWN_ARGV_MAX_BYTES {
        return Err(ArgvError::TooLong);
    }
    if block.is_empty() {
        return Ok(0);
    }
    if block[block.len() - 1] != 0 {
        return Err(ArgvError::Unterminated);
    }
    let mut count = 0;
    let mut index = 0;
    while index < block.len() {
        if block[index] == 0 {
            count += 1;
        }
        index += 1;
    }
    if count > SPAWN_ARGS_MAX {
        return Err(ArgvError::TooMany);
    }
    Ok(count)
}

/// Writes `args` into `out` as an argument block and returns its length.
pub fn encode_argv<A: AsRef<[u8]>>(args: &[A], out: &mut [u8]) -> Result<usize, ArgvError> {
    if args.len() > SPAWN_ARGS_MAX {
        return Err(ArgvError::TooMany);
    }
    let mut len = 0;
    for arg in args {
        let arg = arg.as_ref();
        if arg.contains(&0) {
            return Err(ArgvError::InteriorNul);
        }
        let end = len + arg.len() + 1;
        if end > SPAWN_ARGV_MAX_BYTES || end > out.len() {
            return Err(ArgvError::TooLong);
        }
        out[len..end - 1].copy_from_slice(arg);
        out[end - 1] = 0;
        len = end;
    }
    Ok(len)
}

/// The arguments of a validated block, in order.
#[derive(Clone, Debug)]
pub struct Args<'a> {
    rest: &'a [u8],
}

impl<'a> Args<'a> {
    pub const fn new(block: &'a [u8]) -> Self {
        Self { rest: block }
    }
}

impl<'a> Iterator for Args<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let end = self.rest.iter().position(|byte| *byte == 0)?;
        let (arg, rest) = self.rest.split_at(end);
        self.rest = &rest[1..];
        Some(arg)
    }
}

/// Whether `name` can name a program: 1..=[`PROGRAM_NAME_MAX`] bytes of printable ASCII
/// without spaces.
pub const fn valid_program_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > PROGRAM_NAME_MAX {
        return false;
    }
    let mut index = 0;
    while index < name.len() {
        if !name[index].is_ascii_graphic() {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{STATUS_EACCES, STATUS_EBADF, STATUS_ENOENT};

    #[test]
    fn syscall_number_follows_power_stop_resources_and_health() {
        // 26 power (#372), 27 stop (#373), 28 resources (#379), 29 health (#376).
        assert_eq!(SYSCALL_NR_SPAWN, 30);
        assert_ne!(
            SYSCALL_NR_SPAWN,
            crate::service_stop::SYSCALL_NR_SERVICE_STOP
        );
    }

    #[test]
    fn grants_reject_unknown_bits_and_report_what_is_missing() {
        assert_eq!(SpawnGrants::from_bits(1 << 5), None);
        assert_eq!(SpawnGrants::from_bits(u64::MAX), None);
        let all = SpawnGrants::CONSOLE
            .union(SpawnGrants::CONSOLE_CLIENT)
            .union(SpawnGrants::CONSOLE_SESSION)
            .union(SpawnGrants::NETWORK_CLIENT)
            .union(SpawnGrants::SPAWN);
        assert_eq!(SpawnGrants::from_bits(all.bits()), Some(all));
        let held = SpawnGrants::CONSOLE_SESSION.union(SpawnGrants::SPAWN);
        let asked = SpawnGrants::CONSOLE_SESSION.union(SpawnGrants::NETWORK_CLIENT);
        assert_eq!(asked.missing_from(held), SpawnGrants::NETWORK_CLIENT);
        assert!(SpawnGrants::CONSOLE_SESSION.missing_from(held).is_empty());
    }

    #[test]
    fn handles_round_trip_and_never_look_like_a_status() {
        let handle = ChildHandle::new(42, 7).unwrap();
        assert_eq!(handle.pid(), 42);
        assert_eq!(handle.serial(), 7);
        assert_eq!(ChildHandle::from_raw(handle.raw()), Some(handle));
        let top = ChildHandle::new(u64::from(u32::MAX), ChildHandle::MAX_SERIAL).unwrap();
        assert!(!is_status(top.raw()));
        assert_eq!(ChildHandle::new(1, 0), None);
        assert_eq!(ChildHandle::new(1 << 32, 1), None);
        assert_eq!(ChildHandle::new(1, ChildHandle::MAX_SERIAL + 1), None);
        for status in [STATUS_EACCES, STATUS_EBADF, STATUS_ENOENT, 0] {
            assert_eq!(ChildHandle::from_raw(status), None);
        }
    }

    /// #578: a ticket is never 0 and never a status, and pending is no handle and no status
    /// START returns.
    #[test]
    fn tickets_round_trip_and_pending_is_its_own_answer() {
        let ticket = LoadTicket::new(9).unwrap();
        assert_eq!(LoadTicket::from_raw(ticket.raw()), Some(ticket));
        assert_eq!(LoadTicket::new(0), None);
        assert_eq!(LoadTicket::from_raw(1 << 32), None);
        assert!(!is_status(LoadTicket::new(u32::MAX).unwrap().raw()));
        for status in [STATUS_EACCES, STATUS_EBADF, SPAWN_LOAD_PENDING] {
            assert_eq!(LoadTicket::from_raw(status), None);
        }
        assert!(is_status(SPAWN_LOAD_PENDING));
        assert_eq!(ChildHandle::from_raw(SPAWN_LOAD_PENDING), None);
        assert_eq!(
            [
                SPAWN_OP_START_QUEUED,
                SPAWN_OP_BIND_LOAD,
                SPAWN_OP_LOAD_RESULT
            ],
            [4, 5, 6]
        );
    }

    #[test]
    fn child_status_round_trips_and_refuses_other_words() {
        for status in [
            ChildStatus::Running,
            ChildStatus::Exited(0),
            ChildStatus::Exited(u32::MAX),
            ChildStatus::Faulted(6),
            ChildStatus::Stopped,
        ] {
            assert_eq!(ChildStatus::decode(status.encode()), Some(status));
            assert!(!is_status(status.encode()));
        }
        assert_eq!(ChildStatus::decode(0), None);
        assert_eq!(ChildStatus::decode(STATUS_EBADF), None);
        assert_eq!(ChildStatus::decode((3 << 40) | 256), None);
        assert_eq!(ChildStatus::decode((9 << 40) | 1), None);
    }

    #[test]
    fn argument_blocks_encode_validate_and_iterate() {
        let mut block = [0u8; SPAWN_ARGV_MAX_BYTES];
        let len = encode_argv(&["one", "two", ""], &mut block).unwrap();
        assert_eq!(&block[..len], b"one\0two\0\0");
        assert_eq!(validate_argv(&block[..len]), Ok(3));
        let args: Vec<&[u8]> = Args::new(&block[..len]).collect();
        assert_eq!(args, [&b"one"[..], b"two", b""]);
        assert_eq!(validate_argv(b""), Ok(0));
        assert_eq!(validate_argv(b"one"), Err(ArgvError::Unterminated));
        assert_eq!(
            encode_argv(&["a\0b"], &mut block),
            Err(ArgvError::InteriorNul)
        );
        let many = ["x"; SPAWN_ARGS_MAX + 1];
        assert_eq!(encode_argv(&many, &mut block), Err(ArgvError::TooMany));
        assert_eq!(
            validate_argv(&[0u8; SPAWN_ARGS_MAX + 1]),
            Err(ArgvError::TooMany)
        );
        let long = [b'a'; SPAWN_ARGV_MAX_BYTES];
        assert_eq!(
            encode_argv(&[&long[..]], &mut block),
            Err(ArgvError::TooLong)
        );
        assert_eq!(
            validate_argv(&[0u8; SPAWN_ARGV_MAX_BYTES + 1]),
            Err(ArgvError::TooLong)
        );
    }

    #[test]
    fn launch_page_carries_the_arguments_and_console() {
        let page = ProgramLaunchPage::new(9, 5, SpawnGrants::CONSOLE, b"one\0two\0").unwrap();
        assert_eq!(page.argc, 2);
        assert_eq!(page.console(), Some(5));
        let args: Vec<&[u8]> = page.args().collect();
        assert_eq!(args, [&b"one"[..], b"two"]);
        let none =
            ProgramLaunchPage::new(9, PROGRAM_NO_CONSOLE, SpawnGrants::empty(), b"").unwrap();
        assert_eq!(none.console(), None);
        assert_eq!(none.args().count(), 0);
        assert!(ProgramLaunchPage::new(9, 5, SpawnGrants::empty(), b"open").is_none());
        let mut broken = page;
        broken.argv_len = 3;
        assert_eq!(broken.args().count(), 0);
    }

    #[test]
    fn program_names_are_short_printable_words() {
        assert!(valid_program_name(b"hello"));
        assert!(!valid_program_name(b""));
        assert!(!valid_program_name(b"two words"));
        assert!(!valid_program_name(&[b'a'; PROGRAM_NAME_MAX + 1]));
        assert!(valid_program_name(&[b'a'; PROGRAM_NAME_MAX]));
        assert!(!valid_program_name(b"tab\t"));
    }

    #[test]
    fn an_app_word_holds_its_row_and_program_and_a_row_alone_is_unchanged() {
        let app = app_with_program(0x5400, 2);
        assert_eq!(app, 0x2_0000_5400);
        assert_eq!((app_row(app), app_program(app)), (0x5400, 2));
        assert_eq!(app_with_program(0x5400, 0), 0x5400);
        assert_eq!((app_row(0x5400), app_program(0x5400)), (0x5400, 0));
        let installed = app_with_program(0xffff_ffff, u16::MAX);
        assert_eq!(
            (app_row(installed), app_program(installed)),
            (0xffff_ffff, u16::MAX)
        );
        // The self-test app is opaque, and so is a row id too wide to share the word.
        assert_eq!((app_row(u64::MAX), app_program(u64::MAX)), (u64::MAX, 0));
        assert_eq!(app_with_program(1 << 40, 3), 1 << 40);
    }
}
