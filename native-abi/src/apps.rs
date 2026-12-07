//! Installed native apps (#447, epic #443): the apps folder's layout and the install record.
//!
//! The apps folder is the store folder [`APPS_FOLDER_NAME`] in the store's root, fixed id
//! [`APPS_DIRECTORY_ID`] (one of [`crate::directory::FOLDER_DIRECTORIES`]). The storage
//! service makes it when it starts, keeps it from being removed, renamed or shadowed like
//! home, and holds it to [`APPS_MAX_BYTES`] and [`APPS_MAX_OBJECTS`]. Only `Grant::AppInstaller`
//! gives a capability on it (root `READ | WRITE | DIRECTORY`, handed to the native shell rows
//! in the launch page's `apps_handle`); a home capability, or a folder handle opened under
//! home, reaches nothing in it, because the service serves a store id only within the folder
//! the request's capability names.
//!
//! For an installed package named `NAME` the folder holds two files, and one more file for
//! the whole folder:
//!
//! - `NAME.csapp` ([`PACKAGE_SUFFIX`]): the package's bytes, as installed;
//! - `NAME.app` ([`RECORD_SUFFIX`]): its install record, [`INSTALL_RECORD_BYTES`] bytes
//!   ([`InstallRecord`]);
//! - [`PROGRAM_MARK_FILE`]: the program numbers' high-water mark, [`PROGRAM_MARK_BYTES`] bytes
//!   ([`ProgramMark`]).
//!
//! **Installing**, in this order, each step committed before the next:
//!
//! 1. The installer claims `NAME` by creating `NAME.app` empty. Creating a file whose name is
//!    taken fails, so of two installs of one name only one gets past this step.
//! 2. It takes a program number ([`next_program`]) and writes the mark one past it, so a
//!    crash after this step skips the number and never gives it out again.
//! 3. It writes `NAME.csapp`. A package already under the name without a record (an
//!    install that stopped part way) holds the name: the installer refuses the name until
//!    `app remove NAME` clears it, and replaces a package only when one appears between its
//!    listing and its claim.
//! 4. It writes the record's bytes into `NAME.app`.
//!
//! **Removing** deletes `NAME.app` first, then `NAME.csapp`; the mark stays.
//!
//! **Installed** means: `NAME.app` decodes, `NAME.csapp` exists with the record's length,
//! and the package's SHA-256 is the record's. Anything else under a name (an empty or damaged
//! record, a missing or changed package, a package without a record) is not installed, holds
//! the name until it is removed, and is reported as damaged.
//!
//! **Names.** An app's name is never one the system already uses for something else
//! ([`reserved_app_name`]: the program table's programs and the manifest rows' and images'
//! names, as `ps`, `apps` and the ledger show them), and never another installed app's,
//! compared ASCII case-insensitively ([`same_app_name`]), so a name in the ledger or in `ps`
//! means one program.
//!
//! **Program numbers** are never reused on a store: each install takes the number after the
//! highest one ever given (the mark), or after the highest one in any record if that is
//! higher (a missing or damaged mark), from [`PROGRAM_INSTALLED_MIN`] up. Once `u16::MAX` has
//! been given, no app can be installed on that store again ([`next_program`] is `None`):
//! 32,768 installs per store, reinstalls of a name included. The installer reads the mark
//! again after its claim and never writes a mark lower than the one on the store.
//!
//! The record, little-endian, fixed size:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | magic [`INSTALL_RECORD_MAGIC`] |
//! | 8 | format version: [`INSTALL_RECORD_VERSION`] (2), or [`INSTALL_RECORD_VERSION_1`] |
//! | 9 | name length, 1 to [`APP_NAME_MAX`] |
//! | 10..12 | program number (`u16`), [`PROGRAM_INSTALLED_MIN`] or above |
//! | 12..18 | the app's version: major, minor, patch (`u16` each) |
//! | 18..24 | reserved, zero |
//! | 24..32 | requested grants (`u64`): bit `n` is the package grant id `n` |
//! | 32..40 | allowed grants (`u64`), a subset of the requested ones and of [`INSTALLABLE_GRANTS`] |
//! | 40..44 | package length in bytes (`u32`), 1 to [`APPS_MAX_BYTES`] |
//! | 44..46 | version 2: approved heap pages (`u16`), 0 to [`APPROVED_HEAP_PAGES_MAX`]; version 1: zero |
//! | 46..48 | version 2: approved stack pages (`u16`), 0 to [`APPROVED_STACK_PAGES_MAX`]; version 1: zero |
//! | 48..80 | the package's SHA-256 (the hash its header holds) |
//! | 80..112 | name, zero-padded |
//! | 112..128 | reserved, zero |
//!
//! **Approved memory** (#563). A version 2 record states the heap and stack pages the person
//! installing saw and approved: the installer writes the manifest's own figures, and the
//! kernel refuses to start a package whose manifest asks for more than its record approved
//! (a changed package is refused earlier, by its hash, so this catches a record approving less
//! than its own package asks for). Only version 2 records are written: the storage service
//! refuses a new version 1 record in the apps folder (#561 review). A
//! version 1 record (written before #563) approved no figure: it still decodes, with
//! [`InstallRecord::memory`] `None`, and the kernel starts it within the installed-app caps
//! alone ([`APPROVED_HEAP_PAGES_MAX`], [`APPROVED_STACK_PAGES_MAX`]), the only limit there was
//! when it was installed. `app list` shows such a record's memory as not recorded.
//!
//! The grant bits use the package format's grant ids (`clean_slate_package::GrantId`, 1 to
//! [`GRANT_ID_MAX`]); bit 0 and the bits above [`GRANT_ID_MAX`] are always clear.
//!
//! The mark, little-endian, fixed size:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | magic [`PROGRAM_MARK_MAGIC`] |
//! | 8 | format version, [`PROGRAM_MARK_VERSION`] |
//! | 9..12 | reserved, zero |
//! | 12..16 | the next program number to give (`u32`), [`PROGRAM_INSTALLED_MIN`] to `0x1_0000` (every number given) |

use crate::object::FOLDER_NAME_MAX;
use crate::spawn::{valid_program_name, PROGRAM_BUILTIN_MAX};

/// The apps folder (#447): the folder [`APPS_FOLDER_NAME`] in the store's root.
/// `Grant::AppInstaller` names it by this id. Clear of home and its folders (`0x4D_0000`), the
/// storage probe (`0x4E_0000`) and the audit store (`0x4F_0000`).
pub const APPS_DIRECTORY_ID: u64 = 0x0050_0000;
/// The apps folder's name in the store's root.
pub const APPS_FOLDER_NAME: &str = "apps";

/// Most packages installed at once.
pub const APPS_MAX_INSTALLED: usize = 16;
/// Most objects the apps folder's subtree holds: a package and a record per installed app,
/// and the program mark.
pub const APPS_MAX_OBJECTS: usize = 2 * APPS_MAX_INSTALLED + 1;
/// Most bytes the apps folder's subtree holds, packages and records together. It comes out
/// of the storage service's live-byte budget beside home (`store::service::HOME_MAX_BYTES`).
pub const APPS_MAX_BYTES: u64 = 160 * 1024;

/// The package file's suffix: `NAME.csapp`.
pub const PACKAGE_SUFFIX: &[u8] = b".csapp";
/// The install record file's suffix: `NAME.app`.
pub const RECORD_SUFFIX: &[u8] = b".app";
/// Longest installable app name: `NAME.csapp` must fit a folder name.
pub const APP_NAME_MAX: usize = FOLDER_NAME_MAX - PACKAGE_SUFFIX.len();

/// The lowest program number an installed package is given: above every program-table
/// number (`PROGRAM_BUILTIN_MAX`).
pub const PROGRAM_INSTALLED_MIN: u16 = PROGRAM_BUILTIN_MAX + 1;

/// The program numbers' high-water mark's file in the apps folder. Not an app's file name:
/// it has neither suffix.
pub const PROGRAM_MARK_FILE: &[u8] = b"programs.next";
/// The first bytes of the mark.
pub const PROGRAM_MARK_MAGIC: [u8; 8] = *b"CSAPPNXT";
/// The only mark format version this crate reads and writes.
pub const PROGRAM_MARK_VERSION: u8 = 1;
/// Bytes of the mark.
pub const PROGRAM_MARK_BYTES: usize = 16;
/// The mark's value once every program number has been given.
pub const PROGRAM_NUMBERS_END: u32 = u16::MAX as u32 + 1;

/// The first bytes of every install record.
pub const INSTALL_RECORD_MAGIC: [u8; 8] = *b"CSAPPREC";
/// The record format version the installer writes: 2 since approved memory (#563).
pub const INSTALL_RECORD_VERSION: u8 = 2;
/// The first record format version, without approved memory (#447). Still read.
pub const INSTALL_RECORD_VERSION_1: u8 = 1;
/// Most heap pages (native memory budget) an installed app may ask for and a record may
/// approve: 1 MiB. The kernel refuses a package asking for more, whatever its record says.
pub const APPROVED_HEAP_PAGES_MAX: u16 = 256;
/// Most user stack pages an installed app may ask for and a record may approve: 64 KiB.
pub const APPROVED_STACK_PAGES_MAX: u16 = 16;
/// Bytes of an install record.
pub const INSTALL_RECORD_BYTES: usize = 128;

/// The highest grant id of the package format (`clean_slate_package::GrantId::LedgerReader`).
pub const GRANT_ID_MAX: u8 = 11;
/// Every grant id the package format defines, as record bits.
pub const KNOWN_GRANTS: u64 = ((1u64 << (GRANT_ID_MAX + 1)) - 1) & !1;
/// The grant ids an installed app may ever be allowed: the grants a parent can pass to a
/// program it starts (`crate::spawn::SpawnGrants`), Console (1), ConsoleClient (2),
/// ConsoleSession (3), NetworkClient (4, `Grant::NativeNetworkClient`) and Spawn (9,
/// `Grant::NativeSpawn`). Any other grant is refused at install.
pub const INSTALLABLE_GRANTS: u64 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 9);

const NAME_AT: usize = 80;
const HASH_AT: usize = 48;
/// Bytes of the package SHA-256.
pub const PACKAGE_HASH_BYTES: usize = 32;

const _: () = assert!(APP_NAME_MAX == 26);
const _: () = assert!(NAME_AT + FOLDER_NAME_MAX <= INSTALL_RECORD_BYTES);
const _: () = assert!(HASH_AT + PACKAGE_HASH_BYTES == NAME_AT);
const _: () = assert!(INSTALLABLE_GRANTS & !KNOWN_GRANTS == 0);
const _: () = assert!(APPS_MAX_BYTES <= u32::MAX as u64);

/// Whether `name` can be installed: a program name (syscall 30's rule, printable ASCII
/// without spaces) of at most [`APP_NAME_MAX`] bytes without `/`, so `NAME.csapp` and
/// `NAME.app` are folder names.
pub const fn valid_app_name(name: &[u8]) -> bool {
    if name.len() > APP_NAME_MAX || !valid_program_name(name) {
        return false;
    }
    let mut index = 0;
    while index < name.len() {
        if name[index] == b'/' {
            return false;
        }
        index += 1;
    }
    true
}

/// A file name in the apps folder, at most [`FOLDER_NAME_MAX`] bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppFileName {
    bytes: [u8; FOLDER_NAME_MAX],
    len: usize,
}

impl AppFileName {
    fn with_suffix(name: &[u8], suffix: &[u8]) -> Option<Self> {
        if !valid_app_name(name) {
            return None;
        }
        let mut bytes = [0u8; FOLDER_NAME_MAX];
        bytes[..name.len()].copy_from_slice(name);
        bytes[name.len()..name.len() + suffix.len()].copy_from_slice(suffix);
        Some(Self {
            bytes,
            len: name.len() + suffix.len(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// `NAME.csapp`, the package file of app `name`; `None` for a name that cannot be installed.
pub fn package_file_name(name: &[u8]) -> Option<AppFileName> {
    AppFileName::with_suffix(name, PACKAGE_SUFFIX)
}

/// `NAME.app`, the install record of app `name`; `None` for a name that cannot be installed.
pub fn record_file_name(name: &[u8]) -> Option<AppFileName> {
    AppFileName::with_suffix(name, RECORD_SUFFIX)
}

/// The app whose install record file is `file`, when `file` is one (`NAME.app` with an
/// installable `NAME`).
pub fn app_of_record_file(file: &[u8]) -> Option<&[u8]> {
    let name = file.strip_suffix(RECORD_SUFFIX)?;
    valid_app_name(name).then_some(name)
}

/// The app whose package file is `file`, when `file` is one (`NAME.csapp`).
pub fn app_of_package_file(file: &[u8]) -> Option<&[u8]> {
    let name = file.strip_suffix(PACKAGE_SUFFIX)?;
    valid_app_name(name).then_some(name)
}

/// Names the system already gives to something an app could be mistaken for: the program
/// table's programs (`clean_slate_service_fixtures::native_programs`), the manifest rows'
/// launch and line names and the images' process names (what `ps`, `apps`, init's lines and
/// the ledger show), and init. `service-fixtures` checks that every shipped name is here.
pub const RESERVED_APP_NAMES: &[&str] = &[
    "hello",
    "hostile",
    "hostile-window",
    "init",
    "kernel",
    "storage",
    "network",
    "immediate-exit",
    "m3-user-test",
    "crash-service",
    "m6-fixture",
    "linux-hello",
    "shell",
    "terminal-shell",
    "compositor",
    "desktop-shell",
    "playground",
    "audit",
    "console",
    "terminal",
    "net-probe",
    "monitor",
    "documents",
    "file-picker",
    "settings",
    "settings-apply",
    "spawn-probe",
    "nsh",
];

/// Whether two app names are the same name: equal ignoring ASCII case.
pub fn same_app_name(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether `name` is one of [`RESERVED_APP_NAMES`], ignoring ASCII case: an app may not take it.
pub fn reserved_app_name(name: &[u8]) -> bool {
    RESERVED_APP_NAMES
        .iter()
        .any(|reserved| same_app_name(reserved.as_bytes(), name))
}

/// Whether `name` may be given to a new app when `installed` are the names the apps folder
/// already holds (installed or not): an installable name ([`valid_app_name`]), not reserved,
/// and not any of `installed` ignoring ASCII case.
pub fn app_name_free<'a>(name: &[u8], installed: impl IntoIterator<Item = &'a [u8]>) -> bool {
    valid_app_name(name)
        && !reserved_app_name(name)
        && !installed
            .into_iter()
            .any(|other| same_app_name(other, name))
}

/// The program number a new install gets: one past the highest number ever given on the
/// store, which is the mark's value (`mark`, `None` when the mark is missing or damaged) or
/// one past the highest number in any record (`used`), whichever is higher, and never below
/// [`PROGRAM_INSTALLED_MIN`]. `None` once `u16::MAX` has been given.
pub fn next_program(mark: Option<ProgramMark>, used: &[u16]) -> Option<u16> {
    let from_records = used
        .iter()
        .map(|program| u32::from(*program) + 1)
        .max()
        .unwrap_or(0);
    let from_mark = mark.map_or(0, |mark| mark.next);
    let next = from_records
        .max(from_mark)
        .max(u32::from(PROGRAM_INSTALLED_MIN));
    u16::try_from(next).ok()
}

/// The program numbers' high-water mark ([`PROGRAM_MARK_FILE`]): the next number to give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramMark {
    next: u32,
}

impl ProgramMark {
    /// The mark written once `program` has been given.
    pub const fn after(program: u16) -> Self {
        Self {
            next: program as u32 + 1,
        }
    }

    /// The next program number to give, [`PROGRAM_NUMBERS_END`] when none is left.
    pub const fn next(self) -> u32 {
        self.next
    }

    pub fn encode(self) -> [u8; PROGRAM_MARK_BYTES] {
        let mut out = [0u8; PROGRAM_MARK_BYTES];
        out[..8].copy_from_slice(&PROGRAM_MARK_MAGIC);
        out[8] = PROGRAM_MARK_VERSION;
        out[12..16].copy_from_slice(&self.next.to_le_bytes());
        out
    }

    /// The mark in `bytes`; `None` for anything but a whole, valid mark.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PROGRAM_MARK_BYTES
            || bytes[..8] != PROGRAM_MARK_MAGIC
            || bytes[8] != PROGRAM_MARK_VERSION
            || bytes[9..12].iter().any(|byte| *byte != 0)
        {
            return None;
        }
        let next = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        (u32::from(PROGRAM_INSTALLED_MIN)..=PROGRAM_NUMBERS_END)
            .contains(&next)
            .then_some(Self { next })
    }
}

/// Why an install record was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Not exactly [`INSTALL_RECORD_BYTES`] bytes.
    BadLength,
    BadMagic,
    /// A record format version this crate does not read.
    UnsupportedVersion(u8),
    /// A name that is not installable, or a name length that does not match its bytes.
    BadName,
    /// A program number below [`PROGRAM_INSTALLED_MIN`].
    BadProgram,
    /// A grant bit no package grant id has.
    UnknownGrant,
    /// An allowed grant the package did not ask for.
    NotRequested,
    /// An allowed grant no installed app may have ([`INSTALLABLE_GRANTS`]).
    NotInstallable,
    /// A package length of 0 or over [`APPS_MAX_BYTES`].
    BadPackageLength,
    /// A reserved byte or the name's padding is not zero.
    ReservedNotZero,
    /// Approved heap or stack pages over [`APPROVED_HEAP_PAGES_MAX`] or
    /// [`APPROVED_STACK_PAGES_MAX`].
    BadMemory,
}

/// The memory a version 2 record approved (#563): the package's heap pages (its native memory
/// budget) and user stack pages, as its manifest states them at install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovedMemory {
    pub heap_pages: u16,
    pub stack_pages: u16,
}

/// What the installer recorded for one installed package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallRecord {
    name: [u8; FOLDER_NAME_MAX],
    name_len: u8,
    /// The program number the package was given at install: it names the app in the audit
    /// log and the privacy ledger (`crate::spawn::app_with_program`).
    pub program: u16,
    /// The app's version from its package manifest: major, minor, patch.
    pub version: [u16; 3],
    /// The grants the package asks for, as grant-id bits.
    pub requested: u64,
    /// The grants the person installing it allowed, as grant-id bits.
    pub allowed: u64,
    /// The package file's length.
    pub package_len: u32,
    /// The package's SHA-256, as its header holds it.
    pub package_sha256: [u8; PACKAGE_HASH_BYTES],
    /// The memory the person installing approved (#563): `Some` for a version 2 record,
    /// `None` for a version 1 record, which approved no figure. [`Self::encode`] writes
    /// version 2 when it is `Some` and version 1 when it is `None`.
    pub memory: Option<ApprovedMemory>,
}

impl InstallRecord {
    /// A record, checked as [`Self::decode`] checks one.
    pub fn new(
        name: &[u8],
        program: u16,
        version: [u16; 3],
        requested: u64,
        allowed: u64,
        package_len: u32,
        package_sha256: [u8; PACKAGE_HASH_BYTES],
    ) -> Result<Self, RecordError> {
        if !valid_app_name(name) {
            return Err(RecordError::BadName);
        }
        let mut padded = [0u8; FOLDER_NAME_MAX];
        padded[..name.len()].copy_from_slice(name);
        let record = Self {
            name: padded,
            name_len: name.len() as u8,
            program,
            version,
            requested,
            allowed,
            package_len,
            package_sha256,
            memory: None,
        };
        record.check()?;
        Ok(record)
    }

    /// The record with `memory` approved (#563), so it encodes as version 2; checked as
    /// [`Self::decode`] checks one.
    pub fn with_memory(mut self, memory: ApprovedMemory) -> Result<Self, RecordError> {
        self.memory = Some(memory);
        self.check()?;
        Ok(self)
    }

    /// The app's name.
    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }

    fn check(&self) -> Result<(), RecordError> {
        if self.program < PROGRAM_INSTALLED_MIN {
            return Err(RecordError::BadProgram);
        }
        if (self.requested | self.allowed) & !KNOWN_GRANTS != 0 {
            return Err(RecordError::UnknownGrant);
        }
        if self.allowed & !self.requested != 0 {
            return Err(RecordError::NotRequested);
        }
        if self.allowed & !INSTALLABLE_GRANTS != 0 {
            return Err(RecordError::NotInstallable);
        }
        if self.package_len == 0 || u64::from(self.package_len) > APPS_MAX_BYTES {
            return Err(RecordError::BadPackageLength);
        }
        if self.memory.is_some_and(|memory| {
            memory.heap_pages > APPROVED_HEAP_PAGES_MAX
                || memory.stack_pages > APPROVED_STACK_PAGES_MAX
        }) {
            return Err(RecordError::BadMemory);
        }
        Ok(())
    }

    /// The record's bytes: version 2 with approved memory, version 1 without.
    pub fn encode(&self) -> [u8; INSTALL_RECORD_BYTES] {
        let mut out = [0u8; INSTALL_RECORD_BYTES];
        out[..8].copy_from_slice(&INSTALL_RECORD_MAGIC);
        out[8] = match self.memory {
            Some(memory) => {
                out[44..46].copy_from_slice(&memory.heap_pages.to_le_bytes());
                out[46..48].copy_from_slice(&memory.stack_pages.to_le_bytes());
                INSTALL_RECORD_VERSION
            }
            None => INSTALL_RECORD_VERSION_1,
        };
        out[9] = self.name_len;
        out[10..12].copy_from_slice(&self.program.to_le_bytes());
        for (index, part) in self.version.iter().enumerate() {
            let at = 12 + 2 * index;
            out[at..at + 2].copy_from_slice(&part.to_le_bytes());
        }
        out[24..32].copy_from_slice(&self.requested.to_le_bytes());
        out[32..40].copy_from_slice(&self.allowed.to_le_bytes());
        out[40..44].copy_from_slice(&self.package_len.to_le_bytes());
        out[HASH_AT..NAME_AT].copy_from_slice(&self.package_sha256);
        out[NAME_AT..NAME_AT + FOLDER_NAME_MAX].copy_from_slice(&self.name);
        out
    }

    /// Checks `bytes` as a whole record of either version. Every field is bounded: a name of 1
    /// to [`APP_NAME_MAX`] installable bytes with zero padding, a program number in the
    /// installed range, known grant bits with the allowed ones requested and installable, a
    /// package length within [`APPS_MAX_BYTES`], approved memory (version 2) within the caps,
    /// and every reserved byte zero (bytes 44..48 too in version 1).
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() != INSTALL_RECORD_BYTES {
            return Err(RecordError::BadLength);
        }
        if bytes[..8] != INSTALL_RECORD_MAGIC {
            return Err(RecordError::BadMagic);
        }
        let version = bytes[8];
        if version != INSTALL_RECORD_VERSION && version != INSTALL_RECORD_VERSION_1 {
            return Err(RecordError::UnsupportedVersion(version));
        }
        let memory_reserved = if version == INSTALL_RECORD_VERSION_1 {
            44..48
        } else {
            44..44
        };
        let reserved = [
            18..24,
            memory_reserved,
            NAME_AT + FOLDER_NAME_MAX..INSTALL_RECORD_BYTES,
        ];
        if reserved
            .into_iter()
            .any(|range| bytes[range].iter().any(|byte| *byte != 0))
        {
            return Err(RecordError::ReservedNotZero);
        }
        let name_len = usize::from(bytes[9]);
        if name_len == 0 || name_len > APP_NAME_MAX {
            return Err(RecordError::BadName);
        }
        let name_field = &bytes[NAME_AT..NAME_AT + FOLDER_NAME_MAX];
        if name_field[name_len..].iter().any(|byte| *byte != 0) {
            return Err(RecordError::ReservedNotZero);
        }
        let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let u64_at = |at: usize| {
            let mut word = [0u8; 8];
            word.copy_from_slice(&bytes[at..at + 8]);
            u64::from_le_bytes(word)
        };
        let mut package_sha256 = [0u8; PACKAGE_HASH_BYTES];
        package_sha256.copy_from_slice(&bytes[HASH_AT..NAME_AT]);
        let record = Self::new(
            &name_field[..name_len],
            u16_at(10),
            [u16_at(12), u16_at(14), u16_at(16)],
            u64_at(24),
            u64_at(32),
            u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            package_sha256,
        )?;
        if version == INSTALL_RECORD_VERSION_1 {
            return Ok(record);
        }
        record.with_memory(ApprovedMemory {
            heap_pages: u16_at(44),
            stack_pages: u16_at(46),
        })
    }
}

// --- Install and remove audit records (#561) ---

/// The storage service reports an install or a removal in the apps folder (#561), while it
/// serves the request that made it: `rsi` = service role handle, `rdx` = request id (in
/// service), `r10` = the `NAME.app` file's store id, `r8` = [`APP_RECORD_INSTALLED`] or
/// [`APP_RECORD_REMOVED`], `r9` = the address of the [`INSTALL_RECORD_BYTES`] bytes of the
/// install record in the service's memory: the bytes the request wrote, or the bytes of the
/// record it removed. The kernel takes it only for a request through the apps folder's
/// capability (`Grant::AppInstaller`), a write of that file (install) or a removal from the
/// folder (remove); it decodes the bytes itself ([`InstallRecord::decode`], and the name must
/// not be reserved; an install must be version 2, [`INSTALL_RECORD_VERSION`]), requires them to
/// be the bytes the request carried when it carried them itself, takes one report per request,
/// and writes [`app_audit_words`] into the audit log as `PersistentObject` access records
/// charged to the client, with the app it attested at submit, in a ring lane of their own
/// (`AUDIT_FLAG_INSTALL`). The storage service refuses every change to a `NAME.app` file it
/// could not report this way (`clean_slate_store::access::apps_folder_rule`).
pub const OBJECT_SUBOP_RECORD_APP: u64 = 9;
/// [`OBJECT_SUBOP_RECORD_APP`]'s `r8`: the request wrote a whole install record.
pub const APP_RECORD_INSTALLED: u64 = 0;
/// [`OBJECT_SUBOP_RECORD_APP`]'s `r8`: the request removed an install record.
pub const APP_RECORD_REMOVED: u64 = 1;

/// The access record phase (`PersistentObject` class) of an install's head record. Clear of
/// the `FileAccess` modes (0 to 4), so a file ledger never takes it for a file access.
pub const APP_AUDIT_PHASE_INSTALLED: u8 = 16;
/// The phase of a removal's head record.
pub const APP_AUDIT_PHASE_REMOVED: u8 = 17;
/// The phase of a record carrying [`APP_AUDIT_NAME_CHUNK_BYTES`] bytes of the app's name,
/// right after its head record.
pub const APP_AUDIT_PHASE_NAME: u8 = 18;
/// Bytes of the package hash an audit record carries: its first 8.
pub const APP_AUDIT_HASH_BYTES: usize = 8;
/// Bytes of the name one name record carries (its `resource_id` and `detail`).
pub const APP_AUDIT_NAME_CHUNK_BYTES: usize = 16;
/// Most records one install or removal takes: its head and the name records.
pub const APP_AUDIT_MAX_RECORDS: usize = 1 + APP_NAME_MAX.div_ceil(APP_AUDIT_NAME_CHUNK_BYTES);

const _: () = assert!(APP_AUDIT_MAX_RECORDS == 3);
const _: () = assert!(KNOWN_GRANTS < 1 << 12);
const _: () = assert!(APPROVED_HEAP_PAGES_MAX < 1 << 9 && APPROVED_STACK_PAGES_MAX < 1 << 5);

const AUDIT_REQUESTED_SHIFT: u32 = 16;
const AUDIT_ALLOWED_SHIFT: u32 = 28;
const AUDIT_HEAP_SHIFT: u32 = 40;
const AUDIT_STACK_SHIFT: u32 = 49;
const AUDIT_MEMORY_BIT: u64 = 1 << 54;
const AUDIT_DETAIL_BITS: u64 = (1 << 55) - 1;

/// What an install or removal audit record says (#561), but the name: its head record's
/// `phase`, `resource_id` (the hash prefix, little-endian), `detail` and `count` (the name's
/// length). `detail` holds, from bit 0: the program number (16 bits), the requested grants
/// (12 bits, grant id bits as in the record), the allowed grants (12), the approved heap pages
/// (9) and stack pages (5), and bit 54 set when the record approved memory (version 2); the
/// rest are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppAudit {
    pub removed: bool,
    pub program: u16,
    pub requested: u64,
    pub allowed: u64,
    pub hash_prefix: [u8; APP_AUDIT_HASH_BYTES],
    pub memory: Option<ApprovedMemory>,
    /// The name's length, 1 to [`APP_NAME_MAX`]; the name follows in name records.
    pub name_len: u8,
}

impl AppAudit {
    /// What an install (`removed` false) or removal of `record` reports.
    pub fn of(record: &InstallRecord, removed: bool) -> Self {
        let mut hash_prefix = [0u8; APP_AUDIT_HASH_BYTES];
        hash_prefix.copy_from_slice(&record.package_sha256[..APP_AUDIT_HASH_BYTES]);
        Self {
            removed,
            program: record.program,
            requested: record.requested,
            allowed: record.allowed,
            hash_prefix,
            memory: record.memory,
            name_len: record.name_len,
        }
    }

    /// The head record's `(phase, resource_id, detail, count)`.
    pub fn head(&self) -> (u8, u64, u64, u32) {
        let (heap, stack, flag) = match self.memory {
            Some(memory) => (
                u64::from(memory.heap_pages),
                u64::from(memory.stack_pages),
                AUDIT_MEMORY_BIT,
            ),
            None => (0, 0, 0),
        };
        let detail = u64::from(self.program)
            | (self.requested & KNOWN_GRANTS) << AUDIT_REQUESTED_SHIFT
            | (self.allowed & KNOWN_GRANTS) << AUDIT_ALLOWED_SHIFT
            | heap << AUDIT_HEAP_SHIFT
            | stack << AUDIT_STACK_SHIFT
            | flag;
        let phase = if self.removed {
            APP_AUDIT_PHASE_REMOVED
        } else {
            APP_AUDIT_PHASE_INSTALLED
        };
        (
            phase,
            u64::from_le_bytes(self.hash_prefix),
            detail,
            u32::from(self.name_len),
        )
    }

    /// The head record `(phase, resource_id, detail, count)` says, checked as a record is: a
    /// program number in the installed range, known grant bits with the allowed ones requested
    /// and installable, approved memory within the caps, a name length an app name can have,
    /// and every other bit zero. `None` for anything else.
    pub fn from_head(phase: u8, resource_id: u64, detail: u64, count: u32) -> Option<Self> {
        let removed = match phase {
            APP_AUDIT_PHASE_INSTALLED => false,
            APP_AUDIT_PHASE_REMOVED => true,
            _ => return None,
        };
        let field = |shift: u32, bits: u32| (detail >> shift) & ((1 << bits) - 1);
        let program = field(0, 16) as u16;
        let requested = field(AUDIT_REQUESTED_SHIFT, 12);
        let allowed = field(AUDIT_ALLOWED_SHIFT, 12);
        let (heap, stack) = (field(AUDIT_HEAP_SHIFT, 9), field(AUDIT_STACK_SHIFT, 5));
        let memory = (detail & AUDIT_MEMORY_BIT != 0).then_some(ApprovedMemory {
            heap_pages: heap as u16,
            stack_pages: stack as u16,
        });
        let name_len = u8::try_from(count).ok()?;
        let fits = detail & !AUDIT_DETAIL_BITS == 0
            && program >= PROGRAM_INSTALLED_MIN
            && (requested | allowed) & !KNOWN_GRANTS == 0
            && allowed & !requested == 0
            && allowed & !INSTALLABLE_GRANTS == 0
            && (memory.is_some() || heap | stack == 0)
            && heap <= u64::from(APPROVED_HEAP_PAGES_MAX)
            && stack <= u64::from(APPROVED_STACK_PAGES_MAX)
            && (1..=APP_NAME_MAX).contains(&usize::from(name_len));
        fits.then_some(Self {
            removed,
            program,
            requested,
            allowed,
            hash_prefix: resource_id.to_le_bytes(),
            memory,
            name_len,
        })
    }
}

/// The access records an install (`removed` false) or removal of `record` is written as
/// (#561), each `(phase, resource_id, detail, count)`: the head ([`AppAudit::head`]), then one
/// name record per [`APP_AUDIT_NAME_CHUNK_BYTES`] bytes of the name, its `resource_id` and
/// `detail` the bytes (little-endian, zero past the name) and its `count` their offset in it.
pub fn app_audit_words(
    record: &InstallRecord,
    removed: bool,
) -> ([(u8, u64, u64, u32); APP_AUDIT_MAX_RECORDS], usize) {
    let mut out = [(0u8, 0u64, 0u64, 0u32); APP_AUDIT_MAX_RECORDS];
    out[0] = AppAudit::of(record, removed).head();
    let mut count = 1;
    for (index, chunk) in record.name().chunks(APP_AUDIT_NAME_CHUNK_BYTES).enumerate() {
        let mut bytes = [0u8; APP_AUDIT_NAME_CHUNK_BYTES];
        bytes[..chunk.len()].copy_from_slice(chunk);
        let (low, high) = bytes.split_at(8);
        let word = |part: &[u8]| {
            let mut word = [0u8; 8];
            word.copy_from_slice(part);
            u64::from_le_bytes(word)
        };
        out[count] = (
            APP_AUDIT_PHASE_NAME,
            word(low),
            word(high),
            (index * APP_AUDIT_NAME_CHUNK_BYTES) as u32,
        );
        count += 1;
    }
    (out, count)
}

/// The name bytes a name record's `resource_id` and `detail` carry.
pub fn app_audit_name_chunk(resource_id: u64, detail: u64) -> [u8; APP_AUDIT_NAME_CHUNK_BYTES] {
    let mut out = [0u8; APP_AUDIT_NAME_CHUNK_BYTES];
    out[..8].copy_from_slice(&resource_id.to_le_bytes());
    out[8..].copy_from_slice(&detail.to_le_bytes());
    out
}

/// Whether `name`, read back from audit records, may name an installed program (#561): an
/// installable name that is not reserved. A name that fails this is never shown as one.
pub fn audited_app_name(name: &[u8]) -> bool {
    valid_app_name(name) && !reserved_app_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> InstallRecord {
        InstallRecord::new(
            b"hello",
            PROGRAM_INSTALLED_MIN,
            [0, 1, 2],
            (1 << 1) | (1 << 9),
            1 << 1,
            21_046,
            [0xAB; PACKAGE_HASH_BYTES],
        )
        .unwrap()
    }

    #[test]
    fn a_record_round_trips_at_its_documented_offsets() {
        let record = hello();
        let bytes = record.encode();
        assert_eq!(&bytes[..8], b"CSAPPREC");
        assert_eq!(bytes[8], 1);
        assert_eq!(bytes[9], 5);
        assert_eq!(&bytes[10..12], &0x8000u16.to_le_bytes());
        assert_eq!(&bytes[12..18], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(&bytes[24..32], &((1u64 << 1) | (1 << 9)).to_le_bytes());
        assert_eq!(&bytes[32..40], &(1u64 << 1).to_le_bytes());
        assert_eq!(&bytes[40..44], &21_046u32.to_le_bytes());
        assert_eq!(&bytes[48..80], &[0xAB; 32]);
        assert_eq!(&bytes[80..85], b"hello");
        assert!(bytes[85..].iter().all(|byte| *byte == 0));
        assert_eq!(InstallRecord::decode(&bytes), Ok(record));
        assert_eq!(record.name(), b"hello");
    }

    #[test]
    fn every_damaged_field_is_refused() {
        let good = hello().encode();
        assert_eq!(
            InstallRecord::decode(&good[..127]),
            Err(RecordError::BadLength)
        );
        let mutate = |at: usize, value: u8| {
            let mut bytes = good;
            bytes[at] = value;
            InstallRecord::decode(&bytes)
        };
        assert_eq!(mutate(0, b'X'), Err(RecordError::BadMagic));
        for version in [0, 3, 0xff] {
            assert_eq!(
                mutate(8, version),
                Err(RecordError::UnsupportedVersion(version))
            );
        }
        assert_eq!(mutate(9, 0), Err(RecordError::BadName));
        assert_eq!(mutate(9, 27), Err(RecordError::BadName));
        // A length shorter than the name leaves name bytes in the padding.
        assert_eq!(mutate(9, 4), Err(RecordError::ReservedNotZero));
        assert_eq!(mutate(80, b'/'), Err(RecordError::BadName));
        assert_eq!(mutate(80, b' '), Err(RecordError::BadName));
        assert_eq!(mutate(11, 0x7f), Err(RecordError::BadProgram));
        for reserved in [18, 23, 44, 47, 112, 127] {
            assert_eq!(mutate(reserved, 1), Err(RecordError::ReservedNotZero));
        }
        // Bit 0 and bits past the last grant id are no grant.
        assert_eq!(mutate(24, (1 << 1) | 1), Err(RecordError::UnknownGrant));
        assert_eq!(
            mutate(25, (1 << 1) | (1 << 4)),
            Err(RecordError::UnknownGrant)
        );
        // Allowed, never asked for.
        assert_eq!(
            mutate(32, (1 << 1) | (1 << 2)),
            Err(RecordError::NotRequested)
        );
        assert_eq!(
            mutate(40, 0),
            Ok(InstallRecord {
                package_len: 20_992,
                ..hello()
            })
        );
        let mut zero_len = good;
        zero_len[40..44].fill(0);
        assert_eq!(
            InstallRecord::decode(&zero_len),
            Err(RecordError::BadPackageLength)
        );
        let mut too_long = good;
        too_long[40..44].copy_from_slice(&(APPS_MAX_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            InstallRecord::decode(&too_long),
            Err(RecordError::BadPackageLength)
        );
    }

    #[test]
    fn only_the_spawn_grants_may_be_allowed() {
        let with = |requested, allowed| {
            InstallRecord::new(b"a", 0x8000, [1, 0, 0], requested, allowed, 1, [0; 32])
        };
        for id in [1u8, 2, 3, 4, 9] {
            assert!(with(1 << id, 1 << id).is_ok(), "{id}");
        }
        for id in [5u8, 6, 7, 8, 10, 11] {
            assert_eq!(
                with(1 << id, 1 << id),
                Err(RecordError::NotInstallable),
                "{id}"
            );
            // Asked for and denied is a valid record.
            assert!(with(1 << id, 0).is_ok(), "{id}");
        }
        assert_eq!(KNOWN_GRANTS, 0b1111_1111_1110);
    }

    /// #561: an install's audit records carry the program, the grants, the hash prefix and the
    /// approved memory in the head, and the name in records of 16 bytes after it.
    #[test]
    fn install_audit_records_round_trip_and_carry_the_name_in_chunks() {
        let record = hello().with_memory(MEMORY).unwrap();
        let (words, count) = app_audit_words(&record, false);
        assert_eq!(count, 2);
        let (phase, resource, detail, name_len) = words[0];
        assert_eq!(phase, APP_AUDIT_PHASE_INSTALLED);
        assert_eq!(resource.to_le_bytes(), [0xAB; 8]);
        let audit = AppAudit::from_head(phase, resource, detail, name_len).unwrap();
        assert_eq!(audit, AppAudit::of(&record, false));
        assert_eq!(
            (audit.program, audit.requested, audit.allowed, audit.memory),
            (0x8000, (1 << 1) | (1 << 9), 1 << 1, Some(MEMORY))
        );
        assert_eq!(usize::from(audit.name_len), 5);
        assert_eq!(words[1].0, APP_AUDIT_PHASE_NAME);
        assert_eq!(words[1].3, 0);
        assert_eq!(
            &app_audit_name_chunk(words[1].1, words[1].2)[..],
            b"hello\0\0\0\0\0\0\0\0\0\0\0"
        );
        // A removal of a version 1 record: no memory.
        let (words, _) = app_audit_words(&hello(), true);
        let removed = AppAudit::from_head(words[0].0, words[0].1, words[0].2, words[0].3).unwrap();
        assert!(removed.removed);
        assert_eq!(removed.memory, None);
        // The longest name takes two name records.
        let long =
            InstallRecord::new(&[b'x'; APP_NAME_MAX], 0x9000, [0; 3], 0, 0, 1, [0; 32]).unwrap();
        let (words, count) = app_audit_words(&long, false);
        assert_eq!(count, APP_AUDIT_MAX_RECORDS);
        assert_eq!((words[1].3, words[2].3), (0, 16));
        let tail = app_audit_name_chunk(words[2].1, words[2].2);
        assert_eq!(&tail[..10], &[b'x'; 10]);
        assert!(tail[10..].iter().all(|byte| *byte == 0));
    }

    /// #561: a head that no record could have written is no install.
    #[test]
    fn a_head_no_record_could_write_is_refused() {
        let (words, _) = app_audit_words(&hello().with_memory(MEMORY).unwrap(), false);
        let (phase, resource, detail, count) = words[0];
        let head = |phase, detail, count| AppAudit::from_head(phase, resource, detail, count);
        assert!(head(phase, detail, count).is_some());
        for bad_phase in [0, 4, APP_AUDIT_PHASE_NAME, 255] {
            assert_eq!(head(bad_phase, detail, count), None);
        }
        for bad_count in [0, 27, 256] {
            assert_eq!(head(phase, detail, bad_count), None);
        }
        // A program number below the installed range.
        assert_eq!(head(phase, detail & !0xFFFF | 0x7FFF, count), None);
        // Bit 0 of the grants, an allowed grant not requested, a set reserved bit.
        assert_eq!(head(phase, detail | 1 << 16, count), None);
        assert_eq!(head(phase, detail | 1 << (28 + 2), count), None);
        assert_eq!(head(phase, detail | 1 << 55, count), None);
        assert_eq!(head(phase, detail | 1 << 63, count), None);
        // Heap over the cap; memory bits without the memory flag.
        assert_eq!(head(phase, detail | 0x1FF << 40, count), None);
        assert_eq!(head(phase, detail & !(1 << 54), count), None);
        assert!(audited_app_name(b"greeter"));
        for bad in [&b"hello"[..], b"Nsh", b"a/b", b"", b"a b"] {
            assert!(!audited_app_name(bad), "{bad:?}");
        }
    }

    const MEMORY: ApprovedMemory = ApprovedMemory {
        heap_pages: 0x00ff,
        stack_pages: 4,
    };

    /// #563: a record with approved memory is version 2, the pages at bytes 44..48.
    #[test]
    fn a_version_2_record_carries_approved_memory() {
        let record = hello().with_memory(MEMORY).unwrap();
        let bytes = record.encode();
        assert_eq!(bytes[8], 2);
        assert_eq!(&bytes[44..48], &[0xff, 0, 4, 0]);
        // Everything else is as version 1 writes it.
        let v1 = hello().encode();
        assert_eq!(&bytes[..8], &v1[..8]);
        assert_eq!(&bytes[9..44], &v1[9..44]);
        assert_eq!(&bytes[48..], &v1[48..]);
        assert_eq!(InstallRecord::decode(&bytes), Ok(record));
        assert_eq!(record.memory, Some(MEMORY));
        // A version 1 record still decodes, approving no figure.
        assert_eq!(InstallRecord::decode(&v1).map(|r| r.memory), Ok(None));
    }

    /// #563: version 2's memory fields are bounded by the installed-app caps, and the same
    /// bytes in a version 1 record are reserved.
    #[test]
    fn approved_memory_is_bounded_and_reserved_in_version_1() {
        let at_caps = ApprovedMemory {
            heap_pages: APPROVED_HEAP_PAGES_MAX,
            stack_pages: APPROVED_STACK_PAGES_MAX,
        };
        assert!(hello().with_memory(at_caps).is_ok());
        for over in [
            ApprovedMemory {
                heap_pages: APPROVED_HEAP_PAGES_MAX + 1,
                ..at_caps
            },
            ApprovedMemory {
                stack_pages: APPROVED_STACK_PAGES_MAX + 1,
                ..at_caps
            },
        ] {
            assert_eq!(hello().with_memory(over), Err(RecordError::BadMemory));
        }
        let good = hello().with_memory(MEMORY).unwrap().encode();
        let mutate = |at: usize, value: u8| {
            let mut bytes = good;
            bytes[at] = value;
            InstallRecord::decode(&bytes)
        };
        // 0x01ff heap pages, 0x0104 stack pages.
        assert_eq!(mutate(45, 1), Err(RecordError::BadMemory));
        assert_eq!(mutate(47, 1), Err(RecordError::BadMemory));
        assert_eq!(
            mutate(44, 0).map(|record| record.memory),
            Ok(Some(ApprovedMemory {
                heap_pages: 0,
                ..MEMORY
            }))
        );
        // Version 2's bytes read as version 1: its memory is in reserved bytes.
        assert_eq!(mutate(8, 1), Err(RecordError::ReservedNotZero));
        // Version 1's bytes read as version 2: no memory approved at all.
        let mut v1 = hello().encode();
        v1[8] = 2;
        assert_eq!(
            InstallRecord::decode(&v1).map(|record| record.memory),
            Ok(Some(ApprovedMemory {
                heap_pages: 0,
                stack_pages: 0
            }))
        );
    }

    #[test]
    fn file_names_fit_a_folder_and_map_back_to_their_app() {
        let longest = [b'x'; APP_NAME_MAX];
        let package = package_file_name(&longest).unwrap();
        assert_eq!(package.as_bytes().len(), FOLDER_NAME_MAX);
        assert_eq!(app_of_package_file(package.as_bytes()), Some(&longest[..]));
        let record = record_file_name(b"hello").unwrap();
        assert_eq!(record.as_bytes(), b"hello.app");
        assert_eq!(app_of_record_file(b"hello.app"), Some(&b"hello"[..]));
        assert_eq!(
            package_file_name(b"hello").unwrap().as_bytes(),
            b"hello.csapp"
        );
        // A record name is never a package name and the other way round.
        assert_eq!(app_of_record_file(b"hello.csapp"), None);
        assert_eq!(app_of_package_file(b"hello.app"), None);
        for bad in [&b""[..], b"a/b", b"a b", &[b'x'; APP_NAME_MAX + 1]] {
            assert_eq!(package_file_name(bad), None, "{bad:?}");
            assert_eq!(record_file_name(bad), None, "{bad:?}");
        }
        assert_eq!(app_of_record_file(b".app"), None);
    }

    /// Numbers only go up: past the mark and past every record, whichever is higher, so a
    /// removed app's number is never given again, and a missing or damaged mark falls back
    /// to the records.
    #[test]
    fn program_numbers_are_never_given_twice() {
        assert_eq!(PROGRAM_INSTALLED_MIN, 0x8000);
        assert_eq!(next_program(None, &[]), Some(0x8000));
        assert_eq!(next_program(None, &[0x8000, 0x8002]), Some(0x8003));
        // The app with 0x8002 was removed: the mark still says 0x8003.
        let mark = ProgramMark::after(0x8002);
        assert_eq!(next_program(Some(mark), &[0x8000]), Some(0x8003));
        assert_eq!(next_program(Some(mark), &[]), Some(0x8003));
        // A record past the mark (a mark from an older write) wins.
        assert_eq!(next_program(Some(mark), &[0x8010]), Some(0x8011));
        // Exhausted: every number has been given.
        assert_eq!(next_program(Some(ProgramMark::after(u16::MAX)), &[]), None);
        assert_eq!(next_program(None, &[u16::MAX]), None);
        assert_eq!(next_program(None, &[u16::MAX - 1]), Some(u16::MAX));
    }

    #[test]
    fn the_mark_round_trips_and_a_damaged_one_is_none() {
        let mark = ProgramMark::after(0x8004);
        let bytes = mark.encode();
        assert_eq!(&bytes[..8], b"CSAPPNXT");
        assert_eq!(bytes[8], 1);
        assert_eq!(&bytes[12..16], &0x8005u32.to_le_bytes());
        assert_eq!(ProgramMark::decode(&bytes), Some(mark));
        assert_eq!(mark.next(), 0x8005);
        assert_eq!(
            ProgramMark::decode(&ProgramMark::after(u16::MAX).encode()).map(ProgramMark::next),
            Some(PROGRAM_NUMBERS_END)
        );
        assert_eq!(ProgramMark::decode(&bytes[..15]), None);
        for (at, value) in [(0, b'x'), (8, 2), (9, 1), (11, 1), (13, 0), (14, 2)] {
            let mut bad = bytes;
            bad[at] = value;
            assert_eq!(ProgramMark::decode(&bad), None, "byte {at}");
        }
        // The mark's file is no app's file.
        assert_eq!(app_of_record_file(PROGRAM_MARK_FILE), None);
        assert_eq!(app_of_package_file(PROGRAM_MARK_FILE), None);
    }

    #[test]
    fn reserved_and_taken_names_are_refused_ignoring_case() {
        for name in [
            &b"hello"[..],
            b"HELLO",
            b"Nsh",
            b"terminal-shell",
            b"Documents",
            b"File-Picker",
        ] {
            assert!(reserved_app_name(name), "{name:?}");
            assert!(!app_name_free(name, []), "{name:?}");
        }
        assert!(!reserved_app_name(b"greeter"));
        assert!(app_name_free(b"greeter", [&b"other"[..]]));
        assert!(!app_name_free(b"greeter", [&b"GREETER"[..]]));
        assert!(!app_name_free(b"a/b", []));
        assert!(same_app_name(b"Greeter", b"gREETER"));
        assert!(!same_app_name(b"greeter", b"greeters"));
        for name in RESERVED_APP_NAMES {
            assert!(valid_program_name(name.as_bytes()), "{name}");
        }
    }
}
