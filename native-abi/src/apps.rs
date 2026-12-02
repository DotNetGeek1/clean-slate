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
//! For an installed package named `NAME` the folder holds two files:
//!
//! - `NAME.csapp` ([`PACKAGE_SUFFIX`]): the package's bytes, as installed;
//! - `NAME.app` ([`RECORD_SUFFIX`]): its install record, [`INSTALL_RECORD_BYTES`] bytes
//!   ([`InstallRecord`]).
//!
//! The installer writes and commits the package first and the record last, and removes the
//! record first and the package last. An app is installed when its record is there and
//! decodes, and its package's SHA-256 is the record's. A package without a record (an install
//! that stopped part way) is not installed: the next install of that name replaces it, and a
//! removal removes it.
//!
//! The record, little-endian, fixed size:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | magic [`INSTALL_RECORD_MAGIC`] |
//! | 8 | format version, [`INSTALL_RECORD_VERSION`] |
//! | 9 | name length, 1 to [`APP_NAME_MAX`] |
//! | 10..12 | program number (`u16`), [`PROGRAM_INSTALLED_MIN`] or above |
//! | 12..18 | the app's version: major, minor, patch (`u16` each) |
//! | 18..24 | reserved, zero |
//! | 24..32 | requested grants (`u64`): bit `n` is the package grant id `n` |
//! | 32..40 | allowed grants (`u64`), a subset of the requested ones and of [`INSTALLABLE_GRANTS`] |
//! | 40..44 | package length in bytes (`u32`), 1 to [`APPS_MAX_BYTES`] |
//! | 44..48 | reserved, zero |
//! | 48..80 | the package's SHA-256 (the hash its header holds) |
//! | 80..112 | name, zero-padded |
//! | 112..128 | reserved, zero |
//!
//! The grant bits use the package format's grant ids (`clean_slate_package::GrantId`, 1 to
//! [`GRANT_ID_MAX`]); bit 0 and the bits above [`GRANT_ID_MAX`] are always clear.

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
/// Most objects the apps folder's subtree holds: a package and a record per installed app.
pub const APPS_MAX_OBJECTS: usize = 2 * APPS_MAX_INSTALLED;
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

/// The first bytes of every install record.
pub const INSTALL_RECORD_MAGIC: [u8; 8] = *b"CSAPPREC";
/// The only record format version this crate reads and writes.
pub const INSTALL_RECORD_VERSION: u8 = 1;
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

/// The program number a new install gets: the lowest one from [`PROGRAM_INSTALLED_MIN`] that
/// no installed package in `used` has. `None` when every number is taken.
pub fn next_program(used: &[u16]) -> Option<u16> {
    (PROGRAM_INSTALLED_MIN..=u16::MAX).find(|candidate| !used.contains(candidate))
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
        };
        record.check()?;
        Ok(record)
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
        Ok(())
    }

    pub fn encode(&self) -> [u8; INSTALL_RECORD_BYTES] {
        let mut out = [0u8; INSTALL_RECORD_BYTES];
        out[..8].copy_from_slice(&INSTALL_RECORD_MAGIC);
        out[8] = INSTALL_RECORD_VERSION;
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

    /// Checks `bytes` as a whole record. Every field is bounded: a name of 1 to
    /// [`APP_NAME_MAX`] installable bytes with zero padding, a program number in the installed
    /// range, known grant bits with the allowed ones requested and installable, a package
    /// length within [`APPS_MAX_BYTES`], and every reserved byte zero.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() != INSTALL_RECORD_BYTES {
            return Err(RecordError::BadLength);
        }
        if bytes[..8] != INSTALL_RECORD_MAGIC {
            return Err(RecordError::BadMagic);
        }
        if bytes[8] != INSTALL_RECORD_VERSION {
            return Err(RecordError::UnsupportedVersion(bytes[8]));
        }
        let reserved = [
            18..24,
            44..48,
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
        Self::new(
            &name_field[..name_len],
            u16_at(10),
            [u16_at(12), u16_at(14), u16_at(16)],
            u64_at(24),
            u64_at(32),
            u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            package_sha256,
        )
    }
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
        assert_eq!(mutate(8, 2), Err(RecordError::UnsupportedVersion(2)));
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

    #[test]
    fn program_numbers_are_the_lowest_free_above_the_table() {
        assert_eq!(PROGRAM_INSTALLED_MIN, 0x8000);
        assert_eq!(next_program(&[]), Some(0x8000));
        assert_eq!(next_program(&[0x8000, 0x8002]), Some(0x8001));
        assert_eq!(next_program(&[0x8001]), Some(0x8000));
        let all: std::vec::Vec<u16> = (0x8000..=u16::MAX).collect();
        assert_eq!(next_program(&all), None);
    }
}
