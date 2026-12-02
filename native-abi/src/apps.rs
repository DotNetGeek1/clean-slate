//! The apps directory (#446, #447, epic #443): where installed native apps live in the store,
//! and the install record the kernel reads before it starts one.
//!
//! **Directory.** The apps directory is the table directory ([`crate::directory`], the #312
//! name table and its 15 entry objects) whose table is [`APPS_DIRECTORY_ID`]. It is not a
//! ledgered folder: it holds code and install decisions, not a user's files. Each installed
//! app is one entry, named exactly the app's name ([`valid_app_name`]), so at most
//! [`MAX_INSTALLED_APPS`] apps are installed at once.
//!
//! **Entry.** An entry is an [`InstallRecord`] ([`INSTALL_RECORD_BYTES`]) followed directly by
//! the app's `.csapp` package (`clean-slate-package`), and nothing after it: the entry's length
//! is exactly `INSTALL_RECORD_BYTES + package_len`, and at most [`APP_ENTRY_MAX_BYTES`].
//!
//! The installer writes the record when it installs the app; the kernel reads it, never trusts
//! it alone, and starts the app only when the package in the same entry checks out against it
//! (`kernel/src/service/package_launch.rs`).
//!
//! **Record layout**, little-endian:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | magic [`INSTALL_RECORD_MAGIC`] |
//! | 8 | version, [`INSTALL_RECORD_VERSION`] |
//! | 9 | name length, 1..=[`APP_NAME_MAX`] |
//! | 10..12 | reserved, zero |
//! | 12..14 | program number (`u16`), above [`PROGRAM_BUILTIN_MAX`] |
//! | 14..16 | reserved, zero |
//! | 16..24 | allowed grants (`u64`): bit `n` set allows package grant id `n` (`clean_slate_package::GrantId`); bit 0 is reserved, zero |
//! | 24..28 | package length (`u32`), 1..=[`APP_PACKAGE_MAX_BYTES`] |
//! | 28..32 | reserved, zero |
//! | 32..64 | SHA-256 of the package, as its header holds it |
//! | 64..96 | name, zero-padded |
//!
//! The program number is the app's identity in the audit log and the privacy ledger
//! (`crate::spawn`): the installer picks one above [`PROGRAM_BUILTIN_MAX`] when it installs the
//! app. The kernel checks it is in that range and that no other program running under the
//! same number has another name.

use crate::directory::{DIRECTORY_MAX_ENTRIES, DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX};
use crate::spawn::{valid_program_name, PROGRAM_BUILTIN_MAX};

/// The apps directory's name table. Its entries are the objects after it (the #312 table
/// format), clear of the Linux `/tmp` objects (`0x4C_0000`), home (`0x4D_0000`), the storage
/// probe's directory (`0x4E_0000`) and the audit store (`0x4F_0000`).
pub const APPS_DIRECTORY_ID: u64 = 0x0050_0000;
/// Most apps installed at once: one per entry of the directory.
pub const MAX_INSTALLED_APPS: usize = DIRECTORY_MAX_ENTRIES;
/// Longest app name that can be installed: a directory entry name, which is shorter than the
/// program name limit of syscall 30.
pub const APP_NAME_MAX: usize = DIRECTORY_NAME_MAX;
/// Largest entry: the largest entry a table directory takes.
pub const APP_ENTRY_MAX_BYTES: usize = DIRECTORY_MAX_ENTRY_BYTES as usize;

pub const INSTALL_RECORD_MAGIC: [u8; 8] = *b"CSAPPIN\0";
pub const INSTALL_RECORD_VERSION: u8 = 1;
/// Bytes of the install record at the start of an entry.
pub const INSTALL_RECORD_BYTES: usize = 96;
/// Largest package an entry holds.
pub const APP_PACKAGE_MAX_BYTES: usize = APP_ENTRY_MAX_BYTES - INSTALL_RECORD_BYTES;
/// Bytes of the package hash.
pub const PACKAGE_HASH_BYTES: usize = 32;
/// Room for the name in the record.
const NAME_FIELD_BYTES: usize = 32;

const _: () = assert!(APP_NAME_MAX <= NAME_FIELD_BYTES);
const _: () = assert!(64 + NAME_FIELD_BYTES == INSTALL_RECORD_BYTES);
const _: () = assert!(APP_PACKAGE_MAX_BYTES <= u32::MAX as usize);

/// Whether `name` can name an installed app: a program name (syscall 30) that is also a
/// directory entry name: 1..=[`APP_NAME_MAX`] bytes of printable ASCII, no `/`, not `.` or
/// `..`.
pub const fn valid_app_name(name: &[u8]) -> bool {
    if name.len() > APP_NAME_MAX || !valid_program_name(name) {
        return false;
    }
    if (name.len() == 1 && name[0] == b'.')
        || (name.len() == 2 && name[0] == b'.' && name[1] == b'.')
    {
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

/// Whether `program` is a number an installed app may have: above the program table's.
pub const fn is_installed_program(program: u16) -> bool {
    program > PROGRAM_BUILTIN_MAX
}

/// Why an install record was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallRecordError {
    /// Fewer bytes than [`INSTALL_RECORD_BYTES`].
    Truncated,
    BadMagic,
    UnsupportedVersion(u8),
    /// A reserved byte or bit is not zero, or the name's padding is not.
    ReservedNotZero,
    /// The name is not a valid app name ([`valid_app_name`]).
    BadName,
    /// The program number is not above [`PROGRAM_BUILTIN_MAX`].
    BadProgramNumber,
    /// The package length is 0 or over [`APP_PACKAGE_MAX_BYTES`].
    BadPackageLength,
}

/// What the installer recorded for one app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallRecord {
    name: [u8; APP_NAME_MAX],
    name_len: u8,
    /// The app's program number.
    pub program: u16,
    /// Bit `n` allows package grant id `n`.
    pub allowed_grants: u64,
    /// Bytes of the package after the record.
    pub package_len: u32,
    /// The package's SHA-256.
    pub package_hash: [u8; PACKAGE_HASH_BYTES],
}

impl InstallRecord {
    /// A record for `name`; `None` when a field is out of its range.
    pub fn new(
        name: &[u8],
        program: u16,
        allowed_grants: u64,
        package_len: u32,
        package_hash: [u8; PACKAGE_HASH_BYTES],
    ) -> Option<Self> {
        if !valid_app_name(name)
            || !is_installed_program(program)
            || allowed_grants & 1 != 0
            || package_len == 0
            || package_len as usize > APP_PACKAGE_MAX_BYTES
        {
            return None;
        }
        let mut record = Self {
            name: [0; APP_NAME_MAX],
            name_len: name.len() as u8,
            program,
            allowed_grants,
            package_len,
            package_hash,
        };
        record.name[..name.len()].copy_from_slice(name);
        Some(record)
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }

    /// Whether the record allows package grant id `id`.
    pub const fn allows(&self, id: u8) -> bool {
        id < 64 && self.allowed_grants & (1 << id) != 0
    }

    pub fn encode(&self) -> [u8; INSTALL_RECORD_BYTES] {
        let mut out = [0u8; INSTALL_RECORD_BYTES];
        out[0..8].copy_from_slice(&INSTALL_RECORD_MAGIC);
        out[8] = INSTALL_RECORD_VERSION;
        out[9] = self.name_len;
        out[12..14].copy_from_slice(&self.program.to_le_bytes());
        out[16..24].copy_from_slice(&self.allowed_grants.to_le_bytes());
        out[24..28].copy_from_slice(&self.package_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.package_hash);
        out[64..64 + self.name().len()].copy_from_slice(self.name());
        out
    }

    /// Reads the record at the start of `bytes` (an entry); the bytes after it are not looked
    /// at.
    pub fn decode(bytes: &[u8]) -> Result<Self, InstallRecordError> {
        let Some(record) = bytes.get(..INSTALL_RECORD_BYTES) else {
            return Err(InstallRecordError::Truncated);
        };
        if record[0..8] != INSTALL_RECORD_MAGIC {
            return Err(InstallRecordError::BadMagic);
        }
        if record[8] != INSTALL_RECORD_VERSION {
            return Err(InstallRecordError::UnsupportedVersion(record[8]));
        }
        let name_len = usize::from(record[9]);
        if record[10..12] != [0, 0] || record[14..16] != [0, 0] || record[28..32] != [0; 4] {
            return Err(InstallRecordError::ReservedNotZero);
        }
        if name_len > APP_NAME_MAX {
            return Err(InstallRecordError::BadName);
        }
        let name = &record[64..64 + name_len];
        if !valid_app_name(name) {
            return Err(InstallRecordError::BadName);
        }
        if record[64 + name_len..].iter().any(|byte| *byte != 0) {
            return Err(InstallRecordError::ReservedNotZero);
        }
        let program = u16::from_le_bytes([record[12], record[13]]);
        if !is_installed_program(program) {
            return Err(InstallRecordError::BadProgramNumber);
        }
        let mut grants = [0u8; 8];
        grants.copy_from_slice(&record[16..24]);
        let allowed_grants = u64::from_le_bytes(grants);
        if allowed_grants & 1 != 0 {
            return Err(InstallRecordError::ReservedNotZero);
        }
        let package_len = u32::from_le_bytes([record[24], record[25], record[26], record[27]]);
        if package_len == 0 || package_len as usize > APP_PACKAGE_MAX_BYTES {
            return Err(InstallRecordError::BadPackageLength);
        }
        let mut package_hash = [0u8; PACKAGE_HASH_BYTES];
        package_hash.copy_from_slice(&record[32..64]);
        let mut out = Self {
            name: [0; APP_NAME_MAX],
            name_len: name_len as u8,
            program,
            allowed_grants,
            package_len,
            package_hash,
        };
        out.name[..name_len].copy_from_slice(name);
        Ok(out)
    }

    /// The entry's length for this record: the record and its package.
    pub const fn entry_len(&self) -> usize {
        INSTALL_RECORD_BYTES + self.package_len as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::DIRECTORY_TABLE_BYTES;

    fn record() -> InstallRecord {
        InstallRecord::new(b"hellopkg", PROGRAM_BUILTIN_MAX + 1, 1 << 1, 4096, [7; 32]).unwrap()
    }

    #[test]
    fn a_record_round_trips() {
        let record = record();
        let bytes = record.encode();
        assert_eq!(InstallRecord::decode(&bytes), Ok(record));
        assert_eq!(record.name(), b"hellopkg");
        assert!(record.allows(1));
        assert!(!record.allows(2));
        assert!(!record.allows(200));
        assert_eq!(record.entry_len(), INSTALL_RECORD_BYTES + 4096);
        // Bytes after the record are the package's, not the record's.
        let mut entry = bytes.to_vec();
        entry.extend_from_slice(b"anything");
        assert_eq!(InstallRecord::decode(&entry), Ok(record));
    }

    #[test]
    fn app_names_are_program_names_that_fit_a_directory_entry() {
        assert!(valid_app_name(b"hello"));
        assert!(valid_app_name(&[b'a'; APP_NAME_MAX]));
        assert!(!valid_app_name(&[b'a'; APP_NAME_MAX + 1]));
        for bad in [&b""[..], b".", b"..", b"a/b", b"two words", b"tab\t"] {
            assert!(!valid_app_name(bad), "{bad:?}");
        }
        assert!(valid_app_name(b"..."));
    }

    #[test]
    fn installed_program_numbers_are_above_the_table() {
        assert!(!is_installed_program(0));
        assert!(!is_installed_program(PROGRAM_BUILTIN_MAX));
        assert!(is_installed_program(PROGRAM_BUILTIN_MAX + 1));
        assert!(is_installed_program(u16::MAX));
        assert!(InstallRecord::new(b"x", PROGRAM_BUILTIN_MAX, 0, 1, [0; 32]).is_none());
        assert!(InstallRecord::new(b"x", u16::MAX, 1, 1, [0; 32]).is_none());
        assert!(InstallRecord::new(b"x", u16::MAX, 0, 0, [0; 32]).is_none());
        let too_big = APP_PACKAGE_MAX_BYTES as u32 + 1;
        assert!(InstallRecord::new(b"x", u16::MAX, 0, too_big, [0; 32]).is_none());
    }

    #[test]
    fn every_bad_field_is_refused() {
        let good = record().encode();
        let refused = |at: usize, value: u8| {
            let mut bytes = good;
            bytes[at] = value;
            InstallRecord::decode(&bytes)
        };
        assert_eq!(refused(0, b'X'), Err(InstallRecordError::BadMagic));
        assert_eq!(
            refused(8, 2),
            Err(InstallRecordError::UnsupportedVersion(2))
        );
        for at in [10, 11, 14, 15, 28, 31, 64 + 8, 95] {
            assert_eq!(
                refused(at, 1),
                Err(InstallRecordError::ReservedNotZero),
                "{at}"
            );
        }
        assert_eq!(refused(9, 0), Err(InstallRecordError::BadName));
        assert_eq!(refused(9, 28), Err(InstallRecordError::BadName));
        assert_eq!(refused(64, b'/'), Err(InstallRecordError::BadName));
        // Program number 0x7fff: the table's own range.
        let mut bytes = good;
        bytes[12..14].copy_from_slice(&PROGRAM_BUILTIN_MAX.to_le_bytes());
        assert_eq!(
            InstallRecord::decode(&bytes),
            Err(InstallRecordError::BadProgramNumber)
        );
        assert_eq!(refused(16, 1), Err(InstallRecordError::ReservedNotZero));
        let mut bytes = good;
        bytes[24..28].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            InstallRecord::decode(&bytes),
            Err(InstallRecordError::BadPackageLength)
        );
        bytes[24..28].copy_from_slice(&(APP_PACKAGE_MAX_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            InstallRecord::decode(&bytes),
            Err(InstallRecordError::BadPackageLength)
        );
        for len in 0..INSTALL_RECORD_BYTES {
            assert_eq!(
                InstallRecord::decode(&good[..len]),
                Err(InstallRecordError::Truncated)
            );
        }
    }

    #[test]
    fn the_apps_directory_is_a_fixed_table_clear_of_the_other_fixed_ids() {
        use crate::directory::{covers, entry_object_id, is_folder_directory};
        assert!(!is_folder_directory(APPS_DIRECTORY_ID));
        assert!(covers(
            APPS_DIRECTORY_ID,
            entry_object_id(APPS_DIRECTORY_ID, MAX_INSTALLED_APPS - 1)
        ));
        assert!(entry_object_id(APPS_DIRECTORY_ID, MAX_INSTALLED_APPS - 1) < 0x0051_0000);
        // The audit store's block (`0x4F_0000`, a table and its 15 entries) ends below it.
        assert!(APPS_DIRECTORY_ID > entry_object_id(0x004F_0000, MAX_INSTALLED_APPS - 1));
        assert_eq!(DIRECTORY_TABLE_BYTES, 512);
        assert!(!crate::directory::is_ledgered(APPS_DIRECTORY_ID));
    }
}
