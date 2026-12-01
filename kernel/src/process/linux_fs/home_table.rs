//! The Linux `/home` view's slot table (#304, #509): which files of the native home folder
//! (`clean_slate_native_abi::directory::HOME_DIRECTORY_ID`, a store folder) `/home` shows,
//! with their names and lengths, in the `clean_slate_native_abi::directory` table type. It is
//! kept in the kernel only: the home folder is the storage service's, and the Linux broker
//! reaches it through the same folder operations and the same `DIRECTORY` capability rule as
//! a native app.

use clean_slate_linux_abi::{LinuxErrno, EINVAL, ENAMETOOLONG, ENOSPC};
use clean_slate_native_abi::directory::{self, DirectoryError};

pub use clean_slate_native_abi::directory::{
    DirectoryTable as HomeTable, DIRECTORY_MAX_ENTRY_BYTES as HOME_MAX_FILE_BYTES,
};

/// The home folder's fixed id: the Linux row's directory capability names it, and holding
/// `READ`/`WRITE` with `DIRECTORY` on it is holding them on every file in `/home`.
pub const HOME_TABLE_OBJECT_ID: u64 = clean_slate_native_abi::directory::HOME_DIRECTORY_ID;

/// The errno a refused directory operation is in Linux.
pub fn errno(error: DirectoryError) -> LinuxErrno {
    match error {
        DirectoryError::NameTooLong => ENAMETOOLONG,
        DirectoryError::Full => ENOSPC,
        DirectoryError::InvalidName | DirectoryError::NoEntry | DirectoryError::SlotTaken => EINVAL,
    }
}

/// A name `/home` can hold: 1 to 27 bytes, no `/` or NUL, not `.` or `..`.
pub fn validate_name(name: &[u8]) -> Result<(), LinuxErrno> {
    directory::validate_name(name).map_err(errno)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRIES as HOME_MAX_FILES;

    #[test]
    fn the_view_names_the_native_home_folder() {
        assert!(clean_slate_native_abi::directory::is_folder_directory(
            HOME_TABLE_OBJECT_ID
        ));
    }

    #[test]
    fn refusals_keep_their_linux_errnos() {
        assert_eq!(validate_name(&[b'x'; 28]), Err(ENAMETOOLONG));
        assert_eq!(validate_name(b".."), Err(EINVAL));
        assert_eq!(HomeTable::empty().free_slot().map_err(errno), Ok(0));
        let mut full = HomeTable::empty();
        for index in 0..HOME_MAX_FILES {
            full.create_at(index, &[b'a' + index as u8]).unwrap();
        }
        assert_eq!(full.free_slot().map_err(errno), Err(ENOSPC));
    }
}
