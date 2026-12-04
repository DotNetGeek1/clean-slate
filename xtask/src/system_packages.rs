//! Installed-app helpers the system lanes share (#447, #449, #561): packages put in home on the
//! host before the first boot, a package's hash as the native shell prints it, and the
//! kernel's install and removal audit records as the audit service prints them.

use crate::system_boot::DiskImage;
use crate::system_shell::lines;
use crate::XtaskError;

/// #447: formats the lane's blank disk on the host, as the storage service formats a blank
/// disk, makes the fixed folders as it does when it starts, and puts each `(name, bytes)` of
/// `files` in home, the way a person or `fetch` puts a file there.
pub(crate) fn seed_home_files(
    disk: &std::path::Path,
    files: &[(String, Vec<u8>)],
) -> Result<(), XtaskError> {
    use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    use clean_slate_store::service::{ensure_folder_directories, resolve_folder_directory};
    let failed = |what: &str, error: clean_slate_store::StoreError| {
        XtaskError::Validation(format!("seeding {}: {what}: {error:?}", disk.display()))
    };
    let device = DiskImage::open_with(disk, false)?;
    let mut store =
        clean_slate_store::ObjectStore::format(device).map_err(|error| failed("format", error))?;
    ensure_folder_directories(&mut store).map_err(|error| failed("fixed folders", error))?;
    let home = resolve_folder_directory(&store, HOME_DIRECTORY_ID).ok_or_else(|| {
        XtaskError::Validation(format!("seeding {}: no home folder", disk.display()))
    })?;
    for (file_name, bytes) in files {
        let file = store
            .create_file(home, file_name)
            .map_err(|error| failed("create", error))?;
        store
            .write_object_at(file, file_name, 0, bytes)
            .map_err(|error| failed("write", error))?;
    }
    store.commit().map_err(|error| failed("commit", error))?;
    Ok(())
}

/// #447: the SHA-256 of `package` as its header states it, in hex.
pub(crate) fn package_sha256(package: &[u8]) -> Result<String, XtaskError> {
    let package = clean_slate_package::Package::parse(package)
        .map_err(|error| XtaskError::Validation(format!("lane package: {error:?}")))?;
    Ok(package
        .sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// #561: the audit service printed the kernel's install (or removal) record of app `name` by
/// `actor`: `VERB PROGRAM allow=ALLOW sha=<first 16 hex digits>`, then, in a later record,
/// `appname @0 NAME`.
pub(crate) fn check_app_record(
    segment: &str,
    actor: u64,
    verb: &str,
    program: u16,
    allow: u64,
    sha256: &str,
    name: &str,
) -> Result<(), String> {
    let head = format!(
        " {actor} {verb} {program} allow={allow:#x} sha={}",
        &sha256[..16]
    );
    let named = format!(" {actor} appname @0 {name}");
    let records: Vec<&str> = lines(segment)
        .filter_map(|line| line.split_once("[ADT ] #").map(|(_, record)| record))
        .collect();
    let at = records
        .iter()
        .position(|record| record.contains(&head))
        .ok_or_else(|| format!("no `{}` record by pid={actor}", head.trim()))?;
    if records[at + 1..]
        .iter()
        .any(|record| record.contains(&named))
    {
        Ok(())
    } else {
        Err(format!(
            "no `{}` record after the {verb} record",
            named.trim()
        ))
    }
}
