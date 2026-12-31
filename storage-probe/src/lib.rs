//! #312 native storage probe, the app of the `test-m10-storage` lane.
//!
//! Each boot, [`run`] opens [`STORAGE_PROBE_FILE_NAME`] in the probe's directory and moves it
//! one [`ProbeStage`] along, using only the native storage interface
//! (`clean_slate_runtime::storage`): a missing entry is created and 1 MiB is written through
//! a shared buffer in offset writes, then committed; a 1 MiB entry is read back by name
//! through the buffer, checked, and truncated to 4 KiB; a 4 KiB entry is read back, checked,
//! and unlinked. The lane boots three times on one data disk, so every stage starts from what
//! the last boot committed.
//!
//! Before that, [`check_folders`] (#509) checks a folder handle's isolation in the probe's
//! folder directory, every boot: the subfolder `a`'s note written on the disk's first boot is
//! read back through a handle opened on `a`, which reaches nothing outside `a`. Then
//! [`check_v2`] (#656) sends one v2 request through the folder directory, which must be
//! answered `Unsupported`, and one through the table directory, which must be refused.
//!
//! On a SlateFS volume the same image runs one role of [`slatefs`] instead (#550), when its
//! launcher names one.

#![cfg_attr(not(test), no_std)]

pub mod slatefs;

use clean_slate_capability::Rights;
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EAGAIN, STATUS_ENOENT, STATUS_ESTALE, STATUS_ETIMEDOUT,
};
use clean_slate_native_abi::storage_v2::V2Status;
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::storage::{Directory, Entry, Folder, Object, StorageV2, V2Target};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_service_fixtures::storage_probe::{
    probe_byte, ProbeFailure, ProbeStage, ProbeStep, STORAGE_PROBE_FILE_BYTES,
    STORAGE_PROBE_FILE_NAME, STORAGE_PROBE_FOLDER_NOTE, STORAGE_PROBE_TRUNCATED_BYTES,
    V2_OUTPUT_DETAIL,
};

/// Checks folder isolation in `folder`, the probe's folder directory (#509). Makes subfolders
/// `a` and `b` (with a file in `b`) and `a`'s note on a disk's first boot, then opens a handle
/// on `a` and checks it reads the note and reaches nothing outside `a`: not `b` or its file
/// (the storage service refuses them), not the folder directory itself (the kernel refuses
/// it), and no move out of `a`.
pub fn check_folders<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    mut note: impl FnMut(&mut S, ProbeStep),
) -> Result<(), ProbeFailure> {
    note(sys, ProbeStep::FolderSetup);
    let setup = |error| failure(ProbeStep::FolderSetup, error);
    let a = child(sys, folder, b"a", true).map_err(setup)?;
    let b = child(sys, folder, b"b", true).map_err(setup)?;
    let in_a = folder.folder(&a).map_err(setup)?;
    let in_b = folder.folder(&b).map_err(setup)?;
    let theirs = child(sys, in_b, b"theirs", false).map_err(setup)?;
    let mine = match in_a.lookup(sys, b"note") {
        Ok(record) => record,
        Err(Error::Failed(STATUS_ENOENT)) => {
            let record = in_a.create_file(sys, b"note").map_err(setup)?;
            in_a.file(&record)
                .write_at(sys, 0, STORAGE_PROBE_FOLDER_NOTE)
                .map_err(setup)?;
            in_a.commit(sys).map_err(setup)?;
            record
        }
        Err(error) => return Err(setup(error)),
    };

    note(sys, ProbeStep::FolderOpen);
    let opened = folder
        .open(sys, &a, Rights::empty())
        .map_err(|error| failure(ProbeStep::FolderOpen, error))?;

    note(sys, ProbeStep::FolderIsolation);
    let isolation = |error| failure(ProbeStep::FolderIsolation, error);
    let found = opened.lookup(sys, b"note").map_err(isolation)?;
    let mut bytes = [0u8; 64];
    let read = opened
        .file(&found)
        .read_at(sys, 0, &mut bytes)
        .map_err(isolation)?;
    if found.id != mine.id || &bytes[..read] != STORAGE_PROBE_FOLDER_NOTE {
        return Err(ProbeFailure {
            step: ProbeStep::FolderIsolation,
            detail: read as u64,
        });
    }
    let reach = opened.handle();
    let checks: [(u64, Result<(), Error>); 5] = [
        (
            STATUS_ENOENT,
            Folder::new(reach, b.id).lookup(sys, b"theirs").map(drop),
        ),
        (
            STATUS_ENOENT,
            Object::new(reach, theirs.id)
                .read_at(sys, 0, &mut bytes)
                .map(drop),
        ),
        (
            STATUS_ENOENT,
            opened
                .rename(sys, b"note", Folder::new(reach, b.id), b"note")
                .map(drop),
        ),
        (
            STATUS_ENOENT,
            opened.open(sys, &b, Rights::empty()).map(drop),
        ),
        (
            STATUS_EACCES,
            Folder::new(reach, folder.id()).lookup(sys, b"a").map(drop),
        ),
    ];
    for (number, (expected, result)) in checks.into_iter().enumerate() {
        match result {
            Err(Error::Failed(status)) if status == expected => {}
            Err(error) => return Err(isolation(error)),
            Ok(()) => {
                return Err(ProbeFailure {
                    step: ProbeStep::FolderIsolation,
                    detail: number as u64 + 1,
                })
            }
        }
    }
    Ok(())
}

/// The bytes of the shared buffer the v2 check allocates, all of them its one slice.
pub const V2_BUFFER_BYTES: usize = 4096;

/// Checks the v2 storage request path in a boot (#656, #537). Through `folder`, the probe's
/// folder directory, one `lookup` of `a` from a [`V2_BUFFER_BYTES`] shared buffer must come
/// back `Unsupported` (what the storage service answers every v2 request on a v4 disk), for its
/// own sequence (the client checks the completion answers the request it sent), with no
/// output: the kernel's submit, slice pin, attestation, input copy at `SERVICE_NEXT` and
/// checked completion all ran. Then one request through `directory`, a table directory, must
/// be refused `EACCES`: the v2 boundary carries v2 only through a folder directory. The
/// buffer is released either way.
pub fn check_v2<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    directory: Directory,
    mut note: impl FnMut(&mut S, ProbeStep),
) -> Result<(), ProbeFailure> {
    note(sys, ProbeStep::V2Lookup);
    let mut buffer = SharedBuffer::allocate(sys, V2_BUFFER_BYTES)
        .map_err(|error| failure(ProbeStep::V2Lookup, error))?;
    let checked = v2_requests(sys, &mut buffer, folder, directory, &mut note);
    let _ = buffer.release(sys);
    checked
}

fn v2_requests<S: Syscalls>(
    sys: &mut S,
    buffer: &mut SharedBuffer,
    folder: Folder,
    directory: Directory,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<(), ProbeFailure> {
    let lookup = |error| failure(ProbeStep::V2Lookup, error);
    let mut client = StorageV2::new(folder.handle(), buffer, 0, V2_BUFFER_BYTES).map_err(lookup)?;
    // The fixed folder's capability is not bound to an epoch: the header's is not checked.
    let target = V2Target {
        id: folder.id(),
        epoch: 0,
    };
    let reply = client.lookup(sys, target, b"a").map_err(lookup)?;
    if reply.status != V2Status::Unsupported {
        return Err(ProbeFailure {
            step: ProbeStep::V2Lookup,
            detail: u64::from(reply.status.as_u16()),
        });
    }
    if !reply.output.is_empty() {
        return Err(ProbeFailure {
            step: ProbeStep::V2Lookup,
            detail: V2_OUTPUT_DETAIL + reply.output.len() as u64,
        });
    }
    note(sys, ProbeStep::V2Unsupported);

    note(sys, ProbeStep::V2TableDirectory);
    let mut client = StorageV2::new(directory.handle(), buffer, 0, V2_BUFFER_BYTES)
        .map_err(|error| failure(ProbeStep::V2TableDirectory, error))?;
    // A commit of the table itself: the v1 commit's rights and reach allow it, so only the
    // v2 boundary refuses it.
    let table = V2Target {
        id: directory.id(),
        epoch: 0,
    };
    match client.commit(sys, table) {
        Err(Error::Failed(STATUS_EACCES)) => {}
        Err(error) => return Err(failure(ProbeStep::V2TableDirectory, error)),
        Ok(_) => {
            return Err(ProbeFailure {
                step: ProbeStep::V2TableDirectory,
                detail: 0,
            })
        }
    }
    note(sys, ProbeStep::V2Refused);
    Ok(())
}

/// The child `name` of `folder`, made (a folder, or an empty file) when it is missing.
fn child<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    name: &[u8],
    is_folder: bool,
) -> Result<FolderRecord, Error> {
    match folder.lookup(sys, name) {
        Err(Error::Failed(STATUS_ENOENT)) if is_folder => folder.create_folder(sys, name),
        Err(Error::Failed(STATUS_ENOENT)) => folder.create_file(sys, name),
        other => other,
    }
}

const FILE_BYTES: usize = STORAGE_PROBE_FILE_BYTES as usize;
const TRUNCATED_BYTES: usize = STORAGE_PROBE_TRUNCATED_BYTES as usize;

/// Runs one stage. `note` is called as each step starts, for the lane's progress lines.
pub fn run<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
    mut note: impl FnMut(&mut S, ProbeStep),
) -> Result<ProbeStage, ProbeFailure> {
    note(sys, ProbeStep::OpenEntry);
    match directory.open(sys, STORAGE_PROBE_FILE_NAME) {
        // An empty entry is one a boot created and did not get to fill.
        Err(Error::Failed(STATUS_ENOENT)) => write_stage(sys, directory, &mut note),
        Ok(entry) if entry.len == 0 => write_stage(sys, directory, &mut note),
        Err(error) => Err(failure(ProbeStep::OpenEntry, error)),
        Ok(entry) if entry.len == STORAGE_PROBE_FILE_BYTES => {
            truncate_stage(sys, directory, entry, &mut note)
        }
        Ok(entry) if entry.len == STORAGE_PROBE_TRUNCATED_BYTES => {
            remove_stage(sys, directory, entry, &mut note)
        }
        Ok(entry) => Err(ProbeFailure {
            step: ProbeStep::UnexpectedLength,
            detail: entry.len,
        }),
    }
}

/// Creates the entry (or reuses an empty one) and writes 1 MiB into it through a shared buffer, eight 128 KiB offset
/// writes; recording the length commits the bytes and the name together.
fn write_stage<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<ProbeStage, ProbeFailure> {
    note(sys, ProbeStep::CreateEntry);
    let entry = directory
        .create(sys, STORAGE_PROBE_FILE_NAME)
        .map_err(|error| failure(ProbeStep::CreateEntry, error))?;
    let mut buffer = allocate(sys, note)?;
    for (offset, byte) in buffer.bytes().iter_mut().enumerate() {
        *byte = probe_byte(offset as u64);
    }
    note(sys, ProbeStep::WriteBuffer);
    let written = entry
        .object
        .write_from(sys, 0, buffer.handle(), 0, STORAGE_PROBE_FILE_BYTES)
        .map_err(|error| failure(ProbeStep::WriteBuffer, error));
    let _ = buffer.release(sys);
    written?;
    note(sys, ProbeStep::CommitEntry);
    directory
        .set_len(sys, entry.slot, STORAGE_PROBE_FILE_BYTES)
        .map_err(|error| failure(ProbeStep::CommitEntry, error))?;
    expect_len(sys, directory, Some(STORAGE_PROBE_FILE_BYTES), note)?;
    Ok(ProbeStage::Wrote)
}

/// Reads the 1 MiB back by name through a shared buffer, checks every byte, then truncates
/// the entry to 4 KiB and commits.
fn truncate_stage<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
    entry: Entry,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<ProbeStage, ProbeFailure> {
    let mut buffer = allocate(sys, note)?;
    note(sys, ProbeStep::ReadBuffer);
    let read = entry
        .object
        .read_into(sys, 0, buffer.handle(), 0, STORAGE_PROBE_FILE_BYTES);
    let checked = match read {
        Ok(len) if len == STORAGE_PROBE_FILE_BYTES => {
            note(sys, ProbeStep::CheckBytes);
            check_bytes(buffer.bytes())
        }
        Ok(len) => Err(ProbeFailure {
            step: ProbeStep::ReadBuffer,
            detail: len,
        }),
        Err(error) => Err(failure(ProbeStep::ReadBuffer, error)),
    };
    let _ = buffer.release(sys);
    checked?;
    note(sys, ProbeStep::Truncate);
    entry
        .object
        .truncate(sys, STORAGE_PROBE_TRUNCATED_BYTES)
        .map_err(|error| failure(ProbeStep::Truncate, error))?;
    note(sys, ProbeStep::RecordLength);
    directory
        .set_len(sys, entry.slot, STORAGE_PROBE_TRUNCATED_BYTES)
        .map_err(|error| failure(ProbeStep::RecordLength, error))?;
    expect_len(sys, directory, Some(STORAGE_PROBE_TRUNCATED_BYTES), note)?;
    Ok(ProbeStage::Truncated)
}

/// Reads the truncated entry back, checks it ends at 4 KiB, then unlinks it.
fn remove_stage<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
    entry: Entry,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<ProbeStage, ProbeFailure> {
    note(sys, ProbeStep::ReadTruncated);
    // A read past the new end shows the cut: only 4 KiB come back.
    let mut bytes = [0u8; TRUNCATED_BYTES + 512];
    match entry.object.read_at(sys, 0, &mut bytes) {
        Ok(TRUNCATED_BYTES) => {}
        Ok(len) => {
            return Err(ProbeFailure {
                step: ProbeStep::ReadTruncated,
                detail: len as u64,
            })
        }
        Err(error) => return Err(failure(ProbeStep::ReadTruncated, error)),
    }
    note(sys, ProbeStep::CheckBytes);
    check_bytes(&bytes[..TRUNCATED_BYTES])?;
    note(sys, ProbeStep::Unlink);
    directory
        .unlink(sys, STORAGE_PROBE_FILE_NAME)
        .map_err(|error| failure(ProbeStep::Unlink, error))?;
    expect_len(sys, directory, None, note)?;
    Ok(ProbeStage::Removed)
}

fn allocate<S: Syscalls>(
    sys: &mut S,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<SharedBuffer, ProbeFailure> {
    note(sys, ProbeStep::AllocateBuffer);
    SharedBuffer::allocate(sys, FILE_BYTES)
        .map_err(|error| failure(ProbeStep::AllocateBuffer, error))
}

/// Opens the entry again from the committed table: `len`, or no entry for `None`.
fn expect_len<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
    len: Option<u64>,
    note: &mut impl FnMut(&mut S, ProbeStep),
) -> Result<(), ProbeFailure> {
    note(sys, ProbeStep::ReopenEntry);
    match (directory.open(sys, STORAGE_PROBE_FILE_NAME), len) {
        (Ok(entry), Some(len)) if entry.len == len => Ok(()),
        (Err(Error::Failed(STATUS_ENOENT)), None) => Ok(()),
        (Ok(entry), _) => Err(ProbeFailure {
            step: ProbeStep::ReopenEntry,
            detail: entry.len,
        }),
        (Err(error), _) => Err(failure(ProbeStep::ReopenEntry, error)),
    }
}

/// The first offset whose byte is not the probe pattern fails the check.
fn check_bytes(bytes: &[u8]) -> Result<(), ProbeFailure> {
    match bytes
        .iter()
        .enumerate()
        .position(|(offset, byte)| *byte != probe_byte(offset as u64))
    {
        None => Ok(()),
        Some(offset) => Err(ProbeFailure {
            step: ProbeStep::CheckBytes,
            detail: offset as u64,
        }),
    }
}

fn failure(step: ProbeStep, error: Error) -> ProbeFailure {
    ProbeFailure {
        step,
        detail: match error {
            Error::Gone => STATUS_ESTALE,
            Error::TimedOut => STATUS_ETIMEDOUT,
            Error::WouldBlock => STATUS_EAGAIN,
            Error::Failed(status) => status,
        },
    }
}

#[cfg(test)]
mod tests;
