//! The one-time move of home and Documents from name tables into folders (#509).
//!
//! Before #509 the home directory and its Documents folder were 512-byte name tables the
//! apps wrote themselves (`clean_slate_native_abi::directory::DirectoryTable`): the table at
//! a fixed id (`HOME_DIRECTORY_ID`, `DOCUMENTS_DIRECTORY_ID`) and its files the 15 objects after
//! it, every one an object in the store's root. Since #509 they are the store folders `home`
//! (in the root) and `Documents` (in `home`), and their files are files in them.
//!
//! [`migrate_home_tables`] moves a store from the first layout to the second when the storage
//! service starts: each named entry becomes a file of the same name and the bytes the table
//! recorded (its length; bytes past it were never recorded and are dropped), and the tables
//! and every one of their entry objects go. All of it is staged and committed at once, so a
//! crash leaves either the old layout, which migrates again on the next start, or the new one,
//! and never a file in both or in neither. A store without the tables is not written.
//!
//! Names the folder rules refuse are kept as near as they allow: bytes that are not UTF-8
//! become `_`, and a name already in the folder (a file the Linux shell named `Documents`, say)
//! gets `~1`, `~2`, ...
//!
//! A table that does not decode loses nothing either: its names cannot be known, so the
//! table object itself and every one of its entry objects that exists move whole (no length
//! applied) into the folder [`RECOVERED_FOLDER_NAME`] in home, each as `recovered-<id>` (the
//! old object id in hex), where the person and their apps can see them.
//!
//! The move runs once: it runs only while the home folder does not exist, and the commit that
//! makes the home folder is the one that moves the tables. Once home exists the tables' ids
//! are never decoded again, so a table object that appeared later (no capability can write
//! one: a fixed folder's id is never served as a plain object) is never turned into files.

use alloc::string::String;

use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::{
    entry_object_id, DirectoryTable, DIRECTORY_MAX_ENTRIES, DIRECTORY_TABLE_BYTES,
    DOCUMENTS_DIRECTORY_ID, DOCUMENTS_FOLDER_NAME, HOME_DIRECTORY_ID, HOME_FOLDER_NAME,
};

use crate::folders::validate_child_name;
use crate::service::{resolve_folder_directory, stage_folder_directories};
use crate::{ObjectStore, StoreError, MAX_OBJECT_NAME_BYTES};
use alloc::format;

/// What [`migrate_home_tables`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Migrated {
    /// Tables moved into their folders and removed.
    pub tables: usize,
    /// Files moved.
    pub files: usize,
    /// Tables that did not decode, moved whole into [`RECOVERED_FOLDER_NAME`].
    pub recovered: usize,
}

/// The folder in home an undecodable table's objects move to.
pub const RECOVERED_FOLDER_NAME: &str = "recovered";

/// The tables, each with the folder directory its files move to.
const TABLES: [u64; 2] = [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID];

/// Moves the home and Documents name tables into the home and Documents folders, making the
/// folders as needed, and commits once. A store with no table to move is left unwritten.
///
/// On an error nothing is committed but the store holds staged changes: the caller drops
/// them by mounting the device again (the storage service does), and the next start tries
/// again.
pub fn migrate_home_tables<D: BlockDevice>(
    store: &mut ObjectStore<D>,
) -> Result<Migrated, StoreError> {
    let mut done = Migrated::default();
    // Done once: the home folder exists only after the move (or on a store that never had
    // the tables).
    if resolve_folder_directory(store, HOME_DIRECTORY_ID).is_some() {
        return Ok(done);
    }
    let tables: alloc::vec::Vec<(u64, Option<DirectoryTable>)> = TABLES
        .iter()
        .filter_map(|&id| {
            let bytes = store.read_object_by_id(id).ok()?;
            let table = (bytes.len() == DIRECTORY_TABLE_BYTES)
                .then(|| DirectoryTable::decode(&bytes).ok())
                .flatten();
            Some((id, table))
        })
        .collect();
    if tables.is_empty() {
        return Ok(done);
    }
    // The folders first: the home folder, then Documents in it.
    stage_folder_directories(store)?;
    // A folder that could not be made is made again here, so its failure is the move's.
    let home = match resolve_folder_directory(store, HOME_DIRECTORY_ID) {
        Some(home) => home,
        None => store.create_folder(crate::ROOT_FOLDER_ID, HOME_FOLDER_NAME)?,
    };
    for (id, table) in tables {
        let Some(table) = table else {
            recover(store, home, id)?;
            done.recovered += 1;
            continue;
        };
        let folder = match resolve_folder_directory(store, id) {
            Some(folder) => folder,
            None if id == DOCUMENTS_DIRECTORY_ID => {
                let name = core::str::from_utf8(DOCUMENTS_FOLDER_NAME).unwrap_or("Documents");
                store.create_folder(home, name)?
            }
            None => home,
        };
        for (slot, entry) in table.live() {
            let object = entry_object_id(id, slot);
            let name = free_name(store, folder, entry.name());
            if store.object_len(object).is_err() {
                // Named and never written: an empty file.
                store.create_file(folder, &name)?;
            } else {
                store.adopt_as_file(folder, &name, object, entry.len as usize)?;
            }
            done.files += 1;
        }
        // The table and every entry object left: unnamed slots hold nothing reachable.
        for slot in 0..DIRECTORY_MAX_ENTRIES {
            let object = entry_object_id(id, slot);
            if store.object_len(object).is_ok() {
                store.delete_object(object)?;
            }
        }
        store.delete_object(id)?;
        done.tables += 1;
    }
    store.commit()?;
    Ok(done)
}

/// Moves undecodable table `id` and each of its entry objects that exists, whole, into the
/// recovered folder in `home` as `recovered-<id>`, making the folder when it is missing.
fn recover<D: BlockDevice>(
    store: &mut ObjectStore<D>,
    home: u64,
    id: u64,
) -> Result<(), StoreError> {
    let folder = match store.lookup(home, RECOVERED_FOLDER_NAME) {
        Ok(child) if child.kind == crate::ObjectKind::Folder => child.id,
        _ => {
            let name = free_name(store, home, RECOVERED_FOLDER_NAME.as_bytes());
            store.create_folder(home, &name)?
        }
    };
    for object in (0..=DIRECTORY_MAX_ENTRIES as u64).map(|offset| id + offset) {
        if store.object_len(object).is_ok() {
            let name = free_name(store, folder, format!("recovered-{object:x}").as_bytes());
            store.adopt_as_file(folder, &name, object, usize::MAX)?;
        }
    }
    Ok(())
}

/// `raw` as a name `folder` does not have yet: non-UTF-8 bytes as `_`, then `~1`, `~2`, ...
/// until it is free, cut so the whole fits.
fn free_name<D: BlockDevice>(store: &ObjectStore<D>, folder: u64, raw: &[u8]) -> String {
    let mut base: String = String::from_utf8_lossy(raw)
        .chars()
        .map(|c| {
            if c == char::REPLACEMENT_CHARACTER {
                '_'
            } else {
                c
            }
        })
        .collect();
    if validate_child_name(&base).is_err() {
        base = String::from("file");
    }
    let taken = |name: &str| store.lookup(folder, name).is_ok();
    if !taken(&base) {
        return base;
    }
    let mut suffix = 1u32;
    loop {
        let tail = alloc::format!("~{suffix}");
        let mut keep = base.len().min(MAX_OBJECT_NAME_BYTES - tail.len());
        while !base.is_char_boundary(keep) {
            keep -= 1;
        }
        let name = alloc::format!("{}{tail}", &base[..keep]);
        if !taken(&name) {
            return name;
        }
        suffix += 1;
    }
}

/// Why a home migration failed this start ([`StartReport::home_pending`]): 1 the object
/// table is full, 2 the disk is full, 3 the disk failed, 4 anything else.
pub const fn pending_reason(error: StoreError) -> u8 {
    match error {
        StoreError::ObjectTableFull { .. } => 1,
        StoreError::StorageFull { .. } => 2,
        StoreError::Block(_) => 3,
        _ => 4,
    }
}

/// What [`start`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartReport {
    /// The move of home and Documents failed this start and is pending
    /// ([`pending_reason`]); 0 when there was nothing to move or it was done.
    pub home_pending: u8,
}

/// The storage service's start (#509): moves home and Documents from name tables into
/// folders, then makes the fixed-id folders that are missing. A move that fails is dropped by
/// mounting the device again, the old layout is served (home absent: its capabilities reach
/// nothing) and the reason is reported, at every start, until a start's move succeeds;
/// freeing room in the store (deleting files through the other capabilities, which an
/// object table or disk full needs) is what clears it. The folders are not made meanwhile,
/// since a home folder marks the move done.
pub fn start<D: BlockDevice>(
    mut store: ObjectStore<D>,
) -> Result<(ObjectStore<D>, StartReport), StoreError> {
    match migrate_home_tables(&mut store) {
        Ok(_) => {
            // A fixed folder that cannot be made is served absent; never fatal.
            let _ = crate::service::ensure_folder_directories(&mut store);
            Ok((store, StartReport::default()))
        }
        Err(error) => {
            let store = ObjectStore::mount(store.into_inner())?;
            Ok((
                store,
                StartReport {
                    home_pending: pending_reason(error),
                },
            ))
        }
    }
}
