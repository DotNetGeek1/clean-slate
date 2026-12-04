//! Directories: the user's folders and the fixed-id name tables.
//!
//! **Home and Documents (#509, #440).** The user's files live in store folders: the home
//! folder ([`HOME_DIRECTORY_ID`]) and its `Documents` folder ([`DOCUMENTS_DIRECTORY_ID`]),
//! two of the [`FOLDER_DIRECTORIES`]. The storage service creates them when it starts (and
//! moves a store written before #509, whose home and Documents were name tables, into them
//! once); a `DIRECTORY` capability on one reaches its subtree through the folder operations
//! of `crate::object`, with the limits of the store's folders (names of 1 to 32 bytes, 16
//! folders deep, files of up to the store's object size). Home is defined here, natively: the
//! native shell works in it, the Documents app in its `Documents` folder, and the Linux
//! personality projects it at `/home`.
//!
//! **Name tables (#312).** A table directory is a name table object and the entry objects
//! that follow it, the model the Linux `/home` projection introduced (#304) and the per-app
//! state directories (#464) keep.
//!
//! Directory `D` is the table object `D`; the object of entry `slot` is
//! [`entry_object_id`]`(D, slot)`, `D + 1 + slot`. A `PersistentObject` capability on `D`
//! with `Rights::DIRECTORY` authorises its `READ` and `WRITE` on every entry object too, so
//! one capability covers the directory: the per-holder capability quota cannot hold one per
//! entry. The table maps each live slot to its name and length.
//!
//! The table is one 512-byte object, so one write replaces it, and the commit that follows
//! it is the commit point: names, lengths and the entries' staged bytes become durable
//! together. A crash loses what changed since the last commit, never the agreement between
//! the table's lengths and the bytes.
//!
//! Layout, little-endian: an 8-byte magic ([`DIRECTORY_MAGIC`], which keeps the `/home`
//! format's name), 24 reserved zero bytes, then one 32-byte entry per slot: the length
//! (`u32`), the name length (`u8`, 0 for a free slot) and the name, zero-padded to
//! [`DIRECTORY_NAME_MAX`] bytes.

pub const DIRECTORY_MAX_ENTRIES: usize = 15;
/// The home folder (#509): the user's files, the store folder [`HOME_FOLDER_NAME`] in the
/// store's root. `Grant::HomeDirectory` names it by this id; the native shell works in it
/// (#390) and the Linux personality projects it at `/home` (#304, #440). Before #509 this id
/// was its name table, and its files the objects after it.
pub const HOME_DIRECTORY_ID: u64 = 0x004D_0000;
/// The home folder's name in the store's root.
pub const HOME_FOLDER_NAME: &str = "home";
/// The Documents folder (#414, #509): the folder [`DOCUMENTS_FOLDER_NAME`] in home.
/// `Grant::DocumentsDirectory` names it by this id; a home capability reaches it as well.
pub const DOCUMENTS_DIRECTORY_ID: u64 = 0x004D_0100;
/// The Documents folder's name in the home folder.
pub const DOCUMENTS_FOLDER_NAME: &[u8] = b"Documents";
/// The file the Documents app writes a save to before it renames it over the file it saves
/// (#573), directly in the Documents folder. The storage service keeps the name the Documents
/// app's own: no other app, and no capability but the Documents folder's, may create, write,
/// read, rename, move or remove a file of this name there.
pub const DOCUMENTS_SAVE_TEMP_NAME: &[u8] = b".documents-saving";
pub const DIRECTORY_NAME_MAX: usize = 27;
/// Largest entry a directory takes. The storage service's live-byte budget is under 3 MiB
/// for the whole store.
pub const DIRECTORY_MAX_ENTRY_BYTES: u64 = 1024 * 1024;
pub const DIRECTORY_TABLE_BYTES: usize = 512;
pub const DIRECTORY_MAGIC: [u8; 8] = *b"CSHOME01";

const HEADER_BYTES: usize = 32;
const ENTRY_BYTES: usize = 32;
const _: () = assert!(HEADER_BYTES + DIRECTORY_MAX_ENTRIES * ENTRY_BYTES == DIRECTORY_TABLE_BYTES);
const _: () = assert!(4 + 1 + DIRECTORY_NAME_MAX == ENTRY_BYTES);

/// The object of entry `slot` in directory `directory`.
pub const fn entry_object_id(directory: u64, slot: usize) -> u64 {
    directory + 1 + slot as u64
}

/// Whether `object` is one of directory `directory`'s entry objects.
pub const fn is_entry_of(directory: u64, object: u64) -> bool {
    object > directory && object - directory <= DIRECTORY_MAX_ENTRIES as u64
}

/// Whether the storage service records per-app access through fixed-id directory
/// `directory` for the privacy ledger (#409): a folder a user keeps files in (home and its
/// Documents, [`FolderDirectory::ledgered`]). Never a service's own store (the audit store
/// would record its own writes, each write a record), and never an app's own state directory
/// (#464), which holds no user file. A folder handle's folder is ledgered when it is within
/// one of these, which the storage service decides.
pub const fn is_ledgered(directory: u64) -> bool {
    match folder_directory(directory) {
        Some(folder) => folder.ledgered,
        None => false,
    }
}

/// The first per-app state directory's table (#464). App `app` (its manifest row id, the
/// app's identity until apps install from disk) has the directory whose table is
/// [`app_state_directory_id`]`(app)`: one 16-object block (the table and its 15 entries) per
/// possible row id, so no two apps' blocks overlap, and the whole range is above every other
/// fixed object id (the Linux `/tmp` objects at `0x4C_0000`, home and its folders at
/// `0x4D_0000`, the storage probe's directory at `0x4E_0000`, the audit store at `0x4F_0000`).
pub const APP_STATE_DIRECTORY_BASE: u64 = 0x0100_0000_0000;
/// Objects in one app's state block: its table and its entries.
const APP_STATE_BLOCK: u64 = 1 + DIRECTORY_MAX_ENTRIES as u64;
/// One past the last object of the per-app state range: a block for every `u32` row id.
pub const APP_STATE_DIRECTORY_END: u64 =
    APP_STATE_DIRECTORY_BASE + (u32::MAX as u64 + 1) * APP_STATE_BLOCK;
/// Most bytes an app's state directory holds (#464): its table and every entry, counted by
/// the storage service, which refuses a write or truncate that would grow the directory past
/// it. A small fixed limit: app state is settings and caches, not a user's files.
pub const APP_STATE_MAX_BYTES: u64 = 64 * 1024;

const _: () = assert!(APP_STATE_BLOCK == 16);
const _: () = assert!(DIRECTORY_TABLE_BYTES as u64 <= APP_STATE_MAX_BYTES);

/// The table of app `app`'s state directory (#464).
pub const fn app_state_directory_id(app: u32) -> u64 {
    APP_STATE_DIRECTORY_BASE + app as u64 * APP_STATE_BLOCK
}

/// The state directory whose table or entry `object` is, if it is one.
pub const fn app_state_directory_of(object: u64) -> Option<u64> {
    if object < APP_STATE_DIRECTORY_BASE || object >= APP_STATE_DIRECTORY_END {
        return None;
    }
    let offset = object - APP_STATE_DIRECTORY_BASE;
    Some(object - offset % APP_STATE_BLOCK)
}

/// Ids from here up are the storage service's folders and files (#463, #509): the store gives
/// each one it creates `FOLDER_ID_BASE + epoch`, so such an id is never reused. The base
/// itself is the store's implicit root, which no capability names.
pub const FOLDER_ID_BASE: u64 = 1 << 63;

/// Whether `id` is a folder or file the store's folder operations made (#509): above
/// [`FOLDER_ID_BASE`], and not `u64::MAX`, which names the storage service's role.
pub const fn is_tree_id(id: u64) -> bool {
    id > FOLDER_ID_BASE && id != u64::MAX
}

/// The folder the storage lane's probe works in (#509): a folder directory, beside the
/// probe's table directory (`0x4E_0000` and its entries).
pub const STORAGE_PROBE_FOLDER_ID: u64 = 0x004E_0100;

/// A folder with a fixed id (#509): a capability granted at launch names it by `id`, and the
/// storage service finds it as the folder `name` in `parent` (`None`: the store's root),
/// creating it when it starts if it is missing. Every other folder is reached from one of
/// these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderDirectory {
    pub id: u64,
    pub parent: Option<u64>,
    pub name: &'static str,
    /// Whether accesses through it are in the privacy ledger (#409): a user's files.
    pub ledgered: bool,
}

/// The folders with fixed ids, parents before their children: home and its Documents
/// (#509), the storage lane's probe folder, and the apps folder (#447,
/// [`crate::apps::APPS_DIRECTORY_ID`]). The apps folder is ledgered so that installing and
/// removing an app leave records in the privacy ledger, through the same access records as a
/// user's files.
pub const FOLDER_DIRECTORIES: &[FolderDirectory] = &[
    FolderDirectory {
        id: HOME_DIRECTORY_ID,
        parent: None,
        name: HOME_FOLDER_NAME,
        ledgered: true,
    },
    FolderDirectory {
        id: DOCUMENTS_DIRECTORY_ID,
        parent: Some(HOME_DIRECTORY_ID),
        name: "Documents",
        ledgered: true,
    },
    FolderDirectory {
        id: STORAGE_PROBE_FOLDER_ID,
        parent: None,
        name: "storage-probe",
        ledgered: false,
    },
    FolderDirectory {
        id: crate::apps::APPS_DIRECTORY_ID,
        parent: None,
        name: crate::apps::APPS_FOLDER_NAME,
        ledgered: true,
    },
];

/// The folder with fixed id `id`.
pub const fn folder_directory(id: u64) -> Option<&'static FolderDirectory> {
    let mut index = 0;
    while index < FOLDER_DIRECTORIES.len() {
        if FOLDER_DIRECTORIES[index].id == id {
            return Some(&FOLDER_DIRECTORIES[index]);
        }
        index += 1;
    }
    None
}

/// Whether a `DIRECTORY` capability on `id` is a folder's (#509): one of
/// [`FOLDER_DIRECTORIES`], or a folder handle (a [`is_tree_id`] id). Such a capability reaches
/// the folder's subtree, which the storage service decides; never a fixed-id object.
pub const fn is_folder_directory(id: u64) -> bool {
    is_tree_id(id) || folder_directory(id).is_some()
}

/// Whether a `DIRECTORY` capability on table directory `directory` reaches `object` besides
/// the table itself: one of its entries. A folder directory's capability
/// ([`is_folder_directory`]) reaches no fixed-id object.
pub const fn covers(directory: u64, object: u64) -> bool {
    !is_folder_directory(directory) && is_entry_of(directory, object)
}

/// Why a directory operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// An empty name, `.`, `..`, or one holding `/` or NUL.
    InvalidName,
    /// A name longer than [`DIRECTORY_NAME_MAX`].
    NameTooLong,
    /// Every slot is taken.
    Full,
    /// No entry in that slot.
    NoEntry,
    /// The slot is taken.
    SlotTaken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    name: [u8; DIRECTORY_NAME_MAX],
    name_len: u8,
    pub len: u32,
}

impl DirectoryEntry {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    fn new(name: &[u8]) -> Self {
        let mut entry = Self {
            name: [0; DIRECTORY_NAME_MAX],
            name_len: name.len() as u8,
            len: 0,
        };
        entry.name[..name.len()].copy_from_slice(name);
        entry
    }
}

/// Why a stored table was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryTableError {
    BadLength,
    BadMagic,
    BadEntry,
    DuplicateName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryTable {
    entries: [Option<DirectoryEntry>; DIRECTORY_MAX_ENTRIES],
}

impl DirectoryTable {
    pub const fn empty() -> Self {
        Self {
            entries: [None; DIRECTORY_MAX_ENTRIES],
        }
    }

    pub fn entry(&self, slot: usize) -> Option<&DirectoryEntry> {
        self.entries.get(slot).and_then(Option::as_ref)
    }

    pub fn entry_mut(&mut self, slot: usize) -> Option<&mut DirectoryEntry> {
        self.entries.get_mut(slot).and_then(Option::as_mut)
    }

    /// Live `(slot, entry)` pairs in slot order.
    pub fn live(&self) -> impl Iterator<Item = (usize, &DirectoryEntry)> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| entry.as_ref().map(|entry| (slot, entry)))
    }

    pub fn live_count(&self) -> usize {
        self.live().count()
    }

    pub fn total_bytes(&self) -> u64 {
        self.live().map(|(_, entry)| u64::from(entry.len)).sum()
    }

    pub fn find(&self, name: &[u8]) -> Option<usize> {
        self.live()
            .find(|(_, entry)| entry.name() == name)
            .map(|(slot, _)| slot)
    }

    /// The slot a new entry would take: the first free one.
    pub fn free_slot(&self) -> Result<usize, DirectoryError> {
        self.entries
            .iter()
            .position(Option::is_none)
            .ok_or(DirectoryError::Full)
    }

    /// Creates an empty entry `name` in `slot`. The caller checked the name is free.
    pub fn create_at(&mut self, slot: usize, name: &[u8]) -> Result<(), DirectoryError> {
        validate_name(name)?;
        let entry = self.entries.get_mut(slot).ok_or(DirectoryError::NoEntry)?;
        if entry.is_some() {
            return Err(DirectoryError::SlotTaken);
        }
        *entry = Some(DirectoryEntry::new(name));
        Ok(())
    }

    pub fn remove(&mut self, slot: usize) {
        if let Some(entry) = self.entries.get_mut(slot) {
            *entry = None;
        }
    }

    /// Renames the entry in `slot` to `name`, removing the entry that had `name`, if any.
    /// Returns the slot it removed.
    pub fn rename(&mut self, slot: usize, name: &[u8]) -> Result<Option<usize>, DirectoryError> {
        validate_name(name)?;
        if self.entry(slot).is_none() {
            return Err(DirectoryError::NoEntry);
        }
        let victim = self.find(name).filter(|victim| *victim != slot);
        if let Some(victim) = victim {
            self.remove(victim);
        }
        let len = self.entry(slot).map_or(0, |entry| entry.len);
        let mut entry = DirectoryEntry::new(name);
        entry.len = len;
        self.entries[slot] = Some(entry);
        Ok(victim)
    }

    pub fn encode(&self) -> [u8; DIRECTORY_TABLE_BYTES] {
        let mut out = [0u8; DIRECTORY_TABLE_BYTES];
        out[..DIRECTORY_MAGIC.len()].copy_from_slice(&DIRECTORY_MAGIC);
        for (slot, entry) in self.live() {
            let at = HEADER_BYTES + slot * ENTRY_BYTES;
            out[at..at + 4].copy_from_slice(&entry.len.to_le_bytes());
            out[at + 4] = entry.name_len;
            out[at + 5..at + 5 + entry.name_len as usize].copy_from_slice(entry.name());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryTableError> {
        if bytes.len() != DIRECTORY_TABLE_BYTES {
            return Err(DirectoryTableError::BadLength);
        }
        if bytes[..DIRECTORY_MAGIC.len()] != DIRECTORY_MAGIC
            || bytes[DIRECTORY_MAGIC.len()..HEADER_BYTES]
                .iter()
                .any(|b| *b != 0)
        {
            return Err(DirectoryTableError::BadMagic);
        }
        let mut table = Self::empty();
        for slot in 0..DIRECTORY_MAX_ENTRIES {
            let at = HEADER_BYTES + slot * ENTRY_BYTES;
            let raw = &bytes[at..at + ENTRY_BYTES];
            let len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let name_len = raw[4] as usize;
            if name_len == 0 {
                if raw.iter().any(|b| *b != 0) {
                    return Err(DirectoryTableError::BadEntry);
                }
                continue;
            }
            if name_len > DIRECTORY_NAME_MAX || raw[5 + name_len..].iter().any(|b| *b != 0) {
                return Err(DirectoryTableError::BadEntry);
            }
            let name = &raw[5..5 + name_len];
            if validate_name(name).is_err() || u64::from(len) > DIRECTORY_MAX_ENTRY_BYTES {
                return Err(DirectoryTableError::BadEntry);
            }
            if table.find(name).is_some() {
                return Err(DirectoryTableError::DuplicateName);
            }
            let mut entry = DirectoryEntry::new(name);
            entry.len = len;
            table.entries[slot] = Some(entry);
        }
        Ok(table)
    }
}

/// A name a directory can hold: 1 to [`DIRECTORY_NAME_MAX`] bytes, no `/` or NUL, not `.`
/// or `..`.
pub fn validate_name(name: &[u8]) -> Result<(), DirectoryError> {
    if name.len() > DIRECTORY_NAME_MAX {
        return Err(DirectoryError::NameTooLong);
    }
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|b| *b == b'/' || *b == 0)
    {
        return Err(DirectoryError::InvalidName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_with(names: &[&[u8]]) -> DirectoryTable {
        let mut table = DirectoryTable::empty();
        for name in names {
            let slot = table.free_slot().unwrap();
            table.create_at(slot, name).unwrap();
        }
        table
    }

    #[test]
    fn an_empty_table_round_trips() {
        let table = DirectoryTable::empty();
        assert_eq!(DirectoryTable::decode(&table.encode()), Ok(table));
        assert_eq!(table.live_count(), 0);
    }

    #[test]
    fn names_and_lengths_round_trip_in_their_slots() {
        let mut table = table_with(&[b"doomsav0.dsg", b"default.cfg", b"doomsav5.dsg"]);
        table.entry_mut(0).unwrap().len = 180 * 1024;
        table.entry_mut(1).unwrap().len = 3;
        table.remove(1);
        let longest = [b'n'; DIRECTORY_NAME_MAX];
        table.create_at(1, &longest).unwrap();
        let decoded = DirectoryTable::decode(&table.encode()).unwrap();
        assert_eq!(decoded, table);
        assert_eq!(decoded.find(b"doomsav0.dsg"), Some(0));
        assert_eq!(decoded.find(&longest), Some(1));
        assert_eq!(decoded.find(b"default.cfg"), None);
        assert_eq!(decoded.total_bytes(), 180 * 1024);
    }

    #[test]
    fn the_table_fills_at_its_slot_count() {
        let mut table = DirectoryTable::empty();
        for index in 0..DIRECTORY_MAX_ENTRIES {
            let name = [b'a' + index as u8];
            table.create_at(table.free_slot().unwrap(), &name).unwrap();
        }
        assert_eq!(table.free_slot(), Err(DirectoryError::Full));
        table.remove(4);
        assert_eq!(table.free_slot(), Ok(4));
        assert_eq!(table.create_at(5, b"z"), Err(DirectoryError::SlotTaken));
    }

    #[test]
    fn rename_keeps_the_slot_and_length_and_replaces_the_target() {
        let mut table = table_with(&[b"doomsav0.dsg.tmp", b"doomsav0.dsg"]);
        table.entry_mut(0).unwrap().len = 77;
        assert_eq!(table.rename(0, b"doomsav0.dsg"), Ok(Some(1)));
        assert_eq!(table.find(b"doomsav0.dsg"), Some(0));
        assert_eq!(table.entry(0).unwrap().len, 77);
        assert!(table.entry(1).is_none());
        assert_eq!(table.rename(0, b"doomsav0.dsg"), Ok(None));
        assert_eq!(table.rename(5, b"x"), Err(DirectoryError::NoEntry));
    }

    #[test]
    fn bad_names_are_refused() {
        let mut table = DirectoryTable::empty();
        for name in [&b""[..], b".", b"..", b"a/b", b"a\0b"] {
            assert_eq!(table.create_at(0, name), Err(DirectoryError::InvalidName));
        }
        assert_eq!(
            table.create_at(0, &[b'x'; DIRECTORY_NAME_MAX + 1]),
            Err(DirectoryError::NameTooLong)
        );
    }

    #[test]
    fn damaged_tables_are_refused() {
        let good = table_with(&[b"a", b"b"]).encode();
        assert_eq!(
            DirectoryTable::decode(&good[..100]),
            Err(DirectoryTableError::BadLength)
        );
        let mut bad = good;
        bad[0] ^= 1;
        assert_eq!(
            DirectoryTable::decode(&bad),
            Err(DirectoryTableError::BadMagic)
        );
        let mut bad = good;
        bad[HEADER_BYTES + 4] = DIRECTORY_NAME_MAX as u8 + 1;
        assert_eq!(
            DirectoryTable::decode(&bad),
            Err(DirectoryTableError::BadEntry)
        );
        let mut bad = good;
        bad[HEADER_BYTES + ENTRY_BYTES + 5] = b'a';
        assert_eq!(
            DirectoryTable::decode(&bad),
            Err(DirectoryTableError::DuplicateName)
        );
        let mut bad = good;
        bad[HEADER_BYTES..HEADER_BYTES + 4]
            .copy_from_slice(&(DIRECTORY_MAX_ENTRY_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            DirectoryTable::decode(&bad),
            Err(DirectoryTableError::BadEntry)
        );
        let mut bad = good;
        bad[HEADER_BYTES + 2 * ENTRY_BYTES] = 1;
        assert_eq!(
            DirectoryTable::decode(&bad),
            Err(DirectoryTableError::BadEntry)
        );
    }

    /// #509: home and Documents are folder directories: Documents is the folder of that name
    /// in home, both are ledgered, and neither capability reaches a fixed id, their old table
    /// entries included.
    #[test]
    fn home_and_documents_are_ledgered_folders_and_reach_no_fixed_id() {
        let home = folder_directory(HOME_DIRECTORY_ID).unwrap();
        let documents = folder_directory(DOCUMENTS_DIRECTORY_ID).unwrap();
        assert_eq!((home.parent, home.name), (None, HOME_FOLDER_NAME));
        assert_eq!(documents.parent, Some(HOME_DIRECTORY_ID));
        assert_eq!(documents.name.as_bytes(), DOCUMENTS_FOLDER_NAME);
        for directory in [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID] {
            assert!(is_folder_directory(directory) && is_ledgered(directory));
            for object in [
                entry_object_id(HOME_DIRECTORY_ID, 0),
                entry_object_id(DOCUMENTS_DIRECTORY_ID, 3),
                DOCUMENTS_DIRECTORY_ID,
            ] {
                assert!(!covers(directory, object), "{object:#x}");
            }
        }
        assert!(!is_ledgered(STORAGE_PROBE_FOLDER_ID) && !is_ledgered(0x004F_0000));
    }

    /// #447: the apps folder is a ledgered folder directory in the store's root, clear of
    /// home's subtree, and neither home's nor Documents' capability reaches its fixed id.
    #[test]
    fn the_apps_folder_is_a_root_folder_no_other_fixed_capability_reaches() {
        use crate::apps::{APPS_DIRECTORY_ID, APPS_FOLDER_NAME};
        let apps = folder_directory(APPS_DIRECTORY_ID).unwrap();
        assert_eq!((apps.parent, apps.name), (None, APPS_FOLDER_NAME));
        assert!(is_folder_directory(APPS_DIRECTORY_ID) && is_ledgered(APPS_DIRECTORY_ID));
        for directory in [
            HOME_DIRECTORY_ID,
            DOCUMENTS_DIRECTORY_ID,
            STORAGE_PROBE_FOLDER_ID,
        ] {
            assert!(!covers(directory, APPS_DIRECTORY_ID));
        }
        assert!(!covers(APPS_DIRECTORY_ID, APPS_DIRECTORY_ID + 1));
        assert_eq!(app_state_directory_of(APPS_DIRECTORY_ID), None);
        assert!(!is_tree_id(APPS_DIRECTORY_ID));
    }

    /// #464: each app's state directory is its own 16-object block, clear of every fixed
    /// directory and of every other app's, and no app's capability reaches another's.
    #[test]
    fn app_state_directories_are_disjoint_and_cover_only_themselves() {
        let terminal = app_state_directory_id(0x5303);
        let monitor = app_state_directory_id(0x5304);
        assert_eq!(app_state_directory_id(0), APP_STATE_DIRECTORY_BASE);
        assert_eq!(monitor - terminal, 16);
        let last = |directory| entry_object_id(directory, DIRECTORY_MAX_ENTRIES - 1);
        // The terminal's last entry ends right before the monitor's table.
        assert_eq!(last(terminal) + 1, monitor);
        assert!(covers(terminal, entry_object_id(terminal, 0)));
        assert!(covers(terminal, last(terminal)));
        for object in [
            terminal,
            monitor,
            entry_object_id(monitor, 0),
            last(monitor),
            terminal - 1,
            HOME_DIRECTORY_ID,
            DOCUMENTS_DIRECTORY_ID,
        ] {
            assert!(!covers(terminal, object), "{object:#x}");
        }
        // Neither home nor Documents reaches an app's state.
        for directory in [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID] {
            assert!(!covers(directory, terminal));
            assert!(!covers(directory, entry_object_id(terminal, 0)));
        }
        // Every object of a block maps back to its table, and nothing else is app state.
        for slot in 0..DIRECTORY_MAX_ENTRIES {
            assert_eq!(
                app_state_directory_of(entry_object_id(terminal, slot)),
                Some(terminal)
            );
        }
        assert_eq!(app_state_directory_of(terminal), Some(terminal));
        assert_eq!(app_state_directory_of(monitor), Some(monitor));
        let highest = app_state_directory_id(u32::MAX);
        assert_eq!(app_state_directory_of(last(highest)), Some(highest));
        assert_eq!(last(highest) + 1, APP_STATE_DIRECTORY_END);
        for object in [
            APP_STATE_DIRECTORY_BASE - 1,
            APP_STATE_DIRECTORY_END,
            HOME_DIRECTORY_ID,
            entry_object_id(DOCUMENTS_DIRECTORY_ID, 3),
            0x004F_0000,
        ] {
            assert_eq!(app_state_directory_of(object), None, "{object:#x}");
        }
        // An app's state is never ledgered as a user's file.
        assert!(!is_ledgered(terminal));
        assert!(is_ledgered(HOME_DIRECTORY_ID) && is_ledgered(DOCUMENTS_DIRECTORY_ID));
    }

    /// #509: a folder directory reaches no fixed-id object, so its subtree is the storage
    /// service's to decide; the table directories keep their fixed ranges.
    #[test]
    fn folder_directories_cover_no_fixed_ids() {
        let probe = STORAGE_PROBE_FOLDER_ID;
        assert!(is_folder_directory(probe));
        assert!(!covers(probe, probe + 1));
        assert!(!covers(probe, entry_object_id(probe, 3)));
        let folder = FOLDER_ID_BASE + 7;
        assert!(is_tree_id(folder) && is_folder_directory(folder));
        assert!(!covers(folder, folder + 1));
        assert!(!is_tree_id(FOLDER_ID_BASE) && !is_tree_id(u64::MAX));
        assert!(!is_folder_directory(u64::MAX) && !is_folder_directory(FOLDER_ID_BASE));
        for table in [0x004E_0000, 0x004F_0000, app_state_directory_id(9)] {
            assert!(!is_folder_directory(table), "{table:#x}");
            assert!(covers(table, entry_object_id(table, 0)));
        }
        // The probe's folder is clear of the probe's table directory.
        assert!(!is_entry_of(0x004E_0000, probe));
        for (index, folder) in FOLDER_DIRECTORIES.iter().enumerate() {
            assert_eq!(folder_directory(folder.id), Some(folder));
            assert!(validate_name(folder.name.as_bytes()).is_ok());
            // A parent comes first, so the service creates it first.
            if let Some(parent) = folder.parent {
                assert!(FOLDER_DIRECTORIES[..index].iter().any(|f| f.id == parent));
            }
        }
    }

    #[test]
    fn entry_objects_follow_the_table_object() {
        let directory = 0x004D_0000;
        assert_eq!(entry_object_id(directory, 0), directory + 1);
        assert_eq!(
            entry_object_id(directory, DIRECTORY_MAX_ENTRIES - 1),
            directory + DIRECTORY_MAX_ENTRIES as u64
        );
        assert!(!is_entry_of(directory, directory));
        assert!(is_entry_of(directory, directory + 1));
        assert!(is_entry_of(
            directory,
            directory + DIRECTORY_MAX_ENTRIES as u64
        ));
        assert!(!is_entry_of(
            directory,
            directory + DIRECTORY_MAX_ENTRIES as u64 + 1
        ));
        assert!(!is_entry_of(directory, directory - 1));
    }
}
