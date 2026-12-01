//! The directory capability (#312): a directory is a name table object and the entry objects
//! that follow it, the model the Linux `/home` projection introduced (#304).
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
/// The home directory's table object (#304): the Linux shell's `/home`, and the native
/// shell's home directory (#390). Its files are objects `0x4D0001..=0x4D000F`.
pub const HOME_DIRECTORY_ID: u64 = 0x004D_0000;
/// The documents directory's table object (#414): the home directory's `Documents/` folder.
/// Its files are objects `0x4D0101..=0x4D010F`, clear of home's own entries.
pub const DOCUMENTS_DIRECTORY_ID: u64 = 0x004D_0100;
/// The name the documents directory has in the home directory.
pub const DOCUMENTS_FOLDER_NAME: &[u8] = b"Documents";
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

/// Whether the storage service records per-app access to `directory`'s table and entries
/// for the privacy ledger (#409). Only the directories apps keep a user's files in (the home
/// directory and its named folders): never a service's own store (the audit store would
/// record its own writes, each write a record), and never an app's own state directory
/// (#464), which holds no user file.
pub const fn is_ledgered(directory: u64) -> bool {
    directory == HOME_DIRECTORY_ID || directory == DOCUMENTS_DIRECTORY_ID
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

/// A named folder (#414): a directory nested one level in another, listed in it as
/// `name/`. Its table is not one of the parent's entries: the folders are this fixed table,
/// so a parent's name table keeps its format and the Linux `/home` never sees them. A
/// `DIRECTORY` capability on the parent covers the folder's table and entries
/// ([`covers`]); one on the folder covers the folder alone. A new folder (Pictures, ...) is
/// one more row here and needs no kernel code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedFolder {
    pub parent: u64,
    pub name: &'static [u8],
    pub id: u64,
}

pub const NAMED_FOLDERS: &[NamedFolder] = &[NamedFolder {
    parent: HOME_DIRECTORY_ID,
    name: DOCUMENTS_FOLDER_NAME,
    id: DOCUMENTS_DIRECTORY_ID,
}];

/// The folder `name` in directory `parent`.
pub fn named_folder(parent: u64, name: &[u8]) -> Option<&'static NamedFolder> {
    NAMED_FOLDERS
        .iter()
        .find(|folder| folder.parent == parent && folder.name == name)
}

/// The folders in directory `parent`, in table order.
pub fn named_folders(parent: u64) -> impl Iterator<Item = &'static NamedFolder> {
    NAMED_FOLDERS
        .iter()
        .filter(move |folder| folder.parent == parent)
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

/// The folders with fixed ids, parents before their children.
pub const FOLDER_DIRECTORIES: &[FolderDirectory] = &[FolderDirectory {
    id: STORAGE_PROBE_FOLDER_ID,
    parent: None,
    name: "storage-probe",
    ledgered: false,
}];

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

/// Whether a `DIRECTORY` capability on directory `directory`'s table reaches `object`
/// besides the table itself: one of its entries, or the table or an entry of one of its
/// named folders. A folder directory's capability ([`is_folder_directory`]) reaches no
/// fixed-id object.
pub const fn covers(directory: u64, object: u64) -> bool {
    if is_folder_directory(directory) {
        return false;
    }
    if is_entry_of(directory, object) {
        return true;
    }
    let mut index = 0;
    while index < NAMED_FOLDERS.len() {
        let folder = &NAMED_FOLDERS[index];
        if folder.parent == directory && (object == folder.id || is_entry_of(folder.id, object)) {
            return true;
        }
        index += 1;
    }
    false
}

/// Whether `object` is a name table a `DIRECTORY` capability on `directory` reaches: its own,
/// or one of its named folders' (#414). A write of one is compared with the table it replaces
/// for the privacy ledger (#409).
pub const fn is_table_under(directory: u64, object: u64) -> bool {
    if object == directory {
        return true;
    }
    let mut index = 0;
    while index < NAMED_FOLDERS.len() {
        let folder = &NAMED_FOLDERS[index];
        if folder.parent == directory && folder.id == object {
            return true;
        }
        index += 1;
    }
    false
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

    #[test]
    fn home_covers_its_documents_folder_and_documents_covers_only_itself() {
        let documents = DOCUMENTS_DIRECTORY_ID;
        let last = |directory| entry_object_id(directory, DIRECTORY_MAX_ENTRIES - 1);
        for object in [
            entry_object_id(HOME_DIRECTORY_ID, 0),
            last(HOME_DIRECTORY_ID),
            documents,
            entry_object_id(documents, 0),
            last(documents),
        ] {
            assert!(covers(HOME_DIRECTORY_ID, object), "{object:#x}");
        }
        assert!(!covers(HOME_DIRECTORY_ID, HOME_DIRECTORY_ID));
        assert!(!covers(HOME_DIRECTORY_ID, last(documents) + 1));
        assert!(!covers(HOME_DIRECTORY_ID, last(HOME_DIRECTORY_ID) + 1));
        // The folder reaches its own entries and nothing of home's.
        assert!(covers(documents, entry_object_id(documents, 0)));
        assert!(covers(documents, last(documents)));
        for object in [
            HOME_DIRECTORY_ID,
            entry_object_id(HOME_DIRECTORY_ID, 0),
            last(HOME_DIRECTORY_ID),
            documents,
            last(documents) + 1,
        ] {
            assert!(!covers(documents, object), "{object:#x}");
        }
        // Home's entries end before the folder's table.
        assert!(last(HOME_DIRECTORY_ID) < documents);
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
        assert!(named_folders(terminal).next().is_none());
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
        for table in [HOME_DIRECTORY_ID, 0x004E_0000, app_state_directory_id(9)] {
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
    fn named_folders_are_found_by_parent_and_name() {
        let documents = named_folder(HOME_DIRECTORY_ID, b"Documents").unwrap();
        assert_eq!(documents.id, DOCUMENTS_DIRECTORY_ID);
        assert_eq!(named_folder(HOME_DIRECTORY_ID, b"documents"), None);
        assert_eq!(named_folder(DOCUMENTS_DIRECTORY_ID, b"Documents"), None);
        assert_eq!(named_folders(HOME_DIRECTORY_ID).count(), 1);
        assert_eq!(named_folders(DOCUMENTS_DIRECTORY_ID).count(), 0);
        for folder in NAMED_FOLDERS {
            assert_eq!(validate_name(folder.name), Ok(()));
            // No folder nests further, so a folder's capability never reaches past its own
            // entries.
            assert_eq!(named_folders(folder.id).count(), 0);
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
