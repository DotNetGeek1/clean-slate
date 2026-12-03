//! Folders (#463): create, list, look up, rename or move, and remove objects relative to a
//! folder.
//!
//! Every operation names a folder by id ([`ROOT_FOLDER_ID`] or a folder object) and a child
//! by its name in that folder. A name is 1 to [`MAX_OBJECT_NAME_BYTES`] bytes of UTF-8, never
//! `.` or `..` and never holding `/` or NUL, so a name only ever reaches a child, and nothing
//! here returns an object's folder: whoever holds a folder reaches its subtree and nothing
//! else. A service that hands out folders checks each folder id a holder names with
//! [`ObjectStore::is_within`] against the folder it was given.
//!
//! Like writes, the operations stage: they take effect at the next
//! [`commit`](ObjectStore::commit), all together, and a crash before it forgets all of them.
//! Each object's folder is one field of its table entry, so a committed move has the object in
//! exactly one folder whichever generation a crash leaves.

use alloc::string::String;
use alloc::vec::Vec;
use clean_slate_block::BlockDevice;

#[cfg(doc)]
use crate::MAX_OBJECT_NAME_BYTES;
use crate::{
    validate_object_name, ObjectKind, ObjectStore, StoreError, StoredObject, MAX_FOLDER_DEPTH,
    ROOT_FOLDER_ID, TREE_ID_BASE,
};

/// One child of a folder, as [`ObjectStore::list`] and [`ObjectStore::lookup`] report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Child {
    pub id: u64,
    pub epoch: u64,
    pub kind: ObjectKind,
    pub name: String,
    /// Bytes of a file, staged changes included; 0 for a folder.
    pub len: usize,
}

impl Child {
    fn of(object: &StoredObject) -> Self {
        Self {
            id: object.id,
            epoch: object.epoch,
            kind: object.kind,
            name: object.name.clone(),
            len: object.data.len(),
        }
    }
}

/// A name a folder child can have: an object name ([`MAX_OBJECT_NAME_BYTES`] at most, not
/// empty) that is not `.` or `..` and holds no `/` or NUL.
pub fn validate_child_name(name: &str) -> Result<(), StoreError> {
    validate_object_name(name)?;
    if name == "." || name == ".." || name.bytes().any(|byte| byte == b'/' || byte == 0) {
        return Err(StoreError::InvalidObjectName);
    }
    Ok(())
}

impl<D: BlockDevice> ObjectStore<D> {
    /// Stages a new, empty folder `name` in `parent` and returns its id.
    pub fn create_folder(&mut self, parent: u64, name: &str) -> Result<u64, StoreError> {
        self.create_child(parent, name, ObjectKind::Folder)
    }

    /// Stages a new, empty file `name` in `parent` and returns its id. Its bytes are written
    /// by id, with [`write_object_at`](Self::write_object_at) and the rest.
    pub fn create_file(&mut self, parent: u64, name: &str) -> Result<u64, StoreError> {
        self.create_child(parent, name, ObjectKind::File)
    }

    /// The child `name` of `folder`.
    pub fn lookup(&self, folder: u64, name: &str) -> Result<Child, StoreError> {
        self.check_folder(folder)?;
        validate_child_name(name)?;
        self.child_index(folder, name)
            .map(|index| Child::of(&self.objects[index]))
            .ok_or(StoreError::NotFound)
    }

    /// The child whose id is `id`, staged changes included: what a byte op on a folder's file
    /// names (#561). `None` for an id no folder holds.
    pub fn child(&self, id: u64) -> Option<Child> {
        self.objects
            .iter()
            .find(|object| object.id == id && object.id != ROOT_FOLDER_ID)
            .map(Child::of)
    }

    /// The folder holding `id`, staged changes included (#561).
    pub fn parent(&self, id: u64) -> Option<u64> {
        self.parent_of(id)
    }

    /// The children of `folder`, in the store's table order.
    pub fn list(&self, folder: u64) -> Result<Vec<Child>, StoreError> {
        self.check_folder(folder)?;
        Ok(self
            .objects
            .iter()
            .filter(|object| object.parent == folder)
            .map(Child::of)
            .collect())
    }

    /// Stages the removal of the child `name` of `folder`: a file, or an empty folder
    /// ([`StoreError::FolderNotEmpty`] otherwise).
    pub fn remove(&mut self, folder: u64, name: &str) -> Result<(), StoreError> {
        let child = self.lookup(folder, name)?;
        self.delete_object(child.id)
    }

    /// Stages renaming the child `name` of `from` to `new_name` in `to`: a rename when the
    /// folders are the same, a move otherwise. The object keeps its id, epoch and bytes, and a
    /// folder takes its subtree with it. A file replaces a file already named `new_name` in
    /// `to`, in the same commit; any other existing `new_name` is [`StoreError::NameTaken`].
    /// A folder never moves into its own subtree, nor so its subtree goes deeper than
    /// [`MAX_FOLDER_DEPTH`].
    pub fn rename(
        &mut self,
        from: u64,
        name: &str,
        to: u64,
        new_name: &str,
    ) -> Result<(), StoreError> {
        let child = self.lookup(from, name)?;
        self.check_folder(to)?;
        validate_child_name(new_name)?;
        if from == to && name == new_name {
            return Ok(());
        }
        if child.kind == ObjectKind::Folder {
            if self.is_within(child.id, to) {
                return Err(StoreError::MoveIntoOwnSubtree);
            }
            if self.depth(to) + 1 + self.height_below(child.id) > MAX_FOLDER_DEPTH {
                return Err(StoreError::FolderTooDeep {
                    max: MAX_FOLDER_DEPTH,
                });
            }
        }
        let victim = match self.child_index(to, new_name) {
            Some(index)
                if child.kind == ObjectKind::File
                    && self.objects[index].kind == ObjectKind::File =>
            {
                Some(self.objects[index].id)
            }
            Some(_) => return Err(StoreError::NameTaken),
            None => None,
        };
        if let Some(victim) = victim {
            self.delete_object(victim)?;
        }
        let object = self
            .objects
            .iter_mut()
            .find(|object| object.id == child.id)
            .ok_or(StoreError::NotFound)?;
        object.parent = to;
        object.name = String::from(new_name);
        self.uncommitted = true;
        Ok(())
    }

    /// Whether `id` is `folder` or an object in its subtree: what a holder of `folder` may
    /// reach. Never true for `folder`'s parent or for anything beside it.
    pub fn is_within(&self, folder: u64, id: u64) -> bool {
        if id == folder {
            return true;
        }
        let mut current = id;
        // A committed tree reaches the root within the depth bound, and every staged change
        // keeps it so; the bound only guards the walk.
        for _ in 0..=MAX_FOLDER_DEPTH {
            let Some(parent) = self.parent_of(current) else {
                return false;
            };
            if parent == folder {
                return true;
            }
            if parent == ROOT_FOLDER_ID {
                return false;
            }
            current = parent;
        }
        false
    }

    /// The objects in `folder`'s subtree (`folder` itself not counted) and the bytes they
    /// hold, staged changes included: what a limit on a folder counts (#509).
    ///
    /// Two passes over the object table whatever the tree's shape: one collects every
    /// folder's parent into an index sorted by id, the other walks each object's parent chain
    /// through that index, at most [`MAX_FOLDER_DEPTH`] steps, to see whether it reaches
    /// `folder`. So a request's cost grows with the table, not with the number of folders.
    pub fn subtree_usage(&self, folder: u64) -> (usize, u64) {
        let mut parents: Vec<(u64, u64)> = self
            .objects
            .iter()
            .inspect(|_| count_visit())
            .filter(|object| object.kind == ObjectKind::Folder)
            .map(|object| (object.id, object.parent))
            .collect();
        parents.sort_unstable();
        let parent_of = |id: u64| {
            parents
                .binary_search_by_key(&id, |entry| entry.0)
                .ok()
                .map(|index| parents[index].1)
        };
        let within = |mut id: u64| {
            for _ in 0..=MAX_FOLDER_DEPTH {
                if id == folder {
                    return true;
                }
                match parent_of(id) {
                    Some(parent) => id = parent,
                    None => return false,
                }
            }
            false
        };
        let (mut objects, mut bytes) = (0usize, 0u64);
        for object in &self.objects {
            count_visit();
            if object.id != folder && within(object.parent) {
                objects += 1;
                bytes = bytes.saturating_add(object.data.len() as u64);
            }
        }
        (objects, bytes)
    }

    /// Stages the object `id`, kept by id in the root, becoming the new file `name` in `folder`
    /// with its first `len` bytes (fewer when it has fewer): the bytes move, they are not
    /// copied, and the file gets a store id of its own. `id` is gone after it. For the
    /// migration of the name tables (#509).
    pub(crate) fn adopt_as_file(
        &mut self,
        folder: u64,
        name: &str,
        id: u64,
        len: usize,
    ) -> Result<u64, StoreError> {
        let found = |objects: &[StoredObject]| {
            objects
                .iter()
                .position(|object| object.id == id && object.parent == ROOT_FOLDER_ID)
        };
        let index = found(&self.objects).ok_or(StoreError::NotFound)?;
        if self.objects[index].kind != ObjectKind::File {
            return Err(StoreError::NotAFile);
        }
        // The file first, so a refusal leaves the object as it was.
        let file = self.create_child(folder, name, ObjectKind::File)?;
        let index = found(&self.objects).ok_or(StoreError::NotFound)?;
        let mut data = core::mem::take(&mut self.objects[index].data);
        data.truncate(len);
        self.objects.remove(index);
        if let Some(object) = self.objects.iter_mut().find(|object| object.id == file) {
            object.data = data;
        }
        Ok(file)
    }

    fn create_child(
        &mut self,
        parent: u64,
        name: &str,
        kind: ObjectKind,
    ) -> Result<u64, StoreError> {
        self.check_folder(parent)?;
        validate_child_name(name)?;
        if kind == ObjectKind::Folder && self.depth(parent) + 1 > MAX_FOLDER_DEPTH {
            return Err(StoreError::FolderTooDeep {
                max: MAX_FOLDER_DEPTH,
            });
        }
        if self.child_index(parent, name).is_some() {
            return Err(StoreError::NameTaken);
        }
        let max_objects = self.max_objects();
        if self.objects.len() >= max_objects {
            return Err(StoreError::ObjectTableFull { max_objects });
        }
        // An object created by id may already hold `TREE_ID_BASE + epoch` (one migrated
        // from a store that allowed it): that epoch is skipped.
        let (id, epoch) = loop {
            let epoch = self.take_epoch()?;
            let id = TREE_ID_BASE
                .checked_add(epoch)
                .ok_or(StoreError::EpochExhausted)?;
            if !self.objects.iter().any(|object| object.id == id) {
                break (id, epoch);
            }
        };
        self.objects.push(StoredObject {
            id,
            epoch,
            parent,
            kind,
            name: String::from(name),
            data: Vec::new(),
        });
        self.uncommitted = true;
        Ok(id)
    }

    /// `Ok` when `id` is the root or a live folder.
    fn check_folder(&self, id: u64) -> Result<(), StoreError> {
        if id == ROOT_FOLDER_ID {
            return Ok(());
        }
        match self.objects.iter().find(|object| object.id == id) {
            Some(object) if object.kind == ObjectKind::Folder => Ok(()),
            Some(_) => Err(StoreError::NotAFolder),
            None => Err(StoreError::NotFound),
        }
    }

    fn child_index(&self, folder: u64, name: &str) -> Option<usize> {
        self.objects
            .iter()
            .position(|object| object.parent == folder && object.name == name)
    }

    fn parent_of(&self, id: u64) -> Option<u64> {
        self.objects
            .iter()
            .find(|object| object.id == id)
            .map(|object| object.parent)
    }

    /// Folders from the root down to `folder`, `folder` included: 0 for the root.
    fn depth(&self, folder: u64) -> usize {
        let mut depth = 0;
        let mut current = folder;
        while current != ROOT_FOLDER_ID && depth <= MAX_FOLDER_DEPTH {
            depth += 1;
            current = self.parent_of(current).unwrap_or(ROOT_FOLDER_ID);
        }
        depth
    }

    /// Folders below `folder` on its deepest path: 0 when it holds no folder.
    fn height_below(&self, folder: u64) -> usize {
        let base = self.depth(folder);
        self.objects
            .iter()
            .filter(|object| object.kind == ObjectKind::Folder && object.id != folder)
            .filter(|object| self.is_within(folder, object.id))
            .map(|object| self.depth(object.id) - base)
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
std::thread_local! {
    /// Object table entries [`ObjectStore::subtree_usage`] visited on this thread.
    static VISITS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_visit() {
    VISITS.with(|visits| visits.set(visits.get() + 1));
}

#[cfg(not(test))]
fn count_visit() {}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_block::fake::FakeBlockDevice;
    use clean_slate_block::{BlockDeviceId, BlockGeometry};

    /// The definition the limit was first written with: a walk down from `folder`.
    fn reference<D: BlockDevice>(store: &ObjectStore<D>, folder: u64) -> (usize, u64) {
        let mut folders = alloc::vec![folder];
        let (mut objects, mut bytes) = (0usize, 0u64);
        let mut next = 0;
        while next < folders.len() {
            let parent = folders[next];
            next += 1;
            for object in store
                .objects
                .iter()
                .filter(|object| object.parent == parent)
            {
                objects += 1;
                bytes += object.data.len() as u64;
                if object.kind == ObjectKind::Folder {
                    folders.push(object.id);
                }
            }
        }
        (objects, bytes)
    }

    fn store(blocks: u64) -> ObjectStore<FakeBlockDevice> {
        let geometry = BlockGeometry::new(BlockDeviceId::new(26), 512, blocks, 8, false).unwrap();
        ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap()
    }

    fn visits_of(run: impl FnOnce()) -> usize {
        VISITS.with(|visits| visits.set(0));
        run();
        VISITS.with(|visits| visits.get())
    }

    /// #509: the usage is the walk's, after every kind of change.
    #[test]
    fn the_usage_is_the_walks_after_every_change() {
        let mut store = store(2048);
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let docs = store.create_folder(home, "Documents").unwrap();
        let outside = store.create_folder(ROOT_FOLDER_ID, "outside").unwrap();
        let check = |store: &ObjectStore<FakeBlockDevice>| {
            for folder in [home, docs, outside, ROOT_FOLDER_ID] {
                assert_eq!(store.subtree_usage(folder), reference(store, folder));
            }
        };
        check(&store);
        let a = store.create_file(home, "a").unwrap();
        check(&store);
        store.write_object_at(a, "-", 0, &[1; 700]).unwrap();
        check(&store);
        store.truncate_object(a, "-", 100).unwrap();
        check(&store);
        let deep = store.create_folder(docs, "deep").unwrap();
        let b = store.create_file(deep, "b").unwrap();
        store.write_object_at(b, "-", 0, &[2; 50]).unwrap();
        check(&store);
        store.rename(home, "a", home, "renamed").unwrap();
        check(&store);
        let c = store.create_file(home, "c").unwrap();
        store.write_object_at(c, "-", 0, &[3; 9]).unwrap();
        // A rename over a file deletes it.
        store.rename(home, "c", home, "renamed").unwrap();
        check(&store);
        // A move out of home and back in, a folder with its subtree.
        store.rename(docs, "deep", outside, "deep").unwrap();
        check(&store);
        store.rename(outside, "deep", home, "deep").unwrap();
        check(&store);
        store.remove(deep, "b").unwrap();
        store.remove(home, "deep").unwrap();
        check(&store);
        assert_eq!(store.subtree_usage(home), (2, 9));
    }

    /// #509 review: the worst tree home's limit allows (a quarter of the object table, all
    /// folders, nested as deep as allowed and as wide as the rest) costs a request two passes
    /// over the object table.
    #[test]
    fn the_usage_costs_two_passes_over_the_table() {
        let mut store = store(131_072);
        let limit = store.max_objects() / 4;
        assert!(limit >= 1000, "{limit}");
        let home = store.create_folder(ROOT_FOLDER_ID, "home").unwrap();
        let mut parent = home;
        for depth in 0..MAX_FOLDER_DEPTH - 2 {
            parent = store
                .create_folder(parent, &alloc::format!("d{depth}"))
                .unwrap();
        }
        let mut made = MAX_FOLDER_DEPTH - 2;
        while made < limit {
            store
                .create_folder(parent, &alloc::format!("w{made}"))
                .unwrap();
            made += 1;
        }
        // Fill the rest of the table outside home.
        let mut id = 0x1000;
        while store.objects.len() < store.max_objects() {
            store
                .write_object(id, &alloc::format!("o{id:x}"), b"")
                .unwrap();
            id += 1;
        }
        let table = store.objects.len();
        let mut usage = (0, 0);
        let visits = visits_of(|| usage = store.subtree_usage(home));
        assert_eq!(usage, (limit, 0));
        assert_eq!(usage, reference(&store, home));
        assert_eq!(visits, 2 * table, "{visits} visits for {table} entries");
    }
}
