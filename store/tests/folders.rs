//! Folders in the object store (#463): every operation, every bound, the rule that a folder
//! reaches only its own subtree, and how folders meet the objects created by id.

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::{
    Child, ObjectKind, ObjectStore, StoreError, MAX_FOLDER_DEPTH, MAX_OBJECT_NAME_BYTES,
    MIN_OBJECT_LIMIT, ROOT_FOLDER_ID, TREE_ID_BASE,
};

const ROOT: u64 = ROOT_FOLDER_ID;

fn store() -> ObjectStore<FakeBlockDevice> {
    let geometry = BlockGeometry::new(BlockDeviceId::new(46), 512, 256, 8, false).unwrap();
    ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap()
}

fn reboot(store: ObjectStore<FakeBlockDevice>) -> ObjectStore<FakeBlockDevice> {
    let device = store.into_inner();
    ObjectStore::mount(device.rebooted().unwrap()).unwrap()
}

fn names(children: &[Child]) -> Vec<&str> {
    children.iter().map(|child| child.name.as_str()).collect()
}

#[test]
fn folders_and_files_are_created_listed_and_looked_up_and_survive_a_reboot() {
    let mut store = store();
    let documents = store.create_folder(ROOT, "Documents").unwrap();
    let letters = store.create_folder(documents, "Letters").unwrap();
    let note = store.create_file(documents, "note.txt").unwrap();
    store.write_object_at(note, "ignored", 0, b"hello").unwrap();
    let draft = store.create_file(letters, "draft.txt").unwrap();
    assert!(documents >= TREE_ID_BASE && letters >= TREE_ID_BASE);
    assert_ne!(documents, ROOT);
    store.commit().unwrap();

    let store = reboot(store);
    assert_eq!(names(&store.list(ROOT).unwrap()), ["Documents"]);
    assert_eq!(
        names(&store.list(documents).unwrap()),
        ["Letters", "note.txt"]
    );
    let found = store.lookup(documents, "note.txt").unwrap();
    assert_eq!(
        (found.id, found.kind, found.len),
        (note, ObjectKind::File, 5)
    );
    assert_eq!(found.epoch, store.epoch_of(note).unwrap());
    assert_eq!(store.read_object_by_id(note).unwrap(), b"hello");
    // The offset write found the file by id: it kept its own name and folder.
    assert_eq!(store.lookup(ROOT, "ignored"), Err(StoreError::NotFound));
    let folder = store.lookup(documents, "Letters").unwrap();
    assert_eq!(
        (folder.id, folder.kind, folder.len),
        (letters, ObjectKind::Folder, 0)
    );
    assert_eq!(store.lookup(letters, "draft.txt").unwrap().id, draft);
    // Names are per folder: the same name in another folder is another object.
    assert_eq!(store.lookup(ROOT, "note.txt"), Err(StoreError::NotFound));
}

#[test]
fn the_same_name_may_live_in_two_folders_but_not_twice_in_one() {
    let mut store = store();
    let a = store.create_folder(ROOT, "a").unwrap();
    let b = store.create_folder(ROOT, "b").unwrap();
    let in_a = store.create_file(a, "same").unwrap();
    let in_b = store.create_file(b, "same").unwrap();
    assert_ne!(in_a, in_b);
    assert_eq!(store.create_file(a, "same"), Err(StoreError::NameTaken));
    assert_eq!(store.create_folder(a, "same"), Err(StoreError::NameTaken));
    assert_eq!(store.create_folder(ROOT, "a"), Err(StoreError::NameTaken));
    store.commit().unwrap();
    let store = reboot(store);
    assert_eq!(store.lookup(a, "same").unwrap().id, in_a);
    assert_eq!(store.lookup(b, "same").unwrap().id, in_b);
}

#[test]
fn only_an_empty_folder_is_removed_and_a_removal_is_durable() {
    let mut store = store();
    let photos = store.create_folder(ROOT, "Photos").unwrap();
    let inner = store.create_folder(photos, "2026").unwrap();
    let picture = store.create_file(inner, "cat.png").unwrap();
    store.write_object_at(picture, "-", 0, b"png").unwrap();
    store.commit().unwrap();

    assert_eq!(
        store.remove(ROOT, "Photos"),
        Err(StoreError::FolderNotEmpty)
    );
    assert_eq!(
        store.remove(photos, "2026"),
        Err(StoreError::FolderNotEmpty)
    );
    assert_eq!(store.delete_object(photos), Err(StoreError::FolderNotEmpty));
    store.remove(inner, "cat.png").unwrap();
    store.remove(photos, "2026").unwrap();
    store.remove(ROOT, "Photos").unwrap();
    assert_eq!(store.remove(ROOT, "Photos"), Err(StoreError::NotFound));
    store.commit().unwrap();

    let store = reboot(store);
    assert!(store.list(ROOT).unwrap().is_empty());
    assert!(store.objects().is_empty());
    assert_eq!(store.list(photos), Err(StoreError::NotFound));
    assert_eq!(store.read_object_by_id(picture), Err(StoreError::NotFound));
}

#[test]
fn rename_in_place_and_move_between_folders_keep_id_epoch_and_bytes() {
    let mut store = store();
    let inbox = store.create_folder(ROOT, "Inbox").unwrap();
    let archive = store.create_folder(ROOT, "Archive").unwrap();
    let report = store.create_file(inbox, "report.txt").unwrap();
    store.write_object_at(report, "-", 0, b"q3").unwrap();
    store.commit().unwrap();
    let epoch = store.epoch_of(report).unwrap();

    store
        .rename(inbox, "report.txt", inbox, "report-final.txt")
        .unwrap();
    store
        .rename(inbox, "report-final.txt", archive, "2026-q3.txt")
        .unwrap();
    // A folder moves with everything in it.
    store.rename(ROOT, "Archive", inbox, "Archive").unwrap();
    store.commit().unwrap();

    let store = reboot(store);
    assert_eq!(names(&store.list(ROOT).unwrap()), ["Inbox"]);
    assert_eq!(names(&store.list(inbox).unwrap()), ["Archive"]);
    let moved = store.lookup(archive, "2026-q3.txt").unwrap();
    assert_eq!((moved.id, moved.epoch, moved.len), (report, epoch, 2));
    assert_eq!(store.read_object_by_id(report).unwrap(), b"q3");
    assert!(store.is_within(inbox, report));
}

#[test]
fn rename_replaces_a_file_but_never_a_folder_and_a_no_op_is_allowed() {
    let mut store = store();
    let folder = store.create_folder(ROOT, "f").unwrap();
    let tmp = store.create_file(folder, "save.tmp").unwrap();
    let old = store.create_file(folder, "save").unwrap();
    store.write_object_at(tmp, "-", 0, b"new").unwrap();
    store.write_object_at(old, "-", 0, b"old").unwrap();
    let sub = store.create_folder(folder, "sub").unwrap();
    store.commit().unwrap();

    store.rename(folder, "save.tmp", folder, "save").unwrap();
    assert_eq!(store.lookup(folder, "save").unwrap().id, tmp);
    assert_eq!(store.read_object_by_id(old), Err(StoreError::NotFound));
    assert_eq!(
        store.rename(folder, "save", folder, "sub"),
        Err(StoreError::NameTaken)
    );
    assert_eq!(
        store.rename(folder, "sub", folder, "save"),
        Err(StoreError::NameTaken)
    );
    store.rename(folder, "sub", folder, "sub").unwrap();
    store.commit().unwrap();

    let store = reboot(store);
    assert_eq!(names(&store.list(folder).unwrap()), ["save", "sub"]);
    assert_eq!(store.read_object_by_id(tmp).unwrap(), b"new");
    assert_eq!(store.lookup(folder, "sub").unwrap().id, sub);
}

#[test]
fn a_folder_never_moves_into_its_own_subtree() {
    let mut store = store();
    let a = store.create_folder(ROOT, "a").unwrap();
    let b = store.create_folder(a, "b").unwrap();
    let c = store.create_folder(b, "c").unwrap();
    for target in [a, b, c] {
        assert_eq!(
            store.rename(ROOT, "a", target, "a"),
            Err(StoreError::MoveIntoOwnSubtree)
        );
    }
    assert_eq!(
        store.rename(a, "b", c, "b"),
        Err(StoreError::MoveIntoOwnSubtree)
    );
    // Upward is fine: c leaves b for the root.
    store.rename(b, "c", ROOT, "c").unwrap();
    assert!(!store.is_within(a, c));
}

#[test]
fn folders_nest_to_the_depth_bound_and_no_further() {
    let mut store = store();
    let mut chain = vec![ROOT];
    for depth in 1..=MAX_FOLDER_DEPTH {
        let parent = *chain.last().unwrap();
        chain.push(store.create_folder(parent, &format!("d{depth}")).unwrap());
    }
    let deepest = *chain.last().unwrap();
    assert_eq!(
        store.create_folder(deepest, "too-deep"),
        Err(StoreError::FolderTooDeep {
            max: MAX_FOLDER_DEPTH
        })
    );
    // A file still fits in the deepest folder.
    let leaf = store.create_file(deepest, "leaf").unwrap();
    store.commit().unwrap();
    let mut store = reboot(store);
    assert!(store.is_within(chain[1], leaf));
    assert!(store.is_within(ROOT, leaf));

    // Moving a two-level subtree under a folder at depth 15 would reach 17.
    let x = store.create_folder(ROOT, "x").unwrap();
    store.create_folder(x, "y").unwrap();
    assert_eq!(
        store.rename(ROOT, "x", chain[MAX_FOLDER_DEPTH - 1], "x"),
        Err(StoreError::FolderTooDeep {
            max: MAX_FOLDER_DEPTH
        })
    );
    // Under depth 14 it ends at exactly 16.
    store
        .rename(ROOT, "x", chain[MAX_FOLDER_DEPTH - 2], "x")
        .unwrap();
    store.commit().unwrap();
    reboot(store);
}

#[test]
fn names_are_bounded_and_never_dot_dot_or_a_path() {
    let mut store = store();
    let longest = "n".repeat(MAX_OBJECT_NAME_BYTES);
    let folder = store.create_folder(ROOT, &longest).unwrap();
    assert_eq!(
        store.create_folder(ROOT, &"n".repeat(MAX_OBJECT_NAME_BYTES + 1)),
        Err(StoreError::ObjectNameTooLong {
            len: MAX_OBJECT_NAME_BYTES + 1,
            max: MAX_OBJECT_NAME_BYTES
        })
    );
    for bad in ["", ".", "..", "a/b", "/", "a\0b"] {
        assert_eq!(
            store.create_file(folder, bad),
            Err(StoreError::InvalidObjectName),
            "{bad:?}"
        );
        assert_eq!(
            store.lookup(folder, bad),
            Err(StoreError::InvalidObjectName),
            "{bad:?}"
        );
    }
    let file = store.create_file(folder, "f").unwrap();
    assert_eq!(
        store.rename(folder, "f", folder, ".."),
        Err(StoreError::InvalidObjectName)
    );
    assert_eq!(store.lookup(folder, "f").unwrap().id, file);
}

#[test]
fn a_subfolder_reaches_its_subtree_and_never_its_parent_or_siblings() {
    let mut store = store();
    let home = store.create_folder(ROOT, "home").unwrap();
    let documents = store.create_folder(home, "Documents").unwrap();
    let pictures = store.create_folder(home, "Pictures").unwrap();
    let secret = store.create_file(home, "secret").unwrap();
    let letter = store.create_file(documents, "letter").unwrap();
    let nested = store.create_folder(documents, "old").unwrap();
    let old_letter = store.create_file(nested, "letter").unwrap();
    let holiday = store.create_file(pictures, "holiday").unwrap();
    let outside = store.create_file(ROOT, "outside").unwrap();
    store.commit().unwrap();

    // What the documents holder reaches: itself and its subtree.
    for id in [documents, letter, nested, old_letter] {
        assert!(store.is_within(documents, id), "{id:#x}");
    }
    // Never its parent, its siblings, their contents, or the root's objects.
    for id in [home, pictures, secret, holiday, outside, ROOT] {
        assert!(!store.is_within(documents, id), "{id:#x}");
    }
    // Names only go down: no `..`, and siblings are not children.
    assert_eq!(
        store.lookup(documents, ".."),
        Err(StoreError::InvalidObjectName)
    );
    assert_eq!(
        store.lookup(documents, "Pictures"),
        Err(StoreError::NotFound)
    );
    assert_eq!(store.lookup(documents, "secret"), Err(StoreError::NotFound));
    // The parent reaches everything below it.
    for id in [documents, pictures, secret, letter, old_letter, holiday] {
        assert!(store.is_within(home, id), "{id:#x}");
    }
    assert!(!store.is_within(home, outside));
    // The root reaches every object; an object that does not exist is in no folder.
    assert!(store.is_within(ROOT, outside));
    assert!(!store.is_within(ROOT, 0x1234));
}

#[test]
fn folder_operations_need_a_folder() {
    let mut store = store();
    let file = store.create_file(ROOT, "plain").unwrap();
    assert_eq!(store.list(file), Err(StoreError::NotAFolder));
    assert_eq!(store.create_file(file, "x"), Err(StoreError::NotAFolder));
    assert_eq!(store.lookup(file, "x"), Err(StoreError::NotAFolder));
    assert_eq!(
        store.rename(ROOT, "plain", file, "x"),
        Err(StoreError::NotAFolder)
    );
    assert_eq!(store.list(TREE_ID_BASE + 999), Err(StoreError::NotFound));
    assert_eq!(store.create_folder(42, "x"), Err(StoreError::NotFound));
}

#[test]
fn a_folder_holds_no_bytes() {
    let mut store = store();
    let folder = store.create_folder(ROOT, "f").unwrap();
    assert_eq!(
        store.write_object_at(folder, "f", 0, b"x"),
        Err(StoreError::NotAFile)
    );
    assert_eq!(
        store.truncate_object(folder, "f", 4),
        Err(StoreError::NotAFile)
    );
    assert_eq!(
        store.write_object(folder, "f", b"x"),
        Err(StoreError::NotAFile)
    );
    // A root object written by name cannot take over the folder's name either.
    assert_eq!(store.write_object(7, "f", b"x"), Err(StoreError::NotAFile));
    assert_eq!(store.read_object_by_name("f"), Err(StoreError::NotAFile));
    assert_eq!(store.object_len(folder), Ok(0));
}

#[test]
fn objects_created_by_id_live_in_the_root_and_keep_working() {
    let mut store = store();
    // The storage service's objects: created by id, named in the root.
    store
        .write_object(0x4D_0000, "o00000000004d0000", b"table")
        .unwrap();
    store
        .write_object_at(0x4D_0001, "o00000000004d0001", 0, b"hi")
        .unwrap();
    let docs = store.create_folder(ROOT, "Docs").unwrap();
    store.commit().unwrap();
    let mut store = reboot(store);
    assert_eq!(
        names(&store.list(ROOT).unwrap()),
        ["o00000000004d0000", "o00000000004d0001", "Docs"]
    );
    assert_eq!(
        store.read_object_by_name("o00000000004d0001").unwrap(),
        b"hi"
    );

    // An object created by id can be moved into a folder; writes by id still reach it and
    // leave it where it is.
    store
        .rename(ROOT, "o00000000004d0001", docs, "hi.txt")
        .unwrap();
    store
        .write_object(0x4D_0001, "o00000000004d0001", b"moved")
        .unwrap();
    assert_eq!(store.lookup(docs, "hi.txt").unwrap().len, 5);
    assert_eq!(
        store.lookup(ROOT, "o00000000004d0001"),
        Err(StoreError::NotFound)
    );

    // A new object by id never takes one of the store's ids, and a name the folder
    // operations gave is not taken over by a new id.
    assert_eq!(
        store.write_object(TREE_ID_BASE + 5000, "x", b""),
        Err(StoreError::InvalidObjectId)
    );
    assert_eq!(
        store.write_object_at(TREE_ID_BASE + 5000, "x", 0, b""),
        Err(StoreError::InvalidObjectId)
    );
    store.create_file(ROOT, "mine").unwrap();
    assert_eq!(
        store.write_object(9, "mine", b"theirs"),
        Err(StoreError::IdentityConflict)
    );
}

#[test]
fn folders_count_against_the_object_limit() {
    let geometry = BlockGeometry::new(BlockDeviceId::new(47), 512, 256, 8, false).unwrap();
    let mut store = ObjectStore::format(FakeBlockDevice::new(geometry).unwrap()).unwrap();
    assert_eq!(store.max_objects(), MIN_OBJECT_LIMIT);
    for index in 0..MIN_OBJECT_LIMIT {
        store.create_folder(ROOT, &format!("f{index}")).unwrap();
    }
    assert_eq!(
        store.create_folder(ROOT, "one-more"),
        Err(StoreError::ObjectTableFull {
            max_objects: MIN_OBJECT_LIMIT
        })
    );
    assert_eq!(
        store.create_file(ROOT, "one-more"),
        Err(StoreError::ObjectTableFull {
            max_objects: MIN_OBJECT_LIMIT
        })
    );
    store.commit().unwrap();
    assert_eq!(reboot(store).list(ROOT).unwrap().len(), MIN_OBJECT_LIMIT);
}

#[test]
fn ids_of_removed_objects_are_never_reused() {
    let mut store = store();
    let first = store.create_folder(ROOT, "f").unwrap();
    store.commit().unwrap();
    store.remove(ROOT, "f").unwrap();
    store.commit().unwrap();
    let mut store = reboot(store);
    let second = store.create_folder(ROOT, "f").unwrap();
    assert_ne!(first, second);
    assert!(second > first);
}

#[test]
fn staged_folder_changes_are_lost_without_a_commit() {
    let mut store = store();
    let kept = store.create_folder(ROOT, "kept").unwrap();
    store.commit().unwrap();
    store.create_folder(kept, "lost").unwrap();
    store.rename(ROOT, "kept", ROOT, "renamed").unwrap();
    assert!(store.has_uncommitted());
    let store = reboot(store);
    assert_eq!(names(&store.list(ROOT).unwrap()), ["kept"]);
    assert!(store.list(kept).unwrap().is_empty());
}
