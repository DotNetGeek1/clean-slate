//! SlateFS FS2 (#542): datasets, objects, folders and names in the engine, checked against an
//! independent model of the namespace. `docs/SLATEFS-CORE.md` sections 4 and 7 are the
//! contract.
//!
//! The model ([`Model`]) is plain reference code over `BTreeMap`s: it shares no code with the
//! engine (no codec, no tree, no name predicate: the names it uses carry their validity as a
//! label). Seeded operation sequences drive both, one commit at a time (some commits hold
//! several operations), and after every commit the whole namespace the engine lists must equal
//! the model's, every result and error must agree, and the generation must be the one the
//! model expects. The structural scrub and the page scrub run along the way.
//!
//! Targeted tests cover what the issue's acceptance list names: refusal of unknown tags,
//! flags and schema versions; the scrub catching a planted orphan entry and a planted wrong
//! parent; dataset isolation of pages; revisions that unrelated commits leave alone; cycles
//! and depth; fenced replaced files, also after a test-only import of older data state; and
//! IDs above every acknowledged one after a crash at every write and flush boundary of a
//! workload on the sector fault device. Each rule has a negative control that arms one
//! `ObjectFaults` hook and shows its check fails.

mod slatefs_testkit;

use std::collections::{BTreeMap, BTreeSet};

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, OpRef, PowerLoss, SplitMix64 as Rng,
};
use clean_slate_store::slatefs::{
    check_namespace, commit_objects, read_objects, BTree, Committed, DatasetClass, MountOptions,
    NameCheck, NamespaceFinding, ObjectError, ObjectFaults, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, PageRef, PageStore, Rename, Renamed, Scope, SlateError, TreeId, TreeIdentity,
    Volume, DATA_CHILD_TAG, DATA_OBJECT_TAG, DIRECTORY_DATASET_TAG, MAX_FOLDER_DEPTH,
    MAX_OBJECT_EPOCH, OBJECT_ID_BASE, PAGE_REF_BYTES, PAGE_SIZE, RECORD_VERSION,
    SECURITY_CLASS_TAG, SECURITY_TOMBSTONE_TAG,
};
use slatefs_testkit::{check_scrub, format_device, Disk};

const DISK: Disk = Disk::new(512, 512, 1024);
const CRASH_DISK: Disk = Disk::new(512, 512, 256);
const A: u64 = 1;
const B: u64 = 2;
/// A dataset that never exists.
const MISSING: u64 = 3;
const FIRST_SEED: u64 = 0x542_0000;
const MODEL_SEEDS: u64 = 6;
const MODEL_STEPS: usize = 140;
const SCALE_ENV: &str = "SLATEFS_OBJECTS_SCALE";

fn scale() -> u64 {
    std::env::var(SCALE_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
}

/// The service's NFC check: the names crate (#535), pinned to its Unicode version.
struct Nfc;

impl NameCheck for Nfc {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

/// A check pinned to another Unicode version.
struct OtherVersion;

impl NameCheck for OtherVersion {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION + 1
    }

    fn is_nfc(&self, _: &str) -> bool {
        true
    }
}

fn no_faults() -> ObjectFaults {
    ObjectFaults::default()
}

// ---------------------------------------------------------------------------------------
// A mounted volume with datasets A and B.
// ---------------------------------------------------------------------------------------

struct Fs {
    volume: Volume<FaultDevice>,
    faults: ObjectFaults,
}

impl Fs {
    fn new(faults: ObjectFaults) -> Self {
        let mut device = DISK.device(FaultConfig::default());
        format_device(&mut device, &DISK).unwrap();
        let volume = Volume::mount(device, MountOptions::default()).unwrap();
        let mut fs = Self { volume, faults };
        fs.commit(|w| {
            w.create_dataset(A, DatasetClass::User, 100)?;
            w.create_dataset(B, DatasetClass::App, 200)
        })
        .unwrap();
        fs
    }

    fn commit<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        self.commit_full(build).map(|(value, _)| value)
    }

    fn commit_full<T>(
        &mut self,
        build: impl FnOnce(&mut ObjectWriter<'_>) -> Result<T, ObjectError>,
    ) -> Result<(T, Committed), ObjectError> {
        let faults = self.faults;
        commit_objects(&mut self.volume, &Nfc, |w| {
            w.inject_faults(faults);
            build(w)
        })
    }

    fn read<T>(
        &mut self,
        read: impl FnOnce(&mut ObjectReader<'_>) -> Result<T, ObjectError>,
    ) -> Result<T, ObjectError> {
        let faults = self.faults;
        read_objects(&mut self.volume, &Nfc, |r| {
            r.inject_faults(faults);
            read(r)
        })
    }

    fn root(&mut self, dataset: u64) -> u64 {
        self.read(|r| r.dataset(dataset)).unwrap().root_object
    }

    fn make(
        &mut self,
        dataset: u64,
        parent: u64,
        name: &str,
        kind: ObjectKind,
    ) -> Result<ObjectInfo, ObjectError> {
        self.commit(|w| {
            w.create(
                &Scope::dataset(dataset),
                parent,
                name.as_bytes(),
                kind,
                None,
            )
        })
    }

    fn folder(&mut self, dataset: u64, parent: u64, name: &str) -> ObjectInfo {
        self.make(dataset, parent, name, ObjectKind::Folder)
            .unwrap()
    }

    fn file(&mut self, dataset: u64, parent: u64, name: &str) -> ObjectInfo {
        self.make(dataset, parent, name, ObjectKind::File).unwrap()
    }

    fn rename(
        &mut self,
        dataset: u64,
        from: (u64, &str),
        to: (u64, &str),
        replace: bool,
    ) -> Result<Renamed, ObjectError> {
        self.commit(|w| {
            w.rename(&Rename {
                from: Scope::dataset(dataset),
                from_parent: from.0,
                from_name: from.1.as_bytes(),
                to: Scope::dataset(dataset),
                to_parent: to.0,
                to_name: to.1.as_bytes(),
                replace,
                expected_revision: None,
            })
        })
    }

    fn namespace_check(&mut self) -> Result<(), String> {
        let directory = self.volume.directory().map_err(|e| format!("{e:?}"))?;
        let security = self.volume.security().map_err(|e| format!("{e:?}"))?;
        let mut reader = self.volume.reader().map_err(|e| format!("{e:?}"))?;
        let report =
            check_namespace(&mut reader, directory, security).map_err(|e| format!("{e:?}"))?;
        if !report.is_clean() {
            return Err(format!("namespace findings {:?}", report.findings));
        }
        check_scrub(&mut self.volume)
    }

    fn findings(&mut self) -> Result<Vec<NamespaceFinding>, ObjectError> {
        let directory = self.volume.directory()?;
        let security = self.volume.security()?;
        let mut reader = self.volume.reader()?;
        Ok(check_namespace(&mut reader, directory, security)?.findings)
    }
}

// ---------------------------------------------------------------------------------------
// Raw record planting (test-only): writes records the engine would never write.
// ---------------------------------------------------------------------------------------

fn directory_key(dataset: u64) -> Vec<u8> {
    let mut key = vec![DIRECTORY_DATASET_TAG];
    key.extend_from_slice(&dataset.to_be_bytes());
    key
}

fn object_key(id: u64) -> Vec<u8> {
    let mut key = vec![DATA_OBJECT_TAG];
    key.extend_from_slice(&id.to_be_bytes());
    key
}

fn child_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut key = vec![DATA_CHILD_TAG];
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(name);
    key
}

fn tombstone_key(dataset: u64, id: u64, epoch: u64) -> Vec<u8> {
    let mut key = vec![SECURITY_TOMBSTONE_TAG];
    for part in [dataset, id, epoch] {
        key.extend_from_slice(&part.to_be_bytes());
    }
    key
}

fn data_identity(dataset: u64) -> TreeIdentity {
    TreeIdentity::new(TreeId::DatasetData, dataset).unwrap()
}

/// The value of a data-tree record, read raw.
fn raw_data(volume: &mut Volume<FaultDevice>, dataset: u64, key: &[u8]) -> Option<Vec<u8>> {
    let directory = volume.directory().unwrap();
    let mut reader = volume.reader().unwrap();
    let value = directory
        .get(&mut reader, &directory_key(dataset))
        .unwrap()?;
    let root = PageRef::decode(&value[1..1 + PAGE_REF_BYTES]).unwrap();
    BTree::open(data_identity(dataset), root)
        .unwrap()
        .get(&mut reader, key)
        .unwrap()
}

/// Inserts `key` = `value` into `dataset`'s data tree (records taken from `old_root`'s tree
/// when `import_from` names one), keeping the directory record in step.
fn plant_data(
    volume: &mut Volume<FaultDevice>,
    dataset: u64,
    key: &[u8],
    value: Option<&[u8]>,
    import_from: Option<PageRef>,
) {
    volume
        .commit(|tx| {
            let parts = tx.parts();
            let dkey = directory_key(dataset);
            let mut dvalue = parts.directory.get(parts.store, &dkey)?.unwrap();
            let root = PageRef::decode(&dvalue[1..1 + PAGE_REF_BYTES])?;
            let mut data = BTree::open(data_identity(dataset), root)?;
            let value = match import_from {
                Some(old) => BTree::open(data_identity(dataset), old)?
                    .get(parts.store, key)?
                    .expect("the record in the older data state"),
                None => value.unwrap().to_vec(),
            };
            data.insert(parts.store, parts.space, parts.generation, key, &value)?;
            dvalue[1..1 + PAGE_REF_BYTES].copy_from_slice(&data.root().encode());
            parts
                .directory
                .insert(parts.store, parts.space, parts.generation, &dkey, &dvalue)?;
            Ok(())
        })
        .unwrap();
}

fn plant_security(volume: &mut Volume<FaultDevice>, key: &[u8], value: &[u8]) {
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(parts.store, parts.space, parts.generation, key, value)?;
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------------------------------
// The independent model.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct MObject {
    epoch: u64,
    parent: u64,
    revision: u64,
    kind: ObjectKind,
    name: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Model {
    /// Dataset -> its root folder.
    roots: BTreeMap<u64, u64>,
    /// (dataset, id) -> object.
    objects: BTreeMap<(u64, u64), MObject>,
    /// Incarnations removed or replaced: (dataset, id, epoch).
    fenced: BTreeSet<(u64, u64, u64)>,
    /// The last epoch handed out.
    epochs: u64,
    generation: u64,
}

/// What one operation returned.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Info(ObjectInfo),
    Renamed(Renamed),
    List(Vec<ObjectInfo>),
}

impl Model {
    fn get(&self, dataset: u64, id: u64) -> Option<&MObject> {
        self.objects.get(&(dataset, id))
    }

    fn info(&self, dataset: u64, id: u64) -> ObjectInfo {
        let object = &self.objects[&(dataset, id)];
        ObjectInfo {
            dataset,
            id,
            epoch: object.epoch,
            parent: object.parent,
            revision: object.revision,
            length: 0,
            kind: object.kind,
            name: object.name.clone(),
        }
    }

    /// `id`, its parent, ..., the root.
    fn chain(&self, dataset: u64, id: u64) -> Vec<u64> {
        let mut chain = vec![id];
        let mut at = id;
        while let Some(object) = self.get(dataset, at) {
            if object.parent == 0 {
                break;
            }
            at = object.parent;
            chain.push(at);
        }
        chain
    }

    fn depth(&self, dataset: u64, id: u64) -> usize {
        self.chain(dataset, id).len() - 1
    }

    fn children(&self, dataset: u64, parent: u64) -> BTreeMap<Vec<u8>, u64> {
        self.objects
            .iter()
            .filter(|((ds, _), object)| *ds == dataset && object.parent == parent)
            .map(|((_, id), object)| (object.name.clone(), *id))
            .collect()
    }

    fn child(&self, dataset: u64, parent: u64, name: &[u8]) -> Option<u64> {
        self.children(dataset, parent).get(name).copied()
    }

    /// Levels below `id` (0 for a file or an empty folder).
    fn height(&self, dataset: u64, id: u64) -> usize {
        self.children(dataset, id)
            .values()
            .map(|child| 1 + self.height(dataset, *child))
            .max()
            .unwrap_or(0)
    }

    fn reach(&self, scope: &Scope, id: u64) -> Result<MObject, ObjectError> {
        if !self.roots.contains_key(&scope.dataset) {
            return Err(ObjectError::NotFound);
        }
        let object = self
            .get(scope.dataset, id)
            .ok_or(ObjectError::NotFound)?
            .clone();
        if let Some(anchor) = scope.anchor {
            if !self.chain(scope.dataset, id).contains(&anchor) {
                return Err(ObjectError::Denied);
            }
        }
        Ok(object)
    }

    fn folder(&self, scope: &Scope, id: u64) -> Result<MObject, ObjectError> {
        let object = self.reach(scope, id)?;
        if object.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        Ok(object)
    }

    fn create_dataset(&mut self, dataset: u64, generation: u64) {
        self.epochs += 1;
        let id = OBJECT_ID_BASE + self.epochs;
        self.roots.insert(dataset, id);
        self.objects.insert(
            (dataset, id),
            MObject {
                epoch: self.epochs,
                parent: 0,
                revision: generation,
                kind: ObjectKind::Folder,
                name: Vec::new(),
            },
        );
    }

    fn touch(&mut self, dataset: u64, id: u64, generation: u64) {
        self.objects.get_mut(&(dataset, id)).unwrap().revision = generation;
    }

    /// Applies a mutation as generation `generation` would; returns what it returns and
    /// whether it changed anything.
    fn mutate(&mut self, op: &Op, generation: u64) -> Result<(Outcome, bool), ObjectError> {
        match op {
            Op::Create {
                scope,
                parent,
                name,
                kind,
                expected,
            } => {
                if !valid(name) {
                    return Err(ObjectError::InvalidName);
                }
                let folder = self.folder(scope, *parent)?;
                if expected.is_some_and(|expected| expected != folder.revision) {
                    return Err(ObjectError::Conflict);
                }
                let dataset = scope.dataset;
                if self.child(dataset, *parent, name).is_some() {
                    return Err(ObjectError::Conflict);
                }
                if self.depth(dataset, *parent) + 1 > MAX_FOLDER_DEPTH {
                    return Err(ObjectError::TooLarge);
                }
                self.epochs += 1;
                let id = OBJECT_ID_BASE + self.epochs;
                self.objects.insert(
                    (dataset, id),
                    MObject {
                        epoch: self.epochs,
                        parent: *parent,
                        revision: generation,
                        kind: *kind,
                        name: name.clone(),
                    },
                );
                self.touch(dataset, *parent, generation);
                Ok((Outcome::Info(self.info(dataset, id)), true))
            }
            Op::Remove {
                scope,
                parent,
                name,
                expected,
            } => {
                if !valid(name) {
                    return Err(ObjectError::InvalidName);
                }
                let folder = self.folder(scope, *parent)?;
                if expected.is_some_and(|expected| expected != folder.revision) {
                    return Err(ObjectError::Conflict);
                }
                let dataset = scope.dataset;
                let id = self
                    .child(dataset, *parent, name)
                    .ok_or(ObjectError::NotFound)?;
                if !self.children(dataset, id).is_empty() {
                    return Err(ObjectError::NotEmpty);
                }
                let info = self.info(dataset, id);
                self.objects.remove(&(dataset, id));
                self.fenced.insert((dataset, id, info.epoch));
                self.touch(dataset, *parent, generation);
                Ok((Outcome::Info(info), true))
            }
            Op::Rename {
                from,
                from_parent,
                from_name,
                to,
                to_parent,
                to_name,
                replace,
                expected,
            } => {
                if !valid(from_name) || !valid(to_name) {
                    return Err(ObjectError::InvalidName);
                }
                if from.dataset != to.dataset {
                    return Err(ObjectError::Unsupported);
                }
                let source = self.reach(from, *from_parent)?;
                let target = self.reach(to, *to_parent)?;
                if source.kind != ObjectKind::Folder || target.kind != ObjectKind::Folder {
                    return Err(ObjectError::InvalidName);
                }
                if expected.is_some_and(|expected| expected != source.revision) {
                    return Err(ObjectError::Conflict);
                }
                let dataset = from.dataset;
                let moving = self
                    .child(dataset, *from_parent, from_name)
                    .ok_or(ObjectError::NotFound)?;
                if from_parent == to_parent && from_name == to_name {
                    return Ok((
                        Outcome::Renamed(Renamed {
                            object: self.info(dataset, moving),
                            replaced: None,
                        }),
                        false,
                    ));
                }
                let moving_kind = self.get(dataset, moving).unwrap().kind;
                let existing = self.child(dataset, *to_parent, to_name);
                if let Some(existing) = existing {
                    if !replace
                        || self.get(dataset, existing).unwrap().kind == ObjectKind::Folder
                        || moving_kind == ObjectKind::Folder
                    {
                        return Err(ObjectError::Conflict);
                    }
                }
                let new_depth = self.depth(dataset, *to_parent) + 1;
                if moving_kind == ObjectKind::Folder && from_parent != to_parent {
                    if self.chain(dataset, *to_parent).contains(&moving) {
                        return Err(ObjectError::InvalidName);
                    }
                    if new_depth + self.height(dataset, moving) > MAX_FOLDER_DEPTH {
                        return Err(ObjectError::TooLarge);
                    }
                } else if new_depth > MAX_FOLDER_DEPTH {
                    return Err(ObjectError::TooLarge);
                }
                let replaced = existing.map(|existing| {
                    let epoch = self.get(dataset, existing).unwrap().epoch;
                    self.objects.remove(&(dataset, existing));
                    self.fenced.insert((dataset, existing, epoch));
                    (existing, epoch)
                });
                let object = self.objects.get_mut(&(dataset, moving)).unwrap();
                object.parent = *to_parent;
                object.name = to_name.clone();
                object.revision = generation;
                self.touch(dataset, *from_parent, generation);
                self.touch(dataset, *to_parent, generation);
                Ok((
                    Outcome::Renamed(Renamed {
                        object: self.info(dataset, moving),
                        replaced,
                    }),
                    true,
                ))
            }
            _ => unreachable!("not a mutation"),
        }
    }

    fn read(&self, op: &Op) -> Result<Outcome, ObjectError> {
        match op {
            Op::List {
                scope,
                folder,
                after,
                limit,
                expected,
            } => {
                if *limit == 0 || *limit > 64 {
                    return Err(ObjectError::InvalidName);
                }
                if after.as_ref().is_some_and(|after| !valid(after)) {
                    return Err(ObjectError::InvalidName);
                }
                let object = self.folder(scope, *folder)?;
                if expected.is_some_and(|expected| expected != object.revision) {
                    return Err(ObjectError::StaleCursor);
                }
                Ok(Outcome::List(
                    self.children(scope.dataset, *folder)
                        .into_iter()
                        .filter(|(name, _)| after.as_ref().is_none_or(|after| name > after))
                        .take(*limit)
                        .map(|(_, id)| self.info(scope.dataset, id))
                        .collect(),
                ))
            }
            Op::Lookup {
                scope,
                folder,
                name,
            } => {
                if !valid(name) {
                    return Err(ObjectError::InvalidName);
                }
                self.folder(scope, *folder)?;
                let id = self
                    .child(scope.dataset, *folder, name)
                    .ok_or(ObjectError::NotFound)?;
                Ok(Outcome::Info(self.info(scope.dataset, id)))
            }
            Op::Open { scope, id, epoch } => {
                if self.fenced.contains(&(scope.dataset, *id, *epoch)) {
                    return Err(ObjectError::Stale);
                }
                let object = self.reach(scope, *id)?;
                if object.epoch != *epoch {
                    return Err(ObjectError::Stale);
                }
                Ok(Outcome::Info(self.info(scope.dataset, *id)))
            }
            _ => unreachable!("not a read"),
        }
    }

    /// Everything the model holds, as the engine reports objects.
    fn namespace(&self) -> BTreeMap<(u64, u64), ObjectInfo> {
        self.objects
            .keys()
            .map(|(dataset, id)| ((*dataset, *id), self.info(*dataset, *id)))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------
// Names, with their validity as a label (section 1), and operations.
// ---------------------------------------------------------------------------------------

fn names() -> Vec<(Vec<u8>, bool)> {
    let text = |name: &str, valid: bool| (name.as_bytes().to_vec(), valid);
    vec![
        text("a", true),
        text("b", true),
        text("c", true),
        text("dir", true),
        text("Z", true),
        text("\u{e9}", true),
        text("\u{fc}ber", true),
        text("...", true),
        text("\u{ff0f}", true),
        text("d", true),
        text("x", true),
        text("y", true),
        text("z", true),
        text("w", true),
        text("a2", true),
        (vec![b'n'; 255], true),
        text("e\u{301}", false),
        text("A\u{30a}", false),
        text("\u{212b}", false),
        text(".", false),
        text("..", false),
        text("a/b", false),
        text("n\0", false),
        text("", false),
        (vec![b'n'; 256], false),
        (vec![0xFF, b'a'], false),
    ]
}

fn valid(name: &[u8]) -> bool {
    names()
        .into_iter()
        .find(|(known, _)| known == name)
        .map(|(_, valid)| valid)
        .unwrap_or_else(|| panic!("a name outside the labelled pool: {name:?}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Create {
        scope: Scope,
        parent: u64,
        name: Vec<u8>,
        kind: ObjectKind,
        expected: Option<u64>,
    },
    Remove {
        scope: Scope,
        parent: u64,
        name: Vec<u8>,
        expected: Option<u64>,
    },
    Rename {
        from: Scope,
        from_parent: u64,
        from_name: Vec<u8>,
        to: Scope,
        to_parent: u64,
        to_name: Vec<u8>,
        replace: bool,
        expected: Option<u64>,
    },
    List {
        scope: Scope,
        folder: u64,
        after: Option<Vec<u8>>,
        limit: usize,
        expected: Option<u64>,
    },
    Lookup {
        scope: Scope,
        folder: u64,
        name: Vec<u8>,
    },
    Open {
        scope: Scope,
        id: u64,
        epoch: u64,
    },
}

impl Op {
    fn is_read(&self) -> bool {
        matches!(
            self,
            Self::List { .. } | Self::Lookup { .. } | Self::Open { .. }
        )
    }
}

fn engine_mutation(w: &mut ObjectWriter<'_>, op: &Op) -> Result<Outcome, ObjectError> {
    match op {
        Op::Create {
            scope,
            parent,
            name,
            kind,
            expected,
        } => w
            .create(scope, *parent, name, *kind, *expected)
            .map(Outcome::Info),
        Op::Remove {
            scope,
            parent,
            name,
            expected,
        } => w.remove(scope, *parent, name, *expected).map(Outcome::Info),
        Op::Rename {
            from,
            from_parent,
            from_name,
            to,
            to_parent,
            to_name,
            replace,
            expected,
        } => w
            .rename(&Rename {
                from: *from,
                from_parent: *from_parent,
                from_name,
                to: *to,
                to_parent: *to_parent,
                to_name,
                replace: *replace,
                expected_revision: *expected,
            })
            .map(Outcome::Renamed),
        _ => unreachable!("not a mutation"),
    }
}

fn engine_read(r: &mut ObjectReader<'_>, op: &Op) -> Result<Outcome, ObjectError> {
    match op {
        Op::List {
            scope,
            folder,
            after,
            limit,
            expected,
        } => r
            .list(scope, *folder, after.as_deref(), *limit, *expected)
            .map(Outcome::List),
        Op::Lookup {
            scope,
            folder,
            name,
        } => r.lookup(scope, *folder, name).map(Outcome::Info),
        Op::Open { scope, id, epoch } => r.open(scope, *id, *epoch).map(Outcome::Info),
        _ => unreachable!("not a read"),
    }
}

/// The whole namespace as the engine lists it: every dataset's root, then every folder's
/// children, three at a time through the name cursor.
fn engine_namespace(
    fs: &mut Fs,
    datasets: &[u64],
) -> Result<BTreeMap<(u64, u64), ObjectInfo>, ObjectError> {
    fs.read(|r| {
        let mut all = BTreeMap::new();
        for &dataset in datasets {
            let scope = Scope::dataset(dataset);
            let root = r.dataset(dataset)?.root_object;
            let mut folders = vec![root];
            all.insert((dataset, root), r.inspect(&scope, root)?);
            while let Some(folder) = folders.pop() {
                let mut after: Option<Vec<u8>> = None;
                loop {
                    let page = r.list(&scope, folder, after.as_deref(), 3, None)?;
                    for entry in &page {
                        if entry.kind == ObjectKind::Folder {
                            folders.push(entry.id);
                        }
                        all.insert((dataset, entry.id), entry.clone());
                    }
                    match page.last() {
                        Some(last) if page.len() == 3 => after = Some(last.name.clone()),
                        _ => break,
                    }
                }
            }
        }
        Ok(all)
    })
}

/// A seeded operation against the model's current state.
fn generate(rng: &mut Rng, model: &Model, seen: &[(u64, u64, u64)]) -> Op {
    let pool = names();
    let name = |rng: &mut Rng| -> Vec<u8> {
        if rng.below(8) == 0 {
            pool[rng.below(pool.len())].0.clone()
        } else {
            pool[rng.below(5)].0.clone()
        }
    };
    let dataset = match rng.below(20) {
        0 => MISSING,
        1..=4 => B,
        _ => A,
    };
    let in_dataset: Vec<(u64, &MObject)> = model
        .objects
        .iter()
        .filter(|((ds, _), _)| *ds == dataset)
        .map(|((_, id), object)| (*id, object))
        .collect();
    let folders: Vec<u64> = in_dataset
        .iter()
        .filter(|(_, object)| object.kind == ObjectKind::Folder)
        .map(|(id, _)| *id)
        .collect();
    let pick_any = |rng: &mut Rng| -> u64 {
        if in_dataset.is_empty() || rng.below(15) == 0 {
            OBJECT_ID_BASE + 1 + rng.below(400) as u64
        } else {
            in_dataset[rng.below(in_dataset.len())].0
        }
    };
    let pick_folder = |rng: &mut Rng| -> u64 {
        if folders.is_empty() || rng.below(10) == 0 {
            pick_any(rng)
        } else {
            folders[rng.below(folders.len())]
        }
    };
    let scope = |rng: &mut Rng| -> Scope {
        if rng.below(7) == 0 && !folders.is_empty() {
            Scope::folder(dataset, folders[rng.below(folders.len())])
        } else {
            Scope::dataset(dataset)
        }
    };
    let expected = |rng: &mut Rng, folder: u64| -> Option<u64> {
        let current = model
            .get(dataset, folder)
            .map_or(0, |object| object.revision);
        match rng.below(10) {
            0..=5 => None,
            6..=8 => Some(current),
            _ => Some(current.wrapping_sub(1 + rng.below(3) as u64)),
        }
    };
    let existing_name = |rng: &mut Rng, folder: u64| -> Vec<u8> {
        let children = model.children(dataset, folder);
        if children.is_empty() || rng.below(5) == 0 {
            name(rng)
        } else {
            children
                .keys()
                .nth(rng.below(children.len()))
                .unwrap()
                .clone()
        }
    };
    match rng.below(20) {
        0..=6 => {
            let parent = pick_folder(rng);
            Op::Create {
                scope: scope(rng),
                parent,
                name: name(rng),
                kind: if rng.below(3) == 0 {
                    ObjectKind::File
                } else {
                    ObjectKind::Folder
                },
                expected: expected(rng, parent),
            }
        }
        7..=9 => {
            let parent = pick_folder(rng);
            Op::Remove {
                scope: scope(rng),
                parent,
                name: existing_name(rng, parent),
                expected: expected(rng, parent),
            }
        }
        10..=13 => {
            let from_parent = pick_folder(rng);
            let to = if rng.below(25) == 0 {
                Scope::dataset(if dataset == A { B } else { A })
            } else {
                scope(rng)
            };
            Op::Rename {
                from: scope(rng),
                from_parent,
                from_name: existing_name(rng, from_parent),
                to,
                to_parent: pick_folder(rng),
                to_name: name(rng),
                replace: rng.coin(),
                expected: expected(rng, from_parent),
            }
        }
        14..=15 => {
            let folder = pick_folder(rng);
            let after = match rng.below(3) {
                0 => None,
                _ => Some(existing_name(rng, folder)),
            };
            Op::List {
                scope: scope(rng),
                folder,
                after,
                limit: [0, 1, 2, 3, 64, 65][rng.below(6)],
                expected: expected(rng, folder),
            }
        }
        16 => {
            let folder = pick_folder(rng);
            Op::Lookup {
                scope: scope(rng),
                folder,
                name: existing_name(rng, folder),
            }
        }
        _ => {
            let (id, epoch) = match seen.get(rng.below(seen.len().max(1))) {
                Some((ds, id, epoch)) if *ds == dataset && rng.below(6) != 0 => (*id, *epoch),
                _ => {
                    let id = pick_any(rng);
                    let epoch = model.get(dataset, id).map_or(1, |object| object.epoch);
                    (id, epoch + u64::from(rng.below(6) == 0))
                }
            };
            Op::Open {
                scope: scope(rng),
                id,
                epoch,
            }
        }
    }
}

/// Runs one seeded workload on the engine and the model side by side.
fn model_workload(
    seed: u64,
    steps: usize,
    faults: ObjectFaults,
    stats: &mut BTreeMap<String, usize>,
) -> Result<(), String> {
    let mut rng = Rng(seed);
    let mut fs = Fs::new(faults);
    let mut model = Model {
        generation: 1,
        ..Model::default()
    };
    model.create_dataset(A, 2);
    model.create_dataset(B, 2);
    model.generation = 2;
    let mut seen: Vec<(u64, u64, u64)> = Vec::new();
    for step in 0..steps {
        let count = if rng.below(6) == 0 {
            2 + rng.below(2)
        } else {
            1
        };
        let ops: Vec<Op> = (0..count)
            .map(|_| generate(&mut rng, &model, &seen))
            .collect();
        let context = |what: String| format!("seed {seed:#x} step {step} {ops:?}: {what}");
        if ops.iter().all(Op::is_read) {
            for op in &ops {
                let expected = model.read(op);
                let got = fs.read(|r| engine_read(r, op));
                tally(stats, "read", &got);
                if got != expected {
                    return Err(context(format!(
                        "read {op:?}: engine {got:?}, model {expected:?}"
                    )));
                }
            }
            continue;
        }
        let ops: Vec<Op> = ops.iter().filter(|op| !op.is_read()).cloned().collect();
        // The model forms the next generation on a copy, all or nothing.
        let mut next = model.clone();
        let generation = model.generation + 1;
        let mut expected = Ok(Vec::new());
        let mut changed = false;
        for op in &ops {
            match next.mutate(op, generation) {
                Ok((outcome, did)) => {
                    changed |= did;
                    if let Ok(outcomes) = &mut expected {
                        outcomes.push(outcome);
                    }
                }
                Err(error) => {
                    expected = Err(error);
                    break;
                }
            }
        }
        let got = fs.commit_full(|w| {
            let mut outcomes = Vec::new();
            for op in &ops {
                outcomes.push(engine_mutation(w, op)?);
            }
            Ok(outcomes)
        });
        tally(stats, "commit", &got);
        match (&got, &expected) {
            (Ok((outcomes, committed)), Ok(model_outcomes)) => {
                if outcomes != model_outcomes {
                    return Err(context(format!(
                        "engine {outcomes:?}, model {model_outcomes:?}"
                    )));
                }
                let published = matches!(committed, Committed::Published { .. });
                if published != changed {
                    return Err(context(format!(
                        "committed {committed:?}, changed {changed}"
                    )));
                }
                if changed {
                    next.generation = generation;
                }
                if committed.generation() != next.generation {
                    return Err(context(format!(
                        "generation {} against the model's {}",
                        committed.generation(),
                        next.generation
                    )));
                }
                for outcome in outcomes {
                    if let Outcome::Info(info) = outcome {
                        seen.push((info.dataset, info.id, info.epoch));
                    }
                    if let Outcome::Renamed(renamed) = outcome {
                        if let Some((id, epoch)) = renamed.replaced {
                            seen.push((renamed.object.dataset, id, epoch));
                        }
                    }
                }
                model = next;
            }
            (Err(error), Err(model_error)) if error == model_error => {}
            _ => return Err(context(format!("engine {got:?}, model {expected:?}"))),
        }
        let listed = engine_namespace(&mut fs, &[A, B]).map_err(|e| context(format!("{e:?}")))?;
        if listed != model.namespace() {
            return Err(context("the namespaces differ".into()));
        }
        if step % 20 == 19 {
            fs.namespace_check().map_err(context)?;
        }
    }
    *stats.entry("objects at the end".into()).or_default() += model.objects.len();
    fs.namespace_check()
        .map_err(|e| format!("seed {seed:#x} end: {e}"))
}

/// Counts an outcome by its kind.
fn tally<T>(stats: &mut BTreeMap<String, usize>, what: &str, result: &Result<T, ObjectError>) {
    let key = match result {
        Ok(_) => format!("{what} ok"),
        Err(error) => format!("{what} {error:?}"),
    };
    *stats.entry(key).or_default() += 1;
}

#[test]
fn the_namespace_matches_an_independent_model_over_seeded_workloads() {
    let started = std::time::Instant::now();
    let seeds = MODEL_SEEDS * scale();
    let mut stats = BTreeMap::new();
    for seed in FIRST_SEED..FIRST_SEED + seeds {
        model_workload(seed, MODEL_STEPS, no_faults(), &mut stats).unwrap();
    }
    eprintln!(
        "{seeds} workloads of {MODEL_STEPS} steps in {:.2?}: {stats:?}",
        started.elapsed()
    );
    // The workloads reach the paths that matter, not only refusals.
    for kind in [
        "commit ok",
        "commit Conflict",
        "commit NotFound",
        "read ok",
        "read Stale",
    ] {
        assert!(
            stats.get(kind).is_some_and(|count| *count > 5),
            "{kind}: {stats:?}"
        );
    }
}

#[test]
fn negative_control_a_volume_wide_revision_fails_the_model() {
    let faults = ObjectFaults {
        bind_volume_generation: true,
        ..no_faults()
    };
    let failed = (FIRST_SEED..FIRST_SEED + 2)
        .any(|seed| model_workload(seed, MODEL_STEPS, faults, &mut BTreeMap::new()).is_err());
    assert!(
        failed,
        "binding revisions to the volume generation went unnoticed"
    );
}

// ---------------------------------------------------------------------------------------
// Identity, the object ID base and the name check.
// ---------------------------------------------------------------------------------------

#[test]
fn object_ids_start_at_the_store_and_wire_base() {
    assert_eq!(OBJECT_ID_BASE, clean_slate_store::TREE_ID_BASE);
    assert_eq!(
        OBJECT_ID_BASE,
        clean_slate_native_abi::directory::FOLDER_ID_BASE
    );
    assert_eq!(OBJECT_ID_BASE + MAX_OBJECT_EPOCH, u64::MAX - 1);
    let mut fs = Fs::new(no_faults());
    // Genesis high-water 0: the dataset roots took epochs 1 and 2.
    assert_eq!(fs.root(A), OBJECT_ID_BASE + 1);
    assert_eq!(fs.root(B), OBJECT_ID_BASE + 2);
    let root = fs.root(A);
    let file = fs.file(A, root, "a");
    assert_eq!((file.id, file.epoch), (OBJECT_ID_BASE + 3, 3));
    let record = fs.read(|r| r.volume_record()).unwrap();
    assert_eq!(record.object_epoch_high_water, 3);
}

#[test]
fn ids_never_escape_a_failed_transaction_and_are_never_reused() {
    let mut fs = Fs::new(no_faults());
    let root = fs.root(A);
    let before = fs.read(|r| r.volume_record()).unwrap();
    // The create succeeds inside the transaction, the second operation fails: nothing is
    // returned and nothing is written.
    let generation = fs.volume.generation();
    let result = fs.commit(|w| {
        let made = w.create(&Scope::dataset(A), root, b"a", ObjectKind::File, None)?;
        w.create(&Scope::dataset(A), made.id, b"b", ObjectKind::File, None)
    });
    assert_eq!(result, Err(ObjectError::InvalidName));
    assert_eq!(fs.volume.generation(), generation);
    assert_eq!(fs.read(|r| r.volume_record()).unwrap(), before);
    // Removed IDs are not reused.
    let a = fs.file(A, root, "a");
    fs.commit(|w| w.remove(&Scope::dataset(A), root, b"a", None))
        .unwrap();
    let b = fs.file(A, root, "a");
    assert!(b.id > a.id);
}

#[test]
fn allocation_skips_imported_ids_and_fails_on_exhaustion() {
    let mut fs = Fs::new(no_faults());
    let root = fs.root(A);
    let high = fs
        .read(|r| r.volume_record())
        .unwrap()
        .object_epoch_high_water;
    // An imported object (in dataset B) at the next ID, and a tombstone at the one after.
    let imported = OBJECT_ID_BASE + high + 1;
    let root_b = fs.root(B);
    let mut value = vec![RECORD_VERSION];
    for part in [99u64, root_b, 1, 0] {
        value.extend_from_slice(&part.to_le_bytes());
    }
    value.push(ObjectKind::File.code());
    value.extend_from_slice(&1u16.to_le_bytes());
    value.push(b'i');
    plant_data(&mut fs.volume, B, &object_key(imported), Some(&value), None);
    let mut entry = vec![RECORD_VERSION];
    entry.extend_from_slice(&imported.to_le_bytes());
    entry.extend_from_slice(&99u64.to_le_bytes());
    plant_data(
        &mut fs.volume,
        B,
        &child_key(root_b, b"i"),
        Some(&entry),
        None,
    );
    let mut fence = vec![RECORD_VERSION];
    fence.extend_from_slice(&1u64.to_le_bytes());
    fence.extend_from_slice(&root.to_le_bytes());
    fence.push(1);
    plant_security(&mut fs.volume, &tombstone_key(A, imported + 1, 7), &fence);
    let made = fs.file(A, root, "a");
    assert_eq!(made.id, imported + 2);
    assert_eq!(made.epoch, high + 3);

    // The last epoch, then exhaustion.
    fs.volume
        .commit(|tx| {
            let mut record = tx.volume_record();
            record.object_epoch_high_water = MAX_OBJECT_EPOCH - 1;
            tx.set_volume_record(record)
        })
        .unwrap();
    let last = fs.file(A, root, "b");
    assert_eq!(last.id, u64::MAX - 1);
    let generation = fs.volume.generation();
    assert_eq!(
        fs.make(A, root, "c", ObjectKind::File),
        Err(ObjectError::NoSpace)
    );
    assert_eq!(fs.volume.generation(), generation);
}

fn check_names(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    for (name, valid) in names() {
        let result =
            fs.commit(|w| w.create(&Scope::dataset(A), root, &name, ObjectKind::File, None));
        match (valid, result) {
            (true, Ok(_)) | (false, Err(ObjectError::InvalidName)) => {}
            (_, result) => return Err(format!("{name:?} (valid {valid}): {result:?}")),
        }
    }
    Ok(())
}

#[test]
fn names_follow_the_section_1_rule_with_the_service_nfc_check() {
    check_names(no_faults()).unwrap();
}

#[test]
fn negative_control_skipping_the_nfc_check_admits_unnormalised_names() {
    let faults = ObjectFaults {
        skip_name_check: true,
        ..no_faults()
    };
    assert!(check_names(faults).is_err());
}

#[test]
fn a_name_check_pinned_to_another_unicode_version_is_refused() {
    let mut fs = Fs::new(no_faults());
    let read = read_objects(&mut fs.volume, &OtherVersion, |r| r.dataset(A));
    assert_eq!(read.err(), Some(ObjectError::Unsupported));
    let write = commit_objects(&mut fs.volume, &OtherVersion, |w| {
        w.create_dataset(9, DatasetClass::Scratch, 0)
    });
    assert_eq!(write.err(), Some(ObjectError::Unsupported));
}

#[test]
fn a_read_only_mount_refuses_object_mutations() {
    let fs = Fs::new(no_faults());
    let device = fs.volume.into_device();
    let mut volume = Volume::mount(device, MountOptions { read_only: true }).unwrap();
    let root = read_objects(&mut volume, &Nfc, |r| r.dataset(A))
        .unwrap()
        .root_object;
    let result = commit_objects(&mut volume, &Nfc, |w| {
        w.create(&Scope::dataset(A), root, b"a", ObjectKind::File, None)
    });
    assert_eq!(result.err(), Some(ObjectError::Unsupported));
}

#[test]
fn datasets_are_created_once_with_their_class() {
    let mut fs = Fs::new(no_faults());
    let info = fs.read(|r| r.dataset(B)).unwrap();
    assert_eq!((info.class, info.owner), (DatasetClass::App, 200));
    assert_eq!(
        fs.commit(|w| w.create_dataset(A, DatasetClass::User, 1))
            .err(),
        Some(ObjectError::Conflict)
    );
    assert_eq!(
        fs.commit(|w| w.create_dataset(0, DatasetClass::User, 1))
            .err(),
        Some(ObjectError::InvalidName)
    );
    assert_eq!(
        fs.read(|r| r.dataset(MISSING)).err(),
        Some(ObjectError::NotFound)
    );
    let root = fs
        .read(|r| r.inspect(&Scope::dataset(B), info.root_object))
        .unwrap();
    assert_eq!(
        (root.parent, root.kind, root.name.len()),
        (0, ObjectKind::Folder, 0)
    );
}

// ---------------------------------------------------------------------------------------
// Namespace rules.
// ---------------------------------------------------------------------------------------

#[test]
fn folders_must_be_empty_and_folder_replacement_is_refused() {
    let mut fs = Fs::new(no_faults());
    let root = fs.root(A);
    let d = fs.folder(A, root, "d");
    fs.file(A, d.id, "x");
    let e = fs.folder(A, root, "e");
    fs.file(A, root, "f");
    assert_eq!(
        fs.commit(|w| w.remove(&Scope::dataset(A), root, b"d", None))
            .err(),
        Some(ObjectError::NotEmpty)
    );
    // A file over a folder, a folder over a file, a folder over a folder.
    assert_eq!(
        fs.rename(A, (root, "f"), (root, "e"), true).err(),
        Some(ObjectError::Conflict)
    );
    assert_eq!(
        fs.rename(A, (root, "e"), (root, "f"), true).err(),
        Some(ObjectError::Conflict)
    );
    assert_eq!(
        fs.rename(A, (root, "e"), (root, "d"), true).err(),
        Some(ObjectError::Conflict)
    );
    // Without replace a taken name is a conflict.
    fs.file(A, root, "g");
    assert_eq!(
        fs.rename(A, (root, "f"), (root, "g"), false).err(),
        Some(ObjectError::Conflict)
    );
    // Across datasets: refused.
    let root_b = fs.root(B);
    let across = fs.commit(|w| {
        w.rename(&Rename {
            from: Scope::dataset(A),
            from_parent: e.parent,
            from_name: b"e",
            to: Scope::dataset(B),
            to_parent: root_b,
            to_name: b"e",
            replace: false,
            expected_revision: None,
        })
    });
    assert_eq!(across.err(), Some(ObjectError::Unsupported));
    fs.namespace_check().unwrap();
}

fn check_scope(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    let granted = fs.folder(A, root, "granted");
    let inner = fs.folder(A, granted.id, "inner");
    let outside = fs.folder(A, root, "outside");
    fs.file(A, outside.id, "secret");
    let scope = Scope::folder(A, granted.id);
    let expect =
        |what: &str, got: Result<ObjectInfo, ObjectError>, want: Result<(), ObjectError>| {
            if got.as_ref().map(|_| ()).map_err(|e| *e) == want {
                Ok(())
            } else {
                Err(format!("{what}: {got:?}"))
            }
        };
    expect("inside", fs.read(|r| r.inspect(&scope, inner.id)), Ok(()))?;
    expect(
        "outside",
        fs.read(|r| r.inspect(&scope, outside.id)),
        Err(ObjectError::Denied),
    )?;
    expect(
        "parent",
        fs.read(|r| r.inspect(&scope, root)),
        Err(ObjectError::Denied),
    )?;
    expect(
        "lookup outside",
        fs.read(|r| r.lookup(&scope, outside.id, b"secret")),
        Err(ObjectError::Denied),
    )?;
    // A move needs both the source and the destination folder inside their scopes.
    let out = fs.commit(|w| {
        w.rename(&Rename {
            from: scope,
            from_parent: granted.id,
            from_name: b"inner",
            to: scope,
            to_parent: outside.id,
            to_name: b"inner",
            replace: false,
            expected_revision: None,
        })
    });
    if out.as_ref().err() != Some(&ObjectError::Denied) {
        return Err(format!("move out of scope: {out:?}"));
    }
    let steal = fs.commit(|w| {
        w.rename(&Rename {
            from: scope,
            from_parent: outside.id,
            from_name: b"secret",
            to: scope,
            to_parent: granted.id,
            to_name: b"secret",
            replace: false,
            expected_revision: None,
        })
    });
    if steal.as_ref().err() != Some(&ObjectError::Denied) {
        return Err(format!("move in from outside: {steal:?}"));
    }
    Ok(())
}

#[test]
fn scopes_bound_every_operation_to_the_current_subtree() {
    check_scope(no_faults()).unwrap();
}

#[test]
fn negative_control_skipping_the_scope_walk_reaches_outside_the_grant() {
    let faults = ObjectFaults {
        skip_scope_check: true,
        ..no_faults()
    };
    assert!(check_scope(faults).is_err());
}

fn check_cycles(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    let x = fs.folder(A, root, "x");
    let y = fs.folder(A, x.id, "y");
    let z = fs.folder(A, y.id, "z");
    for (to, what) in [
        (x.id, "into itself"),
        (y.id, "into its child"),
        (z.id, "into its grandchild"),
    ] {
        let result = fs.rename(A, (root, "x"), (to, "x"), false);
        if result.as_ref().err() != Some(&ObjectError::InvalidName) {
            return Err(format!("moving x {what}: {result:?}"));
        }
    }
    // A folder may move up and sideways.
    fs.rename(A, (y.id, "z"), (root, "z"), false)
        .map_err(|e| format!("{e:?}"))?;
    fs.namespace_check()
}

#[test]
fn a_folder_cannot_move_into_its_own_subtree() {
    check_cycles(no_faults()).unwrap();
}

#[test]
fn negative_control_skipping_the_cycle_check_detaches_a_subtree() {
    let faults = ObjectFaults {
        skip_cycle_check: true,
        ..no_faults()
    };
    assert!(check_cycles(faults).is_err());
}

fn check_depth(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    // A chain of folders at depths 1 to 64.
    let mut chain = vec![root];
    fs.commit(|w| {
        for _ in 0..MAX_FOLDER_DEPTH {
            let parent = *chain.last().unwrap();
            chain.push(
                w.create(&Scope::dataset(A), parent, b"d", ObjectKind::Folder, None)?
                    .id,
            );
        }
        Ok(())
    })
    .map_err(|e| format!("building the chain: {e:?}"))?;
    let deepest = chain[MAX_FOLDER_DEPTH];
    // Nothing at depth 65.
    let below = fs.make(A, deepest, "f", ObjectKind::File);
    if below.as_ref().err() != Some(&ObjectError::TooLarge) {
        return Err(format!("a file at depth 65: {below:?}"));
    }
    // A folder with a child (height 1) cannot move under depth 63 (to depth 64), but a
    // file can, and the folder can move under depth 62.
    let s = fs.folder(A, root, "s");
    fs.file(A, s.id, "t");
    let too_deep = fs.rename(A, (root, "s"), (chain[MAX_FOLDER_DEPTH - 1], "s"), false);
    if too_deep.as_ref().err() != Some(&ObjectError::TooLarge) {
        return Err(format!("a subtree past the limit: {too_deep:?}"));
    }
    fs.file(A, root, "u");
    fs.rename(A, (root, "u"), (chain[MAX_FOLDER_DEPTH - 1], "u"), false)
        .map_err(|e| format!("a file to depth 64: {e:?}"))?;
    fs.rename(A, (root, "s"), (chain[MAX_FOLDER_DEPTH - 2], "s"), false)
        .map_err(|e| format!("a subtree to depth 64: {e:?}"))?;
    fs.namespace_check()
}

#[test]
fn depth_is_limited_to_64_on_create_and_on_move() {
    check_depth(no_faults()).unwrap();
}

#[test]
fn negative_control_skipping_the_depth_check_builds_unreachable_objects() {
    let faults = ObjectFaults {
        skip_depth_check: true,
        ..no_faults()
    };
    assert!(check_depth(faults).is_err());
}

// ---------------------------------------------------------------------------------------
// Revisions and dataset isolation.
// ---------------------------------------------------------------------------------------

fn check_unrelated_commits(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    let x = fs.folder(A, root, "x");
    let y = fs.folder(A, root, "y");
    for name in ["a", "b", "c", "dir"] {
        fs.file(A, x.id, name);
    }
    let scope = Scope::dataset(A);
    let x_now = fs
        .read(|r| r.inspect(&scope, x.id))
        .map_err(|e| format!("{e:?}"))?;
    let page = fs
        .read(|r| r.list(&scope, x.id, None, 2, Some(x_now.revision)))
        .map_err(|e| format!("first page: {e:?}"))?;
    // Commits elsewhere: a sibling folder, the root, another dataset, an empty reclaim.
    let y_file = fs.file(A, y.id, "elsewhere");
    fs.file(A, root, "z");
    let root_b = fs.root(B);
    fs.file(B, root_b, "other");
    fs.volume.reclaim().map_err(|e| format!("{e:?}"))?;
    fs.rename(A, (y.id, "elsewhere"), (root, "moved"), false)
        .map_err(|e| format!("{e:?}"))?;
    let after = page.last().unwrap().name.clone();
    let rest = fs
        .read(|r| r.list(&scope, x.id, Some(&after), 64, Some(x_now.revision)))
        .map_err(|e| format!("second page after unrelated commits: {e:?}"))?;
    if rest.len() != 2 {
        return Err(format!("second page {rest:?}"));
    }
    fs.commit(|w| w.create(&scope, x.id, b"e", ObjectKind::File, Some(x_now.revision)))
        .map_err(|e| format!("create with the unchanged revision: {e:?}"))?;
    // A change to x's children does stale the cursor and conflict an older revision.
    let stale = fs.read(|r| r.list(&scope, x.id, Some(&after), 64, Some(x_now.revision)));
    if stale.err() != Some(ObjectError::StaleCursor) {
        return Err("a changed folder did not stale its cursor".into());
    }
    let conflict =
        fs.commit(|w| w.create(&scope, x.id, b"f", ObjectKind::File, Some(x_now.revision)));
    if conflict.err() != Some(ObjectError::Conflict) {
        return Err("a changed folder did not conflict".into());
    }
    // The moved file's own revision moved, its old folder's too.
    let moved = fs
        .read(|r| r.lookup(&scope, root, b"moved"))
        .map_err(|e| format!("{e:?}"))?;
    if moved.revision <= y_file.revision || moved.id != y_file.id {
        return Err(format!("moved {moved:?} after {y_file:?}"));
    }
    Ok(())
}

#[test]
fn an_unrelated_commit_neither_stales_a_cursor_nor_conflicts() {
    check_unrelated_commits(no_faults()).unwrap();
}

#[test]
fn negative_control_binding_revisions_to_the_volume_generation_stales_cursors() {
    let faults = ObjectFaults {
        bind_volume_generation: true,
        ..no_faults()
    };
    assert!(check_unrelated_commits(faults).is_err());
}

/// Every page of `dataset`'s data tree, with its bytes.
fn dataset_pages(fs: &mut Fs, dataset: u64) -> (PageRef, BTreeMap<u64, Vec<u8>>) {
    let root = fs.read(|r| r.dataset(dataset)).unwrap().data_root;
    let mut reader = fs.volume.reader().unwrap();
    let pages = BTree::open(data_identity(dataset), root)
        .unwrap()
        .verify(&mut reader)
        .unwrap()
        .pages;
    let mut bytes = BTreeMap::new();
    for page in pages {
        let mut buffer = vec![0u8; PAGE_SIZE];
        reader.read_page(page, &mut buffer).unwrap();
        bytes.insert(page, buffer);
    }
    (root, bytes)
}

#[test]
fn a_commit_in_one_dataset_does_not_change_another_datasets_pages() {
    let mut fs = Fs::new(no_faults());
    let root_a = fs.root(A);
    let root_b = fs.root(B);
    // Enough records in B for a tree of several pages.
    fs.commit(|w| {
        let scope = Scope::dataset(B);
        for index in 0..120u32 {
            let name = format!("b-file-{index:03}-{}", "x".repeat(40));
            w.create(&scope, root_b, name.as_bytes(), ObjectKind::File, None)?;
        }
        Ok(())
    })
    .unwrap();
    let (b_root, b_pages) = dataset_pages(&mut fs, B);
    assert!(b_pages.len() > 2, "B's tree has {} pages", b_pages.len());
    let (a_root, _) = dataset_pages(&mut fs, A);
    let b_directory = raw_directory(&mut fs.volume, B);
    // Every kind of mutation in A.
    let d = fs.folder(A, root_a, "d");
    fs.file(A, d.id, "f");
    fs.file(A, root_a, "g");
    fs.rename(A, (d.id, "f"), (root_a, "g"), true).unwrap();
    fs.commit(|w| w.remove(&Scope::dataset(A), d.parent, b"d", None))
        .unwrap();
    let (b_root_after, b_pages_after) = dataset_pages(&mut fs, B);
    assert_eq!(b_root_after, b_root);
    assert_eq!(b_pages_after, b_pages);
    assert_eq!(raw_directory(&mut fs.volume, B), b_directory);
    let (a_root_after, _) = dataset_pages(&mut fs, A);
    assert_ne!(a_root_after, a_root);
    fs.namespace_check().unwrap();
}

fn raw_directory(volume: &mut Volume<FaultDevice>, dataset: u64) -> Vec<u8> {
    let directory = volume.directory().unwrap();
    let mut reader = volume.reader().unwrap();
    directory
        .get(&mut reader, &directory_key(dataset))
        .unwrap()
        .unwrap()
}

// ---------------------------------------------------------------------------------------
// Fences.
// ---------------------------------------------------------------------------------------

fn check_fences(faults: ObjectFaults) -> Result<(), String> {
    let mut fs = Fs::new(faults);
    let root = fs.root(A);
    let scope = Scope::dataset(A);
    let old = fs.file(A, root, "doc");
    fs.file(A, root, "new");
    let older_state = fs
        .read(|r| r.dataset(A))
        .map_err(|e| format!("{e:?}"))?
        .data_root;
    let renamed = fs
        .rename(A, (root, "new"), (root, "doc"), true)
        .map_err(|e| format!("replace: {e:?}"))?;
    if renamed.replaced != Some((old.id, old.epoch)) {
        return Err(format!("replaced {:?}", renamed.replaced));
    }
    let open = fs.read(|r| r.open(&scope, old.id, old.epoch));
    if open.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!("the replaced file opened: {open:?}"));
    }
    // A test-only import of the older data state brings the old record back; the current
    // security fence still refuses it.
    plant_data(
        &mut fs.volume,
        A,
        &object_key(old.id),
        None,
        Some(older_state),
    );
    let open = fs.read(|r| r.open(&scope, old.id, old.epoch));
    if open.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!("the imported old incarnation opened: {open:?}"));
    }
    let inspect = fs.read(|r| r.inspect(&scope, old.id));
    if inspect.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!(
            "the imported old incarnation inspected: {inspect:?}"
        ));
    }
    let findings = fs.findings().map_err(|e| format!("{e:?}"))?;
    if !findings.contains(&NamespaceFinding::FencedLive {
        dataset: A,
        object: old.id,
    }) {
        return Err(format!("the scrub missed the fenced record: {findings:?}"));
    }
    // A removed file is fenced too.
    let gone = fs.file(A, root, "gone");
    fs.commit(|w| w.remove(&scope, root, b"gone", None))
        .map_err(|e| format!("{e:?}"))?;
    let open = fs.read(|r| r.open(&scope, gone.id, gone.epoch));
    if open.as_ref().err() != Some(&ObjectError::Stale) {
        return Err(format!("the removed file opened: {open:?}"));
    }
    Ok(())
}

#[test]
fn a_replaced_files_old_id_and_epoch_can_never_be_opened() {
    check_fences(no_faults()).unwrap();
}

#[test]
fn negative_control_without_the_tombstone_the_imported_old_incarnation_opens() {
    let faults = ObjectFaults {
        skip_tombstone: true,
        ..no_faults()
    };
    assert!(check_fences(faults).is_err());
}

// ---------------------------------------------------------------------------------------
// Refusals and the structural scrub.
// ---------------------------------------------------------------------------------------

/// A volume with `/d/f` in dataset A: (fs, root, d, f).
fn small_tree() -> (Fs, u64, ObjectInfo, ObjectInfo) {
    let mut fs = Fs::new(no_faults());
    let root = fs.root(A);
    let d = fs.folder(A, root, "d");
    let f = fs.file(A, d.id, "f");
    fs.namespace_check().unwrap();
    (fs, root, d, f)
}

#[test]
fn a_leaf_with_another_schema_version_is_refused_as_incompatible() {
    let scope = Scope::dataset(A);
    // An object record of version 2.
    let (mut fs, _, d, f) = small_tree();
    let mut value = raw_data(&mut fs.volume, A, &object_key(f.id)).unwrap();
    value[0] = 2;
    plant_data(&mut fs.volume, A, &object_key(f.id), Some(&value), None);
    assert_eq!(
        fs.read(|r| r.inspect(&scope, f.id)).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(
        fs.read(|r| r.lookup(&scope, d.id, b"f")).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
    // A child entry of version 2.
    let (mut fs, _, d, _) = small_tree();
    let mut value = raw_data(&mut fs.volume, A, &child_key(d.id, b"f")).unwrap();
    value[0] = 2;
    plant_data(
        &mut fs.volume,
        A,
        &child_key(d.id, b"f"),
        Some(&value),
        None,
    );
    assert_eq!(
        fs.read(|r| r.lookup(&scope, d.id, b"f")).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
    // A class record of version 2.
    let (mut fs, _, d, _) = small_tree();
    let mut class = vec![2, DatasetClass::User.code()];
    class.extend_from_slice(&[0; 16]);
    plant_security(
        &mut fs.volume,
        &[SECURITY_CLASS_TAG, 0, 0, 0, 0, 0, 0, 0, A as u8],
        &class,
    );
    assert_eq!(
        fs.read(|r| r.inspect(&scope, d.id)).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
    // A tombstone of version 2.
    let (mut fs, _, _, f) = small_tree();
    let mut fence = vec![2];
    fence.extend_from_slice(&[0; 16]);
    fence.push(1);
    plant_security(&mut fs.volume, &tombstone_key(A, f.id, f.epoch), &fence);
    assert_eq!(
        fs.read(|r| r.open(&scope, f.id, f.epoch)).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
}

#[test]
fn an_unknown_kind_class_or_security_flag_is_refused_as_incompatible() {
    let scope = Scope::dataset(A);
    // Object kind 3.
    let (mut fs, _, _, f) = small_tree();
    let mut value = raw_data(&mut fs.volume, A, &object_key(f.id)).unwrap();
    value[33] = 3;
    plant_data(&mut fs.volume, A, &object_key(f.id), Some(&value), None);
    assert_eq!(
        fs.read(|r| r.inspect(&scope, f.id)).err(),
        Some(ObjectError::Unsupported)
    );
    // Class 6, and a reserved policy flag.
    for (class, flags) in [(6u8, 0u64), (DatasetClass::User.code(), 1)] {
        let (mut fs, root, _, _) = small_tree();
        let mut value = vec![RECORD_VERSION, class];
        value.extend_from_slice(&100u64.to_le_bytes());
        value.extend_from_slice(&flags.to_le_bytes());
        let mut key = vec![SECURITY_CLASS_TAG];
        key.extend_from_slice(&A.to_be_bytes());
        plant_security(&mut fs.volume, &key, &value);
        assert_eq!(
            fs.read(|r| r.inspect(&scope, root)).err(),
            Some(ObjectError::Unsupported)
        );
        assert_eq!(
            fs.make(A, root, "x", ObjectKind::File).err(),
            Some(ObjectError::Unsupported)
        );
    }
    // A tombstone with an unknown flag.
    let (mut fs, _, _, f) = small_tree();
    let mut fence = vec![RECORD_VERSION];
    fence.extend_from_slice(&1u64.to_le_bytes());
    fence.extend_from_slice(&f.parent.to_le_bytes());
    fence.push(0x80);
    plant_security(&mut fs.volume, &tombstone_key(A, f.id, f.epoch), &fence);
    assert_eq!(
        fs.read(|r| r.open(&scope, f.id, f.epoch)).err(),
        Some(ObjectError::Unsupported)
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
}

#[test]
fn an_unrecognised_record_tag_is_refused_as_incompatible() {
    // A data-tree tag no reader knows.
    let (mut fs, ..) = small_tree();
    plant_data(
        &mut fs.volume,
        A,
        &[0x05, 1, 2, 3],
        Some(&[RECORD_VERSION]),
        None,
    );
    assert_eq!(fs.findings().err(), Some(ObjectError::Unsupported));
    // The page scrub refuses it too (as a record it cannot follow).
    assert!(fs.volume.scrub().is_err());
    // A security tag past those section 4 defines, and tag 0.
    for tag in [0x0A, 0x00, 0xFF] {
        let (mut fs, ..) = small_tree();
        plant_security(&mut fs.volume, &[tag, 1], &[RECORD_VERSION]);
        assert_eq!(
            fs.findings().err(),
            Some(ObjectError::Unsupported),
            "tag {tag:#x}"
        );
    }
}

#[test]
fn the_scrub_catches_a_planted_orphan_child_entry() {
    let (mut fs, root, _, _) = small_tree();
    let mut entry = vec![RECORD_VERSION];
    entry.extend_from_slice(&(OBJECT_ID_BASE + 999).to_le_bytes());
    entry.extend_from_slice(&999u64.to_le_bytes());
    plant_data(
        &mut fs.volume,
        A,
        &child_key(root, b"ghost"),
        Some(&entry),
        None,
    );
    let findings = fs.findings().unwrap();
    assert_eq!(
        findings,
        vec![NamespaceFinding::OrphanChild {
            dataset: A,
            parent: root,
            name: b"ghost".to_vec(),
        }]
    );
    // The engine refuses to follow it rather than inventing an object.
    assert_eq!(
        fs.read(|r| r.lookup(&Scope::dataset(A), root, b"ghost"))
            .err(),
        Some(ObjectError::Corrupt)
    );
}

#[test]
fn the_scrub_catches_a_planted_wrong_parent_id() {
    let (mut fs, root, d, f) = small_tree();
    let e = fs.folder(A, root, "e");
    // f's record names e as its parent; its entry stays under d.
    let mut value = raw_data(&mut fs.volume, A, &object_key(f.id)).unwrap();
    value[9..17].copy_from_slice(&e.id.to_le_bytes());
    plant_data(&mut fs.volume, A, &object_key(f.id), Some(&value), None);
    let findings = fs.findings().unwrap();
    assert!(
        findings.contains(&NamespaceFinding::WrongParent {
            dataset: A,
            object: f.id,
            recorded_parent: e.id,
            entry_parent: d.id,
        }),
        "{findings:?}"
    );
    assert!(findings.contains(&NamespaceFinding::MissingEntry {
        dataset: A,
        object: f.id,
    }));
    assert_eq!(
        fs.read(|r| r.lookup(&Scope::dataset(A), d.id, b"f")).err(),
        Some(ObjectError::Corrupt)
    );
}

// ---------------------------------------------------------------------------------------
// Crashes: IDs stay above every acknowledged one.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum CrashOp {
    Create(&'static [&'static str], &'static str, ObjectKind),
    Remove(&'static [&'static str], &'static str),
    Rename(
        &'static [&'static str],
        &'static str,
        &'static [&'static str],
        &'static str,
    ),
}

/// The workload: each entry is one commit. It removes the newest object and creates again,
/// so an ID taken from data history would repeat one acknowledged before.
const CRASH_STEPS: &[&[CrashOp]] = &[
    &[CrashOp::Create(&[], "a", ObjectKind::File)],
    &[
        CrashOp::Create(&[], "d", ObjectKind::Folder),
        CrashOp::Create(&["d"], "x", ObjectKind::File),
    ],
    &[CrashOp::Remove(&["d"], "x")],
    &[CrashOp::Create(&[], "y", ObjectKind::File)],
    &[CrashOp::Rename(&[], "a", &["d"], "a2")],
    &[CrashOp::Create(&[], "z", ObjectKind::Folder)],
    &[CrashOp::Remove(&[], "z")],
    &[
        CrashOp::Create(&[], "w", ObjectKind::File),
        CrashOp::Rename(&[], "y", &[], "w"),
    ],
];

fn model_path(model: &Model, path: &[&str]) -> u64 {
    let mut at = model.roots[&A];
    for name in path {
        at = model.child(A, at, name.as_bytes()).unwrap();
    }
    at
}

fn model_crash_op(model: &mut Model, op: &CrashOp, generation: u64) {
    let scope = Scope::dataset(A);
    let op = match *op {
        CrashOp::Create(path, name, kind) => Op::Create {
            scope,
            parent: model_path(model, path),
            name: name.as_bytes().to_vec(),
            kind,
            expected: None,
        },
        CrashOp::Remove(path, name) => Op::Remove {
            scope,
            parent: model_path(model, path),
            name: name.as_bytes().to_vec(),
            expected: None,
        },
        CrashOp::Rename(from, from_name, to, to_name) => Op::Rename {
            from: scope,
            from_parent: model_path(model, from),
            from_name: from_name.as_bytes().to_vec(),
            to: scope,
            to_parent: model_path(model, to),
            to_name: to_name.as_bytes().to_vec(),
            replace: true,
            expected: None,
        },
    };
    model.mutate(&op, generation).unwrap();
}

fn engine_path(w: &mut ObjectWriter<'_>, path: &[&str]) -> Result<u64, ObjectError> {
    let scope = Scope::dataset(A);
    let mut reader = w.reader();
    let mut at = reader.dataset(A)?.root_object;
    for name in path {
        at = reader.lookup(&scope, at, name.as_bytes())?.id;
    }
    Ok(at)
}

/// Runs `op` and returns the ID it created, if it created one.
fn engine_crash_op(w: &mut ObjectWriter<'_>, op: &CrashOp) -> Result<Option<u64>, ObjectError> {
    let scope = Scope::dataset(A);
    match *op {
        CrashOp::Create(path, name, kind) => {
            let parent = engine_path(w, path)?;
            Ok(Some(
                w.create(&scope, parent, name.as_bytes(), kind, None)?.id,
            ))
        }
        CrashOp::Remove(path, name) => {
            let parent = engine_path(w, path)?;
            w.remove(&scope, parent, name.as_bytes(), None)?;
            Ok(None)
        }
        CrashOp::Rename(from, from_name, to, to_name) => {
            let from_parent = engine_path(w, from)?;
            let to_parent = engine_path(w, to)?;
            w.rename(&Rename {
                from: scope,
                from_parent,
                from_name: from_name.as_bytes(),
                to: scope,
                to_parent,
                to_name: to_name.as_bytes(),
                replace: true,
                expected_revision: None,
            })?;
            Ok(None)
        }
    }
}

struct CrashRun {
    device: FaultDevice,
    acked: Option<u64>,
    in_flight: Option<u64>,
    models: BTreeMap<u64, Model>,
    /// Every ID an acknowledged commit returned, in order.
    acked_ids: Vec<u64>,
    /// The device's operation count once the datasets exist.
    setup_ops: usize,
}

fn crash_run(config: FaultConfig, faults: ObjectFaults) -> Result<CrashRun, String> {
    let device = CRASH_DISK.device(config);
    let mut run = CrashRun {
        device: device.clone(),
        acked: None,
        in_flight: Some(1),
        models: BTreeMap::new(),
        acked_ids: Vec::new(),
        setup_ops: 0,
    };
    let mut model = Model {
        generation: 1,
        ..Model::default()
    };
    run.models.insert(1, model.clone());
    let mut format_target = device.clone();
    if format_device(&mut format_target, &CRASH_DISK).is_err() {
        return Ok(run);
    }
    run.acked = Some(1);
    run.in_flight = None;
    let Ok(mut volume) = Volume::mount(device.clone(), MountOptions::default()) else {
        return Ok(run);
    };
    let mut steps: Vec<Option<&[CrashOp]>> = vec![None];
    steps.extend(CRASH_STEPS.iter().map(|step| Some(*step)));
    for step in steps {
        let base = volume.generation();
        let mut next = model.clone();
        let generation = base + 1;
        match step {
            None => {
                next.create_dataset(A, generation);
                next.create_dataset(B, generation);
            }
            Some(ops) => {
                for op in ops {
                    model_crash_op(&mut next, op, generation);
                }
            }
        }
        next.generation = generation;
        let result = commit_objects(&mut volume, &Nfc, |w| {
            w.inject_faults(faults);
            match step {
                None => {
                    w.create_dataset(A, DatasetClass::User, 1)?;
                    w.create_dataset(B, DatasetClass::App, 2)?;
                    Ok(Vec::new())
                }
                Some(ops) => {
                    let mut ids = Vec::new();
                    for op in ops {
                        ids.extend(engine_crash_op(w, op)?);
                    }
                    Ok(ids)
                }
            }
        });
        match result {
            Ok((
                ids,
                Committed::Published {
                    generation: got, ..
                },
            )) if got == generation => {
                for id in ids {
                    if run.acked_ids.iter().any(|acked| *acked >= id) {
                        return Err(format!(
                            "ID {id:#x} is not above every acknowledged one {:x?}",
                            run.acked_ids
                        ));
                    }
                    run.acked_ids.push(id);
                }
                run.acked = Some(generation);
                run.models.insert(generation, next.clone());
                model = next;
                if step.is_none() {
                    run.setup_ops = device.log().len();
                }
            }
            Ok((_, committed)) => return Err(format!("committed {committed:?}")),
            Err(_) => {
                run.in_flight = Some(generation);
                run.models.insert(generation, next);
                return Ok(run);
            }
        }
    }
    Ok(run)
}

/// Mounts a crash image and checks it: the acknowledged or the in-flight generation, with
/// exactly its namespace, clean scrubs, and a new object whose ID is above every ID any
/// acknowledged commit returned.
fn check_crash_image(run: &CrashRun, image: &[u8], faults: ObjectFaults) -> Result<(), String> {
    let device = CRASH_DISK.device_from_image(image);
    let volume = Volume::mount(device, MountOptions::default())
        .map_err(|error| format!("mount refused: {:?}", error.error))?;
    let found = volume.mount_report().generation;
    if Some(found) != run.acked && Some(found) != run.in_flight {
        return Err(format!(
            "mounted generation {found}, acknowledged {:?}, in flight {:?}",
            run.acked, run.in_flight
        ));
    }
    let model = &run.models[&found];
    let mut fs = Fs { volume, faults };
    let datasets: Vec<u64> = model.roots.keys().copied().collect();
    let listed = engine_namespace(&mut fs, &datasets).map_err(|e| format!("{e:?}"))?;
    if listed != model.namespace() {
        return Err(format!("generation {found}: the namespace differs"));
    }
    fs.namespace_check()?;
    if datasets.is_empty() {
        fs.commit(|w| w.create_dataset(A, DatasetClass::User, 1))
            .map_err(|e| format!("{e:?}"))?;
    }
    let root = fs.root(A);
    let probe = fs
        .make(A, root, "probe", ObjectKind::File)
        .map_err(|e| format!("probe: {e:?}"))?;
    if run.acked_ids.iter().any(|acked| *acked >= probe.id) {
        return Err(format!(
            "after the crash the new ID {:#x} is not above every acknowledged one {:x?}",
            probe.id, run.acked_ids
        ));
    }
    fs.namespace_check()
}

/// Crashes the workload at every write and flush boundary after format, persisting none,
/// all and three random subsets of the pending sector patches.
fn check_crashes(faults: ObjectFaults) -> Result<(usize, usize), String> {
    let clean = crash_run(FaultConfig::default(), faults)?;
    if clean.in_flight.is_some() {
        return Err("the clean run failed".into());
    }
    let mut rng = Rng(FIRST_SEED);
    let log = clean.device.log().len();
    let mut points = 0;
    let mut cases = 0;
    for at in clean.setup_ops..=log {
        let config = FaultConfig {
            power_loss: Some(PowerLoss {
                at: OpRef::Op(at),
                completes: false,
            }),
            ..FaultConfig::default()
        };
        let run = crash_run(config, faults)?;
        points += 1;
        let pending = run.device.pending();
        let mut plans: Vec<Vec<CrashStep>> = vec![
            Vec::new(),
            (0..pending.len()).map(CrashStep::Persist).collect(),
        ];
        plans.extend(sampled_plans(pending.len(), 3, &mut rng));
        for plan in plans {
            cases += 1;
            let image = run.device.crash_image(&plan);
            check_crash_image(&run, &image, faults)
                .map_err(|e| format!("crash at operation {at}, plan {plan:?}: {e}"))?;
        }
    }
    Ok((points, cases))
}

#[test]
fn ids_after_a_crash_stay_above_every_acknowledged_one() {
    let started = std::time::Instant::now();
    let (points, cases) = check_crashes(no_faults()).unwrap();
    assert!(points > 50, "{points} crash points");
    eprintln!(
        "{points} crash points, {cases} cases in {:.2?}",
        started.elapsed()
    );
}

#[test]
fn negative_control_ids_from_data_history_repeat_an_acknowledged_id() {
    let faults = ObjectFaults {
        ids_from_data_history: true,
        ..no_faults()
    };
    let result = check_crashes(faults);
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.contains("not above every acknowledged")),
        "{result:?}"
    );
}

#[test]
fn engine_errors_map_onto_the_v2_status_codes() {
    let all = [
        (ObjectError::NotFound, 1),
        (ObjectError::Denied, 1),
        (ObjectError::Stale, 2),
        (ObjectError::Conflict, 3),
        (ObjectError::InvalidName, 4),
        (ObjectError::NoSpace, 5),
        (ObjectError::TooLarge, 6),
        (ObjectError::Corrupt, 7),
        (ObjectError::Unsupported, 8),
        (ObjectError::UnknownOutcome, 9),
        (ObjectError::NotEmpty, 10),
        (ObjectError::StaleCursor, 11),
    ];
    for (error, status) in all {
        assert_eq!(error.status(), status, "{error:?}");
    }
    assert_eq!(ObjectError::from(SlateError::NoSpace), ObjectError::NoSpace);
    assert_eq!(
        ObjectError::from(SlateError::Poisoned),
        ObjectError::UnknownOutcome
    );
    assert_eq!(
        ObjectError::from(SlateError::TransactionTooLarge),
        ObjectError::TooLarge
    );
}
