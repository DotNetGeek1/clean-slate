//! #551: a link or a rename that replaces the file with a named revision, through the storage
//! service. `docs/SLATEFS-CORE.md` section 7 and the entry of that name are the contract.
//!
//! What must hold: the file is replaced only if it has exactly that revision, whole or not at all
//! at every crash point; an identical re-send gets the recorded answer, success or refusal; and
//! whatever is refused changes nothing.

mod slatefs_testkit;

use std::cell::Cell;
use std::rc::Rc;

use clean_slate_block::fault_device::{
    sampled_plans, CrashStep, FaultConfig, FaultDevice, SplitMix64,
};
use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
use clean_slate_native_abi::storage_v2::{
    encode_v2_rename, encode_v2_replacing_rename, V2Completion, V2Header, V2Op, V2Record, V2Status,
    V2_COMPLETION_BYTES, V2_MAX_DATA_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    check_orphan_records, check_volume_namespace, commit_objects, format, AliasLookup,
    DatasetClass, MountOptions, ObjectKind, Scope, Volume,
};
use clean_slate_store::slatefs_service::{
    service_format_request, AliasScopes, Attested, CapabilityScopes, ScopeLookup, ServiceNames,
    SlateService, V2Request,
};
use slatefs_testkit::{check_scrub, Disk, UUID};

/// 8 MiB.
const DISK: Disk = Disk::new(512, 512, 2048);
/// The capability every request goes through, which is also its folder's fixed ID.
const HOME: u64 = HOME_DIRECTORY_ID;
const DOCUMENTS: u64 = DOCUMENTS_DIRECTORY_ID;
/// Past what one request or one truncate moves, and past what one commit frees of a file.
const LARGE: usize = 300 * 1024 + 77;

/// Sessions are numbered from 1; 3 only reads.
const SESSIONS: usize = 15;

type Object = (u64, u64);

/// [`AliasScopes`] until `closed` is set; then no capability reaches anything.
#[derive(Clone, Default)]
struct Gate {
    closed: Rc<Cell<bool>>,
}

impl CapabilityScopes for Gate {
    fn scope(&mut self, _: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        None
    }

    fn resolve(
        &mut self,
        attested: &Attested,
        aliases: &mut dyn FnMut(u64) -> AliasLookup,
    ) -> ScopeLookup {
        match self.closed.get() {
            true => ScopeLookup::Absent,
            false => AliasScopes.resolve(attested, aliases),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Reply {
    completion: V2Completion,
    output: Vec<u8>,
}

impl Reply {
    fn status(&self) -> V2Status {
        self.completion.status
    }

    fn generation(&self) -> u64 {
        self.completion.generation
    }

    fn record(&self) -> V2Record<'_> {
        assert_eq!(self.status(), V2Status::Ok);
        V2Record::decode(&self.output).expect("a record").0
    }

    fn object(&self) -> Object {
        (self.record().id, self.record().epoch)
    }
}

/// A request that has been sent, to be sent again.
#[derive(Clone)]
struct Sent {
    session: u64,
    header: V2Header,
    input: Vec<u8>,
}

/// The service on its disk, and each session's next number.
struct World {
    device: FaultDevice,
    service: SlateService<FaultDevice, Gate>,
    gate: Gate,
    epoch: u64,
    next: [u64; SESSIONS],
    /// The last mutation.
    last: Option<Sent>,
}

/// A disk with home, and in it the folder `Documents` with a fixed ID of its own.
fn format_disk() -> FaultDevice {
    let mut device = DISK.device(FaultConfig::default());
    format(&mut device, &service_format_request(512, DISK.pages, UUID)).unwrap();
    let mut volume = Volume::mount(device.clone(), MountOptions::default()).unwrap();
    commit_objects(&mut volume, &ServiceNames, |w| {
        let home = w.create_dataset(DatasetClass::User, 1)?;
        w.create_alias(HOME, home.dataset, home.id, home.epoch)?;
        let scope = Scope::dataset(home.dataset);
        let documents = w.create(&scope, home.id, b"Documents", ObjectKind::Folder, None)?;
        w.create_alias(DOCUMENTS, documents.dataset, documents.id, documents.epoch)
    })
    .unwrap();
    device
}

impl World {
    fn new() -> Self {
        Self::on(format_disk(), None, [1; SESSIONS])
    }

    fn on(device: FaultDevice, epoch: Option<u64>, next: [u64; SESSIONS]) -> Self {
        let gate = Gate::default();
        let mut service = SlateService::start(device.clone(), epoch, gate.clone());
        let notices = service.take_notices();
        assert!(service.is_serving(), "{notices:?}");
        Self {
            device,
            epoch: service.boot_epoch(),
            service,
            gate,
            next,
            last: None,
        }
    }

    /// The service restarts in the same boot.
    fn restart(&mut self) {
        *self = Self::on(self.device.clone(), Some(self.epoch), self.next);
    }

    fn serve(&mut self, sent: &Sent) -> Reply {
        let attested = Attested {
            holder: 40 + sent.session,
            session: sent.session,
            capability: HOME,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        let request = V2Request {
            header: sent.header,
            attested,
        };
        request.header.validate().expect("the kernel forwards it");
        let mut out = vec![0; V2_MAX_SLICE_BYTES];
        let written = self.service.serve(&request, &sent.input, &mut out);
        Reply {
            completion: V2Completion::decode(&out[..written]).unwrap(),
            output: out[V2_COMPLETION_BYTES..written].to_vec(),
        }
    }

    /// Sends a request of `session`; a mutation with its next number.
    fn send(&mut self, session: u64, mut header: V2Header, input: &[u8]) -> Reply {
        let read = matches!(header.op, V2Op::Lookup | V2Op::List | V2Op::ReadAt);
        if header.op != V2Op::ReadAt {
            header.input_len = input.len() as u64;
        }
        if !read {
            header.sequence = self.next[session as usize];
        }
        let sent = Sent {
            session,
            header,
            input: input.to_vec(),
        };
        let reply = self.serve(&sent);
        if !read {
            self.next[session as usize] += u64::from(reply.generation() != 0);
            self.last = Some(sent);
        }
        reply
    }

    fn create(&mut self, folder: Object, op: V2Op, name: &[u8]) -> Object {
        self.send(1, on(op, folder), name).object()
    }

    fn write(&mut self, session: u64, file: Object, content: &[u8]) {
        for (index, piece) in content.chunks(V2_MAX_DATA_BYTES).enumerate() {
            let header = V2Header {
                arg: (index * V2_MAX_DATA_BYTES) as u64,
                ..on(V2Op::WriteAt, file)
            };
            assert_eq!(self.send(session, header, piece).status(), V2Status::Ok);
        }
    }

    /// A file `name` in home with `content`.
    fn file(&mut self, name: &[u8], content: &[u8]) -> Object {
        let file = self.create(home(), V2Op::CreateFile, name);
        self.write(1, file, content);
        file
    }

    /// A temporary of `session` with `content`.
    fn temporary(&mut self, session: u64, content: &[u8]) -> Object {
        let made = self.send(session, on(V2Op::CreateTemporary, home()), &[]);
        let file = made.object();
        self.write(session, file, content);
        file
    }

    fn link(&mut self, session: u64, file: Object, name: &[u8], revision: u64) -> Reply {
        self.send(session, link(file, HOME, revision), name)
    }

    /// Moves `from` over `to` in home.
    fn rename(&mut self, from: &[u8], to: &[u8], revision: u64) -> Reply {
        self.send(1, rename(home(), home()), &over(from, to, revision))
    }

    fn lookup(&mut self, folder: Object, name: &[u8]) -> Option<Found> {
        let reply = self.send(3, on(V2Op::Lookup, folder), name);
        if reply.status() == V2Status::NotFound {
            return None;
        }
        let record = reply.record();
        Some(Found {
            object: (record.id, record.epoch),
            revision: record.revision,
            size: record.size,
        })
    }

    fn find(&mut self, name: &[u8]) -> Found {
        self.lookup(home(), name).expect("the name is there")
    }

    fn content(&mut self, file: &Found) -> Vec<u8> {
        let mut content = Vec::new();
        while (content.len() as u64) < file.size {
            let read = V2Header {
                arg: content.len() as u64,
                input_len: V2_MAX_DATA_BYTES as u64,
                ..on(V2Op::ReadAt, file.object)
            };
            let reply = self.send(3, read, &[]);
            assert_eq!(reply.status(), V2Status::Ok);
            content.extend(reply.output);
        }
        content
    }

    /// The file `name` in home is `object` with `content`; its record.
    fn holds(&mut self, name: &[u8], object: Object, content: &[u8]) -> Found {
        let found = self.find(name);
        assert_eq!(found.object, object);
        assert!(self.content(&found) == content, "other bytes");
        found
    }

    /// Everything about home that a request which changes nothing leaves as it was.
    fn tree(&mut self) -> Vec<u8> {
        let list = V2Header {
            arg: 64,
            ..on(V2Op::List, home())
        };
        self.send(3, list, &[]).output
    }

    fn generation(&self) -> u64 {
        self.service.coordinator().unwrap().volume().generation()
    }

    /// Lets the service clean up, and checks the whole volume: no page leaked or claimed twice, no
    /// orphan record but those of `temporaries`.
    fn check(mut self, temporaries: usize) {
        let mut steps = 0;
        while self.service.idle() {
            steps += 1;
            assert!(steps < 1_000, "housekeeping does not settle");
        }
        let mut volume =
            Volume::mount(self.service.into_device().unwrap(), MountOptions::default()).unwrap();
        check_scrub(&mut volume).unwrap();
        let findings = check_volume_namespace(&mut volume).unwrap().findings;
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(
            check_orphan_records(&mut volume).unwrap().len(),
            temporaries
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Found {
    object: Object,
    revision: u64,
    size: u64,
}

const fn home() -> Object {
    (HOME, 0)
}

fn on(op: V2Op, object: Object) -> V2Header {
    V2Header {
        object_id: object.0,
        epoch: object.1,
        ..V2Header::new(op)
    }
}

fn link(file: Object, folder: u64, revision: u64) -> V2Header {
    V2Header {
        arg: folder,
        expected_revision: revision,
        ..on(V2Op::Link, file)
    }
}

fn rename(from: Object, to: Object) -> V2Header {
    V2Header {
        arg: to.0,
        destination_epoch: to.1,
        ..on(V2Op::Rename, from)
    }
}

/// A replacing rename's input.
fn over(from: &[u8], to: &[u8], revision: u64) -> Vec<u8> {
    let mut input = vec![0; 600];
    let len = encode_v2_replacing_rename(from, to, revision, &mut input).unwrap();
    input.truncate(len);
    input
}

/// Bytes that differ by `seed` in every page.
fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| (at / 4096) as u8 ^ (at % 251) as u8 ^ seed)
        .collect()
}

/// The two ways to replace a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Link,
    Rename,
}

const WAYS: [Way; 2] = [Way::Link, Way::Rename];

impl Way {
    /// Makes the file that is to take a name.
    fn source(self, world: &mut World, content: &[u8]) -> Object {
        match self {
            Self::Link => world.temporary(1, content),
            Self::Rename => world.file(b"new", content),
        }
    }

    /// Puts it at `name` in home over the file with `revision`.
    fn replace(self, world: &mut World, source: Object, name: &[u8], revision: u64) -> Reply {
        match self {
            Self::Link => world.link(1, source, name, revision),
            Self::Rename => world.rename(b"new", name, revision),
        }
    }

    /// The temporaries a source that was not used leaves.
    fn left(self) -> usize {
        usize::from(self == Self::Link)
    }
}

// --- What is replaced -----------------------------------------------------------------------

/// Only the file's own revision lets it be replaced. Then the name has the source, the old
/// incarnation is gone, and the revision the answer gives is the one the next replace needs.
#[test]
fn a_file_is_replaced_only_at_its_revision_and_the_new_revision_works_for_the_next() {
    for way in WAYS {
        let mut world = World::new();
        let old = world.file(b"doc", b"old");
        let before = world.find(b"doc");
        let source = way.source(&mut world, b"new text");
        // A write gives the file another revision, so the one seen before it is refused.
        world.write(2, old, b"OLD");
        let now = world.find(b"doc");
        assert!(now.revision > before.revision);
        for wrong in [0, 1, before.revision, now.revision + 1, u64::MAX - 1] {
            let tree = world.tree();
            let refused = way.replace(&mut world, source, b"doc", wrong);
            assert_eq!(refused.status(), V2Status::Conflict, "{way:?} {wrong}");
            assert_ne!(refused.generation(), 0, "the refusal is recorded");
            assert_eq!(world.tree(), tree);
            world.holds(b"doc", old, b"OLD");
        }
        let replaced = way.replace(&mut world, source, b"doc", now.revision);
        assert_eq!(replaced.object(), source, "{way:?}");
        assert_eq!(replaced.record().name, b"doc");
        let found = world.holds(b"doc", source, b"new text");
        assert_eq!(world.lookup(home(), b"new"), None);
        assert_eq!(replaced.record().revision, found.revision);
        assert_eq!(found.revision, replaced.generation());
        let read = V2Header {
            input_len: 1,
            ..on(V2Op::ReadAt, old)
        };
        assert_eq!(world.send(3, read, &[]).status(), V2Status::Stale);

        let third = way.source(&mut world, b"third");
        let again = way.replace(&mut world, third, b"doc", now.revision);
        assert_eq!(again.status(), V2Status::Conflict);
        let again = way.replace(&mut world, third, b"doc", replaced.record().revision);
        assert_eq!(again.object(), third);
        world.holds(b"doc", third, b"third");
        world.check(0);
    }
}

/// Files too large for one request or for one commit to free: the new one is whole, and the old
/// ones' pages come back, or the disk of 8 MiB could not take 40 of them.
#[test]
fn replacing_large_files_frees_the_old_ones_pages() {
    for way in WAYS {
        let mut world = World::new();
        world.file(b"doc", &bytes(0, LARGE));
        for round in 1..=40u8 {
            let content = bytes(round, LARGE);
            let source = way.source(&mut world, &content);
            let revision = world.find(b"doc").revision;
            let replaced = way.replace(&mut world, source, b"doc", revision);
            assert_eq!(replaced.object(), source, "{way:?} {round}");
            while world.service.idle() {}
            if round % 13 == 1 {
                world.holds(b"doc", source, &content);
            }
        }
        world.check(0);
    }
}

/// A name that is free, a folder whatever its revision, and a folder with a fixed ID are never
/// replaced, not even by itself; and a folder replaces no file, the one with a fixed ID included.
#[test]
fn a_missing_target_and_every_folder_are_refused_and_recorded() {
    for way in WAYS {
        let mut world = World::new();
        world.create(home(), V2Op::CreateFolder, b"folder");
        let source = way.source(&mut world, b"new text");
        let kept = world.find(b"folder");
        let fixed = world.find(b"Documents");
        for (name, revision) in [
            (&b"absent"[..], 0),
            (b"absent", kept.revision),
            (b"folder", kept.revision),
            (b"Documents", fixed.revision),
        ] {
            let tree = world.tree();
            let refused = way.replace(&mut world, source, name, revision);
            assert_eq!(refused.status(), V2Status::Conflict, "{way:?} {name:?}");
            assert_ne!(refused.generation(), 0);
            assert_eq!(world.tree(), tree);
        }
        world.check(way.left());
    }
    let mut world = World::new();
    let old = world.file(b"doc", b"old");
    world.create(home(), V2Op::CreateFolder, b"folder");
    let revision = world.find(b"doc").revision;
    for folder in [&b"folder"[..], b"Documents"] {
        let refused = world.rename(folder, b"doc", revision);
        assert_eq!(refused.status(), V2Status::Conflict);
        assert!(world.lookup(home(), folder).is_some());
        world.holds(b"doc", old, b"old");
        let found = world.find(folder);
        let tree = world.tree();
        let onto_itself = world.rename(folder, folder, found.revision);
        assert_eq!(onto_itself.status(), V2Status::Conflict, "{folder:?}");
        assert_ne!(onto_itself.generation(), 0);
        assert_eq!(world.tree(), tree);
    }
    world.check(0);
}

/// A source in home replaces a file in another folder: the revision is that of the file there, not
/// of the one with the same name in home, which stays as it is.
#[test]
fn a_file_in_another_folder_is_replaced_at_its_own_revision() {
    for way in WAYS {
        let mut world = World::new();
        let here = world.file(b"doc", b"in home");
        let documents = world.find(b"Documents").object;
        let there = world.create(documents, V2Op::CreateFile, b"doc");
        world.write(1, there, b"in Documents");
        let source = way.source(&mut world, b"new text");
        let kept = world.find(b"doc");
        let old = world.lookup(documents, b"doc").unwrap();
        assert_eq!(old.object, there);
        assert_ne!(kept.revision, old.revision);
        for (revision, wanted) in [
            (kept.revision, V2Status::Conflict),
            (old.revision, V2Status::Ok),
        ] {
            let reply = match way {
                Way::Link => world.send(1, link(source, documents.0, revision), b"doc"),
                Way::Rename => {
                    let header = rename(home(), documents);
                    world.send(1, header, &over(b"new", b"doc", revision))
                }
            };
            assert_eq!(reply.status(), wanted, "{way:?}");
            assert_ne!(reply.generation(), 0);
            let found = world.lookup(documents, b"doc").unwrap();
            if wanted == V2Status::Ok {
                assert_eq!(found.object, source);
                assert!(world.content(&found) == b"new text");
            } else {
                assert_eq!(found, old);
                assert!(world.content(&found) == b"in Documents");
            }
            assert_eq!(world.holds(b"doc", here, b"in home"), kept);
        }
        assert_eq!(world.lookup(home(), b"new"), None);
        world.check(0);
    }
}

/// A folder that is none, or is not there, as the place a file goes to: the answers of a plain
/// link and rename.
#[test]
fn a_destination_that_is_no_folder_is_refused_as_without_a_revision() {
    let mut world = World::new();
    let file = world.file(b"doc", b"old");
    world.file(b"new", b"new text");
    let temporary = world.temporary(1, b"new text");
    let nowhere = (file.0 + 1_000, file.1 + 1_000);
    for place in [file, nowhere] {
        let plain = {
            let mut input = vec![0; 64];
            let len = encode_v2_rename(b"new", b"doc", &mut input).unwrap();
            world.send(1, rename(home(), place), &input[..len]).status()
        };
        let replacing = world.send(1, rename(home(), place), &over(b"new", b"doc", 1));
        assert_eq!(replacing.status(), plain);
        let plain = world.send(1, link(temporary, place.0, u64::MAX), b"doc");
        let replacing = world.send(1, link(temporary, place.0, 1), b"doc");
        assert_eq!(replacing.status(), plain.status());
        assert_ne!(plain.status(), V2Status::Ok);
    }
    world.holds(b"doc", file, b"old");
    world.check(1);
}

/// The header's revision is still the source folder's, and both have to hold.
#[test]
fn a_rename_checks_the_source_folders_revision_and_the_replaced_files() {
    let mut world = World::new();
    let old = world.file(b"doc", b"old");
    let new = world.file(b"new", b"new text");
    let file = world.find(b"doc").revision;
    // A folder's revision is that of the last change of its children.
    world.create(home(), V2Op::CreateFolder, b"sub");
    let root = world.generation();
    for (folder, target, wanted) in [
        (root - 1, file, V2Status::Conflict),
        (root, file - 1, V2Status::Conflict),
        (root, file, V2Status::Ok),
    ] {
        let header = V2Header {
            expected_revision: folder,
            ..rename(home(), home())
        };
        let reply = world.send(1, header, &over(b"new", b"doc", target));
        assert_eq!(reply.status(), wanted, "{folder} {target}");
        match wanted {
            V2Status::Ok => world.holds(b"doc", new, b"new text"),
            _ => world.holds(b"doc", old, b"old"),
        };
    }
    world.check(0);
}

/// A file moved onto itself stays as it is, by the folder's fixed ID and by its real one, and
/// keeps its revision. Another revision is refused here too.
#[test]
fn a_file_moved_onto_itself_changes_nothing() {
    let mut world = World::new();
    let sub = world.lookup(home(), b"Documents").unwrap().object;
    let file = world.create(sub, V2Op::CreateFile, b"doc");
    world.write(1, file, b"text");
    let before = world.lookup(sub, b"doc").unwrap();
    // What home's fixed ID means.
    let root = {
        let coordinator = world.service.coordinator_mut().unwrap();
        match coordinator.resolve_alias(HOME).unwrap() {
            AliasLookup::Found(alias) => (alias.object, alias.epoch),
            other => panic!("{other:?}"),
        }
    };
    let top = world.file(b"top", b"top text");
    let found = world.find(b"top");
    for from in [home(), root, (HOME, root.1)] {
        for to in [home(), root] {
            let header = rename(from, to);
            let moved = world.send(1, header, &over(b"top", b"top", found.revision));
            assert_eq!(moved.object(), top);
            assert_eq!(moved.record().revision, found.revision);
            assert_eq!(world.holds(b"top", top, b"top text"), found);
            let wrong = world.send(1, header, &over(b"top", b"top", found.revision - 1));
            assert_eq!(wrong.status(), V2Status::Conflict);
        }
    }
    let moved = world.send(1, rename(sub, sub), &over(b"doc", b"doc", before.revision));
    assert_eq!(moved.object(), file);
    assert_eq!(world.lookup(sub, b"doc").unwrap(), before);
    world.check(0);
}

/// Another program renamed the source just before: the move finds nothing, and the file it would
/// have replaced is as it was.
#[test]
fn a_source_renamed_just_before_the_move_is_not_found() {
    let mut world = World::new();
    let old = world.file(b"doc", b"old");
    world.file(b"new", b"new text");
    let revision = world.find(b"doc").revision;
    let mut input = vec![0; 64];
    let len = encode_v2_rename(b"new", b"elsewhere", &mut input).unwrap();
    let other = world.send(2, rename(home(), home()), &input[..len]);
    assert_eq!(other.status(), V2Status::Ok);
    let refused = world.rename(b"new", b"doc", revision);
    assert_eq!(refused.status(), V2Status::NotFound);
    assert_ne!(refused.generation(), 0);
    world.holds(b"doc", old, b"old");
    world.check(0);
}

// --- What may replace -------------------------------------------------------------------------

/// A link of anything but the session's own temporary is `Unsupported`, with nothing recorded and
/// the same answer for a named file, another session's temporary, a folder and nothing at all.
#[test]
fn only_the_sessions_own_temporary_replaces_by_a_link() {
    let mut world = World::new();
    let old = world.file(b"doc", b"old");
    let named = world.file(b"named", b"named");
    let foreign = world.temporary(2, b"foreign");
    let folder = world.find(b"Documents").object;
    let revision = world.find(b"doc").revision;
    let (generation, next) = (world.generation(), world.next);
    for source in [named, foreign, folder, old, (named.0 + 1_000, 7)] {
        let refused = world.link(1, source, b"doc", revision);
        assert_eq!(refused.status(), V2Status::Unsupported, "{source:?}");
        assert_eq!((refused.generation(), &refused.output[..]), (0, &[][..]));
    }
    assert_eq!((world.generation(), world.next), (generation, next));
    world.holds(b"doc", old, b"old");
    world.holds(b"named", named, b"named");
    // The other session still has its temporary, and once it has a name it is one no more.
    let linked = world.link(2, foreign, b"doc", revision);
    assert_eq!(linked.object(), foreign);
    let again = world.link(2, foreign, b"doc", linked.record().revision);
    assert_eq!(again.status(), V2Status::Unsupported);
    world.holds(b"doc", foreign, b"foreign");
    world.check(0);
}

/// A rename's input of any other length than the two forms', or with "no check" for a revision,
/// is malformed: nothing ran and nothing was recorded.
#[test]
fn a_rename_input_of_any_other_length_is_invalid() {
    let mut world = World::new();
    let old = world.file(b"doc", b"old");
    world.file(b"new", b"new text");
    let revision = world.find(b"doc").revision;
    let good = over(b"new", b"doc", revision);
    let plain = good.len() - 8;
    let generation = world.generation();
    let mut inputs: Vec<Vec<u8>> = (plain + 1..plain + 32)
        .filter(|len| *len != good.len())
        .map(|len| {
            let mut input = good.clone();
            input.resize(len, 0);
            input
        })
        .collect();
    inputs.push([&good[..plain], &[0xFF; 8]].concat());
    for input in inputs {
        let refused = world.send(1, rename(home(), home()), &input);
        assert_eq!(refused.status(), V2Status::Invalid, "{} bytes", input.len());
        assert_eq!(refused.generation(), 0);
    }
    assert_eq!(world.generation(), generation);
    world.holds(b"doc", old, b"old");
    assert_eq!(
        world.rename(b"new", b"doc", revision).status(),
        V2Status::Ok
    );
}

// --- Answers that get lost ----------------------------------------------------------------------

/// The identical request again gets the recorded answer, whole, with nothing run: after a success
/// and after a refusal, from the same instance, from the next one, and when the capability reaches
/// nothing any more (#761).
#[test]
fn an_identical_resend_gets_the_recorded_answer_across_a_restart() {
    for way in WAYS {
        for right in [true, false] {
            let mut world = World::new();
            let old = world.file(b"doc", b"old");
            let source = way.source(&mut world, b"new text");
            let revision = world.find(b"doc").revision + u64::from(!right);
            let first = way.replace(&mut world, source, b"doc", revision);
            let wanted = match right {
                true => V2Status::Ok,
                false => V2Status::Conflict,
            };
            assert_eq!(first.status(), wanted);
            let sent = world.last.clone().unwrap();
            let generation = world.generation();
            assert_eq!(world.serve(&sent), first, "{way:?}");
            world.restart();
            assert_eq!(world.serve(&sent), first, "{way:?} after a restart");
            // Another session changes the file; the record still answers.
            let found = world.find(b"doc");
            world.write(2, found.object, b"!");
            assert_eq!(world.serve(&sent), first, "{way:?} after a change");
            world.restart();
            world.gate.closed.set(true);
            assert_eq!(world.serve(&sent), first, "{way:?} without its capability");
            world.gate.closed.set(false);
            assert_eq!(world.generation(), generation + 1, "only the other write");
            // The same number with another revision is another request.
            let mut other = sent;
            match way {
                Way::Link => other.header.expected_revision += 1,
                Way::Rename => other.input = over(b"new", b"doc", revision + 1),
            }
            assert_eq!(world.serve(&other).status(), V2Status::SequenceUsed);
            let object = if right { source } else { old };
            assert_eq!(world.find(b"doc").object, object);
            world.check(usize::from(!right) * way.left());
        }
    }
}

// --- Crashes ----------------------------------------------------------------------------------

/// Power cut at every write and flush of a replace, small and large, with none, all or some of
/// what was pending kept. The name then has the whole old file or the whole new one, and the
/// source is where that says; and the identical request, sent to the restarted service, ends with
/// the new one, from the record or by running once.
#[test]
fn every_crash_point_leaves_the_whole_old_or_the_whole_new_file() {
    let mut rng = SplitMix64(0x551);
    for way in WAYS {
        for len in [5_000, LARGE] {
            let (old, new) = (bytes(1, len), bytes(2, len + 1));
            let mut world = World::new();
            let target = world.file(b"doc", &old);
            let source = way.source(&mut world, &new);
            let revision = world.find(b"doc").revision;
            let (epoch, next) = (world.epoch, world.next);
            let image = world.service.into_device().unwrap().durable_image();

            let mut world = World::on(DISK.device_from_image(&image), Some(epoch), next);
            let start = world.device.log().len();
            let whole = way.replace(&mut world, source, b"doc", revision);
            assert_eq!(whole.status(), V2Status::Ok);
            let end = world.device.log().len();
            // `Ok` says that it is durable: what the device had flushed by then holds all of it.
            let sent = world.last.clone().unwrap();
            let durable = DISK.device_from_image(&world.device.durable_image());
            let mut world = World::on(durable, Some(epoch), next);
            world.holds(b"doc", source, &new);
            let before = world.generation();
            assert_eq!(world.serve(&sent), whole, "{way:?}, {len} bytes");
            assert_eq!(world.generation(), before);
            world.check(0);
            let (mut kept, mut replaced) = (0, 0);
            for at in start..end {
                let config = FaultConfig::power_loss_at_op(at);
                let device = DISK.device_from_image_with(&image, config);
                let mut world = World::on(device.clone(), Some(epoch), next);
                let answer = way.replace(&mut world, source, b"doc", revision);
                assert_eq!(answer.status(), V2Status::UnknownOutcome, "op {at}");
                let pending = device.pending().len();
                let mut plans: Vec<Vec<CrashStep>> =
                    vec![Vec::new(), (0..pending).map(CrashStep::Persist).collect()];
                plans.extend(sampled_plans(pending, 2, &mut rng));
                for plan in plans {
                    let device = DISK.device_from_image(&device.crash_image(&plan));
                    let mut world = World::on(device, Some(epoch), next);
                    let moved = world.find(b"doc").object == source;
                    if moved {
                        world.holds(b"doc", source, &new);
                        assert_eq!(world.lookup(home(), b"new"), None);
                        replaced += 1;
                    } else {
                        world.holds(b"doc", target, &old);
                        let waiting = world.lookup(home(), b"new").map(|found| found.object);
                        assert_eq!(waiting, (way == Way::Rename).then_some(source));
                        kept += 1;
                    }
                    let before = world.generation();
                    let again = way.replace(&mut world, source, b"doc", revision);
                    assert_eq!(again.object(), source, "op {at}");
                    assert_eq!(world.generation(), before + u64::from(!moved));
                    world.holds(b"doc", source, &new);
                    world.check(0);
                }
            }
            eprintln!(
                "{way:?}, {len} bytes: {} crash points; old {kept}, new {replaced}",
                end - start
            );
            assert!(kept > 0 && replaced > 0);
        }
    }
}

// --- A full disk -------------------------------------------------------------------------------

/// A full disk takes a replace that needs no more room than the old file gives back, though it
/// refuses every other write. One that needs more, for one more page of the tree, is refused: then
/// both files are as they were, and the same one works once there is room.
#[test]
fn a_full_disk_refuses_the_replace_that_has_no_room_and_keeps_both_files() {
    // So long that the record of the file that takes it splits a page of the tree now and then.
    let doc = [b'd'; 255];
    for way in WAYS {
        let mut world = World::new();
        let mut old = world.file(&doc, b"");
        // Empty, so that none gives a page back.
        let sources: Vec<_> = (0..160u64)
            .map(|number| match way {
                Way::Link => (4 + number / 16, world.temporary(4 + number / 16, b"")),
                Way::Rename => (1, world.file(format!("new-{number}").as_bytes(), b"")),
            })
            .collect();
        let filler = world
            .send(2, on(V2Op::CreateFile, home()), b"filler")
            .object();
        let mut offset = 0;
        // Writes more until not one page is accepted.
        let mut fill = |world: &mut World| {
            for piece in [V2_MAX_DATA_BYTES, 4096] {
                loop {
                    let write = V2Header {
                        arg: offset,
                        ..on(V2Op::WriteAt, filler)
                    };
                    match world.send(2, write, &vec![7; piece]).status() {
                        V2Status::Ok => offset += piece as u64,
                        V2Status::NoSpace => break,
                        other => panic!("{other:?}"),
                    }
                }
            }
        };
        let replace = |world: &mut World, number: usize| {
            let revision = world.find(&doc).revision;
            let (session, source) = sources[number];
            match way {
                Way::Link => world.link(session, source, &doc, revision),
                Way::Rename => world.rename(format!("new-{number}").as_bytes(), &doc, revision),
            }
        };
        let mut number = 0;
        loop {
            fill(&mut world);
            let tree = world.tree();
            let reply = replace(&mut world, number);
            if reply.status() == V2Status::NoSpace {
                assert_eq!(world.tree(), tree);
                break;
            }
            old = sources[number].1;
            assert_eq!(reply.object(), old);
            number += 1;
        }
        eprintln!("{way:?}: {number} replaced on the full disk before one was refused");
        assert!(number > 0);
        world.holds(&doc, old, b"");
        let cut = V2Header {
            arg: offset - V2_MAX_DATA_BYTES as u64,
            ..on(V2Op::Truncate, filler)
        };
        assert_eq!(world.send(2, cut, &[]).status(), V2Status::Ok);
        while world.service.idle() {}
        let replaced = replace(&mut world, number);
        assert_eq!(replaced.object(), sources[number].1, "{way:?}");
        world.holds(&doc, sources[number].1, b"");
        let waiting = sources.len() - number - 1;
        world.check(if way == Way::Link { waiting } else { 0 });
    }
}
