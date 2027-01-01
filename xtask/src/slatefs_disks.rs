//! The host's disks for the SlateFS storage service's guest runs (#550, piece P8):
//! `test-slatefs-service` and the memory gate. Every disk is built in memory from constants, so a
//! build gives the same bytes each time and a lane can hash one before a boot and after it.
//!
//! The damaged disks are cut out of sound ones that a boot has used, or say in one feature bit
//! what the service does not serve; the tests ask the service's own code what each really is.

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::directory::{
    DOCUMENTS_DIRECTORY_ID, DOCUMENTS_FOLDER_NAME, HOME_DIRECTORY_ID,
};
use clean_slate_service_fixtures::slatefs_lane::{
    slate_numbered, SLATE_FILLER_FILE as FILLER_NAME, SLATE_REQUEST_BYTES,
    SLATE_SPARE_FILES as SPARE_FILES, SLATE_SPARE_PREFIX,
};
use clean_slate_store::slatefs::{
    alias_forward_key, check_orphan_records, check_outcome_records, check_volume_namespace,
    commit_objects, format as format_volume, read_objects, selector_page, session_end_space,
    DatasetClass, MountOptions, ObjectError, ObjectInfo, ObjectKind, ObjectReader, ObjectWriter,
    Scope, Selector, SlateError, Volume, GENESIS_RESERVED_PAGES, INCOMPAT_ENCRYPTED_EXTENTS,
    MAX_IO_BYTES, MAX_LIST_ENTRIES, MAX_SESSIONS, PAGE_SIZE, SELECTOR_COPIES, SELECTOR_SLOTS,
};
use clean_slate_store::slatefs_probe_disk::{
    format_probe_disk, load_probe_disk, LoadedDisk, ProbeDisk, ProbeDiskError, ProbeLoad,
};
use clean_slate_store::slatefs_service::{service_format_request, service_options, ServiceNames};

use crate::m10_spawn::NamedFile;
use crate::m8_fixture::sha256;

/// The data disk of every QEMU lane.
pub(crate) const DISK_BYTES: usize = 64 * 1024 * 1024;
const SECTOR_BYTES: usize = 512;
const VOLUME_UUID: [u8; 16] = *b"slatefs-lanes-p8";

/// What a boot before the lane's left on the disks that must be used ones: the files and records of
/// a whole boot's sessions, and some files made on the host.
const USED: ProbeLoad = ProbeLoad {
    probe_files: 100,
    other_files: 0,
    group_files: false,
    earlier_boots: 1,
};

/// What [`LaneDisk::OtherData`] holds after two zero sectors.
const OTHER_DATA: &[u8] = b"Another system's data, which the storage service must not erase.\n";

/// What one write puts into the files of [`LaneDisk::NearlyFull`]; a spare file is one piece.
static PIECE: [u8; MAX_IO_BYTES] = [0x46; MAX_IO_BYTES];
const _: () = assert!(MAX_IO_BYTES == SLATE_REQUEST_BYTES);
/// The pieces of the filler in one commit, until the disk is nearly full.
const PIECES_PER_COMMIT: usize = 4;

/// The disks of `test-slatefs-service`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaneDisk {
    /// Q1, Q2, Q4, Q4b, Q5, Q10, Q11 and Q13: `format_probe_disk`, which no boot has started on.
    /// Q8c starts from it too; its block hook damages what the service reads, not this image.
    Clean,
    /// Q8a: a used volume whose four selector copies are zero.
    SelectorsZeroed,
    /// Q8a: a used volume whose first 28 KiB, all that format writes, are zero.
    StartZeroed,
    /// Q8a: no volume, but data behind the two sectors the v4 engine looks at.
    OtherData,
    /// Q8b, and Q12 under the ordinary system image: a used volume that says its extents are
    /// encrypted.
    Encrypted,
    /// Q8b: a used volume without both copies of its newest selector.
    NewestSelectorLost,
    /// Q6: [`LaneDisk::Clean`] with [`SPARE_FILES`] files and a filler in the probe's folder, just
    /// below the space the service keeps for session ends.
    NearlyFull,
}

/// A disk's bytes and the IDs of what was put on it, before any damage.
pub(crate) struct ProbeImage {
    pub bytes: Vec<u8>,
    #[cfg_attr(not(test), expect(dead_code, reason = "read by the tests only"))]
    pub made: ProbeDisk,
}

/// The memory gate's disk.
pub(crate) struct MemoryImage {
    pub bytes: Vec<u8>,
    #[cfg_attr(not(test), expect(dead_code, reason = "read by the tests only"))]
    pub loaded: LoadedDisk,
    /// The names in the probe's folder: the loaded files and one of each session of the earlier
    /// boots. A full listing of the folder returns this many.
    pub names: u64,
}

impl LaneDisk {
    #[cfg(test)]
    const ALL: [Self; 6] = [
        Self::Clean,
        Self::SelectorsZeroed,
        Self::StartZeroed,
        Self::OtherData,
        Self::Encrypted,
        Self::NewestSelectorLost,
    ];

    /// The disk's image, [`DISK_BYTES`] long.
    pub(crate) fn image(self) -> Result<Vec<u8>, String> {
        match self {
            Self::Clean => return Ok(clean()?.bytes),
            Self::OtherData => return Ok(other_data()),
            Self::NearlyFull => return nearly_full(),
            _ => {}
        }
        let mut bytes = loaded(&USED)?.bytes;
        match self {
            Self::SelectorsZeroed => {
                for slot in 0..SELECTOR_SLOTS as u8 {
                    lose_selectors(&mut bytes, slot)?;
                }
            }
            Self::StartZeroed => bytes[..GENESIS_RESERVED_PAGES as usize * PAGE_SIZE].fill(0),
            Self::NewestSelectorLost => {
                let newest = newest_selector(&bytes)?;
                lose_selectors(&mut bytes, newest.slot())?;
            }
            _ => mark_encrypted(&mut bytes)?,
        }
        Ok(bytes)
    }
}

/// [`LaneDisk::Clean`] with the IDs of what is on it.
pub(crate) fn clean() -> Result<ProbeImage, String> {
    let (disk, made) = format()?;
    Ok(ProbeImage {
        bytes: disk.bytes,
        made,
    })
}

/// What the three memory-gate runs start from: [`ProbeLoad::MEMORY`].
pub(crate) fn memory() -> Result<MemoryImage, String> {
    loaded(&ProbeLoad::MEMORY)
}

fn loaded(load: &ProbeLoad) -> Result<MemoryImage, String> {
    let (disk, made) = format()?;
    let (disk, loaded) = load_probe_disk(disk, &made, load).map_err(not_made)?;
    Ok(MemoryImage {
        bytes: disk.bytes,
        loaded,
        names: (load.probe_files + load.earlier_boots * MAX_SESSIONS) as u64,
    })
}

fn format() -> Result<(Ram, ProbeDisk), String> {
    let blank = Ram::new(vec![0; DISK_BYTES], false)?;
    let pages = (DISK_BYTES / PAGE_SIZE) as u64;
    format_probe_disk(blank, SECTOR_BYTES as u32, pages, VOLUME_UUID).map_err(not_made)
}

fn not_made(error: ProbeDiskError) -> String {
    format!("the probe disk was not made: {error:?}")
}

fn other_data() -> Vec<u8> {
    let mut bytes = vec![0; DISK_BYTES];
    let data = OTHER_DATA.iter().cycle();
    for (byte, data) in bytes[2 * SECTOR_BYTES..4 * PAGE_SIZE].iter_mut().zip(data) {
        *byte = *data;
    }
    bytes
}

/// The name of spare file `index` of [`LaneDisk::NearlyFull`], from 1.
fn spare_name(index: usize) -> String {
    let mut out = [0; 16];
    let name = slate_numbered(SLATE_SPARE_PREFIX, index as u64, &mut out);
    String::from_utf8_lossy(name).into_owned()
}

/// Makes [`LaneDisk::NearlyFull`]. Commits without the coordinator keep no reserve, so the filler
/// can go below it.
fn nearly_full() -> Result<Vec<u8>, String> {
    let objects = |error: ObjectError| format!("the disk was not filled: {error:?}");
    let (disk, made) = format()?;
    let mut volume = Volume::mount(disk, MountOptions::default())
        .map_err(|refused| format!("the volume does not mount: {:?}", refused.error))?;
    let folder = made.probe;
    let scope = Scope::folder(folder.dataset, folder.object, folder.epoch);
    for index in 1..=SPARE_FILES {
        let name = spare_name(index);
        commit_objects(&mut volume, &ServiceNames, |writer| {
            let name = name.as_bytes();
            let file = writer.create(&scope, folder.object, name, ObjectKind::File, None)?;
            writer.write_at(&scope, file.id, file.epoch, 0, &PIECE, None)
        })
        .map_err(objects)?;
    }
    let (filler, _) = commit_objects(&mut volume, &ServiceNames, |writer| {
        writer.create(&scope, folder.object, FILLER_NAME, ObjectKind::File, None)
    })
    .map_err(objects)?;
    let many = (2 * PIECES_PER_COMMIT * MAX_IO_BYTES / PAGE_SIZE) as u64;
    let mut offset = 0;
    loop {
        let space = session_end_space(volume.allocator(), service_options().max_temporaries);
        if !space.is_met() {
            return Ok(volume.into_device().bytes);
        }
        // One at a time near the end, to stop just below the line.
        let pieces = if space.available >= space.required + many {
            PIECES_PER_COMMIT
        } else {
            1
        };
        commit_objects(&mut volume, &ServiceNames, |writer| {
            for piece in 0..pieces {
                let at = offset + (piece * MAX_IO_BYTES) as u64;
                writer.write_at(&scope, filler.id, filler.epoch, at, &PIECE, None)?;
            }
            Ok(())
        })
        .map_err(objects)?;
        offset += (pieces * MAX_IO_BYTES) as u64;
    }
}

/// Q14: the file in home, the one in Documents, and home's other folder, which is empty.
pub(crate) const HOME_FILE: (&str, &str) = ("letter.txt", "A letter in home.\nIts second line.\n");
pub(crate) const DOCUMENT: (&str, &str) = ("plans.txt", "A document in Documents.\n");
pub(crate) const HOME_FOLDER: &str = "Receipts";

/// A disk for the programs of the ordinary system image (Q14).
pub(crate) struct ProgramsDisk {
    pub bytes: Vec<u8>,
    /// The roots of its two datasets, for [`contents`]: home and the apps folder.
    pub roots: [u64; 2],
}

/// Makes a volume with the folders of a v4 disk: home with [`HOME_FILE`], [`HOME_FOLDER`] and
/// Documents, which is home's child and has a fixed ID of its own, and in a dataset of its own the
/// apps folder with `app_files`. Without `apps_alias` the apps folder's fixed ID names nothing.
pub(crate) fn programs_disk(
    app_files: &[NamedFile],
    apps_alias: bool,
) -> Result<ProgramsDisk, String> {
    let mut blank = Ram::new(vec![0; DISK_BYTES], false)?;
    let pages = (DISK_BYTES / PAGE_SIZE) as u64;
    let request = service_format_request(SECTOR_BYTES as u32, pages, VOLUME_UUID);
    format_volume(&mut blank, &request).map_err(engine)?;
    let mut volume = Volume::mount(blank, MountOptions::default())
        .map_err(|refused| format!("the volume does not mount: {:?}", refused.error))?;
    let (roots, _) = commit_objects(&mut volume, &ServiceNames, |writer| {
        let home = writer.create_dataset(DatasetClass::User, 0)?;
        writer.create_alias(HOME_DIRECTORY_ID, home.dataset, home.id, home.epoch)?;
        put_file(
            writer,
            &home,
            HOME_FILE.0.as_bytes(),
            HOME_FILE.1.as_bytes(),
        )?;
        let scope = Scope::dataset(home.dataset);
        let folder = HOME_FOLDER.as_bytes();
        writer.create(&scope, home.id, folder, ObjectKind::Folder, None)?;
        let folder = DOCUMENTS_FOLDER_NAME;
        let docs = writer.create(&scope, home.id, folder, ObjectKind::Folder, None)?;
        writer.create_alias(DOCUMENTS_DIRECTORY_ID, docs.dataset, docs.id, docs.epoch)?;
        put_file(writer, &docs, DOCUMENT.0.as_bytes(), DOCUMENT.1.as_bytes())?;
        let apps = writer.create_dataset(DatasetClass::System, 0)?;
        if apps_alias {
            writer.create_alias(APPS_DIRECTORY_ID, apps.dataset, apps.id, apps.epoch)?;
        }
        for (name, bytes) in app_files {
            put_file(writer, &apps, name, bytes)?;
        }
        Ok([home.id, apps.id])
    })
    .map_err(|error| format!("the disk was not filled: {error:?}"))?;
    Ok(ProgramsDisk {
        bytes: volume.into_device().bytes,
        roots,
    })
}

fn put_file(
    writer: &mut ObjectWriter<'_>,
    folder: &ObjectInfo,
    name: &[u8],
    bytes: &[u8],
) -> Result<(), ObjectError> {
    let scope = Scope::dataset(folder.dataset);
    let file = writer.create(&scope, folder.id, name, ObjectKind::File, None)?;
    for (at, piece) in (0..).step_by(MAX_IO_BYTES).zip(bytes.chunks(MAX_IO_BYTES)) {
        writer.write_at(&scope, file.id, file.epoch, at, piece, None)?;
    }
    Ok(())
}

/// A file's or folder's path below its dataset's root, and a file's bytes.
pub(crate) type Entry = (String, Option<Vec<u8>>);

/// Every file and folder below the dataset roots `roots`.
pub(crate) fn contents(bytes: Vec<u8>, roots: &[u64]) -> Result<Vec<Entry>, String> {
    let options = MountOptions { read_only: true };
    let mut volume = Volume::mount(Ram::new(bytes, true)?, options)
        .map_err(|refused| format!("the volume does not mount: {:?}", refused.error))?;
    read_objects(&mut volume, &ServiceNames, |reader| {
        let mut entries = Vec::new();
        for root in roots {
            // A dataset has the ID of its root folder.
            read_folder(reader, &Scope::dataset(*root), *root, "", &mut entries)?;
        }
        Ok(entries)
    })
    .map_err(|error| format!("the disk's files cannot be read: {error:?}"))
}

fn read_folder(
    reader: &mut ObjectReader<'_>,
    scope: &Scope,
    folder: u64,
    path: &str,
    entries: &mut Vec<Entry>,
) -> Result<(), ObjectError> {
    let mut last: Option<Vec<u8>> = None;
    loop {
        let page = reader.list(scope, folder, last.as_deref(), MAX_LIST_ENTRIES, None)?;
        let Some(end) = page.last() else {
            return Ok(());
        };
        last = Some(end.name.clone());
        for child in page {
            let path = format!("{path}/{}", String::from_utf8_lossy(&child.name));
            if child.kind == ObjectKind::Folder {
                entries.push((path.clone(), None));
                read_folder(reader, scope, child.id, &path, entries)?;
                continue;
            }
            let mut bytes = vec![0; child.length as usize];
            for (at, piece) in (0..)
                .step_by(MAX_IO_BYTES)
                .zip(bytes.chunks_mut(MAX_IO_BYTES))
            {
                if reader.read_at(scope, child.id, child.epoch, at, piece)? != piece.len() {
                    return Err(ObjectError::Corrupt);
                }
            }
            entries.push((path, Some(bytes)));
        }
    }
}

/// Where copy `copy` of selector slot `slot` is.
fn selector_range(slot: u8, copy: u8) -> Result<std::ops::Range<usize>, String> {
    let page = selector_page(slot.into(), copy.into())
        .ok_or_else(|| format!("no selector copy {copy} of slot {slot}"))?;
    let start = page as usize * PAGE_SIZE;
    Ok(start..start + SECTOR_BYTES)
}

/// The selector of the newest generation on a sound volume.
fn newest_selector(bytes: &[u8]) -> Result<Selector, String> {
    let mut newest: Option<Selector> = None;
    for slot in 0..SELECTOR_SLOTS as u8 {
        let sector = &bytes[selector_range(slot, 0)?];
        let selector = Selector::decode_copy(sector, slot, 0).map_err(engine)?;
        if newest.is_none_or(|newest| newest.generation < selector.generation) {
            newest = Some(selector);
        }
    }
    newest.ok_or_else(|| "the volume has no selector".to_owned())
}

/// Zeroes both copies of `slot`, which are their pages' only bytes.
fn lose_selectors(bytes: &mut [u8], slot: u8) -> Result<(), String> {
    for copy in 0..SELECTOR_COPIES as u8 {
        bytes[selector_range(slot, copy)?].fill(0);
    }
    Ok(())
}

/// Sets the encrypted-extents bit in every selector copy, which stays valid otherwise. No extent
/// is encrypted, but the service must refuse the volume before it reads one.
fn mark_encrypted(bytes: &mut [u8]) -> Result<(), String> {
    for slot in 0..SELECTOR_SLOTS as u8 {
        for copy in 0..SELECTOR_COPIES as u8 {
            let sector = &mut bytes[selector_range(slot, copy)?];
            let mut selector = Selector::decode_copy(sector, slot, copy).map_err(engine)?;
            selector.features.incompatible |= INCOMPAT_ENCRYPTED_EXTENTS;
            sector.copy_from_slice(&selector.encode_copy(copy).map_err(engine)?);
        }
    }
    Ok(())
}

/// The SHA-256 of a whole disk, for the disks a boot must not change.
pub(crate) fn whole_disk_hash(bytes: &[u8]) -> [u8; 32] {
    sha256(bytes)
}

/// What a sound disk holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScrubFigures {
    pub generation: u64,
    pub boot_epoch: u64,
    pub used_pages: u64,
    pub free_pages: u64,
    pub outcome_records: usize,
    /// Temporaries and removed files not cleaned up yet: no fault, the next boot does it.
    pub orphans: usize,
    /// Both copies of both selectors are there. A boot that ends cleanly leaves them; one that was
    /// cut off between a commit's two writes of its selector does not, and is sound all the same.
    pub redundant: bool,
}

/// The host's scrub of a disk after a boot. Mounts it read-only on a device that refuses writes, and
/// fails on a page leaked or claimed twice, on counters that disagree with the pages found, and on
/// any namespace, outcome or orphan record that is wrong. Whether a lost selector copy is a fault
/// depends on how the boot ended, so the caller judges [`ScrubFigures::redundant`].
pub(crate) fn scrub(bytes: Vec<u8>) -> Result<ScrubFigures, String> {
    let options = MountOptions { read_only: true };
    let mut volume = Volume::mount(Ram::new(bytes, true)?, options)
        .map_err(|refused| format!("scrub: the volume does not mount: {:?}", refused.error))?;
    let redundant = volume.mount_report().is_fully_redundant();
    let space = volume.allocator().counters();
    let report = volume.scrub().map_err(engine)?;
    if !report.is_clean() {
        return Err(format!(
            "scrub: leaked {:?}, claimed twice {:?}",
            report.leaked, report.doubly_claimed
        ));
    }
    if !report.matches(&space) {
        return Err("scrub: the allocator's counters disagree with the pages".to_owned());
    }
    let namespace = check_volume_namespace(&mut volume)
        .map_err(|error| format!("scrub: the namespace cannot be read: {error:?}"))?;
    if !namespace.findings.is_empty() {
        return Err(format!("scrub: namespace {:?}", namespace.findings));
    }
    let outcome_records = check_outcome_records(&mut volume)
        .map_err(|error| format!("scrub: outcome records: {error:?}"))?;
    let orphans = check_orphan_records(&mut volume)
        .map_err(|error| format!("scrub: orphan records: {error:?}"))?
        .len();
    Ok(ScrubFigures {
        generation: volume.generation(),
        boot_epoch: volume.volume_record().boot_epoch,
        used_pages: space.used,
        free_pages: space.free,
        outcome_records,
        orphans,
        redundant,
    })
}

/// The page of a sound volume that holds the alias record of the fixed ID `fixed`: what Q8c's block
/// hook must damage. A commit writes the security tree's leaf to a new page, so the hook has to
/// know the page by its content: it holds [`alias_forward_key`] of `fixed`.
#[cfg_attr(not(test), expect(dead_code, reason = "read by the tests only"))]
pub(crate) fn alias_page(bytes: Vec<u8>, fixed: u64) -> Result<u64, String> {
    let options = MountOptions { read_only: true };
    let mut volume = Volume::mount(Ram::new(bytes, true)?, options)
        .map_err(|refused| format!("the volume does not mount: {:?}", refused.error))?;
    let security = volume.security().map_err(engine)?;
    let mut pages = volume.reader().map_err(engine)?;
    let path = security.path(&mut pages, &alias_forward_key(fixed));
    let leaf = path.map_err(engine)?.last().copied();
    leaf.ok_or_else(|| "the security tree has no page".to_owned())
}

fn engine(error: SlateError) -> String {
    format!("SlateFS: {error:?}")
}

/// A disk in memory whose writes are durable at once. (`FakeBlockDevice` copies all of its bytes
/// at every flush, too slow for a volume of thousands of commits.)
struct Ram {
    bytes: Vec<u8>,
    geometry: BlockGeometry,
}

impl Ram {
    fn new(bytes: Vec<u8>, read_only: bool) -> Result<Self, String> {
        let sectors = (bytes.len() / SECTOR_BYTES) as u64;
        let id = BlockDeviceId::new(1);
        let geometry = BlockGeometry::new(id, SECTOR_BYTES as u32, sectors, 128, read_only)
            .map_err(|error| format!("a disk of {} bytes: {error:?}", bytes.len()))?;
        Ok(Self { bytes, geometry })
    }
}

impl BlockDevice for Ram {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        let range = self.geometry.validate_read(lba, blocks, out.len())?;
        out.copy_from_slice(&self.bytes[range]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, data: &[u8]) -> Result<(), BlockIoError> {
        let range = self.geometry.validate_write(lba, blocks, data.len())?;
        self.bytes[range].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};
    use clean_slate_native_abi::storage_v2::{
        V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_SLICE_BYTES,
    };
    use clean_slate_store::slatefs::{RecoveryInspection, OBJECT_ID_BASE};
    use clean_slate_store::slatefs_loop::{choose_engine, Engine};
    use clean_slate_store::slatefs_probe_disk::OTHER_FILE_BYTES;
    use clean_slate_store::slatefs_service::{
        detect, AliasScopes, Attested, DiskKind, Notice, SlateService, V2Request,
    };
    use clean_slate_store::{probe, OpenError, Probe, Refusal};

    use super::*;

    /// A disk the test keeps a hand on: its bytes, the writes and flushes it was asked for, and a
    /// page whose every read is damaged.
    #[derive(Clone)]
    struct Watched(Rc<RefCell<Inner>>);

    struct Inner {
        disk: Ram,
        changes: usize,
        damaged: Option<u64>,
    }

    impl Watched {
        fn new(bytes: Vec<u8>) -> Self {
            Self(Rc::new(RefCell::new(Inner {
                disk: Ram::new(bytes, false).unwrap(),
                changes: 0,
                damaged: None,
            })))
        }

        fn bytes(&self) -> Vec<u8> {
            self.0.borrow().disk.bytes.clone()
        }
    }

    impl BlockDevice for Watched {
        fn geometry(&self) -> BlockGeometry {
            self.0.borrow().disk.geometry
        }

        fn read_blocks(
            &mut self,
            lba: u64,
            blocks: u32,
            out: &mut [u8],
        ) -> Result<(), BlockIoError> {
            let mut inner = self.0.borrow_mut();
            inner.disk.read_blocks(lba, blocks, out)?;
            if inner.damaged == Some(lba * SECTOR_BYTES as u64 / PAGE_SIZE as u64) {
                out[100] ^= 1;
            }
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, blocks: u32, data: &[u8]) -> Result<(), BlockIoError> {
            let mut inner = self.0.borrow_mut();
            inner.changes += 1;
            inner.disk.write_blocks(lba, blocks, data)
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.0.borrow_mut().changes += 1;
            Ok(())
        }
    }

    type Service = SlateService<Watched, AliasScopes>;

    /// `session`'s request through the probe's folder capability.
    fn send(
        service: &mut Service,
        session: u64,
        header: V2Header,
        input: &[u8],
    ) -> (V2Status, Vec<u8>) {
        let header = V2Header {
            input_len: input.len() as u64,
            ..header
        };
        let attested = Attested {
            holder: 40 + session,
            session,
            capability: STORAGE_PROBE_FOLDER_ID,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        let mut out = vec![0; V2_MAX_SLICE_BYTES];
        let written = service.serve(&V2Request { header, attested }, input, &mut out);
        let status = V2Completion::decode(&out).unwrap().status;
        (status, out[V2_COMPLETION_BYTES..written].to_vec())
    }

    fn list(after: &[u8]) -> (V2Header, Vec<u8>) {
        let header = V2Header {
            object_id: STORAGE_PROBE_FOLDER_ID,
            arg: 64,
            ..V2Header::new(V2Op::List)
        };
        (header, after.to_vec())
    }

    fn create(sequence: u64) -> V2Header {
        V2Header {
            sequence,
            object_id: STORAGE_PROBE_FOLDER_ID,
            ..V2Header::new(V2Op::CreateFile)
        }
    }

    fn holds(bytes: &[u8], what: &[u8]) -> bool {
        bytes.windows(what.len()).any(|window| window == what)
    }

    /// What the service's two looks at a disk say.
    fn seen(bytes: &[u8]) -> (DiskKind, Probe) {
        let mut disk = Ram::new(bytes.to_vec(), true).unwrap();
        (detect(&mut disk).unwrap(), probe(&mut disk).unwrap())
    }

    /// The choice of engine refuses the disk as no store and asks for no write.
    fn assert_not_a_store(bytes: &[u8]) {
        let disk = Watched::new(bytes.to_vec());
        match choose_engine(disk.clone(), None) {
            Err(OpenError::Refused(Refusal::NotAStore)) => {}
            Err(other) => panic!("refused as {other:?}"),
            Ok(_) => panic!("opened"),
        }
        assert_eq!(disk.0.borrow().changes, 0);
        assert!(disk.bytes() == bytes);
    }

    /// The service takes the disk for SlateFS, refuses it with `notice`, answers `Corrupt` and
    /// changes nothing.
    fn assert_refused_with(bytes: &[u8], notice: Notice) {
        let disk = Watched::new(bytes.to_vec());
        let Ok(Engine::SlateFs(device)) = choose_engine(disk.clone(), None) else {
            panic!("not taken for SlateFS");
        };
        let mut service = Service::start(device, None, AliasScopes);
        assert!(!service.is_open());
        assert_eq!(service.take_notices(), [notice]);
        for _ in 0..2 {
            let (header, after) = list(b"");
            assert_eq!(send(&mut service, 1, header, &after).0, V2Status::Corrupt);
        }
        assert_eq!(disk.0.borrow().changes, 0);
        assert!(disk.bytes() == bytes);
    }

    /// The bytes of a used disk before it was damaged. It is sound, and a boot has been on it.
    fn used() -> Vec<u8> {
        let used = loaded(&USED).unwrap().bytes;
        let figures = scrub(used.clone()).unwrap();
        assert!(figures.redundant);
        assert_eq!(figures.boot_epoch, 1);
        assert_eq!(figures.outcome_records, MAX_SESSIONS);
        used
    }

    /// Everything but `lost` is as it was on the used disk: the live data is all there.
    fn assert_only_lost(damaged: &[u8], used: &[u8], lost: &[std::ops::Range<usize>]) {
        let mut repaired = damaged.to_vec();
        for range in lost {
            assert!(damaged[range.clone()].iter().all(|byte| *byte == 0));
            assert!(used[range.clone()].iter().any(|byte| *byte != 0));
            repaired[range.clone()].copy_from_slice(&used[range.clone()]);
        }
        assert!(repaired == used);
        assert!(holds(damaged, OTHER_FILE_BYTES));
    }

    #[test]
    fn every_disk_is_64_mib_and_is_built_the_same_each_time() {
        let images: Vec<Vec<u8>> = LaneDisk::ALL.map(|disk| disk.image().unwrap()).into();
        for (at, disk) in LaneDisk::ALL.into_iter().enumerate() {
            assert_eq!(images[at].len(), DISK_BYTES, "{disk:?}");
            assert!(disk.image().unwrap() == images[at], "{disk:?} differs");
            assert!(
                images[..at].iter().all(|other| *other != images[at]),
                "{disk:?} is another one"
            );
        }
    }

    #[test]
    fn the_hash_is_of_every_byte_of_the_disk() {
        let mut disk = other_data();
        let whole = whole_disk_hash(&disk);
        *disk.last_mut().unwrap() = 1;
        assert_ne!(whole_disk_hash(&disk), whole);
        *disk.last_mut().unwrap() = 0;
        assert_eq!(whole_disk_hash(&disk), whole);
    }

    #[test]
    fn the_clean_disk_is_a_sound_volume_no_boot_has_started_on() {
        let clean = clean().unwrap();
        let figures = scrub(clean.bytes.clone()).unwrap();
        assert_eq!(
            (figures.boot_epoch, figures.outcome_records, figures.orphans),
            (0, 0, 0)
        );
        assert_eq!(seen(&clean.bytes).0, DiskKind::SlateFs);
        let other = clean.made.other_file;
        let disk = Watched::new(clean.bytes);
        let mut service = Service::start(disk.clone(), None, AliasScopes);
        assert!(service.is_open());
        let (header, after) = list(b"");
        assert_eq!(
            send(&mut service, 1, header, &after),
            (V2Status::Ok, vec![])
        );
        assert_eq!(send(&mut service, 1, create(1), b"file").0, V2Status::Ok);
        // Q2: the other dataset's file is there and out of the probe's reach.
        assert!(other.id >= OBJECT_ID_BASE);
        let read = V2Header {
            object_id: other.id,
            epoch: other.epoch,
            ..V2Header::new(V2Op::ReadAt)
        };
        assert_eq!(send(&mut service, 1, read, &[]).0, V2Status::NotFound);
        drop(service);
        let figures = scrub(disk.bytes()).unwrap();
        assert_eq!((figures.boot_epoch, figures.redundant), (1, true));
    }

    /// The hazard of owner decision 1: the v4 engine alone would format it.
    #[test]
    fn without_selectors_the_disk_is_unknown_and_v4_calls_it_blank() {
        let used = used();
        let disk = LaneDisk::SelectorsZeroed.image().unwrap();
        assert_eq!(seen(&disk), (DiskKind::Unknown, Probe::Blank));
        let lost = [(0, 0), (0, 1), (1, 0), (1, 1)].map(|(s, c)| selector_range(s, c).unwrap());
        assert_only_lost(&disk, &used, &lost);
        assert_not_a_store(&disk);
    }

    #[test]
    fn without_its_first_28_kib_the_disk_is_blank_to_both_and_still_holds_its_data() {
        let used = used();
        let disk = LaneDisk::StartZeroed.image().unwrap();
        assert_eq!(seen(&disk), (DiskKind::Blank, Probe::Blank));
        let genesis = 0..28 * 1024;
        assert_only_lost(&disk, &used, std::slice::from_ref(&genesis));
        assert!(disk[genesis.end..1024 * 1024].iter().any(|byte| *byte != 0));
        assert_not_a_store(&disk);
    }

    #[test]
    fn other_data_is_unknown_and_v4_calls_it_blank() {
        let disk = LaneDisk::OtherData.image().unwrap();
        assert!(disk[..2 * SECTOR_BYTES].iter().all(|byte| *byte == 0));
        assert!(disk[2 * SECTOR_BYTES..].starts_with(OTHER_DATA));
        assert_eq!(seen(&disk), (DiskKind::Unknown, Probe::Blank));
        assert_not_a_store(&disk);
    }

    /// Sound but for the bit, in all four copies: with it cleared the disk is the used one.
    #[test]
    fn the_encrypted_disk_is_refused_for_that_bit_alone() {
        let used = used();
        let disk = LaneDisk::Encrypted.image().unwrap();
        assert_eq!(seen(&disk).0, DiskKind::SlateFs);
        let present = INCOMPAT_ENCRYPTED_EXTENTS;
        assert_refused_with(&disk, Notice::UnservableFeatures { present });
        let mut cleared = disk.clone();
        for (slot, copy) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let sector = &mut cleared[selector_range(slot, copy).unwrap()];
            let mut selector = Selector::decode_copy(sector, slot, copy).unwrap();
            assert_ne!(selector.features.incompatible & present, 0);
            selector.features.incompatible &= !present;
            sector.copy_from_slice(&selector.encode_copy(copy).unwrap());
        }
        assert!(cleared == used);
    }

    /// The older generation is whole, and mounting it would be silently going back.
    #[test]
    fn without_its_newest_selector_the_disk_is_refused_though_the_older_state_opens() {
        let used = used();
        let newest = newest_selector(&used).unwrap();
        let disk = LaneDisk::NewestSelectorLost.image().unwrap();
        assert_eq!(seen(&disk).0, DiskKind::SlateFs);
        let lost = [0, 1].map(|copy| selector_range(newest.slot(), copy).unwrap());
        assert_only_lost(&disk, &used, &lost);
        assert_refused_with(
            &disk,
            Notice::MountRefused(SlateError::LatestStateNotEstablished),
        );
        let older = RecoveryInspection::open_for_recovery(Ram::new(disk, true).unwrap());
        let Ok(older) = older else {
            panic!("the older generation opens for recovery");
        };
        assert_eq!(older.report().generation, newest.generation - 1);
    }

    /// Q8c: after a write of the client, the next read of the alias record's page comes from the
    /// disk. The page is known by the record's key, and damaging it closes the volume.
    #[test]
    fn the_alias_page_is_known_by_its_key_and_its_damage_closes_the_volume() {
        let disk = Watched::new(LaneDisk::Clean.image().unwrap());
        let mut service = Service::start(disk.clone(), None, AliasScopes);
        assert_eq!(send(&mut service, 1, create(1), b"file").0, V2Status::Ok);
        let bytes = disk.bytes();
        let page = alias_page(bytes.clone(), STORAGE_PROBE_FOLDER_ID).unwrap();
        assert_eq!(page, alias_page(bytes.clone(), HOME_DIRECTORY_ID).unwrap());
        let start = page as usize * PAGE_SIZE;
        let key = alias_forward_key(STORAGE_PROBE_FOLDER_ID);
        assert!(holds(&bytes[start..start + PAGE_SIZE], &key));
        disk.0.borrow_mut().damaged = Some(page);
        for session in 2..62 {
            let (header, after) = list(b"");
            assert_eq!(
                send(&mut service, session, header, &after).0,
                V2Status::Corrupt
            );
        }
        assert!(!service.is_open());
    }

    /// The scrub reads the disk as it is and refuses what is wrong with it.
    #[test]
    fn the_scrub_fails_on_a_damaged_disk() {
        let mut bytes = clean().unwrap().bytes;
        let page = alias_page(bytes.clone(), STORAGE_PROBE_FOLDER_ID).unwrap();
        assert!(scrub(bytes.clone()).is_ok());
        bytes[page as usize * PAGE_SIZE + 100] ^= 1;
        assert!(scrub(bytes).is_err());
        assert!(scrub(LaneDisk::NewestSelectorLost.image().unwrap()).is_err());
        assert!(scrub(vec![0; DISK_BYTES]).is_err());
    }

    /// The volume still mounts without either copy of either slot.
    #[test]
    fn the_scrub_sees_one_lost_selector_copy() {
        let clean = clean().unwrap().bytes;
        assert!(scrub(clean.clone()).unwrap().redundant);
        for (slot, copy) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let mut bytes = clean.clone();
            bytes[selector_range(slot, copy).unwrap()].fill(0);
            assert_eq!(seen(&bytes).0, DiskKind::SlateFs);
            let service = Service::start(Watched::new(bytes.clone()), None, AliasScopes);
            assert!(service.is_open(), "slot {slot} copy {copy}");
            assert!(!scrub(bytes).unwrap().redundant, "slot {slot} copy {copy}");
        }
    }

    /// Q14: a sound volume with each file once, and the fixed IDs the service looks folders up by.
    #[test]
    fn the_programs_disk_holds_its_files_and_the_apps_alias_only_if_asked() {
        let app = [(b"a.app".to_vec(), vec![7; MAX_IO_BYTES + 1])];
        let file = |path: &str, bytes: &[u8]| (path.to_owned(), Some(bytes.to_vec()));
        let folder = |path: &str| (path.to_owned(), None);
        let wanted = [
            folder("/Documents"),
            file("/Documents/plans.txt", DOCUMENT.1.as_bytes()),
            folder("/Receipts"),
            file("/letter.txt", HOME_FILE.1.as_bytes()),
            file("/a.app", &app[0].1),
        ];
        for apps_alias in [true, false] {
            let disk = programs_disk(&app, apps_alias).unwrap();
            assert!(disk.bytes == programs_disk(&app, apps_alias).unwrap().bytes);
            let figures = scrub(disk.bytes.clone()).unwrap();
            assert!(figures.redundant);
            assert_eq!((figures.boot_epoch, figures.orphans), (0, 0));
            assert_eq!(contents(disk.bytes.clone(), &disk.roots).unwrap(), wanted);
            let options = MountOptions { read_only: true };
            let disk = Ram::new(disk.bytes, true).unwrap();
            let Ok(mut volume) = Volume::mount(disk, options) else {
                panic!("does not mount");
            };
            let found = [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID, APPS_DIRECTORY_ID].map(|id| {
                let found = read_objects(&mut volume, &ServiceNames, |reader| {
                    Ok(reader.resolve_alias(id))
                });
                matches!(found, Ok(clean_slate_store::slatefs::AliasLookup::Found(_)))
            });
            assert_eq!(found, [true, true, apps_alias]);
        }
    }

    /// Q6: the service warns once and refuses growth, but takes the deletes, and then has room.
    #[test]
    fn the_nearly_full_disk_takes_deletes_but_no_write_before_them() {
        // Twice at once: each takes seconds in this build.
        let again = std::thread::spawn(|| LaneDisk::NearlyFull.image().unwrap());
        let bytes = LaneDisk::NearlyFull.image().unwrap();
        assert_eq!(bytes.len(), DISK_BYTES);
        assert!(again.join().unwrap() == bytes, "built the same");
        let figures = scrub(bytes.clone()).unwrap();
        assert!(figures.redundant);
        assert_eq!(
            (figures.boot_epoch, figures.outcome_records, figures.orphans),
            (0, 0, 0)
        );

        let disk = Watched::new(bytes);
        let mut service = Service::start(disk.clone(), None, AliasScopes);
        let notices = service.take_notices();
        let [Notice::Serving { .. }, Notice::BelowSessionEndReserve(space)] = notices[..] else {
            panic!("{notices:?}");
        };
        // Less than one piece and its tree pages below.
        assert!((1..32).contains(&space.shortfall()), "{space:?}");

        let in_folder = |op, sequence| V2Header {
            sequence,
            object_id: STORAGE_PROBE_FOLDER_ID,
            ..V2Header::new(op)
        };
        let (status, found) = send(&mut service, 1, in_folder(V2Op::Lookup, 0), FILLER_NAME);
        assert_eq!(status, V2Status::Ok);
        let filler = V2Record::decode(&found).unwrap().0;
        let append = |sequence| V2Header {
            sequence,
            object_id: filler.id,
            epoch: filler.epoch,
            arg: filler.size,
            ..V2Header::new(V2Op::WriteAt)
        };
        let refused = send(&mut service, 1, append(1), &PIECE).0;
        assert_eq!(refused, V2Status::NoSpace);
        // Another session, as the refusal may have used the first one's number.
        for index in 1..=SPARE_FILES {
            let remove = in_folder(V2Op::Remove, index as u64);
            let name = spare_name(index);
            let removed = send(&mut service, 2, remove, name.as_bytes()).0;
            assert_eq!(removed, V2Status::Ok, "{name}");
        }
        while service.idle() {}
        let written = send(&mut service, 2, append(SPARE_FILES as u64 + 1), &PIECE).0;
        assert_eq!(written, V2Status::Ok);
        assert_eq!(service.take_notices(), []);
        drop(service);
        assert_eq!(scrub(disk.bytes()).unwrap().orphans, 0);
    }

    /// The gate's disk: the folder lists as many names as the image says, after two boots.
    #[test]
    fn the_memory_disk_holds_two_boots_and_lists_every_name() {
        // Twice at once: each takes a minute in this build (MEASURED on the author's PC).
        let again = std::thread::spawn(|| memory().unwrap().bytes);
        let image = memory().unwrap();
        assert!(again.join().unwrap() == image.bytes, "built the same");
        assert_eq!(image.bytes.len(), DISK_BYTES);
        assert_eq!(image.names, 16_000 + 2 * 1024);
        assert_eq!(image.loaded.records, 2 * MAX_SESSIONS);
        let figures = scrub(image.bytes.clone()).unwrap();
        assert!(figures.redundant);
        assert_eq!((figures.boot_epoch, figures.orphans), (2, 0));
        assert_eq!(figures.outcome_records, 2 * MAX_SESSIONS);

        let mut service = Service::start(Watched::new(image.bytes.clone()), None, AliasScopes);
        let (mut names, mut last) = (0, Vec::new());
        loop {
            let (header, after) = list(&last);
            let (status, bytes) = send(&mut service, 1, header, &after);
            assert_eq!(status, V2Status::Ok);
            if bytes.is_empty() {
                break;
            }
            let mut at = 0;
            while at < bytes.len() {
                let (record, len) = V2Record::decode(&bytes[at..]).unwrap();
                last = record.name.to_vec();
                names += 1;
                at += len;
            }
        }
        assert_eq!(names, image.names);
    }
}
