//! A SlateFS disk for the storage service's test lanes (#550, #706), made on the host: a volume the
//! service serves, whose fixed folders exist already. The service calls nothing here: it never
//! formats, and makes no fixed folder until #554. [`load_probe_disk`] adds the folders and the
//! earlier boots the memory gate starts from.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};

use crate::slatefs::{
    check_outcome_records, commit_objects, format, Alias, Begun, Coordinator, CoordinatorOptions,
    DatasetClass, Disposition, MountOptions, Mutation, ObjectError, ObjectInfo, ObjectKind,
    RequestTag, Scope, SessionId, SlateError, Volume, MAX_GROUP_OPERATIONS,
    MAX_OPERATION_MUTATIONS, MAX_OUTSTANDING_OPERATIONS, MAX_SESSIONS, OBJECT_ID_BASE, PAGE_SIZE,
};
use crate::slatefs_service::{service_format_request, service_options, ServiceNames};

/// The name of the file in the dataset the probe must not reach.
pub const OTHER_FILE_NAME: &[u8] = b"not-for-the-probe";
/// That file's bytes.
pub const OTHER_FILE_BYTES: &[u8] =
    b"The probe folder's permission must never reach these bytes.\n";

/// What [`format_probe_disk`] put on the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeDisk {
    /// The probe's folder, by [`STORAGE_PROBE_FOLDER_ID`]: the empty root of its own dataset.
    pub probe: Alias,
    /// The root of a second dataset, by [`HOME_DIRECTORY_ID`].
    pub other: Alias,
    /// [`OTHER_FILE_NAME`] in it.
    pub other_file: ObjectInfo,
}

/// Why no disk was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeDiskError {
    /// Formatting or mounting the volume.
    Volume(SlateError),
    /// Making what it holds.
    Objects(ObjectError),
    /// [`ProbeLoad::group_files`] with fewer than [`GROUP_FILES_MIN`] files in the probe's folder.
    TooFewFiles,
    /// The volume did not do what a load relies on: files of one commit without consecutive IDs,
    /// or a session's first request not recorded.
    Unexpected,
}

/// Formats the blank `device` for the service and makes both datasets, each with its alias, in one
/// commit. The volume's boot epoch stays 0: no boot has started on it.
pub fn format_probe_disk<D: BlockDevice>(
    mut device: D,
    sector_size: u32,
    page_count: u64,
    volume_uuid: [u8; 16],
) -> Result<(D, ProbeDisk), ProbeDiskError> {
    let request = service_format_request(sector_size, page_count, volume_uuid);
    format(&mut device, &request).map_err(ProbeDiskError::Volume)?;
    let mut volume = Volume::mount(device, MountOptions::default())
        .map_err(|refused| ProbeDiskError::Volume(refused.error))?;
    let (made, _) = commit_objects(&mut volume, &ServiceNames, |writer| {
        let root = writer.create_dataset(DatasetClass::Scratch, 0)?;
        let probe =
            writer.create_alias(STORAGE_PROBE_FOLDER_ID, root.dataset, root.id, root.epoch)?;
        let root = writer.create_dataset(DatasetClass::User, 0)?;
        let other = writer.create_alias(HOME_DIRECTORY_ID, root.dataset, root.id, root.epoch)?;
        let scope = Scope::dataset(root.dataset);
        let file = writer.create(&scope, root.id, OTHER_FILE_NAME, ObjectKind::File, None)?;
        let other_file = writer.write_at(&scope, file.id, file.epoch, 0, OTHER_FILE_BYTES, None)?;
        Ok(ProbeDisk {
            probe,
            other,
            other_file,
        })
    })
    .map_err(ProbeDiskError::Objects)?;
    Ok((volume.into_device(), made))
}

/// The files made in one commit: enough that thousands take seconds, few enough to fit.
const FILES_PER_COMMIT: usize = 250;
/// Long, so that few entries fit a directory page and a folder spans many.
const LOAD_NAME_PREFIX: &str =
    "a-long-name-so-that-few-fit-a-directory-page-and-the-folder-spans-many-pages-";
/// The mutations a coordinator group can hold.
pub(crate) const GROUP_MUTATIONS: usize = MAX_GROUP_OPERATIONS * MAX_OPERATION_MUTATIONS;
/// The fewest files the coordinator groups run on. In a smaller folder their files share so many
/// tree pages that no group is cut by its metadata: MEASURED, a folder of 3,328 of these files
/// does not reach that budget, and 3,584 and every larger size tried do. It is a measurement on
/// disks [`load_probe_disk`] made, not a proof for any folder, so a run counts only if
/// `slatefs_group_driver::MaximumRun::reached_the_budgets` says so.
pub const GROUP_FILES_MIN: usize = 8 * GROUP_MUTATIONS;

/// The name of file `index` of a loaded folder.
pub fn load_name(index: usize) -> String {
    format!("{LOAD_NAME_PREFIX}{index:06}")
}

/// What [`load_probe_disk`] adds to a probe disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeLoad {
    /// Files in the probe's folder, named by [`load_name`].
    pub probe_files: usize,
    /// The same in the other dataset's root.
    pub other_files: usize,
    /// Whether the files the coordinator groups write ([`LoadedFiles::group_file`]) in the
    /// probe's folder hold one page each.
    pub group_files: bool,
    /// Boots before the first the service will start, each with [`MAX_SESSIONS`] sessions whose
    /// one request, a file created in the probe's folder, left its outcome record.
    pub earlier_boots: usize,
}

impl ProbeLoad {
    /// What the memory gate (#719) starts from, as the host stress test's volume: more directory
    /// pages than the page cache holds, and two full boots of records. The service's first boot
    /// on it finds the older boot's records waiting for removal and keeps the newer's.
    pub const MEMORY: Self = Self {
        probe_files: 16_000,
        other_files: 0,
        group_files: true,
        earlier_boots: 2,
    };
}

/// A folder's loaded files. They were made one after another, so one ID gives all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedFiles {
    pub dataset: u64,
    pub folder: u64,
    pub folder_epoch: u64,
    /// The first file's epoch; an object's ID is [`OBJECT_ID_BASE`] above its epoch.
    pub first_epoch: u64,
    pub count: usize,
}

impl LoadedFiles {
    /// Everything below the folder.
    pub fn scope(&self) -> Scope {
        Scope::folder(self.dataset, self.folder, self.folder_epoch)
    }

    /// The ID and epoch of file `index`.
    pub fn file(&self, index: usize) -> (u64, u64) {
        debug_assert!(index < self.count);
        let epoch = self.first_epoch + index as u64;
        (OBJECT_ID_BASE + epoch, epoch)
    }

    /// The index of the file member `member` of a coordinator group writes: spread evenly over
    /// the folder, and always odd.
    pub fn group_file(&self, member: usize) -> usize {
        (member * (self.count / MAX_GROUP_OPERATIONS)) | 1
    }
}

/// What [`load_probe_disk`] made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedDisk {
    pub probe: LoadedFiles,
    pub other: LoadedFiles,
    /// Outcome records read back from the volume: [`MAX_SESSIONS`] an earlier boot.
    pub records: usize,
}

/// Adds `load` to a disk [`format_probe_disk`] made, which no boot has started on. The disk's boot
/// epoch is then [`ProbeLoad::earlier_boots`].
pub fn load_probe_disk<D: BlockDevice>(
    device: D,
    disk: &ProbeDisk,
    load: &ProbeLoad,
) -> Result<(D, LoadedDisk), ProbeDiskError> {
    if load.group_files && load.probe_files < GROUP_FILES_MIN {
        return Err(ProbeDiskError::TooFewFiles);
    }
    let mut volume = Volume::mount(device, MountOptions::default())
        .map_err(|refused| ProbeDiskError::Volume(refused.error))?;
    let probe = fill_folder(&mut volume, &disk.probe, load.probe_files)?;
    let other = fill_folder(&mut volume, &disk.other, load.other_files)?;
    if load.group_files {
        let page = vec![0x5A; PAGE_SIZE];
        commit_objects(&mut volume, &ServiceNames, |writer| {
            for member in 0..MAX_GROUP_OPERATIONS {
                let (id, epoch) = probe.file(probe.group_file(member));
                writer.write_at(&probe.scope(), id, epoch, 0, &page, None)?;
            }
            Ok(())
        })
        .map_err(ProbeDiskError::Objects)?;
    }
    for _ in 0..load.earlier_boots {
        volume = record_boot(volume, &probe)?;
    }
    let made = LoadedDisk {
        probe,
        other,
        records: check_outcome_records(&mut volume).map_err(ProbeDiskError::Objects)?,
    };
    Ok((volume.into_device(), made))
}

fn fill_folder<D: BlockDevice>(
    volume: &mut Volume<D>,
    folder: &Alias,
    count: usize,
) -> Result<LoadedFiles, ProbeDiskError> {
    let scope = Scope::folder(folder.dataset, folder.object, folder.epoch);
    let mut files = LoadedFiles {
        dataset: folder.dataset,
        folder: folder.object,
        folder_epoch: folder.epoch,
        first_epoch: 0,
        count,
    };
    let mut made = 0;
    while made < count {
        let end = count.min(made + FILES_PER_COMMIT);
        let (first, _) = commit_objects(volume, &ServiceNames, |writer| {
            let mut first = 0;
            for index in made..end {
                let name = load_name(index);
                let file = writer.create(
                    &scope,
                    folder.object,
                    name.as_bytes(),
                    ObjectKind::File,
                    None,
                )?;
                if index == made {
                    first = file.epoch;
                }
                if file.epoch != first + (index - made) as u64
                    || file.id != OBJECT_ID_BASE + file.epoch
                {
                    return Ok(None);
                }
            }
            Ok(Some(first))
        })
        .map_err(ProbeDiskError::Objects)?;
        let first = first.ok_or(ProbeDiskError::Unexpected)?;
        if made == 0 {
            files.first_epoch = first;
        } else if first != files.first_epoch + made as u64 {
            return Err(ProbeDiskError::Unexpected);
        }
        made = end;
    }
    Ok(files)
}

/// One boot of [`MAX_SESSIONS`] sessions, each with one file made in the probe's folder and its
/// record. The coordinator commits them in full groups, not one at a time as the service would:
/// the records are the same, in a sixty-fourth of the commits.
fn record_boot<D: BlockDevice>(
    volume: Volume<D>,
    probe: &LoadedFiles,
) -> Result<Volume<D>, ProbeDiskError> {
    let objects = ProbeDiskError::Objects;
    let options = CoordinatorOptions {
        max_outstanding: MAX_OUTSTANDING_OPERATIONS,
        ..service_options()
    };
    let mut coordinator = Coordinator::start_boot(volume, ServiceNames, options)
        .map_err(|refused| objects(refused.error))?;
    let boot = coordinator.boot_epoch();
    for group in 0..MAX_SESSIONS / MAX_GROUP_OPERATIONS {
        for member in 0..MAX_GROUP_OPERATIONS {
            let n = (group * MAX_GROUP_OPERATIONS + member) as u64;
            let session = SessionId::new(boot, 1 + n);
            coordinator.admit(session).map_err(objects)?;
            let Begun::Operation(operation) = coordinator
                .begin(session, 1, RequestTag(n))
                .map_err(objects)?
            else {
                return Err(ProbeDiskError::Unexpected);
            };
            let create = Mutation::Create {
                scope: probe.scope(),
                folder: probe.folder,
                name: format!("boot-{boot}-{n:06}").into_bytes(),
                kind: ObjectKind::File,
                expected_revision: None,
            };
            coordinator.stage(operation, create).map_err(objects)?;
            coordinator.commit(operation).map_err(objects)?;
        }
        let done = coordinator.run().map_err(objects)?;
        let recorded = |disposition: &Disposition| matches!(disposition, Disposition::Durable(outcome) if outcome.failure().is_none());
        if done.len() != MAX_GROUP_OPERATIONS
            || !done.iter().all(|answer| recorded(&answer.disposition))
        {
            return Err(ProbeDiskError::Unexpected);
        }
    }
    Ok(coordinator.into_parts().0)
}
