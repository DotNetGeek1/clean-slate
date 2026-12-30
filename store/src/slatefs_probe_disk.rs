//! A SlateFS disk for the storage service's test lanes (#550, #706), made on the host: a volume the
//! service serves, whose fixed folders exist already. The service calls nothing here: it never
//! formats, and makes no fixed folder until #554.

use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};

use crate::slatefs::{
    commit_objects, format, Alias, DatasetClass, MountOptions, ObjectError, ObjectInfo, ObjectKind,
    Scope, SlateError, Volume,
};
use crate::slatefs_service::{service_format_request, ServiceNames};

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
