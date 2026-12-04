//! `cs run` (#454): the guest's data disk. A blank image is formatted on the host as the
//! storage service formats a blank disk, given the fixed folders the service makes when it
//! starts, and the package is put in home as `NAME.csapp`, the way a person or `fetch` puts a
//! file there. The guest's shell then installs it from home with `app install`.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use clean_slate_block::{
    BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError,
    BlockUnsupportedError,
};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_store::service::{ensure_folder_directories, resolve_folder_directory};
use clean_slate_store::ObjectStore;

/// The data disk's size: the system disk `cargo xtask run` attaches (64 MiB).
pub const DISK_BYTES: u64 = 64 * 1024 * 1024;
/// The logical block size QEMU gives the guest's VirtIO block device.
pub const BLOCK_BYTES: u32 = 512;

/// A disk image file as a block device.
struct FileDisk {
    file: File,
    geometry: BlockGeometry,
}

impl BlockDevice for FileDisk {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let bytes = self.geometry.validate_read(lba, blocks, buffer.len())?;
        self.file
            .seek(SeekFrom::Start(bytes.start as u64))
            .and_then(|_| self.file.read_exact(buffer))
            .map_err(|_| BlockIoError::Transport(BlockTransportError::DeviceFault))
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let bytes = self.geometry.validate_write(lba, blocks, buffer.len())?;
        self.file
            .seek(SeekFrom::Start(bytes.start as u64))
            .and_then(|_| self.file.write_all(buffer))
            .map_err(|_| BlockIoError::Transport(BlockTransportError::DeviceFault))
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        if self.geometry.is_read_only() {
            return Err(BlockIoError::Unsupported(
                BlockUnsupportedError::WriteProtected,
            ));
        }
        self.file
            .sync_all()
            .map_err(|_| BlockIoError::Transport(BlockTransportError::DeviceFault))
    }
}

/// Writes a new data disk at `path` (which must not exist) holding `bytes` in home as
/// `file_name`.
pub fn seed_disk(path: &Path, file_name: &str, bytes: &[u8]) -> Result<(), String> {
    let failed =
        |what: &str, detail: String| format!("data disk {}: {what}: {detail}", path.display());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| failed("create", err.to_string()))?;
    file.set_len(DISK_BYTES)
        .map_err(|err| failed("size", err.to_string()))?;
    let geometry = BlockGeometry::new(
        BlockDeviceId::new(1),
        BLOCK_BYTES,
        DISK_BYTES / u64::from(BLOCK_BYTES),
        8,
        false,
    )
    .map_err(|err| failed("geometry", format!("{err:?}")))?;
    let mut store = ObjectStore::format(FileDisk { file, geometry })
        .map_err(|err| failed("format", format!("{err:?}")))?;
    ensure_folder_directories(&mut store).map_err(|err| failed("folders", format!("{err:?}")))?;
    let home = resolve_folder_directory(&store, HOME_DIRECTORY_ID)
        .ok_or_else(|| failed("home", "no home folder".to_owned()))?;
    let object = store
        .create_file(home, file_name)
        .map_err(|err| failed("create file", format!("{err:?}")))?;
    store
        .write_object_at(object, file_name, 0, bytes)
        .map_err(|err| failed("write", format!("{err:?}")))?;
    store
        .commit()
        .map_err(|err| failed("commit", format!("{err:?}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_store::{probe, Probe};
    use std::fs;

    #[test]
    fn the_seeded_disk_mounts_and_holds_the_file_in_home() {
        let dir = std::env::temp_dir().join(format!("cs-unit disk {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("data.img");
        seed_disk(&path, "demo.csapp", b"package bytes").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), DISK_BYTES);

        let file = OpenOptions::new().read(true).open(&path).unwrap();
        let geometry = BlockGeometry::new(
            BlockDeviceId::new(1),
            BLOCK_BYTES,
            DISK_BYTES / u64::from(BLOCK_BYTES),
            8,
            true,
        )
        .unwrap();
        let mut disk = FileDisk { file, geometry };
        assert_eq!(probe(&mut disk).unwrap(), Probe::Mountable);
        let store = ObjectStore::mount(disk).unwrap();
        let home = resolve_folder_directory(&store, HOME_DIRECTORY_ID).unwrap();
        let child = store.lookup(home, "demo.csapp").unwrap();
        let mut back = vec![0; 13];
        let read = store.read_object_at(child.id, 0, &mut back).unwrap();
        assert_eq!(&back[..read], b"package bytes");

        let err = seed_disk(&path, "demo.csapp", b"x").unwrap_err();
        assert!(err.contains(": create: "), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
