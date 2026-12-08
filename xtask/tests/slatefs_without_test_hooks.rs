//! The SlateFS engine as every build but the store's own tests compiles it: without the
//! store's `test-hooks` feature (#546). `xtask` depends on `clean-slate-store` with no
//! features and `cargo test -p xtask` runs in an invocation of its own (`.github/workflows/
//! pr.yml`, `.gitea/workflows/build.yaml`), so the store here is built without `test-hooks`,
//! which `cargo test -p clean-slate-store` always turns on through its dev-dependency on itself.
//!
//! What it shows: grant records (security tag 0x09) are reserved for #487 and have no feature
//! bit, because no build outside the store's tests can write one: `Volume::commit` refuses a
//! transaction whose security tree holds one, nothing written.

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_store::slatefs::{
    format, Features, FormatRequest, MountOptions, Overwrite, SlateError, Volume,
};

const SECTOR: usize = 512;
const PAGES: u64 = 256;

/// A RAM disk of 512-byte sectors.
struct Ram {
    geometry: BlockGeometry,
    bytes: Vec<u8>,
}

impl Ram {
    fn new() -> Self {
        let sectors = PAGES * 8;
        Self {
            geometry: BlockGeometry::new(BlockDeviceId::new(546), 512, sectors, 8, false).unwrap(),
            bytes: vec![0; sectors as usize * SECTOR],
        }
    }
}

impl BlockDevice for Ram {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let at = lba as usize * SECTOR;
        let len = blocks as usize * SECTOR;
        buffer[..len].copy_from_slice(&self.bytes[at..at + len]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let at = lba as usize * SECTOR;
        let len = blocks as usize * SECTOR;
        self.bytes[at..at + len].copy_from_slice(&buffer[..len]);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

#[test]
fn without_test_hooks_a_grant_record_is_refused_at_commit() {
    let mut device = Ram::new();
    format(
        &mut device,
        &FormatRequest {
            sector_size: 512,
            page_count: PAGES,
            volume_uuid: *b"no-test-hooks!!!",
            features: Features::default(),
            unicode_version: 0x0F_00_00,
            overwrite: Overwrite::BlankOnly,
        },
    )
    .unwrap();
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    let generation = volume.generation();
    let mut key = vec![0x09];
    key.extend_from_slice(&1u64.to_be_bytes());
    let refused = volume.commit(|tx| {
        let parts = tx.parts();
        parts
            .security
            .insert(parts.store, parts.space, parts.generation, &key, &[1; 42])?;
        Ok(())
    });
    assert_eq!(refused.map(|_| ()), Err(SlateError::Unsupported));
    assert_eq!(volume.generation(), generation);
    // The same commit without the record publishes.
    let mut other = vec![0x07];
    other.extend_from_slice(&1u64.to_be_bytes());
    volume
        .commit(|tx| {
            let parts = tx.parts();
            parts
                .security
                .insert(parts.store, parts.space, parts.generation, &other, &[1; 8])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(volume.generation(), generation + 1);
}
