//! Host timing of an old-protocol (v1) listing of a large folder on a SlateFS volume (#550, P10c):
//! how long one request holds the storage service when nothing leads to the place it asks for, so
//! that the folder is walked from its start, and what the whole listing takes a page at a time,
//! alone and when two programs list the folder in turn.
//!
//! Not run at PR time, as `hot_paths`: run it by hand, in release, with CI's flags:
//!
//! ```text
//! RUSTFLAGS="-D warnings --cfg aes_force_soft --cfg chacha20_force_soft --cfg poly1305_force_soft --cfg polyval_force_soft" \
//!   cargo run --release -p clean-slate-store --example v1_listing
//! ```
//!
//! The disk is in memory, so its figures are CPU time and a count of disk reads. The page cache is
//! the service's 4 MiB.

use std::time::Instant;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::object::{
    FOLDER_LIST_RECORDS, FOLDER_RECORD_BYTES, OBJECT_OP_LIST, OBJECT_STATUS_OK,
};
use clean_slate_service_fixtures::{ObjectServiceRequest, OBJECT_MAX_BUFFER_PAYLOAD_BYTES};
use clean_slate_store::slatefs::{
    commit_objects, format, DatasetClass, MountOptions, ObjectKind, Scope, Volume, PAGE_SIZE,
};
use clean_slate_store::slatefs_service::{
    service_format_request, AliasScopes, ServiceNames, SlateService,
};

const ENTRIES: usize = 16_000;
const ENTRIES_PER_COMMIT: usize = 250;
const PAGES: u64 = 16_384;
const RUNS: usize = 9;

/// Counts its reads.
struct Counted(FakeBlockDevice, u64);

impl BlockDevice for Counted {
    fn geometry(&self) -> BlockGeometry {
        self.0.geometry()
    }

    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.1 += 1;
        self.0.read_blocks(lba, blocks, out)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, bytes: &[u8]) -> Result<(), BlockIoError> {
        self.0.write_blocks(lba, blocks, bytes)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.0.flush()
    }
}

type Service = SlateService<Counted, AliasScopes>;

/// The records the service gives from entry `start` on.
fn page(service: &mut Service, start: usize, out: &mut [u8]) -> usize {
    let mut request = ObjectServiceRequest::new(1, OBJECT_OP_LIST, HOME_DIRECTORY_ID, 0);
    request.directory = HOME_DIRECTORY_ID;
    request.offset = start as u64;
    let (status, len) = service.serve_v1(&request, out);
    assert_eq!(status, OBJECT_STATUS_OK);
    len / FOLDER_RECORD_BYTES
}

fn reads(service: &Service) -> u64 {
    service.coordinator().unwrap().volume().device().1
}

fn main() {
    let blocks = PAGES * PAGE_SIZE as u64 / 512;
    let geometry = BlockGeometry::new(BlockDeviceId::new(1), 512, blocks, 64, false).unwrap();
    let mut device = Counted(FakeBlockDevice::new(geometry).unwrap(), 0);
    format(&mut device, &service_format_request(512, PAGES, [7; 16])).unwrap();
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 0)?;
        w.create_alias(HOME_DIRECTORY_ID, root.dataset, root.id, root.epoch)?;
        Ok(root)
    })
    .unwrap();
    let scope = Scope::dataset(home.dataset);
    for first in (0..ENTRIES).step_by(ENTRIES_PER_COMMIT) {
        commit_objects(&mut volume, &ServiceNames, |w| {
            for entry in first..first + ENTRIES_PER_COMMIT {
                let name = format!("a-document-of-28-bytes-{entry:05}");
                w.create(&scope, home.id, name.as_bytes(), ObjectKind::File, None)?;
            }
            Ok(())
        })
        .unwrap();
    }
    let mut service = SlateService::start(volume.into_device(), None, AliasScopes);
    let mut out = vec![0; OBJECT_MAX_BUFFER_PAYLOAD_BYTES];
    for run in 1..=RUNS {
        // Leaves the service at the folder's end, and then at its start.
        let (before, began) = (reads(&service), Instant::now());
        let mut listed = 0;
        loop {
            let entries = page(&mut service, listed, &mut out);
            listed += entries;
            if entries < FOLDER_LIST_RECORDS {
                break;
            }
        }
        let (whole, whole_reads) = (began.elapsed(), reads(&service) - before);
        assert_eq!(listed, ENTRIES);
        page(&mut service, 0, &mut out);
        let (before, began) = (reads(&service), Instant::now());
        let last = page(&mut service, ENTRIES - FOLDER_LIST_RECORDS, &mut out);
        let (walk, walk_reads) = (began.elapsed(), reads(&service) - before);
        assert_eq!(last, FOLDER_LIST_RECORDS);
        let began = Instant::now();
        for start in (0..=ENTRIES).step_by(FOLDER_LIST_RECORDS) {
            for _ in 0..2 {
                page(&mut service, start, &mut out);
            }
        }
        let two = began.elapsed();
        println!(
            "run {run}: one walk to the last page {walk:?}, {walk_reads} disk reads; the whole \
             listing {whole:?}, {whole_reads} disk reads; two listings in turn {two:?}"
        );
    }
}
