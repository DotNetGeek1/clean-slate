//! Host timing of the SlateFS tree and planner hot paths (#660). Not a test and not run in CI:
//! it compares builds by hand, for instance before and after a change to how the engine
//! dispatches page I/O. Run it in release:
//!
//! ```text
//! cargo run --release -p clean-slate-store --example slatefs_timing
//! ```
//!
//! Every workload runs on an in-memory device whose flush does nothing, so the figures are the
//! engine's own CPU time (codec, CRC, tree and planner work), not device copies. Each workload
//! is repeated and reported as min / median / max in microseconds.

use std::hint::black_box;
use std::ops::Bound;
use std::time::Instant;

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_store::slatefs::{
    format, BTree, Features, FormatRequest, MountOptions, Overwrite, PageAllocator, PageIo,
    PageRef, SlateError, TreeId, TreeIdentity, Volume, FIRST_TREE_PAGE,
};

const REPEATS: usize = 15;
const RECORDS: u64 = 4000;
const VOLUME_PAGES: u64 = 8192;
/// Tree workloads never reuse pages, so their device is larger.
const TREE_PAGES: u64 = 65536;
const COMMITS: u64 = 100;
const RECORDS_PER_COMMIT: u64 = 8;

/// A RAM disk whose flush is free, so timings measure the engine rather than copies.
#[derive(Clone)]
struct MemDevice {
    geometry: BlockGeometry,
    bytes: Vec<u8>,
}

impl MemDevice {
    fn new(pages: u64) -> Self {
        let geometry = BlockGeometry::new(BlockDeviceId::new(660), 512, pages * 8, 8, false)
            .expect("geometry");
        let len = usize::try_from(pages * 4096).expect("fits");
        Self {
            geometry,
            bytes: vec![0; len],
        }
    }

    fn range(&self, lba: u64, len: usize) -> std::ops::Range<usize> {
        let start = usize::try_from(lba * 512).expect("fits");
        start..start + len
    }
}

impl BlockDevice for MemDevice {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        _blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let range = self.range(lba, buffer.len());
        buffer.copy_from_slice(&self.bytes[range]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, _blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let range = self.range(lba, buffer.len());
        self.bytes[range].copy_from_slice(buffer);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

/// Hands out pages in order and forgets retired ones: the tree workloads never run out.
struct BumpAllocator {
    next: u64,
}

impl PageAllocator for BumpAllocator {
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
        let page = self.next;
        self.next += 1;
        Ok(page)
    }

    fn retire_pages(&mut self, _pages: &[PageRef]) -> Result<(), SlateError> {
        Ok(())
    }
}

fn key(index: u64) -> [u8; 16] {
    // A fixed permutation of the indices, so inserts land all over the tree.
    let mixed = index.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17);
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&mixed.to_be_bytes());
    key[8..].copy_from_slice(&index.to_be_bytes());
    key
}

fn time<F: FnMut()>(name: &str, mut run: F) {
    let mut samples = Vec::with_capacity(REPEATS);
    for _ in 0..REPEATS {
        let start = Instant::now();
        run();
        samples.push(start.elapsed().as_micros());
    }
    samples.sort_unstable();
    println!(
        "{name:<34} min {:>9} us   median {:>9} us   max {:>9} us",
        samples[0],
        samples[REPEATS / 2],
        samples[REPEATS - 1]
    );
}

fn identity() -> TreeIdentity {
    TreeIdentity::new(TreeId::Security, 0).expect("identity")
}

/// A tree of `RECORDS` records on a fresh device, with its store and allocator.
fn filled_tree() -> (PageIo<MemDevice>, BumpAllocator, BTree) {
    let mut io = PageIo::new(MemDevice::new(TREE_PAGES), TREE_PAGES).expect("io");
    let mut allocator = BumpAllocator {
        next: FIRST_TREE_PAGE,
    };
    let mut tree = BTree::create(&mut io, &mut allocator, identity(), 1).expect("create");
    for index in 0..RECORDS {
        tree.insert(&mut io, &mut allocator, 1, &key(index), &[0x5A; 32])
            .expect("insert");
    }
    (io, allocator, tree)
}

fn formatted_volume() -> MemDevice {
    let mut device = MemDevice::new(VOLUME_PAGES);
    format(
        &mut device,
        &FormatRequest {
            sector_size: 512,
            page_count: VOLUME_PAGES,
            volume_uuid: *b"slatefs-timing!!",
            features: Features::default(),
            unicode_version: 0x000F_0000,
            overwrite: Overwrite::BlankOnly,
        },
    )
    .expect("format");
    device
}

/// `COMMITS` commits of `RECORDS_PER_COMMIT` security records each, through the planner.
fn commit_workload(device: MemDevice) -> MemDevice {
    let mut volume = Volume::mount(device, MountOptions::default()).expect("mount");
    for commit in 0..COMMITS {
        volume
            .commit(|transaction| {
                let record = transaction.volume_record();
                {
                    let parts = transaction.parts();
                    for index in 0..RECORDS_PER_COMMIT {
                        let mut opaque = [0u8; 17];
                        opaque[0] = 0x07;
                        opaque[1..].copy_from_slice(&key(commit * RECORDS_PER_COMMIT + index));
                        parts.security.insert(
                            parts.store,
                            parts.space,
                            parts.generation,
                            &opaque,
                            &[0xA5; 48],
                        )?;
                    }
                }
                transaction.set_volume_record(record)
            })
            .expect("commit");
    }
    volume.into_device()
}

fn main() {
    println!(
        "SlateFS timing: {REPEATS} repeats, {RECORDS} tree records, {COMMITS} commits of \
         {RECORDS_PER_COMMIT} records on {VOLUME_PAGES} pages"
    );

    time("tree insert (4000 records)", || {
        black_box(filled_tree());
    });

    let (mut io, allocator, tree) = filled_tree();
    time("tree lookup (4000 gets)", || {
        for index in 0..RECORDS {
            black_box(tree.get(&mut io, &key(index)).expect("get"));
        }
    });
    time("tree range (full scan)", || {
        let mut cursor = tree
            .range(&mut io, Bound::Unbounded, Bound::Unbounded)
            .expect("range");
        let mut seen = 0u64;
        while let Some(record) = cursor.next(&mut io).expect("next") {
            black_box(record);
            seen += 1;
        }
        assert_eq!(seen, RECORDS);
    });
    time("tree verify", || {
        black_box(tree.verify(&mut io).expect("verify"));
    });
    time("tree remove (2000 records)", || {
        let mut copy = tree;
        let mut allocator = BumpAllocator {
            next: allocator.next,
        };
        for index in (0..RECORDS).step_by(2) {
            copy.remove(&mut io, &mut allocator, 2, &key(index))
                .expect("remove");
        }
        black_box(copy);
    });

    let formatted = formatted_volume();
    time("commit (100 commits via planner)", || {
        black_box(commit_workload(formatted.clone()));
    });

    let committed = commit_workload(formatted);
    time("mount (after 100 commits)", || {
        black_box(Volume::mount(committed.clone(), MountOptions::default()).expect("mount"));
    });
    let mut volume = Volume::mount(committed, MountOptions::default()).expect("mount");
    time("scrub (after 100 commits)", || {
        let report = volume.scrub().expect("scrub");
        assert!(report.is_clean());
    });
}
