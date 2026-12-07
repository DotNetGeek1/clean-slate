//! Host timing of the storage engine's hot paths (#660), for comparing optimisation levels.
//!
//! Not run at PR time: CI builds every example (`cargo test`, clippy `--all-targets`) but runs
//! none. Run it by hand, in release, with CI's flags (the `*_force_soft` cfgs keep ChaCha20 and
//! Poly1305 on the software backends the guest uses):
//!
//! ```text
//! RUSTFLAGS="-D warnings --cfg aes_force_soft --cfg chacha20_force_soft --cfg poly1305_force_soft --cfg polyval_force_soft" \
//!   cargo run --release -p clean-slate-store --example hot_paths
//! ```
//!
//! What it measures: CPU time of the engine's own code on this host, over an in-memory block
//! device, so no disk latency and no guest. Each case runs once to warm up, then
//! [`SAMPLES`] timed samples of a fixed amount of work; it prints the median, minimum and
//! maximum per operation. Compare levels on one machine, in one sitting, with nothing else
//! running: the spread between samples is the noise floor, and a difference smaller than it
//! means nothing. The example sees the store's dev-dependency features (`test-hooks`, which
//! adds a few fault-check branches to the planner and volume), the same at every level.

use std::hint::black_box;
use std::ops::Bound;
use std::time::Instant;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_store::slatefs::crypto::{
    open_extent, seal_extent, CryptoError, EntropyError, EntropySource, ExtentIdentity,
    ExtentPlace, KeyProvider, EXTENT_BYTES, KEY_BYTES,
};
use clean_slate_store::slatefs::{
    crc32c, format, BTree, Features, FormatRequest, MountOptions, Overwrite, PageAllocator,
    PageRef, PageStore, SlateError, TreeId, TreeIdentity, Volume, FIRST_TREE_PAGE, PAGE_SIZE,
};
use clean_slate_store::ObjectStore;

/// Timed samples per case, after one warm-up run.
const SAMPLES: usize = 9;

/// Times `work` (which does `ops` operations) and prints nanoseconds per operation.
fn bench(name: &str, ops: u64, mut work: impl FnMut()) {
    work();
    let mut per_op: Vec<f64> = (0..SAMPLES)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed().as_nanos() as f64 / ops as f64
        })
        .collect();
    per_op.sort_by(f64::total_cmp);
    let median = per_op[SAMPLES / 2];
    let (min, max) = (per_op[0], per_op[SAMPLES - 1]);
    let spread = (max - min) / median * 100.0;
    println!("{name:<34} median {median:>12.1} ns/op  min {min:>12.1}  max {max:>12.1}  spread {spread:>5.1}%");
}

/// Deterministic keys (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Pages in memory, for the tree on its own.
struct MemoryPages(Vec<Vec<u8>>);

impl PageStore for MemoryPages {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        buffer.copy_from_slice(&self.0[page as usize]);
        Ok(())
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        let page = page as usize;
        if self.0.len() <= page {
            self.0.resize(page + 1, vec![0; PAGE_SIZE]);
        }
        self.0[page].copy_from_slice(buffer);
        Ok(())
    }
}

/// Never reuses a page, so the tree alone is timed, not an allocator.
struct Bump(u64);

impl PageAllocator for Bump {
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
        self.0 += 1;
        Ok(self.0)
    }

    fn retire_pages(&mut self, _pages: &[PageRef]) -> Result<(), SlateError> {
        Ok(())
    }
}

struct Secret([u8; KEY_BYTES]);

impl KeyProvider for Secret {
    fn volume_secret(&self, _epoch: u32, secret: &mut [u8; KEY_BYTES]) -> Result<(), CryptoError> {
        secret.copy_from_slice(&self.0);
        Ok(())
    }

    fn destroy_epoch(&mut self, _epoch: u32) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl EntropySource for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(out.len())
    }
}

fn device(sector: u32, pages: u64) -> FakeBlockDevice {
    let per_page = 4096 / sector;
    let geometry = BlockGeometry::new(
        BlockDeviceId::new(660),
        sector,
        pages * u64::from(per_page),
        per_page,
        false,
    )
    .expect("geometry");
    FakeBlockDevice::new(geometry).expect("device")
}

fn crc_pages() {
    let page: Vec<u8> = (0..PAGE_SIZE).map(|i| (i * 7) as u8).collect();
    bench("crc32c, one 4 KiB page", 4096, || {
        for _ in 0..4096 {
            black_box(crc32c(black_box(&page)));
        }
    });
}

const TREE_KEYS: u64 = 4096;

fn tree_with_keys() -> (MemoryPages, Bump, BTree, Vec<[u8; 9]>) {
    let mut store = MemoryPages(Vec::new());
    let mut alloc = Bump(FIRST_TREE_PAGE);
    let identity = TreeIdentity::new(TreeId::DatasetData, 1).expect("identity");
    let mut tree = BTree::create(&mut store, &mut alloc, identity, 1).expect("create");
    let mut rng = Rng(1);
    let keys: Vec<[u8; 9]> = (0..TREE_KEYS)
        .map(|_| {
            let mut key = [0x02u8; 9];
            key[1..].copy_from_slice(&rng.next().to_be_bytes());
            key
        })
        .collect();
    for key in &keys {
        tree.insert(&mut store, &mut alloc, 2, key, &[0x5A; 48])
            .expect("insert");
    }
    (store, alloc, tree, keys)
}

fn tree_paths() {
    bench("B+ tree insert (4096 keys, 48 B)", TREE_KEYS, || {
        black_box(tree_with_keys());
    });
    let (mut store, _alloc, tree, keys) = tree_with_keys();
    bench("B+ tree lookup", TREE_KEYS, || {
        for key in &keys {
            black_box(tree.get(&mut store, key).expect("get"));
        }
    });
    bench("B+ tree range, full scan", TREE_KEYS, || {
        let mut cursor = tree
            .range(&mut store, Bound::Unbounded, Bound::Unbounded)
            .expect("range");
        while let Some(record) = cursor.next(&mut store).expect("next") {
            black_box(record);
        }
    });
}

const COMMITS: u64 = 64;

/// Commits of 16 records and 4 payload pages each, through the planner and the three-flush
/// commit, on a 4096-page volume of 512-byte sectors.
fn volume_commits() {
    bench("Volume::commit (16 rec + 4 pages)", COMMITS, || {
        let mut disk = device(512, 4096);
        format(
            &mut disk,
            &FormatRequest {
                sector_size: 512,
                page_count: 4096,
                volume_uuid: *b"hot-paths-bench!",
                features: Features::default(),
                unicode_version: 1,
                overwrite: Overwrite::BlankOnly,
            },
        )
        .expect("format");
        let mut volume = Volume::mount(disk, MountOptions::default()).expect("mount");
        let mut rng = Rng(7);
        let payload = vec![0xA5u8; PAGE_SIZE];
        for _ in 0..COMMITS {
            volume
                .commit(|tx| {
                    let generation = tx.generation();
                    let parts = tx.parts();
                    for index in 0..16u64 {
                        let mut key = [0x07u8; 9];
                        key[1..].copy_from_slice(&rng.next().to_be_bytes());
                        if index < 4 {
                            let page = parts.space.allocate_payload_page()?;
                            parts.store.write_page(page, &payload)?;
                        }
                        parts.security.insert(
                            parts.store,
                            parts.space,
                            generation,
                            &key,
                            &[index as u8; 40],
                        )?;
                    }
                    Ok(())
                })
                .expect("commit");
        }
        black_box(volume.generation());
    });
}

const EXTENTS: u64 = 256;

fn extent_crypto() {
    let provider = Secret([0x42; KEY_BYTES]);
    let identity = ExtentIdentity {
        volume_uuid: [1; 16],
        dataset: 1,
        extent: 1,
    };
    let place = ExtentPlace {
        object: 1,
        page_index: 0,
    };
    let plain = [0x33u8; EXTENT_BYTES];
    let mut sealed = [0u8; EXTENT_BYTES];
    let mut rng = Rng(3);
    bench("seal_extent, 4 KiB", EXTENTS, || {
        for _ in 0..EXTENTS {
            black_box(
                seal_extent(
                    &provider,
                    1,
                    &mut rng,
                    &identity,
                    place,
                    &plain,
                    &mut sealed,
                )
                .expect("seal"),
            );
        }
    });
    let record = seal_extent(
        &provider,
        1,
        &mut rng,
        &identity,
        place,
        &plain,
        &mut sealed,
    )
    .expect("seal");
    let mut opened = [0u8; EXTENT_BYTES];
    bench("open_extent, 4 KiB", EXTENTS, || {
        for _ in 0..EXTENTS {
            open_extent(&provider, &identity, place, &record, &sealed, &mut opened).expect("open");
            black_box(&opened);
        }
    });
}

const SAVES: u64 = 32;

/// The v4 store as it ships: a home of 32 objects (1 to 32 KiB), then saves of one 16 KiB
/// document, each a write and a commit.
fn v4_saves() {
    bench("v4 ObjectStore save (16 KiB, 32 obj)", SAVES, || {
        let mut store = ObjectStore::format(device(512, 4096)).expect("format");
        for id in 1..=32u64 {
            let bytes = vec![id as u8; 1024 * id as usize];
            store
                .write_object(id, &format!("object-{id}"), &bytes)
                .expect("write");
        }
        store.commit().expect("commit");
        let document = vec![0x5Au8; 16 * 1024];
        for save in 0..SAVES {
            let mut bytes = document.clone();
            bytes[0] = save as u8;
            store.write_object(5, "object-5", &bytes).expect("save");
            store.commit().expect("commit");
        }
        black_box(store.committed_generation());
    });
}

fn main() {
    println!("hot_paths (#660): host CPU time, in-memory device, {SAMPLES} samples per case");
    crc_pages();
    tree_paths();
    volume_commits();
    extent_crypto();
    v4_saves();
}
