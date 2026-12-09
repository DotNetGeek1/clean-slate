//! #718: open latency, disk reads and peak heap of the coordinator's three entry points at
//! growing outcome-record backlogs. A measurement that prints, like the other host
//! measurements; it asserts only that every open succeeds and sees the backlog it was built
//! with. Every figure it prints is MEASURED on the host that runs it (wall time is that host's,
//! and noisy). It uses only the coordinator API that existed before #718, so the same file
//! measures the code before and after.
//!
//! Each volume holds k boots of 1,024 recorded sessions (built through the engine, retirement
//! held back): `resume` and `read_only` at epoch k see (k − 2) × 1,024 records older than the
//! previous boot, `start_boot` (epoch k + 1) sees (k − 1) × 1,024. Each open runs on a fresh
//! copy of the disk, freshly mounted (read-only for `read_only`); the I/O counted is the open's
//! own, after the mount. Time and I/O are taken with the service's 4 MiB cache; the peak heap
//! (bytes requested on this thread above what was live before the call, the coordinator it
//! returns included) in a separate open with no page cache, so cached pages do not hide it.

mod outcome_backlog;

use std::time::{Duration, Instant};

use clean_slate_store::slatefs::{Coordinator, CoordinatorOptions, MountOptions, Volume};
use clean_slate_store::slatefs_service::{ServiceNames, SERVICE_CACHE_BYTES};
use outcome_backlog::{backlog_volumes, measure, Counting, Ram};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Backlogs measured (records older than the previous boot, as `resume` sees them).
const BACKLOGS: [u64; 5] = [0, 1024, 4096, 16_384, 40_960];
/// Runs of each open; the table gives the median and the fastest.
const RUNS: usize = 3;

#[derive(Clone, Copy)]
enum Entry {
    StartBoot,
    Resume,
    ReadOnly,
}

struct Sample {
    time: Duration,
    reads: u64,
    read_bytes: u64,
    writes: u64,
    retiring: usize,
    peak: usize,
}

fn open(disk: &Ram, epoch: u64, entry: Entry, cache: usize) -> Sample {
    let read_only = matches!(entry, Entry::ReadOnly);
    let volume = Volume::mount_with_cache(disk.clone(), MountOptions { read_only }, cache).unwrap();
    assert_eq!(volume.volume_record().boot_epoch, epoch);
    // Counted from here: the open's own I/O.
    let (reads0, bytes0, writes0) = {
        let d = volume.device();
        (d.reads, d.read_bytes, d.writes)
    };
    let started = Instant::now();
    let (coord, heap) = measure(|| {
        match entry {
            Entry::StartBoot => {
                Coordinator::start_boot(volume, ServiceNames, CoordinatorOptions::default())
            }
            Entry::Resume => {
                Coordinator::resume(volume, ServiceNames, CoordinatorOptions::default(), epoch)
            }
            Entry::ReadOnly => Coordinator::read_only(volume, ServiceNames),
        }
        .unwrap()
    });
    let time = started.elapsed();
    let d = coord.volume().device();
    Sample {
        time,
        reads: d.reads - reads0,
        read_bytes: d.read_bytes - bytes0,
        writes: d.writes - writes0,
        retiring: coord.retiring(),
        peak: heap.peak,
    }
}

#[test]
fn open_latency_disk_reads_and_peak_heap_at_growing_backlogs() {
    let epochs: Vec<u64> = BACKLOGS.iter().map(|backlog| backlog / 1024 + 2).collect();
    let started = Instant::now();
    let volumes = backlog_volumes(&epochs);
    eprintln!(
        "MEASURED: built {} volumes (up to {} boots of 1,024 records) in {:.2?}",
        volumes.len(),
        epochs.last().unwrap(),
        started.elapsed()
    );
    eprintln!(
        "MEASURED open latency (wall, median / fastest of {RUNS}, 4 MiB cache), the open's own \
         device I/O, and its peak heap with no cache ({} build):",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    eprintln!(
        "| Records older than the previous boot | Entry | Median | Fastest | Read calls | Bytes read | Writes | Peak heap (B) |"
    );
    eprintln!("|---|---|---|---|---|---|---|---|");
    for (epoch, disk) in &volumes {
        for (entry, name, backlog) in [
            (Entry::StartBoot, "start_boot", (epoch - 1) * 1024),
            (Entry::Resume, "resume", (epoch - 2) * 1024),
            (Entry::ReadOnly, "read_only", (epoch - 2) * 1024),
        ] {
            let mut samples: Vec<Sample> = (0..RUNS)
                .map(|_| open(disk, *epoch, entry, SERVICE_CACHE_BYTES))
                .collect();
            for sample in &samples {
                assert_eq!(sample.retiring as u64, backlog, "{name} at epoch {epoch}");
            }
            samples.sort_by_key(|sample| sample.time);
            let median = &samples[RUNS / 2];
            let uncached = open(disk, *epoch, entry, 0);
            eprintln!(
                "| {backlog} | {name} | {:.2?} | {:.2?} | {} | {} | {} | {} |",
                median.time,
                samples[0].time,
                median.reads,
                median.read_bytes,
                median.writes,
                uncached.peak
            );
        }
    }
}
