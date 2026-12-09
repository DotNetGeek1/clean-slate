//! Test hooks only (#719): what the engine is allocating at this moment, so that a test's
//! counting allocator can classify heap blocks by their owner rather than by their size.
//!
//! The engine sets it around a few allocations and nothing else: a dirty page of the
//! transaction's page plan ([`DIRTY_PAGE`], `StagedStore::write_page`), a frame of the clean
//! page cache ([`CACHE_FRAME`], `PageCache::insert`), the nodes of the cache's index
//! ([`CACHE_INDEX`], the cache's three index insertions), a node's encode buffer
//! ([`NODE_ENCODE`], `encode_node`), and the service's copy of a write request's data
//! ([`PAYLOAD`], `slatefs_service`). It changes nothing the engine does and is never read by
//! the engine. One process-wide value, so it is meaningful only to a single-threaded
//! measurement (`slatefs_service_memory_stress.rs`).

use core::sync::atomic::{AtomicU8, Ordering};

/// Nothing marked is being allocated.
pub const NONE: u8 = 0;
/// A dirty page buffer of the transaction's staged page plan.
pub const DIRTY_PAGE: u8 = 1;
/// A frame of the clean page cache.
pub const CACHE_FRAME: u8 = 2;
/// A node of the clean page cache's index (its entry and recency maps).
pub const CACHE_INDEX: u8 = 3;
/// The page buffer a tree node is encoded into before it is written.
pub const NODE_ENCODE: u8 = 4;
/// The storage service's copy of a write request's data, the payload the coordinator holds.
pub const PAYLOAD: u8 = 5;

static CURRENT: AtomicU8 = AtomicU8::new(NONE);

/// What the engine is allocating now: one of the values above.
pub fn current() -> u8 {
    CURRENT.load(Ordering::Relaxed)
}

/// Puts the previous value back when dropped, so an early return or a panic in the marked
/// call cannot leave the marker set.
struct Restore(u8);

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.store(self.0, Ordering::Relaxed);
    }
}

/// Runs `allocate` with `purpose` set, then restores the value before it.
pub(crate) fn during<T>(purpose: u8, allocate: impl FnOnce() -> T) -> T {
    let _restore = Restore(CURRENT.swap(purpose, Ordering::Relaxed));
    allocate()
}
