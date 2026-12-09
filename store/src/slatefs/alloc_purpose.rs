//! Test hooks only (#719): what the engine is allocating at this moment, so that a test's
//! counting allocator can classify heap blocks by their owner rather than by their size.
//!
//! The engine sets it around its only two page-buffer allocations, and nothing else: a dirty
//! page of the transaction's page plan ([`DIRTY_PAGE`], `StagedStore::write_page`) and a frame
//! of the clean page cache ([`CACHE_FRAME`], `PageCache::insert`). It changes nothing the
//! engine does and is never read by the engine. One process-wide value, so it is meaningful
//! only to a single-threaded measurement (`slatefs_service_memory_stress.rs`).

use core::sync::atomic::{AtomicU8, Ordering};

/// No page buffer is being allocated.
pub const NONE: u8 = 0;
/// A dirty page buffer of the transaction's staged page plan.
pub const DIRTY_PAGE: u8 = 1;
/// A frame of the clean page cache.
pub const CACHE_FRAME: u8 = 2;

static CURRENT: AtomicU8 = AtomicU8::new(NONE);

/// What the engine is allocating now: [`NONE`], [`DIRTY_PAGE`] or [`CACHE_FRAME`].
pub fn current() -> u8 {
    CURRENT.load(Ordering::Relaxed)
}

/// Runs `allocate` (one allocation) with `purpose` set, then clears it.
pub(crate) fn during<T>(purpose: u8, allocate: impl FnOnce() -> T) -> T {
    CURRENT.store(purpose, Ordering::Relaxed);
    let value = allocate();
    CURRENT.store(NONE, Ordering::Relaxed);
    value
}
