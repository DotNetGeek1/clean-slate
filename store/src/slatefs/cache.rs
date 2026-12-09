//! The clean page cache (FS2, #557; `docs/SLATEFS-CORE.md` section 9 and the amendment log).
//!
//! [`PageCache`] is a [`PageStore`] over another store (the volume's [`super::PageIo`]) that
//! keeps validated node pages in memory under a fixed byte budget ([`DEFAULT_CACHE_BYTES`],
//! 4 MiB, unless the caller sets another). It holds clean pages only: the pages a
//! transaction writes stay in its [`super::StagedStore`], bounded on their own by the dirty
//! page plan ([`super::DIRTY_PLAN_BYTES`]).
//!
//! - **Keyed by physical page, checked against the expected [`PageRef`].** A node is filled
//!   only through [`PageStore::read_node`], which carries the reference the parent holds.
//!   A fill runs the validating node reader's reference checks on the bytes before they
//!   are kept (the in-page CRC-32C, the checksum and birth generation the reference
//!   expects, the magic and the page number, `decode_node`'s first checks in its order): a
//!   page that fails is reported with the error `decode_node` gives it and is not cached.
//!   Bytes that pass are exactly the page the reference names as its writer wrote it; the
//!   caller still decodes every page it reads, cached or not, so the record-level checks
//!   run on every read as before. A hit is served only when the entry's birth
//!   generation and checksum are the ones the reference expects; otherwise the entry is
//!   dropped and the page read again, so a cache entry can never turn into a corruption
//!   report, and never stand in for a page the reference does not name.
//! - **Writes invalidate.** A page written through the cache is dropped from it before the
//!   write is issued and is not inserted: every resident page was read back from the device
//!   and validated. A copy-on-write page is written only after its earlier contents were
//!   freed, so this is the only way a resident page can change.
//! - **Nothing is pinned, nothing is lent.** A read copies the page into the caller's
//!   buffer; no caller ever holds a reference into the cache, so evicting any entry at any
//!   time cannot change a page an operation is using.
//! - **Eviction is least recently used**, exactly, over at most `budget / 4096` entries.
//! - Reads that carry no reference ([`PageStore::read_page`]: payload pages, raw reads) go
//!   straight to the store below and are not cached.
//!
//! The cache identifies pages, not objects or roots: it keeps no root alive and no reader
//! epoch, and a volume makes a new one at every mount.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;

use super::codec::PageRef;
use super::geometry::{PageStore, PAGE_SIZE};
use super::node::{check_reference, NodeExpectation};
use super::SlateError;

/// The clean cache's default page budget: 4 MiB, 1024 pages (section 9).
pub const DEFAULT_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// What a [`PageCache`] did so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Node reads served from the cache.
    pub hits: u64,
    /// Node reads that went to the store below (fills, refused fills and refills of stale
    /// entries included).
    pub misses: u64,
    /// Entries dropped to make room.
    pub evictions: u64,
    /// Entries dropped because their page was written.
    pub invalidations: u64,
    /// Fills refused because the page failed validation (reported, not cached).
    pub rejected_fills: u64,
    /// Entries found not to match the reference a reader held, dropped and read again.
    pub stale_entries: u64,
    /// Reads without a reference (payload pages), passed through uncached.
    pub uncached_reads: u64,
    /// Entries dropped because a scrub, reading the device, found their page damaged.
    pub dropped_by_scrub: u64,
    /// Page bytes held now.
    pub resident_bytes: usize,
    /// The most page bytes ever held at once.
    pub peak_bytes: usize,
    /// The page budget: no more than this many page bytes are ever held.
    pub budget_bytes: usize,
}

/// A deliberately broken cache for the negative controls (tests only, `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheFault {
    /// Keeps a page across a write that replaced it and trusts every entry on a hit.
    KeepAcrossWrite,
    /// Caches a page that failed validation and trusts every entry on a hit.
    CacheFailedFill,
}

struct Entry {
    bytes: Box<[u8]>,
    generation: u64,
    checksum: u32,
    tick: u64,
}

/// A bounded clean cache of node pages over `S` (see the module notes).
pub struct PageCache<S> {
    base: S,
    capacity: usize,
    entries: BTreeMap<u64, Entry>,
    /// Use order: tick -> page, oldest first.
    order: BTreeMap<u64, u64>,
    tick: u64,
    stats: CacheStats,
    #[cfg(feature = "test-hooks")]
    fault: Option<CacheFault>,
}

impl<S: PageStore> PageCache<S> {
    /// A cache over `base` holding at most `budget_bytes` of pages (rounded down to whole
    /// pages; under one page the cache is off and every read goes to `base`).
    pub fn new(base: S, budget_bytes: usize) -> Self {
        let capacity = budget_bytes / PAGE_SIZE;
        Self {
            base,
            capacity,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            stats: CacheStats {
                budget_bytes: capacity * PAGE_SIZE,
                ..CacheStats::default()
            },
            #[cfg(feature = "test-hooks")]
            fault: None,
        }
    }

    pub const fn base(&self) -> &S {
        &self.base
    }

    /// The store below. A page write through it would bypass the invalidation, so the
    /// engine uses it only for selector I/O and flushes, which the cache never holds, and
    /// for the scrub's reads ([`PageCache::read_node_from_device`]); it is not public.
    pub(crate) fn base_mut(&mut self) -> &mut S {
        &mut self.base
    }

    /// Reads the node `at` names from the store below, never from the cache, and runs the
    /// reference checks on it, for the scrub: a scrub looks for damage on the device, which a
    /// cached copy would hide. It neither fills the cache nor counts a hit or a miss. A page
    /// that fails is reported with `decode_node`'s error, and if the cache holds a copy of
    /// it, that copy is dropped (`dropped_by_scrub`), so ordinary reads stop working from a
    /// copy the device no longer backs: the next one reads the device and fails closed.
    pub(crate) fn read_node_from_device(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        let checked = self
            .base
            .read_node(at, expect, buffer)
            .and_then(|()| check_reference(buffer, at));
        if let Err(error) = checked {
            if self.remove(at.page).is_some() {
                self.stats.dropped_by_scrub += 1;
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn into_base(self) -> S {
        self.base
    }

    /// The page budget in bytes (whole pages).
    pub const fn budget_bytes(&self) -> usize {
        self.stats.budget_bytes
    }

    pub const fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Whether `page` is held now.
    pub fn is_resident(&self, page: u64) -> bool {
        self.entries.contains_key(&page)
    }

    /// Arms a deliberate fault (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn inject_fault(&mut self, fault: CacheFault) {
        self.fault = Some(fault);
    }

    /// The negative control that keeps pages across writes (always false without
    /// `test-hooks`).
    fn keeps_across_write(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.fault == Some(CacheFault::KeepAcrossWrite)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }

    /// The negative control that caches failed fills (always false without `test-hooks`).
    fn caches_failed_fill(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.fault == Some(CacheFault::CacheFailedFill)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }

    /// Whether a negative control makes hits skip the reference check.
    fn trusts_entries(&self) -> bool {
        self.keeps_across_write() || self.caches_failed_fill()
    }

    fn next_tick(&mut self) -> u64 {
        match self.tick.checked_add(1) {
            Some(tick) => {
                self.tick = tick;
                tick
            }
            // Unreachable in practice (2^64 reads); start the order again rather than
            // let two entries share a tick.
            None => {
                self.entries.clear();
                self.order.clear();
                self.stats.resident_bytes = 0;
                self.tick = 0;
                0
            }
        }
    }

    fn remove(&mut self, page: u64) -> Option<Entry> {
        let entry = self.entries.remove(&page)?;
        self.order.remove(&entry.tick);
        self.stats.resident_bytes = self.entries.len() * PAGE_SIZE;
        Some(entry)
    }

    /// Keeps `bytes`, validated as `at`, evicting the least recently used entry if full.
    fn insert(&mut self, at: PageRef, bytes: &[u8]) {
        if self.capacity == 0 {
            return;
        }
        let mut frame = None;
        if self.entries.len() >= self.capacity {
            if let Some((_, oldest)) = self.order.pop_first() {
                if let Some(entry) = self.entries.remove(&oldest) {
                    frame = Some(entry.bytes);
                    self.stats.evictions += 1;
                }
            }
        }
        #[cfg(feature = "test-hooks")]
        let new_frame = || {
            super::alloc_purpose::during(super::alloc_purpose::CACHE_FRAME, || {
                alloc::vec![0u8; PAGE_SIZE].into_boxed_slice()
            })
        };
        #[cfg(not(feature = "test-hooks"))]
        let new_frame = || alloc::vec![0u8; PAGE_SIZE].into_boxed_slice();
        let mut frame = frame.unwrap_or_else(new_frame);
        frame.copy_from_slice(bytes);
        let tick = self.next_tick();
        indexing(|| self.order.insert(tick, at.page));
        indexing(|| {
            self.entries.insert(
                at.page,
                Entry {
                    bytes: frame,
                    generation: at.generation,
                    checksum: at.checksum,
                    tick,
                },
            )
        });
        self.stats.resident_bytes = self.entries.len() * PAGE_SIZE;
        self.stats.peak_bytes = self.stats.peak_bytes.max(self.stats.resident_bytes);
    }
}

/// An insertion into the cache's index (its entry and recency maps), marked for a test's
/// counting allocator under `test-hooks` (#719); otherwise just the insertion.
#[cfg(feature = "test-hooks")]
fn indexing<T>(insert: impl FnOnce() -> T) -> T {
    super::alloc_purpose::during(super::alloc_purpose::CACHE_INDEX, insert)
}

#[cfg(not(feature = "test-hooks"))]
#[inline(always)]
fn indexing<T>(insert: impl FnOnce() -> T) -> T {
    insert()
}

impl<S: PageStore> PageStore for PageCache<S> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        self.stats.uncached_reads += 1;
        self.base.read_page(page, buffer)
    }

    fn read_node(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        if buffer.len() != PAGE_SIZE {
            return Err(SlateError::InvalidBuffer { len: buffer.len() });
        }
        let trusted = self.trusts_entries();
        if let Some(entry) = self.entries.get(&at.page) {
            if trusted || (entry.generation == at.generation && entry.checksum == at.checksum) {
                buffer.copy_from_slice(&entry.bytes);
                let old = entry.tick;
                let tick = self.next_tick();
                self.order.remove(&old);
                if let Some(entry) = self.entries.get_mut(&at.page) {
                    entry.tick = tick;
                    indexing(|| self.order.insert(tick, at.page));
                }
                self.stats.hits += 1;
                return Ok(());
            }
            self.remove(at.page);
            self.stats.stale_entries += 1;
        }
        self.stats.misses += 1;
        self.base.read_node(at, expect, buffer)?;
        if self.capacity == 0 {
            return Ok(());
        }
        // The fill runs the node reader's reference checks; a page they refuse is reported
        // with the error `decode_node` gives it (it runs the same checks first) and never
        // kept.
        if let Err(error) = check_reference(buffer, at) {
            self.stats.rejected_fills += 1;
            if self.caches_failed_fill() {
                self.insert(at, buffer);
            }
            return Err(error);
        }
        self.insert(at, buffer);
        Ok(())
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        // Dropped before the write is issued, so a failed write leaves no entry behind.
        if !self.keeps_across_write() && self.remove(page).is_some() {
            self.stats.invalidations += 1;
        }
        self.base.write_page(page, buffer)
    }
}
