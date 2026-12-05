//! Allocation and transaction space planning (section 6, up to "Commit and mount").
//!
//! [`AllocatorState`] is the allocator's part of a published generation N: the free-extent
//! tree F(N), the deferred-free list R(N) and the space counters. A [`SpaceTransaction`]
//! forms generation N + 1 from it, and [`SpaceTransaction::plan`] runs the five steps of
//! the specification:
//!
//! 1. The caller stages its data and security mutations through the transaction, which is
//!    the [`PageAllocator`] of those trees: new pages are reserved lowest-first from F(N),
//!    replaced pages are collected. Payload pages come from
//!    [`SpaceTransaction::allocate_payload_page`] and leave via
//!    [`SpaceTransaction::free_payload_page`].
//! 2. `plan` reserves a scratch pool of [`INITIAL_POOL_PAGES`] more pages from what is left
//!    of F(N), and computes the proposed free set: F(N) minus everything reserved, plus
//!    R(N)'s ranges, coalesced.
//! 3. It copies the free tree's paths to that set, taking every new node from the pool and
//!    from nowhere else. If the pool runs dry it throws that attempt away and starts again
//!    from F(N) with a pool twice the size, up to [`MAX_METADATA_PAGES`] metadata pages in
//!    all, and otherwise fails with [`SlateError::TransactionTooLarge`].
//! 4. It builds R(N + 1) from the pages the transaction retired, the free-tree nodes it
//!    replaced, R(N)'s own list nodes and every pool page it did not use, on list nodes
//!    taken from the rest of the pool (repeating the count until it is stable).
//! 5. It checks the sets: what left the free set is exactly what was allocated plus the
//!    unused pool; allocated, retired and free pages are disjoint, both in memory and by
//!    lookups in the new free tree; every staged page is an allocated one; and the counters
//!    add up with checked arithmetic.
//!
//! **No recursion.** The allocator never allocates for itself. Every page the new free tree
//! and list need comes from the pool, which was taken out of the proposed free set *before*
//! the tree is built, and the pool's allocator ([`PoolAllocator`]) holds nothing but the
//! pool: it cannot reach F(N) or the transaction's own reservations, so building F(N + 1)
//! cannot change the set it is recording. A pool page the tree did not use is retired
//! rather than freed, because the tree is already built by then.
//!
//! **Generation rule.** New pages come only from F(N), which never holds R(N)'s pages. R(N)
//! enters the free set of N + 1 in step 2, after every reservation, so its pages cannot be
//! allocated in N + 1; F(N + 1) holds them and N + 2 may reuse them. `plan` also checks
//! that nothing taken overlaps R(N).
//!
//! **Nothing is written before the plan is complete.** Every tree mutation of the
//! transaction writes into a [`StagedStore`], which keeps its pages in memory. A budget or
//! space failure ([`SlateError::NoSpace`], [`SlateError::TransactionTooLarge`]) or any other
//! error leaves the device untouched; the caller drops the transaction and its staged
//! store. Publication (#541) writes the staged pages, flushes and writes the selector, and
//! allocates nothing.
//!
//! Budgets: payload allocation must leave [`EMERGENCY_HEADROOM_PAGES`] free pages for
//! metadata, so a transaction that only frees can still commit on a volume payload has
//! filled; a transaction allocates at most [`MAX_PAYLOAD_PAGES`] payload pages, frees at
//! most as many, and holds at most [`MAX_METADATA_PAGES`] new metadata pages including the
//! pool.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::Bound;

use super::codec::PageRef;
use super::deferred::{
    deferred_nodes_needed, encode_deferred_list, read_deferred_list, DeferredList,
};
use super::free_tree::{
    decode_free_record, free_range_at_or_below, free_range_key, free_range_value,
    free_tree_identity, free_tree_overlaps, read_free_tree,
};
use super::geometry::{PageStore, FIRST_TREE_PAGE, PAGE_SIZE, SELECTOR_SLOTS};
use super::space::PageRanges;
use super::tree::{BTree, PageAllocator};
use super::{Corruption, GeometryError, SlateError};

/// Free pages closed to payload allocation, kept for the metadata of a transaction that
/// frees space.
pub const EMERGENCY_HEADROOM_PAGES: u64 = 64;
/// Payload pages one transaction may allocate, and payload pages it may free.
pub const MAX_PAYLOAD_PAGES: u64 = 64;
/// New metadata pages one transaction may hold, the allocator's pool included.
pub const MAX_METADATA_PAGES: u64 = 256;
/// The first size of the allocator's scratch pool.
pub const INITIAL_POOL_PAGES: u64 = 16;
/// The most pages one transaction can take from the free tree: every allocation is lowest
/// first, so these are the lowest free pages of F(N).
pub const CANDIDATE_PAGES: u64 = MAX_METADATA_PAGES + MAX_PAYLOAD_PAGES;

fn count(len: usize) -> Result<u64, SlateError> {
    Ok(u64::try_from(len).map_err(|_| GeometryError::AddressOverflow)?)
}

fn accounting() -> SlateError {
    Corruption::SpaceAccounting.into()
}

/// The allocator's counters for one generation, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceCounters {
    pub page_count: u64,
    /// In the free tree.
    pub free: u64,
    /// In the deferred-free list: unreachable from the current roots, not reusable yet.
    pub retired: u64,
    /// Neither selector, free nor retired: held by the current roots (metadata, payload,
    /// the free tree's and the list's own nodes).
    pub used: u64,
    /// Free pages closed to payload: the emergency metadata headroom.
    pub reserve: u64,
    /// Free pages payload may still take.
    pub payload_available: u64,
}

impl SpaceCounters {
    fn new(page_count: u64, free: u64, retired: u64) -> Result<Self, SlateError> {
        let used = page_count
            .checked_sub(SELECTOR_SLOTS)
            .and_then(|pages| pages.checked_sub(free))
            .and_then(|pages| pages.checked_sub(retired))
            .ok_or_else(accounting)?;
        let reserve = free.min(EMERGENCY_HEADROOM_PAGES);
        Ok(Self {
            page_count,
            free,
            retired,
            used,
            reserve,
            payload_available: free - reserve,
        })
    }
}

/// The allocator's part of a published generation: F(N), R(N) and the counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocatorState {
    page_count: u64,
    generation: u64,
    free_root: PageRef,
    deferred_head: PageRef,
    counters: SpaceCounters,
}

impl AllocatorState {
    /// Reads and checks the free tree and the deferred-free list of generation `generation`
    /// (from its selector) and counts them. Refuses a free range that is also retired, a
    /// list node that is free, and a free-tree node that is free or retired.
    pub fn open<S: PageStore>(
        store: &mut S,
        page_count: u64,
        generation: u64,
        free_root: PageRef,
        deferred_head: PageRef,
    ) -> Result<Self, SlateError> {
        let free = read_free_tree(store, free_root, page_count)?;
        let deferred = read_deferred_list(store, deferred_head, generation, page_count)?;
        for range in deferred.ranges.ranges() {
            if free.ranges.overlaps(range.start, range.count)? {
                return Err(Corruption::DuplicatePage.into());
            }
        }
        for node in &deferred.nodes {
            if free.ranges.contains(node.page) || free.nodes.contains(node.page) {
                return Err(Corruption::DuplicatePage.into());
            }
        }
        for node in free.nodes.ranges() {
            if free.ranges.overlaps(node.start, node.count)?
                || deferred.ranges.overlaps(node.start, node.count)?
            {
                return Err(Corruption::DuplicatePage.into());
            }
        }
        Ok(Self {
            page_count,
            generation,
            free_root,
            deferred_head,
            counters: SpaceCounters::new(page_count, free.ranges.pages(), deferred.ranges.pages())?,
        })
    }

    pub const fn page_count(&self) -> u64 {
        self.page_count
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The free-extent tree root for the selector.
    pub const fn free_root(&self) -> PageRef {
        self.free_root
    }

    /// The deferred-free list head for the selector (null when the list is empty).
    pub const fn deferred_head(&self) -> PageRef {
        self.deferred_head
    }

    pub const fn counters(&self) -> SpaceCounters {
        self.counters
    }
}

/// A [`PageStore`] that keeps every write in memory over a read-only base store. Reads see
/// the staged page if there is one. A transaction's trees write through it, so nothing
/// reaches the device until [`StagedStore::publish`].
pub struct StagedStore<'a, S> {
    base: &'a mut S,
    pages: BTreeMap<u64, Vec<u8>>,
}

impl<'a, S: PageStore> StagedStore<'a, S> {
    pub fn new(base: &'a mut S) -> Self {
        Self {
            base,
            pages: BTreeMap::new(),
        }
    }

    pub fn is_staged(&self, page: u64) -> bool {
        self.pages.contains_key(&page)
    }

    /// The pages written so far.
    pub fn staged_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.pages.keys().copied()
    }

    fn discard(&mut self, page: u64) {
        self.pages.remove(&page);
    }

    /// Writes every staged page to the base store in page order and returns how many.
    /// Publication calls it only with a successful [`CommitPlan`]; it does not flush.
    pub fn publish(self) -> Result<usize, SlateError> {
        let written = self.pages.len();
        for (page, bytes) in self.pages {
            self.base.write_page(page, &bytes)?;
        }
        Ok(written)
    }
}

impl<S: PageStore> PageStore for StagedStore<'_, S> {
    fn read_page(&mut self, page: u64, buffer: &mut [u8]) -> Result<(), SlateError> {
        match self.pages.get(&page) {
            Some(bytes) => {
                if buffer.len() != PAGE_SIZE {
                    return Err(SlateError::InvalidBuffer { len: buffer.len() });
                }
                buffer.copy_from_slice(bytes);
                Ok(())
            }
            None => self.base.read_page(page, buffer),
        }
    }

    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        if buffer.len() != PAGE_SIZE {
            return Err(SlateError::InvalidBuffer { len: buffer.len() });
        }
        if page < FIRST_TREE_PAGE {
            return Err(GeometryError::SelectorPage(page).into());
        }
        self.pages.insert(page, buffer.to_vec());
        Ok(())
    }
}

/// What a transaction holds so far, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionCounters {
    /// New metadata pages in use (data, security and directory nodes).
    pub metadata: u64,
    /// New payload pages in use.
    pub payload: u64,
    /// Pages of generation N or older this transaction released (replaced nodes, freed
    /// payload); they go to R(N + 1).
    pub retired: u64,
    /// Payload pages of generation N or older freed.
    pub freed_payload: u64,
    /// Pages taken from F(N) and released again in this transaction, never reachable from
    /// any root; reused first, and free again in F(N + 1) if unused.
    pub transient: u64,
    /// Pages taken from F(N) so far.
    pub taken: u64,
}

/// The allocator of one transaction forming generation N + 1 from an [`AllocatorState`] of
/// generation N. It is the [`PageAllocator`] for the data, security and directory trees.
///
/// If any tree operation or allocation fails, drop the transaction and its staged store:
/// nothing has been written.
#[derive(Clone, Debug)]
pub struct SpaceTransaction {
    state: AllocatorState,
    generation: u64,
    /// The lowest free pages of F(N) not taken yet.
    candidates: PageRanges,
    /// Every page taken from F(N).
    taken: PageRanges,
    metadata: BTreeSet<u64>,
    payload: BTreeSet<u64>,
    transient: BTreeSet<u64>,
    retired: PageRanges,
    freed_payload: u64,
}

impl SpaceTransaction {
    /// Starts generation N + 1: reads the lowest [`CANDIDATE_PAGES`] free pages of F(N),
    /// which is every page this transaction can take.
    pub fn begin<S: PageStore>(store: &mut S, state: &AllocatorState) -> Result<Self, SlateError> {
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(GeometryError::AddressOverflow)?;
        let tree = BTree::open(free_tree_identity()?, state.free_root)?;
        let mut candidates = PageRanges::new();
        let mut cursor = tree.range(store, Bound::Unbounded, Bound::Unbounded)?;
        while candidates.pages() < CANDIDATE_PAGES {
            let Some(record) = cursor.next(store)? else {
                break;
            };
            let range = decode_free_record(&record.key, &record.value, state.page_count)?;
            let wanted = CANDIDATE_PAGES - candidates.pages();
            candidates.insert(range.start, range.count.min(wanted))?;
        }
        Ok(Self {
            state: *state,
            generation,
            candidates,
            taken: PageRanges::new(),
            metadata: BTreeSet::new(),
            payload: BTreeSet::new(),
            transient: BTreeSet::new(),
            retired: PageRanges::new(),
            freed_payload: 0,
        })
    }

    /// The generation this transaction forms (N + 1): the birth generation of its nodes.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The state this transaction started from.
    pub const fn base(&self) -> &AllocatorState {
        &self.state
    }

    pub fn counters(&self) -> Result<TransactionCounters, SlateError> {
        Ok(TransactionCounters {
            metadata: count(self.metadata.len())?,
            payload: count(self.payload.len())?,
            retired: self.retired.pages(),
            freed_payload: self.freed_payload,
            transient: count(self.transient.len())?,
            taken: self.taken.pages(),
        })
    }

    /// A page released earlier in this transaction, else the lowest untaken page of F(N).
    fn take_page(&mut self) -> Result<u64, SlateError> {
        match self.transient.pop_first() {
            Some(page) => Ok(page),
            None => self.take_fresh_page(),
        }
    }

    /// The lowest untaken page of F(N).
    fn take_fresh_page(&mut self) -> Result<u64, SlateError> {
        let page = self.candidates.pop_first().ok_or(SlateError::NoSpace)?;
        self.taken.insert(page, 1)?;
        Ok(page)
    }

    /// A page for one payload extent of this transaction. Refuses with
    /// [`SlateError::TransactionTooLarge`] past [`MAX_PAYLOAD_PAGES`], and with
    /// [`SlateError::NoSpace`] when a fresh page would leave fewer than
    /// [`EMERGENCY_HEADROOM_PAGES`] pages of F(N) for metadata.
    pub fn allocate_payload_page(&mut self) -> Result<u64, SlateError> {
        if count(self.payload.len())? >= MAX_PAYLOAD_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        if self.transient.is_empty() {
            let left = self
                .state
                .counters
                .free
                .checked_sub(self.taken.pages())
                .and_then(|free| free.checked_sub(1));
            if left.is_none_or(|left| left < EMERGENCY_HEADROOM_PAGES) {
                return Err(SlateError::NoSpace);
            }
        }
        let page = self.take_page()?;
        self.payload.insert(page);
        Ok(page)
    }

    /// Releases a payload page: one allocated by this transaction becomes free again at
    /// once; one of generation N or older is retired into R(N + 1), at most
    /// [`MAX_PAYLOAD_PAGES`] per transaction. Freeing a page that is free, already retired
    /// or outside the volume fails with [`SlateError::InvalidRetirement`].
    pub fn free_payload_page(&mut self, page: u64) -> Result<(), SlateError> {
        if self.payload.remove(&page) {
            self.transient.insert(page);
            return Ok(());
        }
        self.check_old_page(page)?;
        if self.freed_payload >= MAX_PAYLOAD_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        self.retired.insert(page, 1)?;
        self.freed_payload += 1;
        Ok(())
    }

    /// A page this transaction did not create, may release: inside the volume, not a
    /// selector, not free in F(N) as far as this transaction can see, not taken by it and
    /// not released already. `plan` checks the rest of F(N) and R(N).
    fn check_old_page(&self, page: u64) -> Result<(), SlateError> {
        if page < FIRST_TREE_PAGE
            || page >= self.state.page_count
            || self.taken.contains(page)
            || self.candidates.contains(page)
            || self.retired.contains(page)
        {
            return Err(SlateError::InvalidRetirement { page });
        }
        Ok(())
    }

    /// Runs steps 2 to 5 and returns the plan to publish. `store` must be the staged store
    /// every mutation of this transaction wrote through. On any error nothing has been
    /// written to the device: drop the store.
    pub fn plan<S: PageStore>(
        mut self,
        store: &mut StagedStore<'_, S>,
    ) -> Result<CommitPlan, SlateError> {
        let page_count = self.state.page_count;
        // Pages released again in this transaction were never reachable from any root:
        // their bytes are not published.
        for page in &self.transient {
            store.discard(*page);
        }
        for page in store.staged_pages() {
            if !self.metadata.contains(&page) && !self.payload.contains(&page) {
                return Err(SlateError::InvalidAllocation { page });
            }
        }
        for page in &self.metadata {
            if !store.is_staged(*page) {
                return Err(SlateError::InvalidAllocation { page: *page });
            }
        }

        let previous = read_deferred_list(
            store,
            self.state.deferred_head,
            self.state.generation,
            page_count,
        )?;
        let old_free = BTree::open(free_tree_identity()?, self.state.free_root)?;
        // The generation rule: everything taken came from F(N), so none of it is in R(N).
        let previous_nodes = previous.node_pages()?;
        for range in previous.ranges.ranges().chain(previous_nodes.ranges()) {
            if self.taken.overlaps(range.start, range.count)? {
                return Err(accounting());
            }
            if let Some(both) = self.retired.intersection(range.start, range.count)?.first() {
                return Err(SlateError::InvalidRetirement { page: both.start });
            }
        }
        // A page this transaction retires was in use in N: it is not free in F(N).
        for range in self.retired.ranges() {
            if free_tree_overlaps(&old_free, store, range, page_count)? {
                return Err(SlateError::InvalidRetirement { page: range.start });
            }
        }

        let ceiling = MAX_METADATA_PAGES
            .checked_sub(count(self.metadata.len())?)
            .ok_or(SlateError::TransactionTooLarge)?;
        let mut target = INITIAL_POOL_PAGES.min(ceiling);
        let mut pool = BTreeSet::new();
        let mut attempts = 0u32;
        loop {
            attempts = attempts.checked_add(1).ok_or_else(accounting)?;
            // Fresh pages only: a page released in this transaction goes straight back to
            // F(N + 1), whereas an unused pool page is retired.
            while count(pool.len())? < target {
                pool.insert(self.take_fresh_page()?);
            }
            for page in &pool {
                store.discard(*page);
            }
            if let Some(plan) = self.attempt(store, &previous, &old_free, &pool, attempts)? {
                return Ok(plan);
            }
            if target >= ceiling {
                return Err(SlateError::TransactionTooLarge);
            }
            target = target.saturating_mul(2).min(ceiling);
        }
    }

    /// Steps 2 to 5 with one pool. `None` means the pool was too small.
    fn attempt<S: PageStore>(
        &self,
        store: &mut StagedStore<'_, S>,
        previous: &DeferredList,
        old_free: &BTree,
        pool: &BTreeSet<u64>,
        attempts: u32,
    ) -> Result<Option<CommitPlan>, SlateError> {
        let page_count = self.state.page_count;
        // Step 2: everything taken leaves the free set, except pages released again (the
        // pool is already in `taken`); R(N) joins it.
        let mut removed = self.taken.clone();
        for page in &self.transient {
            removed.remove(*page, 1)?;
        }

        // Step 3: the free tree's new paths, from the pool only.
        let mut pool_allocator = PoolAllocator {
            available: pool.clone(),
            handed_out: BTreeSet::new(),
            replaced: Vec::new(),
            generation: self.generation,
            exhausted: false,
        };
        let mut free_tree = *old_free;
        match rebuild_free_tree(
            &mut free_tree,
            store,
            &mut pool_allocator,
            self.generation,
            &removed,
            &previous.ranges,
            page_count,
        ) {
            Ok(()) => {}
            Err(SlateError::NoSpace) if pool_allocator.exhausted => return Ok(None),
            Err(error) => return Err(error),
        }

        // Step 4: R(N + 1) on the rest of the pool.
        let mut retired = self.retired.clone();
        for node in &previous.nodes {
            retired.insert(node.page, 1)?;
        }
        for node in &pool_allocator.replaced {
            retired.insert(node.page, 1)?;
        }
        let spare: Vec<u64> = pool_allocator.available.iter().copied().collect();
        let Some((list_pages, next_retired)) = fit_list(&retired, &spare)? else {
            return Ok(None);
        };
        for page in &spare {
            store.discard(*page);
        }
        let (deferred_head, list_nodes) =
            encode_deferred_list(&next_retired, list_pages, self.generation)?;
        for (page, bytes) in &list_nodes {
            store.write_page(*page, bytes)?;
        }

        // Step 5: validate the sets.
        let mut free_tree_pages = PageRanges::new();
        for page in &pool_allocator.handed_out {
            free_tree_pages.insert(*page, 1)?;
        }
        let mut list_set = PageRanges::new();
        for page in list_pages {
            list_set.insert(*page, 1)?;
        }
        let mut allocated = PageRanges::new();
        let new_pages = self
            .metadata
            .iter()
            .chain(&self.payload)
            .chain(&pool_allocator.handed_out)
            .chain(list_pages);
        for page in new_pages {
            allocated.insert(*page, 1).map_err(|_| accounting())?;
        }
        let mut left_free_set = allocated.clone();
        for page in spare.get(list_pages.len()..).unwrap_or_default() {
            left_free_set.insert(*page, 1).map_err(|_| accounting())?;
        }
        if left_free_set != removed {
            return Err(accounting());
        }
        for range in allocated.ranges() {
            if next_retired.overlaps(range.start, range.count)? {
                return Err(accounting());
            }
        }
        for range in allocated.ranges().chain(next_retired.ranges()) {
            let end = range
                .start
                .checked_add(range.count)
                .ok_or_else(accounting)?;
            if range.start < FIRST_TREE_PAGE || end > page_count {
                return Err(accounting());
            }
            if free_tree_overlaps(&free_tree, store, range, page_count)? {
                return Err(accounting());
            }
        }
        for page in store.staged_pages() {
            if !allocated.contains(page) {
                return Err(SlateError::InvalidAllocation { page });
            }
        }
        for range in free_tree_pages.ranges().chain(list_set.ranges()) {
            for page in range.start
                ..range
                    .start
                    .checked_add(range.count)
                    .ok_or_else(accounting)?
            {
                if !store.is_staged(page) {
                    return Err(accounting());
                }
            }
        }
        let free = self
            .state
            .counters
            .free
            .checked_sub(removed.pages())
            .and_then(|free| free.checked_add(previous.ranges.pages()))
            .ok_or_else(accounting)?;
        let counters = SpaceCounters::new(page_count, free, next_retired.pages())?;
        let mut pool_set = PageRanges::new();
        for page in pool {
            pool_set.insert(*page, 1)?;
        }
        Ok(Some(CommitPlan {
            state: AllocatorState {
                page_count,
                generation: self.generation,
                free_root: free_tree.root(),
                deferred_head,
                counters,
            },
            allocated,
            free_tree_pages,
            list_pages: list_set,
            pool: pool_set,
            released: previous.ranges.clone(),
            retired: next_retired,
            attempts,
        }))
    }
}

impl PageAllocator for SpaceTransaction {
    /// A page for a data, security or directory node: a page this transaction released
    /// again, else the lowest untaken page of F(N). Refuses with
    /// [`SlateError::TransactionTooLarge`] when the pages in use and the smallest pool would
    /// pass [`MAX_METADATA_PAGES`]. May use the emergency headroom.
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
        let after = count(self.metadata.len())?
            .checked_add(1 + INITIAL_POOL_PAGES)
            .ok_or(SlateError::TransactionTooLarge)?;
        if after > MAX_METADATA_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        let page = self.take_page()?;
        self.metadata.insert(page);
        Ok(page)
    }

    /// Records replaced nodes, all or nothing: a node this transaction wrote (birth N + 1)
    /// is released at once; an older one is retired into R(N + 1).
    fn retire_pages(&mut self, pages: &[PageRef]) -> Result<(), SlateError> {
        let mut seen = BTreeSet::new();
        for at in pages {
            if !seen.insert(at.page) {
                return Err(SlateError::InvalidRetirement { page: at.page });
            }
            if self.metadata.contains(&at.page) {
                if at.generation != self.generation {
                    return Err(SlateError::InvalidRetirement { page: at.page });
                }
            } else {
                if at.generation >= self.generation {
                    return Err(SlateError::InvalidRetirement { page: at.page });
                }
                self.check_old_page(at.page)?;
            }
        }
        for at in pages {
            if self.metadata.remove(&at.page) {
                self.transient.insert(at.page);
            } else {
                self.retired.insert(at.page, 1)?;
            }
        }
        Ok(())
    }
}

/// The only allocator the free tree's own copy-on-write path ever sees: a fixed set of
/// pool pages, already outside the proposed free set. It cannot take any other page.
struct PoolAllocator {
    available: BTreeSet<u64>,
    handed_out: BTreeSet<u64>,
    /// Nodes of F(N) the new paths replaced.
    replaced: Vec<PageRef>,
    generation: u64,
    exhausted: bool,
}

impl PageAllocator for PoolAllocator {
    fn allocate_page(&mut self) -> Result<u64, SlateError> {
        let Some(page) = self.available.pop_first() else {
            self.exhausted = true;
            return Err(SlateError::NoSpace);
        };
        self.handed_out.insert(page);
        Ok(page)
    }

    fn retire_pages(&mut self, pages: &[PageRef]) -> Result<(), SlateError> {
        let mut seen = BTreeSet::new();
        for at in pages {
            let ours = self.handed_out.contains(&at.page);
            if !seen.insert(at.page)
                || self.available.contains(&at.page)
                || ours != (at.generation == self.generation)
            {
                return Err(SlateError::InvalidRetirement { page: at.page });
            }
        }
        for at in pages {
            if self.handed_out.remove(&at.page) {
                self.available.insert(at.page);
            } else {
                self.replaced.push(*at);
            }
        }
        Ok(())
    }
}

/// Copies the free tree's paths from F(N) to F(N) - `removed` + `added`, coalesced. Only the
/// records touching a changed page are read and rewritten: the range holding each removed
/// range, and the neighbours each added range merges with.
fn rebuild_free_tree<S: PageStore>(
    tree: &mut BTree,
    store: &mut S,
    allocator: &mut PoolAllocator,
    generation: u64,
    removed: &PageRanges,
    added: &PageRanges,
    page_count: u64,
) -> Result<(), SlateError> {
    let mut old: BTreeMap<u64, u64> = BTreeMap::new();
    for range in removed.ranges() {
        let end = range
            .start
            .checked_add(range.count)
            .ok_or_else(accounting)?;
        let holder = free_range_at_or_below(tree, store, range.start, page_count)?
            .filter(|free| free.start.checked_add(free.count).is_some_and(|e| e >= end))
            .ok_or_else(accounting)?;
        old.insert(holder.start, holder.count);
    }
    for range in added.ranges() {
        let end = range
            .start
            .checked_add(range.count)
            .ok_or_else(accounting)?;
        let last = end.checked_sub(1).ok_or_else(accounting)?;
        if let Some(below) = free_range_at_or_below(tree, store, last, page_count)? {
            let below_end = below
                .start
                .checked_add(below.count)
                .ok_or(Corruption::BadFreeRange)?;
            // A released range that is already free: R(N) and F(N) overlap.
            if below_end > range.start {
                return Err(Corruption::DuplicatePage.into());
            }
            if below_end == range.start {
                old.insert(below.start, below.count);
            }
        }
        if end < page_count {
            if let Some(value) = tree.get(store, &free_range_key(end))? {
                let after = decode_free_record(&free_range_key(end), &value, page_count)?;
                old.insert(after.start, after.count);
            }
        }
    }
    let mut new = PageRanges::new();
    for (start, count) in &old {
        new.insert(*start, *count)?;
    }
    for range in added.ranges() {
        new.insert(range.start, range.count)?;
    }
    for range in removed.ranges() {
        new.remove(range.start, range.count)?;
    }
    let new: BTreeMap<u64, u64> = new
        .ranges()
        .map(|range| (range.start, range.count))
        .collect();
    for start in old.keys() {
        if !new.contains_key(start) {
            tree.remove(store, allocator, generation, &free_range_key(*start))?;
        }
    }
    for (start, count) in &new {
        if old.get(start) != Some(count) {
            tree.insert(
                store,
                allocator,
                generation,
                &free_range_key(*start),
                &free_range_value(*count),
            )?;
        }
    }
    Ok(())
}

/// Chooses how many spare pool pages hold the list R(N + 1): with the first `k` as list
/// nodes and the rest retired too, the merged ranges must need exactly `k` nodes. Returns
/// the list pages and the list's ranges, or `None` if no `k` fits the pool.
fn fit_list<'p>(
    retired: &PageRanges,
    spare: &'p [u64],
) -> Result<Option<(&'p [u64], PageRanges)>, SlateError> {
    for used in 0..=spare.len() {
        let (list, unused) = spare.split_at(used);
        let mut ranges = retired.clone();
        for page in unused {
            ranges.insert(*page, 1)?;
        }
        if deferred_nodes_needed(ranges.len()) == used {
            return Ok(Some((list, ranges)));
        }
    }
    Ok(None)
}

/// A complete, validated plan for generation N + 1. Publish it by writing the staged pages
/// ([`StagedStore::publish`]), flushing, and writing a selector naming
/// `state.free_root()` and `state.deferred_head()` with the transaction's other roots; once
/// that selector is durable, `state` is the allocator's next state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitPlan {
    /// The allocator state of generation N + 1.
    pub state: AllocatorState,
    /// Every page generation N + 1 newly holds: metadata, payload, free-tree and list nodes.
    pub allocated: PageRanges,
    /// The new free-tree nodes (all from the pool).
    pub free_tree_pages: PageRanges,
    /// The new list nodes (all from the pool).
    pub list_pages: PageRanges,
    /// The final scratch pool.
    pub pool: PageRanges,
    /// R(N): free again in F(N + 1), not allocatable before N + 2.
    pub released: PageRanges,
    /// R(N + 1).
    pub retired: PageRanges,
    /// Plans tried: 1 unless the pool ran out.
    pub attempts: u32,
}
