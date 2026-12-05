//! Allocation and transaction space planning (section 6, up to "Commit and mount").
//!
//! [`AllocatorState`] is the allocator's part of a published generation N: the free-extent
//! tree F(N), its node pages, the deferred-free list R(N) and the space counters. A
//! [`SpaceTransaction`] forms generation N + 1 from it, and [`SpaceTransaction::plan`] runs
//! the five steps of the specification:
//!
//! 1. The caller stages its data and security mutations through the transaction, which is
//!    the [`PageAllocator`] of those trees: new pages are reserved lowest-first from F(N),
//!    replaced pages are collected. Payload pages come from
//!    [`SpaceTransaction::allocate_payload_page`] and leave via
//!    [`SpaceTransaction::free_payload_page`]. Every page the transaction writes, payload
//!    included, goes through its [`StagedStore`].
//! 2. `plan` reserves a scratch pool of [`INITIAL_POOL_PAGES`] pages (pages the
//!    transaction released again first, then fresh pages of F(N)), and computes the
//!    proposed free set: F(N) minus everything reserved, plus R(N)'s ranges, coalesced.
//! 3. It copies the free tree's paths to that set, taking every new node from the pool and
//!    from nowhere else. If the pool runs dry it throws that attempt away and starts again
//!    from F(N) with a pool twice the size, up to [`MAX_METADATA_PAGES`] metadata pages in
//!    all, and otherwise fails with [`SlateError::TransactionTooLarge`].
//! 4. It builds R(N + 1) from the pages the transaction retired, the free-tree nodes it
//!    replaced, R(N)'s own list nodes and every pool page it did not use, on list nodes
//!    taken from the rest of the pool (repeating the count until it is stable; a pool too
//!    small for the list is grown like in step 3).
//! 5. It checks the sets: what left the free set is exactly what was allocated plus the
//!    unused pool; allocated, retired and free pages are disjoint, both in memory and by
//!    lookups in the new free tree; every record the rebuild meant to write reads back from
//!    the new tree with its exact count and every record it meant to remove is gone; the
//!    free count computed from those reads agrees with the intended one; every staged page
//!    is an allocated one. A failed self-check is [`SlateError::InternalInvariant`], never
//!    [`SlateError::Corrupt`].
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
//! **Nothing is written before the plan is complete.** Every write of the transaction goes
//! into a [`StagedStore`], which keeps its pages in memory. `plan` consumes the staged store
//! and, only on success, moves its pages into the [`CommitPlan`]; publication (#541) writes
//! them with [`CommitPlan::publish`], flushes and writes the selector, and allocates
//! nothing. On any error the staged pages are dropped and the device is untouched.
//!
//! **Emergency headroom** ([`EMERGENCY_HEADROOM_PAGES`], H). Let the allowance be
//! `free(N) + |R(N)| - H` (zero if negative): the most pages a transaction may consume while
//! leaving at least H pages in F(N + 1), because F(N + 1) = F(N) - consumed + R(N). A
//! transaction *frees* if it frees at least one older payload page, or retires more older
//! nodes than it holds new ones (its metadata shrinks). Then:
//!
//! - A transaction that does not free must consume at most the allowance, counting its
//!   payload, its metadata *and* its whole pool and list. So F(N + 1) >= H after it.
//! - A transaction that frees may go below that, into the headroom, but only for what
//!   freeing needs: its *growth* (new payload pages, plus new metadata nodes beyond the
//!   older nodes it retires) must still fit the allowance. What it takes from the headroom
//!   is therefore only copy-on-write replacements of nodes it retires and the allocator's
//!   own pool and list, all of which come back as R(N + 1) two generations later. Freeing
//!   one page does not unlock growth.
//! - A payload page is refused with [`SlateError::NoSpace`] as soon as it would break the
//!   applicable rule, counting the smallest pool for a transaction that does not free.
//!
//! Budgets: a transaction allocates at most [`MAX_PAYLOAD_PAGES`] payload pages, frees at
//! most as many, and holds at most [`MAX_METADATA_PAGES`] new metadata pages including the
//! pool.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;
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

/// Free pages kept for transactions that free space (see the module notes).
pub const EMERGENCY_HEADROOM_PAGES: u64 = 64;
/// Payload pages one transaction may allocate, and payload pages it may free.
pub const MAX_PAYLOAD_PAGES: u64 = 64;
/// New metadata pages one transaction may hold, the allocator's pool included.
pub const MAX_METADATA_PAGES: u64 = 256;
/// The first size of the allocator's scratch pool.
pub const INITIAL_POOL_PAGES: u64 = 16;
/// Free pages `begin` reads ahead: every page the caller's allocations can take (in use
/// at once: at most 240 metadata and 64 payload pages, and released pages are reused
/// first). The pool reads further on demand.
pub const CANDIDATE_PAGES: u64 = MAX_METADATA_PAGES + MAX_PAYLOAD_PAGES;

fn count(len: usize) -> Result<u64, SlateError> {
    Ok(u64::try_from(len).map_err(|_| GeometryError::AddressOverflow)?)
}

/// A planner self-check failed: a bug, not damage on disk.
fn internal() -> SlateError {
    SlateError::InternalInvariant
}

fn range_end(start: u64, pages: u64) -> Result<u64, SlateError> {
    start.checked_add(pages).ok_or_else(internal)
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
    /// Free pages closed to payload: the emergency headroom.
    pub reserve: u64,
    /// Free pages payload may still take.
    pub payload_available: u64,
}

impl SpaceCounters {
    fn new(page_count: u64, free: u64, retired: u64) -> Option<Self> {
        let used = page_count
            .checked_sub(SELECTOR_SLOTS)?
            .checked_sub(free)?
            .checked_sub(retired)?;
        let reserve = free.min(EMERGENCY_HEADROOM_PAGES);
        Some(Self {
            page_count,
            free,
            retired,
            used,
            reserve,
            payload_available: free - reserve,
        })
    }
}

/// The allocator's part of a published generation: F(N), its nodes, R(N) and the
/// counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocatorState {
    page_count: u64,
    generation: u64,
    free_root: PageRef,
    deferred_head: PageRef,
    /// The pages of F(N)'s own nodes: no caller may release them.
    free_nodes: PageRanges,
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
        let counters = SpaceCounters::new(page_count, free.ranges.pages(), deferred.ranges.pages())
            .ok_or(Corruption::SpaceAccounting)?;
        Ok(Self {
            page_count,
            generation,
            free_root,
            deferred_head,
            free_nodes: free.nodes,
            counters,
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

    /// The pages of the free tree's own nodes.
    pub const fn free_tree_nodes(&self) -> &PageRanges {
        &self.free_nodes
    }

    pub const fn counters(&self) -> SpaceCounters {
        self.counters
    }
}

/// A [`PageStore`] that keeps every write in memory over a read-only base store. Reads see
/// the staged page if there is one. A transaction writes through it, and
/// [`SpaceTransaction::plan`] consumes it: only a successful plan can publish its pages.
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
    /// Older nodes the caller's trees replaced.
    pub retired_nodes: u64,
    /// Payload pages of generation N or older freed.
    pub freed_payload: u64,
    /// Pages taken from F(N) and released again in this transaction, never reachable from
    /// any root; reused first (also by the pool), and free again in F(N + 1) if unused.
    pub transient: u64,
    /// Pages taken from F(N) so far.
    pub taken: u64,
    /// Whether the transaction frees, as the headroom rule defines it.
    pub frees: bool,
}

/// A deliberate fault for tests of the planner's own self-checks. Never set outside tests.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannerFault {
    /// After rebuilding the free tree, delete one range the plan meant to keep.
    DropFreeRange,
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
    /// R(N).
    previous: DeferredList,
    previous_nodes: PageRanges,
    /// Free pages of F(N) read ahead and not taken yet.
    candidates: PageRanges,
    /// Every free page of F(N) below this is in `candidates` or `taken`.
    loaded_until: u64,
    /// Every page taken from F(N).
    taken: PageRanges,
    metadata: BTreeSet<u64>,
    payload: BTreeSet<u64>,
    transient: BTreeSet<u64>,
    retired: PageRanges,
    retired_nodes: u64,
    freed_payload: u64,
    fault: Option<PlannerFault>,
}

impl SpaceTransaction {
    /// Starts generation N + 1: reads R(N) and the lowest [`CANDIDATE_PAGES`] free pages of
    /// F(N).
    pub fn begin<S: PageStore>(store: &mut S, state: &AllocatorState) -> Result<Self, SlateError> {
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(GeometryError::AddressOverflow)?;
        let tree = BTree::open(free_tree_identity()?, state.free_root)?;
        let previous = read_deferred_list(
            store,
            state.deferred_head,
            state.generation,
            state.page_count,
        )?;
        let previous_nodes = previous.node_pages()?;
        let mut transaction = Self {
            state: state.clone(),
            generation,
            previous,
            previous_nodes,
            candidates: PageRanges::new(),
            loaded_until: FIRST_TREE_PAGE,
            taken: PageRanges::new(),
            metadata: BTreeSet::new(),
            payload: BTreeSet::new(),
            transient: BTreeSet::new(),
            retired: PageRanges::new(),
            retired_nodes: 0,
            freed_payload: 0,
            fault: None,
        };
        transaction.read_ahead(store, &tree, CANDIDATE_PAGES)?;
        Ok(transaction)
    }

    /// Reads free pages of F(N) above `loaded_until` until `want` are waiting.
    fn read_ahead<S: PageStore>(
        &mut self,
        store: &mut S,
        tree: &BTree,
        want: u64,
    ) -> Result<(), SlateError> {
        let page_count = self.state.page_count;
        let at = self.loaded_until;
        if self.candidates.pages() >= want || at >= page_count {
            return Ok(());
        }
        // The rest of a range read only in part.
        if let Some(holder) = free_range_at_or_below(tree, store, at, page_count)? {
            let end = range_end(holder.start, holder.count)?;
            if holder.start < at && end > at {
                let pages = (end - at).min(want - self.candidates.pages());
                self.candidates.insert(at, pages)?;
                self.loaded_until = range_end(at, pages)?;
                if self.candidates.pages() >= want {
                    return Ok(());
                }
            }
        }
        let key = free_range_key(self.loaded_until);
        let mut cursor = tree.range(store, Bound::Included(&key[..]), Bound::Unbounded)?;
        while self.candidates.pages() < want {
            let Some(record) = cursor.next(store)? else {
                self.loaded_until = page_count;
                break;
            };
            let range = decode_free_record(&record.key, &record.value, page_count)?;
            let pages = range.count.min(want - self.candidates.pages());
            self.candidates.insert(range.start, pages)?;
            self.loaded_until = range_end(range.start, pages)?;
        }
        Ok(())
    }

    /// The generation this transaction forms (N + 1): the birth generation of its nodes.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The state this transaction started from.
    pub const fn base(&self) -> &AllocatorState {
        &self.state
    }

    #[doc(hidden)]
    pub fn inject_planner_fault(&mut self, fault: PlannerFault) {
        self.fault = Some(fault);
    }

    pub fn counters(&self) -> Result<TransactionCounters, SlateError> {
        Ok(TransactionCounters {
            metadata: count(self.metadata.len())?,
            payload: count(self.payload.len())?,
            retired: self.retired.pages(),
            retired_nodes: self.retired_nodes,
            freed_payload: self.freed_payload,
            transient: count(self.transient.len())?,
            taken: self.taken.pages(),
            frees: self.frees()?,
        })
    }

    /// Whether this transaction frees: an older payload page freed, or more older nodes
    /// retired than new nodes held.
    fn frees(&self) -> Result<bool, SlateError> {
        Ok(self.freed_payload > 0 || count(self.metadata.len())? < self.retired_nodes)
    }

    /// Pages that leave the free set for good so far: taken and not released again.
    fn consumed(&self) -> Result<u64, SlateError> {
        self.taken
            .pages()
            .checked_sub(count(self.transient.len())?)
            .ok_or_else(internal)
    }

    /// New payload pages, plus new metadata nodes beyond the older nodes retired.
    fn growth(&self) -> Result<u64, SlateError> {
        count(self.payload.len())?
            .checked_add(count(self.metadata.len())?.saturating_sub(self.retired_nodes))
            .ok_or_else(internal)
    }

    /// `free(N) + |R(N)| - H`: what may be consumed while F(N + 1) keeps the headroom.
    fn allowance(&self) -> Result<u64, SlateError> {
        Ok(self
            .state
            .counters
            .free
            .checked_add(self.previous.ranges.pages())
            .ok_or_else(internal)?
            .saturating_sub(EMERGENCY_HEADROOM_PAGES))
    }

    /// The headroom rule with `consumed` more pages consumed and `grown` more growth.
    fn within_headroom(&self, consumed: u64, grown: u64) -> Result<bool, SlateError> {
        let allowance = self.allowance()?;
        if self.frees()? {
            Ok(self.growth()?.checked_add(grown).ok_or_else(internal)? <= allowance)
        } else {
            Ok(self
                .consumed()?
                .checked_add(consumed)
                .ok_or_else(internal)?
                <= allowance)
        }
    }

    /// A page released earlier in this transaction, else the lowest untaken page read
    /// ahead.
    fn take_page(&mut self) -> Result<u64, SlateError> {
        if let Some(page) = self.transient.pop_first() {
            return Ok(page);
        }
        let page = self.candidates.pop_first().ok_or(SlateError::NoSpace)?;
        self.taken.insert(page, 1)?;
        Ok(page)
    }

    /// A page for one payload extent of this transaction. Refuses with
    /// [`SlateError::TransactionTooLarge`] past [`MAX_PAYLOAD_PAGES`], and with
    /// [`SlateError::NoSpace`] when it would break the headroom rule (for a transaction
    /// that does not free, counting its metadata so far and the smallest pool).
    pub fn allocate_payload_page(&mut self) -> Result<u64, SlateError> {
        if count(self.payload.len())? >= MAX_PAYLOAD_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        let fresh = u64::from(self.transient.is_empty());
        let consumed = fresh.checked_add(INITIAL_POOL_PAGES).ok_or_else(internal)?;
        if !self.within_headroom(consumed, 1)? {
            return Err(SlateError::NoSpace);
        }
        let page = self.take_page()?;
        self.payload.insert(page);
        Ok(page)
    }

    /// Releases a payload page: one allocated by this transaction becomes free again at
    /// once; one of generation N or older is retired into R(N + 1), at most
    /// [`MAX_PAYLOAD_PAGES`] per transaction. Freeing a page that is free, already retired,
    /// a free-tree or list node, or outside the volume fails with
    /// [`SlateError::InvalidRetirement`].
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
    /// selector, not a node of F(N) or R(N), not in R(N), not free in F(N) as far as this
    /// transaction has read it, not taken by it and not released already. `plan` checks
    /// the rest of F(N).
    fn check_old_page(&self, page: u64) -> Result<(), SlateError> {
        if page < FIRST_TREE_PAGE
            || page >= self.state.page_count
            || self.state.free_nodes.contains(page)
            || self.previous_nodes.contains(page)
            || self.previous.ranges.contains(page)
            || self.taken.contains(page)
            || self.candidates.contains(page)
            || self.retired.contains(page)
        {
            return Err(SlateError::InvalidRetirement { page });
        }
        Ok(())
    }

    /// Runs steps 2 to 5 and returns the plan to publish. `store` must be the staged store
    /// every write of this transaction went through; the plan takes its pages. On any error
    /// they are dropped and nothing has been written.
    pub fn plan<S: PageStore>(
        mut self,
        mut store: StagedStore<'_, S>,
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
        for page in self.metadata.iter().chain(&self.payload) {
            if !store.is_staged(*page) {
                return Err(SlateError::InvalidAllocation { page: *page });
            }
        }

        let old_free = BTree::open(free_tree_identity()?, self.state.free_root)?;
        // The generation rule: everything taken came from F(N), so none of it is in R(N).
        for range in self
            .previous
            .ranges
            .ranges()
            .chain(self.previous_nodes.ranges())
        {
            if self.taken.overlaps(range.start, range.count)? {
                return Err(internal());
            }
            if let Some(both) = self.retired.intersection(range.start, range.count)?.first() {
                return Err(SlateError::InvalidRetirement { page: both.start });
            }
        }
        // A page this transaction retires was in use in N: it is not free in F(N).
        for range in self.retired.ranges() {
            if free_tree_overlaps(&old_free, &mut store, range, page_count)? {
                return Err(SlateError::InvalidRetirement { page: range.start });
            }
        }

        let frees = self.frees()?;
        if !self.within_headroom(INITIAL_POOL_PAGES, 0)? {
            return Err(SlateError::NoSpace);
        }
        let ceiling = MAX_METADATA_PAGES
            .checked_sub(count(self.metadata.len())?)
            .ok_or(SlateError::TransactionTooLarge)?;
        let mut target = INITIAL_POOL_PAGES.min(ceiling);
        let mut pool = BTreeSet::new();
        let mut attempts = 0u32;
        loop {
            attempts = attempts.checked_add(1).ok_or_else(internal)?;
            while count(pool.len())? < target {
                let page = self.take_pool_page(&mut store, &old_free)?;
                pool.insert(page);
            }
            if !self.within_headroom(0, 0)? {
                return Err(SlateError::NoSpace);
            }
            for page in &pool {
                store.discard(*page);
            }
            if let Some(mut plan) = self.attempt(&mut store, &old_free, &pool, attempts, frees)? {
                plan.pages = core::mem::take(&mut store.pages);
                return Ok(plan);
            }
            if target >= ceiling {
                return Err(SlateError::TransactionTooLarge);
            }
            target = target.saturating_mul(2).min(ceiling);
        }
    }

    /// A pool page: a page released in this transaction (a valid page of F(N), retired if
    /// the pool does not use it), else the lowest untaken page of F(N), reading further
    /// ahead when needed.
    fn take_pool_page<S: PageStore>(
        &mut self,
        store: &mut S,
        old_free: &BTree,
    ) -> Result<u64, SlateError> {
        if self.candidates.is_empty() && self.transient.is_empty() {
            self.read_ahead(store, old_free, INITIAL_POOL_PAGES)?;
        }
        self.take_page()
    }

    /// Steps 2 to 5 with one pool. `None` means the pool was too small.
    fn attempt<S: PageStore>(
        &self,
        store: &mut StagedStore<'_, S>,
        old_free: &BTree,
        pool: &BTreeSet<u64>,
        attempts: u32,
        frees: bool,
    ) -> Result<Option<CommitPlan>, SlateError> {
        let page_count = self.state.page_count;
        let previous = &self.previous;
        // Step 2: everything taken leaves the free set, except pages released again that
        // the pool did not take; R(N) joins it.
        let mut removed = self.taken.clone();
        for page in &self.transient {
            removed.remove(*page, 1).map_err(|_| internal())?;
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
        let edits = rebuild_free_tree(
            &mut free_tree,
            store,
            &mut pool_allocator,
            self.generation,
            &removed,
            &previous.ranges,
            page_count,
            self.fault,
        );
        let (old_records, new_records) = match edits {
            Ok(edits) => edits,
            Err(SlateError::NoSpace) if pool_allocator.exhausted => return Ok(None),
            Err(error) => return Err(error),
        };

        // Step 4: R(N + 1) on the rest of the pool.
        let mut retired = self.retired.clone();
        for node in &previous.nodes {
            retired.insert(node.page, 1).map_err(|_| internal())?;
        }
        for node in &pool_allocator.replaced {
            retired.insert(node.page, 1).map_err(|_| internal())?;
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
            allocated.insert(*page, 1).map_err(|_| internal())?;
        }
        let mut left_free_set = allocated.clone();
        for page in spare.get(list_pages.len()..).unwrap_or_default() {
            left_free_set.insert(*page, 1).map_err(|_| internal())?;
        }
        if left_free_set != removed {
            return Err(internal());
        }
        for range in allocated.ranges() {
            if next_retired.overlaps(range.start, range.count)? {
                return Err(internal());
            }
        }
        for range in allocated.ranges().chain(next_retired.ranges()) {
            let end = range_end(range.start, range.count)?;
            if range.start < FIRST_TREE_PAGE || end > page_count {
                return Err(internal());
            }
            if free_tree_overlaps(&free_tree, store, range, page_count)? {
                return Err(internal());
            }
        }
        // Nothing lost: every record the rebuild meant to write reads back exactly, every
        // record it meant to remove is gone, and the free count from those reads agrees.
        let mut old_total = 0u64;
        for pages in old_records.values() {
            old_total = old_total.checked_add(*pages).ok_or_else(internal)?;
        }
        let mut new_total = 0u64;
        for (start, pages) in &new_records {
            let key = free_range_key(*start);
            let value = free_tree.get(store, &key)?.ok_or_else(internal)?;
            let read = decode_free_record(&key, &value, page_count)?;
            if read.count != *pages {
                return Err(internal());
            }
            new_total = new_total.checked_add(read.count).ok_or_else(internal)?;
        }
        for start in old_records.keys() {
            if !new_records.contains_key(start)
                && free_tree.get(store, &free_range_key(*start))?.is_some()
            {
                return Err(internal());
            }
        }
        let free_read = self
            .state
            .counters
            .free
            .checked_sub(old_total)
            .and_then(|free| free.checked_add(new_total))
            .ok_or_else(internal)?;
        let free_intended = self
            .state
            .counters
            .free
            .checked_sub(removed.pages())
            .and_then(|free| free.checked_add(previous.ranges.pages()))
            .ok_or_else(internal)?;
        if free_read != free_intended {
            return Err(internal());
        }
        for page in store.staged_pages() {
            if !allocated.contains(page) {
                return Err(SlateError::InvalidAllocation { page });
            }
        }
        for page in free_tree_pages.iter_pages().chain(list_set.iter_pages()) {
            if !store.is_staged(page) {
                return Err(internal());
            }
        }
        // The free tree's own nodes in N + 1.
        let mut free_nodes = self.state.free_nodes.clone();
        for node in &pool_allocator.replaced {
            free_nodes.remove(node.page, 1).map_err(|_| internal())?;
        }
        for page in &pool_allocator.handed_out {
            free_nodes.insert(*page, 1).map_err(|_| internal())?;
        }
        let counters =
            SpaceCounters::new(page_count, free_read, next_retired.pages()).ok_or_else(internal)?;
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
                free_nodes,
                counters,
            },
            allocated,
            free_tree_pages,
            list_pages: list_set,
            pool: pool_set,
            released: previous.ranges.clone(),
            retired: next_retired,
            attempts,
            frees,
            pages: BTreeMap::new(),
        }))
    }
}

impl PageAllocator for SpaceTransaction {
    /// A page for a data, security or directory node: a page this transaction released
    /// again, else the lowest untaken page of F(N). Refuses with
    /// [`SlateError::TransactionTooLarge`] when the pages in use and the smallest pool would
    /// pass [`MAX_METADATA_PAGES`]. The headroom rule is applied by `plan`, once the
    /// transaction's growth is known.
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
                self.retired_nodes = self.retired_nodes.checked_add(1).ok_or_else(internal)?;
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

/// The free-tree records one rebuild touches: first page to page count.
type FreeRecords = BTreeMap<u64, u64>;

/// Copies the free tree's paths from F(N) to F(N) - `removed` + `added`, coalesced. Only the
/// records touching a changed page are read and rewritten: the range holding each removed
/// range, and the neighbours each added range merges with. Returns those records before
/// and after.
#[allow(clippy::too_many_arguments)]
fn rebuild_free_tree<S: PageStore>(
    tree: &mut BTree,
    store: &mut S,
    allocator: &mut PoolAllocator,
    generation: u64,
    removed: &PageRanges,
    added: &PageRanges,
    page_count: u64,
    fault: Option<PlannerFault>,
) -> Result<(FreeRecords, FreeRecords), SlateError> {
    let mut old = FreeRecords::new();
    for range in removed.ranges() {
        let end = range_end(range.start, range.count)?;
        let holder = free_range_at_or_below(tree, store, range.start, page_count)?
            .filter(|free| free.start.checked_add(free.count).is_some_and(|e| e >= end))
            .ok_or_else(internal)?;
        old.insert(holder.start, holder.count);
    }
    for range in added.ranges() {
        let end = range_end(range.start, range.count)?;
        let last = end.checked_sub(1).ok_or_else(internal)?;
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
    for (start, pages) in &old {
        new.insert(*start, *pages).map_err(|_| internal())?;
    }
    for range in added.ranges() {
        new.insert(range.start, range.count)?;
    }
    for range in removed.ranges() {
        new.remove(range.start, range.count)
            .map_err(|_| internal())?;
    }
    let new: FreeRecords = new
        .ranges()
        .map(|range| (range.start, range.count))
        .collect();
    for start in old.keys() {
        if !new.contains_key(start) {
            tree.remove(store, allocator, generation, &free_range_key(*start))?;
        }
    }
    for (start, pages) in &new {
        if old.get(start) != Some(pages) {
            tree.insert(
                store,
                allocator,
                generation,
                &free_range_key(*start),
                &free_range_value(*pages),
            )?;
        }
    }
    if fault == Some(PlannerFault::DropFreeRange) {
        if let Some(start) = new.keys().next() {
            tree.remove(store, allocator, generation, &free_range_key(*start))?;
        }
    }
    Ok((old, new))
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
            ranges.insert(*page, 1).map_err(|_| internal())?;
        }
        if deferred_nodes_needed(ranges.len()) == used {
            return Ok(Some((list, ranges)));
        }
    }
    Ok(None)
}

/// A complete, validated plan for generation N + 1, holding the pages to write. Publish it
/// by [`CommitPlan::publish`], flushing, and writing a selector naming
/// `state.free_root()` and `state.deferred_head()` with the transaction's other roots; once
/// that selector is durable, `state` is the allocator's next state.
#[derive(Clone, PartialEq, Eq)]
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
    /// Whether the transaction freed, as the headroom rule defines it.
    pub frees: bool,
    pages: BTreeMap<u64, Vec<u8>>,
}

impl CommitPlan {
    /// The pages publication writes, in order.
    pub fn staged_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.pages.keys().copied()
    }

    /// Writes every page of the plan to `store` in page order and returns how many. It
    /// allocates nothing and does not flush.
    pub fn publish<S: PageStore>(&self, store: &mut S) -> Result<usize, SlateError> {
        for (page, bytes) in &self.pages {
            store.write_page(*page, bytes)?;
        }
        Ok(self.pages.len())
    }
}

impl fmt::Debug for CommitPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitPlan")
            .field("state", &self.state)
            .field("allocated", &self.allocated)
            .field("free_tree_pages", &self.free_tree_pages)
            .field("list_pages", &self.list_pages)
            .field("pool", &self.pool)
            .field("released", &self.released)
            .field("retired", &self.retired)
            .field("attempts", &self.attempts)
            .field("frees", &self.frees)
            .field("pages", &self.pages.len())
            .finish()
    }
}
