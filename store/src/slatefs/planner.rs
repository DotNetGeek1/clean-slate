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
//! **Space rule.** Write S(N) = free(N) + |R(N)|. Every commit has F(N + 1) = S(N) -
//! consumed, where consumed counts every page that leaves the free set (payload, new
//! nodes, the whole pool, list nodes), and S(N + 1) = S(N) - its net growth. A transaction
//! *grows* unless it allocates no more payload pages than it frees older ones and holds no
//! more new nodes than the older nodes it retires plus [`HEADROOM_GROWTH_SLACK_NODES`].
//! A plan is refused with [`SlateError::NoSpace`], before anything is written, unless:
//!
//! 1. F(N + 1) >= the cost of the smallest next commit, computed from the shape of F(N + 1)
//!    and R(N + 1) and never below [`MIN_NEXT_COMMIT_PAGES`] (the floor, for every
//!    transaction: the next commit can always take its pool);
//! 2. F(N + 1) >= [`EMERGENCY_HEADROOM_PAGES`] if the transaction grows (only a
//!    transaction that does not grow may use the headroom); and
//! 3. S(N + 1) >= twice that floor if S(N + 1) < S(N) (a transaction that lowers S leaves
//!    enough for the smallest next commit to pass rule 1 itself), plus the reserve a caller
//!    keeps with [`SpaceTransaction::keep_reserve`] (0 by default; the coordinator's client
//!    commits keep the session-abandonment reserve, #717, and all but single deletes keep
//!    the pages for deletes too, #723).
//!
//! The consumption bounds behind rules 1 and 2 are also checked before the pool and after
//! every pool doubling, and a payload page is refused as soon as it, the metadata so far
//! and the smallest pool would break them. What a non-growing transaction borrows from
//! the headroom (copy-on-write replacements of the nodes it retires, its pool and list)
//! comes back through R(N + 1), and it can come back only because rule 1 lets the next
//! commit run. Freeing one page does not unlock growth: the slack is two nodes.
//!
//! Budgets: a transaction allocates at most [`MAX_PAYLOAD_PAGES`] payload pages, frees at
//! most as many, and holds at most [`MAX_METADATA_PAGES`] new metadata pages including the
//! pool.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use super::codec::{PageRef, PAGE_REF_BYTES};
use super::deferred::{
    deferred_nodes_needed, encode_deferred_list, read_deferred_list, DeferredList,
};
use super::free_tree::{
    decode_free_record, free_range_at_or_below, free_range_key, free_range_value,
    free_tree_identity, free_tree_overlaps, read_free_tree, FREE_KEY_BYTES, FREE_VALUE_BYTES,
};
use super::geometry::{PageStore, FIRST_TREE_PAGE, PAGE_SIZE};
use super::node::{record_cost, NodeExpectation, NODE_CAPACITY};
use super::space::{PageRanges, PageSet};
use super::tree::{BTree, LeafPath, PageAllocator};
use super::{Corruption, GeometryError, SlateError};

/// Free pages kept for transactions that free space (see the module notes).
pub const EMERGENCY_HEADROOM_PAGES: u64 = 64;
/// Payload pages one transaction may allocate, and payload pages it may free.
pub const MAX_PAYLOAD_PAGES: u64 = 64;
/// New metadata pages one transaction may hold, the allocator's pool included.
pub const MAX_METADATA_PAGES: u64 = 256;
/// The first size of the allocator's scratch pool.
pub const INITIAL_POOL_PAGES: u64 = 16;
/// The least F(N + 1) every transaction must leave, whatever its class: what the smallest
/// next commit consumes. That is its 16-page pool plus the paths it copies (the directory
/// path and one data or security path, at most 4 levels each at FS1-FS3 scales) and a
/// list node, about 26 pages, rounded up to 32. Each commit also computes the cost of the
/// next one from the actual shape of F(N + 1) and R(N + 1)
/// ([`AllocatorState::commit_floor`]), which can be higher on a fragmented free tree.
pub const MIN_NEXT_COMMIT_PAGES: u64 = 32;
/// New nodes a transaction may add beyond the older nodes it retires and still count as
/// not growing. A delete in the object engine adds two records to the security tree
/// (section 4: an object tombstone, tag 0x04, and a change record, tag 0x07); each insert
/// copies a path the delete already copies and can split at most one leaf, so two nodes.
pub const HEADROOM_GROWTH_SLACK_NODES: u64 = 2;
/// Paths the smallest next commit copies besides the free tree: see
/// [`MIN_NEXT_COMMIT_PAGES`].
const NEXT_COMMIT_CALLER_PAGES: u64 = 8;
/// Retired ranges the next-commit estimate looks up one by one; with more, it bounds the
/// copy by the free tree's node count instead.
const FLOOR_ESTIMATE_RANGES: usize = 128;
/// Free ranges one free-tree leaf holds: (4096 - 64) / 24 = 168.
const FREE_LEAF_RECORDS: usize = NODE_CAPACITY / record_cost(FREE_KEY_BYTES, FREE_VALUE_BYTES);
/// Children one internal free-tree node holds: (4096 - 64) / 39 = 103.
const FREE_INTERNAL_ENTRIES: usize = NODE_CAPACITY / record_cost(FREE_KEY_BYTES, PAGE_REF_BYTES);
/// Free pages `begin` reads ahead: every page the caller's allocations can take (in use
/// at once: at most 240 metadata and 64 payload pages, and released pages are reused
/// first). The pool reads further on demand.
pub const CANDIDATE_PAGES: u64 = MAX_METADATA_PAGES + MAX_PAYLOAD_PAGES;
/// Pages the dirty page plan of one transaction may hold (#557, section 9): everything a
/// [`StagedStore`] keeps until publication. It is the page budgets above, all metadata
/// (the pool included) and all payload, so a transaction those budgets admit always fits;
/// [`StagedStore`] enforces it on its own and refuses a page past it with
/// [`SlateError::TransactionTooLarge`], before anything is written.
pub const DIRTY_PLAN_PAGES: u64 = MAX_METADATA_PAGES + MAX_PAYLOAD_PAGES;
/// The dirty page plan in bytes: 1.25 MiB (320 pages of 4096 bytes).
pub const DIRTY_PLAN_BYTES: usize = 1280 * 1024;
const _: () = assert!(DIRTY_PLAN_PAGES as usize * PAGE_SIZE == DIRTY_PLAN_BYTES);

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

/// Rule 3's bound: the least S = free + retired a commit that lowers S may leave, for the
/// commit floor `floor` of the state it leaves and a kept `reserve`
/// ([`SpaceTransaction::keep_reserve`]).
pub(super) const fn least_reclaimable(floor: u64, reserve: u64) -> u64 {
    floor.saturating_mul(2).saturating_add(reserve)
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
            .checked_sub(FIRST_TREE_PAGE)?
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
    /// What the smallest commit from this state consumes, at least.
    commit_floor: u64,
    /// The bound behind it: free-tree and list pages that commit's rebuild holds at once.
    rebuild_bound: u64,
    counters: SpaceCounters,
}

/// An upper estimate of what the smallest commit from a state with free tree `tree` (of
/// `tree_nodes` nodes) and list ranges `retired` consumes: its own paths
/// ([`NEXT_COMMIT_CALLER_PAGES`]) and the smallest pool the planner reaches by doubling that
/// holds everything its free-tree rebuild and its list hold at once ([`rebuild_bound`]).
/// Never below [`MIN_NEXT_COMMIT_PAGES`]; the largest pool if none is enough.
///
/// That commit takes its pages lowest first from the free tree, so it removes a prefix of
/// the tree's ranges as long as its own paths and its pool, and it adds every range of
/// `retired`. The bound follows those edits through the tree: the leaves holding the prefix
/// (and the one after it, which a removed leaf's later inserts fall into) and the leaves
/// each retired range and its right neighbour fall into, with their ancestors. With more
/// than [`FLOOR_ESTIMATE_RANGES`] retired ranges it does not look them up and counts every
/// node of the tree instead.
fn commit_floor(
    tree: &BTree,
    store: &mut dyn PageStore,
    retired: &PageRanges,
    page_count: u64,
    tree_nodes: u64,
) -> Result<(u64, u64), SlateError> {
    let reach = if retired.len() > FLOOR_ESTIMATE_RANGES {
        None
    } else {
        // Reading the whole tree once is cheaper than a descent per lookup when the tree
        // has fewer nodes than the lookups would read.
        let lookups = count(retired.len())?
            .checked_mul(2)
            .and_then(|lookups| lookups.checked_add(2))
            .ok_or_else(internal)?;
        let leaves = if tree_nodes <= lookups {
            Leaves::Walked(tree.leaves(store)?)
        } else {
            Leaves::Descend
        };
        let mut reach = Reach::default();
        reach.add(
            &leaves.path(tree, store, &free_range_key(FIRST_TREE_PAGE))?,
            0,
            true,
        );
        for range in retired.ranges() {
            reach.add(
                &leaves.path(tree, store, &free_range_key(range.start))?,
                1,
                false,
            );
            let end = range_end(range.start, range.count)?;
            if end < page_count {
                // A range that ends where a free range starts takes it over: that record
                // is removed from the leaf holding it.
                reach.add(&leaves.path(tree, store, &free_range_key(end))?, 0, true);
            }
        }
        Some((reach, leaves))
    };
    let mut pool = INITIAL_POOL_PAGES;
    loop {
        let taken = NEXT_COMMIT_CALLER_PAGES
            .checked_add(pool)
            .ok_or_else(internal)?;
        let need = match &reach {
            Some((reach, leaves)) => rebuild_bound(
                tree,
                store,
                leaves,
                reach.clone(),
                retired,
                taken,
                page_count,
            )?,
            None => coarse_rebuild_bound(tree, store, retired, taken, tree_nodes)?,
        };
        if need <= pool || pool >= MAX_METADATA_PAGES {
            return Ok((taken.max(MIN_NEXT_COMMIT_PAGES), need));
        }
        pool = pool.saturating_mul(2).min(MAX_METADATA_PAGES);
    }
}

/// How the floor estimate finds the leaf a key falls in: from one walk of the whole tree,
/// or by a descent per key.
enum Leaves {
    Walked(Vec<LeafPath>),
    Descend,
}

impl Leaves {
    /// The path (pages and item counts, root first) a search for `key` follows.
    fn path(
        &self,
        tree: &BTree,
        store: &mut dyn PageStore,
        key: &[u8],
    ) -> Result<Vec<(u64, usize)>, SlateError> {
        match self {
            Self::Walked(leaves) => {
                let index = leaves
                    .partition_point(|leaf| leaf.low.as_deref().is_none_or(|low| low <= key))
                    .saturating_sub(1);
                Ok(leaves.get(index).ok_or_else(internal)?.path.clone())
            }
            Self::Descend => tree.path_items(store, key),
        }
    }
}

/// The free-tree nodes one rebuild's edits reach, root first on every path, with what the
/// bound needs to know of each.
#[derive(Clone, Debug, Default)]
struct Reach {
    nodes: BTreeMap<u64, Reached>,
    /// The longest path seen: the tree's height.
    height: usize,
}

#[derive(Clone, Copy, Debug)]
struct Reached {
    depth: usize,
    /// Records of a leaf, children of an internal node.
    items: usize,
    leaf: bool,
    parent: Option<u64>,
    /// Items the rebuild may add to the node (records for a leaf, split children for an
    /// internal node).
    inserts: u64,
    /// The rebuild may remove an item from the node (a record of the prefix it takes, or
    /// the free range a retired range takes over, or a child of such a node), so it may
    /// merge with a sibling the bound never reached.
    shrinks: bool,
}

impl Reach {
    /// Adds one root-to-leaf path from [`BTree::path_items`], with `inserts` records that
    /// may land in its leaf; with `shrinks`, the leaf (and so every node above it) may lose
    /// an item.
    fn add(&mut self, path: &[(u64, usize)], inserts: u64, shrinks: bool) {
        self.height = self.height.max(path.len());
        let mut parent = None;
        for (depth, (page, items)) in path.iter().enumerate() {
            let node = self.nodes.entry(*page).or_insert(Reached {
                depth,
                items: *items,
                leaf: depth + 1 == path.len(),
                parent,
                inserts: 0,
                shrinks: false,
            });
            node.shrinks |= shrinks;
            parent = Some(*page);
        }
        if let Some(leaf) = parent.and_then(|leaf| self.nodes.get_mut(&leaf)) {
            leaf.inserts = leaf.inserts.saturating_add(inserts);
        }
    }
}

/// The most times a node of `capacity` items, holding `items`, splits while `inserts` items
/// are added to it and nothing is removed: the rebuild removes every record it drops before
/// it inserts any. A split divides an overflowing node into two halves of at least
/// `(capacity + 1) / 2` items that only grow afterwards, so `k` nodes hold at least `k`
/// halves (`k = 1` while it never split).
fn splits_bound(items: usize, inserts: u64, capacity: usize) -> u64 {
    let items = items as u64;
    let total = items.saturating_add(inserts);
    if inserts == 0 || total <= capacity as u64 {
        return 0;
    }
    let half = (capacity as u64).div_ceil(2).max(1);
    (total / half).saturating_sub(1).min(inserts)
}

/// Pages the free-tree rebuild and the list of the smallest next commit hold at once, at
/// most, when that commit takes `taken` pages: every node `reach` and the prefix walk reach
/// (each copied once), every split the inserts can cause (from the leaves up, plus a new
/// root), one more path for the copy an edit makes of nodes it already copied before
/// releasing them, and the list nodes of R(N + 2).
#[allow(clippy::too_many_arguments)]
fn rebuild_bound(
    tree: &BTree,
    store: &mut dyn PageStore,
    leaves: &Leaves,
    mut reach: Reach,
    retired: &PageRanges,
    taken: u64,
    page_count: u64,
) -> Result<u64, SlateError> {
    // The prefix the commit takes, and the leaf after it.
    let mut cursor = tree.range(store, Bound::Unbounded, Bound::Unbounded)?;
    let mut pages = 0u64;
    let mut records = 0u64;
    let mut leaf_end = 0u64;
    let mut leaf = None;
    while let Some(record) = cursor.next(store)? {
        let range = decode_free_record(&record.key, &record.value, page_count)?;
        if records == leaf_end {
            let path = leaves.path(tree, store, &record.key)?;
            let (page, items) = *path.last().ok_or_else(internal)?;
            // Every leaf of the prefix loses records; the leaf after it only takes inserts.
            reach.add(&path, 0, pages < taken);
            leaf = Some(page);
            leaf_end = leaf_end
                .checked_add(count(items)?.max(1))
                .ok_or_else(internal)?;
        }
        records = records.checked_add(1).ok_or_else(internal)?;
        if pages >= taken {
            break;
        }
        pages = pages.checked_add(range.count).ok_or_else(internal)?;
        if pages >= taken {
            // The last range taken in part is put back under a new key.
            if let Some(node) = leaf.and_then(|leaf| reach.nodes.get_mut(&leaf)) {
                node.inserts = node.inserts.saturating_add(1);
            }
        }
    }

    // Splits, one level at a time from the deepest up. A node that may lose an item may
    // first merge with a sibling (`merge_sibling` takes the left one, else the right, maybe
    // one no edit reached), and an earlier merge of its parent can give it more siblings.
    // Merges only ever join nodes of one level into a node that fits, and the rebuild makes
    // every removal before its first insert; so such a node is counted as full before the
    // inserts, and as taking every insert its level receives. Both over-count, never under.
    // The reached pages by depth (#711), each level in page order as `reach.nodes` yields
    // them: indexed by depth, below the path length, so below `MAX_TREE_HEIGHT`. A depth no
    // node reached is an empty level, which adds nothing.
    let mut levels: Vec<Vec<u64>> = Vec::new();
    for (page, node) in &reach.nodes {
        if levels.len() <= node.depth {
            levels.resize(node.depth + 1, Vec::new());
        }
        levels[node.depth].push(*page);
    }
    let mut splits = 0u64;
    for pages in levels.iter().rev() {
        let mut level_inserts = 0u64;
        for page in pages {
            let node = reach.nodes.get(page).ok_or_else(internal)?;
            level_inserts = level_inserts.saturating_add(node.inserts);
        }
        for page in pages {
            let node = *reach.nodes.get(page).ok_or_else(internal)?;
            let capacity = if node.leaf {
                FREE_LEAF_RECORDS
            } else {
                FREE_INTERNAL_ENTRIES
            };
            let split = if node.shrinks {
                splits_bound(capacity, level_inserts, capacity)
            } else {
                splits_bound(node.items, node.inserts, capacity)
            };
            splits = splits.checked_add(split).ok_or_else(internal)?;
            match node.parent.and_then(|parent| reach.nodes.get_mut(&parent)) {
                Some(parent) => parent.inserts = parent.inserts.saturating_add(split),
                // A root that splits gets a new root above it.
                None if split > 0 => splits = splits.checked_add(1).ok_or_else(internal)?,
                None => {}
            }
        }
    }
    let copied = count(reach.nodes.len())?;
    let list_ranges = copied
        .checked_add(count(deferred_nodes_needed(retired.len()))?)
        .and_then(|ranges| ranges.checked_add(records))
        .and_then(|ranges| ranges.checked_add(NEXT_COMMIT_CALLER_PAGES + 2))
        .ok_or_else(internal)?;
    let list = count(deferred_nodes_needed(
        usize::try_from(list_ranges).map_err(|_| internal())?,
    ))?;
    let recopy = count(reach.height)?.checked_add(1).ok_or_else(internal)?;
    copied
        .checked_add(splits)
        .and_then(|pages| pages.checked_add(recopy))
        .and_then(|pages| pages.checked_add(list))
        .ok_or_else(internal)
}

/// [`rebuild_bound`] without looking the retired ranges up: every one of the tree's
/// `tree_nodes` nodes may be copied, each leaf may receive any share of the inserts, and
/// the prefix holds at most `taken` ranges.
fn coarse_rebuild_bound(
    tree: &BTree,
    store: &mut dyn PageStore,
    retired: &PageRanges,
    taken: u64,
    tree_nodes: u64,
) -> Result<u64, SlateError> {
    let height = count(
        tree.path_items(store, &free_range_key(FIRST_TREE_PAGE))?
            .len(),
    )?;
    let inserts = count(retired.len())?.checked_add(1).ok_or_else(internal)?;
    // A leaf receiving n inserts splits at most 1 + n / 84 times (splits_bound with a full
    // leaf), and at most n times.
    let leaf_half = count(FREE_LEAF_RECORDS)?.div_ceil(2);
    let internal_half = count(FREE_INTERNAL_ENTRIES)?.div_ceil(2);
    let mut level = inserts.min(tree_nodes.min(inserts).saturating_add(inserts / leaf_half));
    let mut splits = level;
    for _ in 1..height {
        level = level.min(tree_nodes.saturating_add(level / internal_half));
        splits = splits.checked_add(level).ok_or_else(internal)?;
    }
    // A new root.
    splits = splits.checked_add(1).ok_or_else(internal)?;
    let list_ranges = tree_nodes
        .checked_add(count(deferred_nodes_needed(retired.len()))?)
        .and_then(|ranges| ranges.checked_add(taken))
        .and_then(|ranges| ranges.checked_add(NEXT_COMMIT_CALLER_PAGES + 2))
        .ok_or_else(internal)?;
    let list = count(deferred_nodes_needed(
        usize::try_from(list_ranges).map_err(|_| internal())?,
    ))?;
    tree_nodes
        .checked_add(splits)
        .and_then(|pages| pages.checked_add(height.checked_add(1)?))
        .and_then(|pages| pages.checked_add(list))
        .ok_or_else(internal)
}

impl AllocatorState {
    /// Reads and checks the free tree and the deferred-free list of generation `generation`
    /// (from its selector) and counts them. Refuses a free range that is also retired, a
    /// list node that is free, and a free-tree node that is free or retired.
    pub fn open(
        store: &mut dyn PageStore,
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
        let tree = BTree::open(free_tree_identity()?, free_root)?;
        let (commit_floor, rebuild_bound) = commit_floor(
            &tree,
            store,
            &deferred.ranges,
            page_count,
            free.nodes.pages(),
        )?;
        Ok(Self {
            page_count,
            generation,
            free_root,
            deferred_head,
            free_nodes: free.nodes,
            commit_floor,
            rebuild_bound,
            counters,
        })
    }

    /// What the smallest commit from this state consumes, at least: every commit leaves
    /// F(N + 1) at or above this, so the next one can run.
    pub const fn commit_floor(&self) -> u64 {
        self.commit_floor
    }

    /// The bound the floor rests on: the free-tree and list pages the smallest next
    /// commit's rebuild holds at once, at most, at the pool size the floor assumes. The
    /// adversarial floor checker compares it with what that rebuild actually wrote.
    pub const fn next_rebuild_bound(&self) -> u64 {
        self.rebuild_bound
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

    /// Page bytes held now; never more than [`DIRTY_PLAN_BYTES`].
    pub fn staged_bytes(&self) -> usize {
        self.pages.len() * PAGE_SIZE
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

    fn read_node(
        &mut self,
        at: PageRef,
        expect: &NodeExpectation,
        buffer: &mut [u8],
    ) -> Result<(), SlateError> {
        if self.pages.contains_key(&at.page) {
            return self.read_page(at.page, buffer);
        }
        self.base.read_node(at, expect, buffer)
    }

    /// Refuses with [`SlateError::TransactionTooLarge`] a new page past
    /// [`DIRTY_PLAN_PAGES`]: the dirty page plan never holds more than [`DIRTY_PLAN_BYTES`].
    fn write_page(&mut self, page: u64, buffer: &[u8]) -> Result<(), SlateError> {
        if buffer.len() != PAGE_SIZE {
            return Err(SlateError::InvalidBuffer { len: buffer.len() });
        }
        if page < FIRST_TREE_PAGE {
            return Err(GeometryError::SelectorPage(page).into());
        }
        if !self.pages.contains_key(&page) && count(self.pages.len())? >= DIRTY_PLAN_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        #[cfg(feature = "test-hooks")]
        let bytes =
            super::alloc_purpose::during(super::alloc_purpose::DIRTY_PAGE, || buffer.to_vec());
        #[cfg(not(feature = "test-hooks"))]
        let bytes = buffer.to_vec();
        self.pages.insert(page, bytes);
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
    /// Whether the transaction grows net, so it may not use the headroom.
    pub grows: bool,
}

/// A deliberate fault for tests of the planner's own self-checks. Only in builds with the
/// `test-hooks` feature, which only the store's own tests enable.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannerFault {
    /// After rebuilding the free tree, delete one range the plan meant to keep.
    DropFreeRange,
    /// Negative control for the generation rule (#541): the pages this transaction retires
    /// go straight into F(N + 1) instead of R(N + 1), so N + 2 may overwrite pages that N,
    /// the other crash selector while N + 2 is formed, still reaches.
    SkipDeferredFree,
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
    metadata: PageSet,
    payload: PageSet,
    transient: PageSet,
    retired: PageRanges,
    retired_nodes: u64,
    freed_payload: u64,
    #[cfg(feature = "test-hooks")]
    fault: Option<PlannerFault>,
    /// Pages above twice the floor this transaction may not take from S when it lowers S
    /// (rule 3 extended, [`SpaceTransaction::keep_reserve`]); 0 unless a caller sets it.
    kept_reserve: u64,
}

impl SpaceTransaction {
    /// Starts generation N + 1: reads R(N) and the lowest [`CANDIDATE_PAGES`] free pages of
    /// F(N).
    pub fn begin(store: &mut dyn PageStore, state: &AllocatorState) -> Result<Self, SlateError> {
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
            metadata: PageSet::new(),
            payload: PageSet::new(),
            transient: PageSet::new(),
            retired: PageRanges::new(),
            retired_nodes: 0,
            freed_payload: 0,
            #[cfg(feature = "test-hooks")]
            fault: None,
            kept_reserve: 0,
        };
        transaction.read_ahead(store, &tree, CANDIDATE_PAGES)?;
        Ok(transaction)
    }

    /// Reads free pages of F(N) above `loaded_until` until `want` are waiting.
    fn read_ahead(
        &mut self,
        store: &mut dyn PageStore,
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

    /// Arms a deliberate fault (tests only).
    #[cfg(feature = "test-hooks")]
    pub fn inject_planner_fault(&mut self, fault: PlannerFault) {
        self.fault = Some(fault);
    }

    /// Keeps `pages` out of this transaction's reach when it lowers S: rule 3 becomes
    /// S(N + 1) >= twice the floor plus `pages`, the floor being the live one computed for
    /// N + 1. A transaction that does not lower S is not affected, and neither are rules 1
    /// and 2. The commit coordinator sets it on client group commits (#717, #723), so the
    /// pages stay for session abandonment and the housekeeping after it, which never set it,
    /// and some of them for deletes, for which it sets less.
    pub fn keep_reserve(&mut self, pages: u64) {
        self.kept_reserve = pages;
    }

    /// Whether a test armed the fault that drops a free range after the rebuild.
    fn drop_free_range_fault(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.fault == Some(PlannerFault::DropFreeRange)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    }

    /// Whether a test armed the negative control that skips the deferred-free rule.
    fn skip_deferred_free_fault(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            self.fault == Some(PlannerFault::SkipDeferredFree)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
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
            grows: self.grows(0)?,
        })
    }

    /// Whether the transaction grows net, with `payload` more payload pages: more new
    /// payload pages than older ones freed, or more new nodes than older nodes retired plus
    /// [`HEADROOM_GROWTH_SLACK_NODES`]. Only a transaction that does not grow may use the
    /// headroom.
    fn grows(&self, payload: u64) -> Result<bool, SlateError> {
        let new_payload = count(self.payload.len())?
            .checked_add(payload)
            .ok_or_else(internal)?;
        let allowed_nodes = self
            .retired_nodes
            .checked_add(HEADROOM_GROWTH_SLACK_NODES)
            .ok_or_else(internal)?;
        Ok(new_payload > self.freed_payload || count(self.metadata.len())? > allowed_nodes)
    }

    /// Pages that leave the free set for good so far: taken and not released again.
    fn consumed(&self) -> Result<u64, SlateError> {
        self.taken
            .pages()
            .checked_sub(count(self.transient.len())?)
            .ok_or_else(internal)
    }

    /// S(N) = free(N) + |R(N)|: the pages free in F(N + 1) if nothing were consumed.
    fn reclaimable(&self) -> Result<u64, SlateError> {
        self.state
            .counters
            .free
            .checked_add(self.previous.ranges.pages())
            .ok_or_else(internal)
    }

    /// Whether consuming `more` pages beyond what is consumed now keeps F(N + 1) at or above
    /// the floor that applies: [`EMERGENCY_HEADROOM_PAGES`] for a transaction that grows,
    /// [`MIN_NEXT_COMMIT_PAGES`] for one that does not.
    fn within_floor(&self, more: u64, grows: bool) -> Result<bool, SlateError> {
        let floor = if grows {
            EMERGENCY_HEADROOM_PAGES
        } else {
            MIN_NEXT_COMMIT_PAGES
        };
        let consumed = self.consumed()?.checked_add(more).ok_or_else(internal)?;
        let reclaimable = self.reclaimable()?;
        Ok(consumed
            .checked_add(floor)
            .is_some_and(|needed| needed <= reclaimable))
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
    /// [`SlateError::NoSpace`] when the page, the metadata so far and the smallest pool
    /// would break the floor that applies (see the module notes).
    pub fn allocate_payload_page(&mut self) -> Result<u64, SlateError> {
        if count(self.payload.len())? >= MAX_PAYLOAD_PAGES {
            return Err(SlateError::TransactionTooLarge);
        }
        let fresh = u64::from(self.transient.is_empty());
        let more = fresh.checked_add(INITIAL_POOL_PAGES).ok_or_else(internal)?;
        if !self.within_floor(more, self.grows(1)?)? {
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

        let grows = self.grows(0)?;
        if !self.within_floor(INITIAL_POOL_PAGES, grows)? {
            return Err(SlateError::NoSpace);
        }
        let ceiling = MAX_METADATA_PAGES
            .checked_sub(count(self.metadata.len())?)
            .ok_or(SlateError::TransactionTooLarge)?;
        let mut target = INITIAL_POOL_PAGES.min(ceiling);
        let mut pool = PageSet::new();
        let mut attempts = 0u32;
        loop {
            attempts = attempts.checked_add(1).ok_or_else(internal)?;
            while count(pool.len())? < target {
                let page = self.take_pool_page(&mut store, &old_free)?;
                pool.insert(page);
            }
            // Rechecked after every doubling: a bigger pool consumes more.
            if !self.within_floor(0, grows)? {
                return Err(SlateError::NoSpace);
            }
            for page in &pool {
                store.discard(*page);
            }
            if let Some(mut plan) = self.attempt(&mut store, &old_free, &pool, attempts, grows)? {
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
    fn take_pool_page(
        &mut self,
        store: &mut dyn PageStore,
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
        pool: &PageSet,
        attempts: u32,
        grows: bool,
    ) -> Result<Option<CommitPlan>, SlateError> {
        let page_count = self.state.page_count;
        let previous = &self.previous;
        // Step 2: everything taken leaves the free set, except pages released again that
        // the pool did not take; R(N) joins it.
        let mut removed = self.taken.clone();
        for page in &self.transient {
            removed.remove(*page, 1).map_err(|_| internal())?;
        }

        // The negative control that skips the deferred-free rule frees this transaction's
        // retired pages at once instead of listing them in R(N + 1).
        let skip_deferred = self.skip_deferred_free_fault();
        let mut added = previous.ranges.clone();
        if skip_deferred {
            for range in self.retired.ranges() {
                added.insert(range.start, range.count)?;
            }
        }

        // Step 3: the free tree's new paths, from the pool only.
        let mut pool_allocator = PoolAllocator {
            available: pool.clone(),
            handed_out: PageSet::new(),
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
            &added,
            page_count,
            self.drop_free_range_fault(),
        );
        let (old_records, new_records) = match edits {
            Ok(edits) => edits,
            Err(SlateError::NoSpace) if pool_allocator.exhausted => return Ok(None),
            Err(error) => return Err(error),
        };

        // Step 4: R(N + 1) on the rest of the pool.
        let mut retired = if skip_deferred {
            PageRanges::new()
        } else {
            self.retired.clone()
        };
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
            free_tree_pages.insert(*page, 1).map_err(|_| internal())?;
        }
        let mut list_set = PageRanges::new();
        for page in list_pages {
            list_set.insert(*page, 1).map_err(|_| internal())?;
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
            .and_then(|free| free.checked_add(added.pages()))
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

        // The floors, on the exact result: F(N + 1) must fund the smallest next commit (its
        // cost computed from F(N + 1) and R(N + 1)); a transaction that grows must leave the
        // headroom too; and one that lowers S = free + retired must leave enough for two
        // smallest commits, so the next commit can pass this same check.
        let (next_floor, rebuild_bound) = commit_floor(
            &free_tree,
            store,
            &next_retired,
            page_count,
            free_nodes.pages(),
        )?;
        let reclaimable_after = free_read
            .checked_add(next_retired.pages())
            .ok_or_else(internal)?;
        let lowers = reclaimable_after < self.reclaimable()?;
        let kept = least_reclaimable(next_floor, self.kept_reserve);
        if free_read < next_floor
            || (grows && free_read < EMERGENCY_HEADROOM_PAGES)
            || (lowers && reclaimable_after < kept)
        {
            return Err(SlateError::NoSpace);
        }

        let mut pool_set = PageRanges::new();
        for page in pool {
            pool_set.insert(*page, 1).map_err(|_| internal())?;
        }
        Ok(Some(CommitPlan {
            summary: PlanSummary {
                state: AllocatorState {
                    page_count,
                    generation: self.generation,
                    free_root: free_tree.root(),
                    deferred_head,
                    free_nodes,
                    commit_floor: next_floor,
                    rebuild_bound,
                    counters,
                },
                allocated,
                free_tree_pages,
                list_pages: list_set,
                pool: pool_set,
                released: previous.ranges.clone(),
                retired: next_retired,
                consumed: removed.pages(),
                attempts,
                grows,
            },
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
        let mut seen = PageSet::new();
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
                self.retired.insert(at.page, 1).map_err(|_| internal())?;
                self.retired_nodes = self.retired_nodes.checked_add(1).ok_or_else(internal)?;
            }
        }
        Ok(())
    }
}

/// The only allocator the free tree's own copy-on-write path ever sees: a fixed set of
/// pool pages, already outside the proposed free set. It cannot take any other page.
struct PoolAllocator {
    available: PageSet,
    handed_out: PageSet,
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
        let mut seen = PageSet::new();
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
fn rebuild_free_tree(
    tree: &mut BTree,
    store: &mut dyn PageStore,
    allocator: &mut PoolAllocator,
    generation: u64,
    removed: &PageRanges,
    added: &PageRanges,
    page_count: u64,
    drop_free_range: bool,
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
    // Inserted one by one rather than collected: `PageRanges` yields its ranges sorted and
    // disjoint, and collecting into a map would link a slice sort for nothing (#660).
    let mut records = FreeRecords::new();
    for range in new.ranges() {
        records.insert(range.start, range.count);
    }
    let new = records;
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
    if drop_free_range {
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

/// What a plan for generation N + 1 does, for the caller, the scrub and the tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSummary {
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
    /// Pages that left the free set: F(N + 1) = F(N) - consumed + R(N).
    pub consumed: u64,
    /// Plans tried: 1 unless the pool ran out.
    pub attempts: u32,
    /// Whether the transaction grows net (and so could not use the headroom).
    pub grows: bool,
}

/// A complete, validated plan for generation N + 1, holding the pages to write. Publish it
/// once with [`CommitPlan::publish`], then flush and write a selector naming
/// `state.free_root()` and `state.deferred_head()` with the transaction's other roots; once
/// that selector is durable, `state` is the allocator's next state.
#[derive(PartialEq, Eq)]
pub struct CommitPlan {
    pub summary: PlanSummary,
    pages: BTreeMap<u64, Vec<u8>>,
}

impl CommitPlan {
    /// The pages publication writes, in order.
    pub fn staged_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.pages.keys().copied()
    }

    /// Writes every page of the plan to `store` in page order, once: the plan is consumed.
    /// It allocates nothing and does not flush. Returns the summary, whose `state` becomes
    /// current once the selector naming it is durable.
    pub fn publish(self, store: &mut dyn PageStore) -> Result<PlanSummary, SlateError> {
        for (page, bytes) in &self.pages {
            store.write_page(*page, bytes)?;
        }
        Ok(self.summary)
    }
}

impl fmt::Debug for CommitPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitPlan")
            .field("summary", &self.summary)
            .field("pages", &self.pages.len())
            .finish()
    }
}
