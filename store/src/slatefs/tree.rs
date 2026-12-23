//! The paged copy-on-write B+ tree (section 3, "B+ tree").
//!
//! Leaves hold [`Record`]s in strictly increasing bytewise key order. Internal nodes hold
//! one [`ChildEntry`] per child: the child's minimum key and its [`PageRef`]. A search
//! descends to the child with the greatest minimum at or below the key (the first child if
//! the key is below every minimum). There are no sibling links: a [`Cursor`] keeps the
//! path from the root as a bounded stack of ancestors.
//!
//! Every node read is checked against the reference its parent holds and against the key
//! range its parent gives it: a non-root node's first key must equal the parent's entry
//! key, and its last key must be below the next entry's key (or the parent's own upper
//! bound). That check runs on every descent, for lookups, scans and mutations alike.
//!
//! A mutation never edits a page. It reads the path, builds the replacement nodes in
//! memory, checks the height limit, and only then allocates and writes the new pages,
//! children before parents (a parent's reference carries its child's CRC). The pages it
//! replaced are reported in one all-or-nothing [`PageAllocator::retire_pages`] call once
//! every new page is written, and the tree's root changes only after that call succeeds.
//!
//! Failure contract: if `insert` or `remove` returns an error, the tree keeps its old root
//! (which still reads exactly as before) and no page of the failed operation was retired.
//! Pages allocated for it are not handed back one by one: once allocation has started,
//! any error means the caller must discard the transaction's allocator state as a whole.
//! A delete can fail with [`SlateError::HeightLimit`] too, in theory: removing a minimum
//! can lengthen a separator key, which can split a full internal node up to the root of a
//! tree already at [`MAX_TREE_HEIGHT`].

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Bound;

use super::codec::{PageRef, PAGE_REF_BYTES};
use super::geometry::{PageStore, FIRST_TREE_PAGE, PAGE_SIZE};
use super::node::{
    decode_node, encode_node, record_cost, ChildEntry, Node, NodeBody, NodeExpectation, Record,
    TreeId, MAX_LEVEL, NODE_CAPACITY,
};
use super::space::PageSet;
use super::{Corruption, SlateError};

/// The shortest key.
pub const MIN_KEY_BYTES: usize = 1;
/// The longest key.
pub const MAX_KEY_BYTES: usize = 272;
/// The longest value.
pub const MAX_VALUE_BYTES: usize = 512;
/// The most levels a tree may have; an operation that needs more fails with
/// [`SlateError::HeightLimit`].
pub const MAX_TREE_HEIGHT: usize = MAX_LEVEL as usize + 1;

/// Where a tree gets the pages it writes and reports the pages it replaces. The
/// free-extent tree and transaction planner (#538) implement it; the tree itself has no
/// allocation policy. The tree takes it as `&mut dyn PageAllocator`, so the transaction's
/// allocator and the planner's pool share one copy of the tree's code (#660).
pub trait PageAllocator {
    /// A page for one new node of the running transaction. It must not be a selector
    /// page, and must not be reachable from any root a reader may still use.
    fn allocate_page(&mut self) -> Result<u64, SlateError>;

    /// The nodes one successful operation replaced, all at once: none is reachable from the
    /// tree's new root, but the previous root may still reach them. The call is
    /// all-or-nothing: on `Err` the allocator must have recorded none of `pages`, and the
    /// operation then fails with the tree's root unchanged.
    fn retire_pages(&mut self, pages: &[PageRef]) -> Result<(), SlateError>;
}

/// Which tree a [`BTree`] is: every node it reads must carry this tree ID and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TreeIdentity {
    tree: TreeId,
    owner: u64,
}

impl TreeIdentity {
    /// A B+ tree identity. The retirement list is not a B+ tree; a dataset data tree has a
    /// nonzero owner (its dataset ID) and every other tree has owner 0.
    pub fn new(tree: TreeId, owner: u64) -> Result<Self, SlateError> {
        if tree == TreeId::Retirement {
            return Err(SlateError::InvalidEncoding(Corruption::WrongTree));
        }
        if !tree.owner_allowed(owner) {
            return Err(SlateError::InvalidEncoding(Corruption::WrongOwner));
        }
        Ok(Self { tree, owner })
    }

    pub const fn tree(&self) -> TreeId {
        self.tree
    }

    pub const fn owner(&self) -> u64 {
        self.owner
    }
}

/// What a full walk of a tree found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    pub height: usize,
    pub nodes: usize,
    pub leaves: usize,
    pub records: usize,
    /// Every page the tree reaches, in walk order.
    pub pages: Vec<u64>,
}

/// A handle to one B+ tree: its identity and its current root. Copying the handle keeps
/// the old root readable as long as its pages are not reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BTree {
    identity: TreeIdentity,
    root: PageRef,
}

impl BTree {
    /// Writes an empty root leaf and returns the tree it roots.
    pub fn create(
        store: &mut dyn PageStore,
        allocator: &mut dyn PageAllocator,
        identity: TreeIdentity,
        generation: u64,
    ) -> Result<Self, SlateError> {
        let mut writer = Writer::new(store, identity);
        let root = writer.materialize(
            allocator,
            generation,
            Pending {
                level: 0,
                body: PendingBody::Leaf(Vec::new()),
            },
        )?;
        Ok(Self { identity, root })
    }

    /// The tree rooted at `root`. Nothing is read until the tree is used, and every read
    /// is checked then.
    pub fn open(identity: TreeIdentity, root: PageRef) -> Result<Self, SlateError> {
        root.check_node()?;
        Ok(Self { identity, root })
    }

    pub const fn identity(&self) -> TreeIdentity {
        self.identity
    }

    pub const fn root(&self) -> PageRef {
        self.root
    }

    /// The value stored under `key`.
    pub fn get(
        &self,
        store: &mut dyn PageStore,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, SlateError> {
        check_key(key)?;
        let mut visit = Visit::root(self.root);
        loop {
            let node = load(store, self.identity, &visit)?;
            match node.body {
                NodeBody::Leaf(records) => {
                    return Ok(match find(&records, key) {
                        Ok(index) => records.into_iter().nth(index).map(|record| record.value),
                        Err(_) => None,
                    });
                }
                NodeBody::Internal(entries) => {
                    let index = child_index(&entries, key);
                    visit = Visit::child(&entries, index, &visit.bounds.high, node.header.level)?;
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
    }

    /// The record with the greatest key at or below `key`, if there is one. The free-extent
    /// tree uses it to find the range holding a page.
    pub fn floor(
        &self,
        store: &mut dyn PageStore,
        key: &[u8],
    ) -> Result<Option<Record>, SlateError> {
        check_key(key)?;
        let mut visit = Visit::root(self.root);
        loop {
            let node = load(store, self.identity, &visit)?;
            match node.body {
                NodeBody::Leaf(records) => {
                    // A non-root leaf starts at its parent's entry key, which is at or below
                    // `key` unless the key is below every key in the tree.
                    let below = records.partition_point(|record| record.key.as_slice() <= key);
                    return Ok(below
                        .checked_sub(1)
                        .and_then(|index| records.into_iter().nth(index)));
                }
                NodeBody::Internal(entries) => {
                    let index = child_index(&entries, key);
                    visit = Visit::child(&entries, index, &visit.bounds.high, node.header.level)?;
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
    }

    /// The pages a search for `key` reads, root first: the path an insert or delete of
    /// `key` copies. The allocator uses it to estimate what a later commit will copy.
    pub fn path(&self, store: &mut dyn PageStore, key: &[u8]) -> Result<Vec<u64>, SlateError> {
        Ok(self
            .path_items(store, key)?
            .into_iter()
            .map(|(page, _)| page)
            .collect())
    }

    /// [`BTree::path`] with each node's item count (records in a leaf, children in an
    /// internal node), root first. The allocator's next-commit estimate uses the counts to
    /// bound how often an insert can split a node.
    pub(crate) fn path_items(
        &self,
        store: &mut dyn PageStore,
        key: &[u8],
    ) -> Result<Vec<(u64, usize)>, SlateError> {
        check_key(key)?;
        let mut pages = Vec::with_capacity(MAX_TREE_HEIGHT);
        let mut visit = Visit::root(self.root);
        loop {
            let node = load(store, self.identity, &visit)?;
            let items = match &node.body {
                NodeBody::Leaf(records) => records.len(),
                NodeBody::Internal(entries) => entries.len(),
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            };
            pages.push((visit.at.page, items));
            match node.body {
                NodeBody::Leaf(_) => return Ok(pages),
                NodeBody::Internal(entries) => {
                    let index = child_index(&entries, key);
                    visit = Visit::child(&entries, index, &visit.bounds.high, node.header.level)?;
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
    }

    /// Inserts or updates `key`, writing the copied path with birth `generation`, and
    /// returns the previous value.
    pub fn insert(
        &mut self,
        store: &mut dyn PageStore,
        allocator: &mut dyn PageAllocator,
        generation: u64,
        key: &[u8],
        value: &[u8],
    ) -> Result<Option<Vec<u8>>, SlateError> {
        check_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(SlateError::InvalidValue { len: value.len() });
        }
        let mut writer = Writer::new(store, self.identity);
        let mut previous = None;
        let parts = writer.insert(Visit::root(self.root), key, value, &mut previous)?;
        let root = grow_root(parts)?;
        let root = writer.materialize(allocator, generation, root)?;
        writer.retire(allocator)?;
        self.root = root;
        Ok(previous)
    }

    /// Removes `key` and returns its value. Removing an absent key writes nothing.
    pub fn remove(
        &mut self,
        store: &mut dyn PageStore,
        allocator: &mut dyn PageAllocator,
        generation: u64,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, SlateError> {
        check_key(key)?;
        let mut writer = Writer::new(store, self.identity);
        let mut previous = None;
        let Some(parts) = writer.remove(Visit::root(self.root), key, &mut previous)? else {
            return Ok(None);
        };
        let mut root = if parts.is_empty() {
            Pending {
                level: 0,
                body: PendingBody::Leaf(Vec::new()),
            }
        } else {
            grow_root(parts)?
        };
        // Collapse singleton internal roots, reusing an existing child page unchanged when
        // it becomes the root.
        let root = loop {
            match root.body {
                PendingBody::Internal(mut slots) if slots.len() == 1 => {
                    let (key, slot) = slots.pop().ok_or(Corruption::EmptyNode)?;
                    let child_level = root.level.checked_sub(1).ok_or(Corruption::WrongLevel)?;
                    match slot {
                        Slot::New(child) => root = *child,
                        Slot::Existing(at) => {
                            let visit = Visit {
                                at,
                                level: Some(child_level),
                                bounds: Bounds {
                                    low: Some(key),
                                    high: None,
                                },
                                root: false,
                            };
                            let node = writer.load(&visit)?;
                            match node.body {
                                NodeBody::Internal(entries) if entries.len() == 1 => {
                                    writer.retired.push(at);
                                    root = Pending {
                                        level: node.header.level,
                                        body: PendingBody::Internal(existing_slots(entries)),
                                    };
                                }
                                _ => break at,
                            }
                        }
                    }
                }
                body => {
                    break writer.materialize(
                        allocator,
                        generation,
                        Pending {
                            level: root.level,
                            body,
                        },
                    )?
                }
            }
        };
        writer.retire(allocator)?;
        self.root = root;
        Ok(previous)
    }

    /// A cursor over the records with keys inside (`start`, `end`), in key order.
    pub fn range(
        &self,
        store: &mut dyn PageStore,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Cursor, SlateError> {
        let mut cursor = Cursor {
            identity: self.identity,
            frames: Vec::with_capacity(MAX_TREE_HEIGHT),
            leaf: Vec::new(),
            position: 0,
            end: match end {
                Bound::Included(key) => Bound::Included(key.to_vec()),
                Bound::Excluded(key) => Bound::Excluded(key.to_vec()),
                Bound::Unbounded => Bound::Unbounded,
            },
            finished: false,
        };
        let mut visit = Visit::root(self.root);
        loop {
            let node = load(store, self.identity, &visit)?;
            let level = node.header.level;
            match node.body {
                NodeBody::Leaf(records) => {
                    cursor.position = match start {
                        Bound::Unbounded => 0,
                        Bound::Included(key) => {
                            records.partition_point(|record| record.key.as_slice() < key)
                        }
                        Bound::Excluded(key) => {
                            records.partition_point(|record| record.key.as_slice() <= key)
                        }
                    };
                    cursor.leaf = records;
                    return Ok(cursor);
                }
                NodeBody::Internal(entries) => {
                    let index = match start {
                        Bound::Unbounded => 0,
                        Bound::Included(key) | Bound::Excluded(key) => child_index(&entries, key),
                    };
                    let next = Visit::child(&entries, index, &visit.bounds.high, level)?;
                    cursor.push(Frame {
                        entries,
                        index,
                        level,
                        high: visit.bounds.high,
                    })?;
                    visit = next;
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
    }

    /// The records with keys in `start..end` that lie in leaves `self` and `other` do not share,
    /// each tree's in key order. A leaf both trees name by the same reference holds the same
    /// records in both and is not read, so for two trees of one commit this reads the internal
    /// nodes above the range and the leaves the commit replaced. A record of either tree that is
    /// in neither list is in both trees, unchanged.
    pub(super) fn unshared_records(
        &self,
        other: &Self,
        store: &mut dyn PageStore,
        start: &[u8],
        end: &[u8],
    ) -> Result<(Vec<Record>, Vec<Record>), SlateError> {
        let mine = self.leaves_over(store, start, end)?;
        let theirs = other.leaves_over(store, start, end)?;
        let mut unshared = |tree: &Self, leaves: &[Visit], others: &[Visit]| {
            let mut found = Vec::new();
            for leaf in leaves {
                if others.iter().any(|other| other.at == leaf.at) {
                    continue;
                }
                let NodeBody::Leaf(records) = load(store, tree.identity, leaf)?.body else {
                    return Err(SlateError::Corrupt(Corruption::WrongNodeType));
                };
                found.extend(records.into_iter().filter(|record| {
                    record.key.as_slice() >= start && record.key.as_slice() < end
                }));
            }
            Ok(found)
        };
        Ok((
            unshared(self, &mine, &theirs)?,
            unshared(other, &theirs, &mine)?,
        ))
    }

    /// Every leaf that may hold a key in `start..end`, in key order, reading only the internal
    /// nodes above them (and a root, whose level nothing above it says).
    fn leaves_over(
        &self,
        store: &mut dyn PageStore,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Visit>, SlateError> {
        let mut leaves = Vec::new();
        let mut stack = vec![Visit::root(self.root)];
        while let Some(visit) = stack.pop() {
            if visit.level == Some(0) {
                leaves.push(visit);
                continue;
            }
            let node = load(store, self.identity, &visit)?;
            match node.body {
                NodeBody::Leaf(_) => leaves.push(visit),
                NodeBody::Internal(entries) => {
                    let first = child_index(&entries, start);
                    // An entry's key is its child's minimum. Last child first: the stack turns
                    // the order round.
                    let after = entries.partition_point(|entry| entry.key.as_slice() < end);
                    for index in (first..after.max(first + 1)).rev() {
                        stack.push(Visit::child(
                            &entries,
                            index,
                            &visit.bounds.high,
                            node.header.level,
                        )?);
                    }
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
        Ok(leaves)
    }

    /// One page of at most `limit` records with keys after `after` (from the start when
    /// `None`). Resume by passing the last key returned.
    pub fn page_after(
        &self,
        store: &mut dyn PageStore,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Record>, SlateError> {
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut cursor = self.range(store, start, Bound::Unbounded)?;
        let mut records = Vec::new();
        while records.len() < limit {
            match cursor.next(store)? {
                Some(record) => records.push(record),
                None => break,
            }
        }
        Ok(records)
    }

    /// Reads and checks every node of the tree, and fails if any page is reachable twice.
    pub fn verify(&self, store: &mut dyn PageStore) -> Result<TreeStats, SlateError> {
        let visit = Visit::root(self.root);
        let root = load(store, self.identity, &visit)?;
        let mut stats = TreeStats {
            height: usize::from(root.header.level) + 1,
            ..TreeStats::default()
        };
        let mut seen = PageSet::new();
        walk(store, self.identity, &visit, root, &mut seen, &mut stats)?;
        Ok(stats)
    }
}

/// One leaf found by [`BTree::leaves`]: its path from the root (page and item count of each
/// node, the leaf last) and the lowest key its parent gives it (`None` for a root leaf).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeafPath {
    pub(crate) path: Vec<(u64, usize)>,
    pub(crate) low: Option<Vec<u8>>,
}

impl BTree {
    /// Every leaf in key order, reading and checking every node once (as
    /// [`BTree::verify`]). A search for a key ends in the last leaf whose `low` is at or
    /// below it, or in the first leaf.
    pub(crate) fn leaves(&self, store: &mut dyn PageStore) -> Result<Vec<LeafPath>, SlateError> {
        let mut leaves = Vec::new();
        let mut path = Vec::with_capacity(MAX_TREE_HEIGHT);
        let mut seen = PageSet::new();
        collect_leaves(
            store,
            self.identity,
            &Visit::root(self.root),
            &mut path,
            &mut seen,
            &mut leaves,
        )?;
        Ok(leaves)
    }
}

fn collect_leaves(
    store: &mut dyn PageStore,
    identity: TreeIdentity,
    visit: &Visit,
    path: &mut Vec<(u64, usize)>,
    seen: &mut PageSet,
    leaves: &mut Vec<LeafPath>,
) -> Result<(), SlateError> {
    if !seen.insert(visit.at.page) {
        return Err(Corruption::DuplicatePage.into());
    }
    let node = load(store, identity, visit)?;
    match node.body {
        NodeBody::Leaf(records) => {
            path.push((visit.at.page, records.len()));
            leaves.push(LeafPath {
                path: path.clone(),
                low: visit.bounds.low.clone(),
            });
        }
        NodeBody::Internal(entries) => {
            path.push((visit.at.page, entries.len()));
            for index in 0..entries.len() {
                let child = Visit::child(&entries, index, &visit.bounds.high, node.header.level)?;
                collect_leaves(store, identity, &child, path, seen, leaves)?;
            }
        }
        NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
    }
    path.pop();
    Ok(())
}

fn walk(
    store: &mut dyn PageStore,
    identity: TreeIdentity,
    visit: &Visit,
    node: Node,
    seen: &mut PageSet,
    stats: &mut TreeStats,
) -> Result<(), SlateError> {
    if !seen.insert(visit.at.page) {
        return Err(Corruption::DuplicatePage.into());
    }
    stats.nodes += 1;
    stats.pages.push(visit.at.page);
    match node.body {
        NodeBody::Leaf(records) => {
            stats.leaves += 1;
            stats.records += records.len();
        }
        NodeBody::Internal(entries) => {
            for index in 0..entries.len() {
                let child = Visit::child(&entries, index, &visit.bounds.high, node.header.level)?;
                let child_node = load(store, identity, &child)?;
                walk(store, identity, &child, child_node, seen, stats)?;
            }
        }
        NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
    }
    Ok(())
}

/// A range scan in progress. It holds the path from the root to the current leaf (at most
/// [`MAX_TREE_HEIGHT`] nodes) and reads the next leaf through that path, checking every
/// node it descends into, instead of following sibling links.
#[derive(Debug)]
pub struct Cursor {
    identity: TreeIdentity,
    frames: Vec<Frame>,
    leaf: Vec<Record>,
    position: usize,
    end: Bound<Vec<u8>>,
    finished: bool,
}

#[derive(Debug)]
struct Frame {
    entries: Vec<ChildEntry>,
    index: usize,
    level: u8,
    high: Option<Vec<u8>>,
}

impl Cursor {
    /// The next record in key order, or `None` past the end of the range. Use the same
    /// store, unchanged, that created the cursor.
    pub fn next(&mut self, store: &mut dyn PageStore) -> Result<Option<Record>, SlateError> {
        loop {
            if self.finished {
                return Ok(None);
            }
            if let Some(record) = self.leaf.get_mut(self.position) {
                if !before_end(&self.end, &record.key) {
                    self.finished = true;
                    return Ok(None);
                }
                self.position += 1;
                return Ok(Some(core::mem::take(record)));
            }
            self.advance(store)?;
        }
    }

    /// Moves to the leftmost leaf of the next subtree, or finishes.
    fn advance(&mut self, store: &mut dyn PageStore) -> Result<(), SlateError> {
        let visit = loop {
            let Some(frame) = self.frames.last_mut() else {
                self.finished = true;
                return Ok(());
            };
            frame.index += 1;
            if let Some(entry) = frame.entries.get(frame.index) {
                // The entry key is the child's minimum: past the end, nothing is left.
                if !before_end(&self.end, &entry.key) {
                    self.finished = true;
                    return Ok(());
                }
                break Visit::child(&frame.entries, frame.index, &frame.high, frame.level)?;
            }
            self.frames.pop();
        };
        let mut visit = visit;
        loop {
            let node = load(store, self.identity, &visit)?;
            let level = node.header.level;
            match node.body {
                NodeBody::Leaf(records) => {
                    self.leaf = records;
                    self.position = 0;
                    return Ok(());
                }
                NodeBody::Internal(entries) => {
                    let next = Visit::child(&entries, 0, &visit.bounds.high, level)?;
                    self.push(Frame {
                        entries,
                        index: 0,
                        level,
                        high: visit.bounds.high,
                    })?;
                    visit = next;
                }
                NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
            }
        }
    }

    fn push(&mut self, frame: Frame) -> Result<(), SlateError> {
        if self.frames.len() >= MAX_TREE_HEIGHT {
            return Err(Corruption::LevelTooHigh.into());
        }
        self.frames.push(frame);
        Ok(())
    }
}

fn before_end(end: &Bound<Vec<u8>>, key: &[u8]) -> bool {
    match end {
        Bound::Unbounded => true,
        Bound::Included(end) => key <= end.as_slice(),
        Bound::Excluded(end) => key < end.as_slice(),
    }
}

fn check_key(key: &[u8]) -> Result<(), SlateError> {
    if key.len() < MIN_KEY_BYTES || key.len() > MAX_KEY_BYTES {
        return Err(SlateError::InvalidKey { len: key.len() });
    }
    Ok(())
}

fn find(records: &[Record], key: &[u8]) -> Result<usize, usize> {
    records.binary_search_by(|record| record.key.as_slice().cmp(key))
}

/// The child to descend into for `key`: the greatest minimum at or below it, or the first.
fn child_index(entries: &[ChildEntry], key: &[u8]) -> usize {
    entries
        .partition_point(|entry| entry.key.as_slice() <= key)
        .saturating_sub(1)
}

/// The key range a node must lie in. A non-root node's first key must equal `low`, and
/// every key must be below `high` when it is set.
#[derive(Clone, Debug, Default)]
struct Bounds {
    low: Option<Vec<u8>>,
    high: Option<Vec<u8>>,
}

/// A node to read, with everything its parent says about it.
#[derive(Clone, Debug)]
struct Visit {
    at: PageRef,
    level: Option<u8>,
    bounds: Bounds,
    root: bool,
}

impl Visit {
    fn root(at: PageRef) -> Self {
        Self {
            at,
            level: None,
            bounds: Bounds::default(),
            root: true,
        }
    }

    fn child(
        entries: &[ChildEntry],
        index: usize,
        parent_high: &Option<Vec<u8>>,
        parent_level: u8,
    ) -> Result<Self, SlateError> {
        let entry = entries.get(index).ok_or(Corruption::EmptyNode)?;
        Ok(Self {
            at: entry.child,
            level: Some(parent_level.checked_sub(1).ok_or(Corruption::WrongLevel)?),
            bounds: Bounds {
                low: Some(entry.key.clone()),
                high: entries
                    .get(index + 1)
                    .map(|next| next.key.clone())
                    .or_else(|| parent_high.clone()),
            },
            root: false,
        })
    }
}

/// Reads and checks one node: the codec checks, then the key-range context.
fn load(
    store: &mut dyn PageStore,
    identity: TreeIdentity,
    visit: &Visit,
) -> Result<Node, SlateError> {
    visit.at.check_node()?;
    let mut page = vec![0u8; PAGE_SIZE];
    let expect = NodeExpectation {
        tree: identity.tree,
        owner: identity.owner,
        level: visit.level,
    };
    store.read_node(visit.at, &expect, &mut page)?;
    let node = decode_node(&page, visit.at, &expect)?;
    let (first, last, len) = match &node.body {
        NodeBody::Leaf(records) => (
            records.first().map(|record| record.key.as_slice()),
            records.last().map(|record| record.key.as_slice()),
            records.len(),
        ),
        NodeBody::Internal(entries) => (
            entries.first().map(|entry| entry.key.as_slice()),
            entries.last().map(|entry| entry.key.as_slice()),
            entries.len(),
        ),
        NodeBody::DeferredFree { .. } => return Err(Corruption::WrongNodeType.into()),
    };
    if visit.root {
        if matches!(node.body, NodeBody::Internal(_)) && len < 2 {
            return Err(Corruption::SingletonRoot.into());
        }
        return Ok(node);
    }
    let (Some(first), Some(last)) = (first, last) else {
        return Err(Corruption::EmptyNode.into());
    };
    if visit.bounds.low.as_deref() != Some(first) {
        return Err(Corruption::ContextViolation.into());
    }
    if visit
        .bounds
        .high
        .as_deref()
        .is_some_and(|high| last >= high)
    {
        return Err(Corruption::ContextViolation.into());
    }
    Ok(node)
}

/// A child of a node under construction: an unchanged page or a new node.
enum Slot {
    Existing(PageRef),
    New(Box<Pending>),
}

/// A node built in memory, not yet allocated or written.
struct Pending {
    level: u8,
    body: PendingBody,
}

enum PendingBody {
    Leaf(Vec<Record>),
    Internal(Vec<(Vec<u8>, Slot)>),
}

impl Pending {
    /// The parent entry for this node: its minimum key and the node itself.
    fn into_entry(self) -> Result<(Vec<u8>, Slot), SlateError> {
        let key = match &self.body {
            PendingBody::Leaf(records) => records.first().map(|record| record.key.clone()),
            PendingBody::Internal(slots) => slots.first().map(|(key, _)| key.clone()),
        }
        .ok_or(Corruption::EmptyNode)?;
        Ok((key, Slot::New(Box::new(self))))
    }
}

impl PendingBody {
    fn costs(&self) -> Vec<usize> {
        match self {
            Self::Leaf(records) => records
                .iter()
                .map(|record| record_cost(record.key.len(), record.value.len()))
                .collect(),
            Self::Internal(slots) => slots
                .iter()
                .map(|(key, _)| record_cost(key.len(), PAGE_REF_BYTES))
                .collect(),
        }
    }

    fn bytes(&self) -> usize {
        self.costs().iter().sum()
    }

    fn from_node(node: Node) -> Result<Self, SlateError> {
        match node.body {
            NodeBody::Leaf(records) => Ok(Self::Leaf(records)),
            NodeBody::Internal(entries) => Ok(Self::Internal(existing_slots(entries))),
            NodeBody::DeferredFree { .. } => Err(Corruption::WrongNodeType.into()),
        }
    }

    /// `self` followed by `right`, both of the same kind.
    fn append(self, right: Self) -> Result<Self, SlateError> {
        match (self, right) {
            (Self::Leaf(mut left), Self::Leaf(right)) => {
                left.extend(right);
                Ok(Self::Leaf(left))
            }
            (Self::Internal(mut left), Self::Internal(right)) => {
                left.extend(right);
                Ok(Self::Internal(left))
            }
            _ => Err(Corruption::WrongNodeType.into()),
        }
    }
}

fn existing_slots(entries: Vec<ChildEntry>) -> Vec<(Vec<u8>, Slot)> {
    entries
        .into_iter()
        .map(|entry| (entry.key, Slot::Existing(entry.child)))
        .collect()
}

/// Replaces `remove` slots at `at` with the entries for `parts`.
fn replace_slots(
    slots: &mut Vec<(Vec<u8>, Slot)>,
    at: usize,
    remove: usize,
    parts: Vec<Pending>,
) -> Result<(), SlateError> {
    let end = at
        .checked_add(remove)
        .filter(|end| *end <= slots.len())
        .ok_or(Corruption::EmptyNode)?;
    let entries = parts
        .into_iter()
        .map(Pending::into_entry)
        .collect::<Result<Vec<_>, _>>()?;
    slots.splice(at..end, entries);
    Ok(())
}

/// Packs `body` into one node, or splits it into two nonempty nodes at the legal boundary
/// that best balances their bytes (the first such boundary on a tie).
fn normalize(level: u8, body: PendingBody) -> Result<Vec<Pending>, SlateError> {
    let costs = body.costs();
    let total: usize = costs.iter().sum();
    if total <= NODE_CAPACITY {
        return Ok(vec![Pending { level, body }]);
    }
    let mut best: Option<(usize, usize)> = None;
    let mut left = 0usize;
    for (index, cost) in costs.iter().enumerate().take(costs.len().saturating_sub(1)) {
        left += cost;
        let split = index + 1;
        let right = total - left;
        if left <= NODE_CAPACITY && right <= NODE_CAPACITY {
            let imbalance = left.abs_diff(right);
            if best.is_none_or(|(best_imbalance, _)| imbalance < best_imbalance) {
                best = Some((imbalance, split));
            }
        }
    }
    let (_, split) = best.ok_or(SlateError::NodeOverflow)?;
    let (left, right) = match body {
        PendingBody::Leaf(mut records) => {
            let right = records.split_off(split);
            (PendingBody::Leaf(records), PendingBody::Leaf(right))
        }
        PendingBody::Internal(mut slots) => {
            let right = slots.split_off(split);
            (PendingBody::Internal(slots), PendingBody::Internal(right))
        }
    };
    Ok(vec![
        Pending { level, body: left },
        Pending { level, body: right },
    ])
}

/// The new root for a top-level result of one node or two (a root split).
fn grow_root(mut parts: Vec<Pending>) -> Result<Pending, SlateError> {
    match parts.len() {
        1 => parts.pop().ok_or(SlateError::NodeOverflow),
        2 => {
            let level = parts[0]
                .level
                .checked_add(1)
                .filter(|level| *level <= MAX_LEVEL)
                .ok_or(SlateError::HeightLimit)?;
            let slots = parts
                .into_iter()
                .map(Pending::into_entry)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Pending {
                level,
                body: PendingBody::Internal(slots),
            })
        }
        _ => Err(SlateError::NodeOverflow),
    }
}

/// One mutation: the store, the tree's identity and the pages the mutation replaces.
struct Writer<'s> {
    store: &'s mut dyn PageStore,
    identity: TreeIdentity,
    retired: Vec<PageRef>,
}

impl<'s> Writer<'s> {
    fn new(store: &'s mut dyn PageStore, identity: TreeIdentity) -> Self {
        Self {
            store,
            identity,
            retired: Vec::new(),
        }
    }

    fn load(&mut self, visit: &Visit) -> Result<Node, SlateError> {
        load(self.store, self.identity, visit)
    }

    /// Inserts into the subtree at `visit` and returns its replacement (one or two nodes).
    fn insert(
        &mut self,
        visit: Visit,
        key: &[u8],
        value: &[u8],
        previous: &mut Option<Vec<u8>>,
    ) -> Result<Vec<Pending>, SlateError> {
        let node = self.load(&visit)?;
        self.retired.push(visit.at);
        let level = node.header.level;
        match node.body {
            NodeBody::Leaf(mut records) => {
                match find(&records, key) {
                    Ok(index) => {
                        let record = records.get_mut(index).ok_or(Corruption::EmptyNode)?;
                        *previous = Some(core::mem::replace(&mut record.value, value.to_vec()));
                    }
                    Err(index) => records.insert(
                        index,
                        Record {
                            key: key.to_vec(),
                            value: value.to_vec(),
                        },
                    ),
                }
                normalize(level, PendingBody::Leaf(records))
            }
            NodeBody::Internal(entries) => {
                let index = child_index(&entries, key);
                let child = Visit::child(&entries, index, &visit.bounds.high, level)?;
                let parts = self.insert(child, key, value, previous)?;
                let mut slots = existing_slots(entries);
                replace_slots(&mut slots, index, 1, parts)?;
                normalize(level, PendingBody::Internal(slots))
            }
            NodeBody::DeferredFree { .. } => Err(Corruption::WrongNodeType.into()),
        }
    }

    /// Removes from the subtree at `visit`. `None` means the key is absent and nothing
    /// changed; otherwise the replacement is zero nodes (the subtree emptied), one or two.
    fn remove(
        &mut self,
        visit: Visit,
        key: &[u8],
        previous: &mut Option<Vec<u8>>,
    ) -> Result<Option<Vec<Pending>>, SlateError> {
        let node = self.load(&visit)?;
        let level = node.header.level;
        match node.body {
            NodeBody::Leaf(mut records) => {
                let Ok(index) = find(&records, key) else {
                    return Ok(None);
                };
                *previous = Some(records.remove(index).value);
                self.retired.push(visit.at);
                if records.is_empty() && !visit.root {
                    return Ok(Some(Vec::new()));
                }
                Ok(Some(normalize(level, PendingBody::Leaf(records))?))
            }
            NodeBody::Internal(entries) => {
                let index = child_index(&entries, key);
                let child = Visit::child(&entries, index, &visit.bounds.high, level)?;
                let Some(parts) = self.remove(child, key, previous)? else {
                    return Ok(None);
                };
                self.retired.push(visit.at);
                let single = parts.len() == 1;
                let mut slots = existing_slots(entries.clone());
                replace_slots(&mut slots, index, 1, parts)?;
                if single {
                    self.merge_sibling(&mut slots, &entries, index, &visit.bounds.high, level)?;
                }
                if slots.is_empty() {
                    return Ok(Some(Vec::new()));
                }
                Ok(Some(normalize(level, PendingBody::Internal(slots))?))
            }
            NodeBody::DeferredFree { .. } => Err(Corruption::WrongNodeType.into()),
        }
    }

    /// Merges the rebuilt child at `index` with its left sibling, or else its right one,
    /// when their records fit in one node. `original` is the parent's entries before the
    /// change, which give each sibling its key range.
    fn merge_sibling(
        &mut self,
        slots: &mut Vec<(Vec<u8>, Slot)>,
        original: &[ChildEntry],
        index: usize,
        parent_high: &Option<Vec<u8>>,
        level: u8,
    ) -> Result<(), SlateError> {
        let child_bytes = match slots.get(index) {
            Some((_, Slot::New(pending))) => pending.body.bytes(),
            _ => return Ok(()),
        };
        let mut candidates = Vec::with_capacity(2);
        if index > 0 {
            candidates.push(index - 1);
        }
        if index + 1 < original.len() {
            candidates.push(index + 1);
        }
        for sibling in candidates {
            let visit = Visit::child(original, sibling, parent_high, level)?;
            let node = self.load(&visit)?;
            let sibling_body = PendingBody::from_node(node)?;
            if sibling_body.bytes() + child_bytes > NODE_CAPACITY {
                continue;
            }
            let child = match slots.get_mut(index) {
                Some((_, slot)) => core::mem::replace(slot, Slot::Existing(PageRef::NULL)),
                None => return Ok(()),
            };
            let Slot::New(child) = child else {
                return Err(Corruption::WrongNodeType.into());
            };
            let child_level = child.level;
            let (first, body) = if sibling < index {
                (sibling, sibling_body.append(child.body)?)
            } else {
                (index, child.body.append(sibling_body)?)
            };
            self.retired.push(visit.at);
            replace_slots(
                slots,
                first,
                2,
                vec![Pending {
                    level: child_level,
                    body,
                }],
            )?;
            return Ok(());
        }
        Ok(())
    }

    /// Allocates and writes `pending` and every new node below it, children first, and
    /// returns its reference.
    fn materialize(
        &mut self,
        allocator: &mut dyn PageAllocator,
        generation: u64,
        pending: Pending,
    ) -> Result<PageRef, SlateError> {
        let body = match pending.body {
            PendingBody::Leaf(records) => NodeBody::Leaf(records),
            PendingBody::Internal(slots) => {
                let mut entries = Vec::with_capacity(slots.len());
                for (key, slot) in slots {
                    let child = match slot {
                        Slot::Existing(child) => child,
                        Slot::New(child) => self.materialize(allocator, generation, *child)?,
                    };
                    entries.push(ChildEntry { key, child });
                }
                NodeBody::Internal(entries)
            }
        };
        let page = allocator.allocate_page()?;
        if page < FIRST_TREE_PAGE {
            return Err(SlateError::InvalidAllocation { page });
        }
        let (bytes, at) = encode_node(
            self.identity.tree,
            self.identity.owner,
            page,
            generation,
            pending.level,
            &body,
        )?;
        self.store.write_page(page, &bytes)?;
        Ok(at)
    }

    /// Reports every replaced page in one all-or-nothing call, once the new pages are
    /// written.
    fn retire(&mut self, allocator: &mut dyn PageAllocator) -> Result<(), SlateError> {
        allocator.retire_pages(&self.retired)
    }
}
