//! Host scrub (section 6, step 5): walks every root of one generation, builds the set of
//! pages they reach independently of the allocator's bookkeeping, and compares it with what
//! the free tree and the deferred-free list claim.
//!
//! Every page of the volume other than the four selector pages must be exactly one of
//! reachable, free or retired. A page in none is a leak; a page reached twice, or reached
//! and free, or reached and retired, or free and retired, is doubly claimed. The scrub
//! reports both instead of failing on them; it fails only on a page it cannot read or
//! decode.
//!
//! The reachable set follows the record schemas of section 4: the dataset directory
//! (tree 5, tag `0x01`: dataset ID, then a value of the schema version, the data-tree root
//! PageRef, the root object ID and the parent-data-generation hook) leads to each dataset's
//! data tree (tree 1), whose extent records (tag `0x04`: object ID and logical page index,
//! then the schema version, extent ID, physical page, page count u32, birth generation and
//! payload CRC-32C) name payload pages; object (`0x02`) and child (`0x03`) records name no
//! page, and any other data-tree tag is refused. The security tree (tree 2) names no page
//! beyond its own nodes.
//!
//! These constants pin the directory and extent value layouts: the object engine (#542)
//! must encode its records with them, or change this scrub in the same reviewed change.

use core::ops::Bound;

use super::codec::{read_array, read_u32, read_u64, PageRef, PAGE_REF_BYTES};
use super::deferred::read_deferred_list;
use super::free_tree::read_free_tree;
use super::geometry::{PageStore, FIRST_TREE_PAGE};
use super::node::TreeId;
use super::planner::SpaceCounters;
use super::space::PageRanges;
use super::tree::{BTree, TreeIdentity};
use super::{Corruption, SlateError};

/// Directory record tag: a dataset and its data-tree root.
pub const DIRECTORY_DATASET_TAG: u8 = 0x01;
/// Data-tree record tag: an object.
pub const DATA_OBJECT_TAG: u8 = 0x02;
/// Data-tree record tag: a child name.
pub const DATA_CHILD_TAG: u8 = 0x03;
/// Data-tree record tag: one extent of an object.
pub const DATA_EXTENT_TAG: u8 = 0x04;
/// Leaf-value schema version of the directory, data, security and free trees.
pub const RECORD_VERSION: u8 = 1;
/// Bytes in a directory key: tag and dataset ID.
pub const DIRECTORY_KEY_BYTES: usize = 9;
/// Bytes in a directory value: version, data-tree root, root object ID, parent hook.
pub const DIRECTORY_VALUE_BYTES: usize = 1 + PAGE_REF_BYTES + 8 + 8;
/// Bytes in an extent key: tag, object ID, logical page index.
pub const EXTENT_KEY_BYTES: usize = 17;
/// Bytes in an extent value: version, extent ID, physical page, page count u32, birth
/// generation, payload CRC-32C u32.
pub const EXTENT_VALUE_BYTES: usize = 1 + 8 + 8 + 4 + 8 + 4;

/// The roots one selector names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeRoots {
    pub page_count: u64,
    pub generation: u64,
    pub directory: PageRef,
    pub security: PageRef,
    pub free: PageRef,
    pub deferred: PageRef,
}

/// What a scrub found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Pages the roots reach: every tree and list node and every payload page.
    pub reachable: PageRanges,
    /// Pages the free tree holds.
    pub free: PageRanges,
    /// Pages the deferred-free list holds.
    pub retired: PageRanges,
    /// Pages that are neither reachable, free nor retired.
    pub leaked: PageRanges,
    /// Pages claimed more than once.
    pub doubly_claimed: PageRanges,
}

impl ScrubReport {
    /// No leak and no page claimed twice.
    pub fn is_clean(&self) -> bool {
        self.leaked.is_empty() && self.doubly_claimed.is_empty()
    }

    /// Whether the allocator's counters agree with the pages found.
    pub fn matches(&self, counters: &SpaceCounters) -> bool {
        self.free.pages() == counters.free
            && self.retired.pages() == counters.retired
            && self.reachable.pages() == counters.used
    }

    fn reach(&mut self, start: u64, count: u64) -> Result<(), SlateError> {
        for twice in self.reachable.intersection(start, count)? {
            self.doubly_claimed.union(twice.start, twice.count)?;
        }
        self.reachable.union(start, count)
    }

    fn reach_tree<S: PageStore>(&mut self, store: &mut S, tree: &BTree) -> Result<(), SlateError> {
        for page in tree.verify(store)?.pages {
            self.reach(page, 1)?;
        }
        Ok(())
    }

    /// Records every page of `claimed` that `other` also holds.
    fn cross(&mut self, claimed: &PageRanges, other: &PageRanges) -> Result<(), SlateError> {
        for range in claimed.ranges() {
            for both in other.intersection(range.start, range.count)? {
                self.doubly_claimed.union(both.start, both.count)?;
            }
        }
        Ok(())
    }
}

/// Scrubs the generation whose roots are `roots`.
pub fn scrub<S: PageStore>(store: &mut S, roots: &VolumeRoots) -> Result<ScrubReport, SlateError> {
    let page_count = roots.page_count;
    let mut report = ScrubReport::default();

    let directory = BTree::open(
        TreeIdentity::new(TreeId::DatasetDirectory, 0)?,
        roots.directory,
    )?;
    report.reach_tree(store, &directory)?;
    let mut datasets = directory.range(store, Bound::Unbounded, Bound::Unbounded)?;
    while let Some(record) = datasets.next(store)? {
        let (dataset, root) = decode_directory_record(&record.key, &record.value)?;
        let identity =
            TreeIdentity::new(TreeId::DatasetData, dataset).map_err(|_| Corruption::BadRecord)?;
        let data = BTree::open(identity, root)?;
        report.reach_tree(store, &data)?;
        let mut records = data.range(store, Bound::Unbounded, Bound::Unbounded)?;
        while let Some(record) = records.next(store)? {
            if let Some(page) = decode_data_record(&record.key, &record.value, page_count)? {
                report.reach(page, 1)?;
            }
        }
    }

    let security = BTree::open(TreeIdentity::new(TreeId::Security, 0)?, roots.security)?;
    report.reach_tree(store, &security)?;

    let free = read_free_tree(store, roots.free, page_count)?;
    for nodes in free.nodes.ranges() {
        report.reach(nodes.start, nodes.count)?;
    }
    report.free = free.ranges;

    let deferred = read_deferred_list(store, roots.deferred, roots.generation, page_count)?;
    for node in &deferred.nodes {
        report.reach(node.page, 1)?;
    }
    report.retired = deferred.ranges;

    let reachable = report.reachable.clone();
    let free = report.free.clone();
    let retired = report.retired.clone();
    report.cross(&free, &reachable)?;
    report.cross(&retired, &reachable)?;
    report.cross(&free, &retired)?;

    if page_count > FIRST_TREE_PAGE {
        let mut leaked = PageRanges::from_range(FIRST_TREE_PAGE, page_count - FIRST_TREE_PAGE)?;
        for set in [&reachable, &free, &retired] {
            for range in set.ranges() {
                leaked.subtract(range.start, range.count)?;
            }
        }
        report.leaked = leaked;
    }
    Ok(report)
}

/// A directory record: its dataset ID and data-tree root.
pub(super) fn decode_directory_record(
    key: &[u8],
    value: &[u8],
) -> Result<(u64, PageRef), SlateError> {
    if key.len() != DIRECTORY_KEY_BYTES
        || key.first() != Some(&DIRECTORY_DATASET_TAG)
        || value.len() != DIRECTORY_VALUE_BYTES
        || value.first() != Some(&RECORD_VERSION)
    {
        return Err(Corruption::BadRecord.into());
    }
    let dataset = u64::from_be_bytes(read_array(key, 1)?);
    let root = PageRef::decode(
        value
            .get(1..1 + PAGE_REF_BYTES)
            .ok_or(Corruption::BadRecord)?,
    )?;
    Ok((dataset, root))
}

/// The payload page a data-tree record names, if it is an extent.
fn decode_data_record(
    key: &[u8],
    value: &[u8],
    page_count: u64,
) -> Result<Option<u64>, SlateError> {
    match key.first() {
        Some(&DATA_OBJECT_TAG) | Some(&DATA_CHILD_TAG) => Ok(None),
        Some(&DATA_EXTENT_TAG) => {
            if key.len() != EXTENT_KEY_BYTES
                || value.len() != EXTENT_VALUE_BYTES
                || value.first() != Some(&RECORD_VERSION)
            {
                return Err(Corruption::BadRecord.into());
            }
            let page = read_u64(value, 9)?;
            let pages = read_u32(value, 17)?;
            if pages != 1 || page < FIRST_TREE_PAGE || page >= page_count {
                return Err(Corruption::BadRecord.into());
            }
            Ok(Some(page))
        }
        _ => Err(Corruption::BadRecord.into()),
    }
}
