//! The free-extent tree (tree 3, section 6): one volume-wide B+ tree of free page ranges.
//!
//! Each leaf record is tag `0x01` and the big-endian first page (the key), and the schema
//! version `1` and the little-endian nonzero page count (the value). Ranges never overlap
//! and never touch (adjacent free ranges are always merged into one), lie inside the
//! volume, and never include the selector pages 0 to 3. A reader checks all of that, and
//! refuses a tree that breaks it.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Bound;

use super::codec::{read_array, PageRef};
use super::geometry::{PageStore, FIRST_TREE_PAGE, MIN_VOLUME_PAGES};
use super::node::{encode_node, FreeRange, NodeBody, Record, TreeId};
use super::space::PageRanges;
use super::tree::{BTree, TreeIdentity};
use super::{Corruption, GeometryError, SlateError};

/// Record tag of a free range.
pub const FREE_RANGE_TAG: u8 = 0x01;
/// Schema version byte that starts every free-range value.
pub const FREE_RECORD_VERSION: u8 = 1;
/// Bytes in a free-range key: the tag and the big-endian first page.
pub const FREE_KEY_BYTES: usize = 9;
/// Bytes in a free-range value: the version and the little-endian page count.
pub const FREE_VALUE_BYTES: usize = 9;
/// Where format puts the genesis free root (section 3, "Genesis reserves pages 0-6": the
/// four selector copies and the three roots).
pub const GENESIS_FREE_ROOT_PAGE: u64 = 6;
/// The first page genesis leaves free.
pub const GENESIS_FIRST_FREE_PAGE: u64 = 7;

/// The identity of the free-extent tree: tree 3, owner 0.
pub fn free_tree_identity() -> Result<TreeIdentity, SlateError> {
    TreeIdentity::new(TreeId::Free, 0)
}

/// The key of the free range starting at `start`.
pub fn free_range_key(start: u64) -> [u8; FREE_KEY_BYTES] {
    let mut key = [0u8; FREE_KEY_BYTES];
    key[0] = FREE_RANGE_TAG;
    key[1..].copy_from_slice(&start.to_be_bytes());
    key
}

/// The value of a free range of `count` pages.
pub fn free_range_value(count: u64) -> [u8; FREE_VALUE_BYTES] {
    let mut value = [0u8; FREE_VALUE_BYTES];
    value[0] = FREE_RECORD_VERSION;
    value[1..].copy_from_slice(&count.to_le_bytes());
    value
}

/// Decodes one free-tree record and checks it against a volume of `page_count` pages.
pub fn decode_free_record(
    key: &[u8],
    value: &[u8],
    page_count: u64,
) -> Result<FreeRange, SlateError> {
    if key.len() != FREE_KEY_BYTES
        || value.len() != FREE_VALUE_BYTES
        || key.first() != Some(&FREE_RANGE_TAG)
        || value.first() != Some(&FREE_RECORD_VERSION)
    {
        return Err(Corruption::BadFreeRecord.into());
    }
    let start = u64::from_be_bytes(read_array(key, 1)?);
    let count = u64::from_le_bytes(read_array(value, 1)?);
    let end = start.checked_add(count).ok_or(Corruption::BadFreeRange)?;
    if count == 0 || start < FIRST_TREE_PAGE || end > page_count {
        return Err(Corruption::BadFreeRange.into());
    }
    Ok(FreeRange { start, count })
}

/// The free root a fresh volume of `page_count` pages starts with: one leaf at page
/// [`GENESIS_FREE_ROOT_PAGE`], born in generation 0, holding `7..page_count`.
pub fn genesis_free_root(page_count: u64) -> Result<(Vec<u8>, PageRef), SlateError> {
    if page_count < MIN_VOLUME_PAGES {
        return Err(GeometryError::TooFewPages(page_count).into());
    }
    let count = page_count
        .checked_sub(GENESIS_FIRST_FREE_PAGE)
        .ok_or(GeometryError::TooFewPages(page_count))?;
    encode_node(
        TreeId::Free,
        0,
        GENESIS_FREE_ROOT_PAGE,
        0,
        0,
        &NodeBody::Leaf(vec![Record {
            key: free_range_key(GENESIS_FIRST_FREE_PAGE).to_vec(),
            value: free_range_value(count).to_vec(),
        }]),
    )
}

/// Everything a full read of a free tree found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FreeTreeContents {
    /// The free pages.
    pub ranges: PageRanges,
    /// The pages holding the tree's own nodes.
    pub nodes: PageRanges,
}

/// Reads and checks the whole free tree at `root`: every node (as [`BTree::verify`]), every
/// record, and ranges in order with a gap between each two. Whether a node lies in a free
/// range is the caller's check ([`super::AllocatorState::open`] refuses it, the scrub
/// reports it).
pub fn read_free_tree<S: PageStore>(
    store: &mut S,
    root: PageRef,
    page_count: u64,
) -> Result<FreeTreeContents, SlateError> {
    root.check_within(page_count)?;
    let tree = BTree::open(free_tree_identity()?, root)?;
    let mut contents = FreeTreeContents::default();
    for page in tree.verify(store)?.pages {
        if page >= page_count {
            return Err(Corruption::PageRefOutsideVolume.into());
        }
        contents.nodes.insert(page, 1)?;
    }
    let mut cursor = tree.range(store, Bound::Unbounded, Bound::Unbounded)?;
    let mut previous_end: Option<u64> = None;
    while let Some(record) = cursor.next(store)? {
        let range = decode_free_record(&record.key, &record.value, page_count)?;
        match previous_end {
            Some(end) if end == range.start => return Err(Corruption::UnmergedFreeRanges.into()),
            Some(end) if end > range.start => return Err(Corruption::OverlappingFreeRanges.into()),
            _ => {}
        }
        previous_end = Some(
            range
                .start
                .checked_add(range.count)
                .ok_or(Corruption::BadFreeRange)?,
        );
        contents.ranges.insert(range.start, range.count)?;
    }
    Ok(contents)
}

/// The free range holding `page` or, failing that, the last free range below it.
pub fn free_range_at_or_below<S: PageStore>(
    tree: &BTree,
    store: &mut S,
    page: u64,
    page_count: u64,
) -> Result<Option<FreeRange>, SlateError> {
    match tree.floor(store, &free_range_key(page))? {
        Some(record) => Ok(Some(decode_free_record(
            &record.key,
            &record.value,
            page_count,
        )?)),
        None => Ok(None),
    }
}

/// Whether any page of `start..start + count` is free in `tree`.
pub fn free_tree_overlaps<S: PageStore>(
    tree: &BTree,
    store: &mut S,
    range: FreeRange,
    page_count: u64,
) -> Result<bool, SlateError> {
    let last = range
        .start
        .checked_add(range.count)
        .and_then(|end| end.checked_sub(1))
        .filter(|_| range.count > 0)
        .ok_or(Corruption::BadFreeRange)?;
    // Ranges are sorted and disjoint: only the last one starting at or below `last` can
    // reach into the range.
    Ok(
        free_range_at_or_below(tree, store, last, page_count)?.is_some_and(|free| {
            free.start
                .checked_add(free.count)
                .is_some_and(|end| end > range.start)
        }),
    )
}
