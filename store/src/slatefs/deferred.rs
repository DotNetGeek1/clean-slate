//! The deferred-free (retirement) list, tree 4 (section 6).
//!
//! R(N) is an immutable singly linked list of type 3 nodes, all born in generation N, each
//! holding sorted page ranges and the [`PageRef`] of the next node in its last 24 bytes
//! (null at the end). Its head is in the selector of generation N, and a null head is the
//! empty list. The pages it names are no longer reachable from N's roots but may still be
//! reachable from N - 1's.
//!
//! A reader never trusts the links: it refuses a node it has already visited (a cycle,
//! including a node naming itself), a range that overlaps another range anywhere in the
//! list, a range outside the volume, a node from another generation, and a node page that
//! the list itself retires. Because every node must be a distinct page of the volume, the
//! walk ends after at most `page_count` nodes on any input.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use super::codec::PageRef;
use super::geometry::{PageStore, PAGE_SIZE};
use super::node::{
    decode_node, encode_node, record_cost, FreeRange, NodeBody, NodeExpectation, TreeId,
    DEFERRED_FREE_NEXT_OFFSET, NODE_HEADER_BYTES,
};
use super::space::PageRanges;
use super::{Corruption, SlateError};

/// Ranges one list node holds: (4072 - 64) / 22 = 182.
pub const DEFERRED_RANGES_PER_NODE: usize =
    (DEFERRED_FREE_NEXT_OFFSET - NODE_HEADER_BYTES) / record_cost(8, 8);

/// What a walk of a deferred-free list found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeferredList {
    /// The retired pages the list names.
    pub ranges: PageRanges,
    /// The list's own nodes, head first.
    pub nodes: Vec<PageRef>,
}

impl DeferredList {
    /// The pages holding the list's own nodes.
    pub fn node_pages(&self) -> Result<PageRanges, SlateError> {
        let mut pages = PageRanges::new();
        for node in &self.nodes {
            pages.insert(node.page, 1)?;
        }
        Ok(pages)
    }
}

/// Walks and checks the list R(`generation`) starting at `head` on a volume of
/// `page_count` pages.
pub fn read_deferred_list<S: PageStore>(
    store: &mut S,
    head: PageRef,
    generation: u64,
    page_count: u64,
) -> Result<DeferredList, SlateError> {
    let mut list = DeferredList::default();
    let mut visited = BTreeSet::new();
    let mut at = head;
    let mut page = vec![0u8; PAGE_SIZE];
    while !at.is_null() {
        at.check_within(page_count)?;
        if !visited.insert(at.page) {
            return Err(Corruption::DeferredFreeCycle.into());
        }
        if at.generation != generation {
            return Err(Corruption::StaleDeferredList.into());
        }
        store.read_page(at.page, &mut page)?;
        let node = decode_node(
            &page,
            at,
            &NodeExpectation {
                tree: TreeId::Retirement,
                owner: 0,
                level: Some(0),
            },
        )?;
        let NodeBody::DeferredFree { ranges, next } = node.body else {
            return Err(Corruption::WrongNodeType.into());
        };
        for range in ranges {
            let end = range
                .start
                .checked_add(range.count)
                .ok_or(Corruption::BadFreeRange)?;
            if end > page_count {
                return Err(Corruption::BadFreeRange.into());
            }
            list.ranges.insert(range.start, range.count)?;
        }
        list.nodes.push(at);
        at = next;
    }
    for node in &list.nodes {
        if list.ranges.contains(node.page) {
            return Err(Corruption::DuplicatePage.into());
        }
    }
    Ok(list)
}

/// An encoded node: its page and its bytes.
pub type EncodedPage = (u64, Vec<u8>);

/// Nodes needed to list `ranges` merged ranges.
pub fn deferred_nodes_needed(ranges: usize) -> usize {
    ranges.div_ceil(DEFERRED_RANGES_PER_NODE)
}

/// Encodes `ranges` as a list born in `generation` on exactly `pages` (one node each, in
/// order), and returns the head and each node's page and bytes. Empty `ranges` is the null
/// head on no pages.
pub fn encode_deferred_list(
    ranges: &PageRanges,
    pages: &[u64],
    generation: u64,
) -> Result<(PageRef, Vec<EncodedPage>), SlateError> {
    let all: Vec<FreeRange> = ranges.ranges().collect();
    let chunks: Vec<&[FreeRange]> = all.chunks(DEFERRED_RANGES_PER_NODE).collect();
    if chunks.len() > pages.len() {
        return Err(SlateError::NoSpace);
    }
    if chunks.len() < pages.len() {
        // A spare page would be an empty list node, which the format forbids.
        return Err(SlateError::InvalidEncoding(Corruption::EmptyNode));
    }
    let mut next = PageRef::NULL;
    let mut encoded = Vec::with_capacity(pages.len());
    for (chunk, page) in chunks.iter().zip(pages).rev() {
        let (bytes, at) = encode_node(
            TreeId::Retirement,
            0,
            *page,
            generation,
            0,
            &NodeBody::DeferredFree {
                ranges: chunk.to_vec(),
                next,
            },
        )?;
        encoded.push((*page, bytes));
        next = at;
    }
    encoded.reverse();
    Ok((next, encoded))
}
