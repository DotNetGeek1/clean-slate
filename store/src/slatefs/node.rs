//! Metadata nodes: the 64-byte `SLN1` header and the slotted page body.
//!
//! Layout of a node page:
//!
//! - bytes 0..64: the header (see [`encode_node`]);
//! - bytes 64..`slot_end`: the forward slot array, one u16 record offset per record;
//! - bytes `slot_end`..`record_start`: zero slack;
//! - bytes `record_start`..`record_end`: the records, each a u16 key length, a u16 value
//!   length, the key and the value, with no padding.
//!
//! Records are packed deterministically: in key order, contiguous, ending exactly at
//! `record_end`, so slot `i` holds the offset of record `i` and the first record starts at
//! `record_start`. `record_end` is the page end, except in a deferred-free list node,
//! whose last [`PAGE_REF_BYTES`] bytes hold the next list node.

use alloc::vec;
use alloc::vec::Vec;

use super::codec::{
    is_zero, read_array, read_slice, read_u16, read_u32, read_u64, read_u8, write_bytes, PageRef,
    PAGE_REF_BYTES,
};
use super::geometry::{FIRST_TREE_PAGE, PAGE_SIZE};
use super::tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, MIN_KEY_BYTES};
use super::{crc32c_with_zeroed_field, Corruption, SlateError};

pub const NODE_MAGIC: [u8; 4] = *b"SLN1";
pub const NODE_HEADER_BYTES: usize = 64;
pub const NODE_CRC_OFFSET: usize = 40;
/// Where a deferred-free list node keeps its next-node PageRef.
pub const DEFERRED_FREE_NEXT_OFFSET: usize = PAGE_SIZE - PAGE_REF_BYTES;
/// The highest node level: a tree is at most `MAX_LEVEL + 1` levels tall.
pub const MAX_LEVEL: u8 = 15;

const OFF_TYPE: usize = 4;
const OFF_LEVEL: usize = 5;
const OFF_COUNT: usize = 6;
const OFF_TREE: usize = 8;
const OFF_OWNER: usize = 16;
const OFF_GENERATION: usize = 24;
const OFF_PAGE: usize = 32;
const OFF_SLOT_END: usize = 44;
const OFF_RECORD_START: usize = 46;
const RECORD_HEADER_BYTES: usize = 4;
const SLOT_BYTES: usize = 2;
const FREE_RANGE_FIELD_BYTES: usize = 8;

/// Node type byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeType {
    Leaf = 1,
    Internal = 2,
    DeferredFree = 3,
}

impl NodeType {
    fn decode(raw: u8) -> Result<Self, SlateError> {
        match raw {
            1 => Ok(Self::Leaf),
            2 => Ok(Self::Internal),
            3 => Ok(Self::DeferredFree),
            other => Err(Corruption::UnknownNodeType(other).into()),
        }
    }
}

/// Tree ID word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TreeId {
    /// One per dataset; the owner is the dataset ID.
    DatasetData = 1,
    Security = 2,
    Free = 3,
    /// The deferred-free (retirement) list, made of type 3 nodes.
    Retirement = 4,
    DatasetDirectory = 5,
}

impl TreeId {
    pub fn decode(raw: u32) -> Result<Self, SlateError> {
        match raw {
            1 => Ok(Self::DatasetData),
            2 => Ok(Self::Security),
            3 => Ok(Self::Free),
            4 => Ok(Self::Retirement),
            5 => Ok(Self::DatasetDirectory),
            other => Err(Corruption::UnknownTree(other).into()),
        }
    }

    /// Whether `owner` is a legal owning dataset ID for this tree: a nonzero dataset ID
    /// for a data tree, 0 for the global trees.
    pub const fn owner_allowed(self, owner: u64) -> bool {
        match self {
            Self::DatasetData => owner != 0,
            _ => owner == 0,
        }
    }
}

/// The decoded header fields of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeHeader {
    pub node_type: NodeType,
    pub level: u8,
    pub item_count: u16,
    pub tree: TreeId,
    pub owner: u64,
    pub generation: u64,
    pub page: u64,
}

/// A leaf record.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Record {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// An internal entry: the minimum key of a child and the child's reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildEntry {
    pub key: Vec<u8>,
    pub child: PageRef,
}

/// A deferred-free list record: key big-endian first page, value little-endian count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeRange {
    pub start: u64,
    pub count: u64,
}

/// The records of a node, by node type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeBody {
    Leaf(Vec<Record>),
    Internal(Vec<ChildEntry>),
    /// A deferred-free list node; `next` is null at the end of the list.
    DeferredFree {
        ranges: Vec<FreeRange>,
        next: PageRef,
    },
}

impl NodeBody {
    const fn node_type(&self) -> NodeType {
        match self {
            Self::Leaf(_) => NodeType::Leaf,
            Self::Internal(_) => NodeType::Internal,
            Self::DeferredFree { .. } => NodeType::DeferredFree,
        }
    }
}

/// A decoded, validated node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub header: NodeHeader,
    pub body: NodeBody,
}

/// What the reader expects of a node before it interprets any record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeExpectation {
    pub tree: TreeId,
    pub owner: u64,
    /// The exact level, or `None` for a root, whose level the parent cannot know.
    pub level: Option<u8>,
}

/// Bytes available to the slot array and records of a node of `node_type`.
pub(crate) const fn record_end(node_type: NodeType) -> usize {
    match node_type {
        NodeType::DeferredFree => DEFERRED_FREE_NEXT_OFFSET,
        NodeType::Leaf | NodeType::Internal => PAGE_SIZE,
    }
}

/// Bytes one record with `key_len` and `value_len` costs in a node, slot included.
pub(crate) const fn record_cost(key_len: usize, value_len: usize) -> usize {
    SLOT_BYTES + RECORD_HEADER_BYTES + key_len + value_len
}

/// Bytes available for slots and records in a leaf or internal node.
pub(crate) const NODE_CAPACITY: usize = PAGE_SIZE - NODE_HEADER_BYTES;

/// Encodes a node for physical page `page`, born in `generation`, and returns its bytes
/// and the [`PageRef`] that names them.
///
/// Header layout: `SLN1`; type u8; level u8; item count u16; tree ID u32; zero u32;
/// owning dataset ID u64; birth generation u64; physical page number u64; CRC-32C u32
/// over all 4096 bytes with the field zeroed; end of slot array u16; start of packed
/// records u16; 16 zero bytes. Refuses a node the decoder would reject.
pub fn encode_node(
    tree: TreeId,
    owner: u64,
    page: u64,
    generation: u64,
    level: u8,
    body: &NodeBody,
) -> Result<(Vec<u8>, PageRef), SlateError> {
    let invalid = SlateError::InvalidEncoding;
    let node_type = body.node_type();
    check_identity(node_type, tree, owner, level).map_err(|error| match error {
        SlateError::Corrupt(reason) => invalid(reason),
        other => other,
    })?;
    if page < FIRST_TREE_PAGE {
        return Err(invalid(Corruption::PageRefToSelector));
    }
    let records = encoded_records(body)?;
    if records.is_empty() && !matches!(node_type, NodeType::Leaf) {
        return Err(invalid(Corruption::EmptyNode));
    }
    let count = u16::try_from(records.len()).map_err(|_| invalid(Corruption::BadSlotArrayEnd))?;
    let end = record_end(node_type);
    let payload: usize = records
        .iter()
        .map(|(key, value)| RECORD_HEADER_BYTES + key.len() + value.len())
        .sum();
    let slot_end = NODE_HEADER_BYTES + SLOT_BYTES * records.len();
    let record_start = end
        .checked_sub(payload)
        .filter(|start| *start >= slot_end)
        .ok_or(invalid(Corruption::BadRecordStart))?;

    #[cfg(feature = "test-hooks")]
    let mut bytes =
        super::alloc_purpose::during(super::alloc_purpose::NODE_ENCODE, || vec![0u8; PAGE_SIZE]);
    #[cfg(not(feature = "test-hooks"))]
    let mut bytes = vec![0u8; PAGE_SIZE];
    write_bytes(&mut bytes, 0, &NODE_MAGIC)?;
    write_bytes(&mut bytes, OFF_TYPE, &[node_type as u8, level])?;
    write_bytes(&mut bytes, OFF_COUNT, &count.to_le_bytes())?;
    write_bytes(&mut bytes, OFF_TREE, &(tree as u32).to_le_bytes())?;
    write_bytes(&mut bytes, OFF_OWNER, &owner.to_le_bytes())?;
    write_bytes(&mut bytes, OFF_GENERATION, &generation.to_le_bytes())?;
    write_bytes(&mut bytes, OFF_PAGE, &page.to_le_bytes())?;
    write_bytes(
        &mut bytes,
        OFF_SLOT_END,
        &u16_offset(slot_end)?.to_le_bytes(),
    )?;
    write_bytes(
        &mut bytes,
        OFF_RECORD_START,
        &u16_offset(record_start)?.to_le_bytes(),
    )?;
    let mut offset = record_start;
    for (index, (key, value)) in records.iter().enumerate() {
        let slot = NODE_HEADER_BYTES + SLOT_BYTES * index;
        write_bytes(&mut bytes, slot, &u16_offset(offset)?.to_le_bytes())?;
        write_bytes(&mut bytes, offset, &u16_len(key.len())?.to_le_bytes())?;
        write_bytes(&mut bytes, offset + 2, &u16_len(value.len())?.to_le_bytes())?;
        write_bytes(&mut bytes, offset + RECORD_HEADER_BYTES, key)?;
        write_bytes(&mut bytes, offset + RECORD_HEADER_BYTES + key.len(), value)?;
        offset += RECORD_HEADER_BYTES + key.len() + value.len();
    }
    if let NodeBody::DeferredFree { next, .. } = body {
        if !next.is_null() {
            next.check_node().map_err(|error| match error {
                SlateError::Corrupt(reason) => invalid(reason),
                other => other,
            })?;
        }
        write_bytes(&mut bytes, DEFERRED_FREE_NEXT_OFFSET, &next.encode())?;
    }
    let checksum = crc32c_with_zeroed_field(&bytes, NODE_CRC_OFFSET)?;
    write_bytes(&mut bytes, NODE_CRC_OFFSET, &checksum.to_le_bytes())?;
    Ok((
        bytes,
        PageRef {
            page,
            generation,
            checksum,
        },
    ))
}

fn u16_offset(offset: usize) -> Result<u16, SlateError> {
    u16::try_from(offset).map_err(|_| SlateError::InvalidEncoding(Corruption::BadSlotOffset))
}

fn u16_len(len: usize) -> Result<u16, SlateError> {
    u16::try_from(len).map_err(|_| SlateError::InvalidEncoding(Corruption::BadRecordLength))
}

/// The body's records as (key, value) bytes, checked against the record rules.
/// A record's key and value bytes.
type RawRecord = (Vec<u8>, Vec<u8>);

fn encoded_records(body: &NodeBody) -> Result<Vec<RawRecord>, SlateError> {
    let invalid = |error: SlateError| match error {
        SlateError::Corrupt(reason) => SlateError::InvalidEncoding(reason),
        other => other,
    };
    let records: Vec<RawRecord> = match body {
        NodeBody::Leaf(records) => records
            .iter()
            .map(|record| (record.key.clone(), record.value.clone()))
            .collect(),
        NodeBody::Internal(entries) => entries
            .iter()
            .map(|entry| (entry.key.clone(), entry.child.encode().to_vec()))
            .collect(),
        NodeBody::DeferredFree { ranges, .. } => ranges
            .iter()
            .map(|range| {
                (
                    range.start.to_be_bytes().to_vec(),
                    range.count.to_le_bytes().to_vec(),
                )
            })
            .collect(),
    };
    let node_type = body.node_type();
    for (index, (key, value)) in records.iter().enumerate() {
        check_record(node_type, key, value).map_err(invalid)?;
        if index > 0 && records[index - 1].0 >= *key {
            return Err(SlateError::InvalidEncoding(Corruption::KeysNotIncreasing));
        }
    }
    if let NodeBody::DeferredFree { ranges, .. } = body {
        check_ranges_disjoint(ranges).map_err(invalid)?;
    }
    Ok(records)
}

/// Ranges in one deferred-free node must not overlap: each ends at or before the next
/// starts (keys already increase strictly).
fn check_ranges_disjoint(ranges: &[FreeRange]) -> Result<(), SlateError> {
    for pair in ranges.windows(2) {
        let end = pair[0]
            .start
            .checked_add(pair[0].count)
            .ok_or(Corruption::BadFreeRange)?;
        if end > pair[1].start {
            return Err(Corruption::OverlappingFreeRanges.into());
        }
    }
    Ok(())
}

/// The header identity rules that do not depend on the reader's expectation.
fn check_identity(
    node_type: NodeType,
    tree: TreeId,
    owner: u64,
    level: u8,
) -> Result<(), SlateError> {
    if (node_type == NodeType::DeferredFree) != (tree == TreeId::Retirement) {
        return Err(Corruption::WrongNodeType.into());
    }
    if !tree.owner_allowed(owner) {
        return Err(Corruption::WrongOwner.into());
    }
    if level > MAX_LEVEL {
        return Err(Corruption::LevelTooHigh.into());
    }
    if (node_type == NodeType::Internal) != (level > 0) {
        return Err(Corruption::WrongLevel.into());
    }
    Ok(())
}

/// The per-record rules for a node type.
fn check_record(node_type: NodeType, key: &[u8], value: &[u8]) -> Result<(), SlateError> {
    match node_type {
        NodeType::Leaf | NodeType::Internal => {
            if key.len() < MIN_KEY_BYTES || key.len() > MAX_KEY_BYTES {
                return Err(Corruption::BadKeyLength.into());
            }
        }
        NodeType::DeferredFree => {
            if key.len() != FREE_RANGE_FIELD_BYTES {
                return Err(Corruption::BadKeyLength.into());
            }
        }
    }
    match node_type {
        NodeType::Leaf => {
            if value.len() > MAX_VALUE_BYTES {
                return Err(Corruption::BadValueLength.into());
            }
        }
        NodeType::Internal => {
            if value.len() != PAGE_REF_BYTES {
                return Err(Corruption::BadValueLength.into());
            }
            PageRef::decode(value)?.check_node()?;
        }
        NodeType::DeferredFree => {
            if value.len() != FREE_RANGE_FIELD_BYTES {
                return Err(Corruption::BadValueLength.into());
            }
            let start = u64::from_be_bytes(read_array(key, 0)?);
            let count = read_u64(value, 0)?;
            if count == 0 || start < FIRST_TREE_PAGE || start.checked_add(count).is_none() {
                return Err(Corruption::BadFreeRange.into());
            }
        }
    }
    Ok(())
}

/// The first checks of [`decode_node`], in its order: the in-page CRC, the CRC and birth
/// generation the parent expects, the magic and the physical page number. Bytes that pass
/// are exactly the page the reference names, as written. The page cache (#557) runs these
/// on every fill.
pub(crate) fn check_reference(bytes: &[u8], expected: PageRef) -> Result<(), SlateError> {
    if bytes.len() != PAGE_SIZE {
        return Err(SlateError::InvalidBuffer { len: bytes.len() });
    }
    let stored = read_u32(bytes, NODE_CRC_OFFSET)?;
    if stored != crc32c_with_zeroed_field(bytes, NODE_CRC_OFFSET)? {
        return Err(Corruption::PageChecksum.into());
    }
    if stored != expected.checksum {
        return Err(Corruption::ChildChecksum.into());
    }
    if read_array::<4>(bytes, 0)? != NODE_MAGIC {
        return Err(Corruption::BadMagic.into());
    }
    let generation = read_u64(bytes, OFF_GENERATION)?;
    if generation != expected.generation {
        return Err(Corruption::ChildGeneration.into());
    }
    let page = read_u64(bytes, OFF_PAGE)?;
    if page != expected.page {
        return Err(Corruption::WrongPageNumber.into());
    }
    Ok(())
}

/// Decodes the node in `bytes`, read through the reference `expected`, and checks it
/// before interpreting any record: the in-page CRC, the CRC and birth generation the
/// parent expects, the magic, the physical page number, the type, tree, owner and level,
/// the reserved bytes, then the slot array and every record. Never panics on any input.
pub fn decode_node(
    bytes: &[u8],
    expected: PageRef,
    expect: &NodeExpectation,
) -> Result<Node, SlateError> {
    check_reference(bytes, expected)?;
    let node_type = NodeType::decode(read_u8(bytes, OFF_TYPE)?)?;
    let tree = TreeId::decode(read_u32(bytes, OFF_TREE)?)?;
    let owner = read_u64(bytes, OFF_OWNER)?;
    let level = read_u8(bytes, OFF_LEVEL)?;
    if tree != expect.tree {
        return Err(Corruption::WrongTree.into());
    }
    if owner != expect.owner {
        return Err(Corruption::WrongOwner.into());
    }
    check_identity(node_type, tree, owner, level)?;
    if expect.level.is_some_and(|expected| expected != level) {
        return Err(Corruption::WrongLevel.into());
    }
    if !is_zero(bytes, 12, 16)? || !is_zero(bytes, 48, NODE_HEADER_BYTES)? {
        return Err(Corruption::NonzeroReserved.into());
    }

    let item_count = read_u16(bytes, OFF_COUNT)?;
    let count = usize::from(item_count);
    let end = record_end(node_type);
    let slot_end = usize::from(read_u16(bytes, OFF_SLOT_END)?);
    if Some(slot_end) != count.checked_mul(SLOT_BYTES).map(|n| n + NODE_HEADER_BYTES)
        || slot_end > end
    {
        return Err(Corruption::BadSlotArrayEnd.into());
    }
    let record_start = usize::from(read_u16(bytes, OFF_RECORD_START)?);
    if record_start < slot_end || record_start > end {
        return Err(Corruption::BadRecordStart.into());
    }
    if !is_zero(bytes, slot_end, record_start)? {
        return Err(Corruption::NonzeroReserved.into());
    }

    let mut records: Vec<(&[u8], &[u8])> = Vec::with_capacity(count);
    let mut offset = record_start;
    for index in 0..count {
        let slot = usize::from(read_u16(bytes, NODE_HEADER_BYTES + SLOT_BYTES * index)?);
        if slot != offset {
            return Err(Corruption::BadSlotOffset.into());
        }
        let area = bytes.get(..end).ok_or(Corruption::Truncated)?;
        let key_len = usize::from(read_u16(area, offset).map_err(|_| Corruption::BadRecordLength)?);
        let value_len =
            usize::from(read_u16(area, offset + 2).map_err(|_| Corruption::BadRecordLength)?);
        let key_at = offset + RECORD_HEADER_BYTES;
        let key = read_slice(area, key_at, key_len).map_err(|_| Corruption::BadRecordLength)?;
        let value = read_slice(area, key_at + key_len, value_len)
            .map_err(|_| Corruption::BadRecordLength)?;
        check_record(node_type, key, value)?;
        if records.last().is_some_and(|(previous, _)| *previous >= key) {
            return Err(Corruption::KeysNotIncreasing.into());
        }
        records.push((key, value));
        offset = key_at + key_len + value_len;
    }
    if offset != end {
        return Err(Corruption::BadRecordLength.into());
    }

    let body = match node_type {
        NodeType::Leaf => NodeBody::Leaf(
            records
                .into_iter()
                .map(|(key, value)| Record {
                    key: key.to_vec(),
                    value: value.to_vec(),
                })
                .collect(),
        ),
        NodeType::Internal => {
            if count == 0 {
                return Err(Corruption::EmptyNode.into());
            }
            let mut entries = Vec::with_capacity(count);
            for (key, value) in records {
                entries.push(ChildEntry {
                    key: key.to_vec(),
                    child: PageRef::decode(value)?,
                });
            }
            NodeBody::Internal(entries)
        }
        NodeType::DeferredFree => {
            if count == 0 {
                return Err(Corruption::EmptyNode.into());
            }
            let next = PageRef::decode(read_slice(
                bytes,
                DEFERRED_FREE_NEXT_OFFSET,
                PAGE_REF_BYTES,
            )?)?;
            if !next.is_null() {
                next.check_node()?;
            }
            let mut ranges = Vec::with_capacity(count);
            for (key, value) in records {
                ranges.push(FreeRange {
                    start: u64::from_be_bytes(read_array(key, 0)?),
                    count: read_u64(value, 0)?,
                });
            }
            check_ranges_disjoint(&ranges)?;
            NodeBody::DeferredFree { ranges, next }
        }
    };
    Ok(Node {
        header: NodeHeader {
            node_type,
            level,
            item_count,
            tree,
            owner,
            // `check_reference` established both.
            generation: expected.generation,
            page: expected.page,
        },
        body,
    })
}
