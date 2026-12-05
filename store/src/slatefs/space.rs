//! In-memory page sets kept as merged ranges, for the allocator, the planner and the scrub.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Bound;

use super::node::FreeRange;
use super::{Corruption, SlateError};

/// A set of pages held as ranges that never overlap or touch: adjacent ranges are merged
/// on insert, so the ranges a set yields are exactly the free-tree form (section 6). Every
/// address computation is checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageRanges {
    /// First page to one past the last page.
    ranges: BTreeMap<u64, u64>,
    pages: u64,
}

/// One past the last page of a nonempty range.
fn range_end(start: u64, count: u64) -> Result<u64, SlateError> {
    if count == 0 {
        return Err(Corruption::BadFreeRange.into());
    }
    Ok(start.checked_add(count).ok_or(Corruption::BadFreeRange)?)
}

impl PageRanges {
    pub const fn new() -> Self {
        Self {
            ranges: BTreeMap::new(),
            pages: 0,
        }
    }

    /// The set of the pages `start..start + count`.
    pub fn from_range(start: u64, count: u64) -> Result<Self, SlateError> {
        let mut set = Self::new();
        set.insert(start, count)?;
        Ok(set)
    }

    /// Pages in the set.
    pub const fn pages(&self) -> u64 {
        self.pages
    }

    /// Merged ranges in the set.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// The merged ranges in ascending order; no two overlap or touch.
    pub fn ranges(&self) -> impl Iterator<Item = FreeRange> + '_ {
        self.ranges.iter().map(|(start, end)| FreeRange {
            start: *start,
            count: end - start,
        })
    }

    /// Every page in ascending order.
    pub fn iter_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.ranges.iter().flat_map(|(start, end)| *start..*end)
    }

    pub fn contains(&self, page: u64) -> bool {
        self.ranges
            .range(..=page)
            .next_back()
            .is_some_and(|(_, end)| *end > page)
    }

    /// Whether any page of `start..start + count` is in the set.
    pub fn overlaps(&self, start: u64, count: u64) -> Result<bool, SlateError> {
        let end = range_end(start, count)?;
        Ok(self
            .ranges
            .range(..end)
            .next_back()
            .is_some_and(|(_, last_end)| *last_end > start))
    }

    /// Adds `start..start + count`, none of which may be in the set already
    /// ([`Corruption::OverlappingFreeRanges`] otherwise, and the set is unchanged).
    pub fn insert(&mut self, start: u64, count: u64) -> Result<(), SlateError> {
        let end = range_end(start, count)?;
        if self.overlaps(start, count)? {
            return Err(Corruption::OverlappingFreeRanges.into());
        }
        let pages = self
            .pages
            .checked_add(count)
            .ok_or(Corruption::BadFreeRange)?;
        let mut merged_start = start;
        let mut merged_end = end;
        if let Some((before, before_end)) = self.ranges.range(..start).next_back() {
            if *before_end == start {
                merged_start = *before;
            }
        }
        if let Some(after_end) = self.ranges.remove(&end) {
            merged_end = after_end;
        }
        self.ranges.remove(&merged_start);
        self.ranges.insert(merged_start, merged_end);
        self.pages = pages;
        Ok(())
    }

    /// Removes `start..start + count`, all of which must be in the set
    /// ([`Corruption::BadFreeRange`] otherwise, and the set is unchanged).
    pub fn remove(&mut self, start: u64, count: u64) -> Result<(), SlateError> {
        let end = range_end(start, count)?;
        let (holder, holder_end) = self
            .ranges
            .range(..=start)
            .next_back()
            .map(|(holder, holder_end)| (*holder, *holder_end))
            .filter(|(_, holder_end)| *holder_end >= end)
            .ok_or(Corruption::BadFreeRange)?;
        let pages = self
            .pages
            .checked_sub(count)
            .ok_or(Corruption::BadFreeRange)?;
        self.ranges.remove(&holder);
        if holder < start {
            self.ranges.insert(holder, start);
        }
        if end < holder_end {
            self.ranges.insert(end, holder_end);
        }
        self.pages = pages;
        Ok(())
    }

    /// The parts of `start..start + count` that are in the set, in ascending order.
    pub fn intersection(&self, start: u64, count: u64) -> Result<Vec<FreeRange>, SlateError> {
        let end = range_end(start, count)?;
        let mut out = Vec::new();
        let mut push = |from: u64, to: u64| {
            if from < to {
                out.push(FreeRange {
                    start: from,
                    count: to - from,
                });
            }
        };
        if let Some((_, holder_end)) = self.ranges.range(..=start).next_back() {
            push(start, (*holder_end).min(end));
        }
        for (piece, piece_end) in self
            .ranges
            .range((Bound::Excluded(start), Bound::Excluded(end)))
        {
            push(*piece, (*piece_end).min(end));
        }
        Ok(out)
    }

    /// Removes whatever part of `start..start + count` is in the set.
    pub fn subtract(&mut self, start: u64, count: u64) -> Result<(), SlateError> {
        for piece in self.intersection(start, count)? {
            self.remove(piece.start, piece.count)?;
        }
        Ok(())
    }

    /// Adds whatever part of `start..start + count` is not in the set yet.
    pub fn union(&mut self, start: u64, count: u64) -> Result<(), SlateError> {
        let end = range_end(start, count)?;
        let mut cursor = start;
        for piece in self.intersection(start, count)? {
            if cursor < piece.start {
                self.insert(cursor, piece.start - cursor)?;
            }
            cursor = range_end(piece.start, piece.count)?;
        }
        if cursor < end {
            self.insert(cursor, end - cursor)?;
        }
        Ok(())
    }

    /// Removes and returns the lowest page.
    pub fn pop_first(&mut self) -> Option<u64> {
        let (start, _) = self.ranges.first_key_value()?;
        let start = *start;
        self.remove(start, 1).ok()?;
        Some(start)
    }
}
