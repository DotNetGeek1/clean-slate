//! In-memory page sets kept as merged ranges, for the allocator, the planner and the scrub.

use alloc::collections::btree_map::Keys;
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

/// A set of `u64` (#711): pages for the planner, the tree walks and the deferred-list walk,
/// and the dataset and object IDs of the namespace check. A `BTreeMap<u64, u64>` with unused
/// values, so every such set shares the one map instantiation [`PageRanges`], the page cache
/// and the planner's free records already link, rather than adding a `BTreeSet<u64>` of its
/// own. It behaves as `BTreeSet<u64>` does, iterating in ascending order; its cost is the
/// map's, logarithmic in its size, so no bound is needed for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageSet(BTreeMap<u64, u64>);

impl PageSet {
    pub(crate) const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Adds `page`; whether it was not already in the set.
    pub(crate) fn insert(&mut self, page: u64) -> bool {
        self.0.insert(page, 0).is_none()
    }

    pub(crate) fn contains(&self, page: &u64) -> bool {
        self.0.contains_key(page)
    }

    /// Removes `page`; whether it was in the set.
    pub(crate) fn remove(&mut self, page: &u64) -> bool {
        self.0.remove(page).is_some()
    }

    /// Removes and returns the lowest page.
    pub(crate) fn pop_first(&mut self) -> Option<u64> {
        self.0.pop_first().map(|(page, _)| page)
    }

    /// The pages in ascending order.
    pub(crate) fn iter(&self) -> Keys<'_, u64, u64> {
        self.0.keys()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a PageSet {
    type Item = &'a u64;
    type IntoIter = Keys<'a, u64, u64>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.keys()
    }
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

#[cfg(test)]
mod tests {
    //! `PageSet` (#711) against `BTreeSet<u64>`, the set it replaces.
    use super::*;
    use std::collections::BTreeSet;

    /// A small deterministic generator (xorshift64), so the random runs repeat.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn same(set: &PageSet, model: &BTreeSet<u64>) {
        assert_eq!(set.len(), model.len());
        assert_eq!(set.is_empty(), model.is_empty());
        assert!(set.iter().eq(model.iter()), "same pages in the same order");
        assert!(set.into_iter().eq(model.iter()));
    }

    #[test]
    fn a_page_set_iterates_in_ascending_order() {
        let mut set = PageSet::new();
        for page in [9, 0, u64::MAX, 4, 1 << 40, 2] {
            set.insert(page);
        }
        let pages: Vec<u64> = set.iter().copied().collect();
        assert_eq!(pages, [0, 2, 4, 9, 1 << 40, u64::MAX]);
        assert_eq!(set.pop_first(), Some(0));
        assert_eq!(set.pop_first(), Some(2));
        assert_eq!(set.len(), 4);
    }

    #[test]
    fn a_page_set_holds_each_page_once() {
        let mut set = PageSet::new();
        assert!(set.insert(7));
        assert!(!set.insert(7));
        assert_eq!(set.len(), 1);
        assert!(set.contains(&7));
        let copy = set.clone();
        assert!(set.insert(8));
        assert_eq!(copy.len(), 1, "a clone is its own set");
    }

    #[test]
    fn removal_takes_only_the_named_page() {
        let mut set = PageSet::new();
        for page in 0..8 {
            set.insert(page);
        }
        assert!(set.remove(&3));
        assert!(!set.remove(&3));
        assert!(!set.remove(&100));
        assert!(!set.contains(&3));
        assert_eq!(set.len(), 7);
        while set.pop_first().is_some() {}
        assert!(set.is_empty());
        assert_eq!(set.pop_first(), None);
        assert_eq!(set, PageSet::default());
    }

    #[test]
    fn a_page_set_matches_a_btree_set_on_random_operations() {
        for seed in 1..=16u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut set = PageSet::new();
            let mut model = BTreeSet::new();
            for _ in 0..4_000 {
                let roll = rng.next();
                // A small page space, so inserts hit present pages and removals absent ones.
                let page = (roll >> 8) % 500;
                match roll >> 61 {
                    0..=3 => assert_eq!(set.insert(page), model.insert(page)),
                    4..=5 => assert_eq!(set.remove(&page), model.remove(&page)),
                    6 => assert_eq!(set.pop_first(), model.pop_first()),
                    _ => assert_eq!(set.clone().iter().last(), model.iter().last()),
                }
                assert_eq!(set.contains(&page), model.contains(&page));
            }
            same(&set, &model);
        }
    }
}
