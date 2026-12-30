//! A small first-fit free-list heap for the storage service.
//!
//! The service keeps every object in memory and copies them on each commit, so a heap that
//! never frees (a bump allocator) runs out after a bounded number of requests however few
//! objects are live. This one returns freed blocks to an address-ordered free list and merges
//! neighbours, so a long-running service needs only as much heap as its live objects and one
//! commit's copies.
//!
//! It is single-threaded: the service has one thread, and nothing here synchronises.

use core::alloc::Layout;
use core::ptr::{self, NonNull};

#[cfg(feature = "test-hooks")]
use crate::slatefs::alloc_purpose;

/// Every block starts on this alignment and its size is a multiple of it.
pub const HEAP_ALIGN: usize = 16;
/// Bytes before each allocation holding the block's size.
const HEADER: usize = HEAP_ALIGN;
/// The smallest remainder worth splitting off as a free block.
const MIN_BLOCK: usize = 2 * HEAP_ALIGN;

/// A free block: its size (header included) and the next free block at a higher address.
#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

/// A heap over one caller-provided region.
pub struct FreeListHeap {
    head: *mut FreeBlock,
    start: usize,
    end: usize,
    stats: HeapStats,
    #[cfg(feature = "test-hooks")]
    owners: Owners,
}

/// What a heap has done since [`FreeListHeap::init`] (#550). Sizes are whole blocks: headers and
/// rounding included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    /// Allocations served; a refused one is not counted.
    pub allocations: u64,
    /// Bytes in blocks handed out and not freed.
    pub in_use: usize,
    /// The most `in_use` has been.
    pub peak: usize,
    /// The furthest byte ever used: the end of the highest block handed out, as an offset from
    /// the region's start. It never falls, and it includes fragmentation, which `peak` does not.
    ///
    /// It can be checked without the heap's help. In a region that was zero at `init`, the end of
    /// the last non-zero word lies between `high_water` and `high_water + 16`, because splitting
    /// a block leaves a free block's header just above it. The exception is a heap whose highest
    /// block once reached the region's end without a split: `high_water` is then the capacity,
    /// nothing is above it, and the last non-zero word can be anywhere below.
    pub high_water: usize,
}

impl HeapStats {
    const ZERO: Self = Self {
        allocations: 0,
        in_use: 0,
        peak: 0,
        high_water: 0,
    };
}

/// Test hooks only (#719): bytes asked for and not freed, by what the engine said it was
/// allocating (`slatefs::alloc_purpose`).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapOwned {
    /// Every byte.
    pub requested: usize,
    /// Of them, a transaction's dirty page buffers.
    pub pages: usize,
    /// The data of writes.
    pub payload: usize,
    /// What has no line of its own in the service's budget: all but those two, the page cache
    /// and its index. Above what was live before it, a transaction's working memory.
    pub working: usize,
}

#[cfg(feature = "test-hooks")]
impl HeapOwned {
    const ZERO: Self = Self {
        requested: 0,
        pages: 0,
        payload: 0,
        working: 0,
    };

    fn each(&self, other: &Self, f: impl Fn(usize, usize) -> usize) -> Self {
        Self {
            requested: f(self.requested, other.requested),
            pages: f(self.pages, other.pages),
            payload: f(self.payload, other.payload),
            working: f(self.working, other.working),
        }
    }

    /// Each figure's rise above `start`.
    pub fn above(&self, start: &Self) -> Self {
        self.each(start, usize::saturating_sub)
    }

    /// The higher of each figure.
    pub fn highest(&self, other: &Self) -> Self {
        self.each(other, usize::max)
    }
}

/// Requested bytes by `alloc_purpose` value, and each figure's high.
#[cfg(feature = "test-hooks")]
struct Owners {
    live: [usize; Self::COUNT],
    highs: HeapOwned,
}

#[cfg(feature = "test-hooks")]
impl Owners {
    const COUNT: usize = 1 + alloc_purpose::PAYLOAD as usize;

    fn owned(&self) -> HeapOwned {
        let live = |purpose: u8| self.live[usize::from(purpose)];
        HeapOwned {
            requested: self.live.iter().sum(),
            pages: live(alloc_purpose::DIRTY_PAGE),
            payload: live(alloc_purpose::PAYLOAD),
            working: live(alloc_purpose::NONE) + live(alloc_purpose::NODE_ENCODE),
        }
    }

    /// Counts a block of `size` requested bytes. The result goes into the word of the block's
    /// header the heap does not use, for [`freed`](Self::freed).
    fn allocated(&mut self, size: usize) -> usize {
        let purpose = usize::from(alloc_purpose::current());
        self.live[purpose] += size;
        self.highs = self.highs.highest(&self.owned());
        size * Self::COUNT + purpose
    }

    fn freed(&mut self, word: usize) {
        self.live[word % Self::COUNT] -= word / Self::COUNT;
    }
}

impl FreeListHeap {
    /// An empty heap. [`init`](Self::init) must give it a region before it allocates.
    pub const fn empty() -> Self {
        Self {
            head: ptr::null_mut(),
            start: 0,
            end: 0,
            stats: HeapStats::ZERO,
            #[cfg(feature = "test-hooks")]
            owners: Owners {
                live: [0; Owners::COUNT],
                highs: HeapOwned::ZERO,
            },
        }
    }

    /// Hands the heap `len` bytes at `base`.
    ///
    /// # Safety
    /// The region must be valid for reads and writes, unused by anything else, and outlive
    /// the heap. `init` must be called once.
    pub unsafe fn init(&mut self, base: *mut u8, len: usize) {
        let start = (base as usize).next_multiple_of(HEAP_ALIGN);
        let end = (base as usize + len) & !(HEAP_ALIGN - 1);
        self.start = start;
        self.end = end;
        if end.saturating_sub(start) < MIN_BLOCK {
            self.head = ptr::null_mut();
            return;
        }
        let block = start as *mut FreeBlock;
        unsafe {
            block.write(FreeBlock {
                size: end - start,
                next: ptr::null_mut(),
            });
        }
        self.head = block;
    }

    /// Whether [`init`](Self::init) has run.
    pub fn is_initialized(&self) -> bool {
        self.end != 0
    }

    /// A block for `layout`, or `None` when no free block is large enough or the alignment
    /// is above [`HEAP_ALIGN`].
    pub fn allocate(&mut self, layout: Layout) -> Option<NonNull<u8>> {
        if layout.align() > HEAP_ALIGN {
            return None;
        }
        let need = layout
            .size()
            .max(1)
            .checked_add(HEADER)?
            .checked_next_multiple_of(HEAP_ALIGN)?
            .max(MIN_BLOCK);
        let mut previous: *mut FreeBlock = ptr::null_mut();
        let mut current = self.head;
        while !current.is_null() {
            // SAFETY: every pointer on the free list is a free block inside the region.
            let block = unsafe { &mut *current };
            if block.size >= need {
                let next = if block.size - need >= MIN_BLOCK {
                    let rest = (current as usize + need) as *mut FreeBlock;
                    unsafe {
                        rest.write(FreeBlock {
                            size: block.size - need,
                            next: block.next,
                        });
                    }
                    block.size = need;
                    rest
                } else {
                    block.next
                };
                if previous.is_null() {
                    self.head = next;
                } else {
                    unsafe { (*previous).next = next };
                }
                let size = block.size;
                let header = current as *mut usize;
                unsafe { header.write(size) };
                #[cfg(feature = "test-hooks")]
                unsafe {
                    header.add(1).write(self.owners.allocated(layout.size()));
                }
                let stats = &mut self.stats;
                stats.allocations += 1;
                stats.in_use += size;
                stats.peak = stats.peak.max(stats.in_use);
                stats.high_water = stats.high_water.max(current as usize + size - self.start);
                return NonNull::new((current as usize + HEADER) as *mut u8);
            }
            previous = current;
            current = block.next;
        }
        None
    }

    /// Returns a block [`allocate`](Self::allocate) handed out.
    ///
    /// # Safety
    /// `ptr` must come from this heap's `allocate` and not have been freed since.
    pub unsafe fn free(&mut self, ptr: NonNull<u8>) {
        let block_addr = ptr.as_ptr() as usize - HEADER;
        let size = unsafe { (block_addr as *const usize).read() };
        debug_assert!(block_addr >= self.start && block_addr + size <= self.end);
        self.stats.in_use -= size;
        #[cfg(feature = "test-hooks")]
        self.owners
            .freed(unsafe { (block_addr as *const usize).add(1).read() });

        let mut previous: *mut FreeBlock = ptr::null_mut();
        let mut next = self.head;
        while !next.is_null() && (next as usize) < block_addr {
            previous = next;
            next = unsafe { (*next).next };
        }

        let block = block_addr as *mut FreeBlock;
        unsafe { block.write(FreeBlock { size, next }) };
        // Merge with the following free block.
        if !next.is_null() && block_addr + size == next as usize {
            unsafe {
                (*block).size += (*next).size;
                (*block).next = (*next).next;
            }
        }
        // Merge into the preceding free block, or link after it.
        if previous.is_null() {
            self.head = block;
        } else if previous as usize + unsafe { (*previous).size } == block_addr {
            unsafe {
                (*previous).size += (*block).size;
                (*previous).next = (*block).next;
            }
        } else {
            unsafe { (*previous).next = block };
        }
    }

    /// The heap's counters.
    pub fn stats(&self) -> HeapStats {
        self.stats
    }

    /// Test hooks only: the bytes asked for and not freed.
    #[cfg(feature = "test-hooks")]
    pub fn owned(&self) -> HeapOwned {
        self.owners.owned()
    }

    /// Test hooks only: starts the highs again from what is live, and returns that.
    #[cfg(feature = "test-hooks")]
    pub fn start_highs(&mut self) -> HeapOwned {
        self.owners.highs = self.owned();
        self.owners.highs
    }

    /// Test hooks only: the most each figure has been since [`start_highs`](Self::start_highs).
    #[cfg(feature = "test-hooks")]
    pub fn highs(&self) -> HeapOwned {
        self.owners.highs
    }

    /// Bytes on the free list, headers included.
    pub fn free_bytes(&self) -> usize {
        let mut total = 0;
        let mut current = self.head;
        while !current.is_null() {
            unsafe {
                total += (*current).size;
                current = (*current).next;
            }
        }
        total
    }

    /// Blocks on the free list.
    pub fn free_blocks(&self) -> usize {
        let mut count = 0;
        let mut current = self.head;
        while !current.is_null() {
            count += 1;
            current = unsafe { (*current).next };
        }
        count
    }

    /// The region's size after alignment.
    pub fn capacity(&self) -> usize {
        self.end - self.start
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[repr(align(16))]
    struct Region([u8; 4096]);

    fn heap(region: &mut Region) -> FreeListHeap {
        let mut heap = FreeListHeap::empty();
        unsafe { heap.init(region.0.as_mut_ptr(), region.0.len()) };
        heap
    }

    fn layout(size: usize) -> Layout {
        Layout::from_size_align(size, 8).unwrap()
    }

    #[test]
    fn freeing_everything_restores_one_block_of_the_whole_region() {
        let mut region = Region([0; 4096]);
        let mut heap = heap(&mut region);
        let blocks = (1..20)
            .map(|size| heap.allocate(layout(size * 7)).unwrap())
            .collect::<Vec<_>>();
        // Free in an interleaved order so every merge direction runs.
        for block in blocks
            .iter()
            .step_by(2)
            .chain(blocks.iter().skip(1).step_by(2))
        {
            unsafe { heap.free(*block) };
        }
        assert_eq!(heap.free_bytes(), heap.capacity());
        assert_eq!(heap.free_blocks(), 1);
    }

    #[test]
    fn allocations_are_aligned_and_disjoint_and_hold_their_bytes() {
        let mut region = Region([0; 4096]);
        let mut heap = heap(&mut region);
        let sizes = [1usize, 15, 16, 17, 100, 255];
        let blocks = sizes
            .iter()
            .map(|&size| (heap.allocate(layout(size)).unwrap(), size))
            .collect::<Vec<_>>();
        for (index, (block, size)) in blocks.iter().enumerate() {
            assert_eq!(block.as_ptr() as usize % HEAP_ALIGN, 0);
            unsafe { ptr::write_bytes(block.as_ptr(), index as u8, *size) };
        }
        for (index, (block, size)) in blocks.iter().enumerate() {
            let bytes = unsafe { core::slice::from_raw_parts(block.as_ptr(), *size) };
            assert!(bytes.iter().all(|&byte| byte == index as u8));
        }
    }

    #[test]
    fn a_long_run_of_alloc_and_free_never_exhausts_a_heap_that_fits_the_live_set() {
        let mut region = Region([0; 4096]);
        let mut heap = heap(&mut region);
        let mut live = Vec::new();
        for round in 0..10_000usize {
            if live.len() == 8 {
                let block = live.remove(round % 8);
                unsafe { heap.free(block) };
            }
            live.push(heap.allocate(layout(1 + (round * 37) % 300)).unwrap());
        }
        for block in live {
            unsafe { heap.free(block) };
        }
        assert_eq!(heap.free_blocks(), 1);
    }

    #[test]
    fn refuses_what_does_not_fit_and_alignments_above_sixteen() {
        let mut region = Region([0; 4096]);
        let mut heap = heap(&mut region);
        assert!(heap.allocate(layout(4096)).is_none());
        assert!(heap
            .allocate(Layout::from_size_align(8, 32).unwrap())
            .is_none());
        let whole = heap.allocate(layout(4096 - HEADER)).unwrap();
        assert!(heap.allocate(layout(1)).is_none());
        unsafe { heap.free(whole) };
        assert!(heap.allocate(layout(1)).is_some());
    }

    // --- The counters (#550) ---------------------------------------------------------------

    const LARGE: usize = 64 * 1024;

    #[repr(align(16))]
    struct LargeRegion([u8; LARGE]);

    /// SplitMix64.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    /// First fit worked out from the live blocks alone, sharing nothing with the heap: it says
    /// where each block must be, so it also fixes where allocations go.
    struct Model {
        capacity: usize,
        /// `(offset, size)` of the live blocks, by offset.
        live: Vec<(usize, usize)>,
        stats: HeapStats,
    }

    impl Model {
        fn new(capacity: usize) -> Self {
            Self {
                capacity,
                live: Vec::new(),
                stats: HeapStats::ZERO,
            }
        }

        /// The offset of the block for `bytes`.
        fn allocate(&mut self, bytes: usize) -> Option<usize> {
            let need = (bytes.max(1).div_ceil(16) * 16 + 16).max(32);
            let mut gap = 0;
            for at in 0..=self.live.len() {
                let end = self.live.get(at).map_or(self.capacity, |block| block.0);
                if end - gap >= need {
                    // A remainder too small to be a block stays with this one.
                    let size = if end - gap - need < 32 {
                        end - gap
                    } else {
                        need
                    };
                    self.live.insert(at, (gap, size));
                    let live = self.live.iter().map(|block| block.1).sum::<usize>();
                    self.stats.allocations += 1;
                    self.stats.in_use = live;
                    self.stats.peak = self.stats.peak.max(live);
                    self.stats.high_water = self.stats.high_water.max(gap + size);
                    return Some(gap);
                }
                gap = self.live.get(at).map_or(0, |block| block.0 + block.1);
            }
            None
        }

        fn free(&mut self, offset: usize) {
            self.live.retain(|block| block.0 != offset);
            self.stats.in_use = self.live.iter().map(|block| block.1).sum();
        }
    }

    /// The end of the last non-zero word of `bytes` from `base`, as the kernel's scan finds it.
    fn scan(base: *const u8, bytes: usize) -> usize {
        let words = unsafe { core::slice::from_raw_parts(base.cast::<u64>(), bytes / 8) };
        words
            .iter()
            .rposition(|word| *word != 0)
            .map_or(0, |at| (at + 1) * 8)
    }

    /// Random allocations and frees against the model, and the scan rule after every step. Blocks
    /// are filled with non-zero bytes or left as they are, so the rule does not rest on their
    /// contents.
    #[test]
    fn the_counters_match_a_model_and_a_scan_finds_the_high_water() {
        let mut region = alloc::boxed::Box::new(LargeRegion([0; LARGE]));
        let base = region.0.as_mut_ptr();
        let (mut under, mut reached, mut refused, mut fell_short) = (0, 0, 0, 0);
        for seed in 0..300u64 {
            let mut rng = Rng(seed);
            // From a few blocks to more than the run uses.
            let bytes = (1024 << rng.below(7)) - 16 * rng.below(4);
            let largest = 1 + rng.below(bytes / 4);
            unsafe { ptr::write_bytes(base, 0, LARGE) };
            let mut heap = FreeListHeap::empty();
            unsafe { heap.init(base, bytes) };
            let mut model = Model::new(bytes);
            let mut live: Vec<NonNull<u8>> = Vec::new();
            for _ in 0..400 {
                if !live.is_empty() && rng.below(5) < 2 {
                    let block = live.swap_remove(rng.below(live.len()));
                    model.free(block.as_ptr() as usize - base as usize - HEADER);
                    unsafe { heap.free(block) };
                } else {
                    let size = rng.below(largest + 1);
                    let got = heap.allocate(layout(size));
                    let at = got.map(|block| block.as_ptr() as usize - base as usize - HEADER);
                    assert_eq!(at, model.allocate(size), "seed {seed}");
                    match got {
                        Some(block) => {
                            if rng.below(2) == 0 {
                                unsafe { ptr::write_bytes(block.as_ptr(), 0xFF, size) };
                            }
                            live.push(block);
                        }
                        None => refused += 1,
                    }
                }
                let stats = heap.stats();
                assert_eq!(stats, model.stats, "seed {seed}");
                assert_eq!(stats.in_use, heap.capacity() - heap.free_bytes());
                let end = scan(base, bytes);
                if stats.high_water < heap.capacity() {
                    assert!(
                        (stats.high_water..=stats.high_water + 16).contains(&end),
                        "seed {seed}: the scan ends at {end}: {stats:?}"
                    );
                    under += 1;
                } else {
                    assert!(end <= stats.high_water);
                    reached += 1;
                    fell_short += usize::from(end < stats.high_water);
                }
            }
            for block in live {
                unsafe { heap.free(block) };
            }
            assert_eq!(heap.stats().in_use, 0);
            assert_eq!(heap.free_blocks(), 1);
        }
        // Every case the rule names was met.
        assert!(under > 10_000 && reached > 10_000 && refused > 1_000 && fell_short > 0);
    }

    /// The exception to the scan rule: a last block that takes the rest of the region, exactly or
    /// with a remainder too small to split, leaves no header above it.
    #[test]
    fn a_last_block_that_reaches_the_end_reads_low() {
        for spare in [0, 16] {
            let mut region = Region([0; 4096]);
            let base = region.0.as_ptr();
            let mut heap = heap(&mut region);
            // 32 more left over is a block of its own, and the rule holds.
            let split = heap.allocate(layout(4096 - HEADER - 32)).unwrap();
            assert_eq!(heap.stats().high_water, 4096 - 32);
            assert_eq!(scan(base, 4096), 4096 - 32 + 8);
            unsafe { heap.free(split) };
            unsafe { ptr::write_bytes(base.cast_mut().add(16), 0, 4096 - 16) };

            let last = heap.allocate(layout(4096 - HEADER - spare)).unwrap();
            assert_eq!(heap.stats().high_water, heap.capacity());
            assert_eq!(heap.stats().in_use, heap.capacity());
            // Only the block's own header: nothing says how far the block went.
            assert!(scan(base, 4096) <= HEADER);
            unsafe { heap.free(last) };
            assert_eq!(heap.stats().high_water, heap.capacity());
        }
    }

    /// P8's memory gate compares bytes in use at a clean stop after a short and a full run, so
    /// churn must return them exactly, whatever the order of the frees; a block kept by each
    /// round shows as that block's bytes.
    #[test]
    fn bytes_in_use_return_after_churn_and_show_a_leak() {
        let mut region = alloc::boxed::Box::new(LargeRegion([0; LARGE]));
        let mut heap = FreeListHeap::empty();
        unsafe { heap.init(region.0.as_mut_ptr(), LARGE) };
        let kept = (0..20)
            .map(|n| heap.allocate(layout(100 + n * 31)).unwrap())
            .collect::<Vec<_>>();
        let before = heap.stats();
        let mut rng = Rng(550);
        let mut churn = |heap: &mut FreeListHeap, rounds: usize| {
            for _ in 0..rounds {
                let mut blocks = (0..12)
                    .map(|_| heap.allocate(layout(rng.below(2000))).unwrap())
                    .collect::<Vec<_>>();
                while !blocks.is_empty() {
                    let block = blocks.swap_remove(rng.below(blocks.len()));
                    unsafe { heap.free(block) };
                }
            }
        };
        churn(&mut heap, 16);
        let short = heap.stats();
        assert_eq!(short.in_use, before.in_use);
        churn(&mut heap, 4096);
        let full = heap.stats();
        assert_eq!(full.in_use, before.in_use);
        assert_eq!(full.allocations, 20 + 12 * (16 + 4096));
        assert!(full.peak > before.in_use && full.high_water >= full.peak);
        heap.allocate(layout(1)).unwrap();
        assert_eq!(heap.stats().in_use, before.in_use + MIN_BLOCK);
        for block in kept {
            unsafe { heap.free(block) };
        }
        assert_eq!(heap.stats().in_use, MIN_BLOCK);
    }
}
