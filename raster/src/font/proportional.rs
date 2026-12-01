//! Proportional anti-aliased bitmap strikes (#469; regular and bold, 13 px grid-fitted, #471).
//!
//! A [`FontStrike`] is one face at one pixel size: per-glyph advance, bearings and a
//! 4-bit coverage bitmap, all static data generated offline by
//! `cargo run -p clean-slate-raster --example gen_ui_font`. Nothing is rasterised or
//! cached at run time, so drawing never allocates.

use crate::text::TextExtent;

/// Codepoint ranges with real glyphs, in table order: Latin-1 and Latin Extended-A without
/// the C1 controls, then the punctuation the UI meets (hyphens and dashes U+2010–2014,
/// curly quotes U+2018–201D, bullet U+2022, ellipsis U+2026) and the euro sign U+20AC.
const RANGES: [(u32, u32); 7] = [
    (0x20, 0x7E),
    (0xA0, 0x17F),
    (0x2010, 0x2014),
    (0x2018, 0x201D),
    (0x2022, 0x2022),
    (0x2026, 0x2026),
    (0x20AC, 0x20AC),
];

/// Index of the replacement glyph, after every glyph in [`RANGES`].
pub(crate) const REPLACEMENT: usize = {
    let mut n = 0;
    let mut i = 0;
    while i < RANGES.len() {
        n += (RANGES[i].1 - RANGES[i].0 + 1) as usize;
        i += 1;
    }
    n
};

/// Metrics and coverage location of one glyph (generated data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GlyphEntry {
    advance: u8,
    left: i8,
    top: i8,
    width: u8,
    height: u8,
    offset: u32,
}

/// Generated-table constructor.
pub(crate) const fn g(
    advance: u8,
    left: i8,
    top: i8,
    width: u8,
    height: u8,
    offset: u32,
) -> GlyphEntry {
    GlyphEntry {
        advance,
        left,
        top,
        width,
        height,
        offset,
    }
}

/// Glyphs of the printable ASCII range (U+0020–U+007E), the head of [`RANGES`].
const ASCII: usize = 0x7F - 0x20;

/// The ellipsis truncated text ends with, which a subset keeps after ASCII.
const ELLIPSIS: char = '\u{2026}';

/// Glyphs of a printable-ASCII subset (#515): the ASCII glyphs, then [`ELLIPSIS`]. Its table
/// has one more entry, the replacement.
pub(crate) const SUBSET: usize = ASCII + 1;

/// Table index of glyph `i` of a subset in a generated strike.
const fn subset_source(i: usize) -> usize {
    if i < ASCII {
        i
    } else if i == ASCII {
        match index(ELLIPSIS) {
            Some(e) => e,
            None => panic!("the ellipsis is in RANGES"),
        }
    } else {
        REPLACEMENT
    }
}

/// One proportional face at one pixel size.
pub struct FontStrike {
    pub(crate) size_px: u32,
    pub(crate) ascent: u32,
    pub(crate) descent: u32,
    pub(crate) line_height: u32,
    /// Most negative left bearing of any inked glyph (0 when none is negative).
    pub(crate) min_left: i32,
    /// Glyphs with the replacement last: every glyph of [`RANGES`] in order for a generated
    /// strike, or the [`SUBSET`] glyphs for a printable-ASCII subset (#515).
    pub(crate) glyphs: &'static [GlyphEntry],
    pub(crate) coverage: &'static [u8],
}

/// Vertical metrics of a strike, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineMetrics {
    /// Line top to baseline.
    pub ascent: u32,
    /// Baseline to line bottom.
    pub descent: u32,
    /// `ascent + descent`: the distance between consecutive baselines.
    pub line_height: u32,
}

/// One glyph of a [`FontStrike`]: placement relative to the pen and 4-bit coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoverageGlyph<'a> {
    /// Pen advance in pixels.
    pub advance: u32,
    /// Bitmap left edge relative to the pen x (may be negative).
    pub left: i32,
    /// Bitmap top edge relative to the baseline (negative is above it).
    pub top: i32,
    /// Bitmap width in pixels (0 for blank glyphs).
    pub width: u32,
    /// Bitmap height in pixels (0 for blank glyphs).
    pub height: u32,
    /// Row-major coverage, 4 bits per pixel, high nibble leftmost, rows padded to a byte.
    pub coverage: &'a [u8],
}

impl CoverageGlyph<'_> {
    /// Coverage at `(x, y)` inside the bitmap scaled to `0..=255` (0 outside it).
    pub fn coverage_at(&self, x: u32, y: u32) -> u8 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        let row_bytes = self.width.div_ceil(2) as usize;
        let i = y as usize * row_bytes + x as usize / 2;
        let byte = self.coverage.get(i).copied().unwrap_or(0);
        let nibble = if x % 2 == 0 { byte >> 4 } else { byte & 0x0F };
        nibble * 17
    }
}

const fn index(ch: char) -> Option<usize> {
    let code = ch as u32;
    let mut base = 0usize;
    let mut r = 0;
    while r < RANGES.len() {
        let (first, last) = RANGES[r];
        if first <= code && code <= last {
            return Some(base + (code - first) as usize);
        }
        base += (last - first + 1) as usize;
        r += 1;
    }
    None
}

impl FontStrike {
    /// Nominal size in pixels per em.
    pub fn size_px(&self) -> u32 {
        self.size_px
    }

    /// Ascent, descent and line height.
    pub fn line_metrics(&self) -> LineMetrics {
        LineMetrics {
            ascent: self.ascent,
            descent: self.descent,
            line_height: self.line_height,
        }
    }

    /// Whether `ch` has its own glyph (false means it draws as the replacement).
    pub fn has_glyph(&self, ch: char) -> bool {
        self.slot(ch) != self.glyphs.len() - 1
    }

    /// Table index of `ch`'s glyph; the last entry is the replacement.
    fn slot(&self, ch: char) -> usize {
        let last = self.glyphs.len() - 1;
        let found = if last == REPLACEMENT {
            index(ch)
        } else if ch == ELLIPSIS {
            Some(ASCII)
        } else {
            index(ch).filter(|&i| i < ASCII)
        };
        found.unwrap_or(last)
    }

    fn entry(&self, ch: char) -> GlyphEntry {
        self.glyphs[self.slot(ch)]
    }

    /// Glyph for `ch`; controls and unmapped characters get the replacement glyph.
    pub fn glyph(&self, ch: char) -> CoverageGlyph<'_> {
        let e = self.entry(ch);
        let width = u32::from(e.width);
        let height = u32::from(e.height);
        let len = width.div_ceil(2) as usize * height as usize;
        let start = e.offset as usize;
        let coverage = self
            .coverage
            .get(start..start.saturating_add(len))
            .unwrap_or(&[]);
        CoverageGlyph {
            advance: u32::from(e.advance),
            left: i32::from(e.left),
            top: i32::from(e.top),
            width,
            height,
            coverage,
        }
    }

    /// Pen advance of `ch` in pixels.
    pub fn advance(&self, ch: char) -> u32 {
        u32::from(self.entry(ch).advance)
    }

    /// Coverage bytes of the glyph at table index `i`.
    const fn glyph_len(&self, i: usize) -> usize {
        let e = self.glyphs[i];
        (e.width as usize).div_ceil(2) * e.height as usize
    }

    /// Coverage bytes of the printable-ASCII subset: its [`SUBSET`] glyphs and the replacement.
    pub(crate) const fn ascii_coverage_len(&self) -> usize {
        let mut len = 0;
        let mut i = 0;
        while i <= SUBSET {
            len += self.glyph_len(subset_source(i));
            i += 1;
        }
        len
    }

    /// Table of the printable-ASCII subset: its [`SUBSET`] glyphs, then the replacement, with
    /// offsets into [`Self::ascii_coverage`].
    pub(crate) const fn ascii_glyphs(&self) -> [GlyphEntry; SUBSET + 1] {
        let mut table = [self.glyphs[REPLACEMENT]; SUBSET + 1];
        let mut offset = 0;
        let mut i = 0;
        while i <= SUBSET {
            let from = subset_source(i);
            table[i] = self.glyphs[from];
            table[i].offset = offset as u32;
            offset += self.glyph_len(from);
            i += 1;
        }
        table
    }

    /// Coverage of the printable-ASCII subset, `N` = [`Self::ascii_coverage_len`] bytes: each
    /// glyph's bytes copied unchanged, in table order.
    pub(crate) const fn ascii_coverage<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        let mut at = 0;
        let mut i = 0;
        while i <= SUBSET {
            let from = subset_source(i);
            let start = self.glyphs[from].offset as usize;
            let len = self.glyph_len(from);
            let mut b = 0;
            while b < len {
                out[at] = self.coverage[start + b];
                at += 1;
                b += 1;
            }
            i += 1;
        }
        assert!(at == N, "N must be ascii_coverage_len()");
        out
    }

    /// This strike's metrics over a subset table and coverage built by the `ascii_*`
    /// functions. Drawing an ASCII character with it is byte-for-byte drawing it with `self`.
    pub(crate) const fn ascii_subset(
        &self,
        glyphs: &'static [GlyphEntry; SUBSET + 1],
        coverage: &'static [u8],
    ) -> FontStrike {
        FontStrike {
            size_px: self.size_px,
            ascent: self.ascent,
            descent: self.descent,
            line_height: self.line_height,
            min_left: self.min_left,
            glyphs,
            coverage,
        }
    }

    /// Single-line extent: the sum of advances (saturating) by the line height.
    /// `\n` is skipped, as in [`crate::Canvas::draw_text_strike`].
    pub fn measure(&self, text: &str) -> TextExtent {
        let mut width = 0u32;
        for ch in text.chars() {
            if ch != '\n' {
                width = width.saturating_add(self.advance(ch));
            }
        }
        TextExtent {
            width,
            height: self.line_height,
        }
    }
}
