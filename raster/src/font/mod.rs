//! Embedded Spleen 8×16 glyph atlas and the proportional Noto Sans strikes, each also as a
//! printable-ASCII subset (#515).

mod noto_sans;
mod proportional;
mod spleen_8x16;

pub use noto_sans::{
    NOTO_SANS_13, NOTO_SANS_26, NOTO_SANS_39, NOTO_SANS_BOLD_13, NOTO_SANS_BOLD_26,
    NOTO_SANS_BOLD_39,
};
#[cfg(test)]
pub(crate) use proportional::GlyphEntry;
pub use proportional::{CoverageGlyph, FontStrike, LineMetrics};

use spleen_8x16::{ASCENT, GLYPHS, REPLACEMENT};

/// One-bpp row-major glyph; MSB of each byte is the leftmost pixel.
pub struct Glyph<'a> {
    /// Row data (`ceil(width/8)` bytes per row).
    pub rows: &'a [u8],
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
}

/// Replaceable glyph source for fixed-cell text rendering.
pub trait GlyphAtlas {
    /// Fixed cell size `(width, height)`.
    fn cell(&self) -> (u32, u32);
    /// Distance from cell top to baseline.
    fn baseline(&self) -> u32;
    /// Glyph for `ch` (replacement glyph when unmapped).
    fn glyph(&self, ch: char) -> Glyph<'_>;
}

/// Spleen 8×16 medium (ASCII printable + replacement).
pub struct Spleen8x16;

impl GlyphAtlas for Spleen8x16 {
    fn cell(&self) -> (u32, u32) {
        (8, 16)
    }

    fn baseline(&self) -> u32 {
        ASCENT
    }

    fn glyph(&self, ch: char) -> Glyph<'_> {
        let code = ch as u32;
        if (0x20..=0x7E).contains(&code) {
            let idx = (code - 0x20) as usize;
            Glyph {
                rows: &GLYPHS[idx],
                width: 8,
                height: 16,
            }
        } else {
            Glyph {
                rows: &REPLACEMENT,
                width: 8,
                height: 16,
            }
        }
    }
}

/// Default atlas instance.
pub static SPLEEN_8X16: Spleen8x16 = Spleen8x16;

/// The proportional strikes, smallest first: 13, 26 and 39 px on 16, 32 and 48 px lines
/// (the design system's 1x, 2x and 3x text cells).
pub static NOTO_SANS_STRIKES: [&FontStrike; 3] = [&NOTO_SANS_13, &NOTO_SANS_26, &NOTO_SANS_39];

/// The bold strikes, on the same cells as [`NOTO_SANS_STRIKES`] (for strong text, instead
/// of drawing a regular run twice).
pub static NOTO_SANS_BOLD_STRIKES: [&FontStrike; 3] =
    [&NOTO_SANS_BOLD_13, &NOTO_SANS_BOLD_26, &NOTO_SANS_BOLD_39];

/// Declares the printable-ASCII subset of a generated strike (#515): its ASCII glyphs, `…`
/// (so truncation looks the same) and the replacement, copied unchanged at compile time, so
/// an image that links only the subset does not link the rest of the strike's coverage.
macro_rules! ascii_strike {
    ($(#[$doc:meta])* $name:ident = $full:ident) => {
        $(#[$doc])*
        pub static $name: FontStrike = {
            const LEN: usize = $full.ascii_coverage_len();
            static GLYPHS: [proportional::GlyphEntry; proportional::SUBSET + 1] =
                $full.ascii_glyphs();
            static COVERAGE: [u8; LEN] = $full.ascii_coverage::<LEN>();
            $full.ascii_subset(&GLYPHS, &COVERAGE)
        };
    };
}

ascii_strike!(
    /// [`NOTO_SANS_13`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_13_ASCII = NOTO_SANS_13
);
ascii_strike!(
    /// [`NOTO_SANS_26`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_26_ASCII = NOTO_SANS_26
);
ascii_strike!(
    /// [`NOTO_SANS_39`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_39_ASCII = NOTO_SANS_39
);
ascii_strike!(
    /// [`NOTO_SANS_BOLD_13`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_BOLD_13_ASCII = NOTO_SANS_BOLD_13
);
ascii_strike!(
    /// [`NOTO_SANS_BOLD_26`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_BOLD_26_ASCII = NOTO_SANS_BOLD_26
);
ascii_strike!(
    /// [`NOTO_SANS_BOLD_39`] cut to printable ASCII and `…`; other characters draw as its replacement.
    NOTO_SANS_BOLD_39_ASCII = NOTO_SANS_BOLD_39
);
