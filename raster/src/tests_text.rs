//! Host tests for the proportional Noto Sans strikes (#469, #471) and their ASCII subsets
//! (#515).

use clean_slate_graphics::pixel::PixelFormat;
use clean_slate_graphics::{BufferLayout, Rect};

use crate::font::{
    FontStrike, NOTO_SANS_13, NOTO_SANS_26, NOTO_SANS_39, NOTO_SANS_BOLD_13, NOTO_SANS_BOLD_26,
    NOTO_SANS_BOLD_39, NOTO_SANS_BOLD_STRIKES, NOTO_SANS_STRIKES,
};
use crate::pattern::visible_crc32;
use crate::text::TextExtent;
use crate::{Canvas, Color};

const WHITE: Color = Color::opaque(255, 255, 255);
const SAMPLE: &str = "Clean-Slate 0123 Ĉeĥa Œuvre Łódź Ångström ÿ ß";
/// The General Punctuation and currency glyphs (#471).
const PUNCTUATION: [char; 14] = [
    '\u{2010}', '\u{2011}', '\u{2012}', '–', '—', '‘', '’', '‚', '‛', '“', '”', '•', '…', '€',
];

/// Regular then bold, smallest first.
fn all_strikes() -> [&'static FontStrike; 6] {
    [
        &NOTO_SANS_13,
        &NOTO_SANS_26,
        &NOTO_SANS_39,
        &NOTO_SANS_BOLD_13,
        &NOTO_SANS_BOLD_26,
        &NOTO_SANS_BOLD_39,
    ]
}

fn is_mapped(code: u32) -> bool {
    [
        (0x20, 0x7E),
        (0xA0, 0x17F),
        (0x2010, 0x2014),
        (0x2018, 0x201D),
        (0x2022, 0x2022),
        (0x2026, 0x2026),
        (0x20AC, 0x20AC),
    ]
    .iter()
    .any(|&(a, b)| (a..=b).contains(&code))
}

/// Every codepoint the tests sweep: the Latin blocks and General Punctuation to currency.
fn swept() -> impl Iterator<Item = u32> {
    (0..=0x17Fu32).chain(0x2000..=0x20CF)
}

fn replacement(s: &FontStrike) -> crate::font::CoverageGlyph<'_> {
    s.glyph('\u{FFFD}')
}

#[test]
fn line_metrics_match_design_cells() {
    let expected = [(13, 12, 4, 16), (26, 24, 8, 32), (39, 36, 12, 48)];
    for set in [NOTO_SANS_STRIKES, NOTO_SANS_BOLD_STRIKES] {
        for (s, (px, ascent, descent, line)) in set.iter().zip(expected) {
            assert_eq!(s.size_px(), px);
            let m = s.line_metrics();
            assert_eq!(
                (m.ascent, m.descent, m.line_height),
                (ascent, descent, line)
            );
            assert_eq!(m.ascent + m.descent, m.line_height);
        }
    }
}

/// The data sizes `docs/GRAPHICS.md` reports.
#[test]
fn strike_data_sizes() {
    assert_eq!(core::mem::size_of::<crate::font::GlyphEntry>(), 12);
    let cov = all_strikes().map(|s| s.coverage.len());
    assert_eq!(cov, [11_404, 44_137, 93_911, 11_690, 48_133, 104_098]);
    for s in all_strikes() {
        assert_eq!(s.glyphs.len(), 334);
    }
    // The printable-ASCII subsets (#515): 95 glyphs, the ellipsis and the replacement.
    let cov = ascii_strikes().map(|(a, _)| a.coverage.len());
    assert_eq!(cov, [2_780, 11_091, 23_615, 2_845, 12_020, 25_700]);
    for (a, _) in ascii_strikes() {
        assert_eq!(a.glyphs.len(), 97);
    }
}

/// Each printable-ASCII subset (#515) with the strike it was cut from.
fn ascii_strikes() -> [(&'static FontStrike, &'static FontStrike); 6] {
    use crate::font::{
        NOTO_SANS_13_ASCII, NOTO_SANS_26_ASCII, NOTO_SANS_39_ASCII, NOTO_SANS_BOLD_13_ASCII,
        NOTO_SANS_BOLD_26_ASCII, NOTO_SANS_BOLD_39_ASCII,
    };
    [
        (&NOTO_SANS_13_ASCII, &NOTO_SANS_13),
        (&NOTO_SANS_26_ASCII, &NOTO_SANS_26),
        (&NOTO_SANS_39_ASCII, &NOTO_SANS_39),
        (&NOTO_SANS_BOLD_13_ASCII, &NOTO_SANS_BOLD_13),
        (&NOTO_SANS_BOLD_26_ASCII, &NOTO_SANS_BOLD_26),
        (&NOTO_SANS_BOLD_39_ASCII, &NOTO_SANS_BOLD_39),
    ]
}

#[test]
fn ascii_subsets_draw_ascii_exactly_like_their_strike() {
    let layout = BufferLayout::packed(400, 48, PixelFormat::Xrgb8888).unwrap();
    let ascii: String = (0x20u8..=0x7E).map(char::from).chain(['…']).collect();
    for (a, full) in ascii_strikes() {
        assert_eq!(a.size_px(), full.size_px());
        assert_eq!(a.line_metrics(), full.line_metrics());
        assert_eq!(a.min_left, full.min_left);
        for code in swept() {
            let ch = char::from_u32(code).unwrap();
            if (0x20..=0x7E).contains(&code) || ch == '…' {
                assert!(a.has_glyph(ch), "U+{code:04X}");
                assert_eq!(a.glyph(ch), full.glyph(ch), "U+{code:04X}");
            } else {
                // Outside ASCII, even a character the full strike has is the replacement.
                assert!(!a.has_glyph(ch), "U+{code:04X}");
                assert_eq!(a.glyph(ch), replacement(full), "U+{code:04X}");
            }
        }
        // Same pixels for an ASCII run, drawn through the canvas.
        let draw = |s: &FontStrike| {
            let mut bytes = vec![0u8; layout.byte_len()];
            let mut canvas = Canvas::new(&mut bytes, layout).unwrap();
            canvas.draw_text_strike(s, (-3, 0), &ascii, WHITE);
            bytes
        };
        assert!(draw(a) == draw(full), "{} px", full.size_px());
        assert_eq!(a.measure(&ascii), full.measure(&ascii));
    }
}

#[test]
fn every_codepoint_resolves_to_glyph_or_replacement() {
    for s in all_strikes() {
        let rep = replacement(s);
        assert!(rep.width > 0 && rep.height > 0 && rep.advance > 0);
        for code in swept() {
            let ch = char::from_u32(code).unwrap();
            let g = s.glyph(ch);
            assert_eq!(g.coverage.len(), (g.width.div_ceil(2) * g.height) as usize);
            if is_mapped(code) {
                assert!(s.has_glyph(ch), "U+{code:04X}");
                assert!(g.advance > 0, "U+{code:04X} advance");
                // Only the spaces are blank; the soft hyphen is drawn as a hyphen.
                let blank = matches!(code, 0x20 | 0xA0);
                assert_eq!(g.width == 0, blank, "U+{code:04X} ink");
                if !blank {
                    assert_ne!(g, rep, "U+{code:04X} must not be the replacement");
                    assert!((0..g.height).any(|y| (0..g.width).any(|x| g.coverage_at(x, y) > 0)));
                }
            } else {
                assert!(!s.has_glyph(ch), "U+{code:04X}");
                assert_eq!(g, rep, "U+{code:04X} must be the replacement");
            }
        }
        for ch in ['\u{180}', '\u{2015}', '\u{2027}', '中', '\u{10FFFF}'] {
            assert!(!s.has_glyph(ch));
            assert_eq!(s.glyph(ch), rep);
        }
    }
}

#[test]
fn punctuation_glyphs_have_their_shapes() {
    for s in all_strikes() {
        for ch in PUNCTUATION {
            assert!(s.has_glyph(ch), "{ch}");
        }
        // Hyphen <= en dash < em dash; the ellipsis is wider than one full stop.
        assert!(s.advance('\u{2010}') <= s.advance('–'));
        assert!(s.advance('–') < s.advance('—'));
        assert!(s.advance('…') > s.advance('.'));
        // The non-breaking hyphen looks like the hyphen.
        assert_eq!(s.glyph('\u{2011}').width, s.glyph('\u{2010}').width);
        // Opening and closing quotes differ.
        assert_ne!(s.glyph('“'), s.glyph('”'));
        assert_ne!(s.glyph('‘'), s.glyph('’'));
    }
}

/// Total coverage of `text` in `s`, a proxy for ink weight.
fn ink(s: &FontStrike, text: &str) -> u32 {
    text.chars()
        .map(|c| {
            let g = s.glyph(c);
            let mut sum = 0u32;
            for y in 0..g.height {
                for x in 0..g.width {
                    sum += u32::from(g.coverage_at(x, y));
                }
            }
            sum
        })
        .sum()
}

#[test]
fn bold_strikes_are_heavier_than_regular() {
    for (r, b) in NOTO_SANS_STRIKES.iter().zip(NOTO_SANS_BOLD_STRIKES) {
        assert_eq!(r.line_metrics(), b.line_metrics());
        let text = "Hamburgefonstiv";
        assert!(ink(b, text) > ink(r, text) * 5 / 4, "{} px", r.size_px());
        assert!(b.measure(text).width >= r.measure(text).width);
    }
}

/// The 13 px strikes are grid-fitted: straight stems have a full-coverage column and flat
/// tops and bottoms a full-coverage row.
#[test]
fn thirteen_px_stems_and_zones_are_crisp() {
    let full_column = |s: &FontStrike, ch: char| {
        let g = s.glyph(ch);
        (0..g.width).any(|x| (0..g.height).all(|y| g.coverage_at(x, y) == 255))
    };
    let full_row = |s: &FontStrike, ch: char, row: u32| {
        let g = s.glyph(ch);
        (0..g.width)
            .filter(|&x| g.coverage_at(x, row) == 255)
            .count() as u32
    };
    for s in [&NOTO_SANS_13, &NOTO_SANS_BOLD_13] {
        for ch in ['l', 'I', '|'] {
            assert!(full_column(s, ch), "{ch} at {} px", s.size_px());
        }
        // x-height and baseline bars of z, cap bars of E and T: mostly full rows.
        for (ch, from_bottom) in [('z', false), ('z', true), ('E', false), ('T', false)] {
            let g = s.glyph(ch);
            let row = if from_bottom { g.height - 1 } else { 0 };
            assert!(full_row(s, ch, row) * 2 >= g.width, "{ch} row {row}");
        }
        // Flat x-height tops sit on the x-height row.
        assert_eq!(s.glyph('x').top, s.glyph('z').top);
        assert_eq!(s.glyph('x').top, s.glyph('u').top);
        assert_eq!(s.glyph('H').top, s.glyph('E').top);
    }
    // Both stems of `n` are whole columns below the shoulder.
    let n = NOTO_SANS_13.glyph('n');
    let full_cols = (0..n.width)
        .filter(|&x| (2..n.height).all(|y| n.coverage_at(x, y) == 255))
        .count();
    assert_eq!(full_cols, 2, "both stems of n are whole columns");
}

#[test]
fn glyph_boxes_stay_near_the_line() {
    for s in all_strikes() {
        let m = s.line_metrics();
        for code in swept().filter(|&c| is_mapped(c)) {
            let g = s.glyph(char::from_u32(code).unwrap());
            if g.width == 0 {
                continue;
            }
            assert!(g.left >= s.min_left);
            // Stacked capital accents may rise above the ascent by a few pixels at most.
            assert!(
                -g.top <= (m.ascent + m.ascent / 4) as i32,
                "U+{code:04X} top"
            );
            assert!(
                g.top + g.height as i32 <= m.descent as i32 + 1,
                "U+{code:04X} bottom"
            );
        }
    }
}

#[test]
fn measurement_known_strings() {
    for s in all_strikes() {
        let h = s.line_metrics().line_height;
        assert_eq!(
            s.measure(""),
            TextExtent {
                width: 0,
                height: h
            }
        );
        assert_eq!(s.measure("\n\n").width, 0);
        let sum: u32 = SAMPLE.chars().map(|c| s.advance(c)).sum();
        assert_eq!(s.measure(SAMPLE).width, sum);
        assert_eq!(
            s.measure("Hello, world").width,
            s.measure("Hello,").width + s.measure(" world").width
        );
        // Proportional: "i" is narrower than "M"; controls advance like the replacement.
        assert!(s.advance('i') < s.advance('M'));
        assert_eq!(s.advance('\t'), replacement(s).advance);
    }
    // 13 px: 71 px before fitting; fitted stems and side bearings round per glyph, and the
    // fitted space is 4 px.
    let widths = all_strikes().map(|s| s.measure("Hello, world").width);
    assert_eq!(widths, [77, 148, 220, 81, 156, 233]);
    let widths = all_strikes().map(|s| s.measure(SAMPLE).width);
    assert_eq!(widths, [316, 595, 887, 323, 628, 927]);
}

/// The fitted 13 px space is 4 px in both weights (3.38 px unfitted, widened with the
/// fitted letters); unfitted sizes keep the font's space. A no-break space always
/// matches a space.
#[test]
fn space_advances() {
    let expected = [4, 7, 10, 4, 7, 10];
    for (s, want) in all_strikes().into_iter().zip(expected) {
        assert_eq!(s.advance(' '), want, "{} px", s.size_px());
        assert_eq!(s.advance('\u{A0}'), s.advance(' '), "{} px", s.size_px());
        assert_eq!(s.glyph('\u{A0}').width, 0);
    }
}

fn render(s: &FontStrike, w: u32, h: u32, origin: (i32, i32), clip: Option<Rect>) -> Vec<u8> {
    let layout = BufferLayout::packed(w, h, PixelFormat::Xrgb8888).unwrap();
    let mut bytes = vec![0u8; layout.byte_len()];
    let mut canvas = Canvas::new(&mut bytes, layout).unwrap();
    let mut canvas = match clip {
        Some(c) => canvas.with_clip(c),
        None => canvas.with_clip(Rect {
            x: 0,
            y: 0,
            width: w,
            height: h,
        }),
    };
    let extent = canvas.draw_text_strike(s, origin, SAMPLE, WHITE);
    assert_eq!(extent, s.measure(SAMPLE));
    bytes
}

/// Reference renders: one CRC per strike of `SAMPLE` on a fixed canvas.
#[test]
fn reference_render_golden_crc32() {
    // Regular 26 and 39 px are unfitted and unchanged since #469.
    const GOLDEN: [u32; 6] = [
        0xA15F_17BE,
        0x8B64_ED47,
        0x808C_921E,
        0x7CEF_D48F,
        0xA03A_F7E7,
        0x61BB_E98C,
    ];
    let mut got = [0u32; 6];
    for (i, s) in all_strikes().into_iter().enumerate() {
        let w = s.measure(SAMPLE).width + 8;
        let h = s.line_metrics().line_height + 8;
        let bytes = render(s, w, h, (4, 4), None);
        let layout = BufferLayout::packed(w, h, PixelFormat::Xrgb8888).unwrap();
        got[i] = visible_crc32(&bytes, layout).unwrap();
    }
    assert_eq!(got, GOLDEN, "{got:#010X?}");
}

#[test]
fn coverage_is_anti_aliased_and_premultiplied() {
    let layout = BufferLayout::packed(40, 20, PixelFormat::Argb8888Premultiplied).unwrap();
    let mut bytes = vec![0u8; layout.byte_len()];
    Canvas::new(&mut bytes, layout).unwrap().draw_text_strike(
        &NOTO_SANS_13,
        (2, 2),
        "Ow",
        Color::opaque(200, 100, 50),
    );
    let mut partial = 0;
    let mut full = 0;
    for px in bytes.chunks(4) {
        let a = px[3];
        assert!(px[0] <= a && px[1] <= a && px[2] <= a, "premultiplied");
        if a == 255 {
            full += 1;
        } else if a > 0 {
            partial += 1;
        }
    }
    assert!(full > 0 && partial > 0, "full {full} partial {partial}");
}

/// Clipping at each edge: inside the clip the pixels equal an unclipped render; outside
/// they are untouched.
#[test]
fn clipping_at_all_four_edges() {
    for s in all_strikes() {
        let w = s.measure(SAMPLE).width + 8;
        let h = s.line_metrics().line_height + 8;
        let full = render(s, w, h, (4, 4), None);
        let half_w = w / 2;
        let half_h = h / 2;
        let clips = [
            Rect {
                x: half_w as i32,
                y: 0,
                width: w - half_w,
                height: h,
            },
            Rect {
                x: 0,
                y: 0,
                width: half_w,
                height: h,
            },
            Rect {
                x: 0,
                y: half_h as i32,
                width: w,
                height: h - half_h,
            },
            Rect {
                x: 0,
                y: 0,
                width: w,
                height: half_h,
            },
        ];
        let layout = BufferLayout::packed(w, h, PixelFormat::Xrgb8888).unwrap();
        for clip in clips {
            let clipped = render(s, w, h, (4, 4), Some(clip));
            let mut inked = 0;
            for y in 0..h {
                for x in 0..w {
                    let off = (y * layout.stride_bytes() + x * 4) as usize;
                    let inside = (x as i32) >= clip.x
                        && x < clip.x as u32 + clip.width
                        && (y as i32) >= clip.y
                        && y < clip.y as u32 + clip.height;
                    if inside {
                        assert_eq!(clipped[off..off + 4], full[off..off + 4]);
                        inked += usize::from(clipped[off] != 0);
                    } else {
                        assert_eq!(clipped[off..off + 4], [0; 4], "{clip:?} ({x},{y})");
                    }
                }
            }
            assert!(inked > 0, "{clip:?} drew nothing");
        }
        // Text hanging off each edge of the buffer itself.
        for origin in [
            (-30, 4),
            (w as i32 - 30, 4),
            (4, -(h as i32) / 2),
            (4, h as i32 / 2),
        ] {
            let bytes = render(s, w, h, origin, None);
            assert!(bytes.iter().any(|&b| b != 0), "{origin:?}");
        }
    }
}

struct XorShift32(u32);

impl XorShift32 {
    fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }
}

/// Random strings, origins (including extremes) and clips never write outside the clip,
/// into stride padding, or past the layout.
#[test]
fn drawing_never_writes_outside_destination() {
    let (w, h, pad, tail) = (61u32, 37u32, 12u32, 64usize);
    let layout = BufferLayout::new(w, h, w * 4 + pad, PixelFormat::Xrgb8888).unwrap();
    let mut rng = XorShift32(0x469_469);
    let extremes = [
        i32::MIN,
        i32::MIN + 1,
        -1000,
        -40,
        0,
        30,
        1000,
        i32::MAX - 1,
        i32::MAX,
    ];
    for iter in 0..600 {
        let s = all_strikes()[iter % 6];
        let mut text = String::new();
        for _ in 0..rng.next() % 12 {
            let r = rng.next();
            let code = if r % 5 == 0 {
                0x2000 + r / 5 % 0xD0
            } else {
                r % 0x1A0
            };
            text.push(char::from_u32(code).unwrap_or('?'));
        }
        let pick = |r: u32| -> i32 {
            if r % 4 == 0 {
                extremes[(r / 4) as usize % extremes.len()]
            } else {
                (r % 140) as i32 - 60
            }
        };
        let origin = (pick(rng.next()), pick(rng.next()));
        let clip = Rect {
            x: (rng.next() % 80) as i32 - 10,
            y: (rng.next() % 60) as i32 - 10,
            width: rng.next() % 70,
            height: rng.next() % 50,
        };
        let mut bytes = vec![0xA5u8; layout.byte_len() + tail];
        Canvas::new(&mut bytes, layout)
            .unwrap()
            .with_clip(clip)
            .draw_text_strike(s, origin, &text, WHITE);
        for (i, &b) in bytes.iter().enumerate() {
            let in_layout = i < layout.byte_len();
            let (y, col) = (
                i / layout.stride_bytes() as usize,
                i % layout.stride_bytes() as usize,
            );
            let in_pixel = in_layout && col < (w * 4) as usize && y < h as usize;
            let x = (col / 4) as i64;
            let inside = in_pixel
                && x >= i64::from(clip.x)
                && x < i64::from(clip.x) + i64::from(clip.width)
                && y as i64 >= i64::from(clip.y)
                && (y as i64) < i64::from(clip.y) + i64::from(clip.height);
            if !inside {
                assert_eq!(
                    b, 0xA5,
                    "iter {iter} byte {i} text {text:?} origin {origin:?}"
                );
            }
        }
    }
}

/// A full 1280x800 screen of 13 px text (50 lines) must fit a 60 Hz frame in release
/// builds; debug builds get a 50x allowance. The measured time is printed.
#[test]
fn full_screen_of_text_within_frame_budget() {
    let (w, h) = (1280u32, 800u32);
    let layout = BufferLayout::packed(w, h, PixelFormat::Xrgb8888).unwrap();
    let mut bytes = vec![0u8; layout.byte_len()];
    let line =
        "The quick brown fox jumps over the lazy dog; Ĉeĥa Œuvre Łódź Ångström ÿ ß 0123456789. ";
    let text = line.repeat(4);
    let mut canvas = Canvas::new(&mut bytes, layout).unwrap();
    let lh = NOTO_SANS_13.line_metrics().line_height;
    let start = std::time::Instant::now();
    let mut glyphs = 0usize;
    for row in 0..h / lh {
        canvas.draw_text_strike(&NOTO_SANS_13, (0, (row * lh) as i32), &text, WHITE);
        glyphs += text.chars().count();
    }
    let elapsed = start.elapsed();
    let inked = bytes.chunks(4).filter(|p| p[0] != 0).count();
    println!(
        "full screen 1280x800, 13 px, {} lines: {:?} ({glyphs} chars submitted, {inked} px inked)",
        h / lh,
        elapsed
    );
    assert!(inked > 100_000, "screen mostly blank: {inked}");
    let budget_us = if cfg!(debug_assertions) {
        16_667 * 50
    } else {
        16_667
    };
    assert!(
        elapsed.as_micros() < budget_us,
        "{elapsed:?} over {budget_us} us"
    );
}
