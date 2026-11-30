//! Host tests for the proportional Noto Sans strikes (#469).

use clean_slate_graphics::pixel::PixelFormat;
use clean_slate_graphics::{BufferLayout, Rect};

use crate::font::{FontStrike, NOTO_SANS_13, NOTO_SANS_26, NOTO_SANS_39, NOTO_SANS_STRIKES};
use crate::pattern::visible_crc32;
use crate::text::TextExtent;
use crate::{Canvas, Color};

const WHITE: Color = Color::opaque(255, 255, 255);
const SAMPLE: &str = "Clean-Slate 0123 Ĉeĥa Œuvre Łódź Ångström ÿ ß";

fn is_mapped(code: u32) -> bool {
    (0x20..=0x7E).contains(&code) || (0xA0..=0x17F).contains(&code)
}

fn replacement(s: &FontStrike) -> crate::font::CoverageGlyph<'_> {
    s.glyph('\u{FFFD}')
}

#[test]
fn line_metrics_match_design_cells() {
    let expected = [(13, 12, 4, 16), (26, 24, 8, 32), (39, 36, 12, 48)];
    for (s, (px, ascent, descent, line)) in NOTO_SANS_STRIKES.iter().zip(expected) {
        assert_eq!(s.size_px(), px);
        let m = s.line_metrics();
        assert_eq!(
            (m.ascent, m.descent, m.line_height),
            (ascent, descent, line)
        );
        assert_eq!(m.ascent + m.descent, m.line_height);
    }
}

/// The data sizes `docs/GRAPHICS.md` reports.
#[test]
fn strike_data_sizes() {
    assert_eq!(core::mem::size_of::<crate::font::GlyphEntry>(), 12);
    let cov: [usize; 3] = [
        NOTO_SANS_13.coverage.len(),
        NOTO_SANS_26.coverage.len(),
        NOTO_SANS_39.coverage.len(),
    ];
    assert_eq!(cov, [12_489, 43_658, 92_971]);
    for s in NOTO_SANS_STRIKES {
        assert_eq!(s.glyphs.len(), 320);
    }
}

#[test]
fn every_codepoint_resolves_to_glyph_or_replacement() {
    for s in NOTO_SANS_STRIKES {
        let rep = replacement(s);
        assert!(rep.width > 0 && rep.height > 0 && rep.advance > 0);
        for code in 0..=0x17Fu32 {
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
        for ch in ['\u{180}', '€', '中', '\u{10FFFF}'] {
            assert!(!s.has_glyph(ch));
            assert_eq!(s.glyph(ch), rep);
        }
    }
}

#[test]
fn glyph_boxes_stay_near_the_line() {
    for s in NOTO_SANS_STRIKES {
        let m = s.line_metrics();
        for code in (0x20..=0x17Fu32).filter(|&c| is_mapped(c)) {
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
    for s in NOTO_SANS_STRIKES {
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
    let widths: [u32; 3] = [
        NOTO_SANS_13.measure("Hello, world").width,
        NOTO_SANS_26.measure("Hello, world").width,
        NOTO_SANS_39.measure("Hello, world").width,
    ];
    assert_eq!(widths, [71, 148, 220]);
    let widths: [u32; 3] = [
        NOTO_SANS_13.measure(SAMPLE).width,
        NOTO_SANS_26.measure(SAMPLE).width,
        NOTO_SANS_39.measure(SAMPLE).width,
    ];
    assert_eq!(widths, [288, 595, 887]);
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
    const GOLDEN: [u32; 3] = [0xA8F3_278D, 0x8B64_ED47, 0x808C_921E];
    let mut got = [0u32; 3];
    for (i, s) in NOTO_SANS_STRIKES.iter().enumerate() {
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
    for s in NOTO_SANS_STRIKES {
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
        let s = NOTO_SANS_STRIKES[iter % 3];
        let mut text = String::new();
        for _ in 0..rng.next() % 12 {
            let code = rng.next() % 0x1A0;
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
