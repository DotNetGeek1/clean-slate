//! Typography: measured single-line text in the proportional Noto Sans strikes (#469, #471),
//! with truncation to a width behind an ellipsis, and the fixed-width Spleen face for code.
//!
//! A [`TextStyle`] with [`Face::Sans`] draws with the 13, 26 or 39 px strike (scale 1, 2 or 3)
//! and its bold twin for `strong`; every width is the sum of the glyph advances, so layout
//! measures instead of counting characters. The strikes sit on the same 16, 32 and 48 px lines
//! as the 8×16 cell with the same baseline, so heights and vertical placement match the fixed
//! face. [`Face::Mono`] keeps the 8×16 cell scaled by whole pixels (faux-bold for `strong`).
//!
//! Truncation ends in the real ellipsis `…` (U+2026) in the proportional face and `...` in the
//! fixed one (Spleen has no `…`).

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_raster::{Canvas, FontStrike, GlyphAtlas};

use crate::layout::offset;
use crate::paint::fill;
use crate::tokens::{Face, Rgba, TextStyle, Theme};

/// One strike slot, chosen by Cargo features (#515): the whole strike, else its ASCII
/// subset, else none. Only what a slot names is referenced, so only that is linked.
macro_rules! slot {
    ($name:ident: $whole:literal | $ascii:literal => $strike:ident | $subset:ident) => {
        #[cfg(feature = $whole)]
        const $name: Option<&FontStrike> = Some(&clean_slate_raster::$strike);
        #[cfg(all(not(feature = $whole), feature = $ascii))]
        const $name: Option<&FontStrike> = Some(&clean_slate_raster::$subset);
        #[cfg(not(any(feature = $whole, feature = $ascii)))]
        const $name: Option<&FontStrike> = None;
    };
}

slot!(R13: "font-13" | "font-13-ascii" => NOTO_SANS_13 | NOTO_SANS_13_ASCII);
slot!(R26: "font-26" | "font-26-ascii" => NOTO_SANS_26 | NOTO_SANS_26_ASCII);
slot!(R39: "font-39" | "font-39-ascii" => NOTO_SANS_39 | NOTO_SANS_39_ASCII);
slot!(B13: "font-13-bold" | "font-13-bold-ascii" => NOTO_SANS_BOLD_13 | NOTO_SANS_BOLD_13_ASCII);
slot!(B26: "font-26-bold" | "font-26-bold-ascii" => NOTO_SANS_BOLD_26 | NOTO_SANS_BOLD_26_ASCII);
slot!(B39: "font-39-bold" | "font-39-bold-ascii" => NOTO_SANS_BOLD_39 | NOTO_SANS_BOLD_39_ASCII);

/// The linked regular and bold strikes at scale 1, 2 and 3.
const REGULAR: [Option<&FontStrike>; 3] = [R13, R26, R39];
const BOLD: [Option<&FontStrike>; 3] = [B13, B26, B39];

/// The proportional strike `style` draws with, or `None` when it draws in the fixed-width
/// [`Theme::font`].
///
/// A [`Face::Sans`] style picks the 13, 26 or 39 px strike (scale 1, 2, 3; bold for `strong`)
/// that the image links (#515): the whole strike, or its printable-ASCII subset when the app
/// enabled only `font-<px>[-bold]-ascii`, where any other character draws as the replacement
/// glyph, as unmapped characters always do. A style whose strike is not linked at all is a
/// build mistake: it trips a debug assertion and, in a release image, draws exactly as
/// [`Face::Mono`] would at the same scale. That keeps the line height and every measurement
/// consistent with what is drawn, and the bitmap face makes the mistake plain to see instead
/// of substituting another size.
pub fn strike(style: TextStyle) -> Option<&'static FontStrike> {
    match style.face {
        Face::Mono => None,
        Face::Sans => {
            let index = (style.scale.clamp(1, 3) - 1) as usize;
            let linked = if style.strong { BOLD } else { REGULAR }[index];
            debug_assert!(
                linked.is_some(),
                "Noto Sans {} px{} is not linked: enable its clean-slate-ui font feature",
                13 * (index + 1),
                if style.strong { " bold" } else { "" },
            );
            linked
        }
    }
}

/// The ellipsis a truncated run in `style` ends with: `…` in a proportional strike (the ASCII
/// subsets keep it), `...` in the fixed-width face, which has no `…`.
pub fn ellipsis(style: TextStyle) -> &'static str {
    match strike(style) {
        Some(s) if s.has_glyph('\u{2026}') => "\u{2026}",
        _ => "...",
    }
}

/// Pen advance of `ch` in `style` (0 for `\n`, which text runs skip).
pub fn advance(theme: &Theme, style: TextStyle, ch: char) -> u32 {
    if ch == '\n' {
        return 0;
    }
    match strike(style) {
        Some(strike) => strike.advance(ch),
        None => mono_advance(theme, style),
    }
}

fn mono_advance(theme: &Theme, style: TextStyle) -> u32 {
    theme.font.cell().0.saturating_mul(style.scale)
}

/// Extra width of a whole run: the faux-bold offset of a strong run in the fixed-width face.
fn run_extra(style: TextStyle) -> u32 {
    u32::from(style.strong && strike(style).is_none())
}

/// Height of the line a glyph run fills (16, 32 or 48 px at scale 1, 2 and 3), no leading.
pub fn glyph_height(theme: &Theme, style: TextStyle) -> u32 {
    match strike(style) {
        Some(strike) => strike.line_metrics().line_height,
        None => theme.font.cell().1.saturating_mul(style.scale),
    }
}

/// Single-line extent of `text` in `style` (newlines are ignored, as in the raster path).
pub fn measure(theme: &Theme, style: TextStyle, text: &str) -> Size {
    let mut width = text
        .chars()
        .fold(0u32, |w, c| w.saturating_add(advance(theme, style, c)));
    if width > 0 {
        width = width.saturating_add(run_extra(style));
    }
    Size {
        width,
        height: glyph_height(theme, style),
    }
}

/// Line advance: the glyph line plus leading.
pub fn line_height(theme: &Theme, style: TextStyle) -> u32 {
    glyph_height(theme, style).saturating_add(style.leading)
}

/// Prefix of `text` that fits `max_width`, with whether an ellipsis must follow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fit<'s> {
    /// Visible prefix (a char-boundary slice of the input).
    pub visible: &'s str,
    /// True when the text was truncated and [`ellipsis`] is appended.
    pub ellipsis: bool,
    /// Rendered width including the ellipsis.
    pub width: u32,
}

/// Truncates `text` to `max_width` by measured advances, appending [`ellipsis`] when anything
/// is cut. When even the ellipsis does not fit, the prefix that fits is shown without it.
pub fn fit<'s>(theme: &Theme, style: TextStyle, text: &'s str, max_width: u32) -> Fit<'s> {
    let full = measure(theme, style, text);
    if full.width <= max_width {
        return Fit {
            visible: text,
            ellipsis: false,
            width: full.width,
        };
    }
    let extra = run_extra(style);
    let ellipsis_w = measure(theme, style, ellipsis(style)).width;
    let show = max_width >= ellipsis_w;
    let budget = if show {
        max_width - ellipsis_w
    } else {
        max_width.saturating_sub(extra)
    };
    let mut end = 0;
    let mut kept = 0u32;
    for (index, ch) in text.char_indices() {
        let next = kept.saturating_add(advance(theme, style, ch));
        if next > budget {
            break;
        }
        kept = next;
        end = index + ch.len_utf8();
    }
    let width = if show {
        // The ellipsis already carries the run's faux-bold pixel.
        kept + ellipsis_w
    } else if kept > 0 {
        kept + extra
    } else {
        0
    };
    Fit {
        visible: &text[..end],
        ellipsis: show,
        width,
    }
}

/// Draws `text` with its line top-left at `origin`; returns the drawn extent.
pub fn draw(
    canvas: &mut Canvas<'_>,
    theme: &Theme,
    origin: Point,
    text: &str,
    style: TextStyle,
    color: Rgba,
) -> Size {
    match strike(style) {
        Some(strike) => {
            canvas.draw_text_strike(strike, (origin.x, origin.y), text, color.premultiplied());
        }
        None => {
            draw_mono(canvas, theme.font, origin, text, style, color);
            if style.strong {
                let bold = Point {
                    x: offset(origin.x, 1),
                    y: origin.y,
                };
                draw_mono(canvas, theme.font, bold, text, style, color);
            }
        }
    }
    measure(theme, style, text)
}

/// Draws `text` truncated with an ellipsis to `max_width`; returns the drawn extent.
pub fn draw_fitted(
    canvas: &mut Canvas<'_>,
    theme: &Theme,
    origin: Point,
    text: &str,
    style: TextStyle,
    color: Rgba,
    max_width: u32,
) -> Size {
    let f = fit(theme, style, text, max_width);
    draw(canvas, theme, origin, f.visible, style, color);
    if f.ellipsis {
        // The pen position after the prefix: its advances, without a faux-bold pixel.
        let shown = f
            .visible
            .chars()
            .fold(0u32, |w, c| w.saturating_add(advance(theme, style, c)));
        let at = Point {
            x: offset(origin.x, shown),
            y: origin.y,
        };
        draw(canvas, theme, at, ellipsis(style), style, color);
    }
    Size {
        width: f.width,
        height: glyph_height(theme, style),
    }
}

fn draw_mono(
    canvas: &mut Canvas<'_>,
    font: &dyn GlyphAtlas,
    origin: Point,
    text: &str,
    style: TextStyle,
    color: Rgba,
) {
    if style.scale <= 1 {
        canvas.draw_text(font, (origin.x, origin.y), text, color.premultiplied());
        return;
    }
    let scale = style.scale;
    let (cell_w, _) = font.cell();
    let clip = canvas.clip();
    let clip_right = i64::from(clip.x) + i64::from(clip.width);
    let mut pen = i64::from(origin.x);
    for ch in text.chars() {
        if ch == '\n' {
            continue;
        }
        if pen > clip_right {
            break;
        }
        let glyph = if (ch as u32) < 0x20 {
            font.glyph('\u{FFFD}')
        } else {
            font.glyph(ch)
        };
        let row_bytes = glyph.width.div_ceil(8) as usize;
        for gy in 0..glyph.height {
            for gx in 0..glyph.width {
                let byte = glyph
                    .rows
                    .get(gy as usize * row_bytes + gx as usize / 8)
                    .copied()
                    .unwrap_or(0);
                if (byte >> (7 - gx % 8)) & 1 == 0 {
                    continue;
                }
                let x = pen + i64::from(gx * scale);
                let Ok(x) = i32::try_from(x) else {
                    continue;
                };
                fill(
                    canvas,
                    Rect {
                        x,
                        y: offset(origin.y, gy * scale),
                        width: scale,
                        height: scale,
                    },
                    color,
                );
            }
        }
        pen += i64::from(cell_w * scale);
    }
}

/// The feature-selected strikes (#515). Needs a whole 13 px strike, the 26 px ASCII subset and
/// no 39 px strike, so it runs as
/// `cargo test -p clean-slate-ui --no-default-features --features font-13,font-26-ascii --lib text::slots`.
#[cfg(all(
    test,
    feature = "font-13",
    feature = "font-26-ascii",
    not(any(feature = "font-26", feature = "font-39", feature = "font-39-ascii"))
))]
mod slots {
    use super::*;
    use crate::tokens::CLEAN_SLATE_DARK;
    use clean_slate_raster::{NOTO_SANS_13, NOTO_SANS_26, NOTO_SANS_26_ASCII};

    #[test]
    fn each_slot_holds_what_its_feature_names() {
        let t = &CLEAN_SLATE_DARK;
        assert!(core::ptr::eq(
            strike(t.type_scale.body).unwrap(),
            &NOTO_SANS_13
        ));
        let title = strike(t.type_scale.title).unwrap();
        assert!(core::ptr::eq(title, &NOTO_SANS_26_ASCII));
        // ASCII and the ellipsis measure as the whole strike; anything else is the replacement.
        let ascii = "System Playground 0123456789";
        assert_eq!(measure(t, t.type_scale.title, ascii), {
            let e = NOTO_SANS_26.measure(ascii);
            Size {
                width: e.width,
                height: e.height,
            }
        });
        assert_eq!(ellipsis(t.type_scale.title), "\u{2026}");
        assert_eq!(
            advance(t, t.type_scale.title, 'é'),
            NOTO_SANS_26.advance('\u{FFFD}')
        );
        assert_ne!(NOTO_SANS_26.advance('é'), NOTO_SANS_26.advance('\u{FFFD}'));
    }

    #[test]
    #[should_panic(expected = "Noto Sans 39 px is not linked")]
    fn an_unlinked_size_is_a_debug_assertion() {
        strike(CLEAN_SLATE_DARK.type_scale.display);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::{TextRole, CLEAN_SLATE_DARK};
    use clean_slate_raster::{NOTO_SANS_13, NOTO_SANS_26, NOTO_SANS_39, NOTO_SANS_BOLD_13};

    #[test]
    fn roles_pick_the_strike_on_the_line_of_their_scale() {
        let t = &CLEAN_SLATE_DARK;
        let s = |role| strike(t.type_scale.style(role)).map(|s| s.size_px());
        assert_eq!(s(TextRole::Body), Some(13));
        assert_eq!(s(TextRole::Label), Some(13));
        assert_eq!(s(TextRole::Caption), Some(13));
        assert_eq!(s(TextRole::Heading), Some(13));
        assert_eq!(s(TextRole::Title), Some(26));
        assert_eq!(s(TextRole::Display), Some(39));
        assert_eq!(s(TextRole::Code), None);
        let heading = strike(t.type_scale.heading).unwrap();
        assert!(core::ptr::eq(heading, &NOTO_SANS_BOLD_13));
        let h = |role| measure(t, t.type_scale.style(role), "Ab").height;
        assert_eq!(h(TextRole::Body), 16);
        assert_eq!(h(TextRole::Title), 32);
        assert_eq!(h(TextRole::Display), 48);
        assert_eq!(h(TextRole::Code), 16);
    }

    #[test]
    fn widths_are_measured_advances() {
        let t = &CLEAN_SLATE_DARK;
        let body = t.type_scale.body;
        let sum = |s: &FontStrike, text: &str| text.chars().map(|c| s.advance(c)).sum::<u32>();
        assert_eq!(measure(t, body, "Ab").width, sum(&NOTO_SANS_13, "Ab"));
        // Proportional: "i" is narrower than "M", so equal counts measure differently.
        assert!(measure(t, body, "iiii").width < measure(t, body, "MMMM").width);
        assert_eq!(
            measure(t, t.type_scale.title, "Ab").width,
            sum(&NOTO_SANS_26, "Ab")
        );
        assert_eq!(
            measure(t, t.type_scale.display, "Ab").width,
            sum(&NOTO_SANS_39, "Ab")
        );
        // Bold is its own strike, not the regular run plus a pixel.
        assert_eq!(
            measure(t, t.type_scale.heading, "Settings").width,
            sum(&NOTO_SANS_BOLD_13, "Settings")
        );
        // The fixed face keeps the 8x16 cell and its faux-bold pixel.
        let code = t.type_scale.code;
        assert_eq!(measure(t, code, "Ab").width, 16);
        let strong = TextStyle {
            strong: true,
            ..code
        };
        assert_eq!(measure(t, strong, "Ab").width, 17);
        assert_eq!(measure(t, body, "").width, 0);
        assert_eq!(measure(t, body, "a\nb").width, measure(t, body, "ab").width);
    }

    #[test]
    fn fit_truncates_by_measured_width_with_the_ellipsis_glyph() {
        let t = &CLEAN_SLATE_DARK;
        let body = t.type_scale.body;
        let w = |s: &str| measure(t, body, s).width;
        let ell = w("\u{2026}");
        assert_eq!(fit(t, body, "Settings", w("Settings")).visible, "Settings");
        let cut = fit(t, body, "Settings", w("Sett") + ell);
        assert_eq!(
            (cut.visible, cut.ellipsis, cut.width),
            ("Sett", true, w("Sett") + ell)
        );
        // One pixel short of "Sett" plus the ellipsis keeps "Set".
        let cut = fit(t, body, "Settings", w("Sett") + ell - 1);
        assert_eq!((cut.visible, cut.ellipsis), ("Set", true));
        // Accented letters measure by their own advances and cut on char boundaries.
        let wide = fit(t, body, "héllo wörld", w("hél") + ell);
        assert_eq!((wide.visible, wide.ellipsis), ("hél", true));
        // Narrower than the ellipsis: whatever fits, no ellipsis.
        let narrow = fit(t, body, "Settings", ell - 1);
        assert!(!narrow.ellipsis);
        assert!(narrow.width < ell);
        assert!("Settings".starts_with(narrow.visible));
        // Narrow glyphs fit more characters into the same width than wide ones.
        let room = w("MMMM") + ell;
        let thin = fit(t, body, "iiiiiiiiiiiiiiii", room);
        assert!(thin.visible.len() > 4);
        // The fixed face still counts cells and ends in three dots.
        let code = t.type_scale.code;
        let cut = fit(t, code, "Settings", 56);
        assert_eq!((cut.visible, cut.ellipsis, cut.width), ("Sett", true, 56));
    }

    #[test]
    fn draw_fitted_reports_the_fitted_width() {
        let t = &CLEAN_SLATE_DARK;
        let body = t.type_scale.body;
        let layout = clean_slate_graphics::BufferLayout::packed(
            120,
            16,
            clean_slate_graphics::PixelFormat::Xrgb8888,
        )
        .unwrap();
        let mut bytes = vec![0u8; layout.byte_len()];
        let mut canvas = Canvas::new(&mut bytes, layout).unwrap();
        let drawn = draw_fitted(
            &mut canvas,
            t,
            Point { x: 0, y: 0 },
            "A long file name that does not fit",
            body,
            t.palette.text_primary,
            100,
        );
        let f = fit(t, body, "A long file name that does not fit", 100);
        assert_eq!(drawn.width, f.width);
        assert!(drawn.width <= 100);
        // Ink reaches the ellipsis, right of the visible prefix.
        let prefix = measure(t, body, f.visible).width;
        let inked = (prefix..drawn.width).any(|x| {
            (0..16).any(|y| {
                clean_slate_raster::pixel_at(&bytes, layout, x, y)
                    .is_some_and(|p| p[..3] != [0, 0, 0])
            })
        });
        assert!(inked, "the ellipsis is drawn after the prefix");
    }
}
