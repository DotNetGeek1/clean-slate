//! The window's layout and painting: a heading row, one row per process and a footer, in the
//! Spleen 8x16 font on the dark theme.
//!
//! Painting is a pure function of the [`Table`], so the window is repainted whole on each
//! refresh; it is small, and a refresh changes most rows' CPU column anyway.

use core::fmt::Write;

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_native_abi::resources::Personality;
use clean_slate_raster::{Canvas, Color as Rgb, GlyphAtlas, SPLEEN_8X16};
use clean_slate_ui::{Rgba, CLEAN_SLATE_DARK};

use crate::table::{Column, Process, Table, MAX_ROWS};
use crate::text::Text;

pub const CELL_WIDTH: u32 = 8;
pub const CELL_HEIGHT: u32 = 16;
/// Border between the content and the window edge.
pub const PADDING: u32 = 8;
/// One table row: a line of text and a pixel above and below it.
pub const ROW_HEIGHT: u32 = CELL_HEIGHT + 2;
/// The rule under the headings.
const RULE: u32 = 2;
/// Space above the footer.
const FOOTER_GAP: u32 = 6;

/// Each column's width in characters, a space for the gap included.
pub const fn column_chars(column: Column) -> u32 {
    match column {
        Column::Name => 15,
        Column::Pid => 6,
        Column::Kind => 7,
        Column::Cpu => 7,
        Column::Private => 10,
        Column::Shared => 9,
        Column::NetIn => 9,
        Column::NetOut => 9,
    }
}

const fn table_chars() -> u32 {
    let mut total = 0;
    let mut index = 0;
    while index < Column::ALL.len() {
        total += column_chars(Column::ALL[index]);
        index += 1;
    }
    total
}

/// The heading band's top.
const HEADING_Y: u32 = PADDING;
/// The first process row's top.
const ROWS_Y: u32 = HEADING_Y + ROW_HEIGHT + RULE;
const FOOTER_Y: u32 = ROWS_Y + MAX_ROWS as u32 * ROW_HEIGHT + FOOTER_GAP;

pub const WINDOW_SIZE: Size = Size {
    width: table_chars() * CELL_WIDTH + 2 * PADDING,
    height: FOOTER_Y + ROW_HEIGHT + PADDING,
};

const fn rgb(c: Rgba) -> Rgb {
    Rgb::opaque(c.r, c.g, c.b)
}

const PALETTE: clean_slate_ui::tokens::Palette = CLEAN_SLATE_DARK.palette;
pub const BACKGROUND: Rgb = rgb(PALETTE.surface_sunken);
pub const HEADING_BG: Rgb = rgb(PALETTE.surface_raised);
pub const STRIPE: Rgb = rgb(PALETTE.surface);
pub const TEXT: Rgb = rgb(PALETTE.text_primary);
pub const MUTED: Rgb = rgb(PALETTE.text_muted);
pub const ACCENT: Rgb = rgb(PALETTE.accent_cyan);
pub const RULE_COLOR: Rgb = rgb(PALETTE.border_subtle);

/// The left edge and width in pixels of `column`.
pub fn column_span(column: Column) -> (i32, u32) {
    let mut x = PADDING;
    for c in Column::ALL {
        if c == column {
            break;
        }
        x += column_chars(c) * CELL_WIDTH;
    }
    (x as i32, column_chars(column) * CELL_WIDTH)
}

/// The heading band.
pub const fn heading_rect() -> Rect {
    Rect {
        x: 0,
        y: HEADING_Y as i32,
        width: WINDOW_SIZE.width,
        height: ROW_HEIGHT,
    }
}

/// The band of process row `index`.
pub const fn row_rect(index: usize) -> Rect {
    Rect {
        x: 0,
        y: (ROWS_Y + index as u32 * ROW_HEIGHT) as i32,
        width: WINDOW_SIZE.width,
        height: ROW_HEIGHT,
    }
}

pub const fn footer_rect() -> Rect {
    Rect {
        x: 0,
        y: FOOTER_Y as i32,
        width: WINDOW_SIZE.width,
        height: ROW_HEIGHT,
    }
}

/// The column whose heading is under `point`, in surface coordinates.
pub fn heading_at(point: Point) -> Option<Column> {
    let band = heading_rect();
    if point.y < band.y || point.y >= band.y + band.height as i32 {
        return None;
    }
    Column::ALL.into_iter().find(|&column| {
        let (x, width) = column_span(column);
        point.x >= x && point.x < x + width as i32
    })
}

/// Whether text in `column` lines up on the right.
const fn right_aligned(column: Column) -> bool {
    !matches!(column, Column::Name | Column::Kind)
}

fn draw(canvas: &mut Canvas<'_>, column: Column, y: i32, text: &str, color: Rgb) {
    let (x, width) = column_span(column);
    let chars = (width / CELL_WIDTH).saturating_sub(1) as usize;
    let text = &text[..text.len().min(chars)];
    let x = if right_aligned(column) {
        x + ((chars - text.len()) as u32 * CELL_WIDTH) as i32
    } else {
        x
    };
    canvas.draw_text(&SPLEEN_8X16, (x, y + 1), text, color);
}

/// `permille` as a percentage with one decimal, `-` for none.
pub fn cpu_text(permille: Option<u32>) -> Text<8> {
    let mut out = Text::new();
    match permille {
        Some(p) => {
            let _ = write!(out, "{}.{}", p / 10, p % 10);
        }
        None => {
            let _ = out.write_str("-");
        }
    }
    out
}

/// A byte count in at most seven characters: `512B`, `12.3K`, `4.5M`, `1.2G`.
pub fn bytes_text(bytes: u64) -> Text<8> {
    let mut out = Text::new();
    const UNITS: [(u64, char); 3] = [(1 << 30, 'G'), (1 << 20, 'M'), (1 << 10, 'K')];
    match UNITS.iter().find(|(size, _)| bytes >= *size) {
        Some(&(size, unit)) => {
            let tenths = bytes.saturating_mul(10) / size;
            if tenths >= 1000 {
                let _ = write!(out, "{}{unit}", tenths / 10);
            } else {
                let _ = write!(out, "{}.{}{unit}", tenths / 10, tenths % 10);
            }
        }
        None => {
            let _ = write!(out, "{bytes}B");
        }
    }
    out
}

/// The name a row shows: the kernel's, or `-` for a forked Linux process it knows none for.
pub fn name_text(process: &Process) -> &str {
    if process.name.is_empty() {
        "-"
    } else {
        process.name.as_str()
    }
}

const fn kind_text(personality: Personality) -> &'static str {
    match personality {
        Personality::Native => "native",
        Personality::Linux => "linux",
    }
}

fn paint_headings(canvas: &mut Canvas<'_>, table: &Table) {
    canvas.fill_rect(heading_rect(), HEADING_BG);
    let sort = table.sort();
    let y = heading_rect().y;
    for column in Column::ALL {
        let mut label: Text<12> = Text::new();
        let _ = label.write_str(column.heading());
        let color = if sort.column == column {
            let _ = label.write_str(if sort.descending { "v" } else { "^" });
            ACCENT
        } else {
            MUTED
        };
        draw(canvas, column, y, label.as_str(), color);
    }
    canvas.fill_rect(
        Rect {
            x: PADDING as i32,
            y: (HEADING_Y + ROW_HEIGHT) as i32,
            width: WINDOW_SIZE.width - 2 * PADDING,
            height: RULE,
        },
        RULE_COLOR,
    );
}

fn paint_row(canvas: &mut Canvas<'_>, index: usize, process: &Process, net: bool) {
    let rect = row_rect(index);
    if index % 2 == 1 {
        canvas.fill_rect(rect, STRIPE);
    }
    let y = rect.y;
    draw(canvas, Column::Name, y, name_text(process), TEXT);
    let mut pid: Text<20> = Text::new();
    let _ = write!(pid, "{}", process.pid);
    draw(canvas, Column::Pid, y, pid.as_str(), TEXT);
    draw(
        canvas,
        Column::Kind,
        y,
        kind_text(process.personality),
        MUTED,
    );
    draw(
        canvas,
        Column::Cpu,
        y,
        cpu_text(process.cpu_permille).as_str(),
        TEXT,
    );
    let mut private: Text<20> = Text::new();
    let _ = write!(private, "{}", process.private_kib);
    draw(canvas, Column::Private, y, private.as_str(), TEXT);
    let mut shared: Text<20> = Text::new();
    let _ = write!(shared, "{}", process.shared_kib);
    draw(canvas, Column::Shared, y, shared.as_str(), TEXT);
    // Blank without the counters; `-` for a process whose app the service has no row for.
    if net {
        match process.net {
            Some(bytes) => {
                draw(
                    canvas,
                    Column::NetIn,
                    y,
                    bytes_text(bytes.received).as_str(),
                    TEXT,
                );
                draw(
                    canvas,
                    Column::NetOut,
                    y,
                    bytes_text(bytes.sent).as_str(),
                    TEXT,
                );
            }
            None => {
                draw(canvas, Column::NetIn, y, "-", MUTED);
                draw(canvas, Column::NetOut, y, "-", MUTED);
            }
        }
    }
}

/// The footer: how many processes, how busy the machine was, whether the network counters
/// came, and the snapshot's time, which moves on every refresh.
pub fn footer_text(table: &Table) -> Text<96> {
    let mut out = Text::new();
    let _ = write!(out, "{} processes", table.len());
    if table.hidden() > 0 {
        let _ = write!(out, " (+{} not shown)", table.hidden());
    }
    if let Some(busy) = table.busy_permille() {
        let _ = write!(out, "  busy {}%", cpu_text(Some(busy)).as_str());
    }
    let _ = out.write_str(if table.net_available() {
        "  net on"
    } else {
        "  net off"
    });
    if let Some(ns) = table.taken_ns() {
        let _ = write!(out, "  up {}s", ns / 1_000_000_000);
    }
    out
}

/// Paints the whole window.
pub fn paint(canvas: &mut Canvas<'_>, table: &Table) {
    canvas.fill_rect(
        Rect {
            x: 0,
            y: 0,
            width: WINDOW_SIZE.width,
            height: WINDOW_SIZE.height,
        },
        BACKGROUND,
    );
    paint_headings(canvas, table);
    for (index, process) in table.rows().enumerate() {
        paint_row(canvas, index, process, table.net_available());
    }
    let footer = footer_rect();
    canvas.draw_text(
        &SPLEEN_8X16,
        (PADDING as i32, footer.y + 1),
        footer_text(table).as_str(),
        MUTED,
    );
}

/// The cell size [`SPLEEN_8X16`] draws, which the layout here assumes.
pub fn font_cell() -> (u32, u32) {
    SPLEEN_8X16.cell()
}
