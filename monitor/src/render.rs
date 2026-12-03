//! The window's layout and painting: a heading row, one row per process and a footer, in the
//! `ui` body face (proportional Noto Sans 13 px on a 16 px line, #471) on the dark theme.
//!
//! Columns keep a fixed grid of [`CELL_WIDTH`]-pixel units, so the window's size and every
//! click target stay put; text inside a column is measured, truncated with an ellipsis to the
//! column less a one-unit gap, and right-aligned by its measured width where numbers go.
//!
//! Painting is a pure function of the [`Table`], so the window is repainted whole on each
//! refresh; it is small, and a refresh changes most rows' CPU column anyway.

use core::fmt::Write;

use clean_slate_graphics::{Point, Rect, Size};
use clean_slate_native_abi::resources::Personality;
use clean_slate_raster::{Canvas, Color as Rgb};
use clean_slate_ui::text;
use clean_slate_ui::tokens::TextStyle;
use clean_slate_ui::{Rgba, CLEAN_SLATE_DARK};

use crate::access::{Access, AccessState, Line};
use crate::table::{Column, Process, Table, MAX_ROWS};
use crate::text::Text;
use clean_slate_runtime::ledger::{
    is_net_refusal, mode_letters, write_app_id, write_destination_row, write_file_name,
    write_program_label, write_refusal_target,
};

/// The column grid's unit: column widths and the window are whole units.
pub const CELL_WIDTH: u32 = 8;
/// The text line: the body face's glyph line.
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
const FOOTER_Y: u32 = ROWS_Y + VISIBLE_ROWS as u32 * ROW_HEIGHT + FOOTER_GAP;

/// Process rows the window shows: the busiest ones, as the table sorts them. The table holds a
/// whole snapshot (`MAX_ROWS`, 24 since #473), but the window keeps its 16-row height so it
/// still fits a 640x480 output.
pub const VISIBLE_ROWS: usize = 16;

const _: () = assert!(VISIBLE_ROWS <= MAX_ROWS);

pub const WINDOW_SIZE: Size = Size {
    width: table_chars() * CELL_WIDTH + 2 * PADDING,
    height: FOOTER_Y + ROW_HEIGHT + PADDING,
};

const fn rgb(c: Rgba) -> Rgb {
    Rgb::opaque(c.r, c.g, c.b)
}

const PALETTE: clean_slate_ui::tokens::Palette = CLEAN_SLATE_DARK.palette;

/// Every line of the window is body text.
const STYLE: TextStyle = CLEAN_SLATE_DARK.type_scale.body;
pub const BACKGROUND: Rgb = rgb(PALETTE.surface_sunken);
pub const HEADING_BG: Rgb = rgb(PALETTE.surface_raised);
pub const STRIPE: Rgb = rgb(PALETTE.surface);
/// Section titles, the sorted heading and the back button.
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

/// Draws `label` with its line top at `y`, from `x`, in `color`.
fn draw_text(canvas: &mut Canvas<'_>, x: i32, y: i32, label: &str, color: Rgba) {
    let at = Point { x, y };
    text::draw(canvas, &CLEAN_SLATE_DARK, at, label, STYLE, color);
}

/// Draws `label` in the cell `x..x + width` of a row whose top is `y`: truncated to the cell
/// less a one-unit gap, and right-aligned by its measured width when `right` is set.
fn draw_cell(
    canvas: &mut Canvas<'_>,
    x: i32,
    width: u32,
    y: i32,
    label: &str,
    right: bool,
    color: Rgba,
) {
    let room = width.saturating_sub(CELL_WIDTH);
    let fit = text::fit(&CLEAN_SLATE_DARK, STYLE, label, room);
    let x = if right {
        x + (room - fit.width) as i32
    } else {
        x
    };
    text::draw_fitted(
        canvas,
        &CLEAN_SLATE_DARK,
        Point { x, y: y + 1 },
        label,
        STYLE,
        color,
        room,
    );
}

fn draw(canvas: &mut Canvas<'_>, column: Column, y: i32, label: &str, color: Rgba) {
    let (x, width) = column_span(column);
    draw_cell(canvas, x, width, y, label, right_aligned(column), color);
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
            PALETTE.accent_cyan
        } else {
            PALETTE.text_muted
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
    draw(
        canvas,
        Column::Name,
        y,
        name_text(process),
        PALETTE.text_primary,
    );
    let mut pid: Text<20> = Text::new();
    let _ = write!(pid, "{}", process.pid);
    draw(canvas, Column::Pid, y, pid.as_str(), PALETTE.text_primary);
    draw(
        canvas,
        Column::Kind,
        y,
        kind_text(process.personality),
        PALETTE.text_muted,
    );
    draw(
        canvas,
        Column::Cpu,
        y,
        cpu_text(process.cpu_permille).as_str(),
        PALETTE.text_primary,
    );
    let mut private: Text<20> = Text::new();
    let _ = write!(private, "{}", process.private_kib);
    draw(
        canvas,
        Column::Private,
        y,
        private.as_str(),
        PALETTE.text_primary,
    );
    let mut shared: Text<20> = Text::new();
    let _ = write!(shared, "{}", process.shared_kib);
    draw(
        canvas,
        Column::Shared,
        y,
        shared.as_str(),
        PALETTE.text_primary,
    );
    // Blank without the counters; `-` for a process whose app the service has no row for.
    if net {
        match process.net {
            Some(bytes) => {
                draw(
                    canvas,
                    Column::NetIn,
                    y,
                    bytes_text(bytes.received).as_str(),
                    PALETTE.text_primary,
                );
                draw(
                    canvas,
                    Column::NetOut,
                    y,
                    bytes_text(bytes.sent).as_str(),
                    PALETTE.text_primary,
                );
            }
            None => {
                draw(canvas, Column::NetIn, y, "-", PALETTE.text_muted);
                draw(canvas, Column::NetOut, y, "-", PALETTE.text_muted);
            }
        }
    }
}

/// The footer: how many processes, how busy the machine was, whether the network counters
/// came, and the snapshot's time, which moves on every refresh.
pub fn footer_text(table: &Table) -> Text<96> {
    footer_text_from(table, 0)
}

/// Rows the window shows from `first` on: at most [`VISIBLE_ROWS`].
pub fn shown_rows(table: &Table, first: usize) -> usize {
    table.len().saturating_sub(first).min(VISIBLE_ROWS)
}

/// [`footer_text`] with the table scrolled to row `first`: rows the window cannot show are
/// counted as `+N more` (#473), apart from rows the snapshot itself dropped (`not shown`).
pub fn footer_text_from(table: &Table, first: usize) -> Text<96> {
    let mut out = Text::new();
    let _ = write!(out, "{} processes", table.len());
    let off_window = table.len() - shown_rows(table, first);
    if off_window > 0 {
        let _ = write!(out, " (+{off_window} more, scroll)");
    }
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

/// Paints the whole window: the process table, or with `access` the Access view.
pub fn paint(canvas: &mut Canvas<'_>, table: &Table, access: Option<&Access>) {
    paint_from(canvas, table, access, 0);
}

/// [`paint`] with the table scrolled so row `first` is at the top (#473): the window shows
/// [`VISIBLE_ROWS`] of up to `MAX_ROWS` rows, and the wheel or the arrow and page keys move it.
pub fn paint_from(canvas: &mut Canvas<'_>, table: &Table, access: Option<&Access>, first: usize) {
    canvas.fill_rect(
        Rect {
            x: 0,
            y: 0,
            width: WINDOW_SIZE.width,
            height: WINDOW_SIZE.height,
        },
        BACKGROUND,
    );
    if let Some(access) = access {
        paint_access(canvas, access);
        return;
    }
    paint_headings(canvas, table);
    for (index, process) in table.rows().skip(first).take(VISIBLE_ROWS).enumerate() {
        paint_row(canvas, index, process, table.net_available());
    }
    let footer = footer_rect();
    draw_text(
        canvas,
        PADDING as i32,
        footer.y + 1,
        footer_text_from(table, first).as_str(),
        PALETTE.text_muted,
    );
}

/// Height of the text line the body face draws, which [`ROW_HEIGHT`] assumes.
pub fn text_line_height() -> u32 {
    text::glyph_height(&CLEAN_SLATE_DARK, STYLE)
}

/// The process row under `point`, in surface coordinates: its index in display order.
pub fn row_at(point: Point) -> Option<usize> {
    let top = row_rect(0).y;
    if point.y < top || point.x < 0 || point.x >= WINDOW_SIZE.width as i32 {
        return None;
    }
    let index = ((point.y - top) as u32 / ROW_HEIGHT) as usize;
    (index < VISIBLE_ROWS).then_some(index)
}

// ---- the Access view (#411) -----------------------------------------------------------------

/// The way back to the process table, at the heading band's left.
pub const BACK_LABEL: &str = "< Processes";

/// The back button: the heading band's left, as wide as its label and a gap.
pub const fn back_rect() -> Rect {
    Rect {
        x: PADDING as i32,
        y: HEADING_Y as i32,
        width: (BACK_LABEL.len() as u32 + 2) * CELL_WIDTH,
        height: ROW_HEIGHT,
    }
}

/// Whether `point` is on the back button.
pub fn back_at(point: Point) -> bool {
    let back = back_rect();
    point.x >= back.x
        && point.x < back.x + back.width as i32
        && point.y >= back.y
        && point.y < back.y + back.height as i32
}

/// A column of the Access view, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessColumn {
    /// The file, destination, name looked up, or what was refused.
    What,
    /// File modes (`rwcdn`), the transport, `lookup`, or what kind of refusal.
    Kind,
    Count,
    /// Bytes in and out of a destination.
    Bytes,
    /// When it was last seen.
    Last,
}

impl AccessColumn {
    pub const ALL: [Self; 5] = [Self::What, Self::Kind, Self::Count, Self::Bytes, Self::Last];

    /// Width in characters, a space for the gap included; together as wide as the table.
    pub const fn chars(self) -> u32 {
        match self {
            Self::What => 30,
            Self::Kind => 8,
            Self::Count => 10,
            Self::Bytes => 14,
            Self::Last => 10,
        }
    }

    const fn right_aligned(self) -> bool {
        matches!(self, Self::Count | Self::Bytes | Self::Last)
    }
}

const _: () = {
    let mut total = 0;
    let mut index = 0;
    while index < AccessColumn::ALL.len() {
        total += AccessColumn::ALL[index].chars();
        index += 1;
    }
    assert!(total == table_chars());
};

/// The cell of `column` on line `index` of the Access view.
pub fn access_cell(index: usize, column: AccessColumn) -> Rect {
    let mut x = PADDING;
    for c in AccessColumn::ALL {
        if c == column {
            break;
        }
        x += c.chars() * CELL_WIDTH;
    }
    let row = row_rect(index);
    Rect {
        x: x as i32,
        y: row.y,
        width: column.chars() * CELL_WIDTH,
        height: row.height,
    }
}

pub type Cell = Text<32>;

/// How long ago `seen` was: `5s ago`, `3m ago`, `2h ago`, `4d ago`; `boot 2` for a stamp
/// without a wall clock, or when the monitor has none now.
pub fn age_text(seen: clean_slate_native_abi::ledger::Seen, now_unix_ns: Option<u64>) -> Text<12> {
    let mut out = Text::new();
    match now_unix_ns.filter(|_| seen.wall) {
        Some(now) => {
            let seconds = now.saturating_sub(seen.ns) / 1_000_000_000;
            let _ = match seconds {
                0..=59 => write!(out, "{seconds}s ago"),
                60..=3599 => write!(out, "{}m ago", seconds / 60),
                3600..=86_399 => write!(out, "{}h ago", seconds / 3600),
                _ => write!(out, "{}d ago", seconds / 86_400),
            };
        }
        None => {
            let _ = write!(out, "boot {}", seen.boot);
        }
    }
    out
}

/// A file row's name: `note.txt`, `Documents/plan.txt`, or its id when the ledger has none.
pub fn file_text(row: &clean_slate_native_abi::ledger::FileRow) -> Cell {
    let mut out = Cell::new();
    let _ = write_file_name(row, &mut out);
    out
}

/// The texts of one line's cells, by [`AccessColumn::ALL`].
pub fn access_cells(line: Line<'_>, now_unix_ns: Option<u64>) -> [Cell; 5] {
    let mut cells = [Cell::new(); 5];
    let [what, kind, count, bytes, last] = &mut cells;
    match line {
        Line::Title(section) => {
            let _ = what.write_str(section.title());
        }
        Line::Empty => {
            let _ = what.write_str("  (none)");
        }
        Line::File(row) => {
            let _ = write!(what, "  {}", file_text(row).as_str());
            let letters = mode_letters(row.modes);
            let _ = kind.write_str(core::str::from_utf8(&letters).unwrap_or("-----"));
            let _ = write!(count, "{}x", row.count);
            let _ = last.write_str(age_text(row.last, now_unix_ns).as_str());
        }
        Line::Destination(row) => {
            let _ = what.write_str("  ");
            let _ = write_destination_row(row, what);
            if row.is_lookup() {
                let _ = kind.write_str("lookup");
                let _ = write!(count, "{}x", row.connections);
            } else {
                let transport =
                    match clean_slate_capability::NetDestination::decode(row.destination) {
                        Some(dest) => dest.transport.name(),
                        None => "?",
                    };
                let _ = kind.write_str(transport);
                let _ = write!(
                    count,
                    "{} {}",
                    row.connections,
                    if row.connections == 1 {
                        "conn"
                    } else {
                        "conns"
                    }
                );
                let _ = write!(
                    bytes,
                    "{}/{}",
                    bytes_text(row.bytes_in).as_str(),
                    bytes_text(row.bytes_out).as_str()
                );
            }
            let _ = last.write_str(age_text(row.last, now_unix_ns).as_str());
        }
        Line::Refusal(row) => {
            let _ = what.write_str("  ");
            let _ = write_refusal_target(row, what);
            if row.capability {
                let _ = kind.write_str("cap");
            } else if is_net_refusal(row) {
                let _ = kind.write_str("net");
            } else {
                let letters = mode_letters(1 << row.mode.min(7));
                let _ = kind.write_str(core::str::from_utf8(&letters).unwrap_or("-----"));
            }
            let _ = write!(count, "{}x", row.count);
            let _ = last.write_str(age_text(row.last, now_unix_ns).as_str());
        }
        Line::ProgramsTitle => {
            let _ = what.write_str(PROGRAMS_TITLE);
        }
        // `nsh > hostile`: the view's process name stands for the row; the counts are the
        // program's refusals, files and destinations.
        Line::Program(row_name, row, program) => {
            let _ = what.write_str("  ");
            let _ = write_program_label(row_name, program, what);
            let _ = kind.write_str("program");
            let _ = write!(count, "{}x rf", row.refusals);
            let _ = write!(bytes, "{}f {}n", row.files, row.destinations);
            let _ = last.write_str(age_text(row.last, now_unix_ns).as_str());
        }
        Line::Paste(row) => {
            if row.source == 0 {
                let _ = what.write_str("  from (no app)");
            } else {
                // `0x5305`, or `0x5400:2` for a spawned program (#478).
                let _ = what.write_str("  from app ");
                let _ = write_app_id(row.source, what);
                // #525: pastes made under a name the program table no longer gives it.
                if row.closed {
                    let _ = what.write_str(clean_slate_runtime::ledger::PROGRAM_CLOSED);
                }
            }
            let _ = kind.write_str("paste");
            let _ = write!(count, "{}x", row.count);
            let _ = bytes.write_str(bytes_text(row.bytes).as_str());
            let _ = last.write_str(age_text(row.last, now_unix_ns).as_str());
        }
    }
    cells
}

/// The heading over the programs a row's processes spawned (#478).
pub const PROGRAMS_TITLE: &str = "Spawned programs";

/// What the heading band says about the view's process: `nsh  pid 7  app 0x5400`.
pub fn subject_text(access: &Access) -> Text<64> {
    let subject = access.subject();
    let mut out = Text::new();
    let name = if subject.name.is_empty() {
        "-"
    } else {
        subject.name.as_str()
    };
    let _ = write!(out, "{name}  pid {}", subject.pid);
    if subject.app != 0 {
        let _ = write!(out, "  app {:#x}", subject.app);
    }
    out
}

/// The line the rows area shows instead of rows while there are none to show.
pub const fn state_text(state: AccessState) -> Option<&'static str> {
    match state {
        AccessState::Shown => None,
        AccessState::Loading => Some("Asking the ledger..."),
        AccessState::NothingRecorded => Some("Nothing recorded for this app."),
        AccessState::NoApp => Some("Not an app: a started program has no manifest row."),
        AccessState::NotPermitted => Some("The monitor may not read the ledger."),
        AccessState::Unavailable => Some("The ledger is not available."),
    }
}

/// The Access view's footer: each list's size and what rolled off.
pub fn access_footer_text(access: &Access) -> Text<96> {
    let mut out = Text::new();
    let (files, destinations, refusals) = access.counts();
    let _ = write!(
        out,
        "{files} files  {destinations} network  {refusals} refused"
    );
    let pastes = access.pastes().len();
    if pastes > 0 {
        let _ = write!(out, "  {pastes} pastes");
    }
    let rolled: u64 = crate::access::Section::ALL
        .iter()
        .map(|&section| access.totals(section).1)
        .sum();
    if rolled > 0 {
        let _ = write!(out, "  (+{rolled} rolled off)");
    }
    let lines = access.lines().count();
    if lines > VISIBLE_ROWS {
        let _ = write!(out, "  (+{} not shown)", lines - VISIBLE_ROWS);
    }
    out
}

fn paint_access(canvas: &mut Canvas<'_>, access: &Access) {
    canvas.fill_rect(heading_rect(), HEADING_BG);
    let y = heading_rect().y + 1;
    draw_text(canvas, PADDING as i32, y, BACK_LABEL, PALETTE.accent_cyan);
    let subject = subject_text(access);
    let subject_w = text::measure(&CLEAN_SLATE_DARK, STYLE, subject.as_str()).width;
    let x = WINDOW_SIZE.width as i32 - PADDING as i32 - subject_w as i32;
    draw_text(canvas, x, y, subject.as_str(), PALETTE.text_primary);
    canvas.fill_rect(
        Rect {
            x: PADDING as i32,
            y: (HEADING_Y + ROW_HEIGHT) as i32,
            width: WINDOW_SIZE.width - 2 * PADDING,
            height: RULE,
        },
        RULE_COLOR,
    );
    match state_text(access.state()) {
        Some(text) => {
            let row = row_rect(0);
            draw_text(canvas, PADDING as i32, row.y + 1, text, PALETTE.text_muted);
        }
        None => {
            for (index, line) in access.lines().take(VISIBLE_ROWS).enumerate() {
                paint_access_line(canvas, index, line, access.now_unix_ns());
            }
        }
    }
    let footer = footer_rect();
    draw_text(
        canvas,
        PADDING as i32,
        footer.y + 1,
        access_footer_text(access).as_str(),
        PALETTE.text_muted,
    );
}

fn paint_access_line(canvas: &mut Canvas<'_>, index: usize, line: Line<'_>, now: Option<u64>) {
    if index % 2 == 1 && !matches!(line, Line::Title(_) | Line::ProgramsTitle) {
        canvas.fill_rect(row_rect(index), STRIPE);
    }
    let (color, muted) = match line {
        Line::Title(_) | Line::ProgramsTitle => (PALETTE.accent_cyan, PALETTE.accent_cyan),
        Line::Empty => (PALETTE.text_muted, PALETTE.text_muted),
        _ => (PALETTE.text_primary, PALETTE.text_muted),
    };
    let cells = access_cells(line, now);
    for (column, cell) in AccessColumn::ALL.into_iter().zip(cells.iter()) {
        let rect = access_cell(index, column);
        let color = if column == AccessColumn::What {
            color
        } else {
            muted
        };
        draw_cell(
            canvas,
            rect.x,
            rect.width,
            rect.y,
            cell.as_str(),
            column.right_aligned(),
            color,
        );
    }
}
