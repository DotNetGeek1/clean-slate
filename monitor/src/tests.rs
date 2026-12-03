//! Host tests: the table's shares, sorting and changes; the layout; the session's frame-paced
//! refresh and heading clicks; and one refresh through the fake kernel.

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use clean_slate_graphics::geometry::{Fixed24_8, Point, Size};
use clean_slate_graphics::ids::{ClientBufferId, ObjectId, OutputId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{AxisValue120, KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::mode::{OutputInfo, REFERENCE_MODE};
use clean_slate_graphics::protocol::{Event, Features, ProtocolVersion, Request};
use clean_slate_graphics::window::{DecorationMode, WindowStates};
use clean_slate_graphics::Scale120;
use clean_slate_native_abi::net::NetAppStats;
use clean_slate_native_abi::resources::{Personality, ProcessName, ProcessRow, ProcessRunState};
use clean_slate_raster::pixel_at;
use clean_slate_runtime::fake::FakeKernel;

use crate::render::{
    self, bytes_text, column_span, cpu_text, footer_text, heading_at, heading_rect, row_rect,
    BACKGROUND, WINDOW_SIZE,
};
use crate::report::{gone_line, ready_line, top_line};
use crate::sample::refresh;
use crate::session::{buffer_layout, BufferSlot, ExitReason, Host, HostError, Outcome, Session};
use crate::table::{Column, Sort, Table, MAX_ROWS, TOP_REPORT_PERMILLE};

const MS: u64 = 1_000_000;

pub(crate) fn row(pid: u64, cpu_ns: u64, name: &str) -> ProcessRow {
    ProcessRow {
        pid,
        generation: 1,
        cpu_ns,
        private_pages: pid,
        shared_pages: 0,
        kernel_pages: 8,
        service_id: 0,
        personality: Personality::Native,
        state: ProcessRunState::Running,
        name: ProcessName::new(name.as_bytes()),
    }
}

fn pids(table: &Table) -> Vec<u64> {
    table.rows().map(|p| p.pid).collect()
}

/// Two snapshots 100 ms apart: pid 3 ran 50 ms, pid 4 ran 10 ms, pid 1 nothing.
fn sampled() -> Table {
    let mut table = Table::new();
    table.update(
        0,
        [
            row(1, 0, "init"),
            row(3, 0, "busy"),
            row(4, 0, "compositor"),
        ],
        None,
        None,
        0,
    );
    table.update(
        100 * MS,
        [
            row(1, 0, "init"),
            row(3, 50 * MS, "busy"),
            row(4, 10 * MS, "compositor"),
        ],
        None,
        None,
        0,
    );
    table
}

// ---- table ----------------------------------------------------------------------------------

#[test]
fn the_first_snapshot_has_no_shares_and_the_second_does() {
    let mut table = Table::new();
    let changes = table.update(0, [row(1, 500, "init"), row(3, 0, "busy")], None, None, 0);
    assert!(table.rows().all(|p| p.cpu_permille.is_none()));
    assert_eq!(changes.new_top, None);
    assert_eq!(changes.gone().count(), 0);
    let table = sampled();
    let shares: Vec<_> = table.rows().map(|p| (p.pid, p.cpu_permille)).collect();
    assert_eq!(shares, [(3, Some(500)), (4, Some(100)), (1, Some(0))]);
}

#[test]
fn memory_is_shown_in_kib() {
    let table = sampled();
    let busy = table.rows().find(|p| p.pid == 3).unwrap();
    assert_eq!(busy.private_kib, 12);
    assert_eq!(busy.shared_kib, 0);
}

#[test]
fn rows_sort_busiest_first_and_a_heading_click_changes_the_order() {
    let mut table = sampled();
    assert_eq!(table.sort(), Sort::DEFAULT);
    assert_eq!(pids(&table), [3, 4, 1]);
    table.click_heading(Column::Cpu);
    assert_eq!(
        table.sort(),
        Sort {
            column: Column::Cpu,
            descending: false
        }
    );
    assert_eq!(pids(&table), [1, 4, 3]);
    table.click_heading(Column::Name);
    assert!(!table.sort().descending, "names sort A to Z first");
    assert_eq!(pids(&table), [3, 4, 1], "busy, compositor, init");
    table.click_heading(Column::Pid);
    assert_eq!(pids(&table), [1, 3, 4]);
    table.click_heading(Column::Private);
    assert!(table.sort().descending, "numbers sort largest first");
    assert_eq!(pids(&table), [4, 3, 1]);
}

#[test]
fn the_sort_holds_across_updates() {
    let mut table = sampled();
    table.click_heading(Column::Pid);
    table.update(
        200 * MS,
        [
            row(4, 90 * MS, "compositor"),
            row(1, 0, "init"),
            row(3, 50 * MS, "busy"),
        ],
        None,
        None,
        0,
    );
    assert_eq!(pids(&table), [1, 3, 4]);
    assert_eq!(table.busiest().unwrap().pid, 4);
}

#[test]
fn ties_keep_pid_order() {
    let mut table = Table::new();
    table.update(
        0,
        [row(9, 0, "a"), row(2, 0, "b"), row(5, 0, "c")],
        None,
        None,
        0,
    );
    assert_eq!(pids(&table), [2, 5, 9], "no shares yet: all tie");
}

#[test]
fn a_busy_process_is_reported_once_as_the_top() {
    let mut table = Table::new();
    table.update(0, [row(1, 0, "init"), row(7, 0, "")], None, None, 0);
    let changes = table.update(
        100 * MS,
        [row(1, 0, "init"), row(7, 90 * MS, "")],
        None,
        None,
        0,
    );
    let top = changes.new_top.expect("pid 7 is the top");
    assert_eq!((top.pid, top.cpu_permille), (7, Some(900)));
    let again = table.update(
        200 * MS,
        [row(1, 0, "init"), row(7, 180 * MS, "")],
        None,
        None,
        0,
    );
    assert_eq!(again.new_top, None, "the same top is not reported again");
}

#[test]
fn an_idle_machine_reports_no_top() {
    let mut table = Table::new();
    table.update(0, [row(1, 0, "init"), row(2, 0, "shell")], None, None, 0);
    let low = u64::from(TOP_REPORT_PERMILLE - 1) * MS / 10;
    let changes = table.update(
        100 * MS,
        [row(1, low, "init"), row(2, 0, "shell")],
        None,
        None,
        0,
    );
    assert_eq!(changes.new_top, None);
    assert_eq!(table.busiest().unwrap().pid, 1);
}

#[test]
fn a_process_that_exits_leaves_the_list_and_is_reported_gone() {
    let mut table = Table::new();
    table.update(0, [row(1, 0, "init"), row(7, 0, "")], None, None, 0);
    table.update(
        100 * MS,
        [row(1, 0, "init"), row(7, 90 * MS, "")],
        None,
        None,
        0,
    );
    let mut exiting = row(7, 95 * MS, "");
    exiting.state = ProcessRunState::Exited;
    let changes = table.update(200 * MS, [row(1, 0, "init"), exiting], None, None, 0);
    let gone: Vec<_> = changes.gone().map(|p| p.pid).collect();
    assert_eq!(gone, [7], "an exited process waiting to be reaped is gone");
    assert_eq!(pids(&table), [1]);
    // A later process with the pid is a new process: it is the top again.
    let mut later = row(7, 0, "");
    later.generation = 2;
    table.update(300 * MS, [row(1, 0, "init"), later], None, None, 0);
    later.cpu_ns = 90 * MS;
    let changes = table.update(400 * MS, [row(1, 0, "init"), later], None, None, 0);
    assert_eq!(changes.new_top.map(|p| p.generation), Some(2));
}

#[test]
fn a_reused_pid_does_not_borrow_the_old_share() {
    let mut table = Table::new();
    table.update(0, [row(7, 500 * MS, "old")], None, None, 0);
    let mut new = row(7, 10 * MS, "new");
    new.generation = 2;
    let changes = table.update(100 * MS, [new], None, None, 0);
    assert_eq!(table.row(0).unwrap().cpu_permille, None);
    assert_eq!(
        changes.gone().map(|p| p.generation).collect::<Vec<_>>(),
        [1]
    );
}

#[test]
fn network_counters_join_by_app() {
    let mut shell = row(5, 0, "shell");
    shell.service_id = 0x5400;
    shell.personality = Personality::Linux;
    let mut monitor = row(9, 0, "monitor");
    monitor.service_id = 0x5304;
    let forked = row(11, 0, "");
    let mut stats = NetAppStats::new(0x5400);
    stats.bytes_received = 4096;
    stats.bytes_sent = 100;
    let mut table = Table::new();
    table.update(0, [shell, monitor, forked], Some(&[stats]), None, 0);
    assert!(table.net_available());
    let net = |table: &Table, pid| table.rows().find(|p| p.pid == pid).unwrap().net;
    assert_eq!(
        net(&table, 5).map(|n| (n.received, n.sent)),
        Some((4096, 100))
    );
    assert_eq!(net(&table, 9), None, "no row for the monitor's app yet");
    assert_eq!(net(&table, 11), None, "a forked process has no row id");
    table.update(MS, [shell, monitor, forked], None, None, 0);
    assert!(!table.net_available());
    assert_eq!(
        net(&table, 5),
        None,
        "without an answer the columns are blank"
    );
}

#[test]
fn the_machine_busy_share_comes_from_the_totals() {
    let mut table = Table::new();
    table.update(0, [row(1, 0, "init")], None, Some((10 * MS, 100 * MS)), 0);
    assert_eq!(table.busy_permille(), None);
    table.update(MS, [row(1, 0, "init")], None, Some((60 * MS, 200 * MS)), 2);
    assert_eq!(table.busy_permille(), Some(500));
    assert_eq!(table.hidden(), 2);
}

#[test]
fn the_table_holds_one_snapshot_of_rows() {
    let rows: Vec<_> = (1..=MAX_ROWS as u64 + 4)
        .map(|pid| row(pid, 0, "p"))
        .collect();
    let mut table = Table::new();
    table.update(0, rows, None, None, 0);
    assert_eq!(table.len(), MAX_ROWS);
}

// ---- layout and painting --------------------------------------------------------------------

#[test]
fn the_window_fits_the_reference_output_beside_the_rail() {
    let size = WINDOW_SIZE;
    assert!(size.width <= 640 && size.height <= 400, "{size:?}");
    assert_eq!(render::text_line_height(), render::CELL_HEIGHT);
    let last = row_rect(render::VISIBLE_ROWS - 1);
    assert!(last.y as u32 + last.height <= render::footer_rect().y as u32);
}

#[test]
fn a_point_on_the_headings_names_its_column() {
    let band = heading_rect();
    for column in Column::ALL {
        let (x, width) = column_span(column);
        let y = band.y + 4;
        assert_eq!(heading_at(Point { x, y }), Some(column));
        assert_eq!(
            heading_at(Point {
                x: x + width as i32 - 1,
                y
            }),
            Some(column)
        );
    }
    let (x, _) = column_span(Column::Cpu);
    assert_eq!(heading_at(Point { x, y: band.y - 1 }), None);
    assert_eq!(
        heading_at(Point {
            x,
            y: row_rect(0).y + 2
        }),
        None
    );
    assert_eq!(
        heading_at(Point {
            x: 1,
            y: band.y + 4
        }),
        None,
        "the padding"
    );
}

#[test]
fn numbers_are_short() {
    assert_eq!(cpu_text(Some(971)).as_str(), "97.1");
    assert_eq!(cpu_text(Some(1000)).as_str(), "100.0");
    assert_eq!(cpu_text(None).as_str(), "-");
    assert_eq!(bytes_text(512).as_str(), "512B");
    assert_eq!(bytes_text(12_595).as_str(), "12.2K");
    assert_eq!(bytes_text(300 << 20).as_str(), "300M");
    assert!(bytes_text(u64::MAX).as_str().len() <= 8);
    for column in Column::ALL {
        let (_, width) = column_span(column);
        let room = (width / render::CELL_WIDTH - 1) as usize;
        assert!(
            column.heading().len() < room,
            "{column:?} heading and its sort mark fit"
        );
    }
}

#[test]
fn the_footer_moves_with_each_snapshot() {
    let mut table = sampled();
    let before = footer_text(&table);
    assert!(before.as_str().starts_with("3 processes"), "{before:?}");
    assert!(before.as_str().contains("net off"));
    table.update(1_100 * MS, [row(1, 0, "init")], Some(&[]), None, 0);
    let after = footer_text(&table);
    assert_ne!(before.as_str(), after.as_str());
    assert!(after.as_str().contains("net on"));
}

#[test]
fn console_lines_say_what_the_lane_reads() {
    let mut table = Table::new();
    table.update(0, [row(7, 0, "")], None, None, 0);
    let changes = table.update(100 * MS, [row(7, 97 * MS, "")], None, None, 0);
    let top = changes.new_top.unwrap();
    assert_eq!(
        top_line(&top).as_str(),
        "[MON ] top pid=7 name=- cpu=97.0\n"
    );
    assert_eq!(gone_line(&top).as_str(), "[MON ] gone pid=7 name=-\n");
}

// ---- session --------------------------------------------------------------------------------

pub(crate) struct FakeHost {
    sent: Vec<Request>,
    buffers: [Vec<u8>; 2],
    fail: bool,
}

fn pixels() -> Vec<u8> {
    vec![0; buffer_layout().expect("layout").byte_len() as usize]
}

impl FakeHost {
    fn new() -> Self {
        Self {
            sent: Vec::new(),
            buffers: [pixels(), pixels()],
            fail: false,
        }
    }

    pub(crate) fn take(&mut self) -> Vec<Request> {
        core::mem::take(&mut self.sent)
    }
}

impl Host for FakeHost {
    fn send(&mut self, request: &Request, _transfer: Option<BufferSlot>) -> Result<(), HostError> {
        if self.fail {
            return Err(HostError::Gone);
        }
        self.sent.push(*request);
        Ok(())
    }

    fn pixels(&mut self, slot: BufferSlot) -> Option<&mut [u8]> {
        self.buffers
            .get_mut(usize::from(slot.0))
            .map(Vec::as_mut_slice)
    }
}

fn object(slot: u32) -> ObjectId {
    ObjectId::decode((1 << 8) | slot).expect("object id")
}

fn buffer(slot: u32) -> ClientBufferId {
    ClientBufferId(object(slot))
}

pub(crate) fn surface() -> SurfaceId {
    SurfaceId(object(5))
}

fn window() -> WindowId {
    WindowId(object(6))
}

fn welcome() -> Event {
    Event::Welcome {
        version: ProtocolVersion { major: 1, minor: 0 },
        features: Features(0),
        output: OutputInfo {
            id: OutputId::decode(1 << 8).expect("output id"),
            mode: REFERENCE_MODE,
            logical_size: Size {
                width: 1280,
                height: 800,
            },
        },
    }
}

fn configure(serial: u32) -> Event {
    Event::Configure {
        window: window(),
        serial: Serial(serial),
        size: WINDOW_SIZE,
        scale: Scale120::ONE,
        decoration: DecorationMode::Server,
        states: WindowStates::from_bits(WindowStates::ACTIVATED).expect("states"),
        bounds: WINDOW_SIZE,
    }
}

pub(crate) fn frame_done(surface: SurfaceId) -> Event {
    Event::FrameDone {
        surface,
        presented_ns: 0,
        output_seq: 1,
    }
}

pub(crate) fn running() -> (Box<Session>, FakeHost) {
    let mut session = Box::new(Session::new());
    *session.table_mut() = sampled();
    let mut host = FakeHost::new();
    assert_eq!(session.start(&mut host), Outcome::Continue);
    for event in [
        welcome(),
        Event::BufferRegistered { buffer: buffer(1) },
        Event::BufferRegistered { buffer: buffer(2) },
        Event::SurfaceCreated { surface: surface() },
        Event::WindowCreated { window: window() },
        configure(1),
    ] {
        assert_eq!(session.handle(&event, &mut host), Outcome::Continue);
    }
    assert!(session.is_running());
    (session, host)
}

pub(crate) fn commits(sent: &[Request]) -> Vec<bool> {
    sent.iter()
        .filter_map(|r| match *r {
            Request::Commit { request_frame, .. } => Some(request_frame),
            _ => None,
        })
        .collect()
}

fn fixed(v: i32) -> Fixed24_8 {
    Fixed24_8(v << 8)
}

pub(crate) fn click(session: &mut Session, host: &mut FakeHost, at: Point) {
    let enter = Event::PointerEnter {
        serial: Serial(2),
        surface: surface(),
        x: fixed(at.x),
        y: fixed(at.y),
    };
    let press = Event::PointerButton {
        serial: Serial(3),
        time_ns: 0,
        button: PointerButton::Left,
        state: KeyState::Pressed,
    };
    assert_eq!(session.handle(&enter, host), Outcome::Continue);
    assert_eq!(session.handle(&press, host), Outcome::Continue);
}

#[test]
fn the_session_maps_a_fixed_size_window_asking_for_a_frame() {
    let (session, mut host) = running();
    let sent = host.take();
    assert!(matches!(sent[0], Request::Hello { .. }));
    assert_eq!(commits(&sent), [true]);
    assert!(sent.iter().any(|r| matches!(
        r,
        Request::SetSizeLimits { min, max, .. } if *min == WINDOW_SIZE && *max == WINDOW_SIZE
    )));
    assert!(sent.iter().any(|r| matches!(r, Request::Show { .. })));
    assert_eq!(session.busy(), [true, false]);
    assert!(
        !session.may_refresh(),
        "no refresh until the window was shown"
    );
    let corner = pixel_at(&host.buffers[0], buffer_layout().unwrap(), 1, 1).unwrap();
    assert_eq!(corner[..3], BACKGROUND.0[..3]);
}

#[test]
fn refreshes_wait_for_the_last_frame() {
    let (mut session, mut host) = running();
    host.take();
    // Another surface's frame says nothing about this window.
    let other = SurfaceId(object(9));
    session.handle(&frame_done(other), &mut host);
    assert!(!session.may_refresh());
    session.handle(&frame_done(surface()), &mut host);
    assert!(session.may_refresh());
    assert_eq!(session.stats().frames, 1);

    // A refresh commits a released buffer with whole-window damage and a frame request.
    session
        .table_mut()
        .update(200 * MS, [row(1, 0, "init")], None, None, 0);
    assert_eq!(session.present(&mut host), Outcome::Continue);
    let sent = host.take();
    assert_eq!(commits(&sent), [true]);
    assert!(sent.iter().any(|r| matches!(
        r,
        Request::Attach { buffer: attached, .. } if *attached == Some(buffer(2))
    )));
    assert!(sent
        .iter()
        .any(|r| matches!(r, Request::Damage { count: 1, .. })));
    assert!(
        !session.may_refresh(),
        "minimised or covered, no frame comes back and no refresh follows"
    );
    // Nothing changed: nothing is committed.
    assert_eq!(session.present(&mut host), Outcome::Continue);
    assert!(host.take().is_empty());
}

#[test]
fn a_heading_click_sorts_and_repaints() {
    let (mut session, mut host) = running();
    host.take();
    let (x, _) = column_span(Column::Pid);
    click(
        &mut session,
        &mut host,
        Point {
            x: x + 2,
            y: heading_rect().y + 4,
        },
    );
    assert_eq!(session.table().sort().column, Column::Pid);
    assert_eq!(session.stats().sorts, 1);
    assert_eq!(commits(&host.take()), [true]);
    assert_eq!(
        session.take_notes(),
        crate::session::Notes {
            sorted: true,
            ..Default::default()
        }
    );
    // A click on a row sorts nothing: it opens that row's Access view (#411).
    click(
        &mut session,
        &mut host,
        Point {
            x: x + 2,
            y: row_rect(2).y + 4,
        },
    );
    assert_eq!(session.stats().sorts, 1);
    assert_eq!(session.access().map(|a| a.subject().pid), Some(4));
}

#[test]
fn with_both_buffers_busy_the_commit_waits_for_a_release() {
    let (mut session, mut host) = running();
    session.handle(&frame_done(surface()), &mut host);
    session
        .table_mut()
        .update(200 * MS, [row(1, 0, "init")], None, None, 0);
    session.present(&mut host);
    assert_eq!(session.busy(), [true, true]);
    host.take();
    session
        .table_mut()
        .update(300 * MS, [row(1, 0, "init")], None, None, 0);
    session.present(&mut host);
    assert!(commits(&host.take()).is_empty());
    assert_eq!(session.stats().deferred, 1);
    session.handle(&Event::BufferReleased { buffer: buffer(1) }, &mut host);
    assert_eq!(commits(&host.take()), [true]);
}

#[test]
fn closing_the_window_ends_the_session() {
    let (mut session, mut host) = running();
    host.take();
    let outcome = session.handle(&Event::CloseRequested { window: window() }, &mut host);
    assert_eq!(outcome, Outcome::Exit(ExitReason::Closed));
    let sent = host.take();
    assert!(matches!(sent[0], Request::DestroyWindow { .. }));
    assert!(matches!(sent[1], Request::DestroySurface { .. }));
    assert_eq!(
        sent.iter()
            .filter(|r| matches!(r, Request::UnregisterBuffer { .. }))
            .count(),
        2
    );
    assert!(!session.may_refresh());
}

#[test]
fn a_failed_send_ends_the_session() {
    let (mut session, mut host) = running();
    session.handle(&frame_done(surface()), &mut host);
    host.fail = true;
    session
        .table_mut()
        .update(200 * MS, [row(1, 0, "init")], None, None, 0);
    assert_eq!(
        session.present(&mut host),
        Outcome::Exit(ExitReason::HostFailed(HostError::Gone))
    );
}

// ---- one refresh through the runtime --------------------------------------------------------

fn monitor_kernel(observer: bool) -> FakeKernel {
    let mut shell = row(5, 0, "shell");
    shell.service_id = 0x5400;
    let mut monitor = row(9, 0, "monitor");
    monitor.service_id = 0x5304;
    let mut sys = FakeKernel::new();
    sys.resources(9, observer, &[row(1, 0, "init"), shell, monitor]);
    sys
}

#[test]
fn a_refresh_reads_the_snapshot_and_the_counters() {
    let mut sys = monitor_kernel(true);
    sys.net_grant(0x77);
    let mut stats = NetAppStats::new(0x5400);
    stats.bytes_received = 2048;
    sys.net_stats(&[stats], 0);
    let mut table = Table::new();
    sys.resources_at(MS);
    let sample = refresh(&mut sys, &mut table, 9).expect("refresh");
    assert_eq!(sample.rows, 3);
    assert!(sample.lists_self);
    assert!(sample.net);
    assert_eq!(
        ready_line(&sample).as_str(),
        "[MON ] ready rows=3 self=1 net=on\n"
    );
    let shell = table.rows().find(|p| p.pid == 5).unwrap();
    assert_eq!(shell.net.map(|n| n.received), Some(2048));
}

#[test]
fn without_the_network_counters_the_table_still_fills() {
    let mut sys = monitor_kernel(true);
    let mut table = Table::new();
    let sample = refresh(&mut sys, &mut table, 9).expect("refresh");
    assert!(!sample.net);
    assert_eq!(table.len(), 3);
    assert!(!table.net_available());
}

#[test]
fn without_the_observer_grant_the_snapshot_is_refused() {
    let mut sys = monitor_kernel(false);
    let mut table = Table::new();
    assert!(refresh(&mut sys, &mut table, 9).is_err());
    assert!(table.is_empty());
}

// ---- more rows than the window (#473) -------------------------------------------------------

fn full_table() -> Vec<ProcessRow> {
    (1..=MAX_ROWS as u64).map(|pid| row(pid, 0, "p")).collect()
}

fn key_down(usage: u16) -> Event {
    Event::Key {
        serial: Serial(9),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: Modifiers::from_bits(0).expect("modifiers"),
    }
}

#[test]
fn rows_past_the_window_are_counted_apart_from_rows_the_snapshot_dropped() {
    let small = footer_text(&sampled());
    assert!(!small.as_str().contains("more"), "{small:?}");
    let mut table = Table::new();
    table.update(0, full_table(), None, None, 0);
    let off = MAX_ROWS - render::VISIBLE_ROWS;
    let footer = footer_text(&table);
    assert!(
        footer
            .as_str()
            .starts_with(&format!("{MAX_ROWS} processes (+{off} more, scroll)")),
        "{footer:?}"
    );
    assert!(!footer.as_str().contains("not shown"));
    // Scrolled to the end, the rows above the window are the ones not on screen.
    let end = render::footer_text_from(&table, off);
    assert!(
        end.as_str().contains(&format!("(+{off} more, scroll)")),
        "{end:?}"
    );
    // Rows the snapshot dropped keep their own count.
    table.update(100 * MS, full_table(), None, None, 3);
    let both = footer_text(&table);
    assert!(
        both.as_str()
            .contains(&format!("(+{off} more, scroll) (+3 not shown)")),
        "{both:?}"
    );
}

#[test]
fn the_wheel_and_page_keys_reach_and_select_every_row() {
    let (mut session, mut host) = running();
    session
        .table_mut()
        .update(200 * MS, full_table(), None, None, 0);
    let last = session.table().row(MAX_ROWS - 1).expect("last row").pid;
    let max = MAX_ROWS - render::VISIBLE_ROWS;

    session.handle(&key_down(0x4E), &mut host); // Page Down
    assert_eq!(session.scroll(), max, "clamped to the last full window");
    session.handle(&key_down(0x52), &mut host); // Up
    assert_eq!(session.scroll(), max - 1);
    session.handle(&key_down(0x4B), &mut host); // Page Up
    assert_eq!(session.scroll(), 0);
    session.handle(&key_down(0x52), &mut host);
    assert_eq!(session.scroll(), 0, "never above the first row");

    // The wheel needs the pointer over the window: one notch is one row.
    let wheel = Event::PointerAxis {
        time_ns: 0,
        vertical: AxisValue120(120 * MAX_ROWS as i32),
        horizontal: AxisValue120(0),
    };
    session.handle(&wheel, &mut host);
    assert_eq!(session.scroll(), 0, "no pointer, no wheel");
    let bottom = row_rect(render::VISIBLE_ROWS - 1);
    let enter = Event::PointerEnter {
        serial: Serial(2),
        surface: surface(),
        x: fixed(bottom.x + 2),
        y: fixed(bottom.y + 4),
    };
    session.handle(&enter, &mut host);
    session.handle(&wheel, &mut host);
    assert_eq!(session.scroll(), max);

    // The bottom row of the window is now the table's last row, and a click selects it.
    click(
        &mut session,
        &mut host,
        Point {
            x: bottom.x + 2,
            y: bottom.y + 4,
        },
    );
    assert_eq!(session.access().map(|a| a.subject().pid), Some(last));
    // The Access view does not scroll.
    session.handle(&key_down(0x4B), &mut host);
    assert_eq!(session.scroll(), max);
}
