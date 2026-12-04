//! Host tests for the Access view (#411): the model, its cells and painting, the clicks that
//! open and close it, its console lines, and one answer through the fake kernel.

use std::vec::Vec;

use clean_slate_capability::{NetDestination, NetTransport, ResourceClass};
use clean_slate_graphics::geometry::Point;
use clean_slate_native_abi::ledger::{
    AppRow, DestinationRow, FileRow, LedgerQuery, LedgerRequest, LedgerRow, LedgerStatus, PageEnd,
    ProgramRow, RefusalRow, Seen, LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE,
};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::resources::ProcessName;
use clean_slate_native_abi::spawn::app_with_program;
use clean_slate_raster::{pixel_at, Canvas};
use clean_slate_runtime::fake::FakeKernel;

use crate::access::{Access, AccessState, Line, Section, Subject};
use crate::render::{
    self, access_cell, access_cells, age_text, back_at, back_rect, file_text, row_at, row_rect,
    state_text, AccessColumn, ACCENT, BACKGROUND, WINDOW_SIZE,
};
use crate::report::{access_line, order_line};
use crate::sample::refresh_access;
use crate::session::buffer_layout;
use crate::table::{Column, Table};
use crate::tests::{click, commits, frame_done, running, surface};

type Frame = [u8; PORT_FRAME_BYTES];

const SHELL: u64 = 0x5400;
const NOW: u64 = 1_796_031_662_000_000_000;
const S: u64 = 1_000_000_000;

fn wall(ns: u64) -> Seen {
    Seen {
        boot: 1,
        ns,
        wall: true,
    }
}

fn subject() -> Subject {
    Subject {
        pid: 7,
        name: ProcessName::new(b"nsh"),
        app: SHELL,
    }
}

fn tcp(port: u16) -> u64 {
    NetDestination {
        transport: NetTransport::Tcp,
        addr: [10, 77, 0, 50],
        port,
    }
    .encode()
}

fn note(object: u64, name: &[u8], last: u64) -> FileRow {
    let mut bytes = [0u8; 28];
    bytes[..name.len()].copy_from_slice(name);
    FileRow {
        object,
        modes: 0b0110,
        count: 2,
        first: wall(last),
        last: wall(last),
        name: bytes,
        name_len: name.len() as u8,
        ..FileRow::default()
    }
}

fn fixture(last: u64) -> DestinationRow {
    DestinationRow {
        destination: tcp(4001),
        connections: 1,
        opens: 1,
        bytes_in: 120,
        bytes_out: 2048,
        first: wall(last),
        last: wall(last),
        ..DestinationRow::default()
    }
}

fn lookup(last: u64) -> DestinationRow {
    let mut name = [0u8; 24];
    name[..15].copy_from_slice(b"m7.fixture.test");
    DestinationRow {
        destination: NetDestination {
            transport: NetTransport::Resolve,
            addr: [10, 77, 0, 50],
            port: 0,
        }
        .encode(),
        connections: 1,
        first: wall(last),
        last: wall(last),
        name,
        name_len: 15,
        ..DestinationRow::default()
    }
}

fn refused(last: u64) -> RefusalRow {
    RefusalRow {
        class: ResourceClass::Network as u8,
        outcome_tag: 2,
        error_code: 7,
        target: tcp(0),
        count: 1,
        first: wall(last),
        last: wall(last),
        ..RefusalRow::default()
    }
}

/// The lane's ledger for the serial shell: one file, the fixture and its lookup, one refusal.
fn shown() -> Access {
    let mut access = Access::new(subject());
    access.begin(Some(NOW));
    access.push(LedgerRow::Destination(lookup(NOW - 30 * S)));
    access.push(LedgerRow::File(note(0x4d_0003, b"note.txt", NOW - 10 * S)));
    access.push(LedgerRow::Destination(fixture(NOW - 20 * S)));
    access.push(LedgerRow::Refusal(refused(NOW - 15 * S)));
    access.finish();
    access
}

fn what(line: Line<'_>) -> std::string::String {
    access_cells(line, Some(NOW))[0].as_str().into()
}

#[test]
fn the_view_lists_each_section_newest_first() {
    let access = shown();
    assert_eq!(access.state(), AccessState::Shown);
    let lines: Vec<std::string::String> = access.lines().map(what).collect();
    assert_eq!(
        lines,
        [
            "Files",
            "  note.txt",
            "Network",
            "  10.77.0.50:4001/tcp",
            "  m7.fixture.test",
            "Refused",
            "  10.77.0.50:0/tcp",
        ]
    );
    let mut empty = Access::new(subject());
    empty.begin(None);
    empty.finish();
    let lines: Vec<Line<'_>> = empty.lines().collect();
    assert_eq!(
        lines,
        [
            Line::Title(Section::Files),
            Line::Empty,
            Line::Title(Section::Network),
            Line::Empty,
            Line::Title(Section::Refused),
            Line::Empty,
        ]
    );
}

#[test]
fn a_list_keeps_what_fits_and_a_new_answer_replaces_the_old() {
    let mut access = Access::new(subject());
    access.begin(Some(NOW));
    for index in 0..20u64 {
        access.push(LedgerRow::Refusal(refused(NOW - index * S)));
    }
    access.end(
        Section::Refused,
        PageEnd {
            matching: 20,
            rolled: 3,
            ..PageEnd::default()
        },
    );
    access.finish();
    assert_eq!(access.refusals().len(), crate::access::MAX_REFUSALS);
    assert_eq!(access.totals(Section::Refused), (20, 3));
    assert!(render::access_footer_text(&access)
        .as_str()
        .contains("(+3 rolled off)"));
    access.begin(Some(NOW));
    access.finish();
    assert_eq!(access.counts(), (0, 0, 0));
    access.fail(AccessState::Unavailable);
    assert_eq!(access.state(), AccessState::Unavailable);
    // A spawned program has no manifest row: nothing to ask.
    let none = Access::new(Subject {
        app: 0,
        ..subject()
    });
    assert_eq!(none.state(), AccessState::NoApp);
}

#[test]
fn cells_say_what_kind_how_often_and_when() {
    let access = shown();
    let cells: Vec<[std::string::String; 5]> = access
        .lines()
        .map(|line| access_cells(line, Some(NOW)).map(|cell| cell.as_str().into()))
        .collect();
    assert_eq!(cells[1], ["  note.txt", "-wc--", "2x", "", "10s ago"]);
    assert_eq!(
        cells[3],
        [
            "  10.77.0.50:4001/tcp",
            "tcp",
            "1 conn",
            "120B/2.0K",
            "20s ago"
        ]
    );
    assert_eq!(
        cells[4],
        ["  m7.fixture.test", "lookup", "1x", "", "30s ago"]
    );
    assert_eq!(cells[6], ["  10.77.0.50:0/tcp", "net", "1x", "", "15s ago"]);

    assert_eq!(age_text(wall(NOW - 90 * S), Some(NOW)).as_str(), "1m ago");
    assert_eq!(age_text(wall(NOW - 7200 * S), Some(NOW)).as_str(), "2h ago");
    assert_eq!(
        age_text(wall(NOW - 3 * 86_400 * S), Some(NOW)).as_str(),
        "3d ago"
    );
    assert_eq!(age_text(wall(NOW), None).as_str(), "boot 1");
    let monotonic = Seen {
        boot: 3,
        ns: 5,
        wall: false,
    };
    assert_eq!(age_text(monotonic, Some(NOW)).as_str(), "boot 3");

    let documents = FileRow {
        name_flags: LEDGER_FLAG_DOCUMENTS,
        ..note(1, b"plan.txt", NOW)
    };
    assert_eq!(file_text(&documents).as_str(), "Documents/plan.txt");
    let gone = FileRow {
        name_flags: LEDGER_FLAG_GONE,
        name_len: 0,
        ..note(0x4d_0009, b"", NOW)
    };
    assert_eq!(file_text(&gone).as_str(), "0x4d0009 (gone)");
    // #573: a gone file the ledger learned the name of shows that name and its folder.
    let replaced = FileRow {
        name_flags: LEDGER_FLAG_GONE | LEDGER_FLAG_DOCUMENTS,
        ..note(0x4d_0009, b"Untitled", NOW)
    };
    assert_eq!(file_text(&replaced).as_str(), "Documents/Untitled (gone)");
    let file_refusal = RefusalRow {
        class: ResourceClass::PersistentObject as u8,
        target: 0x4d_0009,
        mode: 3,
        ..refused(NOW)
    };
    let cells = access_cells(Line::Refusal(&file_refusal), Some(NOW));
    assert_eq!(cells[0].as_str(), "  file 0x4d0009");
    assert_eq!(cells[1].as_str(), "---d-");
}

#[test]
fn the_columns_fill_the_table_width_and_lines_fall_on_rows() {
    let last = access_cell(3, AccessColumn::Last);
    assert_eq!(
        (last.x as u32 + last.width) as i32,
        WINDOW_SIZE.width as i32 - render::PADDING as i32
    );
    let what = access_cell(3, AccessColumn::What);
    assert_eq!((what.y, what.height), (row_rect(3).y, row_rect(3).height));
    assert_eq!(what.x, render::PADDING as i32);
}

#[test]
fn rows_and_the_back_button_are_found_by_point() {
    let row = row_rect(4);
    assert_eq!(row_at(Point { x: 20, y: row.y }), Some(4));
    assert_eq!(
        row_at(Point {
            x: 20,
            y: row.y - 1
        }),
        Some(3)
    );
    assert_eq!(
        row_at(Point {
            x: 20,
            y: render::heading_rect().y
        }),
        None
    );
    assert_eq!(
        row_at(Point {
            x: 20,
            y: render::footer_rect().y + 2
        }),
        None
    );
    let back = back_rect();
    assert!(back_at(Point {
        x: back.x + 2,
        y: back.y + 4
    }));
    assert!(!back_at(Point {
        x: back.x + back.width as i32,
        y: back.y + 4
    }));
    assert!(!back_at(Point {
        x: back.x + 2,
        y: row_rect(0).y + 2
    }));
}

/// Paints `access` into a window-sized buffer.
fn painted(access: Option<&Access>) -> Vec<u8> {
    let layout = buffer_layout().unwrap();
    let mut pixels = std::vec![0u8; layout.byte_len() as usize];
    let mut canvas = Canvas::new(&mut pixels, layout).unwrap();
    render::paint(&mut canvas, &Table::new(), access);
    pixels
}

#[test]
fn the_view_paints_titles_in_the_accent_and_replaces_the_table() {
    let access = shown();
    let pixels = painted(Some(&access));
    let layout = buffer_layout().unwrap();
    // The Files title's first glyph has accent pixels; the table's paint has none there.
    let title = access_cell(0, AccessColumn::What);
    let accent = |pixels: &[u8]| {
        (title.x..title.x + 40).any(|x| {
            (title.y..title.y + title.height as i32).any(|y| {
                pixel_at(pixels, layout, x as u32, y as u32).unwrap()[..3] == ACCENT.0[..3]
            })
        })
    };
    assert!(accent(&pixels));
    assert!(!accent(&painted(None)));
    let corner = pixel_at(&pixels, layout, 1, WINDOW_SIZE.height - 2).unwrap();
    assert_eq!(corner[..3], BACKGROUND.0[..3]);
    // With no rows to show, a sentence says why.
    for state in [
        AccessState::Loading,
        AccessState::NothingRecorded,
        AccessState::NoApp,
        AccessState::NotPermitted,
        AccessState::Unavailable,
    ] {
        assert!(state_text(state).is_some(), "{state:?}");
        let mut failed = shown();
        failed.fail(state);
        let _ = painted(Some(&failed));
    }
    assert_eq!(state_text(AccessState::Shown), None);
}

#[test]
fn a_row_click_opens_its_access_view_and_back_returns_to_the_table() {
    let (mut session, mut host) = running();
    session.handle(&frame_done(surface()), &mut host);
    host.take();
    // Busiest first: pid 3, then pid 4, then pid 1.
    click(
        &mut session,
        &mut host,
        Point {
            x: 30,
            y: row_rect(1).y + 4,
        },
    );
    let access = session.access().expect("the Access view");
    assert_eq!(access.subject().pid, 4);
    assert_eq!(access.subject().name.as_str(), "compositor");
    assert_eq!(
        access.state(),
        AccessState::NoApp,
        "the test rows have no app"
    );
    let notes = session.take_notes();
    assert!(notes.opened && !notes.sorted && !notes.closed);
    assert_eq!(commits(&host.take()), [true]);
    // Heading and row clicks do nothing in the view.
    let (x, _) = render::column_span(Column::Pid);
    click(
        &mut session,
        &mut host,
        Point {
            x: x + 2,
            y: render::heading_rect().y + 4,
        },
    );
    assert_eq!(session.table().sort().column, Column::Cpu);
    assert!(session.access().is_some());
    // The back button closes it.
    let back = back_rect();
    click(
        &mut session,
        &mut host,
        Point {
            x: back.x + 4,
            y: back.y + 4,
        },
    );
    assert!(session.access().is_none());
    assert!(session.take_notes().closed);
    // A row past the last process opens nothing.
    click(
        &mut session,
        &mut host,
        Point {
            x: 30,
            y: row_rect(10).y + 4,
        },
    );
    assert!(session.access().is_none());
}

#[test]
fn console_lines_name_the_order_and_the_answer() {
    let mut table = Table::new();
    table.update(
        0,
        [
            crate::tests::row(5, 0, "nsh"),
            crate::tests::row(1, 0, "init"),
        ],
        None,
        None,
        0,
    );
    table.click_heading(Column::Pid);
    assert_eq!(
        order_line(&table).as_str(),
        "[MON ] order by=pid pids=1,5\n"
    );
    table.click_heading(Column::Pid);
    assert_eq!(
        order_line(&table).as_str(),
        "[MON ] order by=pid- pids=5,1\n"
    );
    assert_eq!(
        access_line(&shown()).as_str(),
        "[MON ] access pid=7 app=0x5400 files=1 net=2 refused=1\n"
    );
    let mut refused = shown();
    refused.fail(AccessState::NotPermitted);
    assert_eq!(
        access_line(&refused).as_str(),
        "[MON ] access pid=7 app=0x5400 state=not-permitted\n"
    );
}

fn end(matching: u32) -> Frame {
    LedgerRow::End(PageEnd {
        status: LedgerStatus::Ok,
        next: 0,
        matching,
        rolled: 0,
    })
    .encode()
}

#[test]
fn the_ledger_is_asked_for_the_three_lists_of_the_rows_app() {
    let mut sys = FakeKernel::new();
    let files = [LedgerRow::File(note(3, b"note.txt", NOW)).encode(), end(1)];
    let destinations = [
        LedgerRow::Destination(lookup(NOW - S)).encode(),
        LedgerRow::Destination(fixture(NOW)).encode(),
        end(2),
    ];
    let refusals = [LedgerRow::Refusal(refused(NOW)).encode(), end(1)];
    // #478: then the apps listing, for the programs the row's processes spawned.
    let hostile = app_with_program(SHELL, 2);
    let apps = [
        LedgerRow::App(AppRow {
            app: SHELL,
            ..AppRow::default()
        })
        .encode(),
        LedgerRow::Program(ProgramRow::new(hostile, b"hostile")).encode(),
        LedgerRow::App(AppRow {
            app: hostile,
            refusals: 3,
            ..AppRow::default()
        })
        .encode(),
        LedgerRow::App(AppRow {
            app: app_with_program(0x5304, 1),
            ..AppRow::default()
        })
        .encode(),
        end(3),
    ];
    let pastes = [end(0)];
    sys.server_answer_frames(&[&files, &destinations, &refusals, &pastes, &apps]);
    let mut access = Access::new(subject());
    refresh_access(&mut sys, &mut access);
    assert_eq!(access.state(), AccessState::Shown);
    assert_eq!(access.counts(), (1, 2, 1));
    // No pastes: no section for them.
    assert!(access.pastes().is_empty());
    assert!(access
        .lines()
        .all(|line| line != Line::Title(Section::Pastes)));
    assert_eq!(access.totals(Section::Network), (2, 0));
    assert_eq!(access.destinations()[0].destination, tcp(4001));
    let [(program, name)] = access.programs() else {
        panic!("{:?}", access.programs())
    };
    assert_eq!((program.app, program.refusals), (hostile, 3));
    assert_eq!(name.name(), b"hostile");
    let lines: Vec<Line<'_>> = access.lines().collect();
    assert_eq!(lines[lines.len() - 2], Line::ProgramsTitle);
    let cells = access_cells(lines[lines.len() - 1], Some(NOW));
    assert_eq!(cells[0].as_str(), "  nsh > hostile");
    assert_eq!(cells[2].as_str(), "3x rf");
    let asked: Vec<(LedgerQuery, u64)> = sys
        .server_answered()
        .iter()
        .map(|frame| {
            let request = LedgerRequest::decode(frame).expect("request");
            (request.query, request.app)
        })
        .collect();
    assert_eq!(
        asked,
        [
            (LedgerQuery::Files, SHELL),
            (LedgerQuery::Destinations, SHELL),
            (LedgerQuery::Refusals, SHELL),
            (LedgerQuery::Pastes, SHELL),
            (LedgerQuery::Apps, 0),
        ]
    );
}

/// #507: the pastes the row's app received show as their own section, with their sizes.
#[test]
fn pastes_the_app_received_are_shown_when_there_are_any() {
    use clean_slate_native_abi::ledger::PasteRow;
    let mut sys = FakeKernel::new();
    let none = [end(0)];
    let row = PasteRow {
        source: 0x5305,
        count: 3,
        bytes: 2048,
        first: wall(NOW - S),
        last: wall(NOW),
        closed: false,
    };
    let pastes = [LedgerRow::Paste(row).encode(), end(1)];
    sys.server_answer_frames(&[&none, &none, &none, &pastes, &none]);
    let mut access = Access::new(subject());
    refresh_access(&mut sys, &mut access);
    assert_eq!(access.state(), AccessState::Shown);
    assert_eq!(access.pastes(), &[row]);
    let lines: Vec<Line<'_>> = access.lines().collect();
    assert_eq!(lines[6], Line::Title(Section::Pastes));
    assert_eq!(lines[7], Line::Paste(&row));
    assert_eq!(lines.len(), 8);
    let cells = access_cells(lines[7], Some(NOW));
    assert_eq!(cells[0].as_str(), "  from app 0x5305");
    assert_eq!(cells[1].as_str(), "paste");
    assert_eq!(cells[2].as_str(), "3x");
    assert_eq!(cells[3].as_str(), "2.0K");
    // #478: a paste from a spawned program names its row and program number.
    let from_program = PasteRow {
        source: app_with_program(SHELL, 2),
        ..row
    };
    let cells = access_cells(Line::Paste(&from_program), Some(NOW));
    assert_eq!(cells[0].as_str(), "  from app 0x5400:2");
    // #525: one it made under a name the program table no longer gives the number says so.
    let closed = PasteRow {
        closed: true,
        ..from_program
    };
    let cells = access_cells(Line::Paste(&closed), Some(NOW));
    assert_eq!(cells[0].as_str(), "  from app 0x5400:2 (closed)");
    assert!(render::access_footer_text(&access)
        .as_str()
        .starts_with("0 files  0 network  0 refused  1 pastes"));
    // The console line is unchanged.
    assert_eq!(
        access_line(&access).as_str(),
        "[MON ] access pid=7 app=0x5400 files=0 net=0 refused=0\n"
    );
}

#[test]
fn an_unanswered_ledger_says_why() {
    let mut sys = FakeKernel::without_client_capability();
    let mut access = Access::new(subject());
    refresh_access(&mut sys, &mut access);
    assert_eq!(access.state(), AccessState::NotPermitted);

    let mut sys = FakeKernel::new();
    let missing = LedgerRow::End(PageEnd {
        status: LedgerStatus::NoSuchApp,
        ..PageEnd::default()
    })
    .encode();
    sys.server_answer_frames(&[&[missing]]);
    let mut access = shown();
    refresh_access(&mut sys, &mut access);
    assert_eq!(access.state(), AccessState::NothingRecorded);
    assert_eq!(access.counts(), (0, 0, 0));

    // A process with no app is not asked about.
    let mut sys = FakeKernel::new();
    let mut access = Access::new(Subject {
        app: 0,
        ..subject()
    });
    refresh_access(&mut sys, &mut access);
    assert_eq!(access.state(), AccessState::NoApp);
    assert!(sys.server_answered().is_empty());
}

/// #525: a closed summary of a spawned program is its own line, labelled closed, beside the
/// live one; a closed summary the ledger has no name for is labelled closed too.
#[test]
fn a_closed_program_summary_is_its_own_line_labelled_closed() {
    let program = app_with_program(SHELL, 2);
    let mut access = Access::new(subject());
    access.begin(Some(NOW));
    let app = |closed, refusals| AppRow {
        app: program,
        refusals,
        closed,
        ..AppRow::default()
    };
    access.push_listed(LedgerRow::Program(ProgramRow {
        closed: true,
        ..ProgramRow::new(program, b"a")
    }));
    access.push_listed(LedgerRow::App(app(true, 1)));
    access.push_listed(LedgerRow::Program(ProgramRow::new(program, b"hostile")));
    access.push_listed(LedgerRow::App(app(false, 2)));
    access.push_listed(LedgerRow::App(app(true, 3)));
    let labels: Vec<std::string::String> = access
        .programs()
        .iter()
        .map(|(row, name)| {
            let mut label = std::string::String::new();
            clean_slate_runtime::ledger::write_program_label("nsh", name, &mut label).unwrap();
            assert_eq!(row.closed, name.closed);
            label
        })
        .collect();
    assert_eq!(
        labels,
        [
            "nsh > a (closed)",
            "nsh > hostile",
            "nsh > program 2 (closed)"
        ]
    );
}
