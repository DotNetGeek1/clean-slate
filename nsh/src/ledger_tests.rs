//! #411: the `ledger` command, over the runtime's fake kernel.

use alloc::string::String;
use alloc::vec::Vec;

use clean_slate_capability::{NetDestination, NetTransport, ResourceClass};
use clean_slate_native_abi::launcher::{AppEntry, AppName, AppState, LauncherEvent};
use clean_slate_native_abi::ledger::PasteRow;
use clean_slate_native_abi::ledger::{
    AppRow, DestinationRow, FileRow, LedgerQuery, LedgerRequest, LedgerRow, LedgerStatus, PageEnd,
    RefusalRow, Seen, LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE,
};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::resources::{Personality, ProcessName, ProcessRow, ProcessRunState};
use clean_slate_runtime::fake::FakeKernel;

use crate::ledger::{
    file_name, format_apps, format_bytes, format_destination, format_refusal, format_repeats_lost,
    format_section, format_seen, parse_app_id, pick_app, Names, Section, LEDGER,
};
use crate::shell::{Shell, Status};

type Frame = [u8; PORT_FRAME_BYTES];

const PID: u64 = 7;
const SHELL: u64 = 0x5400;
const TERMINAL_SHELL: u64 = 0x5401;
/// 2026-11-30 09:41:02 UTC.
const WALL_NS: u64 = 1_796_031_662_000_000_000;

fn shell() -> Shell {
    let mut shell = Shell::new(PID);
    shell.state.commands.register(LEDGER);
    shell
}

fn run(sys: &mut FakeKernel, line: &str) -> (String, Status) {
    let mut shell = shell();
    let mut out = Vec::new();
    let status = shell.run_line(line, sys, &mut out);
    (String::from_utf8(out).unwrap(), status)
}

fn process(pid: u64, service: u32, name: &str) -> ProcessRow {
    ProcessRow {
        pid,
        generation: 1,
        cpu_ns: 0,
        private_pages: 1,
        shared_pages: 0,
        kernel_pages: 0,
        service_id: service,
        personality: Personality::Native,
        state: ProcessRunState::Running,
        name: ProcessName::new(name.as_bytes()),
    }
}

/// Both shells running, as on the default desktop, and this one the serial shell.
fn desktop() -> FakeKernel {
    let mut sys = FakeKernel::new();
    sys.resources(
        PID,
        true,
        &[
            process(1, 0, "init"),
            process(PID, SHELL as u32, "nsh"),
            process(9, TERMINAL_SHELL as u32, "nsh"),
            process(12, 0x5304, "monitor"),
        ],
    );
    sys
}

fn wall(ns: u64) -> Seen {
    Seen {
        boot: 1,
        ns,
        wall: true,
    }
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

fn status(status: LedgerStatus) -> Frame {
    LedgerRow::End(PageEnd {
        status,
        ..PageEnd::default()
    })
    .encode()
}

fn tcp(port: u16) -> u64 {
    NetDestination {
        transport: NetTransport::Tcp,
        addr: [10, 77, 0, 50],
        port,
    }
    .encode()
}

fn note() -> FileRow {
    let mut name = [0u8; 28];
    name[..8].copy_from_slice(b"note.txt");
    FileRow {
        object: 0x4d_0003,
        modes: 0b0110,
        count: 2,
        first: wall(WALL_NS),
        last: wall(WALL_NS),
        name,
        name_len: 8,
        ..FileRow::default()
    }
}

fn fixture() -> DestinationRow {
    DestinationRow {
        destination: tcp(4001),
        connections: 1,
        opens: 1,
        bytes_in: 120,
        bytes_out: 2048,
        first: wall(WALL_NS),
        last: wall(WALL_NS + 2_000_000_000),
        ..DestinationRow::default()
    }
}

fn lookup() -> DestinationRow {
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
        first: wall(WALL_NS),
        last: wall(WALL_NS + 1_000_000_000),
        name,
        name_len: 15,
        ..DestinationRow::default()
    }
}

fn refused() -> RefusalRow {
    RefusalRow {
        class: ResourceClass::Network as u8,
        outcome_tag: 2,
        error_code: 7,
        target: tcp(0),
        count: 1,
        first: wall(WALL_NS + 3_000_000_000),
        last: wall(WALL_NS + 3_000_000_000),
        ..RefusalRow::default()
    }
}

/// The three answers `ledger nsh` reads: files, then destinations, then refusals.
fn answers(sys: &mut FakeKernel) {
    let files = [LedgerRow::File(note()).encode(), end(1)];
    let destinations = [
        LedgerRow::Destination(lookup()).encode(),
        LedgerRow::Destination(fixture()).encode(),
        end(2),
    ];
    let refusals = [LedgerRow::Refusal(refused()).encode(), end(1)];
    // No pastes: the whole view leaves the section out.
    let pastes = [end(0)];
    sys.server_answer_frames(&[&files, &destinations, &refusals, &pastes]);
}

fn requests(sys: &FakeKernel) -> Vec<LedgerRequest> {
    sys.server_answered()
        .iter()
        .map(|frame| LedgerRequest::decode(frame).expect("a ledger request"))
        .collect()
}

#[test]
fn ledger_is_in_help() {
    let mut sys = FakeKernel::new();
    let (out, status) = run(&mut sys, "help ledger");
    assert_eq!(status, 0);
    assert!(
        out.starts_with("  ledger [APP [files|net|refused|pastes]]"),
        "{out}"
    );
}

#[test]
fn ledger_app_lists_files_destinations_and_refusals_newest_first() {
    let mut sys = desktop();
    answers(&mut sys);
    let (out, status) = run(&mut sys, "ledger nsh");
    assert_eq!(status, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "nsh (0x5400)");
    assert_eq!(lines[1], "files (1)");
    assert!(lines[2].starts_with("  note.txt "), "{out}");
    assert!(lines[2].contains(" write,create "), "{out}");
    assert!(lines[2].contains(" 2x  2026-11-30 09:41:02 UTC"), "{out}");
    assert_eq!(lines[3], "net (2)");
    // The connection was seen after the lookup.
    assert!(lines[4].starts_with("  10.77.0.50:4001/tcp "), "{out}");
    assert!(lines[4].contains(" 1 conn "), "{out}");
    assert!(lines[4].contains("in   120B out   2.0K"), "{out}");
    assert!(lines[5].starts_with("  m7.fixture.test "), "{out}");
    assert!(lines[5].contains("lookup    1x -> 10.77.0.50"), "{out}");
    assert_eq!(lines[6], "refused (1)");
    assert!(lines[7].starts_with("  10.77.0.50:0/tcp "), "{out}");
    assert!(lines[7].contains(" net "), "{out}");
    assert_eq!(lines.len(), 8, "{out}");
    // The serial shell's own row, not the terminal's, which runs the same image.
    let asked = requests(&sys);
    assert_eq!(
        asked
            .iter()
            .map(|request| (request.query, request.app, request.cursor))
            .collect::<Vec<_>>(),
        [
            (LedgerQuery::Files, SHELL, 0),
            (LedgerQuery::Destinations, SHELL, 0),
            (LedgerQuery::Refusals, SHELL, 0),
            (LedgerQuery::Pastes, SHELL, 0),
        ]
    );
}

/// #507: the pastes an app received, by the app they came from.
#[test]
fn ledger_app_shows_the_pastes_it_received() {
    let mut sys = desktop();
    let from_monitor = PasteRow {
        source: 0x5304,
        count: 2,
        bytes: 42,
        first: wall(WALL_NS),
        last: wall(WALL_NS + 1_000_000_000),
        closed: false,
    };
    let from_nowhere = PasteRow {
        source: 0,
        count: 1,
        bytes: 16_384,
        first: wall(WALL_NS),
        last: wall(WALL_NS),
        closed: false,
    };
    let pastes = [
        LedgerRow::Paste(from_nowhere).encode(),
        LedgerRow::Paste(from_monitor).encode(),
        end(2),
    ];
    let none = [end(0)];
    sys.server_answer_frames(&[&none, &none, &none, &pastes]);
    let (out, status) = run(&mut sys, "ledger nsh");
    assert_eq!(status, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[7], "pastes (2)", "{out}");
    assert!(
        lines[8].starts_with("  from monitor (0x5304) "),
        "newest first: {out}"
    );
    assert!(
        lines[8].contains("    2 pastes     42B  2026-11-30 09:41:03 UTC"),
        "{out}"
    );
    assert!(lines[9].starts_with("  from (no app) "), "{out}");
    assert!(lines[9].contains("    1 paste    16.0K"), "{out}");
    assert_eq!(lines.len(), 10, "{out}");

    // Asked for alone, an empty list still says so.
    let mut sys = desktop();
    sys.server_answer_frames(&[&none]);
    let (out, status) = run(&mut sys, "ledger nsh pastes");
    assert_eq!(status, 0, "{out}");
    assert_eq!(out, "nsh (0x5400)\npastes (0)\n  (none)\n");
    assert_eq!(requests(&sys)[0].query, LedgerQuery::Pastes);
}

/// #478: a paste from a spawned program names it as every other row does, `nsh > hostile`,
/// from the name the pastes answer carries right before it.
#[test]
fn a_paste_from_a_spawned_program_names_its_row_and_program() {
    use clean_slate_native_abi::ledger::ProgramRow;
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let mut sys = desktop();
    let row = PasteRow {
        source: hostile,
        count: 1,
        bytes: 5,
        first: wall(WALL_NS),
        last: wall(WALL_NS),
        closed: false,
    };
    let pastes = [
        LedgerRow::Program(ProgramRow::new(hostile, b"hostile")).encode(),
        LedgerRow::Paste(row).encode(),
        end(1),
    ];
    sys.server_answer_frames(&[&pastes]);
    let (out, status) = run(&mut sys, "ledger 0x5401 pastes");
    assert_eq!(status, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[1], "pastes (1)", "{out}");
    assert!(
        lines[2].starts_with("  from nsh > hostile (0x5400:2) "),
        "{out}"
    );
}

#[test]
fn a_section_word_narrows_the_listing() {
    let mut sys = desktop();
    let refusals = [LedgerRow::Refusal(refused()).encode(), end(1)];
    sys.server_answer_frames(&[&refusals]);
    let (out, status) = run(&mut sys, "ledger 0x5401 refused");
    assert_eq!(status, 0, "{out}");
    assert!(
        out.starts_with("nsh (0x5401)\nrefused (1)\n  10.77.0.50:0/tcp"),
        "{out}"
    );
    assert_eq!(out.lines().count(), 3);
    let asked = requests(&sys);
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (asked[0].query, asked[0].app),
        (LedgerQuery::Refusals, TERMINAL_SHELL)
    );

    let (out, status) = run(&mut sys, "ledger nsh everything");
    assert_eq!(status, 2);
    assert_eq!(
        out,
        "nsh: ledger: not files, net, refused or pastes: everything\n"
    );
    assert_eq!(run(&mut sys, "ledger a b c").1, 2);
}

#[test]
fn ledger_lists_the_apps_with_activity() {
    let mut sys = desktop();
    let apps = [
        LedgerRow::App(AppRow {
            app: 0x5304,
            first: wall(WALL_NS),
            last: wall(WALL_NS),
            ..AppRow::default()
        })
        .encode(),
        LedgerRow::App(AppRow {
            app: SHELL,
            first: wall(WALL_NS),
            last: wall(WALL_NS + 60_000_000_000),
            files: 1,
            destinations: 2,
            refusals: 1,
            ..AppRow::default()
        })
        .encode(),
        end(2),
    ];
    // #623: then the repeats lost, none here: no line for them.
    sys.server_answer_frames(&[&apps, &[end(0)]]);
    let (out, status) = run(&mut sys, "ledger");
    assert_eq!(status, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].starts_with("APP      NAME"), "{out}");
    assert_eq!(
        lines[1],
        "0x5400   nsh                  1     2       1  2026-11-30 09:42:02 UTC"
    );
    assert!(lines[2].starts_with("0x5304   monitor "), "{out}");
    assert_eq!(requests(&sys)[0].query, LedgerQuery::Apps);
    assert_eq!(requests(&sys)[1].query, LedgerQuery::RepeatsLost);
}

/// #623: repeats the storage service lost are shown under the listing, naming no app; an
/// audit service that does not know the query still has its apps listed, with no such line.
#[test]
fn ledger_shows_the_repeats_lost_under_the_listing() {
    let apps = || {
        [
            LedgerRow::App(AppRow {
                app: SHELL,
                last: wall(WALL_NS),
                files: 1,
                ..AppRow::default()
            })
            .encode(),
            end(1),
        ]
    };
    let mut sys = desktop();
    let lost = LedgerRow::End(PageEnd {
        rolled: 17,
        ..PageEnd::default()
    })
    .encode();
    sys.server_answer_frames(&[&apps(), &[lost]]);
    let (out, code) = run(&mut sys, "ledger");
    assert_eq!(code, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[2], "(+17 file accesses uncounted, app unknown)");

    let mut sys = desktop();
    sys.server_answer_frames(&[&apps(), &[status(LedgerStatus::BadRequest)]]);
    let (out, code) = run(&mut sys, "ledger");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.lines().count(), 2, "{out}");
}

/// #623: the repeats-lost line fits one console message (64 bytes) at the largest count;
/// there is none for no loss or an older audit service (`EINVAL`), and an answer that could
/// not be had says the count is unknown rather than nothing.
#[test]
fn the_repeats_lost_line_fits_a_console_message() {
    use clean_slate_native_abi::status::{STATUS_EINVAL, STATUS_EIO};
    use clean_slate_runtime::Error;
    assert_eq!(format_repeats_lost(Ok(0)), None);
    assert_eq!(format_repeats_lost(Err(Error::Failed(STATUS_EINVAL))), None);
    let longest = format_repeats_lost(Ok(u64::MAX)).unwrap();
    assert!(longest.len() <= 64, "{} bytes: {longest}", longest.len());
    assert_eq!(
        format_repeats_lost(Ok(1)).as_deref(),
        Some("(+1 file accesses uncounted, app unknown)\n")
    );
    let unknown = format_repeats_lost(Err(Error::Failed(STATUS_EIO))).unwrap();
    assert_eq!(unknown, "(file accesses uncounted: unknown)\n");
    assert!(unknown.len() <= 64);
}

/// #478: the audit service names a spawned program in the listing, and `ledger hostile` asks
/// for that program's app.
#[test]
fn ledger_names_a_spawned_program_under_its_row() {
    use clean_slate_native_abi::ledger::ProgramRow;
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let listing = || {
        [
            LedgerRow::App(AppRow {
                app: SHELL,
                last: wall(WALL_NS),
                files: 1,
                ..AppRow::default()
            })
            .encode(),
            LedgerRow::Program(ProgramRow::new(hostile, b"hostile")).encode(),
            LedgerRow::App(AppRow {
                app: hostile,
                last: wall(WALL_NS + 5_000_000_000),
                refusals: 3,
                ..AppRow::default()
            })
            .encode(),
            end(2),
        ]
    };
    let mut sys = desktop();
    let apps = listing();
    sys.server_answer_frames(&[&apps, &[end(0)]]);
    let (out, status) = run(&mut sys, "ledger");
    assert_eq!(status, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[1..],
        [
            "0x5400   nsh                  1     0       0  2026-11-30 09:41:02 UTC",
            "0x5400:2 nsh > hostile        0     0       3  2026-11-30 09:41:07 UTC",
        ],
        "{out}"
    );

    // By its id: the heading names it from the ledger's listing. (By its name the shell asks
    // the launcher first, which the fake kernel's one port cannot also serve; `pick_app` takes
    // the name in `a_spawned_program_is_listed_under_its_row`.)
    let mut sys = desktop();
    let apps = listing();
    let refusals = [LedgerRow::Refusal(refused()).encode(), end(1)];
    sys.server_answer_frames(&[&apps, &refusals]);
    let (out, status) = run(&mut sys, "ledger 0x5400:2 refused");
    assert_eq!(status, 0, "{out}");
    assert!(
        out.starts_with("nsh > hostile (0x5400:2)\nrefused (1)\n  10.77.0.50:0/tcp"),
        "{out}"
    );
    let asked: Vec<_> = sys
        .server_answered()
        .iter()
        .filter_map(LedgerRequest::decode)
        .map(|request| (request.query, request.app))
        .collect();
    assert_eq!(
        asked,
        [(LedgerQuery::Apps, 0), (LedgerQuery::Refusals, hostile)]
    );
}

#[test]
fn ledger_output_redirects_into_a_file() {
    let mut sys = desktop();
    sys.grant_directory(0x48, 0x004D_0000);
    answers(&mut sys);
    let mut shell = shell();
    shell.state.home = Some(clean_slate_runtime::storage::Folder::new(0x48, 0x004D_0000));
    let mut out = Vec::new();
    let status = shell.run_line("ledger nsh > ledger.txt", &mut sys, &mut out);
    assert_eq!((status, out.as_slice()), (0, &b""[..]));
    let mut out = Vec::new();
    assert_eq!(shell.run_line("cat ledger.txt", &mut sys, &mut out), 0);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.starts_with("nsh (0x5400)\nfiles (1)\n  note.txt "),
        "{text}"
    );
}

#[test]
fn without_the_grant_or_the_service_the_command_is_refused_cleanly() {
    let mut sys = FakeKernel::without_client_capability();
    let (out, status) = run(&mut sys, "ledger");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        "nsh: ledger: not permitted (this shell has no ledger grant)\n"
    );

    let mut sys = desktop();
    sys.server_answer_frames(&[&[status_frame(LedgerStatus::Unavailable)]]);
    let (out, status) = run(&mut sys, "ledger nsh net");
    assert_eq!(status, 1);
    assert_eq!(out, "nsh: ledger: the ledger is not loaded\n");

    let mut sys = desktop();
    sys.server_answer_frames(&[&[status_frame(LedgerStatus::NoSuchApp)]]);
    assert_eq!(
        run(&mut sys, "ledger monitor files"),
        ("monitor (0x5304): nothing recorded\n".into(), 0)
    );

    // A name nothing running has is looked for in the launcher's list too.
    let mut sys = desktop();
    let documents = AppEntry {
        service: 0x5305,
        state: AppState::Idle,
        generation: 0,
        pid: 0,
        name: AppName::new(b"documents").unwrap(),
    };
    sys.server_answer_frames(&[&[
        LauncherEvent::Entry(documents).encode(),
        LauncherEvent::ListEnd { count: 1 }.encode(),
    ]]);
    let (out, status) = run(&mut sys, "ledger 0");
    assert_eq!(status, 1, "{out}");
    assert!(out.starts_with("nsh: ledger: no app 0"), "{out}");
}

fn status_frame(value: LedgerStatus) -> Frame {
    status(value)
}

#[test]
fn app_words_are_ids_or_names() {
    assert_eq!(parse_app_id("0x5400"), Some(0x5400));
    assert_eq!(parse_app_id("21504"), Some(0x5400));
    assert_eq!(parse_app_id("0"), None);
    assert_eq!(parse_app_id("nsh"), None);
    assert_eq!(parse_app_id("0xzz"), None);

    let mut names = Names::new(None);
    names.add(SHELL, "nsh");
    names.add(TERMINAL_SHELL, "nsh");
    names.add(0x5304, "monitor");
    names.add(0x5304, "other");
    names.add(0, "init");
    assert_eq!(names.name_of(0x5304), Some("monitor"));
    assert_eq!(pick_app("monitor", &names), Ok(0x5304));
    assert_eq!(pick_app("0x9", &names), Ok(9));
    let err = pick_app("nsh", &names).unwrap_err();
    assert_eq!(err, "nsh names 0x5400 0x5401; give the id");
    assert!(pick_app("init", &names).is_err(), "app 0 is no app");
    names.own = Some(TERMINAL_SHELL);
    assert_eq!(pick_app("nsh", &names), Ok(TERMINAL_SHELL));
    assert_eq!(names.label(0x5304), "monitor (0x5304)");
    assert_eq!(names.label(0x77), "0x77");
}

#[test]
fn rows_read_as_plain_lines() {
    assert_eq!(format_seen(wall(WALL_NS)), "2026-11-30 09:41:02 UTC");
    assert_eq!(
        format_seen(Seen {
            boot: 2,
            ns: 12_000_000_000,
            wall: false
        }),
        "boot 2 +00:00:12"
    );
    assert_eq!(format_bytes(512), "512B");
    assert_eq!(format_bytes(1536), "1.5K");
    assert_eq!(format_bytes(3 << 20), "3.0M");

    assert_eq!(file_name(&note()), "note.txt");
    let documents = FileRow {
        name_flags: LEDGER_FLAG_DOCUMENTS,
        ..note()
    };
    assert_eq!(file_name(&documents), "Documents/note.txt");
    let gone = FileRow {
        name_flags: LEDGER_FLAG_GONE,
        name_len: 0,
        ..note()
    };
    assert_eq!(file_name(&gone), "0x4d0003 (gone)");
    // #573: a gone file the ledger learned the name of shows that name and its folder.
    let replaced = FileRow {
        name_flags: LEDGER_FLAG_GONE | LEDGER_FLAG_DOCUMENTS,
        ..note()
    };
    assert_eq!(file_name(&replaced), "Documents/note.txt (gone)");
    let deleted = FileRow {
        name_flags: LEDGER_FLAG_GONE,
        ..note()
    };
    assert_eq!(file_name(&deleted), "note.txt (gone)");
    assert!(crate::ledger::format_file(&replaced).starts_with("  Documents/note.txt (gone) "));

    let line = format_destination(&DestinationRow {
        connections: 3,
        ..fixture()
    });
    assert!(line.contains(" 3 conns "), "{line}");
    let file_refusal = format_refusal(&RefusalRow {
        class: ResourceClass::PersistentObject as u8,
        target: 0x4d_0009,
        mode: 1,
        ..refused()
    });
    assert!(
        file_refusal.starts_with("  file 0x4d0009 "),
        "{file_refusal}"
    );
    assert!(file_refusal.contains(" file write "), "{file_refusal}");
    // #478: a spawned program's capability refusal names what it asked for and why.
    let capability = format_refusal(&RefusalRow {
        class: ResourceClass::Console as u8,
        outcome_tag: 1,
        error_code: clean_slate_capability::CapabilityError::InvalidHandle.as_u8(),
        count: 256,
        capability: true,
        ..refused()
    });
    assert!(
        capability.starts_with("  console invalid-handle "),
        "{capability}"
    );
    assert!(capability.contains(" capability "), "{capability}");
    assert!(capability.contains("  256x  "), "{capability}");

    let empty = format_section(Section::Files, &[], &PageEnd::default());
    assert_eq!(empty, "files (0)\n  (none)\n");
    let rolled = format_section(
        Section::Files,
        &[LedgerRow::File(note())],
        &PageEnd {
            matching: 1,
            rolled: 4,
            ..PageEnd::default()
        },
    );
    assert!(rolled.ends_with("  (+4 older rolled off)\n"), "{rolled}");

    let mut names = Names::new(None);
    names.add(SHELL, "nsh");
    let listing = format_apps(
        &[AppRow {
            app: 0x77,
            last: wall(WALL_NS),
            ..AppRow::default()
        }],
        &names,
    );
    assert!(
        listing.lines().nth(1).unwrap().starts_with("0x77     -  "),
        "{listing}"
    );
}

/// #478: a spawned program is listed right under its row, named after it, and `ledger hostile`
/// or `ledger 0x5400:2` picks it.
#[test]
fn a_spawned_program_is_listed_under_its_row() {
    use clean_slate_native_abi::ledger::ProgramRow;
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let hello = app_with_program(0x5304, 1);
    let mut names = Names::new(None);
    names.add(SHELL, "nsh");
    names.add_program(ProgramRow::new(hostile, b"hostile"));
    let at = |ns| AppRow {
        last: wall(WALL_NS + ns),
        ..AppRow::default()
    };
    let rows = [
        AppRow {
            app: SHELL,
            files: 1,
            ..at(3)
        },
        AppRow { app: 0x77, ..at(5) },
        AppRow {
            app: hostile,
            refusals: 2,
            ..at(10)
        },
        AppRow {
            app: hello,
            ..at(1)
        },
    ];
    let listing = format_apps(&rows, &names);
    let lines: Vec<&str> = listing.lines().collect();
    assert_eq!(lines.len(), 5, "{listing}");
    assert!(lines[1].starts_with("0x77     -  "), "{listing}");
    assert!(lines[2].starts_with("0x5400   nsh "), "{listing}");
    assert!(
        lines[3].starts_with("0x5400:2 nsh > hostile        0     0       2  "),
        "{listing}"
    );
    // Its row has nothing in the ledger and no name here: the program stands alone.
    assert!(
        lines[4].starts_with("0x5304:1 0x5304 > program 1 "),
        "{listing}"
    );
    assert_eq!(pick_app("hostile", &names), Ok(hostile));
    assert_eq!(pick_app("0x5400:2", &names), Ok(hostile));
    assert_eq!(names.label(hostile), "nsh > hostile (0x5400:2)");
    assert_eq!(names.label(SHELL), "nsh (0x5400)");
}

/// #525: a closed summary is listed under its row with its own name, marked closed, beside the
/// live summary of the same app word, which keeps the live name; picking the program by name
/// or id gives the live one.
#[test]
fn a_closed_summary_is_listed_with_its_own_name_beside_the_live_one() {
    use clean_slate_native_abi::ledger::ProgramRow;
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let row = |refusals, closed, ns| AppRow {
        app: program,
        refusals,
        closed,
        last: wall(WALL_NS + ns),
        ..AppRow::default()
    };
    let (old, live) = (row(1, true, 1), row(2, false, 5));
    let listed = [
        LedgerRow::App(AppRow {
            app: SHELL,
            last: wall(WALL_NS + 9),
            ..AppRow::default()
        }),
        LedgerRow::Program(ProgramRow {
            closed: true,
            ..ProgramRow::new(program, b"a")
        }),
        LedgerRow::App(old),
        LedgerRow::Program(ProgramRow::new(program, b"hostile")),
        LedgerRow::App(live),
    ];
    let mut names = Names::new(None);
    names.add(SHELL, "nsh");
    crate::ledger::add_programs(&mut names, &listed);
    let listing = format_apps(&[listed_app(&listed[0]), old, live], &names);
    let lines: Vec<&str> = listing.lines().collect();
    assert_eq!(lines.len(), 4, "{listing}");
    assert!(lines[1].starts_with("0x5400   nsh "), "{listing}");
    assert!(
        lines[2].starts_with("0x5400:2 nsh > hostile        0     0       2  "),
        "{listing}"
    );
    assert!(
        lines[3].starts_with("0x5400:2 nsh > a (closed)     0     0       1  "),
        "{listing}"
    );
    assert_eq!(pick_app("hostile", &names), Ok(program));
    assert!(
        pick_app("a", &names).is_err(),
        "a closed name picks nothing"
    );
    assert_eq!(names.label(program), "nsh > hostile (0x5400:2)");
}

fn listed_app(row: &LedgerRow) -> AppRow {
    match row {
        LedgerRow::App(app) => *app,
        other => panic!("{other:?}"),
    }
}

/// #525 review M-1: a paste a program made under a name the program table no longer gives its
/// number is shown under that name, marked closed, apart from its pastes under the new name.
#[test]
fn a_paste_from_a_renamed_program_is_shown_under_its_old_name() {
    use clean_slate_native_abi::ledger::ProgramRow;
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let paste = |bytes, closed| PasteRow {
        source: program,
        count: 1,
        bytes,
        first: wall(WALL_NS),
        last: wall(WALL_NS + bytes),
        closed,
    };
    let rows = [
        LedgerRow::Program(ProgramRow {
            closed: true,
            ..ProgramRow::new(program, b"a")
        }),
        LedgerRow::Paste(paste(3, true)),
        LedgerRow::Program(ProgramRow::new(program, b"hostile")),
        LedgerRow::Paste(paste(5, false)),
    ];
    let mut names = Names::new(None);
    names.add(SHELL, "nsh");
    crate::ledger::add_programs(&mut names, &rows);
    let end = PageEnd {
        matching: 2,
        ..PageEnd::default()
    };
    let text = crate::ledger::format_pastes(&rows, &end, &names);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[1].contains("from nsh > hostile (0x5400:2)"), "{text}");
    assert!(
        lines[2].contains("from nsh > a (closed) (0x5400:2)"),
        "{text}"
    );
}

/// #624: the frames this shell sent, as clears.
fn clears(sys: &FakeKernel) -> Vec<clean_slate_native_abi::ledger::ClearNamesRequest> {
    sys.server_answered()
        .iter()
        .filter_map(clean_slate_native_abi::ledger::ClearNamesRequest::decode)
        .collect()
}

/// #624: `ledger --forget APP NAME` finds the gone files of APP shown by NAME (with or
/// without their folder) and clears each; a live file or one shown by its id is not asked
/// about; the count is said.
#[test]
fn forget_clears_the_gone_files_shown_by_a_name() {
    use clean_slate_native_abi::ledger::{ClearNamesRequest, ClearScope};
    let gone = |object| FileRow {
        object,
        name_flags: LEDGER_FLAG_GONE | LEDGER_FLAG_DOCUMENTS,
        ..note()
    };
    let live = FileRow {
        object: 0x4d_0010,
        name_flags: LEDGER_FLAG_DOCUMENTS,
        ..note()
    };
    let by_id = FileRow {
        object: 0x4d_0011,
        name_flags: LEDGER_FLAG_GONE,
        name_len: 0,
        ..note()
    };
    for typed in ["Documents/note.txt", "note.txt"] {
        let mut sys = desktop();
        sys.server_answer_frames(&[
            &[
                LedgerRow::File(gone(0x4d_0003)).encode(),
                LedgerRow::File(live).encode(),
                LedgerRow::File(by_id).encode(),
                LedgerRow::File(gone(0x4d_0004)).encode(),
                end(4),
            ],
            &[end(1)],
            &[end(1)],
        ]);
        let (out, status) = run(&mut sys, &alloc::format!("ledger --forget monitor {typed}"));
        assert_eq!(
            (out.as_str(), status),
            ("cleared 2 kept names of monitor (0x5304)\n", 0)
        );
        let file = |object| ClearNamesRequest {
            scope: ClearScope::File,
            app: 0x5304,
            object,
        };
        assert_eq!(clears(&sys), [file(0x4d_0003), file(0x4d_0004)]);
    }

    let mut sys = desktop();
    sys.server_answer_frames(&[&[LedgerRow::File(live).encode(), end(1)]]);
    let (out, status) = run(&mut sys, "ledger --forget monitor note.txt");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        "nsh: ledger: monitor (0x5304) has no gone file note.txt with a kept name\n"
    );
    assert!(clears(&sys).is_empty(), "nothing asked");
}

/// #624: one app's kept names, or every app's; a refusal and usage mistakes say so.
#[test]
fn forget_clears_an_apps_or_every_apps_kept_names() {
    use clean_slate_native_abi::ledger::{ClearNamesRequest, ClearScope};
    let mut sys = desktop();
    sys.server_answer_frames(&[&[end(3)]]);
    assert_eq!(
        run(&mut sys, "ledger --forget 0x5305"),
        ("cleared 3 kept names of 0x5305\n".into(), 0)
    );
    assert_eq!(
        clears(&sys),
        [ClearNamesRequest {
            scope: ClearScope::App,
            app: 0x5305,
            object: 0,
        }]
    );

    let mut sys = desktop();
    sys.server_answer_frames(&[&[end(1)]]);
    assert_eq!(
        run(&mut sys, "ledger --forget --all"),
        ("cleared 1 kept name\n".into(), 0)
    );
    assert_eq!(
        clears(&sys),
        [ClearNamesRequest {
            scope: ClearScope::All,
            app: 0,
            object: 0,
        }]
    );

    // A shell whose capability lacks the clear right is refused, and says so.
    let mut sys = desktop();
    sys.server_answer_frames(&[&[status_frame(LedgerStatus::Refused)]]);
    assert_eq!(
        run(&mut sys, "ledger --forget --all"),
        (
            "nsh: ledger: not permitted (this shell may not clear the ledger)\n".into(),
            1
        )
    );

    // A write that failed: not done, and asking again is the way on.
    let mut sys = desktop();
    sys.server_answer_frames(&[&[status_frame(LedgerStatus::Unavailable)]]);
    assert_eq!(
        run(&mut sys, "ledger --forget --all"),
        (
            "nsh: ledger: the ledger could not be written; try again\n".into(),
            1
        )
    );

    let mut sys = desktop();
    sys.server_answer_frames(&[&[status_frame(LedgerStatus::NoSuchApp)]]);
    assert_eq!(
        run(&mut sys, "ledger --forget monitor"),
        ("monitor (0x5304): nothing recorded\n".into(), 0)
    );

    for line in ["ledger --forget", "ledger --forget a b c"] {
        let mut sys = desktop();
        let (out, status) = run(&mut sys, line);
        assert_eq!(status, crate::shell::STATUS_USAGE, "{line}");
        assert_eq!(
            out,
            "nsh: ledger: usage: ledger --forget APP [NAME] | ledger --forget --all\n"
        );
        assert!(sys.server_answered().is_empty());
    }
}

/// #644: programs that hold a work set (the fake kernel's), as the shipped shell's do once it
/// has waited for one, so the `ledger` command can sleep on it.
struct HeldWorkSet(Option<clean_slate_runtime::port::WorkSet>);

impl crate::shell::Programs for HeldWorkSet {
    fn run(
        &mut self,
        _: &str,
        _: &[String],
        _: Option<&mut dyn crate::shell::Output>,
        _: &mut dyn crate::shell::Output,
    ) -> Option<Status> {
        None
    }

    fn work_set(&mut self) -> Option<clean_slate_runtime::port::WorkSet> {
        self.0
    }
}

fn apps_answer() -> [Frame; 2] {
    let app = LedgerRow::App(AppRow {
        app: SHELL,
        first: wall(WALL_NS),
        last: wall(WALL_NS),
        files: 1,
        ..AppRow::default()
    });
    [app.encode(), end(1)]
}

/// #644: two `ledger` commands back to back while the audit service is busy (it takes the
/// first command's close notice only after the shell has slept twice): the second waits for
/// the port and answers, it is not refused as "out of space". The sleep is on a bit no
/// program wait binds.
#[test]
fn a_second_query_waits_for_a_busy_audit_service_and_answers() {
    use crate::programs::IDLE_BIT;
    let mut sys = desktop();
    let set = clean_slate_runtime::port::WorkSet::create(&mut sys).expect("work set");
    let mut shell = Shell::with_programs(PID, HeldWorkSet(Some(set)));
    shell.state.commands.register(LEDGER);
    // #623: each `ledger` then asks for the repeats lost, none here.
    sys.server_answer_frames(&[&apps_answer(), &[end(0)], &apps_answer(), &[end(0)]]);
    let mut out = Vec::new();
    assert_eq!(shell.run_line("ledger", &mut sys, &mut out), 0);
    sys.server_takes_notices_after_waits(2);
    let mut second = Vec::new();
    let status = shell.run_line("ledger", &mut sys, &mut second);
    let second = String::from_utf8(second).unwrap();
    assert_eq!(status, 0, "{second}");
    assert_eq!(second, String::from_utf8(out).unwrap());
    assert_eq!(sys.work_set_waits().len(), 2);
    let idle = sys
        .calls()
        .iter()
        .filter(|(nr, args)| {
            *nr == clean_slate_native_abi::work_set::SYSCALL_NR_WORK_SET
                && args[0] == clean_slate_native_abi::work_set::WORK_SET_OP_WAIT
        })
        .all(|(_, args)| args[2] == 1 << IDLE_BIT);
    assert!(idle);
}

/// #644: an audit service that stays busy, or a shell with no work set to wait on, is said
/// as busy, never as "out of space".
#[test]
fn a_port_that_stays_busy_is_said_as_busy() {
    for held in [true, false] {
        let mut sys = desktop();
        let set = clean_slate_runtime::port::WorkSet::create(&mut sys).expect("work set");
        let mut shell = Shell::with_programs(PID, HeldWorkSet(held.then_some(set)));
        shell.state.commands.register(LEDGER);
        // #623: the first `ledger` then asks for the repeats lost, none here.
        sys.server_answer_frames(&[&apps_answer(), &[end(0)]]);
        let mut out = Vec::new();
        assert_eq!(shell.run_line("ledger", &mut sys, &mut out), 0);
        let mut second = Vec::new();
        let status = shell.run_line("ledger", &mut sys, &mut second);
        let second = String::from_utf8(second).unwrap();
        assert_eq!(status, 1);
        assert_eq!(
            second, "nsh: ledger: the audit service is busy; try again\n",
            "held={held}"
        );
        assert!(!second.contains("out of space"));
        let waits = sys.work_set_waits().len();
        if held {
            assert_eq!(waits, clean_slate_runtime::ledger::BUSY_TRIES as usize - 1);
        } else {
            assert_eq!(waits, 0);
        }
    }
}
