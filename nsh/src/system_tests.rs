//! #391: the system and network commands, over the runtime's fake kernel.

use alloc::string::String;
use alloc::vec::Vec;

use clean_slate_capability::ResourceClass;
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::launcher::{
    AppEntry, AppName, AppState, LauncherEvent, LauncherRequest, StartResult, StopAction,
    StopResult,
};
use clean_slate_native_abi::resources::{Personality, ProcessName, ProcessRow, ProcessRunState};
use clean_slate_native_abi::status::{Status as NativeStatus, STATUS_ENODATA, STATUS_ENOSYS};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::launcher::Launcher;
use clean_slate_runtime::net::NetAddr;
use clean_slate_runtime::port::{Connection, Deadline};
use clean_slate_runtime::Error;

use crate::shell::{Shell, Status};
use crate::system::{
    describe, format_apps, http_request, list_apps, parse_ip, parse_response, parse_url, start_app,
    stop_answer, stop_system, HttpUrl, SYSTEM,
};

const PID: u64 = 42;
const NET: u64 = 0x77;
const FIXTURE: [u8; 4] = [10, 77, 0, 50];

fn shell() -> Shell {
    let mut shell = Shell::new(PID);
    shell.state.commands.register(SYSTEM);
    shell
}

fn run(sys: &mut FakeKernel, line: &str) -> (String, Status) {
    let mut shell = shell();
    let mut out = Vec::new();
    let status = shell.run_line(line, sys, &mut out);
    (String::from_utf8(out).unwrap(), status)
}

fn networked() -> FakeKernel {
    let mut sys = FakeKernel::new();
    sys.net_grant(NET);
    sys
}

#[test]
fn every_command_is_in_help() {
    let mut sys = FakeKernel::new();
    let (out, status) = run(&mut sys, "help");
    assert_eq!(status, 0);
    for name in [
        "date", "uptime", "apps", "start", "open", "shutdown", "reboot", "ps", "mem", "resolve",
        "fetch", "listen",
    ] {
        assert!(out.contains(&alloc::format!("  {name} ")), "{name}: {out}");
    }
}

#[test]
fn date_prints_utc_or_unknown_and_fails_closed() {
    let mut sys = FakeKernel::new();
    // 2027-03-04T05:06:07Z
    sys.answer_next(SYSCALL_NR_CLOCK, 1_804_136_767_000_000_008);
    assert_eq!(
        run(&mut sys, "date"),
        ("2027-03-04 05:06:07 UTC\n".into(), 0)
    );
    sys.answer_next(SYSCALL_NR_CLOCK, STATUS_ENODATA);
    assert_eq!(run(&mut sys, "date"), ("unknown\n".into(), 1));
    let (out, status) = run(&mut sys, "date now");
    assert_eq!(status, 2);
    assert_eq!(out, "nsh: date: usage: date \n");
}

#[test]
fn uptime_reads_the_monotonic_clock() {
    let mut sys = FakeKernel::new();
    sys.answer_next(SYSCALL_NR_CLOCK, 3_723_000_000_000);
    assert_eq!(run(&mut sys, "uptime"), ("up 01:02:03\n".into(), 0));
    sys.answer_next(SYSCALL_NR_CLOCK, (2 * 86_400 + 5) * 1_000_000_000);
    assert_eq!(run(&mut sys, "uptime"), ("up 2d 00:00:05\n".into(), 0));
    sys.answer_next(SYSCALL_NR_CLOCK, STATUS_ENOSYS);
    assert_eq!(
        run(&mut sys, "uptime"),
        ("nsh: uptime: not supported\n".into(), 1)
    );
}

// --- network ------------------------------------------------------------------------------

#[test]
fn resolve_prints_the_address_or_why_not() {
    let mut sys = networked();
    sys.net_name("m7.fixture.test", FIXTURE);
    assert_eq!(
        run(&mut sys, "resolve m7.fixture.test"),
        ("m7.fixture.test 10.77.0.50\n".into(), 0)
    );
    assert_eq!(
        run(&mut sys, "resolve nowhere.test"),
        ("nsh: resolve: nowhere.test: unknown host\n".into(), 1)
    );
    assert_eq!(run(&mut sys, "resolve").1, 2);
    sys.net_forbid_resolve();
    let (out, status) = run(&mut sys, "resolve m7.fixture.test");
    assert_eq!(status, 1);
    assert!(out.starts_with("nsh: resolve: not permitted"), "{out}");
}

#[test]
fn without_the_network_grant_every_network_command_is_refused_cleanly() {
    let mut sys = FakeKernel::new();
    for line in [
        "resolve m7.fixture.test",
        "fetch http://10.77.0.50:4001/",
        "listen 8000 1",
    ] {
        let (out, status) = run(&mut sys, line);
        assert_eq!(status, 1, "{line}");
        assert!(
            out.contains(": not permitted (no network grant"),
            "{line}: {out}"
        );
    }
}

#[test]
fn urls_split_into_host_port_and_path() {
    assert_eq!(
        parse_url("http://m7.fixture.test:4001/"),
        Ok(HttpUrl {
            host: "m7.fixture.test".into(),
            port: 4001,
            path: "/".into()
        })
    );
    assert_eq!(
        parse_url("http://example.test"),
        Ok(HttpUrl {
            host: "example.test".into(),
            port: 80,
            path: "/".into()
        })
    );
    assert_eq!(
        parse_url("http://10.0.2.2/a/b?c=d").unwrap().path,
        "/a/b?c=d"
    );
    assert!(parse_url("https://example.test/").is_err());
    assert!(parse_url("http://:80/").is_err());
    assert_eq!(parse_url("http://host:0/").map(|url| url.port), Ok(0));
    assert!(parse_url("http://host:65536/").is_err());
    assert!(parse_url("http://host:99999/").is_err());
    assert!(parse_url("http://ho st/").is_err());
    assert_eq!(parse_ip("10.0.2.2"), Some([10, 0, 2, 2]));
    assert_eq!(parse_ip("10.0.2"), None);
    assert_eq!(parse_ip("10.0.2.256"), None);
    assert_eq!(parse_ip("m7.fixture.test"), None);
}

#[test]
fn the_request_is_http_1_0_for_the_path() {
    let url = parse_url("http://m7.fixture.test:4001/").unwrap();
    assert_eq!(
        http_request(&url),
        "GET / HTTP/1.0\r\nHost: m7.fixture.test:4001\r\nUser-Agent: nsh\r\nConnection: close\r\n\r\n"
    );
    let url = parse_url("http://a.test/x").unwrap();
    assert!(http_request(&url).starts_with("GET /x HTTP/1.0\r\nHost: a.test\r\n"));
}

#[test]
fn responses_split_and_content_length_bounds_the_body() {
    let response = parse_response(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
    assert_eq!(response.code, 200);
    assert_eq!(response.status_line, "HTTP/1.0 200 OK");
    assert_eq!(response.body, b"abc");
    assert!(parse_response(b"HTTP/1.0 200 OK\r\n").is_err());
    assert!(parse_response(b"SSH-2.0\r\n\r\n").is_err());
}

const FIXTURE_RESPONSE: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nM9-FIXTURE-HTTP\n";

#[test]
fn fetch_prints_the_body_of_a_good_response() {
    let mut sys = networked();
    sys.net_name("m7.fixture.test", FIXTURE);
    let peer = NetAddr::new(FIXTURE, 4001);
    let request = http_request(&parse_url("http://m7.fixture.test:4001/").unwrap());
    sys.net_tcp_peer(peer, request.len(), FIXTURE_RESPONSE, true);
    assert_eq!(
        run(&mut sys, "fetch http://m7.fixture.test:4001/"),
        ("M9-FIXTURE-HTTP\n".into(), 0)
    );
    assert_eq!(sys.net_sent_to(peer), request.as_bytes());
    assert_eq!(sys.net_open_sessions(), 0, "the stream is closed");
}

#[test]
fn fetch_reports_bad_urls_statuses_and_unreachable_hosts() {
    let mut sys = networked();
    let (out, status) = run(&mut sys, "fetch https://a.test/");
    assert_eq!(status, 2);
    assert!(out.contains("only http://"), "{out}");
    assert_eq!(
        run(&mut sys, "fetch http://nowhere.test/"),
        ("nsh: fetch: nowhere.test: unknown host\n".into(), 1)
    );
    // The fake times out a connect to an address with no peer.
    assert_eq!(
        run(&mut sys, "fetch http://10.0.0.9/"),
        ("nsh: fetch: timed out\n".into(), 1)
    );
    let peer = NetAddr::new([10, 0, 0, 8], 80);
    let request = http_request(&parse_url("http://10.0.0.8/missing").unwrap());
    sys.net_tcp_peer(
        peer,
        request.len(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        true,
    );
    assert_eq!(
        run(&mut sys, "fetch http://10.0.0.8/missing"),
        ("nsh: fetch: HTTP/1.1 404 Not Found\n".into(), 1)
    );
    sys.net_deny(NetAddr::new([10, 0, 0, 7], 80));
    let (out, status) = run(&mut sys, "fetch http://10.0.0.7/");
    assert_eq!(status, 1);
    assert!(out.starts_with("nsh: fetch: not permitted"), "{out}");
    // Port 0 is the policy's to refuse (`test-system`, #405), not the parser's.
    sys.net_deny(NetAddr::new([10, 0, 0, 7], 0));
    let (out, status) = run(&mut sys, "fetch http://10.0.0.7:0/");
    assert_eq!(status, 1);
    assert!(out.starts_with("nsh: fetch: not permitted"), "{out}");
}

#[test]
fn a_fetch_whose_network_service_goes_away_says_so() {
    let mut sys = networked();
    // A peer that takes the request and never answers, as `test-system`'s hold port does.
    let peer = NetAddr::new([10, 0, 0, 8], 4003);
    sys.net_tcp_peer(peer, usize::MAX, b"", false);
    sys.net_lose_instance_during_next_wait();
    assert_eq!(
        run(&mut sys, "fetch http://10.0.0.8:4003/"),
        ("nsh: fetch: the network service went away\n".into(), 1)
    );
    // Nothing is left held for the instance that went away (#419).
    assert_eq!(sys.net_outstanding_requests(), 0);
}

#[test]
fn listen_takes_one_connection_and_prints_what_it_sent() {
    let mut sys = networked();
    let peer = NetAddr::new([10, 0, 2, 2], 40_000);
    sys.net_connect_in(8000, peer, b"hello shell", true);
    assert_eq!(
        run(&mut sys, "listen 8000 5"),
        (
            "listening on port 8000\nconnection from 10.0.2.2:40000\nhello shell\nclosed after 11 bytes\n"
                .into(),
            0
        )
    );
    assert_eq!(sys.net_open_sessions(), 0, "listener and stream are closed");
    sys.net_forbid_listen(8001);
    let (out, status) = run(&mut sys, "listen 8001");
    assert_eq!(status, 1);
    assert!(out.starts_with("nsh: listen: not permitted"), "{out}");
    assert_eq!(run(&mut sys, "listen 0").1, 2);
    assert_eq!(run(&mut sys, "listen 8000 0").1, 2);
    assert_eq!(run(&mut sys, "listen http").1, 2);
}

// --- processes ----------------------------------------------------------------------------

fn row(pid: u64, cpu_ms: u64, pages: u64, name: &str) -> ProcessRow {
    ProcessRow {
        pid,
        generation: 1,
        cpu_ns: cpu_ms * 1_000_000,
        private_pages: pages,
        shared_pages: 1,
        kernel_pages: 2,
        service_id: 0,
        personality: Personality::Native,
        state: ProcessRunState::Running,
        name: ProcessName::new(name.as_bytes()),
    }
}

#[test]
fn ps_lists_every_process_with_the_observer_grant() {
    let mut sys = FakeKernel::new();
    sys.resources(
        9,
        true,
        &[row(1, 250, 10, "init"), row(9, 3, 31, "terminal-shell")],
    );
    let (out, status) = run(&mut sys, "ps");
    assert_eq!(status, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].starts_with("  PID STATE KIND"), "{out}");
    assert_eq!(
        lines[1],
        "    1 run   native        250       44        8 init"
    );
    assert!(lines[2].ends_with(" terminal-shell"), "{out}");
}

#[test]
fn without_the_observer_grant_ps_shows_its_own_row_and_mem_is_refused() {
    let mut sys = FakeKernel::new();
    sys.resources(
        9,
        false,
        &[row(1, 250, 10, "init"), row(9, 3, 31, "terminal-shell")],
    );
    let (out, status) = run(&mut sys, "ps");
    assert_eq!(status, 0);
    assert!(!out.contains(" init\n"), "{out}");
    assert!(out.contains(" terminal-shell\n"), "{out}");
    assert!(out.contains("no system observer grant"), "{out}");
    let (out, status) = run(&mut sys, "mem");
    assert_eq!(status, 1);
    assert!(out.starts_with("nsh: mem: not permitted"), "{out}");
}

#[test]
fn mem_adds_up_the_snapshot() {
    let mut sys = FakeKernel::new();
    sys.resources(9, true, &[row(1, 0, 10, "init"), row(9, 0, 30, "nsh")]);
    assert_eq!(
        run(&mut sys, "mem"),
        (
            "processes 2\nprivate 160 KiB\nshared 8 KiB\nkernel 16 KiB\ntotal 184 KiB\n".into(),
            0
        )
    );
}

// --- apps ---------------------------------------------------------------------------------

/// The fake kernel's one port stands in for the launcher port.
fn launcher(sys: &mut FakeKernel) -> Launcher {
    let id = sys.resource_id();
    Launcher::from_connection(
        Connection::connect(sys, ResourceClass::Graphics, id).expect("connect"),
    )
}

fn entry(name: &str, state: AppState, pid: u64) -> AppEntry {
    AppEntry {
        service: 0x5400,
        state,
        generation: u32::from(pid != 0),
        pid,
        name: AppName::new(name.as_bytes()).unwrap(),
    }
}

#[test]
fn apps_lists_the_entries_up_to_the_end_and_skips_changes() {
    let mut sys = FakeKernel::new();
    let launcher = launcher(&mut sys);
    let playground = entry("playground", AppState::Idle, 0);
    let terminal = entry("terminal", AppState::Running, 10);
    sys.server_post(&LauncherEvent::Entry(playground).encode());
    sys.server_post(&LauncherEvent::Changed(terminal).encode());
    sys.server_post(&LauncherEvent::Entry(terminal).encode());
    sys.server_post(&LauncherEvent::ListEnd { count: 2 }.encode());
    let entries = list_apps(&mut sys, launcher, Deadline::NEVER).unwrap();
    assert_eq!(entries, [playground, terminal]);
    assert_eq!(
        LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
        Ok(LauncherRequest::List)
    );
    assert_eq!(
        format_apps(&entries),
        "APP              STATE        PID  GEN\n\
         playground       idle           -    0\n\
         terminal         running       10    1\n"
    );
}

#[test]
fn start_waits_for_its_result() {
    let mut sys = FakeKernel::new();
    let launcher = launcher(&mut sys);
    sys.server_post(&LauncherEvent::Changed(entry("playground", AppState::Starting, 0)).encode());
    sys.server_post(
        &LauncherEvent::StartResult {
            result: StartResult::Started,
            service: 0x5400,
        }
        .encode(),
    );
    assert_eq!(
        start_app(&mut sys, launcher, "playground", Deadline::NEVER),
        Ok(StartResult::Started)
    );
    assert_eq!(
        LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
        Ok(LauncherRequest::Start(AppName::new(b"playground").unwrap()))
    );
}

#[test]
fn without_the_launcher_grant_apps_and_start_are_refused_cleanly() {
    let mut sys = FakeKernel::without_client_capability();
    for line in ["apps", "start playground"] {
        let (out, status) = run(&mut sys, line);
        assert_eq!(status, 1, "{line}");
        assert!(out.contains("no launcher grant"), "{line}: {out}");
    }
    assert_eq!(run(&mut sys, "start").1, 2);
    assert_eq!(run(&mut sys, "start a b").1, 2);
}

#[test]
fn stop_system_sends_the_action_and_waits_for_init_s_answer() {
    for action in [StopAction::PowerOff, StopAction::Restart] {
        let mut sys = FakeKernel::new();
        let launcher = launcher(&mut sys);
        sys.server_post(&LauncherEvent::Changed(entry("terminal", AppState::Running, 9)).encode());
        sys.server_post(&LauncherEvent::StopResult(StopResult::Accepted).encode());
        assert_eq!(
            stop_system(&mut sys, launcher, action, Deadline::NEVER),
            Ok(StopResult::Accepted)
        );
        assert_eq!(
            LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(LauncherRequest::SystemStop(action))
        );
    }
}

#[test]
fn shutdown_and_reboot_say_what_init_answered() {
    assert_eq!(
        stop_answer(StopAction::PowerOff, StopResult::Accepted),
        Ok("stopping every service, then powering off\n")
    );
    assert_eq!(
        stop_answer(StopAction::Restart, StopResult::Accepted),
        Ok("stopping every service, then restarting\n")
    );
    for action in [StopAction::PowerOff, StopAction::Restart] {
        assert_eq!(
            stop_answer(action, StopResult::AlreadyStopping),
            Ok("the system is already stopping\n")
        );
        assert!(stop_answer(action, StopResult::Refused)
            .unwrap_err()
            .contains("no power grant"));
    }
    let mut sys = FakeKernel::new();
    assert_eq!(run(&mut sys, "shutdown now").1, 2);
    assert_eq!(run(&mut sys, "reboot now").1, 2);
}

#[test]
fn without_the_launcher_grant_shutdown_and_reboot_are_refused_cleanly() {
    let mut sys = FakeKernel::without_client_capability();
    for line in ["shutdown", "reboot"] {
        let (out, status) = run(&mut sys, line);
        assert_eq!(status, 1, "{line}");
        assert!(out.contains("no launcher grant"), "{line}: {out}");
    }
}

/// True when `text` holds an errno-style word: `E` and at least two more capitals.
fn has_errno_name(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            word.len() >= 3 && word.starts_with('E') && word.bytes().all(|b| b.is_ascii_uppercase())
        })
}

#[test]
fn errors_are_described_in_native_words() {
    assert!(has_errno_name("failed: EPROTO"));
    assert!(!has_errno_name("protocol error"));
    let mut errors: Vec<Error> = NativeStatus::ALL
        .iter()
        .map(|status| Error::from_status(status.raw()))
        .collect();
    errors.extend([Error::Gone, Error::Failed(u64::MAX - 4000)]);
    for error in errors {
        for text in [describe(error), crate::files::describe(error)] {
            assert!(!text.is_empty(), "{error:?}");
            assert!(!has_errno_name(&text), "{error:?}: {text}");
        }
    }
    assert_eq!(
        describe(Error::Failed(NativeStatus::ProtocolError.raw())),
        "protocol error"
    );
    assert_eq!(
        crate::files::describe(Error::Failed(NativeStatus::NotSupported.raw())),
        "storage error: not supported"
    );

    // A refusal the shell has no special wording for still reaches the person natively.
    let mut sys = FakeKernel::new();
    sys.answer_next(SYSCALL_NR_CLOCK, NativeStatus::ProtocolError.raw());
    let (out, _) = run(&mut sys, "date");
    assert!(!has_errno_name(&out), "{out}");
}

/// #459: a shell with home and `Grant::OpenWith` (when `may`), and `note.txt` in home.
fn opener(may: bool) -> (FakeKernel, Shell) {
    use crate::files::FILES;
    let mut sys = FakeKernel::new();
    sys.grant_directory(0x48, clean_slate_native_abi::directory::HOME_DIRECTORY_ID);
    if may {
        sys.allow_hand_over();
    }
    let mut shell = shell();
    shell.state.commands.register(FILES);
    shell.state.home = Some(clean_slate_runtime::storage::Folder::new(
        0x48,
        clean_slate_native_abi::directory::HOME_DIRECTORY_ID,
    ));
    let mut out = Vec::new();
    assert_eq!(shell.run_line("echo hi > note.txt", &mut sys, &mut out), 0);
    (sys, shell)
}

fn documents_entry() -> AppEntry {
    AppEntry {
        service: 0x5305,
        ..entry("documents", AppState::Idle, 0)
    }
}

/// #459: `open` stages the file for the row the launcher names, then asks for `START_WITH`.
#[test]
fn open_stages_the_file_for_the_named_row_then_starts_it_with_it() {
    use crate::system::open_with;
    use clean_slate_runtime::handover::HandOverMode;
    let (mut sys, shell) = opener(true);
    let home = shell.state.home.unwrap();
    let launcher = launcher(&mut sys);
    sys.server_post(&LauncherEvent::Entry(documents_entry()).encode());
    sys.server_post(&LauncherEvent::ListEnd { count: 1 }.encode());
    sys.server_post(
        &LauncherEvent::StartResult {
            result: StartResult::Started,
            service: 0x5305,
        }
        .encode(),
    );
    assert_eq!(
        open_with(
            &mut sys,
            launcher,
            (home, "note.txt"),
            "documents",
            Deadline::NEVER
        ),
        Ok(Ok(StartResult::Started))
    );
    // Read only, always: the shell never asks for `WRITE` (Documents cannot save a handed
    // file in place yet, #573).
    let staged = sys.hand_overs().to_vec();
    assert_eq!(staged.len(), 1);
    assert_eq!(
        (staged[0].1, staged[0].2),
        (0x5305, HandOverMode::Read as u64)
    );
    assert_eq!(
        LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
        Ok(LauncherRequest::List)
    );
    assert_eq!(
        LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
        Ok(LauncherRequest::StartWith(
            AppName::new(b"documents").unwrap()
        ))
    );
}

/// #459: a refused stage (no grant, no such file) or an app the launcher does not list never
/// reaches init's `START_WITH`.
#[test]
fn open_asks_init_for_nothing_when_the_file_is_not_staged() {
    use crate::system::open_with;
    use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_ENOENT};
    for (may, file, app, want) in [
        (
            false,
            "note.txt",
            "documents",
            Err(Some(Error::Failed(STATUS_EACCES))),
        ),
        (
            true,
            "gone.txt",
            "documents",
            Err(Some(Error::Failed(STATUS_ENOENT))),
        ),
        (true, "note.txt", "nothing", Err(None)),
    ] {
        let (mut sys, shell) = opener(may);
        let home = shell.state.home.unwrap();
        let launcher = launcher(&mut sys);
        sys.server_post(&LauncherEvent::Entry(documents_entry()).encode());
        sys.server_post(&LauncherEvent::ListEnd { count: 1 }.encode());
        assert_eq!(
            open_with(&mut sys, launcher, (home, file), app, Deadline::NEVER),
            Ok(want),
            "{file} {app}"
        );
        assert!(sys.hand_overs().is_empty());
        assert_eq!(
            LauncherRequest::decode(&sys.server_recv_frame().unwrap()),
            Ok(LauncherRequest::List)
        );
        assert_eq!(sys.server_recv_frame(), None, "no START_WITH");
    }
}

/// #459: `open`'s usage, a shell without home, and a folder are refused before any call.
#[test]
fn open_refuses_bad_usage_no_home_and_folders() {
    let (mut sys, mut shell) = opener(true);
    for line in ["open", "open -w", "open a b c", "open note.txt 'two words'"] {
        let mut out = Vec::new();
        assert_eq!(shell.run_line(line, &mut sys, &mut out), 2, "{line}");
    }
    // `-w` is refused, with the reason, and stages nothing.
    for line in ["open -w note.txt", "open -w note.txt documents"] {
        let mut out = Vec::new();
        assert_eq!(shell.run_line(line, &mut sys, &mut out), 2, "{line}");
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("cannot save a handed file in place"), "{out}");
    }
    let mut out = Vec::new();
    assert_eq!(shell.run_line("open Documents", &mut sys, &mut out), 1);
    assert!(String::from_utf8(out).unwrap().contains("is a folder"));
    assert!(sys.hand_overs().is_empty());
    let mut bare = FakeKernel::new();
    let (out, status) = run(&mut bare, "open note.txt");
    assert_eq!(status, 1);
    assert!(out.contains("no home directory"), "{out}");
}
