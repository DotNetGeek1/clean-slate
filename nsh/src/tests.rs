use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::console::{ConsoleBytes, ConsoleEvent, ConsoleRequest};
use clean_slate_runtime::console::ConsoleStream;
use clean_slate_runtime::fake::FakeKernel;

use crate::builtins::CLEAR_SCREEN;
use crate::parse::{parse, ErrorKind, Part, SyntaxError};
use crate::session::{run_session, End, Line, LineBuffer, LINE_MAX};
use crate::shell::{Command, Context, Output, Programs, Shell, Status};

const PID: u64 = 42;

/// Runs `line` on `shell` and returns its output.
fn run(shell: &mut Shell, line: &str) -> String {
    run_on(shell, &mut FakeKernel::new(), line)
}

/// [`run`] against `sys`.
fn run_on(shell: &mut Shell, sys: &mut FakeKernel, line: &str) -> String {
    let mut out = Vec::new();
    shell.run_line(line, sys, &mut out);
    String::from_utf8(out).unwrap()
}

fn one(line: &str) -> (String, Status) {
    let mut shell = Shell::new(PID);
    let out = run(&mut shell, line);
    (out, shell.state.status)
}

fn words(line: &str) -> Vec<Vec<Vec<Part>>> {
    parse(line)
        .unwrap()
        .chains
        .into_iter()
        .flat_map(|chain| chain.commands)
        .map(|command| command.words.into_iter().map(|word| word.parts).collect())
        .collect()
}

fn lit(text: &str) -> Part {
    Part::Literal(text.to_string())
}

fn error(line: &str) -> SyntaxError {
    parse(line).unwrap_err()
}

#[test]
fn words_split_on_blanks_and_quotes_join_them() {
    assert_eq!(
        words("echo  a\tb 'c d' \"e  f\" g'h'\"i\""),
        [[
            vec![lit("echo")],
            vec![lit("a")],
            vec![lit("b")],
            vec![lit("c d")],
            vec![lit("e  f")],
            vec![lit("ghi")],
        ]]
    );
}

#[test]
fn escapes_and_quotes_keep_their_characters() {
    assert_eq!(words(r"a\ b"), [[vec![lit("a b")]]]);
    assert_eq!(words(r"'a\b$c'"), [[vec![lit(r"a\b$c")]]]);
    assert_eq!(words(r#""a\"b\\c\$d\e""#), [[vec![lit(r#"a"b\c$d\e"#)]]]);
    assert_eq!(words(r"\;"), [[vec![lit(";")]]]);
    assert_eq!(words("'a;b&&c'"), [[vec![lit("a;b&&c")]]]);
}

#[test]
fn dollar_forms_become_parts() {
    assert_eq!(
        words("$A x$B_1y ${C}z \"$?-$$\" $ $1 a$"),
        [[
            vec![Part::Var("A".to_string())],
            vec![lit("x"), Part::Var("B_1y".to_string())],
            vec![Part::Var("C".to_string()), lit("z")],
            vec![Part::Status, lit("-"), Part::Pid],
            vec![lit("$")],
            vec![lit("$1")],
            vec![lit("a$")],
        ]]
    );
}

#[test]
fn separators_make_chains() {
    let script = parse("a; b && c ;d;").unwrap();
    let shape: Vec<usize> = script
        .chains
        .iter()
        .map(|chain| chain.commands.len())
        .collect();
    assert_eq!(shape, [1, 2, 1]);
    assert!(parse("").unwrap().chains.is_empty());
    assert!(parse("   # only a comment").unwrap().chains.is_empty());
    assert_eq!(
        words("echo a#b # c"),
        [[vec![lit("echo")], vec![lit("a#b")]]]
    );
    assert_eq!(words("a;b"), [[vec![lit("a")]], [vec![lit("b")]]]);
}

#[test]
fn syntax_errors_name_the_column() {
    let cases: [(&str, ErrorKind, usize); 13] = [
        ("echo 'abc", ErrorKind::UnterminatedSingleQuote, 6),
        ("echo \"ab'c", ErrorKind::UnterminatedDoubleQuote, 6),
        ("echo abc\\", ErrorKind::TrailingBackslash, 9),
        ("echo ${A", ErrorKind::UnterminatedBrace, 6),
        ("echo ${1A}", ErrorKind::BadSubstitution, 6),
        ("; echo", ErrorKind::MissingCommandBefore(";"), 1),
        ("a;; b", ErrorKind::MissingCommandBefore(";"), 3),
        ("&& a", ErrorKind::MissingCommandBefore("&&"), 1),
        ("a &&", ErrorKind::MissingCommandAfter("&&"), 3),
        ("a && ; b", ErrorKind::MissingCommandAfter("&&"), 3),
        ("ls | wc", ErrorKind::Unsupported('|'), 4),
        ("sleep 1 &", ErrorKind::Unsupported('&'), 9),
        ("cat < f", ErrorKind::Unsupported('<'), 5),
    ];
    for (line, kind, column) in cases {
        assert_eq!(error(line), SyntaxError { kind, column }, "{line:?}");
    }
    assert_eq!(error("echo é '").column, 8, "columns count characters");
    assert_eq!(
        one("echo 'abc"),
        (
            "nsh: syntax error at column 6: unterminated single quote\n".to_string(),
            2
        )
    );
}

#[test]
fn echo_prints_its_words() {
    assert_eq!(one("echo hello world"), ("hello world\n".to_string(), 0));
    assert_eq!(one("echo"), ("\n".to_string(), 0));
    assert_eq!(one("echo -n a b"), ("a b".to_string(), 0));
    assert_eq!(one("echo 'a  b'   c"), ("a  b c\n".to_string(), 0));
}

#[test]
fn pid_and_status_expand() {
    assert_eq!(one("echo hello-$$").0, "hello-42\n");
    let mut shell = Shell::new(PID);
    assert_eq!(run(&mut shell, "false; echo $?"), "1\n");
    assert_eq!(run(&mut shell, "echo $?"), "0\n");
    assert_eq!(
        run(&mut shell, "nope; echo \"st=$?\""),
        "nsh: nope: command not found\nst=127\n"
    );
    assert_eq!(
        run(&mut shell, "echo 'a"),
        "nsh: syntax error at column 6: unterminated single quote\n"
    );
    assert_eq!(run(&mut shell, "echo $?"), "2\n");
}

#[test]
fn variables_set_expand_and_unset() {
    let mut shell = Shell::new(PID);
    assert_eq!(run(&mut shell, "set NAME=world GREETING='hi there'"), "");
    assert_eq!(
        run(&mut shell, "echo $GREETING, ${NAME}!"),
        "hi there, world!\n"
    );
    assert_eq!(run(&mut shell, "echo '$NAME' \"$NAME\""), "$NAME world\n");
    assert_eq!(run(&mut shell, "X=1 Y=$NAME"), "");
    assert_eq!(run(&mut shell, "echo $X$Y"), "1world\n");
    assert_eq!(
        run(&mut shell, "set"),
        "GREETING=hi there\nNAME=world\nPS1=$ \nX=1\nY=world\n"
    );
    assert_eq!(run(&mut shell, "unset X Y GREETING; echo [$X]"), "[]\n");
    // An unquoted word that expands to nothing is dropped, a quoted one kept.
    assert_eq!(run(&mut shell, "echo a $X b \"$X\" c"), "a b  c\n");
    assert_eq!(
        run(&mut shell, "set 1x=2"),
        "nsh: set: not NAME=value: 1x=2\n"
    );
    assert_eq!(shell.state.status, 2);
    assert_eq!(
        run(&mut shell, "set A=1 bad"),
        "nsh: set: not NAME=value: bad\n"
    );
    assert_eq!(shell.state.var("A"), None, "a bad word sets nothing");
    assert_eq!(run(&mut shell, "unset"), "nsh: unset: name a variable\n");
    assert_eq!(
        run(&mut shell, "unset a-b"),
        "nsh: unset: not a variable name: a-b\n"
    );
    // A quoted `=` word is a command name, not an assignment.
    assert_eq!(run(&mut shell, "'A=1'"), "nsh: A=1: command not found\n");
}

#[test]
fn and_runs_only_after_success_and_semicolon_always() {
    let mut shell = Shell::new(PID);
    assert_eq!(run(&mut shell, "true && echo yes"), "yes\n");
    assert_eq!(run(&mut shell, "false && echo no"), "");
    assert_eq!(shell.state.status, 1);
    assert_eq!(
        run(&mut shell, "false && echo no; echo after $?"),
        "after 1\n"
    );
    assert_eq!(run(&mut shell, "true && false && echo no"), "");
    assert_eq!(run(&mut shell, "echo a; echo b && echo c"), "a\nb\nc\n");
}

#[test]
fn exit_stops_the_line_with_its_status() {
    let mut shell = Shell::new(PID);
    assert_eq!(run(&mut shell, "echo a; exit 3; echo b"), "a\n");
    assert_eq!(shell.exit_requested(), Some(3));
    let mut shell = Shell::new(PID);
    run(&mut shell, "false; exit");
    assert_eq!(shell.exit_requested(), Some(1));
    let mut shell = Shell::new(PID);
    assert_eq!(
        run(&mut shell, "exit 256"),
        "nsh: exit: bad status 256 (want 0-255)\n"
    );
    assert_eq!(
        run(&mut shell, "exit 1 2"),
        "nsh: exit: too many arguments\n"
    );
    assert_eq!(shell.exit_requested(), None);
    assert_eq!(shell.state.status, 2);
}

#[test]
fn clear_help_and_history() {
    assert_eq!(one("clear").0.as_bytes(), CLEAR_SCREEN);
    let (help, status) = one("help");
    assert_eq!(status, 0);
    assert!(help.starts_with("Commands:\n"));
    for name in ["echo", "help", "clear", "exit", "set", "unset", "history"] {
        assert!(
            help.contains(&alloc::format!("\n  {name} ")),
            "{name}: {help}"
        );
    }
    assert_eq!(
        one("help exit").0,
        "  exit [status]            end the shell (status 0-255, default $?)\n"
    );
    assert_eq!(
        one("help nope"),
        ("nsh: help: no command nope\n".to_string(), 1)
    );

    let mut shell = Shell::new(PID);
    run(&mut shell, "echo one");
    run(&mut shell, "   ");
    run(&mut shell, "true");
    assert_eq!(
        run(&mut shell, "history"),
        "    1  echo one\n    2  true\n    3  history\n"
    );
    for _ in 0..crate::shell::HISTORY_LINES {
        run(&mut shell, "true");
    }
    let listing = run(&mut shell, "history");
    assert_eq!(listing.lines().count(), crate::shell::HISTORY_LINES);
    assert!(listing.starts_with("    5  true\n"), "{listing}");
}

static EXTRA: &[Command] = &[
    Command {
        name: "greet",
        usage: "NAME",
        summary: "say hello",
        run: |cx: &mut Context<'_>, args: &[String]| {
            cx.out.write_str(&alloc::format!("hello {}\n", args[1]));
            0
        },
    },
    Command {
        name: "echo",
        usage: "",
        summary: "shadowed",
        run: |_, _| 9,
    },
];

#[test]
fn a_registered_group_adds_commands_and_never_shadows_earlier_ones() {
    let mut shell = Shell::new(PID);
    shell.state.commands.register(EXTRA);
    assert_eq!(run(&mut shell, "greet you"), "hello you\n");
    assert_eq!(run(&mut shell, "echo x"), "x\n");
    let help = run(&mut shell, "help");
    assert!(help.contains("greet NAME"));
    assert!(!help.contains("shadowed"));
}

struct Hello;

impl Programs for Hello {
    fn run(
        &mut self,
        name: &str,
        args: &[String],
        out: Option<&mut dyn Output>,
        err: &mut dyn Output,
    ) -> Option<Status> {
        (name == "hello").then(|| {
            // What the program writes: to the file under `>`, else (here) beside the shell's.
            let line = alloc::format!("argv={args:?}\n");
            match out {
                Some(out) => out.write_str(&line),
                None => err.write_str(&line),
            }
            5
        })
    }
}

#[test]
fn a_redirected_program_writes_into_the_file_and_errors_stay_on_the_console() {
    let mut sys = FakeKernel::new();
    sys.grant_directory(0x48, 0x004D_0000);
    let mut shell = Shell::with_programs(PID, Hello);
    shell.state.home = Some(clean_slate_runtime::storage::Folder::new(0x48, 0x004D_0000));
    assert_eq!(
        run_with(&mut shell, &mut sys, "hello a > h1; echo $?"),
        "5\n"
    );
    assert_eq!(run_with(&mut shell, &mut sys, "hello b >> h1"), "");
    assert_eq!(
        run_with(&mut shell, &mut sys, "cat h1"),
        "argv=[\"a\"]\nargv=[\"b\"]\n"
    );
    assert_eq!(
        run_with(&mut shell, &mut sys, "other > h2"),
        "nsh: other: command not found\n"
    );
}

fn run_with<P: Programs>(shell: &mut Shell<P>, sys: &mut FakeKernel, line: &str) -> String {
    let mut out = Vec::new();
    shell.run_line(line, sys, &mut out);
    String::from_utf8(out).unwrap()
}

#[test]
fn unknown_names_go_to_programs() {
    let mut shell = Shell::with_programs(PID, Hello);
    let mut out = Vec::new();
    shell.run_line(
        "hello a 'b c'; echo $?; other",
        &mut FakeKernel::new(),
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "argv=[\"a\", \"b c\"]\n5\nnsh: other: command not found\n"
    );
    assert_eq!(shell.state.status, 127);
}

#[test]
fn the_line_buffer_splits_lines_and_drops_long_ones() {
    let mut lines = LineBuffer::default();
    let mut done = Vec::new();
    for &byte in b"ab\n\ncd" {
        done.extend(lines.push(byte));
    }
    assert_eq!(
        done,
        [Line::Text("ab".to_string()), Line::Text(String::new())]
    );
    assert_eq!(lines.finish(), Some(Line::Text("cd".to_string())));
    assert_eq!(lines.finish(), None);
    for _ in 0..LINE_MAX + 1 {
        assert_eq!(lines.push(b'x'), None);
    }
    assert_eq!(lines.push(b'\n'), Some(Line::TooLong));
    assert_eq!(lines.push(b'\n'), Some(Line::Text(String::new())));
}

// The console session, over the runtime's fake kernel: the service's answers are posted ahead,
// and everything the shell wrote is read back from its requests.

fn stream(sys: &mut FakeKernel) -> ConsoleStream {
    ConsoleStream::connect(sys).expect("connect")
}

fn input(sys: &mut FakeKernel, bytes: &[u8]) {
    sys.server_post(&ConsoleEvent::Input(ConsoleBytes::new(bytes).unwrap()).encode());
}

/// What the shell wrote, in order.
fn written(sys: &mut FakeKernel) -> String {
    let mut text = Vec::new();
    while let Some(frame) = sys.server_recv_frame() {
        if let Ok(ConsoleRequest::Write(bytes)) = ConsoleRequest::decode(&frame) {
            text.extend_from_slice(bytes.as_slice());
        }
    }
    String::from_utf8(text).unwrap()
}

#[test]
fn a_session_prompts_runs_lines_and_ends_at_end_of_input() {
    let mut sys = FakeKernel::new();
    let stream = stream(&mut sys);
    input(&mut sys, b"echo hello-$$\n");
    // A line split across reads, then Ctrl-D on an empty line.
    input(&mut sys, b"echo a");
    input(&mut sys, b"b; false\n");
    sys.server_post(&ConsoleEvent::EndOfInput.encode());
    let mut shell = Shell::new(PID);
    assert_eq!(
        run_session(&mut sys, stream, &mut shell),
        End::EndOfInput(1)
    );
    assert_eq!(written(&mut sys), "$ hello-42\n$ ab\n$ \n");
}

#[test]
fn a_session_runs_the_last_partial_line_at_end_of_input() {
    let mut sys = FakeKernel::new();
    let stream = stream(&mut sys);
    input(&mut sys, b"set PS1='> '\necho tail");
    sys.server_post(&ConsoleEvent::EndOfInput.encode());
    let mut shell = Shell::new(PID);
    assert_eq!(
        run_session(&mut sys, stream, &mut shell),
        End::EndOfInput(0)
    );
    assert_eq!(written(&mut sys), "$ > tail\n\n");
}

#[test]
fn a_session_ends_at_exit_without_reading_further() {
    let mut sys = FakeKernel::new();
    let stream = stream(&mut sys);
    input(&mut sys, b"echo bye; exit 7\necho never\n");
    let mut shell = Shell::new(PID);
    assert_eq!(run_session(&mut sys, stream, &mut shell), End::Exit(7));
    assert_eq!(written(&mut sys), "$ bye\n");
    assert_eq!(End::Exit(7).reason(), "exit");
    assert_eq!(End::Exit(7).status(), Some(7));
}

#[test]
fn a_session_ends_when_the_console_goes() {
    let mut sys = FakeKernel::new();
    let stream = stream(&mut sys);
    input(&mut sys, b"echo one\n");
    sys.server_exit();
    let mut shell = Shell::new(PID);
    let end = run_session(&mut sys, stream, &mut shell);
    assert_eq!(end, End::ConsoleGone);
    assert_eq!(end.status(), None);
    assert_eq!(end.reason(), "console-gone");
}

mod programs {
    use super::*;
    use crate::programs::{
        status_of, SpawnPrograms, CHILD_GRANTS, SERIAL_CHILD_GRANTS, STATUS_CANNOT_RUN,
    };
    use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRY_BYTES;
    use clean_slate_native_abi::spawn::{ChildStatus, SpawnGrants};

    fn hello(args: &[Vec<u8>]) -> ChildStatus {
        match args.first().map(Vec::as_slice) {
            Some(b"--exit") => ChildStatus::Exited(7),
            Some(b"--fault") => ChildStatus::Faulted(6),
            _ => ChildStatus::Exited(0),
        }
    }

    fn shell(held: SpawnGrants) -> Shell<SpawnPrograms<FakeKernel>> {
        let mut sys = FakeKernel::new();
        sys.spawn_hold(held);
        sys.spawn_program("hello", hello);
        Shell::with_programs(PID, SpawnPrograms::new(sys))
    }

    fn run_in(shell: &mut Shell<SpawnPrograms<FakeKernel>>, line: &str) -> (String, Status) {
        let mut out = Vec::new();
        shell.run_line(line, &mut FakeKernel::new(), &mut out);
        (String::from_utf8(out).unwrap(), shell.state.status)
    }

    /// The terminal shell row's spawn grants, network client included (#448: a name that can only
    /// be an installed app names all of them).
    const SHELL_ROW: SpawnGrants = SpawnGrants::SPAWN
        .union(SpawnGrants::CONSOLE)
        .union(SpawnGrants::CONSOLE_SESSION)
        .union(SpawnGrants::NETWORK_CLIENT);

    #[test]
    fn a_program_runs_in_the_console_session_with_its_arguments() {
        let mut shell = shell(SHELL_ROW);
        assert_eq!(run_in(&mut shell, "hello a 'b c'"), (String::new(), 0));
        let spawned = shell.programs.sys.spawned();
        assert_eq!(spawned.len(), 1);
        assert_eq!(spawned[0].0, "hello");
        assert_eq!(spawned[0].1, [b"a".to_vec(), b"b c".to_vec()]);
        assert_eq!(spawned[0].2, CHILD_GRANTS);
        assert_eq!(run_in(&mut shell, "echo $?").0, "0\n");
    }

    /// #448: a name that is not reserved can only be an installed app, whose START names every
    /// grant the shell may pass on (the kernel bounds the app by it), so an installed app gets
    /// what it got before; a program-table program still gets the child grants only.
    #[test]
    fn an_installed_app_is_started_naming_every_grant_the_shell_may_pass_on() {
        use crate::programs::{PACKAGE_GRANTS, SERIAL_PACKAGE_GRANTS};
        let mut sys = FakeKernel::new();
        sys.spawn_hold(PACKAGE_GRANTS);
        sys.spawn_program("hello", hello);
        sys.spawn_program("greeter", hello);
        let mut shell = Shell::with_programs(PID, SpawnPrograms::new(sys));
        assert_eq!(run_in(&mut shell, "greeter").1, 0);
        assert_eq!(run_in(&mut shell, "hello").1, 0);
        let spawned = shell.programs.sys.spawned();
        assert_eq!(spawned[0].2, PACKAGE_GRANTS);
        assert_eq!(spawned[1].2, CHILD_GRANTS);

        let mut sys = FakeKernel::new();
        sys.spawn_hold(SERIAL_PACKAGE_GRANTS);
        sys.spawn_program("greeter", hello);
        let mut serial = Shell::with_programs(
            PID,
            SpawnPrograms::new(sys)
                .with_grants(SERIAL_CHILD_GRANTS)
                .with_package_grants(SERIAL_PACKAGE_GRANTS),
        );
        assert_eq!(run_in(&mut serial, "greeter").1, 0);
        assert_eq!(serial.programs.sys.spawned()[0].2, SERIAL_PACKAGE_GRANTS);
    }

    #[test]
    fn a_serial_shells_program_gets_the_console_line_it_holds() {
        // The serial shell's row: a console client, no session (#392).
        let held = SpawnGrants::SPAWN
            .union(SpawnGrants::CONSOLE)
            .union(SpawnGrants::CONSOLE_CLIENT);
        let mut sys = FakeKernel::new();
        sys.spawn_hold(held);
        sys.spawn_program("hello", hello);
        let mut shell = Shell::with_programs(
            PID,
            SpawnPrograms::new(sys).with_grants(SERIAL_CHILD_GRANTS),
        );
        assert_eq!(run_in(&mut shell, "hello"), (String::new(), 0));
        assert_eq!(shell.programs.sys.spawned()[0].2, SERIAL_CHILD_GRANTS);
        // The session grant it does not hold is refused, as the kernel refused it.
        let mut sys = FakeKernel::new();
        sys.spawn_hold(held);
        sys.spawn_program("hello", hello);
        let mut session = Shell::with_programs(PID, SpawnPrograms::new(sys));
        assert_eq!(run_in(&mut session, "hello").1, STATUS_CANNOT_RUN);
    }

    #[test]
    fn the_exit_code_and_faults_become_the_status() {
        let mut shell = shell(SHELL_ROW);
        assert_eq!(run_in(&mut shell, "hello --exit").1, 7);
        assert_eq!(run_in(&mut shell, "hello --fault").1, 134);
        assert_eq!(status_of(ChildStatus::Exited(0x1_01)), 1);
        assert_eq!(status_of(ChildStatus::Faulted(200)), 255);
        assert_eq!(status_of(ChildStatus::Stopped), 143);
    }

    #[test]
    fn an_unknown_name_is_still_command_not_found() {
        let mut shell = shell(SHELL_ROW);
        let (out, status) = run_in(&mut shell, "nope");
        assert_eq!(out, "nsh: nope: command not found\n");
        assert_eq!(status, 127);
    }

    // #401: `>` on a program, over the fake kernel, whose console service answers each of
    // the shell's requests in turn (`None`: a request with no answer, `END_CAPTURE`).

    fn redirecting(
        answers: &[Option<ConsoleEvent>],
    ) -> (Shell<SpawnPrograms<FakeKernel>>, FakeKernel) {
        let mut sys = FakeKernel::new();
        sys.spawn_hold(SHELL_ROW);
        sys.spawn_program("hello", hello);
        let console = stream(&mut sys);
        let answers: Vec<_> = answers
            .iter()
            .map(|answer| answer.map(|event| event.encode()))
            .collect();
        sys.server_answer(&answers);
        let mut shell = Shell::with_programs(PID, SpawnPrograms::new(sys).with_console(console));
        let mut home = FakeKernel::new();
        home.grant_directory(0x48, 0x004D_0000);
        shell.state.home = Some(clean_slate_runtime::storage::Folder::new(0x48, 0x004D_0000));
        (shell, home)
    }

    fn captured(bytes: &[u8]) -> Option<ConsoleEvent> {
        Some(ConsoleEvent::Captured(ConsoleBytes::new(bytes).unwrap()))
    }

    const CAPTURING: Option<ConsoleEvent> = Some(ConsoleEvent::Capturing);
    const END: Option<ConsoleEvent> = Some(ConsoleEvent::CaptureEnd {
        lost: false,
        refused: false,
    });
    const READ: ConsoleRequest = ConsoleRequest::ReadCaptured { max: 62 };

    /// Every console request the shell sent, in order.
    fn requests(sys: &mut FakeKernel) -> Vec<ConsoleRequest> {
        let mut frames = sys.server_answered().to_vec();
        while let Some(frame) = sys.server_recv_frame() {
            frames.push(frame);
        }
        frames
            .iter()
            .map(|frame| ConsoleRequest::decode(frame).unwrap())
            .collect()
    }

    #[test]
    fn a_redirected_program_is_captured_into_the_file_and_committed() {
        let (mut shell, mut home) =
            redirecting(&[CAPTURING, captured(b"hello: "), captured(b"a\n"), END]);
        assert_eq!(run_with(&mut shell, &mut home, "hello a > h1"), "");
        assert_eq!(shell.state.status, 0);
        assert_eq!(run_with(&mut shell, &mut home, "cat h1"), "hello: a\n");
        // One read per answer, and none left over for the session to trip on.
        assert_eq!(
            requests(&mut shell.programs.sys),
            [ConsoleRequest::Capture, READ, READ, READ]
        );
        // The child got the console session only, as without `>`.
        assert_eq!(shell.programs.sys.spawned()[0].2, CHILD_GRANTS);
    }

    #[test]
    fn a_faulted_program_keeps_what_it_wrote_and_its_status() {
        let (mut shell, mut home) = redirecting(&[CAPTURING, captured(b"partial"), END]);
        assert_eq!(run_with(&mut shell, &mut home, "hello --fault >> f"), "");
        assert_eq!(shell.state.status, 134);
        assert_eq!(run_with(&mut shell, &mut home, "cat f"), "partial");
    }

    #[test]
    fn lost_output_is_reported_and_the_rest_kept() {
        let lost = Some(ConsoleEvent::CaptureEnd {
            lost: true,
            refused: false,
        });
        let (mut shell, mut home) = redirecting(&[CAPTURING, captured(b"x"), lost]);
        assert_eq!(
            run_with(&mut shell, &mut home, "hello > f"),
            "nsh: hello: some of its output was lost\n"
        );
        assert_eq!(run_with(&mut shell, &mut home, "cat f"), "x");
    }

    #[test]
    fn a_refused_capture_starts_nothing() {
        let refused = Some(ConsoleEvent::CaptureEnd {
            lost: false,
            refused: true,
        });
        let (mut shell, mut home) = redirecting(&[refused]);
        assert_eq!(
            run_with(&mut shell, &mut home, "hello > f"),
            "nsh: hello: cannot redirect its output\n"
        );
        assert_eq!(shell.state.status, STATUS_CANNOT_RUN);
        assert!(shell.programs.sys.spawned().is_empty());
    }

    #[test]
    fn output_past_the_file_limit_fails_the_redirection() {
        let chunk = [b'z'; 62];
        let chunks = DIRECTORY_MAX_ENTRY_BYTES as usize / chunk.len() + 1;
        let mut answers = alloc::vec![CAPTURING];
        answers.extend((0..chunks).map(|_| captured(&chunk)));
        answers.push(END);
        let (mut shell, mut home) = redirecting(&answers);
        assert_eq!(
            run_with(&mut shell, &mut home, "hello > big"),
            alloc::format!("nsh: big: {}\n", crate::files::TOO_LARGE)
        );
        assert_eq!(shell.state.status, 1);
        assert_eq!(run_with(&mut shell, &mut home, "cat big"), "");
    }

    #[test]
    fn a_missing_program_ends_the_capture_and_is_not_found() {
        let (mut shell, mut home) = redirecting(&[CAPTURING, None, END]);
        assert_eq!(
            run_with(&mut shell, &mut home, "nope > f"),
            "nsh: nope: command not found\n"
        );
        assert_eq!(
            requests(&mut shell.programs.sys),
            [ConsoleRequest::Capture, ConsoleRequest::EndCapture, READ]
        );
    }

    #[test]
    fn without_a_console_stream_a_redirected_program_is_not_started() {
        let mut shell = shell(SHELL_ROW);
        let mut home = FakeKernel::new();
        home.grant_directory(0x48, 0x004D_0000);
        shell.state.home = Some(clean_slate_runtime::storage::Folder::new(0x48, 0x004D_0000));
        assert_eq!(
            run_with(&mut shell, &mut home, "hello > f"),
            "nsh: hello: cannot redirect its output\n"
        );
        assert!(shell.programs.sys.spawned().is_empty());
    }

    #[test]
    fn a_shell_without_the_session_grant_is_refused_and_says_so() {
        let mut shell = shell(SpawnGrants::SPAWN.union(SpawnGrants::CONSOLE));
        let (out, status) = run_in(&mut shell, "hello");
        assert_eq!(out, "nsh: hello: permission denied\n");
        assert_eq!(status, STATUS_CANNOT_RUN);
        assert_eq!(
            shell.programs.sys.spawn_refusals(),
            [SpawnGrants::CONSOLE_SESSION]
        );
    }
}
