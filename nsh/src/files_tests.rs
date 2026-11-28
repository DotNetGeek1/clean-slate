//! The file commands and `>` / `>>` (#390) against the runtime's fake storage.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRY_BYTES;
use clean_slate_native_abi::status::STATUS_ENOSPC;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::Error;

use crate::files::describe;
use crate::parse::{parse, ErrorKind, SyntaxError};
use crate::shell::Shell;

const HOME: Directory = Directory::new(0x48, 0x004D_0000);

struct Home {
    shell: Shell,
    sys: FakeKernel,
}

impl Home {
    fn new() -> Self {
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x48, 0x004D_0000);
        let mut shell = Shell::new(7);
        shell.state.home = Some(HOME);
        Self { shell, sys }
    }

    /// Runs `line`: its output, and `$?`.
    fn run(&mut self, line: &str) -> (String, u8) {
        let mut out = Vec::new();
        let status = self.shell.run_line(line, &mut self.sys, &mut out);
        (String::from_utf8(out).unwrap(), status)
    }

    fn out(&mut self, line: &str) -> String {
        let (out, status) = self.run(line);
        assert_eq!(status, 0, "{line:?}: {out}");
        out
    }

    /// A machine reboot: everything not committed is lost, and the shell starts again.
    fn reboot(&mut self) {
        self.sys.restart_storage();
        self.shell = Shell::new(8);
        self.shell.state.home = Some(HOME);
    }
}

fn ok(out: &str) -> (String, u8) {
    (out.to_string(), 0)
}

#[test]
fn redirection_parses_with_and_without_blanks() {
    let script = parse("echo a >note b; echo c>>'my file'").unwrap();
    let first = &script.chains[0].commands[0];
    assert_eq!(first.words.len(), 3);
    let redirect = first.redirect.as_ref().unwrap();
    assert!(!redirect.append);
    assert_eq!(redirect.column, 8);
    let second = &script.chains[1].commands[0];
    assert!(second.redirect.as_ref().unwrap().append);
    let cases = [
        ("echo >", ErrorKind::MissingRedirectTarget, 6),
        ("echo > ; ls", ErrorKind::MissingRedirectTarget, 6),
        ("echo >> && ls", ErrorKind::MissingRedirectTarget, 6),
        ("echo > a > b", ErrorKind::SecondRedirect, 10),
    ];
    for (line, kind, column) in cases {
        assert_eq!(
            parse(line).unwrap_err(),
            SyntaxError { kind, column },
            "{line:?}"
        );
    }
}

#[test]
fn the_lane_steps_survive_a_reboot() {
    let mut home = Home::new();
    assert_eq!(home.run("echo hi > note"), ok(""));
    assert_eq!(home.run("cat note"), ok("hi\n"));
    assert_eq!(home.run("mv note n2"), ok(""));
    assert_eq!(home.run("ls"), ok("       3  n2\n"));
    home.reboot();
    assert_eq!(home.run("cat n2"), ok("hi\n"));
    assert_eq!(home.run("ls"), ok("       3  n2\n"));
}

#[test]
fn ls_lists_names_in_order_with_sizes() {
    let mut home = Home::new();
    assert_eq!(home.run("ls"), ok(""));
    home.out("echo hello > b; touch a; echo -n xy > c");
    assert_eq!(
        home.run("ls"),
        ok("       0  a\n       6  b\n       2  c\n")
    );
    assert_eq!(
        home.run("ls c nope"),
        ("       2  c\nnsh: ls: nope: no such file\n".to_string(), 1)
    );
}

#[test]
fn append_adds_and_overwrite_replaces() {
    let mut home = Home::new();
    home.out("echo one > f; echo two >> f");
    assert_eq!(home.run("cat f"), ok("one\ntwo\n"));
    home.out("echo x > f");
    assert_eq!(home.run("cat f"), ok("x\n"));
    // `>>` creates a missing file; a command with nothing but `>` empties one.
    home.out("echo new >> g");
    assert_eq!(home.run("cat g"), ok("new\n"));
    home.out("> g");
    assert_eq!(home.run("ls g"), ok("       0  g\n"));
    // Any builtin's output can go to a file.
    home.out("help ls > h");
    assert!(home.out("cat h").starts_with("  ls [file ...]"));
}

#[test]
fn errors_go_to_the_console_not_the_file() {
    let mut home = Home::new();
    assert_eq!(
        home.run("cat missing > out"),
        ("nsh: cat: missing: no such file\n".to_string(), 1)
    );
    assert_eq!(home.run("ls out"), ok("       0  out\n"));
    assert_eq!(
        home.run("nothing > out2"),
        ("nsh: nothing: command not found\n".to_string(), 127)
    );
}

#[test]
fn cat_concatenates_and_reports_each_missing_file() {
    let mut home = Home::new();
    home.out("echo a > x; echo b > y");
    assert_eq!(
        home.run("cat x nope y"),
        ("a\nnsh: cat: nope: no such file\nb\n".to_string(), 1)
    );
    assert_eq!(
        home.run("cat"),
        ("nsh: cat: usage: cat file ...\n".to_string(), 2)
    );
}

#[test]
fn rm_mv_and_cp() {
    let mut home = Home::new();
    home.out("echo data > a");
    assert_eq!(home.run("cp a b"), ok(""));
    assert_eq!(home.run("cat b"), ok("data\n"));
    // cp and mv replace the target.
    home.out("echo longer-old-bytes > c; cp a c");
    assert_eq!(home.run("cat c"), ok("data\n"));
    home.out("mv c a");
    assert_eq!(home.run("ls"), ok("       5  a\n       5  b\n"));
    assert_eq!(home.run("rm a b"), ok(""));
    assert_eq!(home.run("ls"), ok(""));
    assert_eq!(
        home.run("rm a"),
        ("nsh: rm: a: no such file\n".to_string(), 1)
    );
    assert_eq!(
        home.run("mv a b"),
        ("nsh: mv: a: no such file\n".to_string(), 1)
    );
    home.out("touch s");
    assert_eq!(
        home.run("cp s s"),
        ("nsh: cp: s: s is the same file\n".to_string(), 1)
    );
    assert_eq!(
        home.run("mv s"),
        ("nsh: mv: usage: mv from to\n".to_string(), 2)
    );
}

#[test]
fn cp_streams_a_file_larger_than_a_chunk() {
    let mut home = Home::new();
    let line = "0123456789abcdefghijklmnopqrstuvwxyz".repeat(8);
    home.out(&alloc::format!("echo {line} > big"));
    for _ in 0..5 {
        home.out("cat big big >> double; mv double big");
    }
    let size = (line.len() + 1) * 32;
    assert_eq!(home.run("ls big"), ok(&alloc::format!("{size:>8}  big\n")));
    home.out("cp big copy");
    home.reboot();
    assert_eq!(home.out("cat copy"), home.out("cat big"));
    assert_eq!(
        home.run("wc copy"),
        ok(&alloc::format!("{:>7} {:>7} {:>7} copy\n", 32, 32, size))
    );
}

#[test]
fn wc_counts_lines_words_and_bytes() {
    let mut home = Home::new();
    home.out("echo 'one two' > a; echo '  three  ' >> a; touch e");
    assert_eq!(
        home.run("wc a e"),
        ok("      2       3      18 a\n      0       0       0 e\n      2       3      18 total\n")
    );
}

#[test]
fn the_directory_limits_have_their_own_messages() {
    let mut home = Home::new();
    let long = "n".repeat(28);
    assert_eq!(
        home.run(&alloc::format!("touch {long}")),
        (
            alloc::format!("nsh: touch: {long}: name too long (the limit is 27 bytes)\n"),
            1
        )
    );
    assert_eq!(
        home.run(&alloc::format!("echo x > {}", "n".repeat(28))),
        (
            alloc::format!("nsh: {long}: name too long (the limit is 27 bytes)\n"),
            1
        )
    );
    assert_eq!(
        home.run("touch ."),
        ("nsh: touch: .: not a file name: \".\"\n".to_string(), 1)
    );
    for n in 0..15 {
        home.out(&alloc::format!("touch f{n}"));
    }
    assert_eq!(
        home.run("echo x > one-more"),
        (
            "nsh: one-more: the home directory is full (the limit is 15 files)\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("cp f0 one-more"),
        (
            "nsh: cp: f0: the home directory is full (the limit is 15 files)\n".to_string(),
            1
        )
    );
    // An existing name still takes writes.
    assert_eq!(home.run("echo x > f0"), ok(""));
}

#[test]
fn output_past_a_mebibyte_fails_and_leaves_the_file_as_it_was() {
    let mut home = Home::new();
    let chunk = "x".repeat(4095);
    // 256 lines of 4 KiB: exactly 1 MiB.
    home.out(&alloc::format!("set L={chunk}"));
    home.out("echo $L > f");
    for _ in 0..8 {
        home.out("cat f f >> g; mv g f");
    }
    assert_eq!(
        home.run("ls f"),
        ok(&alloc::format!("{DIRECTORY_MAX_ENTRY_BYTES:>8}  f\n"))
    );
    assert_eq!(
        home.run("echo more >> f"),
        (
            "nsh: f: file too large (the limit is 1 MiB)\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("cat f f > g"),
        (
            "nsh: g: file too large (the limit is 1 MiB)\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("ls"),
        ok(&alloc::format!(
            "{DIRECTORY_MAX_ENTRY_BYTES:>8}  f\n       0  g\n"
        ))
    );
}

#[test]
fn a_full_store_is_reported_and_commits_nothing() {
    let mut home = Home::new();
    home.out("echo keep > a");
    home.sys.set_object_budget(1024);
    let big = "y".repeat(2000);
    assert_eq!(
        home.run(&alloc::format!("echo {big} > a")),
        ("nsh: a: no space left in storage\n".to_string(), 1)
    );
    home.reboot();
    assert_eq!(home.run("cat a"), ok("keep\n"));
    assert_eq!(
        describe(Error::Failed(STATUS_ENOSPC)),
        "no space left in storage"
    );
}

#[test]
fn without_a_home_directory_the_commands_say_so() {
    let mut shell = Shell::new(7);
    let mut out = Vec::new();
    let status = shell.run_line("ls; echo hi > f", &mut FakeKernel::new(), &mut out);
    assert_eq!(status, 1);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "nsh: ls: no home directory (the shell was started without one)\n\
         nsh: f: no home directory (the shell was started without one)\n"
    );
}
