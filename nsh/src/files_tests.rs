//! The file commands and `>` / `>>` (#390) against the runtime's fake storage.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRY_BYTES;
use clean_slate_native_abi::object::{
    OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT, OBJECT_OP_REMOVE,
    OBJECT_OP_RENAME, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE_AT, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::{
    STATUS_EAGAIN, STATUS_EIO, STATUS_ENOSPC, STATUS_ESTALE, STATUS_ETIMEDOUT,
};
use clean_slate_native_abi::SYSCALL_NR_SHARED_BUFFER;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

use crate::files::describe;
use crate::parse::{parse, ErrorKind, SyntaxError};
use crate::shell::Shell;

const HOME: Folder = Folder::new(0x48, 0x004D_0000);
/// The line `ls` ends home's listing with: its Documents folder (#414), which the storage
/// service makes (#509).
const DOCS: &str = "       -  Documents/\n";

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
    assert_eq!(home.run("ls"), ok(&alloc::format!("       3  n2\n{DOCS}")));
    home.reboot();
    assert_eq!(home.run("cat n2"), ok("hi\n"));
    assert_eq!(home.run("ls"), ok(&alloc::format!("       3  n2\n{DOCS}")));
}

#[test]
fn ls_lists_names_in_order_with_sizes() {
    let mut home = Home::new();
    assert_eq!(home.run("ls"), ok(DOCS));
    home.out("echo hello > b; touch a; echo -n xy > c");
    assert_eq!(
        home.run("ls"),
        ok(&alloc::format!(
            "       0  a\n       6  b\n       2  c\n{DOCS}"
        ))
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
    assert_eq!(
        home.run("ls"),
        ok(&alloc::format!("       5  a\n       5  b\n{DOCS}"))
    );
    assert_eq!(home.run("rm a b"), ok(""));
    assert_eq!(home.run("ls"), ok(DOCS));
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

/// #509: names are the folder's, 1 to 32 bytes, and a folder holds more than the 15 files
/// a name table did.
#[test]
fn the_name_limit_has_its_own_message_and_a_folder_is_never_full() {
    let mut home = Home::new();
    let long = "n".repeat(33);
    assert_eq!(
        home.run(&alloc::format!("touch {long}")),
        (
            alloc::format!("nsh: touch: {long}: name too long (the limit is 32 bytes)\n"),
            1
        )
    );
    assert_eq!(
        home.run(&alloc::format!("echo x > {long}")),
        (
            alloc::format!("nsh: {long}: name too long (the limit is 32 bytes)\n"),
            1
        )
    );
    assert_eq!(
        home.run(&alloc::format!("touch {}", "n".repeat(32))),
        ok("")
    );
    assert_eq!(
        home.run("touch ."),
        ("nsh: touch: .: not a file name: \".\"\n".to_string(), 1)
    );
    for n in 0..20 {
        home.out(&alloc::format!("touch f{n}"));
    }
    assert_eq!(home.run("echo x > one-more"), ok(""));
    assert_eq!(home.run("cp f0 two-more"), ok(""));
    assert_eq!(home.out("ls").lines().count(), 24);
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
            "{DIRECTORY_MAX_ENTRY_BYTES:>8}  f\n       0  g\n{DOCS}"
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

/// #414: `Documents/` is a folder of its own under home, reached through home's capability.
#[test]
fn documents_is_a_folder_the_commands_reach_by_path() {
    use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
    let mut home = Home::new();
    assert_eq!(home.run("ls Documents"), ok(""));
    assert_eq!(home.run("echo doc > Documents/note.txt"), ok(""));
    assert_eq!(home.run("cat Documents/note.txt"), ok("doc\n"));
    assert_eq!(home.run("ls Documents"), ok("       4  note.txt\n"));
    assert_eq!(home.run("ls Documents/"), ok("       4  note.txt\n"));
    assert_eq!(
        home.run("ls Documents/note.txt"),
        ok("       4  Documents/note.txt\n")
    );
    // Home's own listing names the folder, not its files.
    assert_eq!(home.run("ls"), ok(DOCS));
    assert_eq!(
        home.run("wc Documents/note.txt"),
        ok("      1       1       4 Documents/note.txt\n")
    );
    // The file is a file of the Documents folder, committed.
    let documents = home.sys.fixed_folder(DOCUMENTS_DIRECTORY_ID);
    let note = home.sys.folder_children(documents)[0];
    assert_eq!(note.name(), b"note.txt");
    assert_eq!(home.sys.object_committed(note.id), Some(&b"doc\n"[..]));

    // Between home and the folder: cp copies, mv moves (one change, the same file), and
    // `Documents/` keeps the name.
    home.out("echo top > t; cp t Documents/");
    assert_eq!(home.run("cat Documents/t"), ok("top\n"));
    home.out("mv Documents/note.txt n");
    assert_eq!(home.run("cat n"), ok("doc\n"));
    let home_folder = home.sys.fixed_folder(0x004D_0000);
    assert!(home
        .sys
        .folder_children(home_folder)
        .iter()
        .any(|child| child.id == note.id && child.name() == b"n"));
    assert_eq!(home.run("ls Documents"), ok("       4  t\n"));
    home.out("mv n Documents/; rm t");
    assert_eq!(home.run("ls"), ok(DOCS));
    assert_eq!(home.run("ls Documents"), ok("       4  n\n       4  t\n"));
    home.out("mv Documents/n Documents/m");
    assert_eq!(home.run("cat Documents/m"), ok("doc\n"));

    home.reboot();
    assert_eq!(home.run("ls Documents"), ok("       4  m\n       4  t\n"));
}

#[test]
fn folder_paths_that_name_no_file_are_refused() {
    let mut home = Home::new();
    assert_eq!(
        home.run("cat Documents"),
        (
            "nsh: cat: Documents: Documents is a folder\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("touch Pictures/a"),
        (
            "nsh: touch: Pictures/a: no such folder: Pictures\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("touch Documents/a/b"),
        (
            "nsh: touch: Documents/a/b: not a file name: \"a/b\"\n".to_string(),
            1
        )
    );
    assert_eq!(
        home.run("echo x > Documents"),
        ("nsh: Documents: Documents is a folder\n".to_string(), 1)
    );
    assert_eq!(
        home.run("ls Documents/nope"),
        ("nsh: ls: Documents/nope: no such file\n".to_string(), 1)
    );
    // A folder is not a file to remove, move or copy.
    assert_eq!(
        home.run("rm Documents"),
        ("nsh: rm: Documents: Documents is a folder\n".to_string(), 1)
    );
    assert_eq!(
        home.run("mv Documents x"),
        ("nsh: mv: Documents: Documents is a folder\n".to_string(), 1)
    );
    assert_eq!(home.run("ls"), ok(DOCS));
}

/// The fake kernel, with the poll of the `nth` object request submitted (from 1) failing with
/// `status`. The store refuses that request whole, or (`staged`) carries it out first, as when
/// only its commit's outcome is not known.
pub(crate) struct FailedRequest<'a> {
    pub sys: &'a mut FakeKernel,
    pub nth: usize,
    pub status: u64,
    pub staged: bool,
}

impl Syscalls for FailedRequest<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        /// The id of a request the fake kernel never saw.
        const FAILED: u64 = 0x7230_0000;
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            self.nth = self.nth.wrapping_sub(1);
            if self.nth == 0 {
                if self.staged {
                    let request = self.sys.syscall(nr, args);
                    let poll = [OBJECT_SUBOP_POLL, request, 0, 0, u64::MAX, 0];
                    assert_eq!(self.sys.syscall(nr, poll), 0);
                }
                return FAILED;
            }
        }
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_POLL && args[1] == FAILED {
            return self.status;
        }
        self.sys.syscall(nr, args)
    }
}

/// #723: `rm` refused for space says so and that the file was kept, which it was; the names
/// after it are still removed. A failure whose outcome is not known, and a busy queue, keep
/// their own words and claim nothing about the file.
#[test]
fn rm_refused_for_space_says_the_file_has_been_kept() {
    let run = |home: &mut Home, line: &str, status: u64, staged: bool| {
        let mut out = Vec::new();
        let mut failing = FailedRequest {
            sys: &mut home.sys,
            // The path and the file are looked up, then the file is removed.
            nth: 3,
            status,
            staged,
        };
        let code = home.shell.run_line(line, &mut failing, &mut out);
        (String::from_utf8(out).unwrap(), code)
    };
    let mut home = Home::new();
    home.out("echo keep > a");
    assert_eq!(
        run(&mut home, "rm a", STATUS_ENOSPC, false),
        (
            "nsh: rm: a: Not enough free space to complete deletion. The file has been kept.\n"
                .to_string(),
            1
        )
    );
    home.reboot();
    assert_eq!(home.run("cat a"), ok("keep\n"));
    assert_eq!(home.run("rm a"), ok(""));

    for (status, words) in [
        (STATUS_EIO, "storage I/O error"),
        (STATUS_ESTALE, "the storage service is gone"),
        (STATUS_ETIMEDOUT, "storage timed out"),
    ] {
        home.out("echo gone > a");
        assert_eq!(
            run(&mut home, "rm a", status, true),
            (format!("nsh: rm: a: {words}\n"), 1)
        );
        assert_eq!(home.run("ls"), ok(DOCS));
    }

    home.out("echo keep > a");
    assert_eq!(
        run(&mut home, "rm a", STATUS_EAGAIN, false),
        ("nsh: rm: a: storage is busy\n".to_string(), 1)
    );
}

/// #826: `>` and `>>` look their file up again after the command: it writes to the file that has
/// the name then, from the length it has then, or not at all.
#[test]
fn a_redirection_looks_its_file_up_again_after_the_command() {
    let mut home = Home::new();
    home.out("echo one > log; echo a longer one > other");
    // The command put a new file there (#828): nothing of it is cut off.
    assert_eq!(
        home.run("cp other log >> log"),
        ("nsh: log: another file has this name now\n".to_string(), 1)
    );
    assert_eq!(home.out("cat log"), "a longer one\n");
    for redirect in [">", ">>"] {
        home.out("echo one > log; echo a longer one > other");
        assert_eq!(
            home.run(&alloc::format!("mv other log {redirect} log")),
            ("nsh: log: another file has this name now\n".to_string(), 1)
        );
        assert_eq!(home.out("cat log"), "a longer one\n");
        assert_eq!(
            home.run(&alloc::format!("rm log {redirect} log")),
            ("nsh: log: no such file\n".to_string(), 1)
        );
        assert_eq!(home.out("ls"), DOCS);
    }
}

/// #826: the limit is checked against the length the file has after the command.
#[test]
fn an_append_that_no_longer_fits_writes_nothing() {
    use crate::files::{RedirectFile, MAX_FILE_BYTES, TOO_LARGE};
    let mut home = Home::new();
    home.out("echo one > log");
    for (len, fits) in [(MAX_FILE_BYTES - 3, true), (MAX_FILE_BYTES - 2, false)] {
        let sys = &mut home.sys;
        let log = HOME.lookup(sys, b"log").unwrap();
        HOME.file(&log).truncate(sys, 4).unwrap();
        HOME.commit(sys).unwrap();
        let file = RedirectFile::open(Some(HOME), sys, "log", true).unwrap();
        HOME.file(&log).truncate(sys, len).unwrap();
        HOME.commit(sys).unwrap();
        let result = file.finish(sys, b"two");
        assert_eq!(
            result,
            if fits {
                Ok(())
            } else {
                Err(TOO_LARGE.to_string())
            }
        );
        let now = HOME.lookup(sys, b"log").unwrap().len;
        assert_eq!(now, if fits { MAX_FILE_BYTES } else { len });
    }
}

/// #826: storage crashed and lost what `log` had grown by; the command had the one error. The
/// append goes on from the length the file has now, and a copy says that it failed.
#[test]
fn after_a_storage_crash_nothing_is_said_to_be_written_that_is_not() {
    let mut home = Home::new();
    home.out("echo one > log; echo two > source");
    let log = HOME.lookup(&mut home.sys, b"log").unwrap();
    HOME.file(&log).write_at(&mut home.sys, 4, b"lost").unwrap();
    home.sys.crash_storage();
    assert_eq!(
        home.run("touch a >> log"),
        ("nsh: touch: a: storage I/O error\n".to_string(), 1)
    );
    assert_eq!(home.out("cat log"), "one\n");

    HOME.file(&log).write_at(&mut home.sys, 4, b"lost").unwrap();
    home.sys.crash_storage();
    assert_eq!(
        home.run("cp source log"),
        ("nsh: cp: source: storage I/O error\n".to_string(), 1)
    );
    home.out("cp source log");
    home.reboot();
    assert_eq!(home.out("cat log"), "two\n");
}

/// The requests `line` sends, which must work.
fn ops(home: &mut Home, line: &str) -> Vec<(u64, u64)> {
    let before = home.sys.object_requests().len();
    home.out(line);
    home.sys.object_requests()[before..]
        .iter()
        .map(|&(op, _, _, len)| (op, len))
        .collect()
}

/// #828: the requests of each way to write a file. What replaces an old file goes to a new one,
/// and one rename puts it in place; what loses no old byte goes in one request.
#[test]
fn a_file_is_replaced_by_one_rename_and_added_to_by_one_write() {
    const CREATE: u64 = OBJECT_OP_CREATE_FILE;
    const FIND: u64 = OBJECT_OP_LOOKUP;
    const WRITE: u64 = OBJECT_OP_WRITE_AT;
    const COMMIT: u64 = OBJECT_OP_COMMIT;
    let changes = |ops: &[(u64, u64)]| -> Vec<(u64, u64)> {
        let reads = [FIND, OBJECT_OP_READ_AT];
        let changing = ops.iter().filter(|(op, _)| !reads.contains(op));
        // The length of a name says nothing here.
        let bytes = |(op, len): &(u64, u64)| (*op, if *op == WRITE { *len } else { 0 });
        changing.map(bytes).collect()
    };
    let mut home = Home::new();
    home.out("echo -n 0123456789 > old; echo -n abc > new");
    let replaced = |len| {
        [
            (CREATE, 0),
            (OBJECT_OP_TRUNCATE, 0),
            (WRITE, len),
            (OBJECT_OP_RENAME, 0),
        ]
    };
    assert_eq!(changes(&ops(&mut home, "cp new old")), replaced(3));
    assert_eq!(changes(&ops(&mut home, "cp new made")), replaced(3));
    assert_eq!(changes(&ops(&mut home, "echo -n defg > old")), replaced(4));
    // The name is looked up right before the rename.
    let sent = ops(&mut home, "echo -n defg > old");
    assert_eq!(sent[sent.len() - 2].0, FIND);

    let once = |len| [(WRITE, len), (COMMIT, 0)];
    assert_eq!(changes(&ops(&mut home, "echo -n hi >> old")), once(2));
    home.out("touch empty");
    assert_eq!(changes(&ops(&mut home, "echo -n hi > empty")), once(2));
    home.out(&format!("set L={}", "x".repeat(4096)));
    let long = ops(&mut home, "echo -n $L$L >> old");
    assert_eq!(changes(&long), once(8192));
    assert_eq!(home.sys.live_buffers(), 0);
    // At most 128 KiB in one request.
    let most = "$L".repeat(32);
    let sent = ops(&mut home, &format!("echo -n {most} >> old"));
    assert_eq!(changes(&sent), once(131_072));
    let sent = ops(&mut home, &format!("echo -n x{most} >> old"));
    assert_eq!(
        sent.iter()
            .filter(|(op, _)| *op == OBJECT_OP_RENAME)
            .count(),
        1
    );
    // Without a buffer to have, more than a request holds by itself goes beside the file.
    home.sys
        .answer_next(SYSCALL_NR_SHARED_BUFFER, STATUS_ENOSPC);
    let sent = ops(&mut home, "echo -n $L >> new");
    assert!(sent.iter().any(|(op, _)| *op == OBJECT_OP_RENAME));
    home.reboot();
    assert_eq!(home.out("ls new"), "    4099  new\n");
    assert_eq!(
        home.out("ls old"),
        format!("{:>8}  old\n", 4 + 2 + 8192 + 2 * 131_072 + 1)
    );
    assert_eq!(home.out("ls").matches("saving").count(), 0);
}

/// #828: the first free name is taken, and a file that has one is the person's: never changed.
#[test]
fn a_file_named_like_the_shells_own_is_never_touched() {
    let mut home = Home::new();
    home.out("echo mine > .nsh-saving; echo old > f; echo new > g");
    home.out("cp g f; echo newer > g");
    assert_eq!(home.out("cat .nsh-saving f g"), "mine\nnew\nnewer\n");
    // The name can be the target too, there or not.
    home.out("cp g .nsh-saving; cp g .nsh-saving-2; echo x > .nsh-saving-2");
    assert_eq!(home.out("cat .nsh-saving .nsh-saving-2"), "newer\nx\n");
    for n in 3..10 {
        home.out(&format!("echo {n} > .nsh-saving-{n}"));
    }
    let before = home.out("ls");
    let taken = "the names .nsh-saving to .nsh-saving-9 are all taken in the home folder: \
                 remove those files with rm";
    assert_eq!(home.run("cp g f"), (format!("nsh: cp: g: {taken}\n"), 1));
    assert_eq!(home.run("echo x > f"), (format!("nsh: f: {taken}\n"), 1));
    assert_eq!(home.out("ls"), before);
    assert_eq!(home.out("cat f"), "new\n");
    home.out("rm .nsh-saving-5; cp g f");
    assert_eq!(home.out("cat f"), "newer\n");
}

/// #828: no room for the new file while the old one is there. Where the new bytes would not fit in
/// the old one's place either, the old file is not the reason, and the message does not say so.
#[test]
fn without_room_beside_it_the_old_file_is_kept_and_named() {
    const OLD: usize = 600;
    let mut home = Home::new();
    home.out(&format!("echo -n {} > f", "o".repeat(OLD)));
    let refused = "not enough free space to replace f safely; it is unchanged";
    for (free, len, message) in [
        (1000, 1000, None),
        (999, 1000, Some(refused)),
        // In place it would grow by 400.
        (400, 1000, Some(refused)),
        (399, 1000, Some("no space left in storage")),
        // Not longer than the old file: it would always fit in its place.
        (0, OLD, Some(refused)),
        (99, 100, Some(refused)),
    ] {
        let new = "n".repeat(len);
        home.sys.set_object_budget(OLD + free);
        let (out, status) = home.run(&format!("echo -n {new} > f"));
        assert_eq!(home.out("ls").lines().count(), 2, "{free} {len}");
        home.reboot();
        let held = home.out("cat f");
        match message {
            Some(message) => {
                assert_eq!((out, status), (format!("nsh: f: {message}\n"), 1));
                assert_eq!(held, "o".repeat(OLD), "{free} {len}");
            }
            None => {
                assert_eq!((out, status, held), (String::new(), 0, new));
                home.sys.set_object_budget(usize::MAX);
                home.out(&format!("echo -n {} > f", "o".repeat(OLD)));
            }
        }
    }
}

/// #828: one failed request at a time, refused whole or carried out without the commit: the old
/// file or the new one, and nothing else is left that the message does not name.
#[test]
fn a_failed_request_of_a_copy_leaves_the_old_file_or_the_new_one() {
    let mut home = Home::new();
    home.out("echo old > f; echo new > g");
    let sent = ops(&mut home, "cp g f");
    let rename = sent.len();
    assert_eq!(sent[rename - 1].0, OBJECT_OP_RENAME);
    for nth in 1..=rename {
        for status in [STATUS_EAGAIN, STATUS_EIO, STATUS_ESTALE, STATUS_ENOSPC] {
            home.out("rm f; echo old > f");
            let mut out = Vec::new();
            let mut failing = FailedRequest {
                sys: &mut home.sys,
                nth,
                status,
                staged: false,
            };
            let code = home.shell.run_line("cp g f", &mut failing, &mut out);
            let out = String::from_utf8(out).unwrap();
            assert_eq!(code, 1, "{nth} {status:#x}: {out}");
            assert_eq!(home.out("cat f"), "old\n", "{nth} {status:#x}: {out}");
            assert!(!home.out("ls").contains("saving"), "{nth} {status:#x}");
        }
    }
    // The rename was done and only its commit failed: one commit more, and the copy is there.
    home.out("rm f; echo old > f");
    let mut out = Vec::new();
    let mut failing = FailedRequest {
        sys: &mut home.sys,
        nth: rename,
        status: STATUS_EIO,
        staged: true,
    };
    let code = home.shell.run_line("cp g f", &mut failing, &mut out);
    assert_eq!((code, out.len()), (0, 0));
    assert_eq!(home.out("cat f"), "new\n");
}

type Act = fn(&mut FakeKernel);

/// The fake kernel, in which another program acts right before the `nth` request (from 1).
struct Meanwhile<'a> {
    sys: &'a mut FakeKernel,
    nth: usize,
    act: Act,
}

impl Syscalls for Meanwhile<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
            self.nth = self.nth.wrapping_sub(1);
            if self.nth == 0 {
                (self.act)(self.sys);
            }
        }
        self.sys.syscall(nr, args)
    }
}

/// #828: nothing proves that a file is not there when it cannot be looked up, so it is named.
#[test]
fn a_new_file_that_may_have_been_made_is_named() {
    let mut home = Home::new();
    home.out("echo old > f; echo new > g");
    let sent = ops(&mut home, "cp g f");
    home.out("rm f; echo old > f");
    let create = |(op, _): &(u64, u64)| *op == OBJECT_OP_CREATE_FILE;
    let mut out = Vec::new();
    let mut meanwhile = Meanwhile {
        sys: &mut home.sys,
        nth: sent.iter().position(create).unwrap() + 1,
        // The file is made, and the answer is an error; then storage is busy for the look-up.
        act: |sys| {
            HOME.create_file(sys, b".nsh-saving").unwrap();
            sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EIO);
            sys.answer_next(SYSCALL_NR_CAP_OBJECT, STATUS_EAGAIN);
        },
    };
    let code = home.shell.run_line("cp g f", &mut meanwhile, &mut out);
    let named = "nsh: cp: g: storage I/O error (.nsh-saving may be left in the home folder; rm \
                 removes it)\n";
    assert_eq!(
        (String::from_utf8(out).unwrap(), code),
        (named.to_string(), 1)
    );
    assert_eq!(home.out("cat f"), "old\n");
    assert!(home.out("ls").contains(".nsh-saving"));
}

/// #828: after storage's one refusal, empty output to a file works again.
#[test]
fn empty_output_works_after_a_refusal() {
    for redirect in [">", ">>"] {
        let mut home = Home::new();
        home.out("touch empty; echo one > log");
        let log = HOME.lookup(&mut home.sys, b"log").unwrap();
        HOME.file(&log).write_at(&mut home.sys, 4, b"lost").unwrap();
        home.sys.crash_storage();
        assert_eq!(home.run("touch a").1, 1, "the refusal");
        assert_eq!(home.run(&format!("echo -n {redirect} empty")), ok(""));
    }
}

/// #828: a source that gets shorter while it is copied leaves no copy padded with zeros, and a
/// new file that is taken away meanwhile is not looked for under another's name.
#[test]
fn a_copy_disturbed_by_another_program_fails_and_keeps_the_old_file() {
    let shorten = |sys: &mut FakeKernel| {
        let source = HOME.lookup(sys, b"g").unwrap();
        HOME.file(&source).truncate(sys, 1).unwrap();
        HOME.commit(sys).unwrap();
    };
    // And storage crashes with something staged: the first removal of the new file is refused.
    let shorten_and_crash = |sys: &mut FakeKernel| {
        let source = HOME.lookup(sys, b"g").unwrap();
        HOME.file(&source).truncate(sys, 1).unwrap();
        HOME.commit(sys).unwrap();
        HOME.file(&source).truncate(sys, 0).unwrap();
        sys.crash_storage();
    };
    let take = |sys: &mut FakeKernel| {
        HOME.rename(sys, b".nsh-saving", HOME, b"taken").unwrap();
        HOME.create_file(sys, b".nsh-saving").unwrap();
    };
    let cases: [(u64, Act, &str, &str); 3] = [
        (
            OBJECT_OP_READ_AT,
            shorten,
            "the file got shorter while it was read",
            "       4  f\n       1  g\n",
        ),
        (
            OBJECT_OP_READ_AT,
            shorten_and_crash,
            "the file got shorter while it was read",
            "       4  f\n       1  g\n",
        ),
        (
            OBJECT_OP_RENAME,
            take,
            ".nsh-saving was moved or removed meanwhile",
            "       0  .nsh-saving\n       4  f\n       4  g\n       4  taken\n",
        ),
    ];
    for (op, act, message, left) in cases {
        let mut home = Home::new();
        home.out("echo old > f; echo new > g");
        let sent = ops(&mut home, "cp g f");
        home.out("rm f; echo old > f");
        let at = sent.iter().position(|(sent, _)| *sent == op).unwrap();
        let mut out = Vec::new();
        let mut meanwhile = Meanwhile {
            sys: &mut home.sys,
            // The look-up before the rename is where the new file is missed.
            nth: if op == OBJECT_OP_RENAME { at } else { at + 1 },
            act,
        };
        let code = home.shell.run_line("cp g f", &mut meanwhile, &mut out);
        assert_eq!(
            (String::from_utf8(out).unwrap(), code),
            (format!("nsh: cp: g: {message}\n"), 1)
        );
        assert_eq!(home.out("cat f"), "old\n");
        assert_eq!(home.out("ls"), format!("{left}{DOCS}"));
        assert!(!sent.iter().any(|(op, _)| *op == OBJECT_OP_REMOVE));
    }
}
