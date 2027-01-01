//! `app install`, `app inspect`, `app list` and `app remove` (#447) against the runtime's fake
//! storage: the command parsing, the install record each install writes, the names and program
//! numbers it gives, what a reboot keeps, what a crash part way leaves, and two shells
//! installing at once.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::apps::{
    InstallRecord, ProgramMark, APPS_DIRECTORY_ID, APPS_MAX_BYTES, INSTALL_RECORD_BYTES,
    PROGRAM_MARK_FILE,
};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_native_abi::object::{
    OBJECT_OP_CREATE_FILE, OBJECT_OP_LIST, OBJECT_OP_READ_AT, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::status::{STATUS_EIO, STATUS_ENOENT};
use clean_slate_package::{encode, GrantId, LoadSpec, ManifestSpec, Package, Segment, Version};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::Syscalls;

use crate::app::{grant_bit, grant_list, hex, parse_app, AppCommand, APP};
use crate::shell::{Shell, STATUS_USAGE};

const HOME: Folder = Folder::new(0x48, HOME_DIRECTORY_ID);
const APPS: Folder = Folder::new(0x4B, APPS_DIRECTORY_ID);

fn args(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_string).collect()
}

/// A package named `name` asking for `grants`, with a small valid image whose bytes start
/// with `seed`, so two packages of one name can differ.
fn package_with(name: &str, grants: &[GrantId], seed: u8) -> Vec<u8> {
    let image: Vec<u8> = (0..0x200u32)
        .map(|index| (index as u8).wrapping_add(seed))
        .collect();
    encode(
        &ManifestSpec {
            name,
            version: Version {
                major: 1,
                minor: 2,
                patch: 3,
            },
            has_window: false,
            heap_pages: 16,
            grants,
        },
        &LoadSpec {
            load_base: 0x0000_4000_0000_0000,
            entry_offset: 0,
            stack_pages: 4,
            segments: &[Segment {
                offset_from_base: 0,
                file_offset: 0,
                filesz: 0x200,
                memsz: 0x1000,
                flags: clean_slate_package::SEGMENT_R | clean_slate_package::SEGMENT_X,
            }],
        },
        &image,
    )
    .unwrap()
}

fn package(name: &str, grants: &[GrantId]) -> Vec<u8> {
    package_with(name, grants, 0)
}

/// #563: what `inspect` and `install` print for the memory [`package_with`]'s packages ask for.
const MEMORY: &str = "memory: heap 16 pages (64 KiB), stack 4 pages (16 KiB)\n";
/// #563: what `list` prints for the memory their record approved.
const LISTED_MEMORY: &str = "  memory: heap 16 pages (64 KiB), stack 4 pages (16 KiB)\n";

/// A package like [`package_with`] asking for `heap_pages` and `stack_pages`.
fn package_asking(name: &str, heap_pages: u32, stack_pages: u32) -> Vec<u8> {
    encode(
        &ManifestSpec {
            name,
            version: Version {
                major: 1,
                minor: 0,
                patch: 0,
            },
            has_window: false,
            heap_pages,
            grants: &[],
        },
        &LoadSpec {
            load_base: 0x0000_4000_0000_0000,
            entry_offset: 0,
            stack_pages,
            segments: &[Segment {
                offset_from_base: 0,
                file_offset: 0,
                filesz: 0x10,
                memsz: 0x1000,
                flags: clean_slate_package::SEGMENT_R | clean_slate_package::SEGMENT_X,
            }],
        },
        &[0; 0x10],
    )
    .unwrap()
}

fn sha(bytes: &[u8]) -> String {
    hex(Package::parse(bytes).unwrap().sha256())
}

/// Writes `bytes` as all of file `name` in `folder`, creating it, and commits.
fn put_in(sys: &mut FakeKernel, folder: Folder, name: &[u8], bytes: &[u8]) {
    let file = match folder.lookup(sys, name) {
        Ok(file) => file,
        Err(_) => folder.create_file(sys, name).unwrap(),
    };
    folder.file(&file).write_at(sys, 0, bytes).unwrap();
    folder
        .file(&file)
        .truncate(sys, bytes.len() as u64)
        .unwrap();
    folder.commit(sys).unwrap();
}

/// The fake kernel, with `hook` run once on it right before the first object request that
/// follows a listing: in `app install`, the moment between reading the apps folder and
/// claiming the name, where another shell may act.
struct Racing<'a> {
    sys: &'a mut FakeKernel,
    hook: Option<Hook<'a>>,
}

/// What the other shell does, once.
type Hook<'a> = Box<dyn FnOnce(&mut FakeKernel) + 'a>;

impl Syscalls for Racing<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let after_list = self
            .sys
            .object_requests()
            .last()
            .is_some_and(|request| request.0 == OBJECT_OP_LIST);
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT && after_list {
            if let Some(hook) = self.hook.take() {
                hook(self.sys);
            }
        }
        self.sys.syscall(nr, args)
    }
}

struct Machine {
    shell: Shell,
    sys: FakeKernel,
    pid: u64,
}

impl Machine {
    fn new() -> Self {
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x48, HOME_DIRECTORY_ID);
        sys.grant_directory(0x4B, APPS_DIRECTORY_ID);
        let mut machine = Self {
            shell: Shell::new(7),
            sys,
            pid: 7,
        };
        machine.start_shell(true);
        machine
    }

    fn start_shell(&mut self, installer: bool) {
        self.pid += 1;
        self.shell = Shell::new(self.pid);
        self.shell.state.commands.register(APP);
        self.shell.state.home = Some(HOME);
        self.shell.state.apps = installer.then_some(APPS);
    }

    /// Puts `bytes` in home as file `name`, committed.
    fn put(&mut self, name: &str, bytes: &[u8]) {
        put_in(&mut self.sys, HOME, name.as_bytes(), bytes);
    }

    fn run(&mut self, line: &str) -> (String, u8) {
        let mut out = Vec::new();
        let status = self.shell.run_line(line, &mut self.sys, &mut out);
        (String::from_utf8(out).unwrap(), status)
    }

    /// Runs `line` with `hook` acting as another shell between the listing and the claim.
    fn race(&mut self, line: &str, hook: impl FnOnce(&mut FakeKernel) + 'static) -> (String, u8) {
        let mut out = Vec::new();
        let mut racing = Racing {
            sys: &mut self.sys,
            hook: Some(Box::new(hook)),
        };
        let status = self.shell.run_line(line, &mut racing, &mut out);
        assert!(racing.hook.is_none(), "the race never happened");
        (String::from_utf8(out).unwrap(), status)
    }

    /// The names in the apps folder, sorted.
    fn apps_files(&mut self) -> Vec<String> {
        let folder = self.sys.fixed_folder(APPS_DIRECTORY_ID);
        let mut names: Vec<String> = self
            .sys
            .folder_children(folder)
            .iter()
            .map(|child| String::from_utf8_lossy(child.name()).into_owned())
            .collect();
        names.sort();
        names
    }

    /// The names of the apps' files, without the program mark.
    fn app_files(&mut self) -> Vec<String> {
        let mark = String::from_utf8_lossy(PROGRAM_MARK_FILE).into_owned();
        self.apps_files()
            .into_iter()
            .filter(|name| *name != mark)
            .collect()
    }

    /// The committed install record of `name`.
    fn record(&mut self, name: &str) -> InstallRecord {
        let file = APPS
            .lookup(&mut self.sys, format!("{name}.app").as_bytes())
            .unwrap();
        let mut bytes = [0u8; INSTALL_RECORD_BYTES];
        assert_eq!(
            APPS.file(&file).read_at(&mut self.sys, 0, &mut bytes),
            Ok(INSTALL_RECORD_BYTES)
        );
        assert_eq!(
            self.sys.object_committed(file.id),
            Some(&bytes[..]),
            "the record is committed"
        );
        InstallRecord::decode(&bytes).unwrap()
    }

    /// The committed program mark.
    fn mark(&mut self) -> Option<ProgramMark> {
        let file = APPS.lookup(&mut self.sys, PROGRAM_MARK_FILE).ok()?;
        ProgramMark::decode(self.sys.object_committed(file.id)?)
    }

    /// Installs `name`, asking for nothing, from a home file of its own.
    fn install(&mut self, name: &str) -> u16 {
        self.put(&format!("{name}.pkg"), &package(name, &[]));
        let (out, status) = self.run(&format!("app install {name}.pkg"));
        assert_eq!(status, 0, "{out}");
        self.record(name).program
    }
}

#[test]
fn the_subcommands_and_their_arguments_parse() {
    assert_eq!(
        parse_app(&args("app install greeter.csapp")),
        Ok(AppCommand::Install {
            file: "greeter.csapp".to_string(),
            allow: None,
            sha256: None,
        })
    );
    let hash = [0xAB; 32];
    let both = Ok(AppCommand::Install {
        file: "Documents/greeter.csapp".to_string(),
        allow: Some(grant_bit(GrantId::Console) | grant_bit(GrantId::Spawn)),
        sha256: Some(hash),
    });
    let pin = "AB".repeat(32);
    assert_eq!(
        parse_app(&args(&format!(
            "app install Documents/greeter.csapp --allow Console,Spawn --sha256 {pin}"
        ))),
        both
    );
    assert_eq!(
        parse_app(&args(&format!(
            "app install --sha256 {} --allow Spawn,Console Documents/greeter.csapp",
            pin.to_lowercase()
        ))),
        both
    );
    assert_eq!(
        parse_app(&args("app install a --allow none")),
        Ok(AppCommand::Install {
            file: "a".to_string(),
            allow: Some(0),
            sha256: None,
        })
    );
    assert_eq!(
        parse_app(&args("app inspect a")),
        Ok(AppCommand::Inspect {
            file: "a".to_string()
        })
    );
    assert_eq!(
        parse_app(&args("app list")),
        Ok(AppCommand::List { verbose: false })
    );
    assert_eq!(
        parse_app(&args("app list -v")),
        Ok(AppCommand::List { verbose: true })
    );
    assert_eq!(
        parse_app(&args("app remove greeter")),
        Ok(AppCommand::Remove {
            name: "greeter".to_string()
        })
    );
    for (line, message) in [
        ("app", "usage: app install"),
        ("app frob", "no subcommand frob"),
        ("app install", "usage: app install FILE"),
        ("app install a b", "usage: app install FILE"),
        ("app install a --allow", "usage: app install FILE"),
        (
            "app install a --allow Console --allow none",
            "--allow given twice",
        ),
        (
            "app install a --allow Console,Disk",
            "no grant named \"Disk\"",
        ),
        ("app install a --allow Console,", "no grant named \"\""),
        ("app install a --force", "unknown option --force"),
        ("app install a --sha256", "usage: app install FILE"),
        ("app install a --sha256 abc", "not a SHA-256"),
        ("app inspect", "usage: app inspect FILE"),
        ("app inspect a b", "usage: app inspect FILE"),
        ("app list everything", "usage: app list"),
        ("app remove", "usage: app remove NAME"),
        ("app remove a b", "usage: app remove NAME"),
        ("app remove a/b", "not an app name"),
        ("app remove abcdefghijklmnopqrstuvwxyz0", "not an app name"),
    ] {
        let error = parse_app(&args(line)).unwrap_err();
        assert!(error.contains(message), "{line:?}: {error}");
    }
    let wrong = format!("app install a --sha256 {}zz", "0".repeat(62));
    assert!(parse_app(&args(&wrong))
        .unwrap_err()
        .contains("not a SHA-256"));
    // N6: `from_str_radix` would take a sign; a pin is 64 hex digits and nothing else.
    for bad in [
        "+f".repeat(32),
        format!("+{}", "0".repeat(63)),
        "-f".repeat(32),
    ] {
        let line = format!("app install a --sha256 {bad}");
        assert!(
            parse_app(&args(&line))
                .unwrap_err()
                .contains("not a SHA-256"),
            "{bad}"
        );
    }
    assert_eq!(grant_list(0), "none");
    assert_eq!(
        grant_list(grant_bit(GrantId::Spawn) | grant_bit(GrantId::Console)),
        "Console,Spawn"
    );
}

#[test]
fn a_usage_error_changes_nothing_and_is_status_2() {
    let mut machine = Machine::new();
    let (out, status) = machine.run("app install");
    assert_eq!(status, STATUS_USAGE);
    assert!(out.starts_with("nsh: app: usage"), "{out}");
    assert!(machine.apps_files().is_empty());
}

/// The install record says what was asked for, what was allowed, the program number, the
/// package's hash and length; the package is copied byte for byte; both survive a reboot.
#[test]
fn install_writes_the_package_and_its_record_and_both_survive_a_reboot() {
    let mut machine = Machine::new();
    let greeter = package("greeter", &[GrantId::Console, GrantId::Spawn]);
    let hash = sha(&greeter);
    machine.put("greeter.csapp", &greeter);

    // Grants asked for and not decided: nothing is installed, and the refusal gives both
    // choices, each pinned to what was shown.
    let (out, status) = machine.run("app install greeter.csapp");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        format!(
            "greeter 1.2.3 asks for: Console,Spawn\nsha256: {hash}\n{MEMORY}\
             greeter asks for Console,Spawn; nothing is allowed unless --allow lists it:\n\
             to deny them all: app install greeter.csapp --allow none --sha256 {hash}\n\
             to allow them all: app install greeter.csapp --allow Console,Spawn --sha256 {hash}\n\
             nsh: app: nothing was installed: decide greeter's grants with --allow\n"
        )
    );
    assert!(machine.apps_files().is_empty());

    let (out, status) = machine.run(&format!(
        "app install greeter.csapp --allow Console --sha256 {hash}"
    ));
    assert_eq!(status, 0, "{out}");
    assert_eq!(
        out,
        format!(
            "greeter 1.2.3 asks for: Console,Spawn\nsha256: {hash}\n{MEMORY}\
             allowed: Console\ndenied: Spawn\ninstalled greeter as program 0x8000\n"
        )
    );
    assert_eq!(
        machine.apps_files(),
        ["greeter.app", "greeter.csapp", "programs.next"]
    );
    let record = machine.record("greeter");
    let parsed = Package::parse(&greeter).unwrap();
    assert_eq!(record.name(), b"greeter");
    assert_eq!(record.program, 0x8000);
    assert_eq!(record.version, [1, 2, 3]);
    assert_eq!(
        record.requested,
        grant_bit(GrantId::Console) | grant_bit(GrantId::Spawn)
    );
    assert_eq!(record.allowed, grant_bit(GrantId::Console));
    assert_eq!(record.package_len as usize, greeter.len());
    assert_eq!(&record.package_sha256[..], parsed.sha256());
    assert_eq!(machine.mark(), Some(ProgramMark::after(0x8000)));
    let copied = APPS.lookup(&mut machine.sys, b"greeter.csapp").unwrap();
    assert_eq!(machine.sys.object_committed(copied.id), Some(&greeter[..]));

    let listing = format!(
        "greeter 1.2.3 program 0x8000 sha256 {}\n  allowed: Console; denied: Spawn\n{LISTED_MEMORY}",
        &hash[..16]
    );
    assert_eq!(machine.run("app list"), (listing.clone(), 0));
    assert_eq!(
        machine.run("app list -v").0,
        format!(
            "greeter 1.2.3 program 0x8000 sha256 {hash}\n  allowed: Console; denied: Spawn\n{LISTED_MEMORY}"
        )
    );

    machine.sys.restart_storage();
    machine.start_shell(true);
    assert_eq!(machine.run("app list"), (listing, 0));
    assert_eq!(machine.record("greeter"), record);
}

/// `--sha256` pins the package that was inspected: a file that changed since is refused.
#[test]
fn inspect_shows_the_hash_and_a_changed_package_is_refused_by_its_pin() {
    let mut machine = Machine::new();
    let first = package_with("greeter", &[GrantId::Console], 0);
    let hash = sha(&first);
    machine.put("greeter.csapp", &first);
    let (out, status) = machine.run("app inspect greeter.csapp");
    assert_eq!(status, 0, "{out}");
    assert_eq!(
        out,
        format!(
            "greeter 1.2.3 asks for: Console\nsha256: {hash}\n{MEMORY}{} bytes\n\
             greeter asks for Console; nothing is allowed unless --allow lists it:\n\
             to deny them all: app install greeter.csapp --allow none --sha256 {hash}\n\
             to allow them all: app install greeter.csapp --allow Console --sha256 {hash}\n",
            first.len()
        )
    );
    assert!(machine.apps_files().is_empty(), "inspect writes nothing");

    // The file is replaced after it was inspected.
    machine.put(
        "greeter.csapp",
        &package_with("greeter", &[GrantId::Console], 1),
    );
    let (out, status) = machine.run(&format!(
        "app install greeter.csapp --allow Console --sha256 {hash}"
    ));
    assert_eq!(status, 1);
    assert!(
        out.ends_with("nsh: app: package changed: hash mismatch; nothing was installed\n"),
        "{out}"
    );
    assert!(machine.apps_files().is_empty());
    // Inspect works without the installer grant: it only reads home.
    machine.start_shell(false);
    assert_eq!(machine.run("app inspect greeter.csapp").1, 0);
}

/// M1: a name the system uses, or one the apps folder holds under any case, is refused.
#[test]
fn built_in_and_taken_names_are_refused_ignoring_case() {
    let mut machine = Machine::new();
    for (name, file) in [("hello", "h1"), ("NSH", "h2"), ("Terminal", "h3")] {
        machine.put(file, &package(name, &[]));
        let (out, status) = machine.run(&format!("app install {file}"));
        assert_eq!(status, 1);
        assert!(
            out.ends_with(&format!("nsh: app: {name}: name taken by a built-in\n")),
            "{out}"
        );
    }
    assert!(machine.apps_files().is_empty());
    machine.install("greeter");
    machine.put("upper", &package("Greeter", &[]));
    let (out, status) = machine.run("app install upper");
    assert_eq!(status, 1);
    assert!(
        out.contains("Greeter: the apps folder already holds greeter; remove it first"),
        "{out}"
    );
    let (out, status) = machine.run("app install greeter.pkg");
    assert_eq!(status, 1);
    assert!(out.contains("already holds greeter"), "{out}");
    assert_eq!(machine.app_files(), ["greeter.app", "greeter.csapp"]);
}

/// M2: numbers only go up: a removed app's number is never given to the next install, even
/// when the removed app had the highest one.
#[test]
fn program_numbers_are_never_reused_after_a_remove() {
    let mut machine = Machine::new();
    assert_eq!(machine.install("one"), 0x8000);
    assert_eq!(machine.install("two"), 0x8001);
    assert_eq!(
        machine.run("app remove two"),
        ("removed two\n".to_string(), 0)
    );
    assert_eq!(
        machine.run("app remove one"),
        ("removed one\n".to_string(), 0)
    );
    assert_eq!(machine.apps_files(), ["programs.next"], "the mark stays");
    assert_eq!(machine.install("three"), 0x8002);
    // Reinstalling a removed name gets a new number too.
    assert_eq!(machine.install("one"), 0x8003);
    assert_eq!(machine.mark(), Some(ProgramMark::after(0x8003)));
}

/// M2: a missing or damaged mark falls back to one past the highest record, so it never
/// gives an installed app's number again.
#[test]
fn a_missing_or_damaged_mark_falls_back_to_the_records() {
    let mut machine = Machine::new();
    machine.install("one");
    machine.install("two");
    APPS.remove(&mut machine.sys, PROGRAM_MARK_FILE).unwrap();
    assert_eq!(machine.install("three"), 0x8002);
    put_in(&mut machine.sys, APPS, PROGRAM_MARK_FILE, b"not a mark");
    assert_eq!(machine.install("four"), 0x8003);
    // A mark behind the records (written by an older install) is passed by them.
    put_in(
        &mut machine.sys,
        APPS,
        PROGRAM_MARK_FILE,
        &ProgramMark::after(0x8000).encode(),
    );
    assert_eq!(machine.install("five"), 0x8004);
    // Exhausted: every number has been given on this store.
    put_in(
        &mut machine.sys,
        APPS,
        PROGRAM_MARK_FILE,
        &ProgramMark::after(u16::MAX).encode(),
    );
    machine.put("six.pkg", &package("six", &[]));
    let (out, status) = machine.run("app install six.pkg");
    assert_eq!(status, 1);
    assert!(
        out.ends_with(
            "nsh: app: every program number has been given on this store; no app can be \
             installed; nothing was installed\n"
        ),
        "{out}"
    );
    assert!(APPS.lookup(&mut machine.sys, b"six.app").is_err());
}

/// M2, L3: an install that stopped after each step leaves its name held and listed as
/// damaged, never a reused number; `remove` clears it and a new install gets a new number.
#[test]
fn a_crash_between_the_steps_never_reuses_a_number() {
    let mut machine = Machine::new();
    assert_eq!(machine.install("one"), 0x8000);
    // Stopped after the claim and the mark (steps 1 and 2): an empty record.
    APPS.create_file(&mut machine.sys, b"half.app").unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    put_in(
        &mut machine.sys,
        APPS,
        PROGRAM_MARK_FILE,
        &ProgramMark::after(0x8001).encode(),
    );
    machine.sys.restart_storage();
    machine.start_shell(true);
    let listed = machine.run("app list").0;
    assert!(
        listed.contains("half: damaged: empty install record (an install that did not finish)"),
        "{listed}"
    );
    machine.put("half.pkg", &package("half", &[]));
    let (out, status) = machine.run("app install half.pkg");
    assert_eq!(status, 1);
    assert!(out.contains("already holds half"), "{out}");
    // Stopped after the package too (step 3).
    put_in(&mut machine.sys, APPS, b"half.csapp", &package("half", &[]));
    assert!(machine
        .run("app list")
        .0
        .contains("half: damaged: empty install record"));
    assert_eq!(
        machine.run("app remove half"),
        ("removed half\n".to_string(), 0)
    );
    assert_eq!(
        machine.install("half"),
        0x8002,
        "0x8001 was skipped, not reused"
    );
}

/// L3: an app is listed as installed only when its package is there with the record's
/// length and hash.
#[test]
fn list_checks_each_package_against_its_record() {
    let mut machine = Machine::new();
    machine.install("aa");
    machine.install("bb");
    machine.install("cc");
    // aa's package changed in place, same length.
    let aa = APPS.lookup(&mut machine.sys, b"aa.csapp").unwrap();
    APPS.file(&aa)
        .write_at(&mut machine.sys, 200, b"X")
        .unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    // bb's package lost a byte.
    let bb = APPS.lookup(&mut machine.sys, b"bb.csapp").unwrap();
    APPS.file(&bb)
        .truncate(&mut machine.sys, bb.len - 1)
        .unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    // A package without a record.
    put_in(&mut machine.sys, APPS, b"dd.csapp", &package("dd", &[]));
    let (out, status) = machine.run("app list");
    assert_eq!(status, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "aa: damaged: package damaged (HashMismatch)");
    assert_eq!(
        lines[1],
        "bb: damaged: package length differs from its record"
    );
    assert!(
        lines[2].starts_with("cc 1.2.3 program 0x8002 sha256 "),
        "{out}"
    );
    // cc's two lines: its grants, then (#563) its approved memory.
    assert_eq!(lines[5], "dd: damaged: package without an install record");
    // A package replaced by another valid package of the same length: its hash differs.
    let other = package_with("cc", &[], 7);
    put_in(&mut machine.sys, APPS, b"cc.csapp", &other);
    assert!(machine
        .run("app list")
        .0
        .contains("cc: damaged: package changed: hash mismatch"));
    APPS.remove(&mut machine.sys, b"cc.csapp").unwrap();
    assert!(machine
        .run("app list")
        .0
        .contains("cc: damaged: package missing"));
}

/// L1: two shells installing one name: the claim is exclusive, so the second is refused and
/// leaves the first's files alone.
#[test]
fn a_second_install_of_the_same_name_at_once_is_refused() {
    let mut machine = Machine::new();
    machine.put("greeter.csapp", &package("greeter", &[]));
    let (out, status) = machine.race("app install greeter.csapp", |sys| {
        APPS.create_file(sys, b"greeter.app").unwrap();
        APPS.commit(sys).unwrap();
    });
    assert_eq!(status, 1);
    assert!(
        out.ends_with(
            "nsh: app: greeter is being installed from another shell; nothing was installed\n"
        ),
        "{out}"
    );
    assert_eq!(
        machine.apps_files(),
        ["greeter.app"],
        "the other shell's claim stays"
    );
}

/// L1: two shells installing names equal but for case, or taking one program number: the
/// install that sees the other after its own record is written backs out, leaving nothing.
#[test]
fn a_clash_found_after_writing_backs_out_and_leaves_nothing() {
    let mut machine = Machine::new();
    machine.put("greeter.csapp", &package("greeter", &[]));
    let (out, status) = machine.race("app install greeter.csapp", |sys| {
        APPS.create_file(sys, b"Greeter.app").unwrap();
        APPS.commit(sys).unwrap();
    });
    assert_eq!(status, 1);
    assert!(
        out.ends_with(
            "nsh: app: another shell installed greeter's name or program number at the same \
             time; nothing was installed\n"
        ),
        "{out}"
    );
    assert_eq!(machine.app_files(), ["Greeter.app"]);
    APPS.remove(&mut machine.sys, b"Greeter.app").unwrap();

    // Another shell's record took 0x8001, the number the first listing's mark gives: the
    // number is taken again after the claim, so this install gets 0x8002 and no clash.
    let other = InstallRecord::new(b"other", 0x8001, [1, 0, 0], 0, 0, 1, [0; 32]).unwrap();
    let (out, status) = machine.race("app install greeter.csapp", move |sys| {
        put_in(sys, APPS, b"other.app", &other.encode());
    });
    assert_eq!(status, 0, "{out}");
    assert_eq!(machine.record("greeter").program, 0x8002);
}

/// N1: a shell that listed the folder before another shell installed two apps takes its
/// number after theirs and never moves the mark back, so removing the highest app and
/// installing again gives a new number.
#[test]
fn the_mark_never_moves_back_when_another_shell_installs_in_between() {
    let mut machine = Machine::new();
    machine.put("greeter.csapp", &package("greeter", &[]));
    machine.put("one.pkg", &package("one", &[]));
    machine.put("two.pkg", &package("two", &[]));
    let (out, status) = machine.race("app install greeter.csapp", |sys| {
        let mut other = Shell::new(99);
        other.state.commands.register(APP);
        other.state.home = Some(HOME);
        other.state.apps = Some(APPS);
        for line in ["app install one.pkg", "app install two.pkg"] {
            let mut out = Vec::new();
            assert_eq!(other.run_line(line, sys, &mut out), 0, "{line}");
        }
    });
    assert_eq!(status, 0, "{out}");
    assert_eq!(machine.record("one").program, 0x8000);
    assert_eq!(machine.record("two").program, 0x8001);
    assert_eq!(machine.record("greeter").program, 0x8002);
    assert_eq!(machine.mark(), Some(ProgramMark::after(0x8002)));
    assert_eq!(machine.run("app remove greeter").1, 0);
    assert_eq!(machine.install("three"), 0x8003);
}

/// N2: a file name that is not a plain word is single-quoted in the suggested commands, so
/// typing them back names the same file; one with a control byte gets no command, and every
/// echo of it shows the byte as `\xNN`.
#[test]
fn suggested_commands_quote_the_file_name_and_control_bytes_never_reach_the_console() {
    use crate::app::{quoted, shown};
    let mut machine = Machine::new();
    let bytes = package("greeter", &[]);
    let hash = sha(&bytes);
    for (name, word) in [
        ("my app.csapp", "'my app.csapp'"),
        ("a;b", "'a;b'"),
        ("it's", "'it'\\''s'"),
        ("plain-1.csapp", "plain-1.csapp"),
    ] {
        assert_eq!(quoted(name).as_deref(), Some(word), "{name}");
        machine.put(name, &bytes);
        let (out, status) = machine.run(&format!("app inspect {word}"));
        assert_eq!(status, 0, "{name}: {out}");
        assert!(
            out.ends_with(&format!(
                "to install it: app install {word} --sha256 {hash}\n"
            )),
            "{out}"
        );
        // The word reads back as the file's name.
        let (echoed, _) = machine.run(&format!("echo {word}"));
        assert_eq!(echoed, format!("{name}\n"));
    }
    let escape = "e\u{1b}[2Jx";
    assert_eq!(quoted(escape), None);
    assert_eq!(shown(escape), "e\\x1b[2Jx");
    machine.put(escape, &bytes);
    let (out, status) = machine.run("app inspect 'e\u{1b}[2Jx'");
    assert_eq!(status, 0, "{out}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert!(out.ends_with(
        "no command to install it: e\\x1b[2Jx has a control byte in its name; rename it first\n"
    ));
    let (out, status) = machine.run("app install 'n\u{1b}o'");
    assert_eq!(status, 1);
    assert_eq!(out, "nsh: app: n\\x1bo: no such file\n");
}

/// N7: a record file with bytes that do not decode, or of another length, is damaged.
#[test]
fn a_record_that_does_not_decode_is_listed_as_damaged() {
    let mut machine = Machine::new();
    machine.install("aa");
    machine.install("bb");
    put_in(
        &mut machine.sys,
        APPS,
        b"aa.app",
        &[0x5A; INSTALL_RECORD_BYTES],
    );
    put_in(&mut machine.sys, APPS, b"bb.app", b"short");
    assert_eq!(
        machine.run("app list").0,
        "aa: damaged: damaged install record\nbb: damaged: damaged install record\n"
    );
    // A damaged record still holds its number's place: the next install goes past the mark.
    assert_eq!(machine.install("cc"), 0x8002);
}

#[test]
fn a_failed_back_out_says_what_is_left() {
    assert_eq!(
        crate::app::backed_out("full".to_string(), "greeter", &[]),
        "full; nothing was installed"
    );
    assert_eq!(
        crate::app::backed_out(
            "full".to_string(),
            "greeter",
            &["greeter.csapp".to_string(), "greeter.app".to_string()]
        ),
        "full; greeter.csapp and greeter.app could not be removed (app remove greeter removes it)"
    );
}

/// Only the grants a program can be started with may be allowed; anything else, and
/// `--allow` naming a grant the package does not ask for, refuses the install.
#[test]
fn a_package_asking_for_a_grant_no_installed_app_gets_is_refused() {
    let mut machine = Machine::new();
    let snoop = package("snoop", &[GrantId::Console, GrantId::HomeDirectory]);
    let hash = sha(&snoop);
    machine.put("snoop.csapp", &snoop);
    let (out, status) = machine.run("app install snoop.csapp --allow Console");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        format!(
            "snoop 1.2.3 asks for: Console,HomeDirectory\nsha256: {hash}\n{MEMORY}\
             nsh: app: snoop asks for HomeDirectory, which an installed app cannot be given; nothing was installed\n"
        )
    );
    // Not even with the grant denied.
    assert_eq!(machine.run("app install snoop.csapp --allow none").1, 1);

    machine.put("plain.csapp", &package("plain", &[GrantId::Console]));
    let (out, status) = machine.run("app install plain.csapp --allow Console,Spawn");
    assert_eq!(status, 1);
    assert!(
        out.contains("plain does not ask for Spawn; nothing was installed"),
        "{out}"
    );
    assert!(machine.apps_files().is_empty());

    // A package that asks for nothing needs no --allow.
    machine.put("quiet.csapp", &package("quiet", &[]));
    let (out, status) = machine.run("app install quiet.csapp");
    assert_eq!(status, 0, "{out}");
    assert!(out.starts_with("quiet 1.2.3 asks for: none\n"), "{out}");
    assert_eq!(machine.record("quiet").requested, 0);
}

#[test]
fn damaged_missing_oversized_and_badly_named_packages_are_refused() {
    let mut machine = Machine::new();
    let mut damaged = package("greeter", &[]);
    let last = damaged.len() - 1;
    damaged[last] ^= 0xFF;
    machine.put("damaged.csapp", &damaged);
    let (out, status) = machine.run("app install damaged.csapp");
    assert_eq!(status, 1);
    assert!(
        out.contains("not a package this system reads (HashMismatch)"),
        "{out}"
    );

    machine.put("text", b"hello\n");
    let (out, status) = machine.run("app install text");
    assert_eq!(status, 1);
    assert!(
        out.contains("not a package this system reads (Truncated)"),
        "{out}"
    );

    let (out, status) = machine.run("app install missing.csapp");
    assert_eq!(
        (out.as_str(), status),
        ("nsh: app: missing.csapp: no such file\n", 1)
    );
    let (out, status) = machine.run("app install Documents");
    assert_eq!(status, 1);
    assert!(out.contains("Documents is a folder"), "{out}");

    let big = HOME.create_file(&mut machine.sys, b"big.csapp").unwrap();
    HOME.file(&big)
        .truncate(&mut machine.sys, APPS_MAX_BYTES + 1)
        .unwrap();
    HOME.commit(&mut machine.sys).unwrap();
    let (out, status) = machine.run("app install big.csapp");
    assert_eq!(status, 1);
    assert!(
        out.contains("big.csapp: too large for the apps folder (the limit is 160 KiB)"),
        "{out}"
    );

    // A program name the apps folder cannot hold: 27 bytes.
    let long = "abcdefghijklmnopqrstuvwxyz0";
    machine.put("long.csapp", &package(long, &[]));
    let (out, status) = machine.run("app install long.csapp");
    assert_eq!(status, 1);
    assert!(out.contains("at most 26 bytes without '/'"), "{out}");
    machine.put("slash.csapp", &package("a/b", &[]));
    assert_eq!(machine.run("app install slash.csapp").1, 1);
    assert!(machine.apps_files().is_empty());
}

/// An install that stopped after the package and before its record is not installed: `list`
/// says so, and `remove` cleans it up so the name can be installed again.
#[test]
fn a_package_without_its_record_is_not_installed() {
    let mut machine = Machine::new();
    put_in(&mut machine.sys, APPS, b"half.csapp", b"partial");
    assert_eq!(
        machine.run("app list"),
        (
            "half: damaged: package without an install record\n".to_string(),
            0
        )
    );
    assert_eq!(
        machine.run("app remove half"),
        ("removed half\n".to_string(), 0)
    );
    assert!(machine.apps_files().is_empty());
    assert_eq!(machine.install("half"), 0x8000);
}

/// A shell whose row does not hold the installer grant has no apps folder: every subcommand
/// but `inspect` says so. Its home capability does not reach the apps folder either.
#[test]
fn without_the_installer_grant_app_changes_nothing() {
    let mut machine = Machine::new();
    machine.install("greeter");
    machine.start_shell(false);
    for line in ["app list", "app install greeter.pkg", "app remove greeter"] {
        assert_eq!(
            machine.run(line),
            (
                "nsh: app: no apps folder (the shell was started without the installer grant)\n"
                    .to_string(),
                1
            ),
            "{line}"
        );
    }
    assert_eq!(machine.app_files(), ["greeter.app", "greeter.csapp"]);
    // The apps folder's id through home's capability, and its files by store id.
    assert!(Folder::new(HOME.handle(), APPS_DIRECTORY_ID)
        .lookup(&mut machine.sys, b"greeter.app")
        .is_err());
    let package = APPS.lookup(&mut machine.sys, b"greeter.csapp").unwrap();
    let mut out = [0u8; 8];
    assert!(HOME
        .file(&package)
        .read_at(&mut machine.sys, 0, &mut out)
        .is_err());
    assert!(HOME
        .file(&package)
        .write_at(&mut machine.sys, 0, b"x")
        .is_err());
}

#[test]
fn help_lists_app() {
    let mut machine = Machine::new();
    let (out, status) = machine.run("help app");
    assert_eq!(status, 0);
    assert!(out.starts_with("  app install FILE"), "{out}");
}

/// #563: the record approves exactly the memory the package asks for, which `install` showed;
/// a package asking for more than an installed app may have is refused; a record from before
/// approved memory (version 1) is listed with its memory not recorded.
#[test]
fn install_records_the_memory_it_showed_and_refuses_more_than_the_caps() {
    use clean_slate_native_abi::apps::{
        ApprovedMemory, APPROVED_HEAP_PAGES_MAX, APPROVED_STACK_PAGES_MAX,
    };
    let mut machine = Machine::new();
    let big = package_asking(
        "big",
        u32::from(APPROVED_HEAP_PAGES_MAX),
        u32::from(APPROVED_STACK_PAGES_MAX),
    );
    machine.put("big.csapp", &big);
    let (out, status) = machine.run("app install big.csapp");
    assert_eq!(status, 0, "{out}");
    assert!(
        out.contains("\nmemory: heap 256 pages (1024 KiB), stack 16 pages (64 KiB)\n"),
        "{out}"
    );
    let record = machine.record("big");
    assert_eq!(
        record.memory,
        Some(ApprovedMemory {
            heap_pages: APPROVED_HEAP_PAGES_MAX,
            stack_pages: APPROVED_STACK_PAGES_MAX
        })
    );
    assert_eq!(record.encode()[8], 2);

    for (name, heap, stack) in [
        ("heapy", u32::from(APPROVED_HEAP_PAGES_MAX) + 1, 1),
        ("stacky", 0, u32::from(APPROVED_STACK_PAGES_MAX) + 1),
    ] {
        machine.put(&format!("{name}.csapp"), &package_asking(name, heap, stack));
        let (out, status) = machine.run(&format!("app install {name}.csapp"));
        assert_eq!(status, 1, "{out}");
        assert!(
            out.ends_with(&format!(
                "nsh: app: {name} asks for more memory than an installed app may have \
                 (heap 256 pages (1024 KiB), stack 16 pages (64 KiB)); nothing was installed\n"
            )),
            "{out}"
        );
    }
    assert_eq!(machine.app_files(), ["big.app", "big.csapp"]);

    // The same install as an older installer wrote it: version 1, no memory approved.
    let mut v1 = record;
    v1.memory = None;
    put_in(&mut machine.sys, APPS, b"big.app", &v1.encode());
    let (out, status) = machine.run("app list");
    assert_eq!(status, 0, "{out}");
    assert!(
        out.ends_with("  memory: not recorded (an install from before #563)\n"),
        "{out}"
    );
}

/// #723: `app remove` refused for space says what is true: at the install record nothing
/// was removed, so the app is kept and still installed; at the package the app is no longer
/// installed, so nothing says it was kept, and removing again clears the package.
#[test]
fn app_remove_refused_for_space_says_the_app_is_kept_only_when_it_is() {
    let mut machine = Machine::new();
    machine.install("greeter");
    let listed = machine.run("app list");
    let refused = |machine: &mut Machine, nth: usize| {
        let mut out = Vec::new();
        let mut failing = crate::files_tests::FailedRequest {
            sys: &mut machine.sys,
            nth,
            status: clean_slate_native_abi::status::STATUS_ENOSPC,
            staged: false,
        };
        let status = machine
            .shell
            .run_line("app remove greeter", &mut failing, &mut out);
        (String::from_utf8(out).unwrap(), status)
    };
    // Requests: 1 and 2 look up the record and the package, 3 and 4 remove them.
    let (out, status) = refused(&mut machine, 3);
    assert_eq!(
        (out.as_str(), status),
        (
            "nsh: app: Not enough free space to complete deletion. The app has been kept.\n",
            1
        )
    );
    machine.record("greeter");
    assert_eq!(machine.run("app list"), listed);
    let (out, status) = refused(&mut machine, 4);
    assert_eq!(
        (out.as_str(), status),
        (
            "nsh: app: greeter is no longer installed, but its package is left: Not enough free space to complete deletion.\n",
            1
        )
    );
    assert_eq!(
        machine.run("app list").0,
        "greeter: damaged: package without an install record\n"
    );
    assert_eq!(
        machine.run("app remove greeter"),
        ("removed greeter\n".to_string(), 0)
    );
}

/// The fake kernel, with reads of the program mark failing: those whose number (from 1) is in
/// `failing`. An install reads the mark in its listing before the claim (1), in the one after
/// it (2), right before writing the mark (3), and in the listing after its record (4).
struct UnreadableMark<'a> {
    sys: &'a mut FakeKernel,
    mark: u64,
    failing: core::ops::RangeInclusive<usize>,
    status: u64,
    reads: usize,
}

impl Syscalls for UnreadableMark<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let answer = self.sys.syscall(nr, args);
        let mark_read = self
            .sys
            .object_requests()
            .last()
            .is_some_and(|request| request.0 == OBJECT_OP_READ_AT && request.1 == self.mark);
        if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_POLL && mark_read {
            self.reads += 1;
            if self.failing.contains(&self.reads) {
                return self.status;
            }
        }
        answer
    }
}

impl Machine {
    /// Runs `line` with the mark's reads in `failing` answered with `status`; also returns how
    /// often the mark was read.
    fn run_with_unreadable_mark(
        &mut self,
        line: &str,
        failing: core::ops::RangeInclusive<usize>,
        status: u64,
    ) -> (String, u8, usize) {
        let mark = APPS.lookup(&mut self.sys, PROGRAM_MARK_FILE).unwrap().id;
        let mut out = Vec::new();
        let mut sys = UnreadableMark {
            sys: &mut self.sys,
            mark,
            failing,
            status,
            reads: 0,
        };
        let code = self.shell.run_line(line, &mut sys, &mut out);
        let reads = sys.reads;
        (String::from_utf8(out).unwrap(), code, reads)
    }

    /// A machine whose removed app `two` had the highest number, 0x8001, which only the mark
    /// still knows, and `three.pkg` to install.
    fn with_a_removed_number() -> Self {
        let mut machine = Self::new();
        assert_eq!(machine.install("one"), 0x8000);
        assert_eq!(machine.install("two"), 0x8001);
        assert_eq!(machine.run("app remove two").1, 0);
        machine.put("three.pkg", &package("three", &[]));
        machine
    }
}

/// #550: a mark that storage fails to read stops the install at each read a number depends
/// on, and the folder is as it was: the next install still gets a number never given.
#[test]
fn an_unreadable_mark_stops_an_install_and_no_number_is_given_twice() {
    for (failing, status, why) in [
        (1..=usize::MAX, STATUS_EIO, "storage I/O error"),
        (1..=1, STATUS_EIO, "storage I/O error"),
        (2..=2, STATUS_EIO, "storage I/O error"),
        (3..=3, STATUS_EIO, "storage I/O error"),
        (2..=usize::MAX, STATUS_EIO, "storage I/O error"),
        // Listed but not found when read is a failed read too, not a missing mark.
        (1..=usize::MAX, STATUS_ENOENT, "no such file"),
    ] {
        let mut machine = Machine::with_a_removed_number();
        let files = machine.apps_files();
        let requests = machine.sys.object_requests().len();
        let first = *failing.start();
        let (out, code, reads) =
            machine.run_with_unreadable_mark("app install three.pkg", failing, status);
        assert_eq!(code, 1, "read {first}: {out}");
        assert!(
            out.ends_with(&format!(
                "nsh: app: cannot read programs.next, which says what program numbers were \
                 given: {why}; nothing was installed\n"
            )),
            "read {first}: {out}"
        );
        assert_eq!(reads, first, "stopped at the first failed read");
        let created = machine.sys.object_requests()[requests..]
            .iter()
            .any(|request| request.0 == OBJECT_OP_CREATE_FILE);
        assert_eq!(created, first > 1, "read {first}: claimed");
        assert_eq!(machine.apps_files(), files, "read {first}");
        assert_eq!(machine.mark(), Some(ProgramMark::after(0x8001)));
        assert_eq!(machine.install("three"), 0x8002, "read {first}");
    }
}

/// #550: once the record is written no number depends on the mark, so failing to read it in
/// the last listing does not fail the install.
#[test]
fn an_unreadable_mark_after_the_record_does_not_fail_the_install() {
    let mut machine = Machine::with_a_removed_number();
    let (out, code, reads) =
        machine.run_with_unreadable_mark("app install three.pkg", 4..=4, STATUS_EIO);
    assert_eq!((code, reads), (0, 4), "{out}");
    assert_eq!(machine.record("three").program, 0x8002);
    assert_eq!(machine.mark(), Some(ProgramMark::after(0x8002)));
}

/// #550: only an install needs the mark: `list`, `inspect` and `remove` answer as they do
/// with a readable one.
#[test]
fn list_inspect_and_remove_work_with_an_unreadable_mark() {
    let mut machine = Machine::with_a_removed_number();
    let listed = machine.run("app list");
    assert!(listed.0.starts_with("one 1.2.3 program 0x8000 "));
    let all = 1..=usize::MAX;
    let (out, code, reads) = machine.run_with_unreadable_mark("app list", all.clone(), STATUS_EIO);
    assert_eq!(reads, 1, "the list met the unreadable mark");
    assert_eq!((out, code), listed);
    let inspected = machine.run("app inspect three.pkg");
    let (out, code, _) =
        machine.run_with_unreadable_mark("app inspect three.pkg", all.clone(), STATUS_EIO);
    assert_eq!((out, code), inspected);
    let (out, code, _) = machine.run_with_unreadable_mark("app remove one", all, STATUS_EIO);
    assert_eq!((out.as_str(), code), ("removed one\n", 0));
    assert_eq!(machine.apps_files(), ["programs.next"]);
}

/// #550: a mark that is read but is not one (wrong bytes, too short, too long, empty) still
/// falls back to the records.
#[test]
fn a_damaged_mark_still_falls_back_to_the_records() {
    for damaged in [&b"not a mark at al"[..], b"short", &[0; 17], b""] {
        let mut machine = Machine::new();
        assert_eq!(machine.install("one"), 0x8000);
        put_in(&mut machine.sys, APPS, PROGRAM_MARK_FILE, damaged);
        assert_eq!(machine.install("two"), 0x8001, "{damaged:?}");
        assert_eq!(machine.mark(), Some(ProgramMark::after(0x8001)));
    }
}
