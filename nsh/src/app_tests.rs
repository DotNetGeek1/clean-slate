//! `app install`, `app list` and `app remove` (#447) against the runtime's fake storage: the
//! command parsing, the install record each install writes, and what a reboot keeps.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::apps::{
    InstallRecord, APPS_DIRECTORY_ID, APPS_MAX_BYTES, INSTALL_RECORD_BYTES,
};
use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
use clean_slate_package::{encode, GrantId, LoadSpec, ManifestSpec, Package, Segment, Version};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Folder;

use crate::app::{grant_bit, grant_list, parse_app, AppCommand, APP};
use crate::shell::{Shell, STATUS_USAGE};

const HOME: Folder = Folder::new(0x48, HOME_DIRECTORY_ID);
const APPS: Folder = Folder::new(0x4B, APPS_DIRECTORY_ID);

fn args(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_string).collect()
}

/// A package named `name` asking for `grants`, with a small valid image.
fn package(name: &str, grants: &[GrantId]) -> Vec<u8> {
    let image: Vec<u8> = (0..0x200u32).map(|index| index as u8).collect();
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
        let file = HOME.create_file(&mut self.sys, name.as_bytes()).unwrap();
        HOME.file(&file).write_at(&mut self.sys, 0, bytes).unwrap();
        HOME.commit(&mut self.sys).unwrap();
    }

    fn run(&mut self, line: &str) -> (String, u8) {
        let mut out = Vec::new();
        let status = self.shell.run_line(line, &mut self.sys, &mut out);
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
}

#[test]
fn the_subcommands_and_their_arguments_parse() {
    assert_eq!(
        parse_app(&args("app install hello.csapp")),
        Ok(AppCommand::Install {
            file: "hello.csapp".to_string(),
            allow: None
        })
    );
    let both = Ok(AppCommand::Install {
        file: "Documents/hello.csapp".to_string(),
        allow: Some(grant_bit(GrantId::Console) | grant_bit(GrantId::Spawn)),
    });
    assert_eq!(
        parse_app(&args(
            "app install Documents/hello.csapp --allow Console,Spawn"
        )),
        both
    );
    assert_eq!(
        parse_app(&args(
            "app install --allow Spawn,Console Documents/hello.csapp"
        )),
        both
    );
    assert_eq!(
        parse_app(&args("app install a --allow none")),
        Ok(AppCommand::Install {
            file: "a".to_string(),
            allow: Some(0)
        })
    );
    assert_eq!(parse_app(&args("app list")), Ok(AppCommand::List));
    assert_eq!(
        parse_app(&args("app remove hello")),
        Ok(AppCommand::Remove {
            name: "hello".to_string()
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
        ("app list everything", "usage: app list"),
        ("app remove", "usage: app remove NAME"),
        ("app remove a b", "usage: app remove NAME"),
        ("app remove a/b", "not an app name"),
        ("app remove abcdefghijklmnopqrstuvwxyz0", "not an app name"),
    ] {
        let error = parse_app(&args(line)).unwrap_err();
        assert!(error.contains(message), "{line:?}: {error}");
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
    let hello = package("hello", &[GrantId::Console, GrantId::Spawn]);
    machine.put("hello.csapp", &hello);

    // Grants asked for and not decided: nothing is installed.
    let (out, status) = machine.run("app install hello.csapp");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        "hello 1.2.3 asks for: Console,Spawn\n\
         nsh: app: allow or deny hello's grants with --allow GRANT,... or --allow none; nothing was installed\n"
    );
    assert!(machine.apps_files().is_empty());

    let (out, status) = machine.run("app install hello.csapp --allow Console");
    assert_eq!(status, 0, "{out}");
    assert_eq!(
        out,
        "hello 1.2.3 asks for: Console,Spawn\n\
         allowed: Console\n\
         denied: Spawn\n\
         installed hello as program 0x8000\n"
    );
    assert_eq!(machine.apps_files(), ["hello.app", "hello.csapp"]);
    let record = machine.record("hello");
    let parsed = Package::parse(&hello).unwrap();
    assert_eq!(record.name(), b"hello");
    assert_eq!(record.program, 0x8000);
    assert_eq!(record.version, [1, 2, 3]);
    assert_eq!(
        record.requested,
        grant_bit(GrantId::Console) | grant_bit(GrantId::Spawn)
    );
    assert_eq!(record.allowed, grant_bit(GrantId::Console));
    assert_eq!(record.package_len as usize, hello.len());
    assert_eq!(&record.package_sha256[..], parsed.sha256());
    let copied = APPS.lookup(&mut machine.sys, b"hello.csapp").unwrap();
    assert_eq!(machine.sys.object_committed(copied.id), Some(&hello[..]));

    let listing = "hello  1.2.3  program 0x8000  allowed: Console  denied: Spawn\n";
    assert_eq!(machine.run("app list"), (listing.to_string(), 0));

    machine.sys.restart_storage();
    machine.start_shell(true);
    assert_eq!(machine.run("app list"), (listing.to_string(), 0));
    assert_eq!(machine.record("hello"), record);
}

#[test]
fn program_numbers_are_unique_while_installed_and_remove_frees_the_name() {
    let mut machine = Machine::new();
    for name in ["one", "two", "three"] {
        machine.put(
            &format!("{name}.csapp"),
            &package(name, &[GrantId::Console]),
        );
    }
    assert_eq!(machine.run("app install one.csapp --allow none").1, 0);
    assert_eq!(machine.run("app install two.csapp --allow Console").1, 0);
    assert_eq!(machine.record("one").program, 0x8000);
    assert_eq!(machine.record("one").allowed, 0);
    assert_eq!(machine.record("two").program, 0x8001);

    // The same name again is refused, and changes nothing.
    let (out, status) = machine.run("app install one.csapp --allow Console");
    assert_eq!(status, 1);
    assert!(out.contains("one is already installed"), "{out}");
    assert_eq!(machine.record("one").allowed, 0);

    assert_eq!(
        machine.run("app remove one"),
        ("removed one\n".to_string(), 0)
    );
    assert_eq!(
        machine.apps_files(),
        ["two.app", "two.csapp"],
        "the record and the package are gone"
    );
    let (out, status) = machine.run("app remove one");
    assert_eq!(
        (out.as_str(), status),
        ("nsh: app: one: not installed\n", 1)
    );
    // The lowest free number goes to the next install; `two` keeps its own.
    assert_eq!(machine.run("app install three.csapp --allow Console").1, 0);
    assert_eq!(machine.record("three").program, 0x8000);
    assert_eq!(machine.record("two").program, 0x8001);
    assert_eq!(
        machine.run("app list").0,
        "three  1.2.3  program 0x8000  allowed: Console  denied: none\n\
         two  1.2.3  program 0x8001  allowed: Console  denied: none\n"
    );
}

/// Only the grants a program can be started with may be allowed; anything else, and
/// `--allow` naming a grant the package does not ask for, refuses the install.
#[test]
fn a_package_asking_for_a_grant_no_installed_app_gets_is_refused() {
    let mut machine = Machine::new();
    let home = package("snoop", &[GrantId::Console, GrantId::HomeDirectory]);
    machine.put("snoop.csapp", &home);
    let (out, status) = machine.run("app install snoop.csapp --allow Console");
    assert_eq!(status, 1);
    assert_eq!(
        out,
        "snoop 1.2.3 asks for: Console,HomeDirectory\n\
         nsh: app: snoop asks for HomeDirectory, which an installed app cannot be given; nothing was installed\n"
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
    let mut damaged = package("hello", &[]);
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
    let slash = package("a/b", &[]);
    machine.put("slash.csapp", &slash);
    assert_eq!(machine.run("app install slash.csapp").1, 1);
    assert!(machine.apps_files().is_empty());
}

/// An install that stopped after the package and before the record is not installed: `list`
/// says so, a new install replaces the package, and `remove` cleans it up.
#[test]
fn a_package_without_its_record_is_not_installed() {
    let mut machine = Machine::new();
    let stray = APPS.create_file(&mut machine.sys, b"half.csapp").unwrap();
    APPS.file(&stray)
        .write_at(&mut machine.sys, 0, b"partial")
        .unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    assert_eq!(
        machine.run("app list"),
        (
            "half.csapp: package without an install record (an install that did not finish)\n"
                .to_string(),
            0
        )
    );
    assert_eq!(
        machine.run("app remove half"),
        ("removed half\n".to_string(), 0)
    );
    assert!(machine.apps_files().is_empty());

    let half = package("half", &[]);
    machine.put("half.csapp", &half);
    let stray = APPS.create_file(&mut machine.sys, b"half.csapp").unwrap();
    APPS.file(&stray)
        .write_at(&mut machine.sys, 0, &[0xEE; 4096])
        .unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    assert_eq!(machine.run("app install half.csapp").1, 0);
    let copied = APPS.lookup(&mut machine.sys, b"half.csapp").unwrap();
    assert_eq!(machine.sys.object_committed(copied.id), Some(&half[..]));
    assert_eq!(machine.run("app list").1, 0);
}

#[test]
fn a_damaged_record_is_listed_as_damaged() {
    let mut machine = Machine::new();
    machine.put("hello.csapp", &package("hello", &[]));
    assert_eq!(machine.run("app install hello.csapp").1, 0);
    let file = APPS.lookup(&mut machine.sys, b"hello.app").unwrap();
    APPS.file(&file)
        .write_at(&mut machine.sys, 0, b"X")
        .unwrap();
    APPS.commit(&mut machine.sys).unwrap();
    assert_eq!(
        machine.run("app list"),
        ("hello.app: damaged install record\n".to_string(), 0)
    );
    // Its name is still taken, and remove still cleans it up.
    assert_eq!(machine.run("app install hello.csapp").1, 1);
    assert_eq!(machine.run("app remove hello").1, 0);
    assert!(machine.apps_files().is_empty());
}

/// A shell whose row does not hold the installer grant has no apps folder: every subcommand
/// says so. Its home capability does not reach the apps folder either.
#[test]
fn without_the_installer_grant_app_changes_nothing() {
    let mut machine = Machine::new();
    machine.put("hello.csapp", &package("hello", &[]));
    assert_eq!(machine.run("app install hello.csapp").1, 0);
    machine.start_shell(false);
    for line in ["app list", "app install hello.csapp", "app remove hello"] {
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
    assert_eq!(machine.apps_files(), ["hello.app", "hello.csapp"]);
    // The apps folder's id through home's capability, and its files by store id.
    assert!(Folder::new(HOME.handle(), APPS_DIRECTORY_ID)
        .lookup(&mut machine.sys, b"hello.app")
        .is_err());
    let package = APPS.lookup(&mut machine.sys, b"hello.csapp").unwrap();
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
