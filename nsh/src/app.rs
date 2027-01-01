//! The `app` command (#447): install, inspect, list and remove native app packages (`.csapp`,
//! #445) in the apps folder (`clean_slate_native_abi::apps`, whose module documentation is
//! the folder's contract).
//!
//! - `app inspect FILE` reads `FILE` from home (`name` or `Folder/name`, as the file commands
//!   take it), checks it with `Package::parse`, and prints its name, version, the grants it
//!   asks for, its SHA-256, the heap and stack pages it asks for (#563), and the command that
//!   installs it. It changes nothing.
//! - `app install FILE [--allow GRANT,...|none] [--sha256 HEX]` prints the same, then copies
//!   the package into the apps folder with an install record of which grants were allowed.
//!   The person installing decides with `--allow`: the grants it lists are allowed, the rest
//!   the package asks for are denied, and `--allow none` denies them all. A package that asks
//!   for grants is refused without `--allow`, and the refusal prints the command to run, with
//!   the package's hash, so nothing is ever allowed by default and a serial line or a lane can
//!   answer without a prompt. `--sha256` pins the package that was inspected: a file whose
//!   hash differs is refused ("package changed: hash mismatch"). A package that asks for a
//!   grant an installed app may never have (anything but the ones a program can be started
//!   with, `INSTALLABLE_GRANTS`) is refused, as is `--allow` naming a grant it does not ask
//!   for, a name the system uses (`reserved_app_name`) and a name the apps folder already
//!   holds, ignoring ASCII case. So is a package asking for more heap or stack pages than an
//!   installed app may have (`APPROVED_HEAP_PAGES_MAX`, `APPROVED_STACK_PAGES_MAX`); the
//!   record approves exactly the memory the package asks for, which was printed above it, and
//!   the kernel refuses to start a package asking for more than its record approved (#563;
//!   a package changed since its install is refused earlier, by its hash).
//! - `app list [-v]` shows each app: name, version, program number and the start of its hash
//!   (all of it with `-v`), then its allowed and denied grants and its approved memory (not
//!   recorded for a record written before #563). An app is listed as installed
//!   only when its record decodes and its package is there with the record's length and hash;
//!   anything else under a name is listed as damaged, with the reason. It reads every record
//!   and every package (160 KiB at most), so the storage service records a read of the folder
//!   and of each of those files for the shell (the apps folder is ledgered): one ledger entry
//!   per file per boot, whose repeats are counted and reported at most every 10 s.
//! - `app remove NAME` deletes the app's install record, then its package. The storage
//!   service records each delete in the privacy ledger, so `ledger nsh` shows them.
//!
//! The apps folder needs `Grant::AppInstaller`; without it `app` says so and changes nothing.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_native_abi::apps::{
    app_of_package_file, app_of_record_file, next_program, package_file_name, record_file_name,
    reserved_app_name, same_app_name, valid_app_name, AppFileName, ApprovedMemory, InstallRecord,
    ProgramMark, APPROVED_HEAP_PAGES_MAX, APPROVED_STACK_PAGES_MAX, APPS_MAX_BYTES,
    APPS_MAX_INSTALLED, APP_NAME_MAX, GRANT_ID_MAX, INSTALLABLE_GRANTS, INSTALL_RECORD_BYTES,
    PACKAGE_HASH_BYTES, PROGRAM_MARK_BYTES, PROGRAM_MARK_FILE,
};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::status::{STATUS_EEXIST, STATUS_ENOSPC};
use clean_slate_package::{GrantId, Package};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

use crate::files::{describe, describe_remove, find, resolve};
use crate::shell::{Command, Context, Status, STATUS_USAGE};

pub static APP: &[Command] = &[Command {
    name: "app",
    usage: "install FILE [--allow G,..|none] [--sha256 H] | inspect FILE | list [-v] | remove NAME",
    summary: "install, inspect, list or remove native app packages",
    run: app,
}];

const NO_APPS: &str = "no apps folder (the shell was started without the installer grant)";
const NO_HOME: &str = "no home directory (the shell was started without one)";
/// How much of the hash `app list` shows without `-v`.
const SHORT_HASH_BYTES: usize = 8;

const _: () = assert!(GrantId::ALL[GrantId::ALL.len() - 1] as u8 == GRANT_ID_MAX);

/// The package format's name for `grant`, the names `cs` and `docs/SDK-APPLICATIONS.md` use.
pub const fn grant_name(grant: GrantId) -> &'static str {
    match grant {
        GrantId::Console => "Console",
        GrantId::ConsoleClient => "ConsoleClient",
        GrantId::ConsoleSession => "ConsoleSession",
        GrantId::NetworkClient => "NetworkClient",
        GrantId::NetworkStats => "NetworkStats",
        GrantId::GraphicsAppRole => "GraphicsAppRole",
        GrantId::HomeDirectory => "HomeDirectory",
        GrantId::DocumentsDirectory => "DocumentsDirectory",
        GrantId::Spawn => "Spawn",
        GrantId::SystemObserver => "SystemObserver",
        GrantId::LedgerReader => "LedgerReader",
    }
}

/// The grant `name` names, by its [`grant_name`].
pub fn grant_by_name(name: &str) -> Option<GrantId> {
    GrantId::ALL
        .into_iter()
        .find(|grant| grant_name(*grant) == name)
}

/// `grant`'s bit in an install record's grant fields.
pub const fn grant_bit(grant: GrantId) -> u64 {
    1 << grant.id()
}

/// The grants in `bits`, as `Console,Spawn`, or `none`.
pub fn grant_list(bits: u64) -> String {
    let names: Vec<&str> = GrantId::ALL
        .into_iter()
        .filter(|grant| bits & grant_bit(*grant) != 0)
        .map(grant_name)
        .collect();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(",")
    }
}

/// `bytes` in lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `byte` may stand in a word unquoted: it means itself to the shell's parser.
fn plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._-/+,:@%=".contains(&byte)
}

/// `path` for a message: every byte that is not printable ASCII or a space as `\xNN`, so a
/// file name from home cannot put control bytes (an escape sequence) on the console.
pub fn shown(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_graphic() || byte == b' ' {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// `path` as one word the shell reads back as `path`: as it is when every byte is a plain
/// name character, else in single quotes, a quote in it written `'\''`. `None` when it holds
/// a byte that is not printable ASCII or a space, which no typed line should carry.
pub fn quoted(path: &str) -> Option<String> {
    if !path
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    if !path.is_empty() && path.bytes().all(plain) {
        return Some(path.to_string());
    }
    Some(format!("'{}'", path.replace('\'', "'\\''")))
}

/// A SHA-256 written as 64 hex digits, either case.
fn parse_sha256(text: &str) -> Option<[u8; PACKAGE_HASH_BYTES]> {
    if text.len() != 2 * PACKAGE_HASH_BYTES || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; PACKAGE_HASH_BYTES];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * index..2 * index + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One parsed `app` command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCommand {
    /// `app install FILE [--allow ...] [--sha256 HEX]`. `allow` is `None` without `--allow`,
    /// else the grant bits it lists (0 for `none`); `sha256` is the pinned hash.
    Install {
        file: String,
        allow: Option<u64>,
        sha256: Option<[u8; PACKAGE_HASH_BYTES]>,
    },
    Inspect {
        file: String,
    },
    /// `app list`, with every hash in full for `-v`.
    List {
        verbose: bool,
    },
    Remove {
        name: String,
    },
}

/// Parses `app`'s arguments (`args[0]` is `app`); the error is the message to print.
pub fn parse_app(args: &[String]) -> Result<AppCommand, String> {
    let rest = args.get(2..).unwrap_or(&[]);
    match args.get(1).map(String::as_str) {
        Some("install") => parse_install(rest),
        Some("inspect") => match rest {
            [file] if !file.starts_with("--") => Ok(AppCommand::Inspect { file: file.clone() }),
            _ => Err("usage: app inspect FILE".to_string()),
        },
        Some("list") => match rest {
            [] => Ok(AppCommand::List { verbose: false }),
            [flag] if flag == "-v" => Ok(AppCommand::List { verbose: true }),
            _ => Err("usage: app list [-v]".to_string()),
        },
        Some("remove") => match rest {
            [name] if valid_app_name(name.as_bytes()) => {
                Ok(AppCommand::Remove { name: name.clone() })
            }
            [name] => Err(format!("not an app name: {name:?}")),
            _ => Err("usage: app remove NAME".to_string()),
        },
        Some(other) => Err(format!(
            "no subcommand {other} (install, inspect, list or remove)"
        )),
        None => Err(format!("usage: app {}", APP[0].usage)),
    }
}

fn parse_install(rest: &[String]) -> Result<AppCommand, String> {
    const USAGE: &str = "usage: app install FILE [--allow GRANT,...|none] [--sha256 HEX]";
    let mut file = None;
    let mut allow = None;
    let mut sha256 = None;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        if word == "--allow" {
            let list = words.next().ok_or_else(|| USAGE.to_string())?;
            if allow.replace(parse_allow(list)?).is_some() {
                return Err("--allow given twice".to_string());
            }
        } else if word == "--sha256" {
            let text = words.next().ok_or_else(|| USAGE.to_string())?;
            let hash = parse_sha256(text)
                .ok_or_else(|| format!("not a SHA-256 (64 hex digits): {text:?}"))?;
            if sha256.replace(hash).is_some() {
                return Err("--sha256 given twice".to_string());
            }
        } else if word.starts_with("--") {
            return Err(format!("unknown option {word}"));
        } else if file.replace(word.clone()).is_some() {
            return Err(USAGE.to_string());
        }
    }
    let file = file.ok_or_else(|| USAGE.to_string())?;
    Ok(AppCommand::Install {
        file,
        allow,
        sha256,
    })
}

/// `none`, or grant names separated by commas.
fn parse_allow(list: &str) -> Result<u64, String> {
    if list == "none" {
        return Ok(0);
    }
    let mut bits = 0;
    for name in list.split(',') {
        let grant = grant_by_name(name).ok_or_else(|| format!("no grant named {name:?}"))?;
        bits |= grant_bit(grant);
    }
    Ok(bits)
}

fn app(cx: &mut Context<'_>, args: &[String]) -> Status {
    let command = match parse_app(args) {
        Ok(command) => command,
        Err(message) => {
            cx.error("app", &message);
            return STATUS_USAGE;
        }
    };
    let apps = cx.state.apps;
    let home = cx.state.home;
    let mut text = String::new();
    let result = {
        let mut sys = cx.sys();
        match (command, apps) {
            (AppCommand::Inspect { file }, _) => inspect(&mut sys, home, &file, &mut text),
            (_, None) => Err(NO_APPS.to_string()),
            (
                AppCommand::Install {
                    file,
                    allow,
                    sha256,
                },
                Some(apps),
            ) => install(&mut sys, home, apps, &file, allow, sha256, &mut text),
            (AppCommand::List { verbose }, Some(apps)) => list(&mut sys, apps, verbose, &mut text),
            (AppCommand::Remove { name }, Some(apps)) => remove(&mut sys, apps, &name, &mut text),
        }
    };
    cx.out.write_str(&text);
    match result {
        Ok(()) => 0,
        Err(message) => {
            cx.error("app", &message);
            1
        }
    }
}

/// Every child of the apps folder.
fn children<S: Syscalls>(sys: &mut S, apps: Folder) -> Result<Vec<FolderRecord>, String> {
    let mut entries = apps.entries();
    let mut out = Vec::new();
    while let Some(entry) = entries.next(sys) {
        out.push(entry.map_err(describe)?);
    }
    Ok(out)
}

/// Reads all of `file` in `folder`, which is at most `max` bytes long.
fn read_all<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    file: &FolderRecord,
    max: u64,
) -> Result<Vec<u8>, String> {
    if file.is_folder() {
        return Err("a folder".to_string());
    }
    if file.len > max {
        return Err(format!("longer than {max} bytes"));
    }
    let mut bytes = vec![0u8; file.len as usize];
    let read = folder
        .file(file)
        .read_at(sys, 0, &mut bytes)
        .map_err(describe)?;
    if read != bytes.len() {
        return Err("the file changed while it was read".to_string());
    }
    Ok(bytes)
}

/// The install record in file `file` of the apps folder; `None` when it does not decode or
/// names another app than its file.
fn read_record<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    file: &FolderRecord,
) -> Result<Option<InstallRecord>, String> {
    if file.is_folder() || file.len != INSTALL_RECORD_BYTES as u64 {
        return Ok(None);
    }
    let bytes = read_all(sys, apps, file, INSTALL_RECORD_BYTES as u64)?;
    let record = InstallRecord::decode(&bytes).ok();
    Ok(record.filter(|record| app_of_record_file(file.name()) == Some(record.name())))
}

/// The apps folder's program mark, as far as it could be read.
enum Mark {
    Absent,
    Present(ProgramMark),
    /// Read, but not a mark (or a folder, or the wrong length).
    Damaged,
    /// Storage failed the read: the mark may be good.
    Unreadable(Error),
}

impl Mark {
    /// The mark to take a number past, `None` when it is missing or damaged. An unreadable
    /// one is an error: without it a removed app's number could be given again.
    fn for_install(self) -> Result<Option<ProgramMark>, String> {
        match self {
            Self::Present(mark) => Ok(Some(mark)),
            Self::Absent | Self::Damaged => Ok(None),
            Self::Unreadable(error) => Err(format!(
                "cannot read programs.next, which says what program numbers were given: {}",
                describe(error)
            )),
        }
    }
}

/// The program mark in `file` of the apps folder.
fn mark_in<S: Syscalls>(sys: &mut S, apps: Folder, file: &FolderRecord) -> Mark {
    if file.is_folder() || file.len != PROGRAM_MARK_BYTES as u64 {
        return Mark::Damaged;
    }
    let mut bytes = [0u8; PROGRAM_MARK_BYTES];
    match apps.file(file).read_at(sys, 0, &mut bytes) {
        Ok(read) => ProgramMark::decode(&bytes[..read]).map_or(Mark::Damaged, Mark::Present),
        Err(error) => Mark::Unreadable(error),
    }
}

/// The apps folder's record files with their records (`None`: empty, being written, or
/// damaged), its package files, and its program mark.
struct Contents {
    records: Vec<(FolderRecord, Option<InstallRecord>)>,
    packages: Vec<FolderRecord>,
    mark: Mark,
}

impl Contents {
    /// Every name the folder holds a record or a package under.
    fn names(&self) -> impl Iterator<Item = &[u8]> {
        let records = self
            .records
            .iter()
            .filter_map(|(file, _)| app_of_record_file(file.name()));
        let packages = self
            .packages
            .iter()
            .filter_map(|file| app_of_package_file(file.name()));
        records.chain(packages)
    }
}

fn contents<S: Syscalls>(sys: &mut S, apps: Folder) -> Result<Contents, String> {
    let mut out = Contents {
        records: Vec::new(),
        packages: Vec::new(),
        mark: Mark::Absent,
    };
    for child in children(sys, apps)? {
        if app_of_record_file(child.name()).is_some() {
            let record = read_record(sys, apps, &child)?;
            out.records.push((child, record));
        } else if app_of_package_file(child.name()).is_some() {
            out.packages.push(child);
        } else if child.name() == PROGRAM_MARK_FILE {
            out.mark = mark_in(sys, apps, &child);
        }
    }
    Ok(out)
}

/// What a failed write into the apps folder means.
fn write_error(error: Error) -> String {
    match error {
        Error::Failed(STATUS_ENOSPC) => format!(
            "the apps folder is full (it holds {} KiB); remove an app first",
            APPS_MAX_BYTES / 1024
        ),
        other => describe(other),
    }
}

/// Writes `bytes` as all of the existing file `file` and commits.
fn fill<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    file: &FolderRecord,
    bytes: &[u8],
) -> Result<(), String> {
    let object = apps.file(file);
    object.write_at(sys, 0, bytes).map_err(write_error)?;
    object
        .truncate(sys, bytes.len() as u64)
        .map_err(write_error)?;
    apps.commit(sys).map_err(write_error)
}

fn text(name: &AppFileName) -> &str {
    core::str::from_utf8(name.as_bytes()).unwrap_or_default()
}

/// The program mark's file, and the mark it holds when it decodes; an error when it cannot
/// be read.
fn read_mark<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
) -> Result<(Option<FolderRecord>, Option<ProgramMark>), String> {
    let name = core::str::from_utf8(PROGRAM_MARK_FILE).unwrap_or_default();
    match find(apps, sys, name)? {
        Some(file) if file.is_folder() => Err(format!("{name} is a folder")),
        Some(file) => {
            let mark = mark_in(sys, apps, &file).for_install()?;
            Ok((Some(file), mark))
        }
        None => Ok((None, None)),
    }
}

/// A package read from home and checked.
struct Loaded {
    bytes: Vec<u8>,
}

/// Reads and checks the package at `path` in home.
fn load<S: Syscalls>(sys: &mut S, home: Option<Folder>, raw_path: &str) -> Result<Loaded, String> {
    let home = home.ok_or_else(|| NO_HOME.to_string())?;
    let path = &shown(raw_path);
    let (folder, file_name) =
        resolve(home, sys, raw_path).map_err(|message| format!("{path}: {}", shown(&message)))?;
    let file = match find(folder, sys, file_name)? {
        Some(file) if file.is_folder() => return Err(format!("{path} is a folder")),
        Some(file) => file,
        None => return Err(format!("{path}: no such file")),
    };
    if file.len > APPS_MAX_BYTES {
        return Err(format!(
            "{path}: too large for the apps folder (the limit is {} KiB)",
            APPS_MAX_BYTES / 1024
        ));
    }
    let bytes = read_all(sys, folder, &file, APPS_MAX_BYTES)
        .map_err(|message| format!("{path}: {message}"))?;
    Package::parse(&bytes)
        .map_err(|error| format!("{path}: not a package this system reads ({error:?})"))?;
    Ok(Loaded { bytes })
}

/// The grants `package` asks for, as record bits.
fn requested(package: &Package<'_>) -> u64 {
    package
        .grants()
        .fold(0, |bits, grant| bits | grant_bit(grant))
}

/// `heap 16 pages (64 KiB), stack 4 pages (16 KiB)`: memory as pages of 4 KiB.
pub fn memory_text(heap_pages: u32, stack_pages: u32) -> String {
    format!(
        "heap {heap_pages} pages ({} KiB), stack {stack_pages} pages ({} KiB)",
        u64::from(heap_pages) * 4,
        u64::from(stack_pages) * 4
    )
}

/// What `inspect` and `install` print first: name, version, grants asked for, hash, and
/// (#563) the memory it asks for.
fn describe_package(package: &Package<'_>, out: &mut String) {
    let version = package.version();
    out.push_str(&format!(
        "{} {}.{}.{} asks for: {}\nsha256: {}\nmemory: {}\n",
        package.name(),
        version.major,
        version.minor,
        version.patch,
        grant_list(requested(package)),
        hex(package.sha256()),
        memory_text(package.heap_pages(), package.stack_pages())
    ));
}

/// The memory `package` asks for, as a record approves it (#563); `None` when it is over what
/// an installed app may have.
fn approved_memory(package: &Package<'_>) -> Option<ApprovedMemory> {
    let heap_pages = u16::try_from(package.heap_pages()).ok()?;
    let stack_pages = u16::try_from(package.stack_pages()).ok()?;
    (heap_pages <= APPROVED_HEAP_PAGES_MAX && stack_pages <= APPROVED_STACK_PAGES_MAX).then_some(
        ApprovedMemory {
            heap_pages,
            stack_pages,
        },
    )
}

/// The commands that install `path` as inspected, pinned to its hash: for a package that asks
/// for grants, one denying them all and one allowing them all, so the choice is the person's;
/// for one that asks for none, the one command. A path that cannot be typed gets no command.
fn install_choices(path: &str, package: &Package<'_>) -> String {
    let Some(word) = quoted(path) else {
        return format!(
            "no command to install it: {} has a control byte in its name; rename it first\n",
            shown(path)
        );
    };
    let hash = hex(package.sha256());
    let asked = requested(package);
    if asked == 0 {
        return format!("to install it: app install {word} --sha256 {hash}\n");
    }
    format!(
        "{} asks for {}; nothing is allowed unless --allow lists it:\n\
         to deny them all: app install {word} --allow none --sha256 {hash}\n\
         to allow them all: app install {word} --allow {} --sha256 {hash}\n",
        package.name(),
        grant_list(asked),
        grant_list(asked)
    )
}

fn inspect<S: Syscalls>(
    sys: &mut S,
    home: Option<Folder>,
    path: &str,
    out: &mut String,
) -> Result<(), String> {
    let loaded = load(sys, home, path)?;
    let package = Package::parse(&loaded.bytes).map_err(|error| format!("{error:?}"))?;
    describe_package(&package, out);
    out.push_str(&format!("{} bytes\n", loaded.bytes.len()));
    out.push_str(&install_choices(path, &package));
    Ok(())
}

/// Removes `files` from the apps folder, the claim last; returns the names it could not
/// remove.
fn back_out<S: Syscalls>(sys: &mut S, apps: Folder, files: &[&AppFileName]) -> Vec<String> {
    let mut left = Vec::new();
    for file in files {
        match apps.remove(sys, file.as_bytes()) {
            Ok(()) | Err(Error::Failed(clean_slate_native_abi::status::STATUS_ENOENT)) => {}
            Err(_) => left.push(text(file).to_string()),
        }
    }
    left
}

/// `message`, and what a back-out left: nothing, or the files still there.
pub(crate) fn backed_out(message: String, name: &str, left: &[String]) -> String {
    if left.is_empty() {
        format!("{message}; nothing was installed")
    } else {
        format!(
            "{message}; {} could not be removed (app remove {name} removes it)",
            left.join(" and ")
        )
    }
}

fn install<S: Syscalls>(
    sys: &mut S,
    home: Option<Folder>,
    apps: Folder,
    path: &str,
    allow: Option<u64>,
    sha256: Option<[u8; PACKAGE_HASH_BYTES]>,
    out: &mut String,
) -> Result<(), String> {
    let loaded = load(sys, home, path)?;
    let bytes = &loaded.bytes;
    let package = Package::parse(bytes).map_err(|error| format!("{error:?}"))?;
    describe_package(&package, out);
    let name = package.name();
    if sha256.is_some_and(|pin| pin[..] != *package.sha256()) {
        return Err("package changed: hash mismatch; nothing was installed".to_string());
    }
    if !valid_app_name(name.as_bytes()) {
        return Err(format!(
            "{name}: an installed app's name is at most {APP_NAME_MAX} bytes without '/'"
        ));
    }
    if reserved_app_name(name.as_bytes()) {
        return Err(format!("{name}: name taken by a built-in"));
    }
    let requested = requested(&package);
    let never = requested & !INSTALLABLE_GRANTS;
    if never != 0 {
        return Err(format!(
            "{name} asks for {}, which an installed app cannot be given; nothing was installed",
            grant_list(never)
        ));
    }
    let Some(memory) = approved_memory(&package) else {
        return Err(format!(
            "{name} asks for more memory than an installed app may have ({}); nothing was installed",
            memory_text(
                u32::from(APPROVED_HEAP_PAGES_MAX),
                u32::from(APPROVED_STACK_PAGES_MAX)
            )
        ));
    };
    let allowed = match allow {
        Some(bits) if bits & !requested != 0 => {
            return Err(format!(
                "{name} does not ask for {}; nothing was installed",
                grant_list(bits & !requested)
            ));
        }
        Some(bits) => bits,
        None if requested == 0 => 0,
        None => {
            out.push_str(&install_choices(path, &package));
            return Err(format!(
                "nothing was installed: decide {name}'s grants with --allow"
            ));
        }
    };

    let current = contents(sys, apps)?;
    if let Some(other) = current
        .names()
        .find(|other| same_app_name(other, name.as_bytes()))
    {
        return Err(format!(
            "{name}: the apps folder already holds {}; remove it first (app remove {})",
            String::from_utf8_lossy(other),
            String::from_utf8_lossy(other)
        ));
    }
    let installed = current.records.len();
    if installed >= APPS_MAX_INSTALLED {
        return Err(format!(
            "the apps folder is full ({APPS_MAX_INSTALLED} apps); remove an app first"
        ));
    }
    let record_name = record_file_name(name.as_bytes()).ok_or("bad app name")?;
    let package_name = package_file_name(name.as_bytes()).ok_or("bad app name")?;
    // The number is taken after the claim; an unreadable mark is refused before it too.
    current
        .mark
        .for_install()
        .map_err(|message| format!("{message}; nothing was installed"))?;

    // 1. Claim the name: of two installs of one name, only one creates the record file.
    let claim = match apps.create_file(sys, record_name.as_bytes()) {
        Ok(claim) => claim,
        Err(Error::Failed(STATUS_EEXIST)) => {
            return Err(format!(
                "{name} is being installed from another shell; nothing was installed"
            ));
        }
        Err(error) => return Err(write_error(error)),
    };
    let fail = |sys: &mut S, message: String, files: &[&AppFileName]| {
        let left = back_out(sys, apps, files);
        Err(backed_out(message, name, &left))
    };

    // 2. Take a number past every record and the mark as they are now that the name is
    // claimed, and move the mark past it before anything names it. Another shell may have
    // installed apps since the listing above, so both are read again here, and the mark once
    // more right before it is written: it only ever moves forwards.
    const EXHAUSTED: &str =
        "every program number has been given on this store; no app can be installed";
    let now = contents(sys, apps).and_then(|now| Ok((now.records, now.mark.for_install()?)));
    let (records, mark) = match now {
        Ok(now) => now,
        Err(message) => return fail(sys, message, &[&record_name]),
    };
    let used: Vec<u16> = records
        .iter()
        .filter_map(|(_, record)| record.map(|record| record.program))
        .collect();
    let Some(mut program) = next_program(mark, &used) else {
        return fail(sys, EXHAUSTED.to_string(), &[&record_name]);
    };
    let mark_file = match read_mark(sys, apps) {
        Ok((file, on_disk)) => {
            if let Some(on_disk) = on_disk.filter(|mark| u32::from(program) < mark.next()) {
                match u16::try_from(on_disk.next()) {
                    Ok(next) => program = next,
                    Err(_) => return fail(sys, EXHAUSTED.to_string(), &[&record_name]),
                }
            }
            file
        }
        Err(message) => return fail(sys, message, &[&record_name]),
    };
    let mark_written = match mark_file {
        Some(file) => Ok(file),
        None => apps
            .create_file(sys, PROGRAM_MARK_FILE)
            .map_err(write_error),
    }
    .and_then(|file| fill(sys, apps, &file, &ProgramMark::after(program).encode()));
    if let Err(message) = mark_written {
        return fail(sys, message, &[&record_name]);
    }

    // 3. The package. The listing above refused a name with a package left under it, so a
    // package here can only be one another shell wrote for this name after that listing, and
    // this install's claim means that shell has backed out: it is replaced.
    let written = (|| {
        if find(apps, sys, text(&package_name))?.is_some() {
            apps.remove(sys, package_name.as_bytes())
                .map_err(describe)?;
        }
        let file = apps
            .create_file(sys, package_name.as_bytes())
            .map_err(write_error)?;
        fill(sys, apps, &file, bytes)
    })();
    if let Err(message) = written {
        return fail(sys, message, &[&package_name, &record_name]);
    }

    // 4. The record's bytes: from here the app is installed.
    let mut hash = [0u8; PACKAGE_HASH_BYTES];
    hash.copy_from_slice(package.sha256());
    let version = package.version();
    let record = match InstallRecord::new(
        name.as_bytes(),
        program,
        [version.major, version.minor, version.patch],
        requested,
        allowed,
        bytes.len() as u32,
        hash,
    )
    .and_then(|record| record.with_memory(memory))
    {
        Ok(record) => record,
        Err(error) => {
            return fail(
                sys,
                format!("{name}: cannot record the install ({error:?})"),
                &[&package_name, &record_name],
            );
        }
    };
    if let Err(message) = fill(sys, apps, &claim, &record.encode()) {
        return fail(sys, message, &[&package_name, &record_name]);
    }

    // Another shell may have installed an app with the same number, or a name equal to this
    // one but for case, between the listing and the claim. Each install checks after its own
    // record is written, so of two such installs at least one sees the other and backs out.
    // The mark is not needed any more, so an unreadable one changes nothing here.
    let after = contents(sys, apps)?;
    let clash = after.records.iter().any(|(file, other)| {
        let other_name = app_of_record_file(file.name()).unwrap_or_default();
        other_name != name.as_bytes()
            && (same_app_name(other_name, name.as_bytes())
                || other.is_some_and(|other| other.program == program))
    });
    if clash {
        return fail(
            sys,
            format!("another shell installed {name}'s name or program number at the same time"),
            &[&package_name, &record_name],
        );
    }
    // Short lines: a console line is at most 64 bytes.
    out.push_str(&format!(
        "allowed: {}\ndenied: {}\ninstalled {name} as program {program:#06x}\n",
        grant_list(allowed),
        grant_list(requested & !allowed)
    ));
    Ok(())
}

/// Why the app under `name` is not installed, or its record when it is: the rule of
/// `clean_slate_native_abi::apps` (the record decodes, and the package is there with its
/// length and hash).
fn check_app<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    record: Option<(&FolderRecord, Option<InstallRecord>)>,
    package: Option<&FolderRecord>,
) -> Result<InstallRecord, String> {
    let record = match record {
        None => return Err("package without an install record".to_string()),
        Some((file, _)) if file.len == 0 => {
            return Err("empty install record (an install that did not finish)".to_string())
        }
        Some((_, None)) => return Err("damaged install record".to_string()),
        Some((_, Some(record))) => record,
    };
    let package = package.ok_or("package missing")?;
    if package.len != u64::from(record.package_len) {
        return Err("package length differs from its record".to_string());
    }
    let bytes = read_all(sys, apps, package, APPS_MAX_BYTES)?;
    match Package::parse(&bytes) {
        Ok(parsed) if *parsed.sha256() == record.package_sha256[..] => Ok(record),
        Ok(_) => Err("package changed: hash mismatch".to_string()),
        Err(error) => Err(format!("package damaged ({error:?})")),
    }
}

fn list<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    verbose: bool,
    out: &mut String,
) -> Result<(), String> {
    let current = contents(sys, apps)?;
    let mut names: Vec<&[u8]> = current.names().collect();
    names.sort_unstable();
    names.dedup();
    let mut lines = String::new();
    for name in names {
        let record = current
            .records
            .iter()
            .find(|(file, _)| app_of_record_file(file.name()) == Some(name))
            .map(|(file, record)| (file, *record));
        let package = current
            .packages
            .iter()
            .find(|file| app_of_package_file(file.name()) == Some(name));
        let shown = String::from_utf8_lossy(name);
        match check_app(sys, apps, record, package) {
            Ok(record) => {
                let [major, minor, patch] = record.version;
                let hash = if verbose {
                    &record.package_sha256[..]
                } else {
                    &record.package_sha256[..SHORT_HASH_BYTES]
                };
                let memory = match record.memory {
                    Some(memory) => {
                        memory_text(u32::from(memory.heap_pages), u32::from(memory.stack_pages))
                    }
                    None => "not recorded (an install from before #563)".to_string(),
                };
                lines.push_str(&format!(
                    "{shown} {major}.{minor}.{patch} program {:#06x} sha256 {}\n  allowed: {}; denied: {}\n  memory: {memory}\n",
                    record.program,
                    hex(hash),
                    grant_list(record.allowed),
                    grant_list(record.requested & !record.allowed)
                ));
            }
            Err(reason) => lines.push_str(&format!("{shown}: damaged: {reason}\n")),
        }
    }
    if lines.is_empty() {
        lines.push_str("no apps installed\n");
    }
    out.push_str(&lines);
    Ok(())
}

fn remove<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    name: &str,
    out: &mut String,
) -> Result<(), String> {
    let record_name = record_file_name(name.as_bytes()).ok_or("bad app name")?;
    let package_name = package_file_name(name.as_bytes()).ok_or("bad app name")?;
    let record = find(apps, sys, text(&record_name))?.filter(|file| !file.is_folder());
    let package = find(apps, sys, text(&package_name))?.filter(|file| !file.is_folder());
    if record.is_none() && package.is_none() {
        return Err(format!("{name}: not installed"));
    }
    // The record first: once it is gone the app is not installed. Refused for space there,
    // nothing is removed yet, so the app is kept; at the package, only the package is (#723).
    if record.is_some() {
        apps.remove(sys, record_name.as_bytes())
            .map_err(|error| describe_remove(error, " The app has been kept."))?;
    }
    if package.is_some() {
        apps.remove(sys, package_name.as_bytes()).map_err(|error| {
            format!(
                "{name} is no longer installed, but its package is left: {}",
                describe_remove(error, "")
            )
        })?;
    }
    out.push_str(&format!("removed {name}\n"));
    Ok(())
}
