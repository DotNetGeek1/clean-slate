//! The `app` command (#447): install, list and remove native app packages (`.csapp`, #445)
//! in the apps folder (`clean_slate_native_abi::apps`).
//!
//! - `app install FILE [--allow GRANT,...|none]` reads `FILE` from home (`name` or
//!   `Folder/name`, as the file commands take it), checks it with `Package::parse`, prints the
//!   grants it asks for, and copies it into the apps folder with an install record of which
//!   were allowed. The person installing decides with `--allow`: the grants it lists are
//!   allowed, the rest the package asks for are denied, and `--allow none` denies them all. A
//!   package that asks for grants is refused without `--allow`, so nothing is ever allowed by
//!   default and a serial line or a lane can answer without a prompt. A package that asks for
//!   a grant an installed app may never have (anything but the ones a program can be started
//!   with, `INSTALLABLE_GRANTS`) is refused, as is `--allow` naming a grant it does not ask
//!   for.
//! - `app list` shows each installed app: name, version, program number, and its allowed and
//!   denied grants.
//! - `app remove NAME` deletes the app's install record and its package. The storage service
//!   records each delete in the privacy ledger (the apps folder is ledgered), so `ledger nsh`
//!   shows them.
//!
//! The apps folder needs `Grant::AppInstaller`; without it `app` says so and changes nothing.
//! An app name is at most `APP_NAME_MAX` bytes (26) without `/`, so its files' names fit a
//! folder name. Program numbers come from `next_program`: the lowest number above the
//! program table's range that no installed app has; an install that finds, once its record
//! is written, another app with its number (a second shell installing at the same moment)
//! takes itself back out.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_native_abi::apps::{
    app_of_package_file, app_of_record_file, next_program, package_file_name, record_file_name,
    valid_app_name, InstallRecord, APPS_MAX_BYTES, APPS_MAX_INSTALLED, APP_NAME_MAX, GRANT_ID_MAX,
    INSTALLABLE_GRANTS, INSTALL_RECORD_BYTES, PACKAGE_HASH_BYTES,
};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::status::STATUS_ENOSPC;
use clean_slate_package::{GrantId, Package};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

use crate::files::{describe, find, resolve};
use crate::shell::{Command, Context, Status, STATUS_USAGE};

pub static APP: &[Command] = &[Command {
    name: "app",
    usage: "install FILE [--allow G,..|none] | list | remove NAME",
    summary: "install, list or remove native app packages",
    run: app,
}];

const NO_APPS: &str = "no apps folder (the shell was started without the installer grant)";
const NO_HOME: &str = "no home directory (the shell was started without one)";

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

/// One parsed `app` command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCommand {
    /// `app install FILE [--allow ...]`. `allow` is `None` without `--allow`, else the grant
    /// bits it lists (0 for `none`).
    Install {
        file: String,
        allow: Option<u64>,
    },
    List,
    Remove {
        name: String,
    },
}

/// Parses `app`'s arguments (`args[0]` is `app`); the error is the message to print.
pub fn parse_app(args: &[String]) -> Result<AppCommand, String> {
    let rest = args.get(2..).unwrap_or(&[]);
    match args.get(1).map(String::as_str) {
        Some("install") => parse_install(rest),
        Some("list") if rest.is_empty() => Ok(AppCommand::List),
        Some("list") => Err("usage: app list".to_string()),
        Some("remove") => match rest {
            [name] if valid_app_name(name.as_bytes()) => {
                Ok(AppCommand::Remove { name: name.clone() })
            }
            [name] => Err(format!("not an app name: {name:?}")),
            _ => Err("usage: app remove NAME".to_string()),
        },
        Some(other) => Err(format!("no subcommand {other} (install, list or remove)")),
        None => Err(format!("usage: app {}", APP[0].usage)),
    }
}

fn parse_install(rest: &[String]) -> Result<AppCommand, String> {
    const USAGE: &str = "usage: app install FILE [--allow GRANT,...|none]";
    let mut file = None;
    let mut allow = None;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        if word == "--allow" {
            let list = words.next().ok_or_else(|| USAGE.to_string())?;
            if allow.replace(parse_allow(list)?).is_some() {
                return Err("--allow given twice".to_string());
            }
        } else if word.starts_with("--") {
            return Err(format!("unknown option {word}"));
        } else if file.replace(word.clone()).is_some() {
            return Err(USAGE.to_string());
        }
    }
    let file = file.ok_or_else(|| USAGE.to_string())?;
    Ok(AppCommand::Install { file, allow })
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
    let Some(apps) = cx.state.apps else {
        cx.error("app", NO_APPS);
        return 1;
    };
    let home = cx.state.home;
    let mut text = String::new();
    let result = {
        let mut sys = cx.sys();
        match command {
            AppCommand::Install { file, allow } => {
                install(&mut sys, home, apps, &file, allow, &mut text)
            }
            AppCommand::List => list(&mut sys, apps, &mut text),
            AppCommand::Remove { name } => remove(&mut sys, apps, &name, &mut text),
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

/// The install record in file `file` of the apps folder; `None` when it does not decode.
fn read_record<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    file: &FolderRecord,
) -> Result<Option<InstallRecord>, String> {
    if file.is_folder() || file.len != INSTALL_RECORD_BYTES as u64 {
        return Ok(None);
    }
    let mut bytes = [0u8; INSTALL_RECORD_BYTES];
    let read = apps
        .file(file)
        .read_at(sys, 0, &mut bytes)
        .map_err(describe)?;
    if read != INSTALL_RECORD_BYTES {
        return Ok(None);
    }
    let record = InstallRecord::decode(&bytes).ok();
    // A record names the app its file is named for.
    Ok(record.filter(|record| app_of_record_file(file.name()) == Some(record.name())))
}

/// What the apps folder holds: each record file with its decoded record, if it decodes, and
/// the package files.
struct Installed {
    records: Vec<(FolderRecord, Option<InstallRecord>)>,
    packages: Vec<FolderRecord>,
}

fn installed<S: Syscalls>(sys: &mut S, apps: Folder) -> Result<Installed, String> {
    let mut records = Vec::new();
    let mut packages = Vec::new();
    for child in children(sys, apps)? {
        if app_of_record_file(child.name()).is_some() {
            let record = read_record(sys, apps, &child)?;
            records.push((child, record));
        } else if app_of_package_file(child.name()).is_some() {
            packages.push(child);
        }
    }
    Ok(Installed { records, packages })
}

/// Reads all of `file` in `folder`, which is at most [`APPS_MAX_BYTES`] long.
fn read_all<S: Syscalls>(
    sys: &mut S,
    folder: Folder,
    file: &FolderRecord,
) -> Result<Vec<u8>, String> {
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

/// Creates file `name` in `apps` (or takes the one there), writes `bytes` as all of it and
/// commits.
fn write_file<S: Syscalls>(
    sys: &mut S,
    apps: Folder,
    name: &str,
    bytes: &[u8],
) -> Result<(), String> {
    let file = match find(apps, sys, name)? {
        Some(file) if file.is_folder() => return Err(format!("{name} is a folder")),
        Some(file) => file,
        None => apps
            .create_file(sys, name.as_bytes())
            .map_err(write_error)?,
    };
    let object = apps.file(&file);
    object.write_at(sys, 0, bytes).map_err(write_error)?;
    object
        .truncate(sys, bytes.len() as u64)
        .map_err(write_error)?;
    apps.commit(sys).map_err(write_error)
}

fn install<S: Syscalls>(
    sys: &mut S,
    home: Option<Folder>,
    apps: Folder,
    path: &str,
    allow: Option<u64>,
    out: &mut String,
) -> Result<(), String> {
    let home = home.ok_or_else(|| NO_HOME.to_string())?;
    let (folder, file_name) =
        resolve(home, sys, path).map_err(|message| format!("{path}: {message}"))?;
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
    let bytes = read_all(sys, folder, &file).map_err(|message| format!("{path}: {message}"))?;
    let package = Package::parse(&bytes)
        .map_err(|error| format!("{path}: not a package this system reads ({error:?})"))?;
    let name = package.name();
    if !valid_app_name(name.as_bytes()) {
        return Err(format!(
            "{name}: an installed app's name is at most {APP_NAME_MAX} bytes without '/'"
        ));
    }
    let requested = package
        .grants()
        .fold(0, |bits, grant| bits | grant_bit(grant));
    let version = package.version();
    out.push_str(&format!(
        "{name} {}.{}.{} asks for: {}\n",
        version.major,
        version.minor,
        version.patch,
        grant_list(requested)
    ));
    let never = requested & !INSTALLABLE_GRANTS;
    if never != 0 {
        return Err(format!(
            "{name} asks for {}, which an installed app cannot be given; nothing was installed",
            grant_list(never)
        ));
    }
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
            return Err(format!(
                "allow or deny {name}'s grants with --allow GRANT,... or --allow none; nothing was installed"
            ));
        }
    };

    let current = installed(sys, apps)?;
    let record_name = record_file_name(name.as_bytes()).ok_or("bad app name")?;
    let package_name = package_file_name(name.as_bytes()).ok_or("bad app name")?;
    if current
        .records
        .iter()
        .any(|(file, _)| file.name() == record_name.as_bytes())
    {
        return Err(format!(
            "{name} is already installed; remove it first (app remove {name})"
        ));
    }
    if current.records.len() >= APPS_MAX_INSTALLED {
        return Err(format!(
            "the apps folder is full ({APPS_MAX_INSTALLED} apps); remove an app first"
        ));
    }
    let used: Vec<u16> = current
        .records
        .iter()
        .filter_map(|(_, record)| record.map(|record| record.program))
        .collect();
    let program = next_program(&used).ok_or("every installed program number is taken")?;
    let mut hash = [0u8; PACKAGE_HASH_BYTES];
    hash.copy_from_slice(package.sha256());
    let record = InstallRecord::new(
        name.as_bytes(),
        program,
        [version.major, version.minor, version.patch],
        requested,
        allowed,
        bytes.len() as u32,
        hash,
    )
    .map_err(|error| format!("{name}: cannot record the install ({error:?})"))?;

    // The package first, the record last: the record is what makes the app installed.
    let package_text = core::str::from_utf8(package_name.as_bytes()).unwrap_or_default();
    let record_text = core::str::from_utf8(record_name.as_bytes()).unwrap_or_default();
    if let Err(message) = write_file(sys, apps, package_text, &bytes) {
        let _ = apps.remove(sys, package_name.as_bytes());
        return Err(message);
    }
    if let Err(message) = write_file(sys, apps, record_text, &record.encode()) {
        let _ = apps.remove(sys, record_name.as_bytes());
        let _ = apps.remove(sys, package_name.as_bytes());
        return Err(message);
    }
    // Another shell may have installed an app with the same number between the listing and
    // the write. Each install checks after its own record is written, so of two such records
    // at least one install sees the other and takes itself back out.
    let clash = installed(sys, apps)?.records.iter().any(|(_, other)| {
        other.is_some_and(|other| other.program == program && other.name() != name.as_bytes())
    });
    if clash {
        let _ = apps.remove(sys, record_name.as_bytes());
        let _ = apps.remove(sys, package_name.as_bytes());
        return Err(format!(
            "another install took program {program:#06x} at the same time; nothing was installed, try again"
        ));
    }
    // Short lines: a console line is at most 64 bytes.
    out.push_str(&format!(
        "allowed: {}\ndenied: {}\ninstalled {name} as program {program:#06x}\n",
        grant_list(allowed),
        grant_list(requested & !allowed)
    ));
    Ok(())
}

fn list<S: Syscalls>(sys: &mut S, apps: Folder, out: &mut String) -> Result<(), String> {
    let mut current = installed(sys, apps)?;
    current
        .records
        .sort_by(|(a, _), (b, _)| a.name().cmp(b.name()));
    let mut lines = String::new();
    for (file, record) in &current.records {
        match record {
            Some(record) => {
                let [major, minor, patch] = record.version;
                lines.push_str(&format!(
                    "{}  {major}.{minor}.{patch}  program {:#06x}  allowed: {}  denied: {}\n",
                    String::from_utf8_lossy(record.name()),
                    record.program,
                    grant_list(record.allowed),
                    grant_list(record.requested & !record.allowed)
                ));
            }
            None => lines.push_str(&format!(
                "{}: damaged install record\n",
                String::from_utf8_lossy(file.name())
            )),
        }
    }
    for package in &current.packages {
        let name = app_of_package_file(package.name()).unwrap_or_default();
        let has_record = current
            .records
            .iter()
            .any(|(file, _)| app_of_record_file(file.name()) == Some(name));
        if !has_record {
            lines.push_str(&format!(
                "{}: package without an install record (an install that did not finish)\n",
                String::from_utf8_lossy(package.name())
            ));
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
    let record_text = core::str::from_utf8(record_name.as_bytes()).unwrap_or_default();
    let package_text = core::str::from_utf8(package_name.as_bytes()).unwrap_or_default();
    let record = find(apps, sys, record_text)?.filter(|file| !file.is_folder());
    let package = find(apps, sys, package_text)?.filter(|file| !file.is_folder());
    if record.is_none() && package.is_none() {
        return Err(format!("{name}: not installed"));
    }
    // The record first: once it is gone the app is not installed.
    if record.is_some() {
        apps.remove(sys, record_name.as_bytes()).map_err(describe)?;
    }
    if package.is_some() {
        apps.remove(sys, package_name.as_bytes())
            .map_err(describe)?;
    }
    out.push_str(&format!("removed {name}\n"));
    Ok(())
}
