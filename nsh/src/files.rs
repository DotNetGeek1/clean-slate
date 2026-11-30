//! The file commands (#390): `ls`, `cat`, `touch`, `rm`, `mv`, `cp` and `wc` on the home
//! directory, and the file side of `>` and `>>`.
//!
//! The home directory is the `/home` the Linux shell sees (#304, #312): one flat directory of
//! at most [`DIRECTORY_MAX_ENTRIES`] files, names of at most [`DIRECTORY_NAME_MAX`] bytes and
//! files of at most 1 MiB ([`DIRECTORY_MAX_ENTRY_BYTES`]). A command that would pass a limit
//! fails with a message naming it and changes nothing; nothing is cut short.
//!
//! Home also holds its named folders (`directory::NAMED_FOLDERS`, #414), `Documents/` for
//! now, each a directory of its own with the same limits. A file argument is `name` (in home)
//! or `Folder/name`; `ls Folder` lists the folder, and `mv` and `cp` take `Folder/` as a
//! target that keeps the file's name. There is one level: a folder holds files only. A folder's
//! name is not a file name in home, so a file there of that name (made by the Linux shell) is
//! out of the native shell's reach.
//!
//! Every change is durable when the command ends: each one ends with the directory's commit.
//! Bytes move in [`CHUNK`]-byte pieces, so `cp` and `wc` need no buffer the size of the file;
//! `cat` and a redirection hold the file's bytes in the shell's heap.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::{
    named_folder, named_folders, validate_name, DirectoryError, DirectoryTable,
    DIRECTORY_MAX_ENTRIES, DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX, NAMED_FOLDERS,
};
use clean_slate_native_abi::status::{
    Status as NativeStatus, STATUS_EACCES, STATUS_EFBIG, STATUS_EIO, STATUS_ENAMETOOLONG,
    STATUS_ENOENT, STATUS_ENOSPC,
};
use clean_slate_runtime::storage::{Directory, Entry};
use clean_slate_runtime::{Error, Syscalls};

use crate::shell::{Command, Context, Status, Sys, STATUS_USAGE};

pub static FILES: &[Command] = &[
    Command {
        name: "ls",
        usage: "[file ...]",
        summary: "list the home directory (or a folder, as `ls Documents`) with sizes in bytes",
        run: ls,
    },
    Command {
        name: "cat",
        usage: "file ...",
        summary: "print the files, one after another",
        run: cat,
    },
    Command {
        name: "touch",
        usage: "file ...",
        summary: "create empty files (an existing file is left as it is)",
        run: touch,
    },
    Command {
        name: "rm",
        usage: "file ...",
        summary: "remove files",
        run: rm,
    },
    Command {
        name: "mv",
        usage: "from to",
        summary: "rename a file, replacing any file named to",
        run: mv,
    },
    Command {
        name: "cp",
        usage: "from to",
        summary: "copy a file, replacing any file named to",
        run: cp,
    },
    Command {
        name: "wc",
        usage: "file ...",
        summary: "count the lines, words and bytes of files",
        run: wc,
    },
];

/// The bytes one storage round trip of a command moves.
pub const CHUNK: usize = 4096;

pub const TOO_LARGE: &str = "file too large (the limit is 1 MiB)";
const NO_HOME: &str = "no home directory (the shell was started without one)";
const NO_SUCH_FILE: &str = "no such file";

const _: () = assert!(DIRECTORY_MAX_ENTRY_BYTES == 1024 * 1024);

fn name_too_long() -> String {
    format!("name too long (the limit is {DIRECTORY_NAME_MAX} bytes)")
}

/// What the person calls `dir`: the home directory, or one of its folders.
fn place(dir: Directory) -> String {
    match NAMED_FOLDERS.iter().find(|folder| folder.id == dir.id()) {
        Some(folder) => format!("the {} folder", String::from_utf8_lossy(folder.name)),
        None => "the home directory".to_string(),
    }
}

fn directory_full(dir: Directory) -> String {
    format!(
        "{} is full (the limit is {DIRECTORY_MAX_ENTRIES} files)",
        place(dir)
    )
}

/// The directory and the name in it that the file argument `path` names: `name` in home, or
/// `Folder/name` in one of home's named folders. A folder's own name is not a file.
fn resolve(home: Directory, path: &str) -> Result<(Directory, &str), String> {
    match path.split_once('/') {
        None if named_folder(home.id(), path.as_bytes()).is_some() => {
            Err(format!("{path} is a folder"))
        }
        None => Ok((home, path)),
        Some((folder, name)) => {
            let dir = home
                .folder(folder.as_bytes())
                .map_err(|_| format!("no such folder: {folder}"))?;
            Ok((dir, name))
        }
    }
}

/// The folder `path` names, as `ls` takes it: `Folder` or `Folder/`.
fn folder_of(home: Directory, path: &str) -> Option<Directory> {
    home.folder(path.strip_suffix('/').unwrap_or(path).as_bytes())
        .ok()
}

/// What a failed storage call means to the person at the shell.
pub fn describe(error: Error) -> String {
    match error {
        Error::Failed(STATUS_ENOENT) => NO_SUCH_FILE.to_string(),
        Error::Failed(STATUS_EFBIG) => TOO_LARGE.to_string(),
        Error::Failed(STATUS_ENOSPC) => "no space left in storage".to_string(),
        Error::Failed(STATUS_ENAMETOOLONG) => name_too_long(),
        Error::Failed(STATUS_EACCES) => "permission denied".to_string(),
        Error::Failed(STATUS_EIO) => "storage I/O error".to_string(),
        Error::Gone => "the storage service is gone".to_string(),
        Error::TimedOut => "storage timed out".to_string(),
        Error::WouldBlock => "storage is busy".to_string(),
        Error::Failed(status) => match NativeStatus::from_raw(status) {
            Some(status) => format!("storage error: {}", status.message()),
            None => format!("storage error {}", status as i64),
        },
    }
}

/// `name` as a file name, or why it is not one.
fn check_name(name: &str) -> Result<(), String> {
    match validate_name(name.as_bytes()) {
        Ok(()) => Ok(()),
        Err(DirectoryError::NameTooLong) => Err(name_too_long()),
        Err(_) => Err(format!("not a file name: {name:?}")),
    }
}

/// The entry `name`, created empty when there is none: [`Directory::create`] with the limits
/// checked first, so each has its own message.
fn create<S: Syscalls>(home: Directory, sys: &mut S, name: &str) -> Result<Entry, String> {
    check_name(name)?;
    let table = home.table(sys).map_err(describe)?;
    if table.find(name.as_bytes()).is_none() && table.live_count() == DIRECTORY_MAX_ENTRIES {
        return Err(directory_full(home));
    }
    home.create(sys, name.as_bytes()).map_err(describe)
}

/// Makes `entry` exactly `len` bytes long, its bytes up to there already staged, and commits.
fn finish_entry<S: Syscalls>(
    home: Directory,
    sys: &mut S,
    entry: &Entry,
    len: u64,
) -> Result<(), String> {
    entry.object.truncate(sys, len).map_err(describe)?;
    home.set_len(sys, entry.slot, len).map_err(describe)
}

/// Where `>` or `>>` puts a command's output: the file is created (or found) before the
/// command runs, and written when it is done.
pub struct RedirectFile {
    home: Directory,
    entry: Entry,
    append: bool,
}

impl RedirectFile {
    pub fn open(
        home: Option<Directory>,
        sys: &mut dyn Syscalls,
        name: &str,
        append: bool,
    ) -> Result<Self, String> {
        let home = home.ok_or_else(|| NO_HOME.to_string())?;
        let (home, name) = resolve(home, name)?;
        let entry = create(home, &mut Sys(sys), name)?;
        Ok(Self {
            home,
            entry,
            append,
        })
    }

    /// The most output the file takes.
    pub fn room(&self) -> usize {
        let used = if self.append { self.entry.len } else { 0 };
        DIRECTORY_MAX_ENTRY_BYTES.saturating_sub(used) as usize
    }

    /// Writes `bytes`: in place of the file's bytes, or after them for `>>`.
    pub fn finish(self, sys: &mut dyn Syscalls, bytes: &[u8]) -> Result<(), String> {
        let sys = &mut Sys(sys);
        let offset = if self.append { self.entry.len } else { 0 };
        if !bytes.is_empty() {
            self.entry
                .object
                .write_at(sys, offset, bytes)
                .map_err(describe)?;
        }
        finish_entry(self.home, sys, &self.entry, offset + bytes.len() as u64)
    }
}

/// The home directory, or an error saying there is none.
fn home(cx: &mut Context<'_>, command: &str) -> Option<Directory> {
    if cx.state.home.is_none() {
        cx.error(command, NO_HOME);
    }
    cx.state.home
}

fn usage(cx: &mut Context<'_>, command: &str, usage: &str) -> Status {
    cx.error(command, &format!("usage: {command} {usage}"));
    STATUS_USAGE
}

/// Runs `each` on the directory, name and path of every file argument after the command's;
/// the status is 1 if any failed.
fn for_each_name(
    cx: &mut Context<'_>,
    args: &[String],
    mut each: impl FnMut(&mut Context<'_>, Directory, &str, &str) -> Result<(), String>,
) -> Status {
    let command = args[0].as_str();
    if args.len() == 1 {
        return usage(cx, command, "file ...");
    }
    let Some(home) = home(cx, command) else {
        return 1;
    };
    let mut status = 0;
    for path in &args[1..] {
        let result = resolve(home, path).and_then(|(dir, name)| each(cx, dir, name, path));
        if let Err(message) = result {
            cx.error(command, &format!("{path}: {message}"));
            status = 1;
        }
    }
    status
}

fn table(cx: &mut Context<'_>, home: Directory) -> Result<DirectoryTable, String> {
    home.table(&mut cx.sys()).map_err(describe)
}

fn listing_line(name: &[u8], len: u32) -> String {
    format!("{len:>8}  {}\n", String::from_utf8_lossy(name))
}

/// The listing of `dir`: its files in name order, then, in home, its folders as `name/`.
fn listing(dir: Directory, table: &DirectoryTable) -> String {
    let mut entries: Vec<_> = table.live().map(|(_, entry)| entry).collect();
    entries.sort_by(|a, b| a.name().cmp(b.name()));
    let mut listing: String = entries
        .iter()
        .map(|entry| listing_line(entry.name(), entry.len))
        .collect();
    for folder in named_folders(dir.id()) {
        listing.push_str(&format!(
            "{:>8}  {}/\n",
            "-",
            String::from_utf8_lossy(folder.name)
        ));
    }
    listing
}

fn ls(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(home) = home(cx, "ls") else {
        return 1;
    };
    if args.len() == 1 {
        return match table(cx, home) {
            Ok(table) => {
                cx.out.write_str(&listing(home, &table));
                0
            }
            Err(message) => {
                cx.error("ls", &message);
                1
            }
        };
    }
    let mut status = 0;
    for path in &args[1..] {
        let result = match folder_of(home, path) {
            Some(folder) => table(cx, folder).map(|table| listing(folder, &table)),
            None => resolve(home, path).and_then(|(dir, name)| {
                let table = table(cx, dir)?;
                table
                    .find(name.as_bytes())
                    .and_then(|slot| table.entry(slot))
                    .map(|entry| listing_line(path.as_bytes(), entry.len))
                    .ok_or_else(|| NO_SUCH_FILE.to_string())
            }),
        };
        match result {
            Ok(text) => cx.out.write_str(&text),
            Err(message) => {
                cx.error("ls", &format!("{path}: {message}"));
                status = 1;
            }
        }
    }
    status
}

/// Calls `each` on the bytes of `entry`, a chunk at a time, up to the length its directory
/// recorded.
fn read_chunks(
    cx: &mut Context<'_>,
    entry: &Entry,
    mut each: impl FnMut(&mut Context<'_>, &[u8]),
) -> Result<(), String> {
    let mut buffer = [0u8; CHUNK];
    let mut offset = 0u64;
    while offset < entry.len {
        let want = (entry.len - offset).min(CHUNK as u64) as usize;
        let read = entry
            .object
            .read_at(&mut cx.sys(), offset, &mut buffer[..want])
            .map_err(describe)?;
        each(cx, &buffer[..read]);
        if read < want {
            break;
        }
        offset += read as u64;
    }
    Ok(())
}

fn open(cx: &mut Context<'_>, home: Directory, name: &str) -> Result<Entry, String> {
    check_name(name)?;
    home.open(&mut cx.sys(), name.as_bytes()).map_err(describe)
}

fn cat(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, home, name, _| {
        let entry = open(cx, home, name)?;
        read_chunks(cx, &entry, |cx, bytes| cx.out.write(bytes))
    })
}

fn touch(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, home, name, _| {
        create(home, &mut cx.sys(), name).map(drop)
    })
}

fn rm(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, home, name, _| {
        check_name(name)?;
        home.unlink(&mut cx.sys(), name.as_bytes())
            .map_err(describe)
    })
}

/// Where `mv` and `cp` read and write: the source's directory and name, the target's.
struct Move<'a> {
    from: (Directory, &'a str),
    to: (Directory, &'a str),
}

/// `from` and `to` of `mv` and `cp`, resolved in the home directory. A target `Folder/`
/// keeps the source's name.
fn two_names<'a>(
    cx: &mut Context<'_>,
    args: &'a [String],
) -> Option<Result<Move<'a>, (&'a str, String)>> {
    let command = args[0].as_str();
    let [_, from, to] = args else {
        usage(cx, command, "from to");
        return None;
    };
    let home = home(cx, command)?;
    let source = match resolve(home, from) {
        Ok(source) => source,
        Err(message) => return Some(Err((from.as_str(), message))),
    };
    let target = match folder_of(home, to).filter(|_| to.ends_with('/')) {
        Some(folder) => Ok((folder, source.1)),
        None => resolve(home, to),
    };
    Some(match target {
        Ok(target) => Ok(Move {
            from: source,
            to: target,
        }),
        Err(message) => Err((to.as_str(), message)),
    })
}

fn mv(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(names) = two_names(cx, args) else {
        return if args.len() == 3 { 1 } else { STATUS_USAGE };
    };
    let result = names.and_then(|Move { from, to }| {
        let fail = |message| (args[1].as_str(), message);
        check_name(from.1)
            .and_then(|()| check_name(to.1))
            .map_err(fail)?;
        if from.0 == to.0 {
            return from
                .0
                .rename(&mut cx.sys(), from.1.as_bytes(), to.1.as_bytes())
                .map_err(describe)
                .map_err(fail);
        }
        // Between folders: a copy, then the source goes.
        copy(cx, from, to).map_err(fail)?;
        from.0
            .unlink(&mut cx.sys(), from.1.as_bytes())
            .map_err(describe)
            .map_err(fail)
    });
    match result {
        Ok(()) => 0,
        Err((path, message)) => {
            cx.error("mv", &format!("{path}: {message}"));
            1
        }
    }
}

fn copy(
    cx: &mut Context<'_>,
    (from_dir, from): (Directory, &str),
    (to_dir, to): (Directory, &str),
) -> Result<(), String> {
    let source = open(cx, from_dir, from)?;
    if from_dir == to_dir && from == to {
        return Err(format!("{to} is the same file"));
    }
    let target = create(to_dir, &mut cx.sys(), to)?;
    let mut offset = 0u64;
    let mut failed = None;
    read_chunks(cx, &source, |cx, bytes| {
        if failed.is_some() {
            return;
        }
        match target.object.write_at(&mut cx.sys(), offset, bytes) {
            Ok(()) => offset += bytes.len() as u64,
            Err(error) => failed = Some(describe(error)),
        }
    })?;
    if let Some(message) = failed {
        return Err(message);
    }
    finish_entry(to_dir, &mut cx.sys(), &target, offset)
}

fn cp(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(names) = two_names(cx, args) else {
        return if args.len() == 3 { 1 } else { STATUS_USAGE };
    };
    let result = names.and_then(|Move { from, to }| {
        copy(cx, from, to).map_err(|message| (args[1].as_str(), message))
    });
    match result {
        Ok(()) => 0,
        Err((path, message)) => {
            cx.error("cp", &format!("{path}: {message}"));
            1
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Counts {
    lines: u64,
    words: u64,
    bytes: u64,
}

impl Counts {
    fn line(&self, name: &str) -> String {
        format!(
            "{:>7} {:>7} {:>7} {name}\n",
            self.lines, self.words, self.bytes
        )
    }
}

fn wc(cx: &mut Context<'_>, args: &[String]) -> Status {
    let mut total = Counts::default();
    let status = for_each_name(cx, args, |cx, home, name, path| {
        let entry = open(cx, home, name)?;
        let mut counts = Counts::default();
        let mut in_word = false;
        read_chunks(cx, &entry, |_, bytes| {
            for &byte in bytes {
                let blank = byte.is_ascii_whitespace();
                if !blank && !in_word {
                    counts.words += 1;
                }
                in_word = !blank;
                counts.lines += u64::from(byte == b'\n');
            }
            counts.bytes += bytes.len() as u64;
        })?;
        cx.out.write_str(&counts.line(path));
        total.lines += counts.lines;
        total.words += counts.words;
        total.bytes += counts.bytes;
        Ok(())
    });
    if args.len() > 2 {
        cx.out.write_str(&total.line("total"));
    }
    status
}
