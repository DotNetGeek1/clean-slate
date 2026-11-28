//! The file commands (#390): `ls`, `cat`, `touch`, `rm`, `mv`, `cp` and `wc` on the home
//! directory, and the file side of `>` and `>>`.
//!
//! The home directory is the `/home` the Linux shell sees (#304, #312): one flat directory of
//! at most [`DIRECTORY_MAX_ENTRIES`] files, names of at most [`DIRECTORY_NAME_MAX`] bytes and
//! files of at most 1 MiB ([`DIRECTORY_MAX_ENTRY_BYTES`]). A command that would pass a limit
//! fails with a message naming it and changes nothing; nothing is cut short. File names are
//! names in that one directory: there are no paths.
//!
//! Every change is durable when the command ends: each one ends with the directory's commit.
//! Bytes move in [`CHUNK`]-byte pieces, so `cp` and `wc` need no buffer the size of the file;
//! `cat` and a redirection hold the file's bytes in the shell's heap.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::{
    validate_name, DirectoryError, DirectoryTable, DIRECTORY_MAX_ENTRIES,
    DIRECTORY_MAX_ENTRY_BYTES, DIRECTORY_NAME_MAX,
};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_EFBIG, STATUS_EIO, STATUS_ENAMETOOLONG, STATUS_ENOENT, STATUS_ENOSPC,
};
use clean_slate_runtime::storage::{Directory, Entry};
use clean_slate_runtime::{Error, Syscalls};

use crate::shell::{Command, Context, Status, Sys, STATUS_USAGE};

pub static FILES: &[Command] = &[
    Command {
        name: "ls",
        usage: "[file ...]",
        summary: "list the home directory's files and their sizes in bytes",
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

fn directory_full() -> String {
    format!("the home directory is full (the limit is {DIRECTORY_MAX_ENTRIES} files)")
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
        Error::Failed(status) => format!("storage error {}", status as i64),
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
        return Err(directory_full());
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

/// Runs `each` on every name after the command's; the status is 1 if any failed.
fn for_each_name(
    cx: &mut Context<'_>,
    args: &[String],
    mut each: impl FnMut(&mut Context<'_>, Directory, &str) -> Result<(), String>,
) -> Status {
    let command = args[0].as_str();
    if args.len() == 1 {
        return usage(cx, command, "file ...");
    }
    let Some(home) = home(cx, command) else {
        return 1;
    };
    let mut status = 0;
    for name in &args[1..] {
        if let Err(message) = each(cx, home, name) {
            cx.error(command, &format!("{name}: {message}"));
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

fn ls(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(home) = home(cx, "ls") else {
        return 1;
    };
    let table = match table(cx, home) {
        Ok(table) => table,
        Err(message) => {
            cx.error("ls", &message);
            return 1;
        }
    };
    if args.len() == 1 {
        let mut entries: Vec<_> = table.live().map(|(_, entry)| entry).collect();
        entries.sort_by(|a, b| a.name().cmp(b.name()));
        let listing: String = entries
            .iter()
            .map(|entry| listing_line(entry.name(), entry.len))
            .collect();
        cx.out.write_str(&listing);
        return 0;
    }
    let mut status = 0;
    for name in &args[1..] {
        match table
            .find(name.as_bytes())
            .and_then(|slot| table.entry(slot))
        {
            Some(entry) => cx.out.write_str(&listing_line(entry.name(), entry.len)),
            None => {
                cx.error("ls", &format!("{name}: {NO_SUCH_FILE}"));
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
    for_each_name(cx, args, |cx, home, name| {
        let entry = open(cx, home, name)?;
        read_chunks(cx, &entry, |cx, bytes| cx.out.write(bytes))
    })
}

fn touch(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, home, name| {
        create(home, &mut cx.sys(), name).map(drop)
    })
}

fn rm(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, home, name| {
        check_name(name)?;
        home.unlink(&mut cx.sys(), name.as_bytes())
            .map_err(describe)
    })
}

/// `from` and `to` of `mv` and `cp`, and the home directory.
fn two_names<'a>(
    cx: &mut Context<'_>,
    args: &'a [String],
) -> Option<(Directory, &'a str, &'a str)> {
    let command = args[0].as_str();
    let [_, from, to] = args else {
        usage(cx, command, "from to");
        return None;
    };
    let home = home(cx, command)?;
    Some((home, from, to))
}

fn mv(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some((home, from, to)) = two_names(cx, args) else {
        return if args.len() == 3 { 1 } else { STATUS_USAGE };
    };
    let result = check_name(from)
        .and_then(|()| check_name(to))
        .and_then(|()| {
            home.rename(&mut cx.sys(), from.as_bytes(), to.as_bytes())
                .map_err(describe)
        });
    match result {
        Ok(()) => 0,
        Err(message) => {
            cx.error("mv", &format!("{from}: {message}"));
            1
        }
    }
}

fn copy(cx: &mut Context<'_>, home: Directory, from: &str, to: &str) -> Result<(), String> {
    let source = open(cx, home, from)?;
    if from == to {
        return Err(format!("{to} is the same file"));
    }
    let target = create(home, &mut cx.sys(), to)?;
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
    finish_entry(home, &mut cx.sys(), &target, offset)
}

fn cp(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some((home, from, to)) = two_names(cx, args) else {
        return if args.len() == 3 { 1 } else { STATUS_USAGE };
    };
    match copy(cx, home, from, to) {
        Ok(()) => 0,
        Err(message) => {
            cx.error("cp", &format!("{from}: {message}"));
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
    let status = for_each_name(cx, args, |cx, home, name| {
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
        cx.out.write_str(&counts.line(name));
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
