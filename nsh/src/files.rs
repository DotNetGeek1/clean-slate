//! The file commands (#390): `ls`, `cat`, `touch`, `rm`, `mv`, `cp` and `wc` on the home
//! folder, and the file side of `>` and `>>`.
//!
//! Home is the native home folder (#509, `directory::HOME_DIRECTORY_ID`), which the Linux
//! shell sees as `/home`: a folder of the store, reached through the shell's home capability
//! with the folder operations (`storage::Folder`). Names are 1 to 32 bytes
//! ([`FOLDER_NAME_MAX`]), and the shell keeps files to 1 MiB ([`MAX_FILE_BYTES`]). A command
//! that would pass a limit fails with a message naming it and changes nothing; nothing is cut
//! short.
//!
//! A file argument is `name` (in home) or `Folder/name`, in one of home's folders
//! (`Documents/`, which the storage service makes); `ls Folder` lists the folder, and `mv`
//! and `cp` take `Folder/` as a target that keeps the file's name. A folder's own name is not
//! a file: the commands refuse it. Making and entering folders is #466's.
//!
//! Every change is durable when the command ends: creates, renames and removes are committed
//! by the storage service, and a file's bytes by the commit each write ends with. Bytes move in
//! [`CHUNK`]-byte pieces, so `cp` and `wc` need no buffer the size of the file; `cat` and a
//! redirection hold the file's bytes in the shell's heap.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRY_BYTES;
use clean_slate_native_abi::object::{
    validate_folder_name, FolderNameError, FolderRecord, FOLDER_NAME_MAX,
};
use clean_slate_native_abi::status::{
    Status as NativeStatus, STATUS_EACCES, STATUS_EEXIST, STATUS_EFBIG, STATUS_EIO, STATUS_EISDIR,
    STATUS_ENAMETOOLONG, STATUS_ENOENT, STATUS_ENOSPC, STATUS_ENOTDIR,
};
use clean_slate_runtime::storage::Folder;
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

/// The largest file the shell writes.
pub const MAX_FILE_BYTES: u64 = DIRECTORY_MAX_ENTRY_BYTES;

pub const TOO_LARGE: &str = "file too large (the limit is 1 MiB)";
const NO_HOME: &str = "no home directory (the shell was started without one)";
const NO_SUCH_FILE: &str = "no such file";

const _: () = assert!(MAX_FILE_BYTES == 1024 * 1024);

fn name_too_long() -> String {
    format!("name too long (the limit is {FOLDER_NAME_MAX} bytes)")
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
        Error::Failed(STATUS_EEXIST) => "a folder has that name".to_string(),
        Error::Failed(STATUS_EISDIR) => "is a folder".to_string(),
        Error::Failed(STATUS_ENOTDIR) => "not a folder".to_string(),
        Error::Gone => "the storage service is gone".to_string(),
        Error::TimedOut => "storage timed out".to_string(),
        Error::WouldBlock => "storage is busy".to_string(),
        Error::Failed(status) => match NativeStatus::from_raw(status) {
            Some(status) => format!("storage error: {}", status.message()),
            None => format!("storage error {}", status as i64),
        },
    }
}

/// What a failed remove of a file means; `kept` says what a refusal for space left as it was
/// (empty when the caller says it). `ENOSPC` is always definite here (#723): a remove is
/// one storage request, and the store answers "no space" only for a request it refused whole.
/// A busy queue is `WouldBlock`, and a commit that failed after the remove was staged is `EIO`,
/// so neither says that the file was kept.
pub(crate) fn describe_remove(error: Error, kept: &str) -> String {
    match error {
        Error::Failed(STATUS_ENOSPC) => {
            format!("Not enough free space to complete deletion.{kept}")
        }
        other => describe(other),
    }
}

/// `name` as a file name, or why it is not one.
fn check_name(name: &str) -> Result<(), String> {
    match validate_folder_name(name.as_bytes()) {
        Ok(()) => Ok(()),
        Err(FolderNameError::TooLong) => Err(name_too_long()),
        Err(FolderNameError::Invalid) => Err(format!("not a file name: {name:?}")),
    }
}

/// The child `name` of `folder`, `None` when there is none.
pub(crate) fn find<S: Syscalls>(
    folder: Folder,
    sys: &mut S,
    name: &str,
) -> Result<Option<FolderRecord>, String> {
    if check_name(name).is_err() {
        return Ok(None);
    }
    match folder.lookup(sys, name.as_bytes()) {
        Ok(record) => Ok(Some(record)),
        Err(Error::Failed(STATUS_ENOENT)) => Ok(None),
        Err(error) => Err(describe(error)),
    }
}

/// The folder and the name in it that the file argument `path` names: `name` in home, or
/// `Folder/name` in one of home's folders. A folder's own name is not a file.
pub(crate) fn resolve<'a, S: Syscalls>(
    home: Folder,
    sys: &mut S,
    path: &'a str,
) -> Result<(Folder, &'a str), String> {
    match path.split_once('/') {
        None => match find(home, sys, path)? {
            Some(record) if record.is_folder() => Err(format!("{path} is a folder")),
            _ => Ok((home, path)),
        },
        Some((folder, name)) => {
            let found = find(home, sys, folder)?.filter(FolderRecord::is_folder);
            let record = found.ok_or_else(|| format!("no such folder: {folder}"))?;
            Ok((home.folder(&record).map_err(describe)?, name))
        }
    }
}

/// The folder `path` names, as `ls` takes it: `Folder` or `Folder/`.
fn folder_of<S: Syscalls>(home: Folder, sys: &mut S, path: &str) -> Option<Folder> {
    let name = path.strip_suffix('/').unwrap_or(path);
    let record = find(home, sys, name).ok()??;
    home.folder(&record).ok()
}

/// The file `name` in `folder`, created empty when there is none.
fn create<S: Syscalls>(folder: Folder, sys: &mut S, name: &str) -> Result<FolderRecord, String> {
    check_name(name)?;
    match find(folder, sys, name)? {
        Some(record) if record.is_folder() => Err(format!("{name} is a folder")),
        Some(record) => Ok(record),
        None => folder.create_file(sys, name.as_bytes()).map_err(describe),
    }
}

/// Makes `file` exactly `len` bytes long, its bytes up to there already staged, and commits.
fn finish_file<S: Syscalls>(
    folder: Folder,
    sys: &mut S,
    file: &FolderRecord,
    len: u64,
) -> Result<(), String> {
    folder.file(file).truncate(sys, len).map_err(describe)?;
    folder.commit(sys).map_err(describe)
}

/// Where `>` or `>>` puts a command's output: the file is created (or found) before the
/// command runs, and written when it is done.
pub struct RedirectFile {
    folder: Folder,
    name: String,
    file: FolderRecord,
    append: bool,
}

impl RedirectFile {
    pub fn open(
        home: Option<Folder>,
        sys: &mut dyn Syscalls,
        name: &str,
        append: bool,
    ) -> Result<Self, String> {
        let home = home.ok_or_else(|| NO_HOME.to_string())?;
        let sys = &mut Sys(sys);
        let (folder, name) = resolve(home, sys, name)?;
        let file = create(folder, sys, name)?;
        Ok(Self {
            folder,
            name: name.to_string(),
            file,
            append,
        })
    }

    /// The most output the file takes.
    pub fn room(&self) -> usize {
        let used = if self.append { self.file.len } else { 0 };
        MAX_FILE_BYTES.saturating_sub(used) as usize
    }

    /// Writes `bytes`: in place of the file's bytes, or after them for `>>`. #826: the file is
    /// looked up again first. What [`Self::open`] saw may be gone since: changed by the command,
    /// or by another program and then lost in a storage crash, whose one error the command had.
    /// When the name has no file or another one now, nothing is written.
    pub fn finish(self, sys: &mut dyn Syscalls, bytes: &[u8]) -> Result<(), String> {
        let sys = &mut Sys(sys);
        let file = self
            .folder
            .lookup(sys, self.name.as_bytes())
            .map_err(describe)?;
        if file.id != self.file.id {
            return Err("another file has this name now".to_string());
        }
        let offset = if self.append { file.len } else { 0 };
        if offset + bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(TOO_LARGE.to_string());
        }
        if !bytes.is_empty() {
            self.folder
                .file(&self.file)
                .write_at(sys, offset, bytes)
                .map_err(describe)?;
        }
        finish_file(self.folder, sys, &self.file, offset + bytes.len() as u64)
    }
}

/// The home folder, or an error saying there is none.
fn home(cx: &mut Context<'_>, command: &str) -> Option<Folder> {
    if cx.state.home.is_none() {
        cx.error(command, NO_HOME);
    }
    cx.state.home
}

fn usage(cx: &mut Context<'_>, command: &str, usage: &str) -> Status {
    cx.error(command, &format!("usage: {command} {usage}"));
    STATUS_USAGE
}

/// Runs `each` on the folder, name and path of every file argument after the command's;
/// the status is 1 if any failed.
fn for_each_name(
    cx: &mut Context<'_>,
    args: &[String],
    mut each: impl FnMut(&mut Context<'_>, Folder, &str, &str) -> Result<(), String>,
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
        let resolved = resolve(home, &mut cx.sys(), path);
        let result = resolved.and_then(|(folder, name)| each(cx, folder, name, path));
        if let Err(message) = result {
            cx.error(command, &format!("{path}: {message}"));
            status = 1;
        }
    }
    status
}

/// Every child of `folder`.
fn children(cx: &mut Context<'_>, folder: Folder) -> Result<Vec<FolderRecord>, String> {
    let mut entries = folder.entries();
    let mut out = Vec::new();
    while let Some(entry) = entries.next(&mut cx.sys()) {
        out.push(entry.map_err(describe)?);
    }
    Ok(out)
}

fn listing_line(name: &[u8], len: u64) -> String {
    format!("{len:>8}  {}\n", String::from_utf8_lossy(name))
}

/// The listing of `folder`: its files in name order, then its folders as `name/`.
fn listing(children: &[FolderRecord]) -> String {
    let mut sorted: Vec<&FolderRecord> = children.iter().collect();
    sorted.sort_by(|a, b| (a.is_folder(), a.name()).cmp(&(b.is_folder(), b.name())));
    sorted
        .iter()
        .map(|child| {
            if child.is_folder() {
                format!("{:>8}  {}/\n", "-", String::from_utf8_lossy(child.name()))
            } else {
                listing_line(child.name(), child.len)
            }
        })
        .collect()
}

fn ls(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(home) = home(cx, "ls") else {
        return 1;
    };
    if args.len() == 1 {
        return match children(cx, home) {
            Ok(children) => {
                cx.out.write_str(&listing(&children));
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
        let folder = folder_of(home, &mut cx.sys(), path);
        let result = match folder {
            Some(folder) => children(cx, folder).map(|children| listing(&children)),
            None => {
                let resolved = resolve(home, &mut cx.sys(), path);
                resolved.and_then(|(folder, name)| {
                    find(folder, &mut cx.sys(), name)?
                        .filter(|record| !record.is_folder())
                        .map(|record| listing_line(path.as_bytes(), record.len))
                        .ok_or_else(|| NO_SUCH_FILE.to_string())
                })
            }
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

/// Calls `each` on the bytes of `file` in `folder`, a chunk at a time, up to its length.
fn read_chunks(
    cx: &mut Context<'_>,
    folder: Folder,
    file: &FolderRecord,
    mut each: impl FnMut(&mut Context<'_>, &[u8]),
) -> Result<(), String> {
    let mut buffer = [0u8; CHUNK];
    let mut offset = 0u64;
    let object = folder.file(file);
    while offset < file.len {
        let want = (file.len - offset).min(CHUNK as u64) as usize;
        let read = object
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

/// The file `name` in `folder`; a missing one or a folder is no such file.
fn open(cx: &mut Context<'_>, folder: Folder, name: &str) -> Result<FolderRecord, String> {
    check_name(name)?;
    match find(folder, &mut cx.sys(), name)? {
        Some(record) if record.is_folder() => Err(format!("{name} is a folder")),
        Some(record) => Ok(record),
        None => Err(NO_SUCH_FILE.to_string()),
    }
}

fn cat(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, folder, name, _| {
        let file = open(cx, folder, name)?;
        read_chunks(cx, folder, &file, |cx, bytes| cx.out.write(bytes))
    })
}

fn touch(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, folder, name, _| {
        create(folder, &mut cx.sys(), name).map(drop)
    })
}

fn rm(cx: &mut Context<'_>, args: &[String]) -> Status {
    for_each_name(cx, args, |cx, folder, name, _| {
        open(cx, folder, name)?;
        folder
            .remove(&mut cx.sys(), name.as_bytes())
            .map_err(|error| describe_remove(error, " The file has been kept."))
    })
}

/// Where `mv` and `cp` read and write: the source's folder and name, the target's.
struct Move<'a> {
    from: (Folder, &'a str),
    to: (Folder, &'a str),
}

/// `from` and `to` of `mv` and `cp`, resolved in the home folder. A target `Folder/` keeps
/// the source's name.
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
    let source = match resolve(home, &mut cx.sys(), from) {
        Ok(source) => source,
        Err(message) => return Some(Err((from.as_str(), message))),
    };
    let into = to
        .ends_with('/')
        .then(|| folder_of(home, &mut cx.sys(), to))
        .flatten();
    let target = match into {
        Some(folder) => Ok((folder, source.1)),
        None => resolve(home, &mut cx.sys(), to),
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
        open(cx, from.0, from.1).map_err(fail)?;
        // A rename in one folder, a move between two: one change either way.
        from.0
            .rename(&mut cx.sys(), from.1.as_bytes(), to.0, to.1.as_bytes())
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
    (from_folder, from): (Folder, &str),
    (to_folder, to): (Folder, &str),
) -> Result<(), String> {
    let source = open(cx, from_folder, from)?;
    if from_folder == to_folder && from == to {
        return Err(format!("{to} is the same file"));
    }
    let target = create(to_folder, &mut cx.sys(), to)?;
    let mut offset = 0u64;
    let mut failed = None;
    let object = to_folder.file(&target);
    read_chunks(cx, from_folder, &source, |cx, bytes| {
        if failed.is_some() {
            return;
        }
        match object.write_at(&mut cx.sys(), offset, bytes) {
            Ok(()) => offset += bytes.len() as u64,
            Err(error) => failed = Some(describe(error)),
        }
    })?;
    if let Some(message) = failed {
        return Err(message);
    }
    finish_file(to_folder, &mut cx.sys(), &target, offset)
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
    let status = for_each_name(cx, args, |cx, folder, name, path| {
        let file = open(cx, folder, name)?;
        let mut counts = Counts::default();
        let mut in_word = false;
        read_chunks(cx, folder, &file, |_, bytes| {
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
