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
//!
//! **A file is replaced whole or kept (#828).** A commit makes every staged change durable,
//! anyone's, so bytes staged into a file piece by piece can become durable in part. `cp` and `>`
//! therefore never write into a file that holds bytes: the new bytes go to a new file in home
//! ([`Temp`]), and its rename over the old one is the one change that touches the name. Both
//! files need room for a moment; without it the command fails and the old file is kept. `>>`, and
//! `>` into an empty file, lose nothing when they write in place, in one request: the bytes are
//! all there or none of them. Output too long for one request goes through a [`Temp`] too, with
//! the old bytes copied first.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use clean_slate_native_abi::directory::DIRECTORY_MAX_ENTRY_BYTES;
use clean_slate_native_abi::object::{
    validate_folder_name, FolderNameError, FolderRecord, FOLDER_NAME_MAX,
    OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_MAX_PAYLOAD_BYTES,
};
use clean_slate_native_abi::status::{
    Status as NativeStatus, STATUS_EACCES, STATUS_EEXIST, STATUS_EFBIG, STATUS_EIO, STATUS_EISDIR,
    STATUS_ENAMETOOLONG, STATUS_ENOENT, STATUS_ENOSPC, STATUS_ENOTDIR,
};
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::storage::{Folder, Object};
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

/// The names a [`Temp`] takes, the first that is free. A command that was ended can leave its
/// file under one: `ls` shows it, and only the person removes it.
const TEMP_NAMES: [&str; 9] = [
    ".nsh-saving",
    ".nsh-saving-2",
    ".nsh-saving-3",
    ".nsh-saving-4",
    ".nsh-saving-5",
    ".nsh-saving-6",
    ".nsh-saving-7",
    ".nsh-saving-8",
    ".nsh-saving-9",
];

/// The new file that takes another one's place (#828). It is always in home, so Documents never
/// lists one. Shortly before it is removed or renamed its name is looked up and must still have its
/// id. Both then go by the name: a file that another program puts under the name in between is
/// removed, or moved to the target, in its place.
struct Temp {
    home: Folder,
    name: &'static str,
    id: u64,
}

impl Temp {
    /// A new file that holds the first bytes of an object, as many as `start` says, and then
    /// `end`. It is to take the place of `to`, whose file holds `old` bytes, if there is one. Room
    /// for all of it is taken before a byte is written.
    fn write<S: Syscalls>(
        home: Folder,
        sys: &mut S,
        to: (Folder, &str),
        old: Option<u64>,
        start: Option<(Object, u64)>,
        end: &[u8],
    ) -> Result<Self, String> {
        let temp = Self::create(home, sys, to, old)?;
        let object = Object::new(home.handle(), temp.id);
        let start_len = start.map_or(0, |(_, len)| len);
        let len = start_len + end.len() as u64;
        if let Err(error) = object.truncate(sys, len) {
            // The old file is the reason when there is room for what the new one is longer by.
            let beside = error == Error::Failed(STATUS_ENOSPC)
                && old.is_some_and(|old| len <= old || object.truncate(sys, len - old).is_ok());
            let message = if beside {
                no_room_beside(to.1)
            } else {
                describe(error)
            };
            return Err(temp.discard(sys, message));
        }
        let written = match start {
            Some((from, len)) => copy_bytes(sys, from, len, object),
            None => Ok(()),
        }
        .and_then(|()| object.write_at(sys, start_len, end).map_err(describe))
        .and_then(|()| match home.lookup(sys, temp.name.as_bytes()) {
            Ok(record) if record.id == temp.id => Ok(()),
            Ok(_) | Err(Error::Failed(STATUS_ENOENT)) => {
                Err(format!("{} was moved or removed meanwhile", temp.name))
            }
            Err(error) => Err(describe(error)),
        });
        match written {
            Ok(()) => Ok(temp),
            Err(message) => Err(temp.discard(sys, message)),
        }
    }

    /// The empty file, under the first free name.
    fn create<S: Syscalls>(
        home: Folder,
        sys: &mut S,
        to: (Folder, &str),
        old: Option<u64>,
    ) -> Result<Self, String> {
        for name in TEMP_NAMES {
            if to == (home, name) {
                continue;
            }
            let error = match home.create_file(sys, name.as_bytes()) {
                Ok(record) => {
                    return Ok(Self {
                        home,
                        name,
                        id: record.id,
                    })
                }
                Err(Error::Failed(STATUS_EEXIST)) => continue,
                // No room for one file more, which the old one alone would not need.
                Err(Error::Failed(STATUS_ENOSPC)) if old.is_some() => {
                    return Err(no_room_beside(to.1))
                }
                Err(error) => error,
            };
            // The file can be there all the same: its commit failed, or storage crashed before
            // it answered. Nothing proves that it is this command's, so it stays. A look-up that
            // fails does not say that it is not there.
            let made = error == Error::Failed(STATUS_EIO)
                && match home.lookup(sys, name.as_bytes()) {
                    Ok(record) => !record.is_folder() && record.len == 0,
                    Err(error) => error != Error::Failed(STATUS_ENOENT),
                };
            let message = describe(error);
            return Err(if made { left(&message, name) } else { message });
        }
        Err(format!(
            "the names {} to {} are all taken in the home folder: remove those files with rm",
            TEMP_NAMES[0],
            TEMP_NAMES[TEMP_NAMES.len() - 1]
        ))
    }

    /// Gives the file the name `to`, in place of any file that has it, and commits.
    fn rename_over<S: Syscalls>(
        self,
        sys: &mut S,
        (folder, name): (Folder, &str),
    ) -> Result<(), String> {
        let renamed = self
            .home
            .rename(sys, self.name.as_bytes(), folder, name.as_bytes());
        let Err(error) = renamed else {
            return Ok(());
        };
        // The file under its new name: the rename was made and only its commit, or the answer,
        // failed. A rename the busy queue refused was never queued: no need to ask.
        let made = match error {
            Error::WouldBlock => Ok(false),
            _ => match folder.lookup(sys, name.as_bytes()) {
                Ok(record) => Ok(record.id == self.id),
                Err(Error::Failed(STATUS_ENOENT)) => Ok(false),
                Err(error) => Err(error),
            },
        };
        match made {
            Ok(false) => Err(self.discard(sys, describe(error))),
            Ok(true) if folder.commit(sys).is_ok() => Ok(()),
            _ => {
                let message = format!(
                    "{}; {name} now has all of the new bytes or none, it is not known which",
                    describe(error)
                );
                Err(left(&message, self.name))
            }
        }
    }

    /// Removes the file, and returns `message`, which then also names the file if it may still
    /// be there. A removal is tried twice: the first can be refused only to tell the shell of an
    /// earlier crash of the storage service (#826).
    fn discard<S: Syscalls>(self, sys: &mut S, message: String) -> String {
        for again in [false, true] {
            let gone = match self.home.lookup(sys, self.name.as_bytes()) {
                Ok(record) if record.id == self.id => {
                    self.home.remove(sys, self.name.as_bytes()).is_ok()
                }
                Ok(_) => true,
                // After a removal that failed, it may be gone only until the next crash.
                Err(Error::Failed(STATUS_ENOENT)) => !again || self.home.commit(sys).is_ok(),
                Err(_) => false,
            };
            if gone {
                return message;
            }
        }
        left(&message, self.name)
    }
}

/// `message`, and that the file `name` of a [`Temp`] may still be there.
fn left(message: &str, name: &str) -> String {
    format!("{message} ({name} may be left in the home folder; rm removes it)")
}

/// What `ENOSPC` means when only the old file `name` is in the way of the new one.
fn no_room_beside(name: &str) -> String {
    format!("not enough free space to replace {name} safely; it is unchanged")
}

/// Writes the first `len` bytes of `from` to the start of `to`, a chunk at a time. An error when
/// `from` has fewer by now.
fn copy_bytes<S: Syscalls>(sys: &mut S, from: Object, len: u64, to: Object) -> Result<(), String> {
    let mut buffer = [0u8; CHUNK];
    let mut offset = 0;
    while offset < len {
        let want = (len - offset).min(CHUNK as u64) as usize;
        let chunk = &mut buffer[..want];
        if from.read_at(sys, offset, chunk).map_err(describe)? < want {
            return Err("the file got shorter while it was read".to_string());
        }
        to.write_at(sys, offset, chunk).map_err(describe)?;
        offset += want as u64;
    }
    Ok(())
}

/// Writes `bytes` at `offset` of `object` in one request, which storage takes whole or not at
/// all. False, and nothing written, when they are too many for one or there is no buffer to have.
fn write_at_once<S: Syscalls>(
    sys: &mut S,
    object: Object,
    offset: u64,
    bytes: &[u8],
) -> Result<bool, String> {
    if bytes.len() <= OBJECT_MAX_PAYLOAD_BYTES {
        object.write_at(sys, offset, bytes).map_err(describe)?;
        return Ok(true);
    }
    if bytes.len() > OBJECT_MAX_BUFFER_PAYLOAD_BYTES {
        return Ok(false);
    }
    let Ok(mut buffer) = SharedBuffer::allocate(sys, bytes.len()) else {
        return Ok(false);
    };
    buffer.bytes().copy_from_slice(bytes);
    let written = object.write_from(sys, offset, buffer.handle(), 0, bytes.len() as u64);
    let _ = buffer.release(sys);
    written.map(|()| true).map_err(describe)
}

/// Where `>` or `>>` puts a command's output: the file is created (or found) before the
/// command runs, and written when it is done.
pub struct RedirectFile {
    home: Folder,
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
            home,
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

    /// The file as it is now. #826: what [`Self::open`] saw may be gone since: changed by the
    /// command, or by another program and then lost in a storage crash, whose one error the
    /// command had. An error when the name has no file or another one now.
    fn current<S: Syscalls>(&self, sys: &mut S) -> Result<FolderRecord, String> {
        let file = self
            .folder
            .lookup(sys, self.name.as_bytes())
            .map_err(describe)?;
        if file.id != self.file.id {
            return Err("another file has this name now".to_string());
        }
        Ok(file)
    }

    /// Writes `bytes`: in place of the file's bytes, or after them for `>>`, whole or not at all
    /// (#828). The file is looked up again first, and once more right before a [`Temp`] takes its
    /// place.
    ///
    /// Two shells can still spoil each other's *new* output. When another one writes to the file
    /// between the look-up and the one request after it, `>>`, and `>` into a file that was empty
    /// at the look-up, write over what it has just put there, from the same offset: its bytes are
    /// lost as far as these reach, though it was told that they are saved, and what it wrote past
    /// them stays; empty output cuts all of them off. What the file held at the look-up is never
    /// written over. A rename takes the place of whatever file has the name by then, with what was
    /// added to it since.
    pub fn finish(self, sys: &mut dyn Syscalls, bytes: &[u8]) -> Result<(), String> {
        let sys = &mut Sys(sys);
        let file = self.current(sys)?;
        let object = self.folder.file(&file);
        // What stays of it: for `>>` all.
        let kept = if self.append { file.len } else { 0 };
        if kept + bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(TOO_LARGE.to_string());
        }
        if kept == file.len {
            let written = if bytes.is_empty() {
                // Nothing to write, but what the file holds may be only staged, by another
                // program. The commit alone could be refused for ever after a storage crash
                // (#826): a change that succeeds, here one that changes nothing, ends that.
                object.truncate(sys, kept).map_err(describe)?;
                true
            } else {
                write_at_once(sys, object, kept, bytes)?
            };
            if written {
                return self.folder.commit(sys).map_err(describe);
            }
        }
        let to = (self.folder, self.name.as_str());
        let start = (kept > 0).then_some((object, kept));
        let temp = Temp::write(self.home, sys, to, Some(file.len), start, bytes)?;
        let unchanged = match self.current(sys) {
            Ok(now) if self.append && now.len != kept => {
                Err("the file was changed meanwhile".to_string())
            }
            other => other,
        };
        match unchanged {
            Ok(_) => temp.rename_over(sys, to),
            Err(message) => Err(temp.discard(sys, message)),
        }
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
    home: Folder,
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
            home,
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
    let result = names.and_then(|Move { from, to, .. }| {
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
    home: Folder,
    (from_folder, from): (Folder, &str),
    (to_folder, to): (Folder, &str),
) -> Result<(), String> {
    let source = open(cx, from_folder, from)?;
    if from_folder == to_folder && from == to {
        return Err(format!("{to} is the same file"));
    }
    check_name(to)?;
    let sys = &mut cx.sys();
    let old = find(to_folder, sys, to)?;
    if old.is_some_and(|record| record.is_folder()) {
        return Err(format!("{to} is a folder"));
    }
    let old = old.map(|record| record.len);
    let start = Some((from_folder.file(&source), source.len));
    Temp::write(home, sys, (to_folder, to), old, start, &[])?.rename_over(sys, (to_folder, to))
}

fn cp(cx: &mut Context<'_>, args: &[String]) -> Status {
    let Some(names) = two_names(cx, args) else {
        return if args.len() == 3 { 1 } else { STATUS_USAGE };
    };
    let result = names.and_then(|Move { home, from, to }| {
        copy(cx, home, from, to).map_err(|message| (args[1].as_str(), message))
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
