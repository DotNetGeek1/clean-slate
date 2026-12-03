//! Opening a file into the editor: the whole object read from its start, capped at the
//! editor's limits, and a reason when the file can only be read. A file from Documents is
//! read by name ([`load`]); a file the person picked elsewhere (#460) through its handle
//! ([`load_picked`]).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::Error;
use clean_slate_ui::editor::Limits;

use crate::store::Store;

/// Why a file opened read-only. A read-only file is never written back, so nothing of it can
/// be lost by showing less than all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOnly {
    /// Longer than the editor's text limit: the start of it is shown.
    TooLarge,
    /// Not UTF-8: invalid bytes show as U+FFFD.
    NotUtf8,
    /// More lines than the editor's line limit: the first lines are shown.
    TooManyLines,
}

impl ReadOnly {
    /// The word the console line gives.
    pub const fn word(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::NotUtf8 => "not-utf8",
            Self::TooManyLines => "too-many-lines",
        }
    }

    /// The notice the status line shows.
    pub const fn notice(self) -> &'static str {
        match self {
            Self::TooLarge => "Read-only: larger than 1 MiB, the start is shown",
            Self::NotUtf8 => "Read-only: not UTF-8 text",
            Self::TooManyLines => "Read-only: too many lines, the start is shown",
        }
    }
}

/// A file as read.
#[derive(Debug, PartialEq, Eq)]
pub struct Loaded {
    /// What the editor shows.
    pub text: String,
    /// The length the folder records; for a picked file, the bytes read, at most one past
    /// the editor's text limit (its length is not known otherwise).
    pub len: u64,
    pub read_only: Option<ReadOnly>,
}

/// Reads `name` whole, up to `limits.text_bytes` bytes, and fits it to the editor's limits.
pub fn load(store: &mut dyn Store, name: &[u8], limits: Limits) -> Result<Loaded, Error> {
    let table = store.table()?;
    let slot = table
        .find(name)
        .ok_or(Error::Failed(clean_slate_native_abi::status::STATUS_ENOENT))?;
    let len = table.entry(slot).map_or(0, |entry| u64::from(entry.len));
    let cap = limits.text_bytes as usize;
    let mut bytes = vec![0u8; (len as usize).min(cap)];
    let read = store.read(name, &mut bytes)?;
    bytes.truncate(read);
    Ok(fit(bytes, len, limits))
}

/// Reads the picked `file` whole, up to `limits.text_bytes` bytes, and fits it to the
/// editor's limits as [`load`] does. Its length is not known beforehand, so one byte more
/// than the limit is read: a file that fills it is larger and opens read-only.
pub fn load_picked(
    store: &mut dyn Store,
    file: &PickedFile,
    limits: Limits,
) -> Result<Loaded, Error> {
    let cap = limits.text_bytes as usize;
    let mut bytes = vec![0u8; cap + 1];
    let read = store.read_picked(file, &mut bytes)?;
    bytes.truncate(read.min(cap));
    Ok(fit(bytes, read as u64, limits))
}

/// The first `bytes` of a file `len` bytes long as the editor shows them, and why it is
/// read-only if it is.
fn fit(bytes: Vec<u8>, len: u64, limits: Limits) -> Loaded {
    let cap = limits.text_bytes as usize;
    let mut read_only = (len as usize > cap).then_some(ReadOnly::TooLarge);
    let mut text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let utf8 = error.utf8_error();
            let bytes = error.into_bytes();
            if read_only == Some(ReadOnly::TooLarge) && utf8.error_len().is_none() {
                // Only the last character was cut by the cap.
                let mut bytes = bytes;
                bytes.truncate(utf8.valid_up_to());
                String::from_utf8(bytes).unwrap_or_default()
            } else {
                read_only = Some(ReadOnly::NotUtf8);
                lossy(&bytes, cap)
            }
        }
    };
    if let Some(cut) = line_cut(&text, limits.lines as usize) {
        text.truncate(cut);
        read_only = read_only.or(Some(ReadOnly::TooManyLines));
    }
    Loaded {
        text,
        len,
        read_only,
    }
}

/// `bytes` with each invalid sequence as U+FFFD, cut to `cap` bytes at a character boundary.
pub fn lossy(bytes: &[u8], cap: usize) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for piece in [
            chunk.valid(),
            if chunk.invalid().is_empty() {
                ""
            } else {
                "\u{FFFD}"
            },
        ] {
            for c in piece.chars() {
                if out.len() + c.len_utf8() > cap {
                    return out;
                }
                out.push(c);
            }
        }
    }
    out
}

/// Where to cut `text` so it has at most `lines` lines: before its `lines`-th newline.
pub fn line_cut(text: &str, lines: usize) -> Option<usize> {
    if lines == 0 {
        return Some(0);
    }
    text.bytes()
        .enumerate()
        .filter(|(_, b)| *b == b'\n')
        .nth(lines - 1)
        .map(|(at, _)| {
            if at > 0 && text.as_bytes()[at - 1] == b'\r' {
                at - 1
            } else {
                at
            }
        })
}
