//! Where the record lives, and loading and saving it.
//!
//! [`StateDir`] is the app's own state directory (#464), a name table reached through the
//! directory capability on the launch page: the Settings row's `Grant::AppState`, with
//! `READ | WRITE | DIRECTORY`. The boot instance (`settings-apply`) reaches the same
//! directory through `Grant::SettingsReader`, `READ | DIRECTORY` only, and gets a
//! [`ReadOnlyState`], which has no write path at all: the kernel would refuse a write, and the
//! type does not offer one.

use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::{Error, Syscalls};

use crate::record::{Settings, RECORD_MAX_BYTES, STATE_FILE};

/// Reads the record.
pub trait StateRead {
    /// The record's bytes into `out`; `Ok(0)` when there is none yet.
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Error>;
}

/// Reads and replaces the record.
pub trait StateWrite: StateRead {
    /// Replaces the record with `data`, truncates it to that length and commits.
    fn write(&mut self, data: &[u8]) -> Result<(), Error>;
}

/// The state directory over the runtime's storage calls.
pub struct StateDir<S: Syscalls> {
    sys: S,
    dir: Directory,
}

impl<S: Syscalls> StateDir<S> {
    pub const fn new(sys: S, dir: Directory) -> Self {
        Self { sys, dir }
    }

    /// Writes an empty table when the directory has none yet (first start). Needs `WRITE`.
    pub fn ensure(&mut self) -> Result<bool, Error> {
        self.dir.ensure(&mut self.sys)
    }

    pub fn sys(&self) -> &S {
        &self.sys
    }

    /// The syscalls back, as a process gives up its handles when it ends.
    pub fn into_sys(self) -> S {
        self.sys
    }
}

impl<S: Syscalls> StateRead for StateDir<S> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let entry = match self.dir.open(&mut self.sys, STATE_FILE) {
            Ok(entry) => entry,
            Err(Error::Failed(STATUS_ENOENT)) => return Ok(0),
            Err(error) => return Err(error),
        };
        match entry.object.read_at(&mut self.sys, 0, out) {
            // An entry never written has no object yet.
            Err(Error::Failed(STATUS_ENOENT)) => Ok(0),
            other => other,
        }
    }
}

impl<S: Syscalls> StateWrite for StateDir<S> {
    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let entry = match self.dir.open(&mut self.sys, STATE_FILE) {
            Ok(entry) => entry,
            Err(Error::Failed(STATUS_ENOENT)) => self.dir.create(&mut self.sys, STATE_FILE)?,
            Err(error) => return Err(error),
        };
        entry.object.write_at(&mut self.sys, 0, data)?;
        entry.object.truncate(&mut self.sys, data.len() as u64)?;
        self.dir
            .set_len(&mut self.sys, entry.slot, data.len() as u64)
    }
}

/// The Settings row's state directory as the boot instance sees it: read only.
pub struct ReadOnlyState<S: Syscalls>(StateDir<S>);

impl<S: Syscalls> ReadOnlyState<S> {
    pub const fn new(sys: S, dir: Directory) -> Self {
        Self(StateDir::new(sys, dir))
    }

    pub fn sys(&self) -> &S {
        self.0.sys()
    }
}

impl<S: Syscalls> StateRead for ReadOnlyState<S> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        self.0.read(out)
    }
}

/// Where the settings at start came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The record was read whole.
    Restored,
    /// No record yet: the defaults.
    None,
    /// A record with lines that were not understood (or too long): those choices are
    /// defaults.
    Damaged,
    /// No state directory, or it could not be read: the defaults, and nothing is saved.
    Off,
}

impl Source {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Restored => "restored",
            Self::None => "none",
            Self::Damaged => "damaged",
            Self::Off => "off",
        }
    }
}

/// The settings `store` holds; the defaults, and [`Source::Off`], without a readable store.
pub fn load(store: Option<&mut dyn StateRead>) -> (Settings, Source) {
    load_waiting(store, &mut || {})
}

/// #665: tries [`load_waiting`] makes while storage is busy.
pub const LOAD_BUSY_TRIES: u32 = 5;

/// [`load`], with a read that finds storage busy (`Error::WouldBlock`: the kernel's request
/// queue had no slot, and nothing was read) made again after `wait`, [`LOAD_BUSY_TRIES`]
/// times in all. Any other failure, or the last busy one, is [`Source::Off`] as before.
pub fn load_waiting(
    store: Option<&mut dyn StateRead>,
    wait: &mut dyn FnMut(),
) -> (Settings, Source) {
    let Some(store) = store else {
        return (Settings::DEFAULT, Source::Off);
    };
    // One byte more than a record holds, so a longer file is seen as too long.
    let mut bytes = [0u8; RECORD_MAX_BYTES + 1];
    let mut tries = 1;
    let read = loop {
        match store.read(&mut bytes) {
            Err(Error::WouldBlock) if tries < LOAD_BUSY_TRIES => {
                tries += 1;
                wait();
            }
            read => break read,
        }
    };
    match read {
        Ok(0) => (Settings::DEFAULT, Source::None),
        Ok(read) => {
            let decoded = Settings::decode(&bytes[..read.min(bytes.len())]);
            let source = if decoded.damaged {
                Source::Damaged
            } else {
                Source::Restored
            };
            (decoded.settings, source)
        }
        Err(_) => (Settings::DEFAULT, Source::Off),
    }
}

/// Saves `settings` to `store`.
pub fn save(store: &mut dyn StateWrite, settings: &Settings) -> Result<(), Error> {
    store.write(settings.encode().as_str().as_bytes())
}
