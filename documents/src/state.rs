//! The app's own state (#464): the name of the last open document, kept in its private state
//! directory (`Grant::AppState`) as the file [`LAST_OPEN`], and opened again on the next
//! launch when the Documents folder still has it.
//!
//! The state is a nicety, never in the way: a read is bounded, bytes that are not a valid
//! name are rewritten as "no last document", a name the folder no longer has is ignored, and
//! a storage failure turns the feature off for the rest of the instance without a notice or
//! an error line.

use core::fmt::Write;

use clean_slate_native_abi::directory::{validate_name, DIRECTORY_NAME_MAX};
use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_runtime::Error;

use crate::app::App;
use crate::report::Line;
use crate::store::{Name, Store};

/// The state file's name: it holds the last open document's name, or nothing.
pub const LAST_OPEN: &[u8] = b"last-open";

/// Where the last open document came from at launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The named document was opened again.
    Restored,
    /// None was recorded, it was not a valid name (and was cleared), or the folder no longer
    /// has it.
    None,
    /// No state directory, or it failed: the feature is off.
    Off,
}

impl Source {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Restored => "restored",
            Self::None => "none",
            Self::Off => "off",
        }
    }
}

/// The last open document, over the state directory's store; `None` when the feature is off.
pub struct LastOpen<St: Store> {
    store: Option<St>,
    /// What the state file holds, as far as this instance knows.
    recorded: Option<Name>,
}

impl<St: Store> LastOpen<St> {
    /// Kept in `store`, the state directory; `None` turns it off.
    pub const fn new(store: Option<St>) -> Self {
        Self {
            store,
            recorded: None,
        }
    }

    pub const fn is_on(&self) -> bool {
        self.store.is_some()
    }

    /// The state directory's store, `None` once the feature is off.
    pub fn into_store(self) -> Option<St> {
        self.store
    }

    /// The recorded name: `Ok(None)` for none, `Err` when the state cannot be read.
    fn read(store: &mut St) -> Result<Option<Name>, Error> {
        // One byte more than a name holds, so a longer file is seen as too long.
        let mut bytes = [0u8; DIRECTORY_NAME_MAX + 1];
        let read = match store.read(LAST_OPEN, &mut bytes) {
            Ok(read) => read,
            Err(Error::Failed(STATUS_ENOENT)) => return Ok(None),
            Err(error) => return Err(error),
        };
        if read == 0 {
            return Ok(None);
        }
        let name = &bytes[..read];
        if read > DIRECTORY_NAME_MAX || validate_name(name).is_err() {
            // Not a name: clear it, so the next launch reads "none".
            store.write(LAST_OPEN, &[])?;
            return Ok(None);
        }
        Ok(Some(Name::new(name)))
    }

    /// At launch, after the folder is listed: opens the recorded document again when the
    /// folder still has it. Returns the console line saying what happened,
    /// `[DOC ] state last=<name>|- source=restored|none|off`.
    pub fn restore(&mut self, app: &mut App, docs: &mut dyn Store) -> Line {
        let mut source = Source::Off;
        let mut last = None;
        if let Some(store) = self.store.as_mut() {
            match Self::read(store) {
                Ok(recorded) => {
                    self.recorded = recorded;
                    last = recorded;
                    source = Source::None;
                    if let Some(name) = recorded {
                        if app.files().iter().any(|file| file.name == name) {
                            app.open(name, docs);
                            if app.open_file().is_some_and(|open| open.name == name) {
                                source = Source::Restored;
                            }
                        }
                    }
                }
                Err(_) => self.store = None,
            }
        }
        let mut line = Line::new();
        let _ = writeln!(
            line,
            "[DOC ] state last={} source={}",
            last.as_ref().map_or("-", Name::display),
            source.word()
        );
        line
    }

    /// After each event: records the open document when it changed (opened, made or
    /// renamed). A file opened from elsewhere (#460) is not a Documents name and is not
    /// recorded: the last Documents file stays the one recorded. A failed write turns the
    /// feature off.
    pub fn note(&mut self, app: &App) {
        let Some(open) = app
            .open_file()
            .filter(|open| !open.elsewhere)
            .map(|open| open.name)
        else {
            return;
        };
        if self.recorded == Some(open) {
            return;
        }
        let Some(store) = self.store.as_mut() else {
            return;
        };
        match store.write(LAST_OPEN, open.as_bytes()) {
            Ok(()) => self.recorded = Some(open),
            Err(_) => self.store = None,
        }
    }
}
