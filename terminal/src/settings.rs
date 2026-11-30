//! The terminal's settings (#464), kept in its own state directory (`Grant::AppState`): one
//! small file, [`SETTINGS_NAME`], holding `scrollback=<rows>\n`, the history rows its screen
//! keeps. The first launch writes the default; every later launch, after a restart of the
//! terminal or a reboot, reads it back.

use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::{Error, Syscalls};

use crate::screen::SCROLLBACK;

/// The settings file's name in the state directory.
pub const SETTINGS_NAME: &[u8] = b"settings";
/// The longest settings file: `scrollback=` and up to 20 digits and a newline.
pub const SETTINGS_MAX_BYTES: usize = 32;

const KEY: &[u8] = b"scrollback=";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// History rows the screen keeps, at most [`SCROLLBACK`] (the row's memory budget is
    /// sized for it).
    pub scrollback: usize,
}

/// Where [`load`] got the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// There were none, or they did not parse: the defaults were written.
    Created,
    /// Read back from the state directory.
    Restored,
}

impl Source {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Restored => "restored",
        }
    }
}

impl Settings {
    pub const DEFAULT: Self = Self {
        scrollback: SCROLLBACK,
    };

    /// The file's bytes: `scrollback=<rows>\n`. Returns their length in `out`.
    pub fn encode(&self, out: &mut [u8; SETTINGS_MAX_BYTES]) -> usize {
        out[..KEY.len()].copy_from_slice(KEY);
        let mut digits = [0u8; 20];
        let mut value = self.scrollback;
        let mut count = 0;
        loop {
            digits[count] = b'0' + (value % 10) as u8;
            count += 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let mut len = KEY.len();
        for digit in digits[..count].iter().rev() {
            out[len] = *digit;
            len += 1;
        }
        out[len] = b'\n';
        len + 1
    }

    /// The settings in `bytes`, with the scrollback held to [`SCROLLBACK`]; `None` when they
    /// are not `scrollback=<rows>` with an optional newline.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let digits = bytes.strip_prefix(KEY)?;
        let digits = digits.strip_suffix(b"\n").unwrap_or(digits);
        if digits.is_empty() || digits.len() > 20 {
            return None;
        }
        let mut value: usize = 0;
        for digit in digits {
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(usize::from(digit - b'0'));
        }
        Some(Self {
            scrollback: value.min(SCROLLBACK),
        })
    }
}

/// The settings in state directory `state`, which is created if it has no table yet: read
/// back when the file is there and parses, otherwise the defaults, written and committed.
pub fn load<S: Syscalls>(sys: &mut S, state: Directory) -> Result<(Settings, Source), Error> {
    state.ensure(sys)?;
    match state.open(sys, SETTINGS_NAME) {
        Ok(entry) => {
            let mut bytes = [0u8; SETTINGS_MAX_BYTES];
            let want = (entry.len as usize).min(SETTINGS_MAX_BYTES);
            let read = entry.object.read_at(sys, 0, &mut bytes[..want])?;
            if let Some(settings) = Settings::decode(&bytes[..read]) {
                return Ok((settings, Source::Restored));
            }
        }
        Err(Error::Failed(STATUS_ENOENT)) => {}
        Err(error) => return Err(error),
    }
    save(sys, state, Settings::DEFAULT)?;
    Ok((Settings::DEFAULT, Source::Created))
}

/// Writes `settings` to state directory `state` and commits them.
pub fn save<S: Syscalls>(sys: &mut S, state: Directory, settings: Settings) -> Result<(), Error> {
    let entry = state.create(sys, SETTINGS_NAME)?;
    let mut bytes = [0u8; SETTINGS_MAX_BYTES];
    let len = settings.encode(&mut bytes);
    entry.object.truncate(sys, 0)?;
    entry.object.write_at(sys, 0, &bytes[..len])?;
    state.set_len(sys, entry.slot, len as u64)
}
