//! The choices Settings keeps, and the text file they are kept in.
//!
//! The file is `settings` in the app's own state directory (#464), at most
//! [`RECORD_MAX_BYTES`] bytes of lines `key=value`:
//!
//! ```text
//! layout=de
//! display=1024x768
//! text=large
//! ```
//!
//! `layout` is a keyboard layout's short name (`graphics::keymap::by_name`), `display` a size
//! `WIDTHxHEIGHT` inside the display mode bounds, or absent to keep the size the compositor
//! picks at start (#314), and `text` is `standard` or `large`. The bytes are untrusted:
//! [`Settings::decode`] bounds the length, and a line it does not understand leaves that
//! choice at its default and marks the record damaged; it never fails as a whole.

use core::fmt::Write;

use clean_slate_graphics::keymap::{self, LayoutId, LAYOUTS};
use clean_slate_graphics::mode::mode_size_in_bounds;

use crate::text::Text;

/// The state file's name in the app's state directory.
pub const STATE_FILE: &[u8] = b"settings";
/// Longest record: room for every line at its longest, with spare.
pub const RECORD_MAX_BYTES: usize = 96;

/// Text size steps. The `ui` strikes are 13, 26 and 39 px (scale 1, 2, 3), so a step is a
/// whole strike; 39 px leaves no room for a settings page, so two steps are offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextSize {
    /// 13 px: the size every app draws at.
    Standard,
    /// 26 px: twice the standard size, the next strike.
    Large,
}

impl TextSize {
    pub const ALL: [Self; 2] = [Self::Standard, Self::Large];

    /// The record's spelling.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Large => "large",
        }
    }

    /// The page's label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Large => "Large",
        }
    }

    /// The strike's pixel size, for the page's caption.
    pub const fn pixels(self) -> &'static str {
        match self {
            Self::Standard => "13 px",
            Self::Large => "26 px",
        }
    }

    /// The `ui` type scale step text is drawn at.
    pub const fn scale(self) -> u32 {
        match self {
            Self::Standard => 1,
            Self::Large => 2,
        }
    }

    fn from_word(word: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|size| size.word().as_bytes() == word)
    }
}

/// A display size the record names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplaySize {
    pub width: u32,
    pub height: u32,
}

impl DisplaySize {
    /// `WIDTHxHEIGHT`: digits only, at most four each, inside the display mode bounds.
    fn parse(value: &[u8]) -> Option<Self> {
        let at = value.iter().position(|&b| b == b'x')?;
        let width = number(&value[..at])?;
        let height = number(&value[at + 1..])?;
        mode_size_in_bounds(width, height).then_some(Self { width, height })
    }
}

/// A decimal of one to four digits.
fn number(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }
    digits.iter().try_fold(0u32, |n, &d| {
        d.is_ascii_digit().then(|| n * 10 + u32::from(d - b'0'))
    })
}

/// What Settings keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub layout: LayoutId,
    /// `None` keeps the compositor's start-up choice.
    pub display: Option<DisplaySize>,
    pub text: TextSize,
}

/// A decoded record: the settings, and whether any line was not understood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub settings: Settings,
    pub damaged: bool,
}

impl Settings {
    /// Before anything is chosen: US, the compositor's display size, standard text.
    pub const DEFAULT: Self = Self {
        layout: LayoutId::US,
        display: None,
        text: TextSize::Standard,
    };

    /// The record's bytes.
    pub fn encode(&self) -> Text<RECORD_MAX_BYTES> {
        let mut out = Text::new();
        let _ = writeln!(out, "layout={}", layout_name(self.layout));
        if let Some(size) = self.display {
            let _ = writeln!(out, "display={}x{}", size.width, size.height);
        }
        let _ = writeln!(out, "text={}", self.text.word());
        out
    }

    /// The settings `bytes` hold. A record longer than [`RECORD_MAX_BYTES`] is ignored whole;
    /// a line with an unknown key or value, or without `=`, leaves its choice at the default.
    pub fn decode(bytes: &[u8]) -> Decoded {
        let mut settings = Self::DEFAULT;
        if bytes.len() > RECORD_MAX_BYTES {
            return Decoded {
                settings,
                damaged: true,
            };
        }
        let mut damaged = false;
        for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
            let Some(eq) = line.iter().position(|&b| b == b'=') else {
                damaged = true;
                continue;
            };
            let (key, value) = (&line[..eq], &line[eq + 1..]);
            let known = match key {
                b"layout" => keymap::by_name(value).map(|layout| settings.layout = layout.id),
                b"display" => DisplaySize::parse(value).map(|size| settings.display = Some(size)),
                b"text" => TextSize::from_word(value).map(|text| settings.text = text),
                _ => None,
            };
            damaged |= known.is_none();
        }
        Decoded { settings, damaged }
    }
}

/// The layout's short name (`us`), or `?` for an id no table has.
pub fn layout_name(id: LayoutId) -> &'static str {
    keymap::by_id(id).map_or("?", |layout| layout.name)
}

/// What the keyboard page calls a layout.
pub fn layout_label(id: LayoutId) -> &'static str {
    match id {
        LayoutId::US => "English (US)",
        LayoutId::UK => "English (UK)",
        LayoutId::DE => "German (QWERTZ)",
        LayoutId::FR => "French (AZERTY)",
        _ => "Unknown layout",
    }
}

/// The layouts the keyboard page offers, in table order.
pub fn layouts() -> impl Iterator<Item = LayoutId> {
    LAYOUTS.iter().map(|layout| layout.id)
}
