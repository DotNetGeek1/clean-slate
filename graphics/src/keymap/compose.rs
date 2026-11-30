//! Dead-key composition (#472): the table that turns a dead key and the next character into
//! one character, and the state machine the compositor runs over a focused client's keys.
//!
//! The table is data, next to the layouts, and is shared by every layout: a dead key names
//! its accent ([`DeadKey`]) and the accent decides the result, as in the Windows `DEADTRANS`
//! tables of `kbdgr` and `kbdfr` for these five accents. It covers the Latin-1 and Latin
//! Extended-A letters with a precomposed form (lower and upper case).
//!
//! **Rules** ([`Composer::press`]), with `p` the pending dead key:
//!
//! - A dead key with nothing pending starts a composition: nothing is typed, the preedit
//!   shows `p`'s spacing accent.
//! - `p` then a letter in the table types the composed letter (`´` `e` → `é`).
//! - `p` then Space types the spacing accent (`^` Space → `^`).
//! - `p` then any other character types the accent followed by that character
//!   (`^` `x` → `^x`, `¨` `1` → `¨1`).
//! - `p` then a dead key (the same one or another) types both accents and leaves nothing
//!   pending, as Windows does for these layouts (`^` `^` → `^^`, `´` `` ` `` → ``´` ``).
//! - `p` then a key that types no text cancels the composition and types nothing: Escape,
//!   Backspace, Enter, Tab, arrows, function keys, and any chord with Ctrl, Super or the left
//!   Alt (including the clipboard chords). The key itself still reaches the client.
//! - Modifier and lock keys ([`repeats`](super::repeats) is false for them) never touch a
//!   composition, so Shift or AltGr can be pressed between the dead key and the letter.
//! - A repeat of a held dead key does nothing ([`Composer::repeat`]): holding `^` never
//!   types `^^`.

use super::{DeadKey, Symbol};
use crate::input::{KeyUsage, TextRun};

impl DeadKey {
    /// Every dead key, in table order.
    pub const ALL: [Self; 5] = [
        Self::Grave,
        Self::Acute,
        Self::Circumflex,
        Self::Tilde,
        Self::Diaeresis,
    ];

    /// The spacing form of the accent: what the dead key types on its own.
    pub const fn spacing(self) -> char {
        match self {
            Self::Grave => '`',
            Self::Acute => '\u{B4}',
            Self::Circumflex => '^',
            Self::Tilde => '~',
            Self::Diaeresis => '\u{A8}',
        }
    }

    /// The `(base, composed)` pairs for this accent.
    pub const fn table(self) -> &'static [(char, char)] {
        match self {
            Self::Grave => GRAVE,
            Self::Acute => ACUTE,
            Self::Circumflex => CIRCUMFLEX,
            Self::Tilde => TILDE,
            Self::Diaeresis => DIAERESIS,
        }
    }
}

const GRAVE: &[(char, char)] = &[
    ('a', 'à'),
    ('e', 'è'),
    ('i', 'ì'),
    ('o', 'ò'),
    ('u', 'ù'),
    ('A', 'À'),
    ('E', 'È'),
    ('I', 'Ì'),
    ('O', 'Ò'),
    ('U', 'Ù'),
];

const ACUTE: &[(char, char)] = &[
    ('a', 'á'),
    ('e', 'é'),
    ('i', 'í'),
    ('o', 'ó'),
    ('u', 'ú'),
    ('y', 'ý'),
    ('c', 'ć'),
    ('l', 'ĺ'),
    ('n', 'ń'),
    ('r', 'ŕ'),
    ('s', 'ś'),
    ('z', 'ź'),
    ('A', 'Á'),
    ('E', 'É'),
    ('I', 'Í'),
    ('O', 'Ó'),
    ('U', 'Ú'),
    ('Y', 'Ý'),
    ('C', 'Ć'),
    ('L', 'Ĺ'),
    ('N', 'Ń'),
    ('R', 'Ŕ'),
    ('S', 'Ś'),
    ('Z', 'Ź'),
];

const CIRCUMFLEX: &[(char, char)] = &[
    ('a', 'â'),
    ('e', 'ê'),
    ('i', 'î'),
    ('o', 'ô'),
    ('u', 'û'),
    ('c', 'ĉ'),
    ('g', 'ĝ'),
    ('h', 'ĥ'),
    ('j', 'ĵ'),
    ('s', 'ŝ'),
    ('w', 'ŵ'),
    ('y', 'ŷ'),
    ('A', 'Â'),
    ('E', 'Ê'),
    ('I', 'Î'),
    ('O', 'Ô'),
    ('U', 'Û'),
    ('C', 'Ĉ'),
    ('G', 'Ĝ'),
    ('H', 'Ĥ'),
    ('J', 'Ĵ'),
    ('S', 'Ŝ'),
    ('W', 'Ŵ'),
    ('Y', 'Ŷ'),
];

const TILDE: &[(char, char)] = &[
    ('a', 'ã'),
    ('n', 'ñ'),
    ('o', 'õ'),
    ('i', 'ĩ'),
    ('u', 'ũ'),
    ('A', 'Ã'),
    ('N', 'Ñ'),
    ('O', 'Õ'),
    ('I', 'Ĩ'),
    ('U', 'Ũ'),
];

const DIAERESIS: &[(char, char)] = &[
    ('a', 'ä'),
    ('e', 'ë'),
    ('i', 'ï'),
    ('o', 'ö'),
    ('u', 'ü'),
    ('y', 'ÿ'),
    ('A', 'Ä'),
    ('E', 'Ë'),
    ('I', 'Ï'),
    ('O', 'Ö'),
    ('U', 'Ü'),
    ('Y', 'Ÿ'),
];

/// The precomposed character for `dead` then `base`, if the table has one.
pub fn compose(dead: DeadKey, base: char) -> Option<char> {
    dead.table()
        .iter()
        .find(|&&(b, _)| b == base)
        .map(|&(_, c)| c)
}

/// How a client wants dead keys handled (`SetComposition`, #472). Set per surface; the
/// focused surface's mode applies. The wire value is the discriminant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ComposeMode {
    /// The default for every surface: dead keys compose and the result arrives as an
    /// ordinary `Text`; no `Preedit` is sent. A client that knows nothing of composition
    /// types `é` on French and German this way.
    #[default]
    Plain = 0,
    /// Composition with feedback: as [`ComposeMode::Plain`], plus a `Preedit` showing the
    /// pending accent, and an empty `Preedit` (clear) before the `Text` that commits it or
    /// when the composition is cancelled.
    Preedit = 1,
    /// No composition: a dead key types nothing and the next key types its own character,
    /// as before #472. For clients that want raw keys (a terminal may).
    Off = 2,
}

impl ComposeMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Plain),
            1 => Some(Self::Preedit),
            2 => Some(Self::Off),
            _ => None,
        }
    }
}

/// What a key did to the preedit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreeditChange {
    /// Nothing to tell the client.
    Unchanged,
    /// A composition started: show this accent.
    Show(char),
    /// The composition ended (committed or cancelled): clear the preedit.
    Clear,
}

/// The result of one key: the preedit change, then the text to type (if any).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composed {
    pub preedit: PreeditChange,
    pub text: Option<TextRun>,
}

impl Composed {
    const NOTHING: Self = Self {
        preedit: PreeditChange::Unchanged,
        text: None,
    };

    fn chars(preedit: PreeditChange, chars: &[char]) -> Self {
        let mut buf = [0u8; 8];
        let mut len = 0;
        for c in chars {
            len += c.encode_utf8(&mut buf[len..]).len();
        }
        Self {
            preedit,
            text: core::str::from_utf8(&buf[..len])
                .ok()
                .and_then(TextRun::new),
        }
    }
}

/// The dead key waiting for its next character, if any. One per seat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Composer {
    pending: Option<DeadKey>,
}

impl Composer {
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// The dead key waiting for its next character.
    pub const fn pending(&self) -> Option<DeadKey> {
        self.pending
    }

    /// Drops a pending dead key (focus moved, the layout or the mode changed). Returns
    /// whether one was pending, so the caller knows to clear a preedit it showed.
    pub fn cancel(&mut self) -> bool {
        self.pending.take().is_some()
    }

    /// A key press of `usage`, which the active layout maps to `symbol` with the modifiers
    /// held. See the module docs for the rules.
    pub fn press(&mut self, usage: KeyUsage, symbol: Symbol) -> Composed {
        if !super::repeats(usage) {
            return Composed::NOTHING;
        }
        let Some(pending) = self.pending.take() else {
            return match symbol {
                Symbol::Dead(dead) => {
                    self.pending = Some(dead);
                    Composed {
                        preedit: PreeditChange::Show(dead.spacing()),
                        text: None,
                    }
                }
                Symbol::Char(c) => Composed::chars(PreeditChange::Unchanged, &[c]),
                Symbol::None => Composed::NOTHING,
            };
        };
        let clear = PreeditChange::Clear;
        match symbol {
            Symbol::None => Composed {
                preedit: clear,
                text: None,
            },
            Symbol::Dead(dead) => Composed::chars(clear, &[pending.spacing(), dead.spacing()]),
            Symbol::Char(' ') => Composed::chars(clear, &[pending.spacing()]),
            Symbol::Char(c) => match compose(pending, c) {
                Some(composed) => Composed::chars(clear, &[composed]),
                None => Composed::chars(clear, &[pending.spacing(), c]),
            },
        }
    }

    /// A compositor repeat of the held key `usage`. A held dead key repeats nothing; any
    /// other key types its character again (a composition never survives the press of the
    /// key now repeating, so nothing is pending here).
    pub fn repeat(&mut self, usage: KeyUsage, symbol: Symbol) -> Composed {
        match symbol {
            Symbol::Dead(_) => Composed::NOTHING,
            _ => self.press(usage, symbol),
        }
    }
}

#[cfg(test)]
mod tests;
