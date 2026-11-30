//! Keyboard layouts: HID page-0x07 usage plus modifier state to typed text (#309, #470).
//!
//! The compositor owns the layout so every client gets the same text for the same keys and an
//! app that wants raw keys (a game) still has [`Event::Key`](crate::protocol::Event::Key).
//! Clients see the result as [`Event::Text`](crate::protocol::Event::Text).
//!
//! **What is text.** Only printable characters. Enter, Tab, Backspace, Escape, Delete, the
//! arrow, navigation and function keys produce none, and nothing is typed while Ctrl, Alt or
//! Super is held: clients map those from the raw key themselves, so no key reaches a client
//! twice. The keypad types digits only with Num Lock on.
//!
//! **Tables (#470).** A [`Layout`] is data: one [`KeyEntry`] per key, holding the [`Symbol`]
//! at four levels (plain, Shift, AltGr, Shift+AltGr) and whether Caps Lock acts on the key.
//! Space and the keypad are the same on every layout and are not in the tables (the keypad
//! decimal key is per layout). [`LAYOUTS`] lists US, UK, German (QWERTZ) and French (AZERTY),
//! written from the Windows definitions of those layouts (`kbdus`, `kbduk`, `kbdgr`, `kbdfr`).
//!
//! - **AltGr** is the right Alt key, on a layout that has an AltGr level. There the right Alt
//!   selects that level instead of suppressing text; Ctrl and Super still suppress it, and so
//!   does the left Alt. On US the right Alt is a plain Alt. Ctrl+Alt standing in for AltGr
//!   (as Windows allows) is not modelled.
//! - **Caps Lock** acts as Shift on the keys a table marks (Shift with Caps Lock cancels it),
//!   at the plain and Shift levels only: letters on every layout, plus ä, ö and ü on German
//!   and the digit row on French (Caps Lock there types the digits, as on Windows).
//! - **ISO key left of Enter.** Keyboards report it as `0x32` or `0x31` (PS/2 and evdev send
//!   `0x31`), so the UK, German and French tables give both usages the same row. US keeps
//!   `0x31` as backslash and has no `0x32`.
//! - **Dead keys** are [`Symbol::Dead`]: the lookup names the accent, and the key types no
//!   text by itself. [`compose`] (#472) holds the table that combines it with the next
//!   character and the [`Composer`] state machine the compositor runs.

use crate::input::{KeyUsage, Modifiers};

pub mod compose;
mod layouts;

pub use compose::{ComposeMode, Composed, Composer, PreeditChange};
pub use layouts::{DE, FR, LAYOUTS, UK, US};

/// The accent a dead key carries (#470). [`compose`] combines it with the next key (#472).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadKey {
    /// `` ` ``
    Grave,
    /// `´`
    Acute,
    /// `^`
    Circumflex,
    /// `~`
    Tilde,
    /// `¨`
    Diaeresis,
}

/// What one key types at one level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// No text.
    None,
    /// One printable character.
    Char(char),
    /// A dead key: no text now; it modifies the next character ([`compose`], #472).
    Dead(DeadKey),
}

/// Number of levels per key: plain, Shift, AltGr, Shift+AltGr.
pub const LEVELS: usize = 4;

/// One key of a layout table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    /// HID page-0x07 usage.
    pub usage: u16,
    /// Caps Lock acts as Shift on this key (plain and Shift levels only).
    pub caps: bool,
    /// Plain, Shift, AltGr, Shift+AltGr.
    pub levels: [Symbol; LEVELS],
}

/// Wire identifier of a layout (`SetKeyboardLayout`, #470). Zero is never a layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutId(pub u16);

impl LayoutId {
    pub const US: Self = Self(1);
    pub const UK: Self = Self(2);
    pub const DE: Self = Self(3);
    pub const FR: Self = Self(4);
}

/// A layout table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Wire identifier.
    pub id: LayoutId,
    /// Short name, such as `us`: the launch-option spelling.
    pub name: &'static str,
    /// Whether the right Alt key is AltGr on this layout.
    altgr: bool,
    /// What keypad `.`/Del (`0x63`) types with Num Lock on.
    keypad_decimal: char,
    keys: &'static [KeyEntry],
}

/// Keypad usages `0x59..=0x62` with Num Lock on: 1–9, 0.
const KEYPAD_DIGITS: [char; 10] = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'];

impl Layout {
    /// The symbol `usage` produces with `modifiers` held; `altgr` is true while the right
    /// Alt key is held and the left one is not (see the module docs).
    pub fn lookup(&self, usage: KeyUsage, modifiers: Modifiers, altgr: bool) -> Symbol {
        let altgr = altgr && self.altgr;
        if modifiers.contains(Modifiers::CTRL)
            || modifiers.contains(Modifiers::SUPER)
            || (modifiers.contains(Modifiers::ALT) && !altgr)
        {
            return Symbol::None;
        }
        let shift = modifiers.contains(Modifiers::SHIFT);
        let u = usage.0;
        match u {
            0x2C => Symbol::Char(' '),
            0x54 => Symbol::Char('/'),
            0x55 => Symbol::Char('*'),
            0x56 => Symbol::Char('-'),
            0x57 => Symbol::Char('+'),
            0x59..=0x63 => {
                // Shift inverts Num Lock on the keypad, as on PC keyboards.
                if modifiers.contains(Modifiers::NUM_LOCK) == shift {
                    return Symbol::None;
                }
                Symbol::Char(match u {
                    0x63 => self.keypad_decimal,
                    _ => KEYPAD_DIGITS[usize::from(u - 0x59)],
                })
            }
            _ => {
                let Some(key) = self.keys.iter().find(|k| k.usage == u) else {
                    return Symbol::None;
                };
                let shifted = if key.caps && !altgr {
                    shift != modifiers.contains(Modifiers::CAPS_LOCK)
                } else {
                    shift
                };
                key.levels[usize::from(shifted) + 2 * usize::from(altgr)]
            }
        }
    }

    /// The character `usage` types with AltGr not held, or `None` for a key that types no
    /// text (including a dead key; [`Layout::lookup`] tells those apart and takes AltGr).
    pub fn text(&self, usage: KeyUsage, modifiers: Modifiers) -> Option<char> {
        match self.lookup(usage, modifiers, false) {
            Symbol::Char(c) => Some(c),
            Symbol::None | Symbol::Dead(_) => None,
        }
    }
}

/// The layout with wire id `id`.
pub fn by_id(id: LayoutId) -> Option<&'static Layout> {
    LAYOUTS.iter().copied().find(|l| l.id == id)
}

/// The layout a launch option names: exactly `us`, `uk`, `de` or `fr`.
pub fn by_name(name: &[u8]) -> Option<&'static Layout> {
    LAYOUTS.iter().copied().find(|l| l.name.as_bytes() == name)
}

/// True for keys the compositor repeats while held: everything except the modifiers
/// (`0xE0..=0xE7`) and the lock keys (Caps Lock, Num Lock, Scroll Lock).
pub const fn repeats(usage: KeyUsage) -> bool {
    !matches!(usage.0, 0xE0..=0xE7 | 0x39 | 0x47 | 0x53)
}

#[cfg(test)]
mod tests;
