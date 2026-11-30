//! The layout tables (#470), from the Windows definitions `kbdus`, `kbduk`, `kbdgr` and
//! `kbdfr`. Levels are plain, Shift, AltGr, Shift+AltGr; `caps` marks the keys Caps Lock
//! shifts.

use super::DeadKey::{Acute, Circumflex, Diaeresis, Grave, Tilde};
use super::{DeadKey, KeyEntry, Layout, LayoutId, Symbol};

const N: Symbol = Symbol::None;

const fn c(ch: char) -> Symbol {
    Symbol::Char(ch)
}

const fn d(key: DeadKey) -> Symbol {
    Symbol::Dead(key)
}

/// A key Caps Lock does not shift.
const fn k(usage: u16, levels: [Symbol; 4]) -> KeyEntry {
    KeyEntry {
        usage,
        caps: false,
        levels,
    }
}

/// A key Caps Lock shifts.
const fn kc(usage: u16, levels: [Symbol; 4]) -> KeyEntry {
    KeyEntry {
        usage,
        caps: true,
        levels,
    }
}

/// A letter with no AltGr symbols.
const fn l(usage: u16, lower: char, upper: char) -> KeyEntry {
    kc(usage, [c(lower), c(upper), N, N])
}

/// Every layout the compositor knows, in wire-id order.
pub static LAYOUTS: [&Layout; 4] = [&US, &UK, &DE, &FR];

/// US (ANSI). No AltGr level: the right Alt is a plain Alt.
pub const US: Layout = Layout {
    id: LayoutId::US,
    name: "us",
    altgr: false,
    keypad_decimal: '.',
    keys: &[
        l(0x04, 'a', 'A'),
        l(0x05, 'b', 'B'),
        l(0x06, 'c', 'C'),
        l(0x07, 'd', 'D'),
        l(0x08, 'e', 'E'),
        l(0x09, 'f', 'F'),
        l(0x0A, 'g', 'G'),
        l(0x0B, 'h', 'H'),
        l(0x0C, 'i', 'I'),
        l(0x0D, 'j', 'J'),
        l(0x0E, 'k', 'K'),
        l(0x0F, 'l', 'L'),
        l(0x10, 'm', 'M'),
        l(0x11, 'n', 'N'),
        l(0x12, 'o', 'O'),
        l(0x13, 'p', 'P'),
        l(0x14, 'q', 'Q'),
        l(0x15, 'r', 'R'),
        l(0x16, 's', 'S'),
        l(0x17, 't', 'T'),
        l(0x18, 'u', 'U'),
        l(0x19, 'v', 'V'),
        l(0x1A, 'w', 'W'),
        l(0x1B, 'x', 'X'),
        l(0x1C, 'y', 'Y'),
        l(0x1D, 'z', 'Z'),
        k(0x1E, [c('1'), c('!'), N, N]),
        k(0x1F, [c('2'), c('@'), N, N]),
        k(0x20, [c('3'), c('#'), N, N]),
        k(0x21, [c('4'), c('$'), N, N]),
        k(0x22, [c('5'), c('%'), N, N]),
        k(0x23, [c('6'), c('^'), N, N]),
        k(0x24, [c('7'), c('&'), N, N]),
        k(0x25, [c('8'), c('*'), N, N]),
        k(0x26, [c('9'), c('('), N, N]),
        k(0x27, [c('0'), c(')'), N, N]),
        k(0x2D, [c('-'), c('_'), N, N]),
        k(0x2E, [c('='), c('+'), N, N]),
        k(0x2F, [c('['), c('{'), N, N]),
        k(0x30, [c(']'), c('}'), N, N]),
        k(0x31, [c('\\'), c('|'), N, N]),
        k(0x33, [c(';'), c(':'), N, N]),
        k(0x34, [c('\''), c('"'), N, N]),
        k(0x35, [c('`'), c('~'), N, N]),
        k(0x36, [c(','), c('<'), N, N]),
        k(0x37, [c('.'), c('>'), N, N]),
        k(0x38, [c('/'), c('?'), N, N]),
        k(0x64, [c('\\'), c('|'), N, N]),
    ],
};

/// United Kingdom (ISO). AltGr: `€` on 4, `¦` on the `` ` `` key, acute vowels (capitals
/// with Shift).
pub const UK: Layout = Layout {
    id: LayoutId::UK,
    name: "uk",
    altgr: true,
    keypad_decimal: '.',
    keys: &[
        kc(0x04, [c('a'), c('A'), c('á'), c('Á')]),
        l(0x05, 'b', 'B'),
        l(0x06, 'c', 'C'),
        l(0x07, 'd', 'D'),
        kc(0x08, [c('e'), c('E'), c('é'), c('É')]),
        l(0x09, 'f', 'F'),
        l(0x0A, 'g', 'G'),
        l(0x0B, 'h', 'H'),
        kc(0x0C, [c('i'), c('I'), c('í'), c('Í')]),
        l(0x0D, 'j', 'J'),
        l(0x0E, 'k', 'K'),
        l(0x0F, 'l', 'L'),
        l(0x10, 'm', 'M'),
        l(0x11, 'n', 'N'),
        kc(0x12, [c('o'), c('O'), c('ó'), c('Ó')]),
        l(0x13, 'p', 'P'),
        l(0x14, 'q', 'Q'),
        l(0x15, 'r', 'R'),
        l(0x16, 's', 'S'),
        l(0x17, 't', 'T'),
        kc(0x18, [c('u'), c('U'), c('ú'), c('Ú')]),
        l(0x19, 'v', 'V'),
        l(0x1A, 'w', 'W'),
        l(0x1B, 'x', 'X'),
        l(0x1C, 'y', 'Y'),
        l(0x1D, 'z', 'Z'),
        k(0x1E, [c('1'), c('!'), N, N]),
        k(0x1F, [c('2'), c('"'), N, N]),
        k(0x20, [c('3'), c('£'), N, N]),
        k(0x21, [c('4'), c('$'), c('€'), N]),
        k(0x22, [c('5'), c('%'), N, N]),
        k(0x23, [c('6'), c('^'), N, N]),
        k(0x24, [c('7'), c('&'), N, N]),
        k(0x25, [c('8'), c('*'), N, N]),
        k(0x26, [c('9'), c('('), N, N]),
        k(0x27, [c('0'), c(')'), N, N]),
        k(0x2D, [c('-'), c('_'), N, N]),
        k(0x2E, [c('='), c('+'), N, N]),
        k(0x2F, [c('['), c('{'), N, N]),
        k(0x30, [c(']'), c('}'), N, N]),
        k(0x31, [c('#'), c('~'), N, N]),
        k(0x32, [c('#'), c('~'), N, N]),
        k(0x33, [c(';'), c(':'), N, N]),
        k(0x34, [c('\''), c('@'), N, N]),
        k(0x35, [c('`'), c('¬'), c('¦'), N]),
        k(0x36, [c(','), c('<'), N, N]),
        k(0x37, [c('.'), c('>'), N, N]),
        k(0x38, [c('/'), c('?'), N, N]),
        k(0x64, [c('\\'), c('|'), N, N]),
    ],
};

/// German (QWERTZ, ISO). Dead keys: `^` (the key left of 1), `´` and, with Shift, `` ` ``
/// (the key left of Backspace). Caps Lock also shifts ä, ö and ü; the keypad decimal key
/// types a comma.
pub const DE: Layout = Layout {
    id: LayoutId::DE,
    name: "de",
    altgr: true,
    keypad_decimal: ',',
    keys: &[
        l(0x04, 'a', 'A'),
        l(0x05, 'b', 'B'),
        l(0x06, 'c', 'C'),
        l(0x07, 'd', 'D'),
        kc(0x08, [c('e'), c('E'), c('€'), N]),
        l(0x09, 'f', 'F'),
        l(0x0A, 'g', 'G'),
        l(0x0B, 'h', 'H'),
        l(0x0C, 'i', 'I'),
        l(0x0D, 'j', 'J'),
        l(0x0E, 'k', 'K'),
        l(0x0F, 'l', 'L'),
        kc(0x10, [c('m'), c('M'), c('µ'), N]),
        l(0x11, 'n', 'N'),
        l(0x12, 'o', 'O'),
        l(0x13, 'p', 'P'),
        kc(0x14, [c('q'), c('Q'), c('@'), N]),
        l(0x15, 'r', 'R'),
        l(0x16, 's', 'S'),
        l(0x17, 't', 'T'),
        l(0x18, 'u', 'U'),
        l(0x19, 'v', 'V'),
        l(0x1A, 'w', 'W'),
        l(0x1B, 'x', 'X'),
        l(0x1C, 'z', 'Z'),
        l(0x1D, 'y', 'Y'),
        k(0x1E, [c('1'), c('!'), N, N]),
        k(0x1F, [c('2'), c('"'), c('²'), N]),
        k(0x20, [c('3'), c('§'), c('³'), N]),
        k(0x21, [c('4'), c('$'), N, N]),
        k(0x22, [c('5'), c('%'), N, N]),
        k(0x23, [c('6'), c('&'), N, N]),
        k(0x24, [c('7'), c('/'), c('{'), N]),
        k(0x25, [c('8'), c('('), c('['), N]),
        k(0x26, [c('9'), c(')'), c(']'), N]),
        k(0x27, [c('0'), c('='), c('}'), N]),
        k(0x2D, [c('ß'), c('?'), c('\\'), N]),
        k(0x2E, [d(Acute), d(Grave), N, N]),
        l(0x2F, 'ü', 'Ü'),
        k(0x30, [c('+'), c('*'), c('~'), N]),
        k(0x31, [c('#'), c('\''), N, N]),
        k(0x32, [c('#'), c('\''), N, N]),
        l(0x33, 'ö', 'Ö'),
        l(0x34, 'ä', 'Ä'),
        k(0x35, [d(Circumflex), c('°'), N, N]),
        k(0x36, [c(','), c(';'), N, N]),
        k(0x37, [c('.'), c(':'), N, N]),
        k(0x38, [c('-'), c('_'), N, N]),
        k(0x64, [c('<'), c('>'), c('|'), N]),
    ],
};

/// French (AZERTY, ISO). The digit row types symbols plain and digits with Shift or Caps
/// Lock. Dead keys: `^` and, with Shift, `¨` (the key right of P); AltGr `~` on 2 and AltGr
/// `` ` `` on 7.
pub const FR: Layout = Layout {
    id: LayoutId::FR,
    name: "fr",
    altgr: true,
    keypad_decimal: '.',
    keys: &[
        l(0x04, 'q', 'Q'),
        l(0x05, 'b', 'B'),
        l(0x06, 'c', 'C'),
        l(0x07, 'd', 'D'),
        kc(0x08, [c('e'), c('E'), c('€'), N]),
        l(0x09, 'f', 'F'),
        l(0x0A, 'g', 'G'),
        l(0x0B, 'h', 'H'),
        l(0x0C, 'i', 'I'),
        l(0x0D, 'j', 'J'),
        l(0x0E, 'k', 'K'),
        l(0x0F, 'l', 'L'),
        k(0x10, [c(','), c('?'), N, N]),
        l(0x11, 'n', 'N'),
        l(0x12, 'o', 'O'),
        l(0x13, 'p', 'P'),
        l(0x14, 'a', 'A'),
        l(0x15, 'r', 'R'),
        l(0x16, 's', 'S'),
        l(0x17, 't', 'T'),
        l(0x18, 'u', 'U'),
        l(0x19, 'v', 'V'),
        l(0x1A, 'z', 'Z'),
        l(0x1B, 'x', 'X'),
        l(0x1C, 'y', 'Y'),
        l(0x1D, 'w', 'W'),
        kc(0x1E, [c('&'), c('1'), N, N]),
        kc(0x1F, [c('é'), c('2'), d(Tilde), N]),
        kc(0x20, [c('"'), c('3'), c('#'), N]),
        kc(0x21, [c('\''), c('4'), c('{'), N]),
        kc(0x22, [c('('), c('5'), c('['), N]),
        kc(0x23, [c('-'), c('6'), c('|'), N]),
        kc(0x24, [c('è'), c('7'), d(Grave), N]),
        kc(0x25, [c('_'), c('8'), c('\\'), N]),
        kc(0x26, [c('ç'), c('9'), c('^'), N]),
        kc(0x27, [c('à'), c('0'), c('@'), N]),
        k(0x2D, [c(')'), c('°'), c(']'), N]),
        k(0x2E, [c('='), c('+'), c('}'), N]),
        k(0x2F, [d(Circumflex), d(Diaeresis), N, N]),
        k(0x30, [c('$'), c('£'), c('¤'), N]),
        k(0x31, [c('*'), c('µ'), N, N]),
        k(0x32, [c('*'), c('µ'), N, N]),
        l(0x33, 'm', 'M'),
        k(0x34, [c('ù'), c('%'), N, N]),
        k(0x35, [c('²'), N, N, N]),
        k(0x36, [c(';'), c('.'), N, N]),
        k(0x37, [c(':'), c('/'), N, N]),
        k(0x38, [c('!'), c('§'), N, N]),
        k(0x64, [c('<'), c('>'), N, N]),
    ],
};
