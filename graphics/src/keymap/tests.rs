use super::*;

fn m(bits: u16) -> Modifiers {
    Modifiers::from_bits(bits).unwrap()
}

fn text(usage: u16, bits: u16) -> Option<char> {
    US.text(KeyUsage(usage), m(bits))
}

#[test]
fn letters_follow_shift_and_caps_lock() {
    assert_eq!(text(0x04, 0), Some('a'));
    assert_eq!(text(0x1D, 0), Some('z'));
    assert_eq!(text(0x04, Modifiers::SHIFT), Some('A'));
    assert_eq!(text(0x04, Modifiers::CAPS_LOCK), Some('A'));
    assert_eq!(
        text(0x04, Modifiers::CAPS_LOCK | Modifiers::SHIFT),
        Some('a')
    );
}

#[test]
fn caps_lock_leaves_digits_and_punctuation_alone() {
    assert_eq!(text(0x1E, Modifiers::CAPS_LOCK), Some('1'));
    assert_eq!(text(0x2D, Modifiers::CAPS_LOCK), Some('-'));
    assert_eq!(
        text(0x1E, Modifiers::CAPS_LOCK | Modifiers::SHIFT),
        Some('!')
    );
}

#[test]
fn digit_row_and_punctuation() {
    let plain: [char; 10] = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'];
    let shifted = "!@#$%^&*()";
    for (i, (p, s)) in plain.iter().zip(shifted.chars()).enumerate() {
        let usage = 0x1E + i as u16;
        assert_eq!(text(usage, 0), Some(*p));
        assert_eq!(text(usage, Modifiers::SHIFT), Some(s));
    }
    let row = [
        (0x2C, ' ', ' '),
        (0x2D, '-', '_'),
        (0x2E, '=', '+'),
        (0x2F, '[', '{'),
        (0x30, ']', '}'),
        (0x31, '\\', '|'),
        (0x33, ';', ':'),
        (0x34, '\'', '"'),
        (0x35, '`', '~'),
        (0x36, ',', '<'),
        (0x37, '.', '>'),
        (0x38, '/', '?'),
        (0x64, '\\', '|'),
    ];
    for (usage, p, s) in row {
        assert_eq!(text(usage, 0), Some(p), "usage {usage:#x}");
        assert_eq!(text(usage, Modifiers::SHIFT), Some(s), "usage {usage:#x}");
    }
    assert_eq!(text(0x32, 0), None, "non-US # is not on a US board");
}

#[test]
fn control_keys_type_nothing() {
    // Enter, Escape, Backspace, Tab, Caps Lock, F1, F12, PrtSc..Up, Num Lock, keypad Enter.
    let control = [0x28, 0x29, 0x2A, 0x2B, 0x39, 0x3A, 0x45];
    for usage in control.into_iter().chain(0x46..=0x53).chain([0x58, 0x65]) {
        assert_eq!(text(usage, 0), None, "usage {usage:#x}");
        assert_eq!(text(usage, Modifiers::SHIFT), None, "usage {usage:#x}");
    }
    for usage in 0xE0..=0xE7 {
        assert_eq!(text(usage, 0), None);
    }
}

#[test]
fn ctrl_alt_and_super_suppress_text() {
    for held in [Modifiers::CTRL, Modifiers::ALT, Modifiers::SUPER] {
        assert_eq!(text(0x06, held), None);
        assert_eq!(text(0x06, held | Modifiers::SHIFT), None);
        assert_eq!(text(0x2C, held), None);
    }
}

#[test]
fn keypad_digits_need_num_lock() {
    assert_eq!(text(0x59, 0), None, "keypad 1 is End without Num Lock");
    assert_eq!(text(0x59, Modifiers::NUM_LOCK), Some('1'));
    assert_eq!(text(0x61, Modifiers::NUM_LOCK), Some('9'));
    assert_eq!(text(0x62, Modifiers::NUM_LOCK), Some('0'));
    assert_eq!(text(0x63, Modifiers::NUM_LOCK), Some('.'));
    assert_eq!(text(0x59, Modifiers::NUM_LOCK | Modifiers::SHIFT), None);
    assert_eq!(text(0x59, Modifiers::SHIFT), Some('1'));
    for (usage, c) in [(0x54, '/'), (0x55, '*'), (0x56, '-'), (0x57, '+')] {
        assert_eq!(text(usage, 0), Some(c));
        assert_eq!(text(usage, Modifiers::NUM_LOCK), Some(c));
    }
}

#[test]
fn modifiers_and_locks_do_not_repeat() {
    assert!(repeats(KeyUsage(0x04)));
    assert!(repeats(KeyUsage(0x2A)), "Backspace repeats");
    assert!(repeats(KeyUsage(0x52)), "Up repeats");
    for usage in [0x39, 0x47, 0x53, 0xE0, 0xE1, 0xE7] {
        assert!(!repeats(KeyUsage(usage)), "usage {usage:#x}");
    }
}

// ---- #470: every layout against a written expectation ----------------------------------------

/// The printable keys of an ISO board by physical row, as page-0x07 usages (named by their US
/// legends): `` ` ``1–0 `-` `=`; Q–P `[` `]`; A–L `;` `'` and the ISO key left of Enter
/// (`0x32`); the ISO key left of Z (`0x64`), Z–M `,` `.` `/`.
const ROWS: [&[u16]; 4] = [
    &[
        0x35, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2D, 0x2E,
    ],
    &[
        0x14, 0x1A, 0x08, 0x15, 0x17, 0x1C, 0x18, 0x0C, 0x12, 0x13, 0x2F, 0x30,
    ],
    &[
        0x04, 0x16, 0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x33, 0x34, 0x32,
    ],
    &[
        0x64, 0x1D, 0x1B, 0x06, 0x19, 0x05, 0x11, 0x10, 0x36, 0x37, 0x38,
    ],
];

/// No text (or a dead key, when the position is in [`Expect::dead`]).
const NONE: char = '∅';

const PLAIN: usize = 0;
const SHIFT: usize = 1;
const ALTGR: usize = 2;
const SHIFT_ALTGR: usize = 3;
const CAPS: usize = 4;

/// What each row types at each state, one character per key ([`NONE`] for nothing), plus
/// the dead keys as `(usage, state, accent)`.
struct Expect {
    layout: &'static Layout,
    /// Indexed by `PLAIN`, `SHIFT`, `ALTGR`, `SHIFT_ALTGR`, `CAPS`; then by row.
    rows: [[&'static str; 4]; 5],
    dead: &'static [(u16, usize, DeadKey)],
}

const ALL_NONE: [&str; 4] = [
    "∅∅∅∅∅∅∅∅∅∅∅∅∅",
    "∅∅∅∅∅∅∅∅∅∅∅∅",
    "∅∅∅∅∅∅∅∅∅∅∅∅",
    "∅∅∅∅∅∅∅∅∅∅∅",
];

const US_EXPECT: Expect = Expect {
    layout: &US,
    rows: [
        [
            "`1234567890-=",
            "qwertyuiop[]",
            "asdfghjkl;'∅",
            "\\zxcvbnm,./",
        ],
        [
            "~!@#$%^&*()_+",
            "QWERTYUIOP{}",
            "ASDFGHJKL:\"∅",
            "|ZXCVBNM<>?",
        ],
        // No AltGr: the right Alt is Alt and suppresses text.
        ALL_NONE,
        ALL_NONE,
        [
            "`1234567890-=",
            "QWERTYUIOP[]",
            "ASDFGHJKL;'∅",
            "\\ZXCVBNM,./",
        ],
    ],
    dead: &[],
};

const UK_EXPECT: Expect = Expect {
    layout: &UK,
    rows: [
        [
            "`1234567890-=",
            "qwertyuiop[]",
            "asdfghjkl;'#",
            "\\zxcvbnm,./",
        ],
        [
            "¬!\"£$%^&*()_+",
            "QWERTYUIOP{}",
            "ASDFGHJKL:@~",
            "|ZXCVBNM<>?",
        ],
        [
            "¦∅∅∅€∅∅∅∅∅∅∅∅",
            "∅∅é∅∅∅úíó∅∅∅",
            "á∅∅∅∅∅∅∅∅∅∅∅",
            "∅∅∅∅∅∅∅∅∅∅∅",
        ],
        [
            "∅∅∅∅∅∅∅∅∅∅∅∅∅",
            "∅∅É∅∅∅ÚÍÓ∅∅∅",
            "Á∅∅∅∅∅∅∅∅∅∅∅",
            "∅∅∅∅∅∅∅∅∅∅∅",
        ],
        [
            "`1234567890-=",
            "QWERTYUIOP[]",
            "ASDFGHJKL;'#",
            "\\ZXCVBNM,./",
        ],
    ],
    dead: &[],
};

const DE_EXPECT: Expect = Expect {
    layout: &DE,
    rows: [
        [
            "∅1234567890ß∅",
            "qwertzuiopü+",
            "asdfghjklöä#",
            "<yxcvbnm,.-",
        ],
        [
            "°!\"§$%&/()=?∅",
            "QWERTZUIOPÜ*",
            "ASDFGHJKLÖÄ'",
            ">YXCVBNM;:_",
        ],
        [
            "∅∅²³∅∅∅{[]}\\∅",
            "@∅€∅∅∅∅∅∅∅∅~",
            "∅∅∅∅∅∅∅∅∅∅∅∅",
            "|∅∅∅∅∅∅µ∅∅∅",
        ],
        ALL_NONE,
        [
            "∅1234567890ß∅",
            "QWERTZUIOPÜ+",
            "ASDFGHJKLÖÄ#",
            "<YXCVBNM,.-",
        ],
    ],
    dead: &[
        (0x35, PLAIN, DeadKey::Circumflex),
        (0x35, CAPS, DeadKey::Circumflex),
        (0x2E, PLAIN, DeadKey::Acute),
        (0x2E, CAPS, DeadKey::Acute),
        (0x2E, SHIFT, DeadKey::Grave),
    ],
};

const FR_EXPECT: Expect = Expect {
    layout: &FR,
    rows: [
        [
            "²&é\"'(-è_çà)=",
            "azertyuiop∅$",
            "qsdfghjklmù*",
            "<wxcvbn,;:!",
        ],
        [
            "∅1234567890°+",
            "AZERTYUIOP∅£",
            "QSDFGHJKLM%µ",
            ">WXCVBN?./§",
        ],
        [
            "∅∅∅#{[|∅\\^@]}",
            "∅∅€∅∅∅∅∅∅∅∅¤",
            "∅∅∅∅∅∅∅∅∅∅∅∅",
            "∅∅∅∅∅∅∅∅∅∅∅",
        ],
        ALL_NONE,
        [
            "²1234567890)=",
            "AZERTYUIOP∅$",
            "QSDFGHJKLMù*",
            "<WXCVBN,;:!",
        ],
    ],
    dead: &[
        (0x1F, ALTGR, DeadKey::Tilde),
        (0x24, ALTGR, DeadKey::Grave),
        (0x2F, PLAIN, DeadKey::Circumflex),
        (0x2F, CAPS, DeadKey::Circumflex),
        (0x2F, SHIFT, DeadKey::Diaeresis),
    ],
};

const EXPECTATIONS: [Expect; 4] = [US_EXPECT, UK_EXPECT, DE_EXPECT, FR_EXPECT];

/// Modifiers and the AltGr flag for one state, as the seat reports them: AltGr is the right
/// Alt key, so `ALT` is set with it.
fn state(level: usize) -> (Modifiers, bool) {
    match level {
        PLAIN => (m(0), false),
        SHIFT => (m(Modifiers::SHIFT), false),
        ALTGR => (m(Modifiers::ALT), true),
        SHIFT_ALTGR => (m(Modifiers::ALT | Modifiers::SHIFT), true),
        CAPS => (m(Modifiers::CAPS_LOCK), false),
        _ => unreachable!(),
    }
}

impl Expect {
    /// The written expectation for `usage` (in row `row`, column `col`) at `level`.
    fn expected(&self, level: usize, row: usize, col: usize) -> Symbol {
        let usage = ROWS[row][col];
        let ch = self.rows[level][row]
            .chars()
            .nth(col)
            .unwrap_or_else(|| panic!("{} level {level} row {row} too short", self.layout.name));
        if let Some(&(_, _, accent)) = self
            .dead
            .iter()
            .find(|&&(u, l, _)| u == usage && l == level)
        {
            assert_eq!(ch, NONE, "dead keys are written as {NONE}");
            return Symbol::Dead(accent);
        }
        match ch {
            NONE => Symbol::None,
            ch => Symbol::Char(ch),
        }
    }
}

#[test]
fn every_layout_matches_its_written_expectation() {
    for expect in &EXPECTATIONS {
        let layout = expect.layout;
        for level in [PLAIN, SHIFT, ALTGR, SHIFT_ALTGR, CAPS] {
            let (modifiers, altgr) = state(level);
            for (row, usages) in ROWS.iter().enumerate() {
                assert_eq!(
                    expect.rows[level][row].chars().count(),
                    usages.len(),
                    "{} level {level} row {row}",
                    layout.name
                );
                for (col, &usage) in usages.iter().enumerate() {
                    assert_eq!(
                        layout.lookup(KeyUsage(usage), modifiers, altgr),
                        expect.expected(level, row, col),
                        "{} usage {usage:#x} level {level}",
                        layout.name
                    );
                }
            }
        }
    }
}

#[test]
fn caps_lock_with_shift_cancels_on_the_keys_caps_lock_shifts() {
    let caps_shift = m(Modifiers::CAPS_LOCK | Modifiers::SHIFT);
    for expect in &EXPECTATIONS {
        for (row, usages) in ROWS.iter().enumerate() {
            for (col, &usage) in usages.iter().enumerate() {
                let plain = expect.expected(PLAIN, row, col);
                let want = if expect.expected(CAPS, row, col) != plain {
                    plain
                } else {
                    expect.expected(SHIFT, row, col)
                };
                assert_eq!(
                    expect.layout.lookup(KeyUsage(usage), caps_shift, false),
                    want,
                    "{} usage {usage:#x}",
                    expect.layout.name
                );
            }
        }
    }
}

#[test]
fn caps_lock_does_not_change_the_altgr_level() {
    let caps_altgr = m(Modifiers::CAPS_LOCK | Modifiers::ALT);
    for expect in &EXPECTATIONS {
        for (row, usages) in ROWS.iter().enumerate() {
            for (col, &usage) in usages.iter().enumerate() {
                assert_eq!(
                    expect.layout.lookup(KeyUsage(usage), caps_altgr, true),
                    expect.expected(ALTGR, row, col),
                    "{} usage {usage:#x}",
                    expect.layout.name
                );
            }
        }
    }
}

#[test]
fn iso_layouts_give_both_hash_key_usages_the_same_row() {
    for layout in [&UK, &DE, &FR] {
        for level in [PLAIN, SHIFT, ALTGR, SHIFT_ALTGR, CAPS] {
            let (modifiers, altgr) = state(level);
            assert_eq!(
                layout.lookup(KeyUsage(0x31), modifiers, altgr),
                layout.lookup(KeyUsage(0x32), modifiers, altgr),
                "{} level {level}",
                layout.name
            );
        }
    }
    assert_eq!(UK.text(KeyUsage(0x31), m(0)), Some('#'));
    assert_eq!(DE.text(KeyUsage(0x31), m(Modifiers::SHIFT)), Some('\''));
    assert_eq!(FR.text(KeyUsage(0x31), m(Modifiers::SHIFT)), Some('µ'));
}

#[test]
fn space_and_keypad_are_shared_except_the_decimal_key() {
    for expect in &EXPECTATIONS {
        let layout = expect.layout;
        for level in [PLAIN, SHIFT, CAPS] {
            let (modifiers, _) = state(level);
            assert_eq!(
                layout.text(KeyUsage(0x2C), modifiers),
                Some(' '),
                "{} space",
                layout.name
            );
        }
        assert_eq!(
            layout.lookup(KeyUsage(0x2C), m(Modifiers::ALT), true),
            if layout.altgr {
                Symbol::Char(' ')
            } else {
                Symbol::None
            },
            "{} AltGr+space",
            layout.name
        );
        let num = m(Modifiers::NUM_LOCK);
        for (usage, c) in [(0x59, '1'), (0x5D, '5'), (0x62, '0'), (0x54, '/')] {
            assert_eq!(
                layout.text(KeyUsage(usage), num),
                Some(c),
                "{}",
                layout.name
            );
        }
    }
    let num = m(Modifiers::NUM_LOCK);
    assert_eq!(US.text(KeyUsage(0x63), num), Some('.'));
    assert_eq!(UK.text(KeyUsage(0x63), num), Some('.'));
    assert_eq!(DE.text(KeyUsage(0x63), num), Some(','));
    assert_eq!(FR.text(KeyUsage(0x63), num), Some('.'));
    assert_eq!(DE.text(KeyUsage(0x63), m(0)), None, "Del without Num Lock");
}

#[test]
fn dead_keys_are_reported_distinctly_and_type_no_text() {
    let cases = [
        (&DE, 0x35, 0, false, DeadKey::Circumflex),
        (&DE, 0x2E, 0, false, DeadKey::Acute),
        (&DE, 0x2E, Modifiers::SHIFT, false, DeadKey::Grave),
        (&FR, 0x2F, 0, false, DeadKey::Circumflex),
        (&FR, 0x2F, Modifiers::SHIFT, false, DeadKey::Diaeresis),
        (&FR, 0x1F, Modifiers::ALT, true, DeadKey::Tilde),
        (&FR, 0x24, Modifiers::ALT, true, DeadKey::Grave),
    ];
    for (layout, usage, bits, altgr, accent) in cases {
        let modifiers = m(bits);
        assert_eq!(
            layout.lookup(KeyUsage(usage), modifiers, altgr),
            Symbol::Dead(accent),
            "{} {usage:#x}",
            layout.name
        );
        if !altgr {
            assert_eq!(layout.text(KeyUsage(usage), modifiers), None);
        }
    }
    // The same keys on US and UK are ordinary characters.
    assert_eq!(US.lookup(KeyUsage(0x35), m(0), false), Symbol::Char('`'));
    assert_eq!(UK.lookup(KeyUsage(0x2E), m(0), false), Symbol::Char('='));
}

#[test]
fn altgr_needs_the_right_alt_alone_on_a_layout_that_has_it() {
    let q = KeyUsage(0x14);
    let alt = m(Modifiers::ALT);
    assert_eq!(DE.lookup(q, alt, true), Symbol::Char('@'), "AltGr+Q");
    assert_eq!(DE.lookup(q, alt, false), Symbol::None, "left Alt+Q");
    assert_eq!(
        DE.lookup(q, m(Modifiers::ALT | Modifiers::CTRL), true),
        Symbol::None,
        "Ctrl+AltGr"
    );
    assert_eq!(
        DE.lookup(q, m(Modifiers::ALT | Modifiers::SUPER), true),
        Symbol::None,
        "Super+AltGr"
    );
    assert_eq!(US.lookup(KeyUsage(0x08), alt, true), Symbol::None);
    assert_eq!(FR.lookup(KeyUsage(0x08), alt, true), Symbol::Char('€'));
    assert_eq!(DE.lookup(KeyUsage(0x08), alt, true), Symbol::Char('€'));
}

#[test]
fn layouts_are_found_by_wire_id_and_launch_name() {
    let table = [
        (LayoutId(1), "us", &US),
        (LayoutId(2), "uk", &UK),
        (LayoutId(3), "de", &DE),
        (LayoutId(4), "fr", &FR),
    ];
    for (id, name, layout) in table {
        assert_eq!(by_id(id), Some(layout));
        assert_eq!(by_name(name.as_bytes()), Some(layout));
        assert_eq!(layout.id, id);
        assert_eq!(layout.name, name);
    }
    assert_eq!(LAYOUTS.len(), table.len());
    for bad in [&b""[..], b"US", b"gb", b"de\n", b" fr", b"dvorak"] {
        assert_eq!(by_name(bad), None, "{bad:?}");
    }
    for bad in [0, 5, u16::MAX] {
        assert_eq!(by_id(LayoutId(bad)), None);
    }
}

#[test]
fn altgr_is_the_right_alt_without_the_left() {
    use crate::input::{KeyState, ModifierTracker, KEY_LEFT_ALT, KEY_RIGHT_ALT};
    let mut t = ModifierTracker::new();
    assert!(!t.altgr());
    t.fold(KEY_RIGHT_ALT, KeyState::Pressed);
    assert!(t.altgr());
    assert!(t.modifiers().contains(Modifiers::ALT));
    t.fold(KEY_LEFT_ALT, KeyState::Pressed);
    assert!(!t.altgr(), "both Alts held");
    t.fold(KEY_RIGHT_ALT, KeyState::Released);
    assert!(!t.altgr(), "left Alt alone");
    t.fold(KEY_LEFT_ALT, KeyState::Released);
    t.fold(KEY_RIGHT_ALT, KeyState::Pressed);
    let _ = t.reset();
    assert!(!t.altgr(), "a seat reset releases it");
}
