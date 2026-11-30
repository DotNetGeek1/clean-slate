//! The composition table against a written expectation, and the [`Composer`] rules on the
//! French and German layouts (#472).

use super::*;
use crate::input::Modifiers;
use crate::keymap::{Layout, DE, FR, US};

/// Every composition, written out by code point independently of the table: accent, base,
/// result.
const EXPECTED: &[(DeadKey, char, u32)] = &[
    (DeadKey::Grave, 'a', 0xE0),
    (DeadKey::Grave, 'e', 0xE8),
    (DeadKey::Grave, 'i', 0xEC),
    (DeadKey::Grave, 'o', 0xF2),
    (DeadKey::Grave, 'u', 0xF9),
    (DeadKey::Grave, 'A', 0xC0),
    (DeadKey::Grave, 'E', 0xC8),
    (DeadKey::Grave, 'I', 0xCC),
    (DeadKey::Grave, 'O', 0xD2),
    (DeadKey::Grave, 'U', 0xD9),
    (DeadKey::Acute, 'a', 0xE1),
    (DeadKey::Acute, 'e', 0xE9),
    (DeadKey::Acute, 'i', 0xED),
    (DeadKey::Acute, 'o', 0xF3),
    (DeadKey::Acute, 'u', 0xFA),
    (DeadKey::Acute, 'y', 0xFD),
    (DeadKey::Acute, 'A', 0xC1),
    (DeadKey::Acute, 'E', 0xC9),
    (DeadKey::Acute, 'I', 0xCD),
    (DeadKey::Acute, 'O', 0xD3),
    (DeadKey::Acute, 'U', 0xDA),
    (DeadKey::Acute, 'Y', 0xDD),
    (DeadKey::Acute, 'C', 0x106),
    (DeadKey::Acute, 'c', 0x107),
    (DeadKey::Acute, 'L', 0x139),
    (DeadKey::Acute, 'l', 0x13A),
    (DeadKey::Acute, 'N', 0x143),
    (DeadKey::Acute, 'n', 0x144),
    (DeadKey::Acute, 'R', 0x154),
    (DeadKey::Acute, 'r', 0x155),
    (DeadKey::Acute, 'S', 0x15A),
    (DeadKey::Acute, 's', 0x15B),
    (DeadKey::Acute, 'Z', 0x179),
    (DeadKey::Acute, 'z', 0x17A),
    (DeadKey::Circumflex, 'a', 0xE2),
    (DeadKey::Circumflex, 'e', 0xEA),
    (DeadKey::Circumflex, 'i', 0xEE),
    (DeadKey::Circumflex, 'o', 0xF4),
    (DeadKey::Circumflex, 'u', 0xFB),
    (DeadKey::Circumflex, 'A', 0xC2),
    (DeadKey::Circumflex, 'E', 0xCA),
    (DeadKey::Circumflex, 'I', 0xCE),
    (DeadKey::Circumflex, 'O', 0xD4),
    (DeadKey::Circumflex, 'U', 0xDB),
    (DeadKey::Circumflex, 'C', 0x108),
    (DeadKey::Circumflex, 'c', 0x109),
    (DeadKey::Circumflex, 'G', 0x11C),
    (DeadKey::Circumflex, 'g', 0x11D),
    (DeadKey::Circumflex, 'H', 0x124),
    (DeadKey::Circumflex, 'h', 0x125),
    (DeadKey::Circumflex, 'J', 0x134),
    (DeadKey::Circumflex, 'j', 0x135),
    (DeadKey::Circumflex, 'S', 0x15C),
    (DeadKey::Circumflex, 's', 0x15D),
    (DeadKey::Circumflex, 'W', 0x174),
    (DeadKey::Circumflex, 'w', 0x175),
    (DeadKey::Circumflex, 'Y', 0x176),
    (DeadKey::Circumflex, 'y', 0x177),
    (DeadKey::Tilde, 'a', 0xE3),
    (DeadKey::Tilde, 'n', 0xF1),
    (DeadKey::Tilde, 'o', 0xF5),
    (DeadKey::Tilde, 'A', 0xC3),
    (DeadKey::Tilde, 'N', 0xD1),
    (DeadKey::Tilde, 'O', 0xD5),
    (DeadKey::Tilde, 'I', 0x128),
    (DeadKey::Tilde, 'i', 0x129),
    (DeadKey::Tilde, 'U', 0x168),
    (DeadKey::Tilde, 'u', 0x169),
    (DeadKey::Diaeresis, 'a', 0xE4),
    (DeadKey::Diaeresis, 'e', 0xEB),
    (DeadKey::Diaeresis, 'i', 0xEF),
    (DeadKey::Diaeresis, 'o', 0xF6),
    (DeadKey::Diaeresis, 'u', 0xFC),
    (DeadKey::Diaeresis, 'y', 0xFF),
    (DeadKey::Diaeresis, 'A', 0xC4),
    (DeadKey::Diaeresis, 'E', 0xCB),
    (DeadKey::Diaeresis, 'I', 0xCF),
    (DeadKey::Diaeresis, 'O', 0xD6),
    (DeadKey::Diaeresis, 'U', 0xDC),
    (DeadKey::Diaeresis, 'Y', 0x178),
];

fn expected(dead: DeadKey, base: char) -> Option<char> {
    EXPECTED
        .iter()
        .find(|&&(d, b, _)| d == dead && b == base)
        .map(|&(_, _, c)| char::from_u32(c).unwrap())
}

#[test]
fn every_dead_key_with_every_printable_ascii_base_matches_the_written_table() {
    for dead in DeadKey::ALL {
        for byte in 0x20u8..0x7F {
            let base = char::from(byte);
            assert_eq!(
                compose(dead, base),
                expected(dead, base),
                "{dead:?} + {base:?}"
            );
        }
    }
    let total: usize = DeadKey::ALL.iter().map(|d| d.table().len()).sum();
    assert_eq!(total, EXPECTED.len(), "no entry outside the written table");
}

#[test]
fn every_entry_has_both_cases_and_stays_in_latin_1_or_extended_a() {
    for dead in DeadKey::ALL {
        for &(base, composed) in dead.table() {
            assert!(base.is_ascii_alphabetic(), "{dead:?} {base:?}");
            assert!(
                ('\u{C0}'..='\u{17F}').contains(&composed),
                "{dead:?} {base:?} -> {composed:?}"
            );
            let other = if base.is_ascii_lowercase() {
                base.to_ascii_uppercase()
            } else {
                base.to_ascii_lowercase()
            };
            let pair = compose(dead, other).expect("the other case composes too");
            let flipped = if base.is_ascii_lowercase() {
                composed.to_uppercase().next()
            } else {
                composed.to_lowercase().next()
            };
            assert_eq!(Some(pair), flipped, "{dead:?} {base:?}");
        }
    }
}

#[test]
fn composed_text_is_never_a_base_letter_or_a_bare_accent_input() {
    for dead in DeadKey::ALL {
        for &(base, composed) in dead.table() {
            assert_ne!(base, composed);
            assert!(!composed.is_ascii());
        }
    }
}

#[test]
fn spacing_accents() {
    let spacing: Vec<char> = DeadKey::ALL.iter().map(|d| d.spacing()).collect();
    assert_eq!(
        spacing,
        ['\u{60}', '\u{B4}', '\u{5E}', '\u{7E}', '\u{A8}'],
        "grave, acute, circumflex, tilde, diaeresis"
    );
}

#[test]
fn compose_mode_wire_values() {
    for mode in [ComposeMode::Plain, ComposeMode::Preedit, ComposeMode::Off] {
        assert_eq!(ComposeMode::from_u8(mode.as_u8()), Some(mode));
    }
    assert_eq!(ComposeMode::default(), ComposeMode::Plain);
    assert_eq!(ComposeMode::Plain.as_u8(), 0);
    assert_eq!(ComposeMode::Preedit.as_u8(), 1);
    assert_eq!(ComposeMode::Off.as_u8(), 2);
    assert_eq!(ComposeMode::from_u8(3), None);
    assert_eq!(ComposeMode::from_u8(0xFF), None);
}

// ---- the composer over real layouts ----------------------------------------------------------

const SHIFT: u16 = Modifiers::SHIFT;
const CTRL: u16 = Modifiers::CTRL;
const ALTGR: u16 = 1 << 15;

/// One key press on `layout`: usage plus modifier bits; [`ALTGR`] means AltGr held.
fn press(c: &mut Composer, layout: &Layout, usage: u16, bits: u16) -> Composed {
    let modifiers = Modifiers::from_bits(bits & Modifiers::ALL).unwrap();
    let altgr = bits & ALTGR != 0;
    let symbol = layout.lookup(KeyUsage(usage), modifiers, altgr);
    c.press(KeyUsage(usage), symbol)
}

/// What a press sequence typed, and the preedit changes it made, as short strings.
fn run(layout: &Layout, keys: &[(u16, u16)]) -> (String, Vec<String>) {
    let mut c = Composer::new();
    let mut typed = String::new();
    let mut preedit = Vec::new();
    for &(usage, bits) in keys {
        let out = press(&mut c, layout, usage, bits);
        match out.preedit {
            PreeditChange::Unchanged => {}
            PreeditChange::Show(ch) => preedit.push(format!("show {ch}")),
            PreeditChange::Clear => preedit.push("clear".to_string()),
        }
        if let Some(text) = out.text {
            typed.push_str(text.as_str());
        }
    }
    assert_eq!(c.pending(), None, "every sequence here ends resolved");
    (typed, preedit)
}

// German: ^ is 0x35, ´ is 0x2E (Shift: `). French: ^ is 0x2F (Shift: ¨), AltGr+2 (0x1F) ~,
// AltGr+7 (0x24) `.
const DE_CARET: u16 = 0x35;
const DE_ACUTE: u16 = 0x2E;
const FR_CIRC: u16 = 0x2F;
const FR_TILDE: u16 = 0x1F;
const FR_GRAVE: u16 = 0x24;
const SPACE: u16 = 0x2C;
const ESC: u16 = 0x29;
const BACKSPACE: u16 = 0x2A;
const ENTER: u16 = 0x28;
const LEFT: u16 = 0x50;
const LSHIFT: u16 = 0xE1;
const RALT: u16 = 0xE6;

#[test]
fn german_sequences() {
    let e = 0x08;
    let a = 0x04;
    let o = 0x12;
    let u = 0x18;
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (e, 0)]).0, "é");
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (e, SHIFT)]).0, "É");
    assert_eq!(run(&DE, &[(DE_ACUTE, SHIFT), (a, 0)]).0, "à");
    assert_eq!(run(&DE, &[(DE_ACUTE, SHIFT), (a, SHIFT)]).0, "À");
    assert_eq!(run(&DE, &[(DE_CARET, 0), (o, 0)]).0, "ô");
    assert_eq!(run(&DE, &[(DE_CARET, 0), (u, SHIFT)]).0, "Û");
    assert_eq!(
        run(&DE, &[(DE_CARET, 0), (o, 0)]).1,
        ["show ^", "clear"],
        "preedit shows the accent, then clears on commit"
    );
    // Caps Lock reaches the composed letter through the layout.
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (e, Modifiers::CAPS_LOCK)]).0, "É");
}

#[test]
fn french_sequences() {
    let e = 0x08;
    let q_is_a = 0x14;
    let u = 0x18;
    let n = 0x11;
    let i = 0x0C;
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (e, 0)]).0, "ê");
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (i, SHIFT)]).0, "Î");
    assert_eq!(run(&FR, &[(FR_CIRC, SHIFT), (u, 0)]).0, "ü");
    assert_eq!(run(&FR, &[(FR_CIRC, SHIFT), (e, 0)]).0, "ë");
    assert_eq!(run(&FR, &[(FR_TILDE, ALTGR), (n, 0)]).0, "ñ");
    assert_eq!(run(&FR, &[(FR_TILDE, ALTGR), (n, SHIFT)]).0, "Ñ");
    assert_eq!(run(&FR, &[(FR_GRAVE, ALTGR), (q_is_a, 0)]).0, "à");
    assert_eq!(
        run(&FR, &[(FR_CIRC, SHIFT), (u, 0)]).1,
        ["show \u{A8}", "clear"]
    );
}

#[test]
fn space_types_the_spacing_accent() {
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (SPACE, 0)]).0, "^");
    assert_eq!(run(&FR, &[(FR_CIRC, SHIFT), (SPACE, 0)]).0, "\u{A8}");
    assert_eq!(run(&FR, &[(FR_TILDE, ALTGR), (SPACE, 0)]).0, "~");
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (SPACE, 0)]).0, "\u{B4}");
    assert_eq!(run(&DE, &[(DE_ACUTE, SHIFT), (SPACE, 0)]).0, "`");
}

#[test]
fn a_dead_key_twice_types_the_accent_twice_and_leaves_nothing_pending() {
    let (typed, preedit) = run(&DE, &[(DE_CARET, 0), (DE_CARET, 0)]);
    assert_eq!(typed, "^^");
    assert_eq!(preedit, ["show ^", "clear"]);
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (FR_CIRC, 0)]).0, "^^");
    // Two different dead keys: both accents.
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (DE_CARET, 0)]).0, "\u{B4}^");
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (FR_CIRC, SHIFT)]).0, "^\u{A8}");
    // A third press starts a new composition.
    let mut c = Composer::new();
    for _ in 0..3 {
        press(&mut c, &DE, DE_CARET, 0);
    }
    assert_eq!(c.pending(), Some(DeadKey::Circumflex));
}

#[test]
fn a_non_composing_character_follows_the_accent() {
    let x = 0x1B;
    assert_eq!(run(&DE, &[(DE_CARET, 0), (x, 0)]).0, "^x");
    assert_eq!(run(&DE, &[(DE_ACUTE, 0), (0x1E, 0)]).0, "\u{B4}1");
    assert_eq!(run(&FR, &[(FR_CIRC, SHIFT), (0x05, 0)]).0, "\u{A8}b");
    // A non-letter from the French digit row.
    assert_eq!(run(&FR, &[(FR_CIRC, 0), (0x1F, 0)]).0, "^é");
    let (_, preedit) = run(&DE, &[(DE_CARET, 0), (x, 0)]);
    assert_eq!(preedit, ["show ^", "clear"]);
}

#[test]
fn escape_backspace_and_other_textless_keys_cancel() {
    for cancel in [ESC, BACKSPACE, ENTER, LEFT] {
        let (typed, preedit) = run(&DE, &[(DE_CARET, 0), (cancel, 0)]);
        assert_eq!(typed, "", "{cancel:#x}");
        assert_eq!(preedit, ["show ^", "clear"], "{cancel:#x}");
    }
    // After a cancel the next letter is plain.
    assert_eq!(
        run(&DE, &[(DE_CARET, 0), (ESC, 0), (0x08, 0)]).0,
        "e",
        "nothing pending after Escape"
    );
}

#[test]
fn chords_cancel_without_typing() {
    // Ctrl+C (the copy chord) and Ctrl+V with a pending dead key.
    let c = 0x06;
    let v = 0x19;
    for chord in [c, v] {
        let (typed, preedit) = run(&FR, &[(FR_CIRC, 0), (chord, CTRL)]);
        assert_eq!(typed, "");
        assert_eq!(preedit, ["show ^", "clear"]);
    }
    // Left Alt and Super chords too.
    let (typed, _) = run(&DE, &[(DE_ACUTE, 0), (0x08, Modifiers::ALT)]);
    assert_eq!(typed, "");
    let (typed, _) = run(&DE, &[(DE_ACUTE, 0), (0x08, Modifiers::SUPER)]);
    assert_eq!(typed, "");
}

#[test]
fn modifier_and_lock_keys_leave_the_composition_pending() {
    let mut c = Composer::new();
    press(&mut c, &FR, FR_CIRC, 0);
    for usage in [LSHIFT, RALT, 0xE0, 0x39, 0x53] {
        assert_eq!(
            press(&mut c, &FR, usage, 0),
            Composed {
                preedit: PreeditChange::Unchanged,
                text: None
            }
        );
        assert_eq!(c.pending(), Some(DeadKey::Circumflex));
    }
    assert_eq!(press(&mut c, &FR, 0x08, SHIFT).text.unwrap().as_str(), "Ê");
}

#[test]
fn a_repeated_dead_key_does_nothing_and_a_repeated_letter_does_not_recompose() {
    let mut c = Composer::new();
    let dead = DE.lookup(KeyUsage(DE_CARET), Modifiers::from_bits(0).unwrap(), false);
    c.press(KeyUsage(DE_CARET), dead);
    for _ in 0..5 {
        let out = c.repeat(KeyUsage(DE_CARET), dead);
        assert_eq!(out.text, None);
        assert_eq!(out.preedit, PreeditChange::Unchanged);
    }
    assert_eq!(c.pending(), Some(DeadKey::Circumflex));
    let e = Symbol::Char('e');
    assert_eq!(c.press(KeyUsage(0x08), e).text.unwrap().as_str(), "ê");
    for _ in 0..3 {
        let out = c.repeat(KeyUsage(0x08), e);
        assert_eq!(out.text.unwrap().as_str(), "e", "the repeat types the base");
        assert_eq!(out.preedit, PreeditChange::Unchanged);
    }
}

#[test]
fn cancel_reports_whether_anything_was_pending() {
    let mut c = Composer::new();
    assert!(!c.cancel());
    press(&mut c, &DE, DE_ACUTE, 0);
    assert!(c.cancel());
    assert_eq!(c.pending(), None);
    assert!(!c.cancel());
}

#[test]
fn us_has_no_dead_keys_so_nothing_changes() {
    let mut c = Composer::new();
    for usage in 0x04u16..=0x38 {
        for bits in [0, SHIFT] {
            let modifiers = Modifiers::from_bits(bits).unwrap();
            let out = press(&mut c, &US, usage, bits);
            assert_eq!(out.preedit, PreeditChange::Unchanged);
            assert_eq!(
                out.text.map(|t| t.as_str().chars().next().unwrap()),
                US.text(KeyUsage(usage), modifiers)
                    .filter(|c| !c.is_control())
            );
        }
    }
}
