//! #535 acceptance: the name rules of `docs/SLATEFS-CORE.md` section 1, the service check and the
//! runtime normaliser against the Unicode 18.0.0 normalisation test vectors.
//!
//! The vectors are `tests/data/NormalizationTest-18.0.0-subset.txt`: every data line of the
//! official file except most Part 1 Hangul syllable lines (`tools/gen_tables.py` says which are
//! kept). Each line is `c1;c2;c3;c4;c5` with, for NFC, `c2 == NFC(c1) == NFC(c2) == NFC(c3)` and
//! `c4 == NFC(c4) == NFC(c5)`. The tests that need the normaliser run with the default features;
//! the service check's run in both feature sets.

use clean_slate_names::{validate, InvalidName, MAX_NAME_BYTES, UNICODE_VERSION};

const VECTORS: &str = include_str!("data/NormalizationTest-18.0.0-subset.txt");

struct Line {
    part: String,
    columns: [String; 5],
}

fn vectors() -> Vec<Line> {
    let mut part = String::new();
    let mut lines = Vec::new();
    for text in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        if text.starts_with('@') {
            part = text.to_string();
            continue;
        }
        let columns: Vec<String> = text
            .split(';')
            .map(|column| {
                column
                    .split(' ')
                    .map(|cp| char::from_u32(u32::from_str_radix(cp, 16).unwrap()).unwrap())
                    .collect()
            })
            .collect();
        lines.push(Line {
            part: part.clone(),
            columns: columns.try_into().unwrap(),
        });
    }
    lines
}

#[test]
fn unicode_version_is_pinned_in_the_volume_record_encoding() {
    let (major, minor, update) = (18u32, 0u32, 0u32);
    assert_eq!(UNICODE_VERSION, (major << 16) | (minor << 8) | update);
    assert_eq!(
        VECTORS
            .lines()
            .next()
            .map(|line| line.contains("NormalizationTest-18.0.0")),
        Some(true)
    );
}

#[test]
fn the_vectors_are_all_there() {
    let lines = vectors();
    let parts: Vec<&str> = lines.iter().map(|line| line.part.as_str()).collect();
    for part in ["@Part0", "@Part1", "@Part2", "@Part3", "@Part4", "@Part5"] {
        assert!(parts.contains(&part), "{part}");
    }
    assert!(lines.len() > 9000, "{}", lines.len());
    // No line is long enough to meet the 255-byte bound.
    assert!(lines.iter().all(|line| line
        .columns
        .iter()
        .all(|column| column.len() <= MAX_NAME_BYTES)));
}

/// The reserved forms, written out independently of the crate: exactly `.` or `..`, or holding
/// NUL or `/`. A few test-file columns are reserved (for example U+2024's compatibility forms
/// are `.`); the tests expect `Reserved` for those.
fn is_reserved(text: &str) -> bool {
    text == "." || text == ".." || text.contains('\0') || text.contains('/')
}

/// The service check accepts exactly the NFC column of each line: `c2` and `c4` are NFC, and any
/// other column is NFC only when it equals its line's NFC form.
#[test]
fn service_check_accepts_exactly_the_nfc_forms() {
    let mut accepted = 0;
    for line in vectors() {
        let [c1, c2, c3, c4, c5] = &line.columns;
        for (column, nfc) in [(c1, c2), (c2, c2), (c3, c2), (c4, c4), (c5, c4)] {
            let valid = validate(column.as_bytes());
            if is_reserved(column) {
                assert_eq!(
                    valid,
                    Err(InvalidName::Reserved),
                    "{} {column:?}",
                    line.part
                );
            } else if column == nfc {
                assert_eq!(valid, Ok(column.as_str()), "{} {column:?}", line.part);
                accepted += 1;
            } else {
                assert_eq!(valid, Err(InvalidName::NotNfc), "{} {column:?}", line.part);
            }
        }
    }
    assert!(accepted > 20_000, "{accepted}");
}

#[test]
fn length_bound_is_1_to_255_bytes() {
    assert_eq!(validate(b""), Err(InvalidName::Empty));
    assert_eq!(validate(b"a"), Ok("a"));
    let ascii = "a".repeat(255);
    assert_eq!(validate(ascii.as_bytes()), Ok(ascii.as_str()));
    assert_eq!(
        validate("a".repeat(256).as_bytes()),
        Err(InvalidName::TooLong)
    );
    // 85 three-byte characters, then one more byte.
    let euro = "\u{20ac}".repeat(85);
    assert_eq!(euro.len(), 255);
    assert_eq!(validate(euro.as_bytes()), Ok(euro.as_str()));
    assert_eq!(
        validate(format!("{euro}a").as_bytes()),
        Err(InvalidName::TooLong)
    );
    // A character is never split to fit: 254 bytes plus a two-byte character is too long.
    assert_eq!(
        validate(format!("{}\u{e9}", "a".repeat(254)).as_bytes()),
        Err(InvalidName::TooLong)
    );
}

#[test]
fn invalid_utf8_is_refused() {
    for bytes in [
        &[0xff][..],
        &[0xc3],                   // truncated
        &[0xc0, 0xaf],             // overlong '/'
        &[0xe0, 0x80, 0xaf],       // overlong '/'
        &[0xed, 0xa0, 0x80],       // surrogate
        &[0xf4, 0x90, 0x80, 0x80], // beyond U+10FFFF
        &[b'a', 0x80, b'b'],       // stray continuation
    ] {
        assert_eq!(validate(bytes), Err(InvalidName::NotUtf8), "{bytes:x?}");
    }
}

#[test]
fn quick_check_answers() {
    // Yes: no character that could compose.
    assert_eq!(validate("caf\u{e9}".as_bytes()), Ok("caf\u{e9}"));
    // No: an excluded character (ANGSTROM SIGN, a singleton), marks out of canonical order.
    assert_eq!(validate("\u{212b}".as_bytes()), Err(InvalidName::NotNfc));
    assert_eq!(
        validate("a\u{301}\u{323}".as_bytes()),
        Err(InvalidName::NotNfc)
    );
    // Maybe, settled: an acute after 'e' composes; after 'x' it does not.
    assert_eq!(validate("cafe\u{301}".as_bytes()), Err(InvalidName::NotNfc));
    assert_eq!(validate("x\u{301}".as_bytes()), Ok("x\u{301}"));
    // Maybe, settled by decomposing the preceding composite: e-acute then dot below reorders to
    // e, dot below, acute, which composes to e-dot-below then acute.
    assert_eq!(
        validate("\u{e9}\u{323}".as_bytes()),
        Err(InvalidName::NotNfc)
    );
    assert_eq!(
        validate("\u{1eb9}\u{301}".as_bytes()),
        Ok("\u{1eb9}\u{301}")
    );
    // Hangul: leading and vowel jamo compose; a vowel jamo alone does not.
    assert_eq!(
        validate("\u{1100}\u{1161}".as_bytes()),
        Err(InvalidName::NotNfc)
    );
    assert_eq!(validate("\u{ac00}".as_bytes()), Ok("\u{ac00}"));
    assert_eq!(validate("a\u{1161}".as_bytes()), Ok("a\u{1161}"));
}

/// `docs/SLATEFS-CORE.md` section 1 (Names): a name may not be `.` or `..` and may not contain
/// U+0000 NUL or U+002F `/`, as the v1 folder operations already refuse.
#[test]
fn dot_and_dot_dot_are_reserved() {
    assert_eq!(validate(b"."), Err(InvalidName::Reserved));
    assert_eq!(validate(b".."), Err(InvalidName::Reserved));
}

#[test]
fn names_containing_nul_or_slash_are_reserved() {
    for name in [
        "/", "a/b", "/a", "a/", "\0", "a\0b", "\0a", "a\0", "./", "\u{e9}/",
    ] {
        assert_eq!(
            validate(name.as_bytes()),
            Err(InvalidName::Reserved),
            "{name:?}"
        );
    }
}

#[test]
fn names_that_merely_contain_dots_are_valid() {
    for name in [
        "a.b", "...", ".hidden", "a.", ". ", " .", "..a", "a..", ".\u{301}",
    ] {
        assert_eq!(validate(name.as_bytes()), Ok(name), "{name:?}");
    }
}

/// NFC is canonical only: the compatibility look-alikes of `/` and `.` are ordinary characters,
/// not the reserved ones, and stay valid names.
#[test]
fn compatibility_look_alikes_are_valid_names() {
    for name in [
        "\u{ff0f}", // FULLWIDTH SOLIDUS
        "\u{2215}", // DIVISION SLASH
        "\u{2024}", // ONE DOT LEADER
        "\u{ff0e}", // FULLWIDTH FULL STOP
        "\u{2024}\u{2024}",
        "\u{ff0e}\u{ff0e}",
        "a\u{ff0f}b",
        "a\u{2215}b",
    ] {
        assert_eq!(validate(name.as_bytes()), Ok(name), "{name:?}");
    }
}

#[test]
fn other_unusual_characters_are_valid() {
    for name in [" ", "\u{feff}", "\\", "a\u{338}"] {
        assert_eq!(validate(name.as_bytes()), Ok(name), "{name:?}");
    }
}

#[test]
fn case_is_preserved_and_significant() {
    assert_eq!(validate(b"Readme"), Ok("Readme"));
    assert_ne!(validate(b"Readme"), validate(b"README"));
}

#[test]
fn has_no_dependencies() {
    // The store engine links this crate and must not depend on native-abi.
    let manifest = include_str!("../Cargo.toml");
    let dependencies = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap();
    assert!(
        dependencies
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#')),
        "{dependencies}"
    );
    assert!(!manifest.contains("native-abi ="));
}

#[cfg(feature = "normalize")]
mod normalize {
    use super::*;
    use clean_slate_names::normalize;
    use std::collections::BTreeSet;

    fn nfc(text: &str) -> String {
        normalize(text.as_bytes()).unwrap().as_str().to_string()
    }

    #[test]
    fn normalisation_test_vectors() {
        for line in vectors() {
            let [c1, c2, c3, c4, c5] = &line.columns;
            for (column, expected) in [(c1, c2), (c2, c2), (c3, c2), (c4, c4), (c5, c4)] {
                if is_reserved(expected) {
                    // NFC neither creates nor removes `.`, NUL or `/`.
                    assert!(is_reserved(column), "{} {column:?}", line.part);
                    assert_eq!(
                        normalize(column.as_bytes()),
                        Err(InvalidName::Reserved),
                        "{} {column:?}",
                        line.part
                    );
                } else {
                    assert_eq!(&nfc(column), expected, "{} NFC({column:?})", line.part);
                }
            }
        }
    }

    /// Part 1 lists every character whose normal forms are not itself; every other character
    /// is its own NFC. Part 1 Hangul syllables left out of the subset are their own NFC too.
    #[test]
    fn characters_outside_part_1_are_their_own_nfc() {
        let listed: BTreeSet<char> = vectors()
            .iter()
            .filter(|line| line.part == "@Part1")
            .filter_map(|line| {
                let mut chars = line.columns[0].chars();
                chars.next().filter(|_| chars.next().is_none())
            })
            .collect();
        assert!(listed.len() > 5000);
        let mut buffer = [0; 4];
        for c in (0..=0x10_ffff).filter_map(char::from_u32) {
            if listed.contains(&c) || matches!(c, '.' | '/' | '\0') {
                continue;
            }
            let text = c.encode_utf8(&mut buffer);
            assert_eq!(nfc(text), *text, "U+{:04X}", c as u32);
            assert!(validate(text.as_bytes()).is_ok(), "U+{:04X}", c as u32);
        }
    }

    #[test]
    fn canonical_equivalents_normalise_to_the_same_bytes() {
        let spellings = [
            "\u{e9}",
            "e\u{301}",
            "\u{1e0b}\u{323}",
            "\u{1e0d}\u{307}",
            "d\u{323}\u{307}",
            "d\u{307}\u{323}",
            "\u{212b}",
            "\u{c5}",
            "A\u{30a}",
            "\u{ac01}",
            "\u{1100}\u{1161}\u{11a8}",
            "\u{ac00}\u{11a8}",
        ];
        let groups: [&[&str]; 4] = [
            &spellings[0..2],
            &spellings[2..6],
            &spellings[6..9],
            &spellings[9..12],
        ];
        for group in groups {
            let first = normalize(group[0].as_bytes()).unwrap();
            for spelling in group {
                assert_eq!(normalize(spelling.as_bytes()), Ok(first), "{spelling:?}");
            }
            assert_eq!(validate(first.as_bytes()), Ok(first.as_str()));
        }
    }

    #[test]
    fn length_bound_applies_after_normalisation() {
        // 255 bytes once composed, 382 before: valid.
        let composed = "\u{e9}".repeat(127) + "a";
        let decomposed = "e\u{301}".repeat(127) + "a";
        assert_eq!(composed.len(), 255);
        assert_eq!(decomposed.len(), 382);
        let name = normalize(decomposed.as_bytes()).unwrap();
        assert_eq!(name.as_str(), composed);
        assert_eq!(validate(name.as_bytes()), Ok(composed.as_str()));
        // 256 bytes once composed: refused, never truncated.
        let longer = "e\u{301}".repeat(128);
        assert_eq!(normalize(longer.as_bytes()), Err(InvalidName::TooLong));
        // Three jamo (9 bytes) compose to one 3-byte syllable: 85 syllables are 255 bytes.
        let jamo = "\u{1100}\u{1161}\u{11a8}".repeat(85);
        assert_eq!(normalize(jamo.as_bytes()).unwrap().as_str().len(), 255);
        let jamo = "\u{1100}\u{1161}\u{11a8}".repeat(86);
        assert_eq!(normalize(jamo.as_bytes()), Err(InvalidName::TooLong));
    }

    #[test]
    fn input_is_refused_not_rewritten() {
        assert_eq!(normalize(b""), Err(InvalidName::Empty));
        assert_eq!(normalize(&[b'a', 0xff]), Err(InvalidName::NotUtf8));
        assert_eq!(
            normalize("a".repeat(256).as_bytes()),
            Err(InvalidName::TooLong)
        );
        // Far more input than any valid name: refused before it is read.
        assert_eq!(normalize(&vec![b'a'; 1 << 20]), Err(InvalidName::TooLong));
        // A long run of marks on one base is bounded too.
        let marks = "a".to_string() + &"\u{301}".repeat(2000);
        assert_eq!(normalize(marks.as_bytes()), Err(InvalidName::TooLong));
        assert_eq!(normalize(b"."), Err(InvalidName::Reserved));
        assert_eq!(normalize(b"Readme").unwrap().as_str(), "Readme");
    }

    #[test]
    fn reserved_forms_are_refused_before_and_after_normalisation() {
        for input in [".", "..", "/", "a/b", "\0", "a\0b", "e\u{301}/"] {
            assert_eq!(
                normalize(input.as_bytes()),
                Err(InvalidName::Reserved),
                "{input:?}"
            );
        }
        for name in ["a.b", "...", ".hidden", ".\u{301}"] {
            assert_eq!(nfc(name), name, "{name:?}");
        }
        // No character's NFC is or holds `/`, NUL or `.` unless it is that character, so a
        // reserved result can only come from a reserved input.
        let mut buffer = [0; 4];
        for c in (0..=0x10_ffff).filter_map(char::from_u32) {
            let text = c.encode_utf8(&mut buffer);
            match normalize(text.as_bytes()) {
                Ok(name) => assert!(
                    !name.as_str().contains(['.', '/', '\0']) || name.as_str() == text,
                    "U+{:04X}",
                    c as u32
                ),
                Err(error) => {
                    assert_eq!(error, InvalidName::Reserved, "U+{:04X}", c as u32);
                    assert!(matches!(c, '.' | '/' | '\0'), "U+{:04X}", c as u32);
                }
            }
        }
        // The look-alikes keep their own bytes under NFC.
        for name in ["\u{ff0f}", "\u{2215}", "\u{2024}", "\u{ff0e}"] {
            assert_eq!(nfc(name), name, "{name:?}");
        }
    }
}
