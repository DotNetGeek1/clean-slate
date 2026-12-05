//! The service check against the runtime normaliser, beyond the official test file: they must
//! agree on whether a string is NFC for every single character, every pairing of a character
//! that composes or decomposes with every mark that might compose, and a deterministic sample of
//! longer strings and arbitrary bytes.

extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;

/// The service check and the normaliser agree on `text`: it passes `validate` exactly when it is
/// its own normal form.
fn agree(text: &str) {
    let normal = normalize(text.as_bytes());
    let is_normal = matches!(normal, Ok(name) if name.as_bytes() == text.as_bytes());
    let valid = validate(text.as_bytes());
    assert_eq!(
        valid.is_ok(),
        is_normal,
        "{text:?}: validate {valid:?}, normalize {normal:?}"
    );
    if let Ok(name) = normal {
        assert_eq!(validate(name.as_bytes()), Ok(name.as_str()), "{text:?}");
    }
}

fn string(code_points: &[u32]) -> String {
    code_points
        .iter()
        .filter_map(|&cp| char::from_u32(cp))
        .collect()
}

fn scalars() -> impl Iterator<Item = u32> {
    (0..=0x10_ffff).filter(|cp| char::from_u32(*cp).is_some())
}

/// Characters that start or end a composition, or decompose: the left side of a pair.
fn composing() -> Vec<u32> {
    let mut found: Vec<u32> = COMPOSITION
        .iter()
        .flat_map(|entry| {
            [
                (entry >> 42) as u32,
                ((entry >> 21) as u32) & CODE_POINT,
                (*entry as u32) & CODE_POINT,
            ]
        })
        .chain(tables::EXCLUDED.iter().map(|entry| (entry >> 42) as u32))
        .chain([0x1100, 0x1112, 0xac00, 0xac01, 0xd788, 0xd7a3, 0x41, 0x20])
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// Characters that might compose with what precedes them, and every combining mark.
fn marks() -> Vec<u32> {
    scalars()
        .filter(|&cp| {
            let entry = props(cp);
            entry & 0xff != 0 || (entry >> 8) & 0x3 == QC_MAYBE
        })
        .collect()
}

#[test]
fn every_character_alone() {
    let mut buffer = [0; 4];
    for cp in scalars() {
        let text = char::from_u32(cp).unwrap().encode_utf8(&mut buffer);
        agree(text);
    }
}

#[test]
fn every_composing_character_with_every_mark() {
    let marks = marks();
    let composing = composing();
    assert!(marks.len() > 900 && composing.len() > 2000);
    for &first in &composing {
        for &mark in &marks {
            agree(&string(&[first, mark]));
        }
    }
}

/// xorshift64: a fixed sequence, so a failure reproduces.
struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick(&mut self, from: &[u32]) -> u32 {
        from[(self.next() % from.len() as u64) as usize]
    }
}

#[test]
fn sampled_sequences_of_composing_characters_and_marks() {
    let marks = marks();
    let composing = composing();
    let mut sequence = Sequence(0x5eed_0535);
    for _ in 0..200_000 {
        let len = 2 + (sequence.next() % 6) as usize;
        let mut code_points = Vec::with_capacity(len);
        for _ in 0..len {
            let from = if sequence.next() % 3 == 0 {
                &composing
            } else {
                &marks
            };
            code_points.push(sequence.pick(from));
        }
        agree(&string(&code_points));
    }
}

#[test]
fn arbitrary_bytes_never_panic_and_normalise_idempotently() {
    let mut sequence = Sequence(0x000b_17e5);
    for _ in 0..100_000 {
        let len = (sequence.next() % 300) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| sequence.next() as u8).collect();
        let valid = validate(&bytes);
        match normalize(&bytes) {
            Ok(name) => {
                assert_eq!(normalize(name.as_bytes()), Ok(name));
                assert_eq!(valid.is_ok(), name.as_bytes() == bytes.as_slice());
            }
            Err(error) => {
                assert!(valid.is_err());
                assert_ne!(error, InvalidName::NotNfc);
            }
        }
    }
}

#[test]
fn tables_hold_scalar_values_in_order() {
    assert!(PROPS.windows(2).all(|pair| pair[0] >> 10 < pair[1] >> 10));
    assert_eq!(PROPS[0] >> 10, 0);
    assert!(COMPOSITION
        .windows(2)
        .all(|pair| pair[0] & PAIR < pair[1] & PAIR));
    assert!(BY_COMPOSITE.windows(2).all(|pair| {
        COMPOSITION[usize::from(pair[0])] >> 42 < COMPOSITION[usize::from(pair[1])] >> 42
    }));
    assert!(tables::EXCLUDED
        .windows(2)
        .all(|pair| pair[0] >> 42 < pair[1] >> 42));
    for &entry in COMPOSITION.iter().chain(tables::EXCLUDED.iter()) {
        for cp in [(entry >> 42) as u32, ((entry >> 21) as u32) & CODE_POINT] {
            assert!(char::from_u32(cp).is_some(), "{cp:x}");
        }
    }
}

#[test]
fn longest_decomposition_is_the_scratch_bound() {
    let longest = scalars()
        .map(|cp| {
            let mut scratch = Scratch::new();
            decompose(cp, &mut scratch).unwrap();
            scratch.len
        })
        .max();
    assert_eq!(longest, Some(MAX_DECOMPOSITION_LEN));
}
