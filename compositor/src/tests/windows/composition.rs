//! #472 dead-key composition end to end on French and German: what a client in each
//! `ComposeMode` sees (`Plain` by default, `Preedit`, `Off`), cancellation by focus, layout,
//! mode and lost input, repeats, chords, and a client without `TEXT_INPUT` seeing nothing new.

use super::*;
use clean_slate_graphics::ids::ObjectId;
use clean_slate_graphics::input::{KEY_ESCAPE, KEY_LEFT_CTRL, KEY_RIGHT_ALT};
use clean_slate_graphics::keymap::{self, ComposeMode, DeadKey, Layout, LayoutId};
use clean_slate_graphics::protocol::clipboard::ClipboardKind;
use clean_slate_graphics::protocol::{Features, FRAME_BYTES};

const TEXT: Features = Features(Features::TEXT_INPUT);
const SHELL_RIGHTS: u32 = GFX_CONNECT_BIT | GFX_SHELL_BIT;

// German: ^ is 0x35, ´ is 0x2E (Shift: `). French: ^ is 0x2F (Shift: ¨), AltGr+2 is ~.
const DE_CARET: KeyUsage = KeyUsage(0x35);
const DE_ACUTE: KeyUsage = KeyUsage(0x2E);
const FR_CIRC: KeyUsage = KeyUsage(0x2F);
const FR_2: KeyUsage = KeyUsage(0x1F);
const KEY_E: KeyUsage = KeyUsage(0x08);
const KEY_N: KeyUsage = KeyUsage(0x11);
const KEY_O: KeyUsage = KeyUsage(0x12);
const KEY_U: KeyUsage = KeyUsage(0x18);
const KEY_X: KeyUsage = KeyUsage(0x1B);
const KEY_C: KeyUsage = KeyUsage(0x06);
const SPACE: KeyUsage = KeyUsage(0x2C);
const BACKSPACE: KeyUsage = KeyUsage(0x2A);

/// A (focused) and B on `layout`, with the given features.
fn pair_on(layout: &'static Layout, a_features: Features, b_features: Features) -> Pair {
    let config = Config {
        layout,
        ..Config::DEFAULT
    };
    let mut h = Harness::with_policy(LanePolicy::decorated(), port_params(), config);
    let mut a = h.connect(2);
    h.hello_with(&mut a, a_features);
    let mut b = h.connect(3);
    h.hello_with(&mut b, b_features);
    let ba = h.buffer(&mut a, SIDE, SIDE, RED);
    let bb = h.buffer(&mut b, SIDE, SIDE, BLUE);
    let (sa, wa, _) = map(&mut h, &mut a, ba, A_AT);
    let (sb, wb, _) = map(&mut h, &mut b, bb, B_AT);
    h.drain(&a);
    h.drain(&b);
    Pair {
        h,
        a,
        b,
        sa,
        wa,
        sb,
        wb,
    }
}

fn set_mode(h: &mut Harness, c: &mut Client, surface: SurfaceId, mode: ComposeMode) {
    let inbox = h.roundtrip(c, Request::SetComposition { surface, mode });
    assert!(inbox.errors().is_empty(), "{inbox:?}");
}

/// A pair on `layout` where A asked for `mode`.
fn composing(layout: &'static Layout, mode: ComposeMode) -> Pair {
    let mut p = pair_on(layout, TEXT, TEXT);
    set_mode(&mut p.h, &mut p.a, p.sa, mode);
    p.h.drain(&p.a);
    p
}

fn tap(h: &mut Harness, usage: KeyUsage) {
    key(h, usage, KeyState::Pressed);
    key(h, usage, KeyState::Released);
}

/// `usage` tapped with `modifier` held.
fn chord(h: &mut Harness, modifier: KeyUsage, usage: KeyUsage) {
    key(h, modifier, KeyState::Pressed);
    tap(h, usage);
    key(h, modifier, KeyState::Released);
}

/// Text-input events in order, as short strings: `K+2f`, `K-2f`, `R2f`, `T"é"`, `P"^"`
/// (preedit), `P-` (clear), `F-` (focus lost), `F+` (focus gained), `C` (clipboard request).
fn seen(inbox: &Inbox) -> Vec<String> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::Key { usage, state, .. } => Some(format!(
                "K{}{:02x}",
                if *state == KeyState::Pressed {
                    '+'
                } else {
                    '-'
                },
                usage.0
            )),
            Event::KeyRepeat { usage, .. } => Some(format!("R{:02x}", usage.0)),
            Event::Text { text, .. } => Some(format!("T{:?}", text.as_str())),
            Event::Preedit {
                text: Some(text), ..
            } => Some(format!("P{:?}", text.as_str())),
            Event::Preedit { text: None, .. } => Some("P-".to_string()),
            Event::KeyboardFocus { surface: None } => Some("F-".to_string()),
            Event::KeyboardFocus { surface: Some(_) } => Some("F+".to_string()),
            Event::ClipboardRequest { .. } => Some("C".to_string()),
            _ => None,
        })
        .collect()
}

fn texts(inbox: &Inbox) -> String {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::Text { text, .. } => Some(text.as_str().to_string()),
            _ => None,
        })
        .collect()
}

fn preedits(inbox: &Inbox) -> usize {
    count(inbox, |e| matches!(e, Event::Preedit { .. }))
}

// ---- the default: composition without preedit ---------------------------------------------

#[test]
fn by_default_dead_keys_compose_into_plain_text_on_french() {
    let Pair { mut h, a, .. } = pair_on(&keymap::FR, TEXT, TEXT);
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_E);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+2f", "K-2f", "K+08", "T\"ê\"", "K-08"],
        "no preedit for a client that never asked"
    );
    // ¨ (Shift) then u, and the capitals.
    chord(&mut h, KEY_LEFT_SHIFT, FR_CIRC);
    tap(&mut h, KEY_U);
    chord(&mut h, KEY_LEFT_SHIFT, FR_CIRC);
    chord(&mut h, KEY_LEFT_SHIFT, KEY_U);
    // ~ is AltGr+2; ñ.
    chord(&mut h, KEY_RIGHT_ALT, FR_2);
    tap(&mut h, KEY_N);
    let inbox = h.drain(&a);
    assert_eq!(texts(&inbox), "üÜñ");
    assert_eq!(preedits(&inbox), 0);
}

#[test]
fn by_default_dead_keys_compose_into_plain_text_on_german() {
    let Pair { mut h, a, .. } = pair_on(&keymap::DE, TEXT, TEXT);
    tap(&mut h, DE_ACUTE);
    tap(&mut h, KEY_E);
    chord(&mut h, KEY_LEFT_SHIFT, DE_ACUTE);
    tap(&mut h, KeyUsage(0x04));
    tap(&mut h, DE_CARET);
    chord(&mut h, KEY_LEFT_SHIFT, KEY_O);
    let inbox = h.drain(&a);
    assert_eq!(texts(&inbox), "éàÔ");
    assert_eq!(preedits(&inbox), 0);
    // The Text quotes the serial of the base key's Key press.
    let mut last_key = None;
    for (_, e) in &inbox.events {
        match e {
            Event::Key {
                serial,
                state: KeyState::Pressed,
                ..
            } => last_key = Some(*serial),
            Event::Text { serial, .. } => assert_eq!(Some(*serial), last_key),
            _ => {}
        }
    }
}

#[test]
fn the_default_rules_for_space_twice_other_characters_and_cancels() {
    let Pair { mut h, a, .. } = pair_on(&keymap::DE, TEXT, TEXT);
    tap(&mut h, DE_CARET);
    tap(&mut h, SPACE);
    tap(&mut h, DE_CARET);
    tap(&mut h, DE_CARET);
    tap(&mut h, DE_ACUTE);
    tap(&mut h, KEY_X);
    tap(&mut h, DE_ACUTE);
    tap(&mut h, KEY_ESCAPE);
    tap(&mut h, KEY_E);
    tap(&mut h, DE_ACUTE);
    tap(&mut h, BACKSPACE);
    tap(&mut h, KEY_E);
    let inbox = h.drain(&a);
    assert_eq!(texts(&inbox), "^^^\u{B4}xee");
    assert_eq!(count(&inbox, |e| matches!(e, Event::Key { .. })), 24);
}

// ---- opted in: preedit, clear, then text ---------------------------------------------------

#[test]
fn an_opted_in_client_sees_preedit_then_clear_then_text() {
    let Pair { mut h, a, .. } = composing(&keymap::FR, ComposeMode::Preedit);
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_O);
    let inbox = h.drain(&a);
    assert_eq!(
        seen(&inbox),
        ["K+2f", "P\"^\"", "K-2f", "K+12", "P-", "T\"ô\"", "K-12"]
    );
    // Preedit and Text quote the Key press that caused them.
    let serials: Vec<(String, Serial)> = inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::Key {
                serial,
                state: KeyState::Pressed,
                ..
            } => Some(("K".to_string(), *serial)),
            Event::Preedit { serial, .. } => Some(("P".to_string(), *serial)),
            Event::Text { serial, .. } => Some(("T".to_string(), *serial)),
            _ => None,
        })
        .collect();
    assert_eq!(serials[0].1, serials[1].1, "preedit quotes the dead key");
    assert_eq!(serials[2].1, serials[3].1, "clear quotes the base key");
    assert_eq!(serials[2].1, serials[4].1, "text quotes the base key");

    // AltGr ~ then N: the preedit shows ~ and the capital composes.
    chord(&mut h, KEY_RIGHT_ALT, FR_2);
    chord(&mut h, KEY_LEFT_SHIFT, KEY_N);
    assert_eq!(
        seen(&h.drain(&a)),
        [
            "K+e6", "K+1f", "P\"~\"", "K-1f", "K-e6", "K+e1", "K+11", "P-", "T\"Ñ\"", "K-11",
            "K-e1"
        ]
    );
}

#[test]
fn opted_in_rules_on_german() {
    let Pair { mut h, a, .. } = composing(&keymap::DE, ComposeMode::Preedit);
    // Space: the spacing accent.
    tap(&mut h, DE_ACUTE);
    tap(&mut h, SPACE);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+2e", "P\"´\"", "K-2e", "K+2c", "P-", "T\"´\"", "K-2c"]
    );
    // Twice: both accents, nothing pending.
    tap(&mut h, DE_CARET);
    tap(&mut h, DE_CARET);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+35", "P\"^\"", "K-35", "K+35", "P-", "T\"^^\"", "K-35"]
    );
    assert_eq!(h.comp.composer().pending(), None);
    // A character with no composition follows the accent.
    chord(&mut h, KEY_LEFT_SHIFT, DE_ACUTE);
    tap(&mut h, KEY_X);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+e1", "K+2e", "P\"`\"", "K-2e", "K-e1", "K+1b", "P-", "T\"`x\"", "K-1b"]
    );
    // Escape and Backspace cancel: the raw key arrives, the preedit clears, nothing types.
    for cancel in [KEY_ESCAPE, BACKSPACE] {
        tap(&mut h, DE_CARET);
        tap(&mut h, cancel);
        let k = format!("{:02x}", cancel.0);
        assert_eq!(
            seen(&h.drain(&a)),
            [
                "K+35",
                "P\"^\"",
                "K-35",
                &format!("K+{k}"),
                "P-",
                &format!("K-{k}")
            ]
        );
        tap(&mut h, KEY_E);
        assert_eq!(
            seen(&h.drain(&a)),
            ["K+08", "T\"e\"", "K-08"],
            "nothing pending"
        );
    }
}

#[test]
fn modifiers_between_the_dead_key_and_the_letter_keep_it_pending() {
    let Pair { mut h, a, .. } = composing(&keymap::DE, ComposeMode::Preedit);
    tap(&mut h, DE_CARET);
    key(&mut h, KEY_LEFT_SHIFT, KeyState::Pressed);
    assert_eq!(h.comp.composer().pending(), Some(DeadKey::Circumflex));
    tap(&mut h, KEY_E);
    key(&mut h, KEY_LEFT_SHIFT, KeyState::Released);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+35", "P\"^\"", "K-35", "K+e1", "K+08", "P-", "T\"Ê\"", "K-08", "K-e1"]
    );
}

#[test]
fn a_ctrl_chord_cancels_and_the_clipboard_chord_still_works() {
    let clip = Features(Features::TEXT_INPUT | Features::CLIPBOARD);
    let mut p = pair_on(&keymap::FR, clip, clip);
    set_mode(&mut p.h, &mut p.a, p.sa, ComposeMode::Preedit);
    let Pair { mut h, a, .. } = p;
    h.drain(&a);
    tap(&mut h, FR_CIRC);
    chord(&mut h, KEY_LEFT_CTRL, KEY_C);
    let inbox = h.drain(&a);
    assert_eq!(
        seen(&inbox),
        ["K+2f", "P\"^\"", "K-2f", "K+e0", "K+06", "P-", "C", "K-06", "K-e0"]
    );
    assert!(inbox.events.iter().any(|(_, e)| matches!(
        e,
        Event::ClipboardRequest {
            kind: ClipboardKind::Copy,
            ..
        }
    )));
    tap(&mut h, KEY_E);
    assert_eq!(texts(&h.drain(&a)), "e", "the chord dropped the accent");
}

#[test]
fn a_held_dead_key_repeats_without_composing_and_a_held_letter_repeats_the_base() {
    let Pair { mut h, a, .. } = composing(&keymap::DE, ComposeMode::Preedit);
    let repeat = h.comp.config().repeat;
    let t0 = h.waiter.now_ns;
    key(&mut h, DE_CARET, KeyState::Pressed);
    h.advance_to(t0 + repeat.delay_ns + 2 * repeat.interval_ns);
    key(&mut h, DE_CARET, KeyState::Released);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+35", "P\"^\"", "R35", "R35", "R35", "K-35"],
        "repeats of the dead key type nothing and change no preedit"
    );
    assert_eq!(h.comp.composer().pending(), Some(DeadKey::Circumflex));

    let t1 = h.waiter.now_ns;
    key(&mut h, KEY_E, KeyState::Pressed);
    h.advance_to(t1 + repeat.delay_ns + repeat.interval_ns);
    key(&mut h, KEY_E, KeyState::Released);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+08", "P-", "T\"ê\"", "R08", "T\"e\"", "R08", "T\"e\"", "K-08"],
        "composed once; the repeats type the base letter"
    );
}

// ---- cancellation ---------------------------------------------------------------------------

#[test]
fn focus_change_cancels_and_clears_the_old_clients_preedit_first() {
    let mut p = pair_on(&keymap::FR, TEXT, TEXT);
    set_mode(&mut p.h, &mut p.a, p.sa, ComposeMode::Preedit);
    set_mode(&mut p.h, &mut p.b, p.sb, ComposeMode::Preedit);
    let Pair {
        mut h, a, b, sb, ..
    } = p;
    h.drain(&a);
    h.drain(&b);
    tap(&mut h, FR_CIRC);
    assert_eq!(seen(&h.drain(&a)), ["K+2f", "P\"^\"", "K-2f"]);
    click(&mut h, B_ONLY);
    assert_eq!(h.comp.wm().focus.map(|k| k.surface), Some(sb));
    assert_eq!(h.comp.composer().pending(), None);
    let inbox = h.drain(&a);
    assert_eq!(seen(&inbox), ["P-", "F-"], "clear before focus loss");
    // The clear has its own nonzero serial.
    assert!(inbox
        .events
        .iter()
        .any(|(_, e)| matches!(e, Event::Preedit { serial, text: None, .. } if serial.0 != 0)));
    h.drain(&b);
    tap(&mut h, KEY_E);
    assert_eq!(
        seen(&h.drain(&b)),
        ["K+08", "T\"e\"", "K-08"],
        "the accent did not follow focus"
    );
    assert_eq!(preedits(&h.drain(&a)), 0);
}

#[test]
fn focus_change_cancels_a_plain_composition_too() {
    let Pair {
        mut h, a, b, sb, ..
    } = pair_on(&keymap::DE, TEXT, TEXT);
    tap(&mut h, DE_ACUTE);
    click(&mut h, B_ONLY);
    assert_eq!(h.comp.wm().focus.map(|k| k.surface), Some(sb));
    assert_eq!(
        preedits(&h.drain(&a)),
        0,
        "a plain client never sees preedit"
    );
    h.drain(&b);
    tap(&mut h, KEY_E);
    assert_eq!(texts(&h.drain(&b)), "e");
}

/// A connection stamped with `rights` that sent `Hello` asking for `features`.
fn stamped(h: &mut Harness, holder: u64, features: Features, rights: u32) -> Client {
    let c = h.connect(holder);
    h.inject(&forged(
        &c,
        Request::Hello {
            version: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
            },
            features,
        },
        rights,
        None,
    ));
    h.pump();
    h.drain(&c);
    c
}

#[test]
fn a_layout_switch_cancels_and_clears_the_preedit() {
    let Pair { mut h, a, .. } = composing(&keymap::DE, ComposeMode::Preedit);
    let shell = stamped(&mut h, 4, TEXT, SHELL_RIGHTS);
    tap(&mut h, DE_CARET);
    assert_eq!(seen(&h.drain(&a)), ["K+35", "P\"^\"", "K-35"]);
    h.inject(&forged(
        &shell,
        Request::SetKeyboardLayout {
            layout: LayoutId::FR,
        },
        SHELL_RIGHTS,
        None,
    ));
    h.pump();
    assert!(h.drain(&shell).errors().is_empty());
    assert_eq!(h.comp.config().layout, &keymap::FR);
    assert_eq!(seen(&h.drain(&a)), ["P-"]);
    tap(&mut h, KEY_E);
    assert_eq!(seen(&h.drain(&a)), ["K+08", "T\"e\"", "K-08"]);
}

#[test]
fn changing_the_focused_surfaces_mode_cancels_and_off_restores_raw_dead_keys() {
    let Pair {
        mut h, mut a, sa, ..
    } = composing(&keymap::FR, ComposeMode::Preedit);
    tap(&mut h, FR_CIRC);
    h.drain(&a);
    let inbox = h.roundtrip(
        &mut a,
        Request::SetComposition {
            surface: sa,
            mode: ComposeMode::Off,
        },
    );
    assert!(inbox.errors().is_empty(), "{inbox:?}");
    assert_eq!(seen(&inbox), ["P-"]);
    assert_eq!(h.comp.composer().pending(), None);
    // Off: the #470 behaviour, a dead key types nothing and the next key its own character.
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_E);
    assert_eq!(
        seen(&h.drain(&a)),
        ["K+2f", "K-2f", "K+08", "T\"e\"", "K-08"]
    );
    assert_eq!(h.comp.composer().pending(), None);
    // Setting the same mode again changes nothing.
    let inbox = h.roundtrip(
        &mut a,
        Request::SetComposition {
            surface: sa,
            mode: ComposeMode::Off,
        },
    );
    assert!(seen(&inbox).is_empty(), "{inbox:?}");
    // Back to the default.
    set_mode(&mut h, &mut a, sa, ComposeMode::Plain);
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_E);
    assert_eq!(texts(&h.drain(&a)), "ê");
}

#[test]
fn lost_input_cancels_the_composition() {
    let Pair { mut h, a, .. } = composing(&keymap::DE, ComposeMode::Preedit);
    tap(&mut h, DE_CARET);
    h.drain(&a);
    feed(
        &mut h,
        KEYBOARD_INDEX,
        &[RawInputKind::Overflow { dropped: 1 }],
    );
    let inbox = h.drain(&a);
    assert_eq!(seen(&inbox)[0], "P-");
    assert!(matches!(inbox.events[1].1, Event::InputReset));
    assert_eq!(h.comp.composer().pending(), None);
}

#[test]
fn a_mode_set_on_an_unfocused_surface_waits_for_focus() {
    let mut p = pair_on(&keymap::FR, TEXT, TEXT);
    set_mode(&mut p.h, &mut p.b, p.sb, ComposeMode::Preedit);
    let Pair { mut h, a, b, .. } = p;
    h.drain(&b);
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_E);
    let inbox = h.drain(&a);
    assert_eq!(texts(&inbox), "ê");
    assert_eq!(preedits(&inbox), 0, "A is still plain");
    click(&mut h, B_ONLY);
    h.drain(&b);
    tap(&mut h, FR_CIRC);
    assert_eq!(seen(&h.drain(&b)), ["K+2f", "P\"^\"", "K-2f"]);
}

// ---- refusals and clients that did not ask -------------------------------------------------

#[test]
fn set_composition_needs_text_input_and_an_owned_surface() {
    let Pair {
        mut h,
        mut a,
        sa,
        sb,
        mut b,
        ..
    } = pair_on(&keymap::FR, Features(0), TEXT);
    let inbox = h.roundtrip(
        &mut a,
        Request::SetComposition {
            surface: sa,
            mode: ComposeMode::Preedit,
        },
    );
    assert_eq!(inbox.errors(), [ProtocolError::UnsupportedFeature]);
    // A surface id B never created.
    let foreign = SurfaceId(ObjectId::new(9, 1).unwrap());
    assert_ne!(foreign, sb);
    let inbox = h.roundtrip(
        &mut b,
        Request::SetComposition {
            surface: foreign,
            mode: ComposeMode::Preedit,
        },
    );
    assert_eq!(inbox.errors(), [ProtocolError::InvalidObject]);
}

#[test]
fn a_client_without_text_input_gets_byte_identical_raw_keys_only() {
    let Pair { mut h, a, .. } = pair_on(&keymap::FR, Features(0), TEXT);
    let t = h.waiter.now_ns;
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_E);
    chord(&mut h, KEY_RIGHT_ALT, FR_2);
    tap(&mut h, KEY_N);
    tap(&mut h, FR_CIRC);
    tap(&mut h, KEY_ESCAPE);
    let inbox = h.drain(&a);
    assert_eq!(h.comp.composer().pending(), None, "nothing composed for it");
    let keys: Vec<&Event> = inbox
        .events
        .iter()
        .map(|(_, e)| e)
        .filter(|e| !matches!(e, Event::ModifiersChanged { .. }))
        .collect();
    let expected = [
        (FR_CIRC, KeyState::Pressed, 0),
        (FR_CIRC, KeyState::Released, 0),
        (KEY_E, KeyState::Pressed, 0),
        (KEY_E, KeyState::Released, 0),
        (KEY_RIGHT_ALT, KeyState::Pressed, Modifiers::ALT),
        (FR_2, KeyState::Pressed, Modifiers::ALT),
        (FR_2, KeyState::Released, Modifiers::ALT),
        (KEY_RIGHT_ALT, KeyState::Released, 0),
        (KEY_N, KeyState::Pressed, 0),
        (KEY_N, KeyState::Released, 0),
        (FR_CIRC, KeyState::Pressed, 0),
        (FR_CIRC, KeyState::Released, 0),
        (KEY_ESCAPE, KeyState::Pressed, 0),
        (KEY_ESCAPE, KeyState::Released, 0),
    ];
    assert_eq!(keys.len(), expected.len(), "{inbox:?}");
    let Event::Key { serial: first, .. } = keys[0] else {
        panic!("{inbox:?}");
    };
    for (i, (event, &(usage, state, modifiers))) in keys.iter().zip(&expected).enumerate() {
        let want = Event::Key {
            serial: Serial(first.0 + i as u32),
            time_ns: t,
            usage,
            state,
            modifiers: Modifiers::from_bits(modifiers).unwrap(),
        };
        let frame: [u8; FRAME_BYTES] = event.encode(0).unwrap();
        assert_eq!(
            frame,
            want.encode(0).unwrap(),
            "key {i}: serials stay consecutive"
        );
    }
}
