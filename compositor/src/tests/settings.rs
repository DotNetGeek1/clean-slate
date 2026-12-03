//! #473 display settings: only a connection whose envelope carries `GFX_SETTINGS` may list the
//! output's modes, set one, or change the keyboard layout beside the shell.

use super::*;
use clean_slate_graphics::geometry::Size;
use clean_slate_graphics::keymap::{self, LayoutId};
use clean_slate_graphics::mode::{ModeEntry, ModeFlags};
use clean_slate_graphics::role::{GFX_CONNECT_BIT, GFX_SETTINGS_BIT, GFX_SHELL_BIT};

/// The Settings app as the kernel stamps it: `GFX_CONNECT | GFX_SETTINGS`.
const SETTINGS: u32 = GFX_CONNECT_BIT | GFX_SETTINGS_BIT;
/// Any other app: `GFX_CONNECT` alone.
const APP: u32 = GFX_CONNECT_BIT;
const SETTINGS_FEATURES: Features = Features(Features::TEXT_INPUT | Features::OUTPUT_EVENTS);

fn mode(width: u32, height: u32) -> DisplayMode {
    DisplayMode {
        width_px: width,
        height_px: height,
        stride_bytes: width * 4,
        ..test_mode()
    }
}

/// A connection that sent `Hello` asking for `features`, stamped with `rights`.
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
    let inbox = h.drain(&c);
    assert!(
        matches!(inbox.events.as_slice(), [(_, Event::Welcome { .. })]),
        "{inbox:?}"
    );
    c
}

/// Sends `request` from `c` stamped with `rights`, and returns what `c` got.
fn send(h: &mut Harness, c: &Client, request: Request, rights: u32) -> Inbox {
    h.inject(&forged(c, request, rights, None));
    h.pump();
    h.drain(c)
}

fn offered(inbox: &Inbox) -> Vec<(u8, u8, ModeEntry)> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match *e {
            Event::DisplayModeOffered {
                index,
                count,
                entry,
            } => Some((index, count, entry)),
            _ => None,
        })
        .collect()
}

/// A harness whose display also offers 24×20.
fn harness() -> Harness {
    let mut h = Harness::new();
    h.display.inner.offer(mode(24, 20)).unwrap();
    h
}

#[test]
fn an_app_without_gfx_settings_is_refused_every_setting() {
    let mut h = harness();
    let app = stamped(&mut h, 2, SETTINGS_FEATURES, APP);
    for request in [
        Request::ListDisplayModes,
        Request::SetDisplayMode {
            width: 24,
            height: 20,
        },
        Request::SetKeyboardLayout {
            layout: LayoutId::DE,
        },
    ] {
        let inbox = send(&mut h, &app, request, APP);
        assert_eq!(inbox.errors(), [ProtocolError::NotPermitted], "{request:?}");
        assert!(offered(&inbox).is_empty());
    }
    assert!(h.display.mode_sets.is_empty());
    assert_eq!(h.comp.config().layout, &keymap::US);
    // `GFX_SHELL` alone keeps its #470 layout right but gets no display settings.
    let shell = stamped(
        &mut h,
        3,
        SETTINGS_FEATURES,
        GFX_CONNECT_BIT | GFX_SHELL_BIT,
    );
    let inbox = send(
        &mut h,
        &shell,
        Request::SetDisplayMode {
            width: 24,
            height: 20,
        },
        GFX_CONNECT_BIT | GFX_SHELL_BIT,
    );
    assert_eq!(inbox.errors(), [ProtocolError::NotPermitted]);
    assert!(h.display.mode_sets.is_empty());
}

#[test]
fn settings_lists_the_modes_with_the_requests_tag() {
    let mut h = harness();
    let settings = stamped(&mut h, 2, SETTINGS_FEATURES, SETTINGS);
    let inbox = send(&mut h, &settings, Request::ListDisplayModes, SETTINGS);
    assert!(inbox.errors().is_empty(), "{inbox:?}");
    let list = offered(&inbox);
    let modes = h.display.inner.modes();
    assert_eq!(list.len(), modes.len());
    for (i, (index, count, entry)) in list.iter().enumerate() {
        assert_eq!(usize::from(*index), i);
        assert_eq!(usize::from(*count), modes.len());
        assert_eq!(*entry, modes.as_slice()[i]);
    }
    assert!(list
        .iter()
        .any(|(_, _, e)| (e.width_px, e.height_px) == (24, 20) && e.is(ModeFlags::SETTABLE)));
    // `forged` frames carry tag 0x7700; every entry quotes it.
    assert!(inbox.events.iter().all(|(tag, _)| *tag == 0x7700));
}

#[test]
fn settings_sets_a_mode_and_every_output_client_sees_it() {
    let mut h = harness();
    let settings = stamped(&mut h, 2, SETTINGS_FEATURES, SETTINGS);
    let inbox = send(
        &mut h,
        &settings,
        Request::SetDisplayMode {
            width: 24,
            height: 20,
        },
        SETTINGS,
    );
    assert!(inbox.errors().is_empty(), "{inbox:?}");
    assert_eq!(h.display.mode_sets, [(24, 20)]);
    h.waiter.raise(WAKE_DISPLAY);
    h.pump();
    assert_eq!(
        h.comp.present().unwrap().size(),
        Size {
            width: 24,
            height: 20
        }
    );
    let changed =
        h.drain(&settings).events.iter().any(
            |(_, e)| matches!(e, Event::OutputChanged { output } if output.mode.width_px == 24),
        );
    assert!(changed);
}

/// The guest case (#473): the display finishes the change at a syscall the compositor makes
/// while presenting, before any display wake is seen. The present then fails `StaleEpoch`, and
/// the compositor must still re-lay the output out and tell its clients, not just re-query.
#[test]
fn a_mode_change_learnt_while_presenting_still_reaches_the_clients() {
    let mut h = harness();
    let settings = stamped(&mut h, 2, SETTINGS_FEATURES, SETTINGS);
    let mut a = h.client(3);
    let ba = h.buffer(&mut a, 16, 16, RED);
    let (sa, _) = h.toplevel(&mut a, ba, Point { x: 4, y: 4 });
    h.drain(&a);
    h.drain(&settings);
    // The fake display switches at once, as VirtIO-GPU's answer harvested at a syscall entry.
    h.inject(&forged(
        &settings,
        Request::SetDisplayMode {
            width: 24,
            height: 20,
        },
        SETTINGS,
        None,
    ));
    assert_eq!(h.display.mode_sets, [(24, 20)]);
    // A commit (no display wake) makes the next turn present on the old epoch.
    let inbox = h.damage_commit(
        &mut a,
        sa,
        &[BufferRect {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
        }],
        false,
    );
    assert!(inbox.errors().is_empty(), "{inbox:?}");
    assert_eq!(h.comp.stats().output_changes, 1);
    assert_eq!(
        h.comp.present().unwrap().size(),
        Size {
            width: 24,
            height: 20
        }
    );
    let changed =
        h.drain(&settings).events.iter().any(
            |(_, e)| matches!(e, Event::OutputChanged { output } if output.mode.width_px == 24),
        );
    assert!(changed, "Settings never heard of the new size");
}

#[test]
fn settings_changes_the_layout_like_the_shell() {
    let mut h = harness();
    let settings = stamped(&mut h, 2, SETTINGS_FEATURES, SETTINGS);
    let inbox = send(
        &mut h,
        &settings,
        Request::SetKeyboardLayout {
            layout: LayoutId::FR,
        },
        SETTINGS,
    );
    assert!(inbox.errors().is_empty(), "{inbox:?}");
    assert_eq!(h.comp.config().layout, &keymap::FR);
}

#[test]
fn a_size_not_offered_or_without_output_events_is_refused() {
    let mut h = harness();
    let settings = stamped(&mut h, 2, SETTINGS_FEATURES, SETTINGS);
    // In the mode bounds, but not a size this display offers.
    let inbox = send(
        &mut h,
        &settings,
        Request::SetDisplayMode {
            width: 1024,
            height: 768,
        },
        SETTINGS,
    );
    assert_eq!(inbox.errors(), [ProtocolError::UnsupportedFeature]);
    // The right without the feature: the client could not see the change it asked for.
    let blind = stamped(&mut h, 3, Features(Features::TEXT_INPUT), SETTINGS);
    for request in [
        Request::ListDisplayModes,
        Request::SetDisplayMode {
            width: 24,
            height: 20,
        },
    ] {
        let inbox = send(&mut h, &blind, request, SETTINGS);
        assert_eq!(inbox.errors(), [ProtocolError::UnsupportedFeature]);
    }
    // Only the first request reached the display, which refused it.
    assert_eq!(h.display.mode_sets, [(1024, 768)]);
    assert_eq!(h.comp.present().unwrap().size().width, WIDTH);
}
