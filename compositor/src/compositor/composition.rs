//! Typed text and dead-key composition (#309, #470, #472): what the focused `TEXT_INPUT`
//! client is sent after a key press or repeat. The table and the rules are
//! [`clean_slate_graphics::keymap::compose`]; this module applies the focused surface's
//! [`ComposeMode`] and keeps the one preedit a client may be showing.
//!
//! - `Plain` (every surface's default): `Text` carries the composed result; no `Preedit`.
//! - `Preedit`: also `Preedit` with the pending accent, and an empty `Preedit` before the
//!   `Text` that commits it or whenever the composition is cancelled.
//! - `Off`: no composition; a dead key types nothing (the #470 behaviour).
//!
//! A pending dead key is dropped, and a shown preedit cleared, when focus moves, the layout
//! or the focused surface's mode changes, or raw input is lost.

use clean_slate_graphics::ids::{Serial, SurfaceId};
use clean_slate_graphics::input::{KeyUsage, Modifiers, TextRun};
use clean_slate_graphics::keymap::{ComposeMode, Composed, PreeditChange, Symbol};
use clean_slate_graphics::protocol::{Event, Features, ProtocolError};
use clean_slate_native_abi::ConnectionId;

use super::Compositor;
use crate::scene::SurfaceKey;
use crate::wm::WindowPolicy;

impl<P: WindowPolicy> Compositor<P> {
    /// The dead key waiting for its next character, if any.
    pub fn composer(&self) -> &clean_slate_graphics::keymap::Composer {
        &self.composer
    }

    /// The mode of `key`'s surface; `Plain` when the surface is gone.
    fn compose_mode(&self, key: SurfaceKey) -> ComposeMode {
        self.slot_of(key.connection)
            .and_then(|slot| self.clients[slot].objects.surface(key.surface).ok())
            .map_or(ComposeMode::Plain, |entry| entry.compose)
    }

    /// `SetComposition` from `slot`: refused without `TEXT_INPUT`, `InvalidObject` for a
    /// surface it does not own. A change on the focused surface cancels a pending dead key.
    pub(super) fn set_composition(
        &mut self,
        slot: usize,
        connection: ConnectionId,
        surface: SurfaceId,
        mode: ComposeMode,
    ) -> Result<(), ProtocolError> {
        if !self.clients[slot]
            .features()
            .contains(Features(Features::TEXT_INPUT))
        {
            return Err(ProtocolError::UnsupportedFeature);
        }
        let entry = self.clients[slot].objects.surface_mut(surface)?;
        let changed = entry.compose != mode;
        entry.compose = mode;
        if changed
            && self.wm.focus
                == Some(SurfaceKey {
                    connection,
                    surface,
                })
        {
            self.cancel_composition();
        }
        Ok(())
    }

    /// Drops a pending dead key. A client showing its accent gets an empty `Preedit` with a
    /// fresh serial.
    pub(super) fn cancel_composition(&mut self) {
        self.composer.cancel();
        if let Some(connection) = self.preedit.take() {
            if let Some(serial) = self.mint(connection) {
                let time_ns = self.input_clock_ns;
                self.post_event(
                    connection,
                    Event::Preedit {
                        serial,
                        time_ns,
                        text: None,
                    },
                );
            }
        }
    }

    /// The `Preedit` and `Text` for a press (or, with `repeat`, a compositor repeat) of
    /// `usage` on the focused `key`, which negotiated `TEXT_INPUT`. Both quote `serial`, the
    /// `Key` or `KeyRepeat` just sent.
    pub(super) fn post_text(
        &mut self,
        key: SurfaceKey,
        serial: Serial,
        time_ns: u64,
        usage: KeyUsage,
        modifiers: Modifiers,
        repeat: bool,
    ) {
        let symbol = self
            .config
            .layout
            .lookup(usage, modifiers, self.seat.altgr());
        let mode = self.compose_mode(key);
        let composed = match mode {
            ComposeMode::Off => Composed {
                preedit: PreeditChange::Unchanged,
                text: match symbol {
                    Symbol::Char(c) => TextRun::from_char(c),
                    Symbol::None | Symbol::Dead(_) => None,
                },
            },
            ComposeMode::Plain | ComposeMode::Preedit if repeat => {
                self.composer.repeat(usage, symbol)
            }
            ComposeMode::Plain | ComposeMode::Preedit => self.composer.press(usage, symbol),
        };
        let connection = key.connection;
        if mode == ComposeMode::Preedit {
            let text = match composed.preedit {
                PreeditChange::Unchanged => None,
                PreeditChange::Show(accent) => Some(TextRun::from_char(accent)),
                PreeditChange::Clear => Some(None),
            };
            if let Some(text) = text {
                self.preedit = text.is_some().then_some(connection);
                self.post_event(
                    connection,
                    Event::Preedit {
                        serial,
                        time_ns,
                        text,
                    },
                );
            }
        }
        if let Some(text) = composed.text {
            self.post_event(
                connection,
                Event::Text {
                    serial,
                    time_ns,
                    text,
                },
            );
        }
    }
}
