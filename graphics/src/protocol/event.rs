//! Compositor → client events (§3).

use crate::geometry::{Fixed24_8, Scale120, Size};
use crate::ids::{ClientBufferId, ObjectId, OutputId, Serial, SurfaceId, WindowId};
use crate::input::{
    AxisValue120, KeyState, KeyUsage, Modifiers, PointerButton, TextRun, TEXT_RUN_MAX_BYTES,
};
use crate::limits::MAX_TITLE_BYTES;
use crate::mode::{DisplayMode, ModeEntry, OutputInfo};
use crate::pixel::PixelFormat;
use crate::window::{DecorationMode, WindowHandle, WindowStates, WindowTitle};

use super::clipboard::{self, ClipboardChunk, ClipboardKind};
use super::picker::{self, PickMode, PickOutcome};
use super::*;

/// Compositor event (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `Welcome` (0x8001): negotiation success and primary output.
    Welcome {
        version: ProtocolVersion,
        features: Features,
        output: OutputInfo,
    },
    /// `Error` (0x8002): request failure echo.
    Error {
        object: u32,
        request_opcode: u16,
        code: ProtocolError,
    },
    /// `BufferRegistered` (0x8010): buffer handle minted.
    BufferRegistered { buffer: ClientBufferId },
    /// `BufferReleased` (0x8011): buffer released from surface use.
    BufferReleased { buffer: ClientBufferId },
    /// `BufferUnregistered` (0x8012): buffer unregistered.
    BufferUnregistered { buffer: ClientBufferId },
    /// `SurfaceCreated` (0x8020): surface minted.
    SurfaceCreated { surface: SurfaceId },
    /// `FrameDone` (0x8021): present completed.
    FrameDone {
        surface: SurfaceId,
        presented_ns: u64,
        output_seq: u64,
    },
    /// `WindowCreated` (0x8030): window minted.
    WindowCreated { window: WindowId },
    /// `Configure` (0x8031): window geometry and state.
    Configure {
        window: WindowId,
        serial: Serial,
        size: Size,
        scale: Scale120,
        decoration: DecorationMode,
        states: WindowStates,
        bounds: Size,
    },
    /// `CloseRequested` (0x8032): user requested close.
    CloseRequested { window: WindowId },
    /// `KeyboardFocus` (0x8040): keyboard focus surface.
    KeyboardFocus { surface: Option<SurfaceId> },
    /// `Key` (0x8041): key transition.
    Key {
        serial: Serial,
        time_ns: u64,
        usage: KeyUsage,
        state: KeyState,
        modifiers: Modifiers,
    },
    /// `ModifiersChanged` (0x8042): modifier state only.
    ModifiersChanged { modifiers: Modifiers },
    /// `PointerEnter` (0x8050): pointer entered surface.
    PointerEnter {
        serial: Serial,
        surface: SurfaceId,
        x: Fixed24_8,
        y: Fixed24_8,
    },
    /// `PointerLeave` (0x8051): pointer left surface.
    PointerLeave { serial: Serial, surface: SurfaceId },
    /// `PointerMotion` (0x8052): pointer moved on focus surface.
    PointerMotion {
        time_ns: u64,
        x: Fixed24_8,
        y: Fixed24_8,
    },
    /// `PointerButton` (0x8053): pointer button transition.
    PointerButton {
        serial: Serial,
        time_ns: u64,
        button: PointerButton,
        state: KeyState,
    },
    /// `PointerAxis` (0x8054): scroll axes.
    PointerAxis {
        time_ns: u64,
        vertical: AxisValue120,
        horizontal: AxisValue120,
    },
    /// `InputReset` (0x8060): reset input state.
    InputReset,
    /// `Text` (0x8100, `TEXT_INPUT`): text typed into the focused surface. Follows the `Key`
    /// press or `KeyRepeat` that produced it and carries the same serial.
    Text {
        serial: Serial,
        time_ns: u64,
        text: TextRun,
    },
    /// `Preedit` (0x8102, `TEXT_INPUT`, #472): the composition in progress for the focused
    /// surface, shown marked at the cursor and replacing any earlier preedit; `None` clears
    /// it. Follows the `Key` that changed it and carries its serial (a fresh serial when focus
    /// or the layout cancelled it). The committed text arrives as an ordinary `Text` right
    /// after the clear. Sent only to a surface in `ComposeMode::Preedit`.
    Preedit {
        serial: Serial,
        time_ns: u64,
        text: Option<TextRun>,
    },
    /// `KeyRepeat` (0x8101, `TEXT_INPUT`): the compositor repeated a held key. The key is
    /// still pressed; a `Key` release ends it.
    KeyRepeat {
        serial: Serial,
        time_ns: u64,
        usage: KeyUsage,
        modifiers: Modifiers,
    },
    /// `WindowAdded` (0x8700, `WINDOW_LIST`): a toplevel is shown and listed. `pid` is the
    /// kernel-stamped pid of the window's client, so the shell can match it to a launcher row.
    /// A `WindowTitle` for the same handle follows.
    WindowAdded { window: WindowHandle, pid: u64 },
    /// `WindowTitle` (0x8701, `WINDOW_LIST`): a listed window's title, on listing and on every
    /// change.
    WindowTitle {
        window: WindowHandle,
        title: WindowTitle,
    },
    /// `WindowRemoved` (0x8702, `WINDOW_LIST`): the window was hidden or destroyed, or its
    /// client left. The handle is never listed again.
    WindowRemoved { window: WindowHandle },
    /// `WindowFocused` (0x8703, `WINDOW_LIST`): the listed window with keyboard focus; `None`
    /// when no listed window has it.
    WindowFocused { window: Option<WindowHandle> },
    /// `WindowMinimized` (0x8704, `WINDOW_LIST`): a listed window was minimised (hidden by the
    /// window manager, still listed) or restored (#357). A window is listed restored, so this
    /// follows `WindowAdded`/`WindowTitle` only for a window that is minimised.
    WindowMinimized {
        window: WindowHandle,
        minimized: bool,
    },
    /// `OutputChanged` (0x8800, `OUTPUT_EVENTS`): the output now runs `output` (#314). Sent
    /// after the mode change took effect; toplevels get a `Configure` with the new bounds as
    /// well, so only surfaces sized to the output (the shell's) need this event.
    OutputChanged { output: OutputInfo },
    /// `ClipboardRequest` (0x8900, `CLIPBOARD`, #457): the user pressed the copy or cut chord
    /// while this client's surface had keyboard focus. Follows that chord's `Key` press and
    /// carries its serial; answer with `ClipboardOffer` quoting it.
    ClipboardRequest { serial: Serial, kind: ClipboardKind },
    /// `ClipboardPaste` (0x8901, `CLIPBOARD`, #457): the user pressed the paste chord while
    /// this client's surface had keyboard focus. Follows that chord's `Key` press and carries
    /// its serial; `total` bytes of UTF-8 text follow in `ClipboardData`.
    ClipboardPaste { serial: Serial, total: u32 },
    /// `ClipboardData` (0x8902, `CLIPBOARD`, #457): the chunk of paste `serial` that starts at
    /// byte `offset`. Other events may arrive between chunks.
    ClipboardData {
        serial: Serial,
        offset: u32,
        chunk: ClipboardChunk,
    },
    // ---- display settings (#473) ------------------------------------------------------------
    /// `DisplayModeOffered` (0x8801, `OUTPUT_EVENTS`, #473): entry `index` of the `count`
    /// modes the output offers, answering `ListDisplayModes` and quoting its tag.
    DisplayModeOffered {
        index: u8,
        count: u8,
        entry: ModeEntry,
    },
    // ---- end display settings (#473) --------------------------------------------------------
    /// `PickerBegin` (0x8A00, `FILE_PICKER`, #458): to the file picker: the kernel opened a
    /// pick session, numbered `serial` by the compositor (#572); show a picker in `mode`.
    PickerBegin { serial: Serial, mode: PickMode },
    /// `PickerResult` (0x8A03, `FILE_PICKER`, #458): to the app that sent `PickerOpen`,
    /// quoting that request's `serial` (#572).
    PickerResult {
        serial: Serial,
        outcome: PickOutcome,
    },
    /// `PickerCancel` (0x8A02, `FILE_PICKER`, #458): to the file picker: the app that asked
    /// in pick session `serial` is gone; close that pick's picker.
    PickerCancel { serial: Serial },
}

impl Event {
    pub fn opcode(&self) -> u16 {
        match self {
            Self::Welcome { .. } => OP_WELCOME,
            Self::Error { .. } => OP_ERROR,
            Self::BufferRegistered { .. } => OP_BUFFER_REGISTERED,
            Self::BufferReleased { .. } => OP_BUFFER_RELEASED,
            Self::BufferUnregistered { .. } => OP_BUFFER_UNREGISTERED,
            Self::SurfaceCreated { .. } => OP_SURFACE_CREATED,
            Self::FrameDone { .. } => OP_FRAME_DONE,
            Self::WindowCreated { .. } => OP_WINDOW_CREATED,
            Self::Configure { .. } => OP_CONFIGURE,
            Self::CloseRequested { .. } => OP_CLOSE_REQUESTED,
            Self::KeyboardFocus { .. } => OP_KEYBOARD_FOCUS,
            Self::Key { .. } => OP_KEY,
            Self::ModifiersChanged { .. } => OP_MODIFIERS_CHANGED,
            Self::PointerEnter { .. } => OP_POINTER_ENTER,
            Self::PointerLeave { .. } => OP_POINTER_LEAVE,
            Self::PointerMotion { .. } => OP_POINTER_MOTION,
            Self::PointerButton { .. } => OP_POINTER_BUTTON,
            Self::PointerAxis { .. } => OP_POINTER_AXIS,
            Self::InputReset => OP_INPUT_RESET,
            Self::Text { .. } => OP_TEXT,
            Self::KeyRepeat { .. } => OP_KEY_REPEAT,
            Self::Preedit { .. } => OP_PREEDIT,
            Self::WindowAdded { .. } => OP_WINDOW_ADDED,
            Self::WindowTitle { .. } => OP_WINDOW_TITLE,
            Self::WindowRemoved { .. } => OP_WINDOW_REMOVED,
            Self::WindowFocused { .. } => OP_WINDOW_FOCUSED,
            Self::WindowMinimized { .. } => OP_WINDOW_MINIMIZED,
            Self::OutputChanged { .. } => OP_OUTPUT_CHANGED,
            Self::ClipboardRequest { .. } => OP_CLIPBOARD_REQUEST,
            Self::ClipboardPaste { .. } => OP_CLIPBOARD_PASTE,
            Self::ClipboardData { .. } => OP_CLIPBOARD_DATA,
            Self::DisplayModeOffered { .. } => OP_DISPLAY_MODE_OFFERED,
            Self::PickerBegin { .. } => OP_PICKER_BEGIN,
            Self::PickerResult { .. } => OP_PICKER_RESULT,
            Self::PickerCancel { .. } => OP_PICKER_CANCEL,
        }
    }

    pub fn encode(&self, tag: u32) -> Result<[u8; FRAME_BYTES], ProtocolError> {
        let mut out = [0u8; FRAME_BYTES];
        write_u16_le(&mut out, 0, self.opcode());
        write_u32_le(&mut out, 4, tag);
        match *self {
            Self::Welcome {
                version,
                features,
                output,
            } => {
                Self::encode_welcome_body(&mut out, version, features, output)?;
            }
            Self::OutputChanged { output } => {
                Self::encode_output(&mut out, output)?;
            }
            Self::DisplayModeOffered {
                index,
                count,
                entry,
            } => {
                super::settings::encode_offered(&mut out, index, count, entry)?;
            }
            Self::Error {
                object,
                request_opcode,
                code,
            } => {
                write_u32_le(&mut out, 8, object);
                write_u16_le(&mut out, 12, code.code());
                write_u16_le(&mut out, 14, request_opcode);
            }
            Self::BufferRegistered { buffer } => {
                write_u32_le(&mut out, 8, buffer.0.encode());
            }
            Self::BufferReleased { buffer } => {
                write_u32_le(&mut out, 8, buffer.0.encode());
            }
            Self::BufferUnregistered { buffer } => {
                write_u32_le(&mut out, 8, buffer.0.encode());
            }
            Self::SurfaceCreated { surface } => {
                write_u32_le(&mut out, 8, surface.0.encode());
            }
            Self::FrameDone {
                surface,
                presented_ns,
                output_seq,
            } => {
                write_u32_le(&mut out, 8, surface.0.encode());
                write_u64_le(&mut out, 12, presented_ns);
                write_u64_le(&mut out, 20, output_seq);
            }
            Self::WindowCreated { window } => {
                write_u32_le(&mut out, 8, window.0.encode());
            }
            Self::Configure {
                window,
                serial,
                size,
                scale,
                decoration,
                states,
                bounds,
            } => {
                write_u32_le(&mut out, 8, window.0.encode());
                Self::encode_configure_body(
                    &mut out, serial, size, scale, decoration, states, bounds,
                )?;
            }
            Self::CloseRequested { window } => {
                write_u32_le(&mut out, 8, window.0.encode());
            }
            Self::KeyboardFocus { surface } => {
                let raw = surface.map(|s| s.0.encode()).unwrap_or(0);
                if raw != 0 {
                    decode_object_required(raw)?;
                }
                write_u32_le(&mut out, 8, raw);
            }
            Self::Key {
                serial,
                time_ns,
                usage,
                state,
                modifiers,
            } => {
                Self::encode_key_body(&mut out, serial, time_ns, usage, state, modifiers)?;
            }
            Self::ModifiersChanged { modifiers } => {
                Self::encode_modifiers_body(&mut out, modifiers)?;
            }
            Self::PointerEnter {
                serial,
                surface,
                x,
                y,
            } => {
                write_u32_le(&mut out, 8, surface.0.encode());
                serial_required_event(serial.0)?;
                write_u32_le(&mut out, 12, serial.0);
                write_i32_le(&mut out, 16, x.0);
                write_i32_le(&mut out, 20, y.0);
            }
            Self::PointerLeave { serial, surface } => {
                write_u32_le(&mut out, 8, surface.0.encode());
                serial_required_event(serial.0)?;
                write_u32_le(&mut out, 12, serial.0);
            }
            Self::PointerMotion { time_ns, x, y } => {
                write_u64_le(&mut out, 12, time_ns);
                write_i32_le(&mut out, 20, x.0);
                write_i32_le(&mut out, 24, y.0);
            }
            Self::PointerButton {
                serial,
                time_ns,
                button,
                state,
            } => {
                serial_required_event(serial.0)?;
                write_u32_le(&mut out, 12, serial.0);
                write_u64_le(&mut out, 16, time_ns);
                write_u16_le(&mut out, 24, button.as_u16());
                out[26] = state.as_u8();
            }
            Self::PointerAxis {
                time_ns,
                vertical,
                horizontal,
            } => {
                write_u64_le(&mut out, 12, time_ns);
                write_i32_le(&mut out, 20, vertical.0);
                write_i32_le(&mut out, 24, horizontal.0);
            }
            Self::InputReset => {}
            Self::Text {
                serial,
                time_ns,
                text,
            } => Self::encode_text_body(&mut out, serial, time_ns, &text)?,
            Self::KeyRepeat {
                serial,
                time_ns,
                usage,
                modifiers,
            } => Self::encode_key_repeat_body(&mut out, serial, time_ns, usage, modifiers)?,
            Self::Preedit {
                serial,
                time_ns,
                text,
            } => Self::encode_preedit_body(&mut out, serial, time_ns, text.as_ref())?,
            Self::WindowAdded { window, pid } => {
                write_u32_le(&mut out, 12, window.raw());
                write_u64_le(&mut out, 16, pid);
            }
            Self::WindowTitle { window, title } => {
                write_u32_le(&mut out, 12, window.raw());
                let (bytes, len) = title.wire_bytes();
                out[16] = len;
                out[WINDOW_TITLE_OFFSET..WINDOW_TITLE_OFFSET + MAX_TITLE_BYTES]
                    .copy_from_slice(&bytes);
            }
            Self::WindowRemoved { window } => write_u32_le(&mut out, 12, window.raw()),
            Self::WindowFocused { window } => {
                write_u32_le(&mut out, 12, window.map_or(0, WindowHandle::raw));
            }
            Self::WindowMinimized { window, minimized } => {
                write_u32_le(&mut out, 12, window.raw());
                out[16] = u8::from(minimized);
            }
            Self::ClipboardRequest { serial, kind } => {
                serial_required_event(serial.0)?;
                write_u32_le(&mut out, 12, serial.0);
                out[16] = kind.as_u8();
            }
            Self::ClipboardPaste { serial, total } => {
                serial_required_event(serial.0)?;
                clipboard::check_total(total, false, false)?;
                write_u32_le(&mut out, 12, serial.0);
                write_u32_le(&mut out, 16, total);
            }
            Self::ClipboardData {
                serial,
                offset,
                chunk,
            } => {
                serial_required_event(serial.0)?;
                write_u32_le(&mut out, 12, serial.0);
                clipboard::encode_data(&mut out, offset, &chunk, false)?;
            }
            Self::PickerBegin { serial, mode } => {
                picker::encode_open(&mut out, serial, mode, false)?
            }
            Self::PickerResult { serial, outcome } => {
                picker::encode_outcome(&mut out, serial, &outcome, false)?
            }
            Self::PickerCancel { serial } => picker::encode_cancel(&mut out, serial)?,
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Tagged<Self>, DecodeError> {
        check_frame_len(bytes)?;
        check_header_reserved(bytes)?;
        let opcode = read_u16_le(bytes, 0);
        let tag = read_u32_le(bytes, 4);
        let object = read_u32_le(bytes, 8);
        run_decode_prelude(bytes, EVENT_SPECS, opcode, object)
            .map_err(|c| decode_error(c, bytes))?;
        let message = match opcode {
            OP_WELCOME => Self::decode_welcome_body(bytes).map_err(|c| decode_error(c, bytes))?,
            OP_ERROR => {
                let code_raw = read_u16_le(bytes, 12);
                let code = ProtocolError::from_u16(code_raw)
                    .ok_or(ProtocolError::MalformedFrame)
                    .map_err(|c| decode_error(c, bytes))?;
                Self::Error {
                    object,
                    request_opcode: read_u16_le(bytes, 14),
                    code,
                }
            }
            OP_BUFFER_REGISTERED => Self::BufferRegistered {
                buffer: ClientBufferId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_BUFFER_RELEASED => Self::BufferReleased {
                buffer: ClientBufferId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_BUFFER_UNREGISTERED => Self::BufferUnregistered {
                buffer: ClientBufferId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_SURFACE_CREATED => Self::SurfaceCreated {
                surface: SurfaceId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_FRAME_DONE => Self::FrameDone {
                surface: SurfaceId(required_id(object).map_err(|c| decode_error(c, bytes))?),
                presented_ns: read_u64_le(bytes, 12),
                output_seq: read_u64_le(bytes, 20),
            },
            OP_WINDOW_CREATED => Self::WindowCreated {
                window: WindowId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_CONFIGURE => Self::decode_configure_body(
                bytes,
                WindowId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            )
            .map_err(|c| decode_error(c, bytes))?,
            OP_CLOSE_REQUESTED => Self::CloseRequested {
                window: WindowId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_KEYBOARD_FOCUS => Self::KeyboardFocus {
                surface: decode_object_optional(object)
                    .map_err(|c| decode_error(c, bytes))?
                    .map(SurfaceId),
            },
            OP_KEY => Self::decode_key_body(bytes).map_err(|c| decode_error(c, bytes))?,
            OP_MODIFIERS_CHANGED => {
                Self::decode_modifiers_body(bytes).map_err(|c| decode_error(c, bytes))?
            }
            OP_POINTER_ENTER => Self::PointerEnter {
                serial: serial_required_event(read_u32_le(bytes, 12))
                    .map_err(|c| decode_error(c, bytes))?,
                surface: SurfaceId(required_id(object).map_err(|c| decode_error(c, bytes))?),
                x: Fixed24_8(read_i32_le(bytes, 16)),
                y: Fixed24_8(read_i32_le(bytes, 20)),
            },
            OP_POINTER_LEAVE => Self::PointerLeave {
                serial: serial_required_event(read_u32_le(bytes, 12))
                    .map_err(|c| decode_error(c, bytes))?,
                surface: SurfaceId(required_id(object).map_err(|c| decode_error(c, bytes))?),
            },
            OP_POINTER_MOTION => Self::PointerMotion {
                time_ns: read_u64_le(bytes, 12),
                x: Fixed24_8(read_i32_le(bytes, 20)),
                y: Fixed24_8(read_i32_le(bytes, 24)),
            },
            OP_POINTER_BUTTON => Self::PointerButton {
                serial: serial_required_event(read_u32_le(bytes, 12))
                    .map_err(|c| decode_error(c, bytes))?,
                time_ns: read_u64_le(bytes, 16),
                button: PointerButton::from_u16(read_u16_le(bytes, 24))
                    .ok_or(ProtocolError::MalformedFrame)
                    .map_err(|c| decode_error(c, bytes))?,
                state: KeyState::from_u8(bytes[26])
                    .ok_or(ProtocolError::MalformedFrame)
                    .map_err(|c| decode_error(c, bytes))?,
            },
            OP_POINTER_AXIS => Self::PointerAxis {
                time_ns: read_u64_le(bytes, 12),
                vertical: AxisValue120(read_i32_le(bytes, 20)),
                horizontal: AxisValue120(read_i32_le(bytes, 24)),
            },
            OP_INPUT_RESET => Self::InputReset,
            OP_TEXT => Self::decode_text_body(bytes).map_err(|c| decode_error(c, bytes))?,
            OP_KEY_REPEAT => {
                Self::decode_key_repeat_body(bytes).map_err(|c| decode_error(c, bytes))?
            }
            OP_PREEDIT => Self::decode_preedit_body(bytes).map_err(|c| decode_error(c, bytes))?,
            OP_WINDOW_ADDED => Self::WindowAdded {
                window: required_handle(bytes).map_err(|c| decode_error(c, bytes))?,
                pid: read_u64_le(bytes, 16),
            },
            OP_WINDOW_TITLE => {
                Self::decode_window_title_body(bytes).map_err(|c| decode_error(c, bytes))?
            }
            OP_WINDOW_REMOVED => Self::WindowRemoved {
                window: required_handle(bytes).map_err(|c| decode_error(c, bytes))?,
            },
            OP_WINDOW_FOCUSED => Self::WindowFocused {
                window: WindowHandle::new(read_u32_le(bytes, 12)),
            },
            OP_WINDOW_MINIMIZED => Self::WindowMinimized {
                window: required_handle(bytes).map_err(|c| decode_error(c, bytes))?,
                minimized: match bytes[16] {
                    0 => false,
                    1 => true,
                    _ => return Err(decode_error(ProtocolError::MalformedFrame, bytes)),
                },
            },
            OP_OUTPUT_CHANGED => Self::OutputChanged {
                output: Self::decode_output(bytes).map_err(|c| decode_error(c, bytes))?,
            },
            OP_DISPLAY_MODE_OFFERED => {
                let (index, count, entry) =
                    super::settings::decode_offered(bytes).map_err(|c| decode_error(c, bytes))?;
                Self::DisplayModeOffered {
                    index,
                    count,
                    entry,
                }
            }
            OP_CLIPBOARD_REQUEST | OP_CLIPBOARD_PASTE | OP_CLIPBOARD_DATA => {
                Self::decode_clipboard_body(opcode, bytes).map_err(|c| decode_error(c, bytes))?
            }
            OP_PICKER_BEGIN => {
                let (serial, mode) =
                    picker::decode_open(bytes, false).map_err(|c| decode_error(c, bytes))?;
                Self::PickerBegin { serial, mode }
            }
            OP_PICKER_RESULT => {
                let (serial, outcome) =
                    picker::decode_outcome(bytes, false).map_err(|c| decode_error(c, bytes))?;
                Self::PickerResult { serial, outcome }
            }
            OP_PICKER_CANCEL => Self::PickerCancel {
                serial: picker::decode_serial(bytes, false).map_err(|c| decode_error(c, bytes))?,
            },
            _ => return Err(decode_error(ProtocolError::UnknownOpcode, bytes)),
        };
        Ok(Tagged { tag, message })
    }

    fn encode_welcome_body(
        out: &mut [u8; FRAME_BYTES],
        version: ProtocolVersion,
        features: Features,
        output: OutputInfo,
    ) -> Result<(), ProtocolError> {
        write_u16_le(out, 12, version.major);
        write_u16_le(out, 14, version.minor);
        write_u64_le(out, 16, features.bits());
        Self::encode_output(out, output)
    }

    /// `OutputInfo` at bytes 24..56, shared by `Welcome` and `OutputChanged`.
    fn encode_output(out: &mut [u8; FRAME_BYTES], output: OutputInfo) -> Result<(), ProtocolError> {
        write_u32_le(out, 24, output.id.encode());
        write_u32_le(out, 28, output.mode.width_px);
        write_u32_le(out, 32, output.mode.height_px);
        write_u32_le(out, 36, output.mode.stride_bytes);
        out[40] = output.mode.format as u8;
        write_u16_le(out, 42, output.mode.scale.0);
        if output.mode.scale.0 == 0 {
            return Err(ProtocolError::InvalidScale);
        }
        write_u32_le(out, 44, output.mode.refresh_mhz);
        write_u32_le(out, 48, output.logical_size.width);
        write_u32_le(out, 52, output.logical_size.height);
        Ok(())
    }

    fn decode_welcome_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        Ok(Self::Welcome {
            version: ProtocolVersion {
                major: read_u16_le(bytes, 12),
                minor: read_u16_le(bytes, 14),
            },
            features: Features(read_u64_le(bytes, 16)),
            output: Self::decode_output(bytes)?,
        })
    }

    fn decode_output(bytes: &[u8]) -> Result<OutputInfo, ProtocolError> {
        let output_id =
            OutputId::decode(read_u32_le(bytes, 24)).map_err(|_| ProtocolError::MalformedFrame)?;
        let format = PixelFormat::from_u8(bytes[40]).ok_or(ProtocolError::InvalidFormat)?;
        let scale_raw = read_u16_le(bytes, 42);
        if scale_raw == 0 {
            return Err(ProtocolError::InvalidScale);
        }
        let mode = DisplayMode {
            width_px: read_u32_le(bytes, 28),
            height_px: read_u32_le(bytes, 32),
            stride_bytes: read_u32_le(bytes, 36),
            format,
            scale: Scale120(scale_raw),
            refresh_mhz: read_u32_le(bytes, 44),
        };
        Ok(OutputInfo {
            id: output_id,
            mode,
            logical_size: Size {
                width: read_u32_le(bytes, 48),
                height: read_u32_le(bytes, 52),
            },
        })
    }

    fn encode_configure_body(
        out: &mut [u8; FRAME_BYTES],
        serial: Serial,
        size: Size,
        scale: Scale120,
        decoration: DecorationMode,
        states: WindowStates,
        bounds: Size,
    ) -> Result<(), ProtocolError> {
        use crate::limits::MAX_SURFACE_EXTENT;
        serial_required_event(serial.0)?;
        if size.width > MAX_SURFACE_EXTENT || size.height > MAX_SURFACE_EXTENT {
            return Err(ProtocolError::MalformedFrame);
        }
        if bounds.width > MAX_SURFACE_EXTENT || bounds.height > MAX_SURFACE_EXTENT {
            return Err(ProtocolError::MalformedFrame);
        }
        if scale.0 == 0 {
            return Err(ProtocolError::InvalidScale);
        }
        WindowStates::from_bits(states.bits()).ok_or(ProtocolError::ReservedBitsSet)?;
        write_u32_le(out, 12, serial.0);
        write_u32_le(out, 16, size.width);
        write_u32_le(out, 20, size.height);
        write_u16_le(out, 24, scale.0);
        out[26] = decoration.as_u8();
        write_u32_le(out, 28, states.bits());
        write_u32_le(out, 32, bounds.width);
        write_u32_le(out, 36, bounds.height);
        Ok(())
    }

    fn decode_configure_body(bytes: &[u8], window: WindowId) -> Result<Self, ProtocolError> {
        use crate::limits::MAX_SURFACE_EXTENT;
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        let size = Size {
            width: read_u32_le(bytes, 16),
            height: read_u32_le(bytes, 20),
        };
        if size.width > MAX_SURFACE_EXTENT || size.height > MAX_SURFACE_EXTENT {
            return Err(ProtocolError::MalformedFrame);
        }
        let scale_raw = read_u16_le(bytes, 24);
        if scale_raw == 0 {
            return Err(ProtocolError::InvalidScale);
        }
        let decoration = DecorationMode::from_u8(bytes[26]).ok_or(ProtocolError::MalformedFrame)?;
        let states = WindowStates::from_bits(read_u32_le(bytes, 28))
            .ok_or(ProtocolError::ReservedBitsSet)?;
        let bounds = Size {
            width: read_u32_le(bytes, 32),
            height: read_u32_le(bytes, 36),
        };
        if bounds.width > MAX_SURFACE_EXTENT || bounds.height > MAX_SURFACE_EXTENT {
            return Err(ProtocolError::MalformedFrame);
        }
        Ok(Self::Configure {
            window,
            serial,
            size,
            scale: Scale120(scale_raw),
            decoration,
            states,
            bounds,
        })
    }

    fn encode_key_body(
        out: &mut [u8; FRAME_BYTES],
        serial: Serial,
        time_ns: u64,
        usage: KeyUsage,
        state: KeyState,
        modifiers: Modifiers,
    ) -> Result<(), ProtocolError> {
        serial_required_event(serial.0)?;
        if !usage.is_valid() {
            return Err(ProtocolError::MalformedFrame);
        }
        Modifiers::from_bits(modifiers.bits()).ok_or(ProtocolError::ReservedBitsSet)?;
        write_u32_le(out, 12, serial.0);
        write_u64_le(out, 16, time_ns);
        write_u16_le(out, 24, usage.0);
        out[26] = state.as_u8();
        write_u16_le(out, 28, modifiers.bits());
        Ok(())
    }

    fn decode_key_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        let usage = KeyUsage(read_u16_le(bytes, 24));
        if !usage.is_valid() {
            return Err(ProtocolError::MalformedFrame);
        }
        let state = KeyState::from_u8(bytes[26]).ok_or(ProtocolError::MalformedFrame)?;
        let modifiers =
            Modifiers::from_bits(read_u16_le(bytes, 28)).ok_or(ProtocolError::ReservedBitsSet)?;
        Ok(Self::Key {
            serial,
            time_ns: read_u64_le(bytes, 16),
            usage,
            state,
            modifiers,
        })
    }

    fn encode_modifiers_body(
        out: &mut [u8; FRAME_BYTES],
        modifiers: Modifiers,
    ) -> Result<(), ProtocolError> {
        Modifiers::from_bits(modifiers.bits()).ok_or(ProtocolError::ReservedBitsSet)?;
        write_u16_le(out, 12, modifiers.bits());
        Ok(())
    }

    fn decode_modifiers_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let modifiers =
            Modifiers::from_bits(read_u16_le(bytes, 12)).ok_or(ProtocolError::ReservedBitsSet)?;
        Ok(Self::ModifiersChanged { modifiers })
    }
}

impl Event {
    fn encode_text_body(
        out: &mut [u8; FRAME_BYTES],
        serial: Serial,
        time_ns: u64,
        text: &TextRun,
    ) -> Result<(), ProtocolError> {
        serial_required_event(serial.0)?;
        write_u32_le(out, 12, serial.0);
        write_u64_le(out, 16, time_ns);
        out[24] = text.len() as u8;
        out[TEXT_OFFSET..TEXT_OFFSET + text.len()].copy_from_slice(text.as_bytes());
        Ok(())
    }

    fn decode_text_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        if bytes[24] == 0 {
            return Err(ProtocolError::MalformedFrame);
        }
        let text = Self::decode_run(bytes)?.ok_or(ProtocolError::MalformedFrame)?;
        Ok(Self::Text {
            serial,
            time_ns: read_u64_le(bytes, 16),
            text,
        })
    }

    /// `Preedit` shares the `Text` layout; `len` 0 (no text) clears.
    fn encode_preedit_body(
        out: &mut [u8; FRAME_BYTES],
        serial: Serial,
        time_ns: u64,
        text: Option<&TextRun>,
    ) -> Result<(), ProtocolError> {
        match text {
            Some(text) => Self::encode_text_body(out, serial, time_ns, text),
            None => {
                serial_required_event(serial.0)?;
                write_u32_le(out, 12, serial.0);
                write_u64_le(out, 16, time_ns);
                Ok(())
            }
        }
    }

    fn decode_preedit_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        Ok(Self::Preedit {
            serial,
            time_ns: read_u64_le(bytes, 16),
            text: Self::decode_run(bytes)?,
        })
    }

    /// The text run at `TEXT_OFFSET` of a `Text` or `Preedit` body; `None` for `len` 0.
    fn decode_run(bytes: &[u8]) -> Result<Option<TextRun>, ProtocolError> {
        let len = usize::from(bytes[24]);
        if len > TEXT_RUN_MAX_BYTES {
            return Err(ProtocolError::MalformedFrame);
        }
        check_range_zero(bytes, TEXT_OFFSET + len, FRAME_BYTES)?;
        if len == 0 {
            return Ok(None);
        }
        TextRun::from_utf8(&bytes[TEXT_OFFSET..TEXT_OFFSET + len])
            .map(Some)
            .ok_or(ProtocolError::MalformedFrame)
    }

    fn encode_key_repeat_body(
        out: &mut [u8; FRAME_BYTES],
        serial: Serial,
        time_ns: u64,
        usage: KeyUsage,
        modifiers: Modifiers,
    ) -> Result<(), ProtocolError> {
        serial_required_event(serial.0)?;
        if !usage.is_valid() {
            return Err(ProtocolError::MalformedFrame);
        }
        Modifiers::from_bits(modifiers.bits()).ok_or(ProtocolError::ReservedBitsSet)?;
        write_u32_le(out, 12, serial.0);
        write_u64_le(out, 16, time_ns);
        write_u16_le(out, 24, usage.0);
        write_u16_le(out, 28, modifiers.bits());
        Ok(())
    }

    fn decode_key_repeat_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        let usage = KeyUsage(read_u16_le(bytes, 24));
        if !usage.is_valid() {
            return Err(ProtocolError::MalformedFrame);
        }
        let modifiers =
            Modifiers::from_bits(read_u16_le(bytes, 28)).ok_or(ProtocolError::ReservedBitsSet)?;
        Ok(Self::KeyRepeat {
            serial,
            time_ns: read_u64_le(bytes, 16),
            usage,
            modifiers,
        })
    }
}

impl Event {
    fn decode_clipboard_body(opcode: u16, bytes: &[u8]) -> Result<Self, ProtocolError> {
        let serial = serial_required_event(read_u32_le(bytes, 12))?;
        Ok(match opcode {
            OP_CLIPBOARD_REQUEST => Self::ClipboardRequest {
                serial,
                kind: ClipboardKind::from_u8(bytes[16]).ok_or(ProtocolError::MalformedFrame)?,
            },
            OP_CLIPBOARD_PASTE => {
                let total = read_u32_le(bytes, 16);
                clipboard::check_total(total, false, false)?;
                Self::ClipboardPaste { serial, total }
            }
            _ => {
                let (offset, chunk) = clipboard::decode_data(bytes, false)?;
                Self::ClipboardData {
                    serial,
                    offset,
                    chunk,
                }
            }
        })
    }

    fn decode_window_title_body(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let window = required_handle(bytes)?;
        let mut title = [0u8; MAX_TITLE_BYTES];
        title.copy_from_slice(&bytes[WINDOW_TITLE_OFFSET..WINDOW_TITLE_OFFSET + MAX_TITLE_BYTES]);
        Ok(Self::WindowTitle {
            window,
            title: WindowTitle::from_wire(bytes[16], &title)?,
        })
    }
}

/// First UTF-8 byte of a `Text` or `Preedit` body.
const TEXT_OFFSET: usize = 28;
/// First UTF-8 byte of a `WindowTitle` body (`MAX_TITLE_BYTES` to the end of the frame).
const WINDOW_TITLE_OFFSET: usize = 24;
const _: () = assert!(WINDOW_TITLE_OFFSET + MAX_TITLE_BYTES == FRAME_BYTES);

/// A window-list handle at body offset 12; 0 is `InvalidObject`.
fn required_handle(bytes: &[u8]) -> Result<WindowHandle, ProtocolError> {
    WindowHandle::new(read_u32_le(bytes, 12)).ok_or(ProtocolError::InvalidObject)
}

fn required_id(raw: u32) -> Result<ObjectId, ProtocolError> {
    decode_object_required(raw)
}
