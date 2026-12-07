//! The app's compositor session, sans IO, with the syscalls behind [`Host`] and storage
//! behind [`Store`]. It follows the terminal's protocol sequence (#117), asking for text
//! input (#309), the clipboard and the file picker (#460):
//!
//! ```text
//! start            -> Hello{TEXT_INPUT, CLIPBOARD, FILE_PICKER}
//! Welcome          -> RegisterBuffer(slot 0) + transfer
//! BufferRegistered -> RegisterBuffer(slot 1) + transfer
//! BufferRegistered -> CreateSurface
//! SurfaceCreated   -> AssignRole(Toplevel), SetOpaqueRegion(whole), CreateWindow
//! Configure        -> paint, Attach(0), Commit{ack}, SetTitle, SetSizeLimits, Show
//! running          -> input goes to the app; a change repaints a released buffer
//! ClipboardRequest -> ClipboardOffer{selection or 0} + ClipboardOfferData chunks (#460)
//! ClipboardPaste   -> ClipboardData chunks reassembled, then pasted at the cursor
//! Open other, Save copy -> PickerOpen{serial, open|save} (#460, #572)
//! PickerResult     -> for the serial waited on: the picked file opened, or the buffer
//!                     written to it; for any other: dropped, its file released
//! CloseRequested   -> the app may ask about unsaved changes first; then
//!                     DestroyWindow, DestroySurface, UnregisterBuffer x2 -> exit
//! ```
//!
//! It never wakes on its own: every repaint follows an event.

use alloc::boxed::Box;

use clean_slate_graphics::geometry::{Rect, Scale120};
use clean_slate_graphics::ids::{ClientBufferId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::pixel::{BufferLayout, ColorSpace, PixelFormat};
use clean_slate_graphics::protocol::clipboard::{self, ClipboardKind};
use clean_slate_graphics::protocol::request::REGION_RECTS_PER_FRAME;
use clean_slate_graphics::protocol::{
    Event, Features, ProtocolError, ProtocolVersion, Request, OP_PICKER_OPEN, PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
};
use clean_slate_graphics::role::SurfaceRole;
use clean_slate_graphics::window::{WindowStates, WindowTitle};
use clean_slate_raster::Canvas;
use clean_slate_runtime::compositor::PasteReceiver;
use clean_slate_ui::editor::Limits;
use clean_slate_ui::surface::Damage;

use crate::app::App;
use crate::render::{self, WINDOW_SIZE};
use crate::store::Store;

/// Title the window manager draws in the native chrome.
pub const WINDOW_TITLE: &str = "Documents";
/// Buffers the app registers.
pub const BUFFER_COUNT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferSlot(pub u8);

impl BufferSlot {
    pub const ALL: [Self; BUFFER_COUNT] = [Self(0), Self(1)];

    const fn index(self) -> usize {
        self.0 as usize
    }
}

pub use clean_slate_runtime::Error as HostError;

/// The kernel side of the session: a port connection and two read-write buffer mappings.
pub trait Host {
    fn send(&mut self, request: &Request, transfer: Option<BufferSlot>) -> Result<(), HostError>;
    fn pixels(&mut self, slot: BufferSlot) -> Option<&mut [u8]>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    /// Closed through `CloseRequested`, with nothing unsaved left.
    Closed,
    SetupFailed(ProtocolError),
    HostFailed(HostError),
    NoPixels,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Continue,
    Exit(ExitReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    New,
    Hello,
    Registering(BufferSlot),
    CreatingSurface,
    AwaitingConfigure,
    Running,
    Done,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    id: Option<ClientBufferId>,
    busy: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub events: u64,
    pub commits: u64,
    /// Commits deferred because both buffers were busy.
    pub deferred: u64,
    pub protocol_errors: u32,
}

pub struct Session {
    app: App,
    phase: Phase,
    slots: [Slot; BUFFER_COUNT],
    surface: Option<SurfaceId>,
    window: Option<WindowId>,
    /// The app changed since the last commit.
    dirty: bool,
    stats: SessionStats,
    /// The paste being received (#460); 16 KiB, so on the heap.
    paste: Box<PasteReceiver>,
}

/// Pixel layout of both buffers: the window, opaque `Xrgb8888`.
pub fn buffer_layout() -> Option<BufferLayout> {
    BufferLayout::packed(WINDOW_SIZE.width, WINDOW_SIZE.height, PixelFormat::Xrgb8888).ok()
}

impl Session {
    pub fn new(limits: Limits) -> Self {
        Self {
            app: App::new(limits),
            phase: Phase::New,
            slots: [Slot {
                id: None,
                busy: false,
            }; BUFFER_COUNT],
            surface: None,
            window: None,
            dirty: false,
            stats: SessionStats::default(),
            paste: Box::new(PasteReceiver::new()),
        }
    }

    pub const fn app(&self) -> &App {
        &self.app
    }

    /// The app, to act on it outside an event (the folder's first read, a stop notice);
    /// the next [`Self::present`] shows what changed.
    pub fn app_mut(&mut self) -> &mut App {
        &mut self.app
    }

    pub const fn stats(&self) -> SessionStats {
        self.stats
    }

    pub const fn surface(&self) -> Option<SurfaceId> {
        self.surface
    }

    pub const fn window(&self) -> Option<WindowId> {
        self.window
    }

    pub fn is_running(&self) -> bool {
        self.phase == Phase::Running
    }

    pub fn busy(&self) -> [bool; BUFFER_COUNT] {
        [self.slots[0].busy, self.slots[1].busy]
    }

    pub fn start(&mut self, host: &mut dyn Host) -> Outcome {
        let hello = Request::Hello {
            version: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
            },
            features: Features(Features::TEXT_INPUT | Features::CLIPBOARD | Features::FILE_PICKER),
        };
        self.phase = Phase::Hello;
        self.send(host, &hello, None)
    }

    pub fn handle(&mut self, event: &Event, host: &mut dyn Host, store: &mut dyn Store) -> Outcome {
        self.stats.events += 1;
        match self.phase {
            Phase::New | Phase::Done => Outcome::Continue,
            Phase::Running => self.running(event, host, store),
            _ => self.setup(event, host),
        }
    }

    // ---- setup ------------------------------------------------------------------------------

    fn setup(&mut self, event: &Event, host: &mut dyn Host) -> Outcome {
        if let Event::Error { code, .. } = *event {
            self.phase = Phase::Done;
            return Outcome::Exit(ExitReason::SetupFailed(code));
        }
        if let Event::WindowCreated { window } = *event {
            self.window = Some(window);
            return Outcome::Continue;
        }
        match (self.phase, *event) {
            (Phase::Hello, Event::Welcome { features, .. }) => {
                self.app
                    .set_text_events(features.contains(Features(Features::TEXT_INPUT)));
                self.app
                    .set_picker(features.contains(Features(Features::FILE_PICKER)));
                self.register(host, BufferSlot(0))
            }
            (Phase::Registering(slot), Event::BufferRegistered { buffer }) => {
                self.slots[slot.index()].id = Some(buffer);
                match slot.0 {
                    0 => self.register(host, BufferSlot(1)),
                    _ => {
                        self.phase = Phase::CreatingSurface;
                        self.send(host, &Request::CreateSurface, None)
                    }
                }
            }
            (Phase::CreatingSurface, Event::SurfaceCreated { surface }) => {
                self.surface = Some(surface);
                self.phase = Phase::AwaitingConfigure;
                self.create_window(host, surface)
            }
            (Phase::AwaitingConfigure, Event::Configure { window, serial, .. })
                if Some(window) == self.window =>
            {
                self.map(host, serial)
            }
            _ => Outcome::Continue,
        }
    }

    fn register(&mut self, host: &mut dyn Host, slot: BufferSlot) -> Outcome {
        let Some(layout) = buffer_layout() else {
            return Outcome::Exit(ExitReason::NoPixels);
        };
        self.phase = Phase::Registering(slot);
        self.send(host, &Request::RegisterBuffer { layout }, Some(slot))
    }

    fn create_window(&mut self, host: &mut dyn Host, surface: SurfaceId) -> Outcome {
        let mut opaque = [Rect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; REGION_RECTS_PER_FRAME];
        opaque[0] = render::whole();
        let requests = [
            Request::AssignRole {
                surface,
                role: SurfaceRole::Toplevel,
                parent: None,
            },
            Request::SetOpaqueRegion {
                surface,
                rects: opaque,
                count: 1,
                replace: true,
            },
            Request::CreateWindow { surface },
        ];
        self.send_all(host, &requests)
    }

    fn map(&mut self, host: &mut dyn Host, serial: Serial) -> Outcome {
        let (Some(surface), Some(window)) = (self.surface, self.window) else {
            return Outcome::Continue;
        };
        if !self.paint(host, BufferSlot(0)) {
            return Outcome::Exit(ExitReason::NoPixels);
        }
        let title = WindowTitle::from_str_truncating(WINDOW_TITLE);
        let requests = [
            Request::Attach {
                surface,
                buffer: self.slots[0].id,
                buffer_scale: Scale120::ONE,
            },
            Request::Commit {
                surface,
                request_frame: false,
                color_space: ColorSpace::Srgb,
                ack: Some(serial),
            },
            Request::SetTitle { window, title },
            Request::SetSizeLimits {
                window,
                min: WINDOW_SIZE,
                max: WINDOW_SIZE,
            },
            Request::Show { window },
        ];
        if let Outcome::Exit(reason) = self.send_all(host, &requests) {
            return Outcome::Exit(reason);
        }
        self.slots[0].busy = true;
        self.stats.commits += 1;
        self.app.take_changed();
        self.dirty = false;
        self.phase = Phase::Running;
        Outcome::Continue
    }

    // ---- running ----------------------------------------------------------------------------

    fn running(&mut self, event: &Event, host: &mut dyn Host, store: &mut dyn Store) -> Outcome {
        match *event {
            Event::Configure {
                window,
                serial,
                states,
                ..
            } if Some(window) == self.window => {
                self.app
                    .set_focused(states.contains(WindowStates::ACTIVATED), store);
                if let Outcome::Exit(reason) =
                    self.send(host, &Request::AckConfigure { window, serial }, None)
                {
                    return Outcome::Exit(reason);
                }
            }
            Event::CloseRequested { window } if Some(window) == self.window => {
                if self.app.close_requested() {
                    return self.begin_close(host);
                }
            }
            Event::BufferReleased { buffer } => {
                if let Some(slot) = self.slots.iter_mut().find(|s| s.id == Some(buffer)) {
                    slot.busy = false;
                }
            }
            Event::KeyboardFocus { surface } => {
                self.app
                    .set_focused(surface.is_some() && surface == self.surface, store);
                self.app.event(event, store);
            }
            Event::PointerEnter { surface, .. } | Event::PointerLeave { surface, .. }
                if Some(surface) != self.surface => {}
            Event::Error { request_opcode, .. } => {
                self.stats.protocol_errors += 1;
                if request_opcode == OP_PICKER_OPEN {
                    self.app.pick_refused(store);
                }
            }
            Event::PickerResult { serial, outcome } => self.app.picked(serial, &outcome, store),
            Event::ClipboardRequest { serial, kind } => {
                if let Outcome::Exit(reason) = self.offer(host, serial, kind) {
                    return Outcome::Exit(reason);
                }
            }
            Event::ClipboardPaste { .. } | Event::ClipboardData { .. } => {
                if let Some(text) = self.paste.event(event) {
                    self.app.paste(text);
                }
            }
            _ => self.app.event(event, store),
        }
        if let Some((mode, serial)) = self.app.take_pick_request() {
            if let Outcome::Exit(reason) =
                self.send(host, &Request::PickerOpen { serial, mode }, None)
            {
                return Outcome::Exit(reason);
            }
        }
        if self.app.wants_exit() {
            return self.begin_close(host);
        }
        self.present(host)
    }

    /// Answers the copy or cut chord `serial`: the selection, or an empty offer that declines
    /// and leaves the clipboard as it was. A cut deletes the selection once it is sent.
    fn offer(&mut self, host: &mut dyn Host, serial: Serial, kind: ClipboardKind) -> Outcome {
        let text = self.app.clipboard_text(kind).unwrap_or_default();
        let offer = Request::ClipboardOffer {
            serial,
            total: text.len() as u32,
        };
        if let Outcome::Exit(reason) = self.send(host, &offer, None) {
            return Outcome::Exit(reason);
        }
        for (offset, chunk) in clipboard::chunks(text.as_bytes()) {
            let data = Request::ClipboardOfferData {
                serial,
                offset,
                chunk,
            };
            if let Outcome::Exit(reason) = self.send(host, &data, None) {
                return Outcome::Exit(reason);
            }
        }
        if !text.is_empty() {
            self.app.offered(kind, text.len());
        }
        Outcome::Continue
    }

    /// Commits the window into a free buffer when the app changed; waits for a release when
    /// none is free.
    pub fn present(&mut self, host: &mut dyn Host) -> Outcome {
        self.dirty |= self.app.take_changed();
        if !self.dirty || self.phase != Phase::Running {
            return Outcome::Continue;
        }
        let Some(surface) = self.surface else {
            return Outcome::Continue;
        };
        let Some(slot) = BufferSlot::ALL
            .into_iter()
            .find(|s| !self.slots[s.index()].busy && self.slots[s.index()].id.is_some())
        else {
            self.stats.deferred += 1;
            return Outcome::Continue;
        };
        if !self.paint(host, slot) {
            return Outcome::Exit(ExitReason::NoPixels);
        }
        let Some(layout) = buffer_layout() else {
            return Outcome::Exit(ExitReason::NoPixels);
        };
        let attach = Request::Attach {
            surface,
            buffer: self.slots[slot.index()].id,
            buffer_scale: Scale120::ONE,
        };
        if let Outcome::Exit(reason) = self.send(host, &attach, None) {
            return Outcome::Exit(reason);
        }
        let mut damage = Damage::new();
        damage.add(render::whole());
        for (rects, count) in damage.batches(layout) {
            let damage = Request::Damage {
                surface,
                rects,
                count,
            };
            if let Outcome::Exit(reason) = self.send(host, &damage, None) {
                return Outcome::Exit(reason);
            }
        }
        let requests = [Request::Commit {
            surface,
            request_frame: false,
            color_space: ColorSpace::Srgb,
            ack: None,
        }];
        if let Outcome::Exit(reason) = self.send_all(host, &requests) {
            return Outcome::Exit(reason);
        }
        self.slots[slot.index()].busy = true;
        self.dirty = false;
        self.stats.commits += 1;
        Outcome::Continue
    }

    /// Paints the window into `slot`; `false` without a usable mapping.
    fn paint(&mut self, host: &mut dyn Host, slot: BufferSlot) -> bool {
        let Some(layout) = buffer_layout() else {
            return false;
        };
        let Some(bytes) = host.pixels(slot) else {
            return false;
        };
        let Ok(mut canvas) = Canvas::new(bytes, layout) else {
            return false;
        };
        render::paint(&mut canvas, &self.app);
        true
    }

    // ---- close ------------------------------------------------------------------------------

    fn begin_close(&mut self, host: &mut dyn Host) -> Outcome {
        if let Some(window) = self.window.take() {
            if let Outcome::Exit(reason) = self.send(host, &Request::DestroyWindow { window }, None)
            {
                return Outcome::Exit(reason);
            }
        }
        if let Some(surface) = self.surface.take() {
            if let Outcome::Exit(reason) =
                self.send(host, &Request::DestroySurface { surface }, None)
            {
                return Outcome::Exit(reason);
            }
        }
        for slot in &mut self.slots {
            let Some(buffer) = slot.id.take() else {
                continue;
            };
            slot.busy = false;
            if host
                .send(&Request::UnregisterBuffer { buffer }, None)
                .is_err()
            {
                break;
            }
        }
        self.phase = Phase::Done;
        Outcome::Exit(ExitReason::Closed)
    }

    // ---- sending ----------------------------------------------------------------------------

    fn send(
        &mut self,
        host: &mut dyn Host,
        request: &Request,
        transfer: Option<BufferSlot>,
    ) -> Outcome {
        match host.send(request, transfer) {
            Ok(()) => Outcome::Continue,
            Err(error) => {
                self.phase = Phase::Done;
                Outcome::Exit(ExitReason::HostFailed(error))
            }
        }
    }

    fn send_all(&mut self, host: &mut dyn Host, requests: &[Request]) -> Outcome {
        for request in requests {
            if let Outcome::Exit(reason) = self.send(host, request, None) {
                return Outcome::Exit(reason);
            }
        }
        Outcome::Continue
    }
}
