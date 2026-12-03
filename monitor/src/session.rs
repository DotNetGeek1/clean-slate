//! The monitor's compositor session, sans IO, with the syscalls behind [`Host`]. It follows the
//! playground's and the terminal's protocol sequence (#117):
//!
//! ```text
//! start            -> Hello
//! Welcome          -> RegisterBuffer(slot 0) + transfer
//! BufferRegistered -> RegisterBuffer(slot 1) + transfer
//! BufferRegistered -> CreateSurface
//! SurfaceCreated   -> AssignRole(Toplevel), SetOpaqueRegion(whole), CreateWindow
//! Configure        -> paint, Attach(0), Commit{ack, frame}, SetTitle, SetSizeLimits, Show
//! running          -> a refresh or a heading click repaints a released buffer, committed
//!                     with a frame request
//! FrameDone        -> the window was shown: the next refresh may run
//! CloseRequested   -> DestroyWindow, DestroySurface, UnregisterBuffer x2 -> exit
//! ```
//!
//! Every commit asks for a frame. The compositor sends `FrameDone` only for a surface it
//! presented, so a window that is minimised or entirely covered gets none, and until it does
//! the monitor takes no new snapshot ([`Session::may_refresh`]): nothing redraws just because
//! time passed while nobody can see it.

use clean_slate_graphics::geometry::{Fixed24_8, Point, Rect, Scale120};
use clean_slate_graphics::ids::{ClientBufferId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{KeyState, PointerButton};
use clean_slate_graphics::pixel::{BufferLayout, ColorSpace, PixelFormat};
use clean_slate_graphics::protocol::request::REGION_RECTS_PER_FRAME;
use clean_slate_graphics::protocol::{
    Event, Features, ProtocolError, ProtocolVersion, Request, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use clean_slate_graphics::role::SurfaceRole;
use clean_slate_graphics::window::WindowTitle;
use clean_slate_raster::Canvas;
use clean_slate_ui::surface::Damage;

use crate::access::{Access, Subject};
use crate::render::{self, WINDOW_SIZE};
use crate::table::Table;

/// Title the window manager draws in the native chrome.
pub const WINDOW_TITLE: &str = "Task Monitor";
/// Buffers the monitor registers.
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
    /// Closed through `CloseRequested`.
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
    pub frames: u64,
    /// Commits deferred because both buffers were busy.
    pub deferred: u64,
    pub sorts: u64,
    pub protocol_errors: u32,
}

/// What happened in the window that the binary acts on or reports, since it last asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Notes {
    /// A heading click sorted the table.
    pub sorted: bool,
    /// A row click opened the Access view: the ledger should be asked now.
    pub opened: bool,
    /// The back button closed the Access view.
    pub closed: bool,
}

pub struct Session {
    table: Table,
    /// The Access view (#411), while it is shown instead of the table.
    access: Option<Access>,
    notes: Notes,
    phase: Phase,
    slots: [Slot; BUFFER_COUNT],
    surface: Option<SurfaceId>,
    window: Option<WindowId>,
    /// The table changed since the last commit.
    dirty: bool,
    /// The first table row the window shows (#473).
    scroll: usize,
    /// A commit's frame request has had no `FrameDone` yet.
    awaiting_frame: bool,
    /// Where the pointer is on the surface, while it is on it.
    pointer: Option<Point>,
    stats: SessionStats,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// Pixel layout of both buffers: the window, opaque `Xrgb8888`.
pub fn buffer_layout() -> Option<BufferLayout> {
    BufferLayout::packed(WINDOW_SIZE.width, WINDOW_SIZE.height, PixelFormat::Xrgb8888).ok()
}

const fn whole() -> Rect {
    Rect {
        x: 0,
        y: 0,
        width: WINDOW_SIZE.width,
        height: WINDOW_SIZE.height,
    }
}

fn point(x: Fixed24_8, y: Fixed24_8) -> Point {
    Point {
        x: x.0 >> 8,
        y: y.0 >> 8,
    }
}

impl Session {
    pub const fn new() -> Self {
        Self {
            table: Table::new(),
            access: None,
            notes: Notes {
                sorted: false,
                opened: false,
                closed: false,
            },
            phase: Phase::New,
            slots: [Slot {
                id: None,
                busy: false,
            }; BUFFER_COUNT],
            surface: None,
            window: None,
            dirty: false,
            scroll: 0,
            awaiting_frame: false,
            pointer: None,
            stats: SessionStats {
                events: 0,
                commits: 0,
                frames: 0,
                deferred: 0,
                sorts: 0,
                protocol_errors: 0,
            },
        }
    }

    pub const fn table(&self) -> &Table {
        &self.table
    }

    /// The table, to fold a snapshot in; the next [`Self::present`] shows it.
    pub fn table_mut(&mut self) -> &mut Table {
        self.dirty = true;
        &mut self.table
    }

    /// The Access view, while it is shown.
    pub const fn access(&self) -> Option<&Access> {
        self.access.as_ref()
    }

    /// The Access view, to fold the ledger's answer in; the next [`Self::present`] shows it.
    pub fn access_mut(&mut self) -> Option<&mut Access> {
        self.dirty |= self.access.is_some();
        self.access.as_mut()
    }

    /// What happened since the last call.
    pub fn take_notes(&mut self) -> Notes {
        core::mem::take(&mut self.notes)
    }

    /// Shows the Access view for `subject`, as a click on its row does.
    pub fn open_access(&mut self, subject: Subject) {
        self.access = Some(Access::new(subject));
        self.notes.opened = true;
        self.dirty = true;
    }

    /// Back to the process table.
    pub fn close_access(&mut self) {
        if self.access.take().is_some() {
            self.notes.closed = true;
            self.dirty = true;
        }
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

    /// Whether the window was shown since its last commit, so a refresh would be seen. Until
    /// the compositor sends `FrameDone` (it does not for a minimised or covered window), the
    /// binary waits for events only.
    pub fn may_refresh(&self) -> bool {
        self.phase == Phase::Running && !self.awaiting_frame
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
            features: Features(0),
        };
        self.phase = Phase::Hello;
        self.send(host, &hello, None)
    }

    pub fn handle(&mut self, event: &Event, host: &mut dyn Host) -> Outcome {
        self.stats.events += 1;
        match self.phase {
            Phase::New | Phase::Done => Outcome::Continue,
            Phase::Running => self.running(event, host),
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
            (Phase::Hello, Event::Welcome { .. }) => self.register(host, BufferSlot(0)),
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
        opaque[0] = whole();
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
                request_frame: true,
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
        self.dirty = false;
        self.awaiting_frame = true;
        self.phase = Phase::Running;
        Outcome::Continue
    }

    // ---- running ----------------------------------------------------------------------------

    fn running(&mut self, event: &Event, host: &mut dyn Host) -> Outcome {
        match *event {
            Event::Configure { window, serial, .. } if Some(window) == self.window => {
                if let Outcome::Exit(reason) =
                    self.send(host, &Request::AckConfigure { window, serial }, None)
                {
                    return Outcome::Exit(reason);
                }
            }
            Event::CloseRequested { window } if Some(window) == self.window => {
                return self.begin_close(host);
            }
            Event::BufferReleased { buffer } => {
                if let Some(slot) = self.slots.iter_mut().find(|s| s.id == Some(buffer)) {
                    slot.busy = false;
                }
            }
            Event::FrameDone { surface, .. } if Some(surface) == self.surface => {
                self.awaiting_frame = false;
                self.stats.frames += 1;
            }
            Event::PointerEnter { surface, x, y, .. } if Some(surface) == self.surface => {
                self.pointer = Some(point(x, y));
            }
            Event::PointerLeave { surface, .. } if Some(surface) == self.surface => {
                self.pointer = None;
            }
            Event::PointerMotion { x, y, .. } if self.pointer.is_some() => {
                self.pointer = Some(point(x, y));
            }
            Event::PointerButton {
                button: PointerButton::Left,
                state: KeyState::Pressed,
                ..
            } => self.click(),
            // #473: the table holds more rows than the window shows; the wheel and the arrow
            // and page keys reach the rest.
            Event::PointerAxis { vertical, .. } if self.pointer.is_some() => {
                self.scroll_by(i64::from(vertical.0) / 120);
            }
            Event::Key {
                usage,
                state: KeyState::Pressed,
                ..
            }
            | Event::KeyRepeat { usage, .. } => match usage.0 {
                0x51 => self.scroll_by(1),
                0x52 => self.scroll_by(-1),
                0x4E => self.scroll_by(render::VISIBLE_ROWS as i64),
                0x4B => self.scroll_by(-(render::VISIBLE_ROWS as i64)),
                _ => {}
            },
            Event::InputReset => self.pointer = None,
            Event::Error { .. } => self.stats.protocol_errors += 1,
            _ => {}
        }
        self.present(host)
    }

    /// The first table row the window shows.
    pub const fn scroll(&self) -> usize {
        self.scroll
    }

    fn max_scroll(&self) -> usize {
        self.table.len().saturating_sub(render::VISIBLE_ROWS)
    }

    /// Moves the window `rows` rows down the table (up when negative), within the table.
    fn scroll_by(&mut self, rows: i64) {
        if self.access.is_some() || rows == 0 {
            return;
        }
        let target = (self.scroll as i64 + rows).clamp(0, self.max_scroll() as i64) as usize;
        if target != self.scroll {
            self.scroll = target;
            self.dirty = true;
        }
    }

    /// A left click where the pointer is: in the table, a heading sorts and a row opens its
    /// Access view; in the Access view, the back button returns to the table.
    fn click(&mut self) {
        let Some(point) = self.pointer else {
            return;
        };
        if self.access.is_some() {
            if render::back_at(point) {
                self.close_access();
            }
            return;
        }
        if let Some(column) = render::heading_at(point) {
            self.table.click_heading(column);
            self.stats.sorts += 1;
            self.notes.sorted = true;
            self.dirty = true;
        } else if let Some(process) =
            render::row_at(point).and_then(|index| self.table.row(index + self.scroll))
        {
            let subject = Subject {
                pid: process.pid,
                name: process.name,
                app: u64::from(process.service_id),
            };
            self.open_access(subject);
        }
    }

    /// Commits the table into a free buffer when it changed; waits for a release when none is
    /// free.
    pub fn present(&mut self, host: &mut dyn Host) -> Outcome {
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
        damage.add(whole());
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
            request_frame: true,
            color_space: ColorSpace::Srgb,
            ack: None,
        }];
        if let Outcome::Exit(reason) = self.send_all(host, &requests) {
            return Outcome::Exit(reason);
        }
        self.slots[slot.index()].busy = true;
        self.dirty = false;
        self.awaiting_frame = true;
        self.stats.commits += 1;
        Outcome::Continue
    }

    /// Paints the table into `slot`; `false` without a usable mapping.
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
        self.scroll = self.scroll.min(self.max_scroll());
        render::paint_from(&mut canvas, &self.table, self.access.as_ref(), self.scroll);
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
