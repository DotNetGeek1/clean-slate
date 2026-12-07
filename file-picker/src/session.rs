//! Sans-IO protocol client of the file picker (#458): the compositor connection, its one window,
//! and the storage calls behind [`Files`].
//!
//! ```text
//! start             -> Hello(FILE_PICKER | TEXT_INPUT)
//! Welcome           -> RegisterBuffer(slot 0) ; BufferRegistered -> RegisterBuffer(slot 1)
//! BufferRegistered  -> Ready: no window, waiting for a pick
//! PickerBegin(mode) -> list home; first pick: CreateSurface ... Configure -> paint, Show;
//!                      later picks: paint, Show
//! keys, text, clicks in the window -> the state machine; a pick asks the kernel through Files
//! the end           -> Hide, PickerDone(outcome) (nothing when the app left: PickerCancel)
//! ```
//!
//! The window is only ever shown while a pick is open. The picker answers `PickerBegin` only;
//! it has no way to act for an app that did not ask through the compositor.
//!
//! #572: `PickerBegin` names the pick session; the picker's `PickerDone` quotes it, and a
//! `PickerCancel` closes the window only for the pick it names. While the picker waits on init
//! for "Open in Documents" (#459), a `PickerCancel` and the next `PickerBegin` are held with
//! the other events and handled after the answer, so the handed-over pick's `PickerDone`
//! quotes its own session, which the compositor no longer takes if that session ended, and
//! the next pick opens afterwards with its own.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use clean_slate_graphics::geometry::{Rect, Scale120};
use clean_slate_graphics::ids::{ClientBufferId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{KeyState, PointerButton};
use clean_slate_graphics::pixel::{BufferLayout, ColorSpace, PixelFormat};
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome};
use clean_slate_graphics::protocol::request::{DAMAGE_RECTS_PER_FRAME, REGION_RECTS_PER_FRAME};
use clean_slate_graphics::protocol::{
    Event, Features, ProtocolError, ProtocolVersion, Request, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use clean_slate_graphics::role::SurfaceRole;
use clean_slate_graphics::window::WindowTitle;
use clean_slate_graphics::{BufferRect, Fixed24_8, Point};
use clean_slate_native_abi::launcher::StartResult;
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_raster::Canvas;
use clean_slate_ui::picker::{self, PickerRow, PICKER_ROWS, PICKER_SIZE};
use clean_slate_ui::{QualityTier, Style, CLEAN_SLATE_DARK};

use crate::state::{Command, Picker};

/// Buffers the picker registers.
pub const BUFFER_COUNT: usize = 2;

/// How long the picker's window must have had keyboard focus before the person's input counts
/// (#458 M-1): 500 ms. Keys, text and clicks timestamped earlier are ignored, so an app that has
/// the person pressing Enter or double-clicking when it asks for a picker cannot turn that
/// input into a pick. Escape, Cancel and the close control work at once (they give nothing).
pub const ARM_DELAY_NS: u64 = 500_000_000;

/// Most compositor events the picker keeps while it waits on init (#459): the compositor's own
/// queue size for a client.
pub const HELD_EVENTS_MAX: usize = 64;

/// Compositor events read while the session waited on another service (#459), for the event
/// loop afterwards, in order.
///
/// Input is dropped: keys, key repeats, text, preedit, pointer buttons and the wheel arrived
/// while the window said "Opening the file in Documents...", so none of it may act on whatever
/// the window shows next (after a refusal, the file list: a replayed Enter would pick for the
/// app that asked). Pointer position, focus and every other event are kept, collapsed to the
/// state they leave: a run of pointer events keeps its last motion, and its last enter before
/// it, or only its last leave; a run of focus changes keeps its last.
///
/// At most [`HELD_EVENTS_MAX`] are kept: once full, the caller stops reading
/// ([`Self::is_full`]) and the compositor's own queue holds the rest, and the compositor
/// disconnects the picker only once that queue is full too. With input dropped and pointer and
/// focus runs collapsed, an entry is added only when the kind of event changes between a
/// pointer run, a focus change and anything else (a frame, a configure): filling 64 takes
/// some 32 focus changes, each needing a click elsewhere, within the wait of at most 5 s. No
/// person does that while waiting for a window; if it happens, the disconnect is the
/// compositor's rule for any client that stops reading.
#[derive(Default)]
pub struct HeldEvents(VecDeque<Event>);

impl HeldEvents {
    pub const fn new() -> Self {
        Self(VecDeque::new())
    }

    /// No room for another event: stop reading the compositor.
    pub fn is_full(&self) -> bool {
        self.0.len() >= HELD_EVENTS_MAX
    }

    /// Keeps `event` unless it is input; call only while not [`Self::is_full`].
    pub fn hold(&mut self, event: Event) {
        if is_input(&event) || self.is_full() {
            return;
        }
        match event {
            // Where the pointer is now: an enter or a leave ends the run before it.
            Event::PointerEnter { .. } | Event::PointerLeave { .. } => {
                while self.0.back().is_some_and(is_pointer) {
                    self.0.pop_back();
                }
            }
            Event::PointerMotion { .. } => {
                if matches!(self.0.back(), Some(Event::PointerMotion { .. })) {
                    self.0.pop_back();
                }
            }
            Event::KeyboardFocus { .. } => {
                if matches!(self.0.back(), Some(Event::KeyboardFocus { .. })) {
                    self.0.pop_back();
                }
            }
            _ => {}
        }
        self.0.push_back(event);
    }

    /// The oldest event kept.
    pub fn pop(&mut self) -> Option<Event> {
        self.0.pop_front()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The pointer entering, moving over or leaving the window.
fn is_pointer(event: &Event) -> bool {
    matches!(
        event,
        Event::PointerEnter { .. } | Event::PointerMotion { .. } | Event::PointerLeave { .. }
    )
}

/// A key, text, a pointer button or the wheel: what a person does to act, as opposed to where
/// the pointer is or what has focus.
fn is_input(event: &Event) -> bool {
    matches!(
        event,
        Event::Key { .. }
            | Event::KeyRepeat { .. }
            | Event::Text { .. }
            | Event::Preedit { .. }
            | Event::PointerButton { .. }
            | Event::PointerAxis { .. }
    )
}

/// Host failure: the runtime's error.
pub use clean_slate_runtime::Error as HostError;

/// The compositor side: one port connection and two read-write buffer mappings.
pub trait Host {
    /// Sends `request`; `transfer` names the buffer slot whose capability travels with it.
    fn send(&mut self, request: &Request, transfer: Option<usize>) -> Result<(), HostError>;
    /// The read-write mapping of buffer `slot`.
    fn pixels(&mut self, slot: usize) -> Option<&mut [u8]>;
    /// Reads what the compositor has sent so far and keeps it for the event loop (#459), so
    /// a wait on another service does not leave the compositor's queue for this client to
    /// fill: it disconnects a client whose queue (64 events) stays full.
    fn hold_events(&mut self) {}
}

/// The storage side: listings and the kernel's pick, through the picker's own capability.
pub trait Files {
    /// Lists folder `folder` into `out`.
    fn list(&mut self, folder: u64, out: &mut Vec<FolderRecord>) -> Result<(), HostError>;
    /// Hands the file `name` in `folder` to the app that asked (`OBJECT_SUBOP_PICK`) for the
    /// pick `serial` (#615: the session serial the kernel was begun with, which the picker's
    /// `PickerBegin` quoted): the handle minted in the app's table and the file's record.
    fn grant(
        &mut self,
        folder: u64,
        name: &[u8],
        mode: PickMode,
        serial: Serial,
    ) -> Result<(u64, FolderRecord), HostError>;
    /// #459: hands the file `name` in `folder` to Documents, read only: stages it with the
    /// kernel through the picker's own capability, then asks init to start Documents with it
    /// (`START_WITH`). Init's answer. `hold` is called while it waits for init, often enough
    /// that the compositor's queue for the picker never fills ([`Host::hold_events`]).
    fn open_with(
        &mut self,
        folder: u64,
        name: &[u8],
        hold: &mut dyn FnMut(),
    ) -> Result<StartResult, HostError>;
}

/// Why the session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    /// The compositor refused a setup request.
    SetupFailed(ProtocolError),
    /// The connection is gone.
    HostFailed(HostError),
    /// A buffer mapping was missing.
    NoPixels,
    /// Init asked the service to stop.
    Stopped,
}

/// Result of handling one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Keep waiting for events.
    Continue,
    /// Leave the event loop.
    Exit(ExitReason),
}

/// What the last event did, for the binary's console lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// Nothing to report.
    Quiet,
    /// The picker is ready for picks.
    Ready,
    /// A pick began.
    Began(PickMode),
    /// A pick ended with this outcome (sent to the compositor).
    Ended(PickOutcome),
    /// The app left; the pick was dropped.
    Dropped,
    /// #459: the person chose "Open in Documents"; init answered this.
    OpenedWith(StartResult),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    New,
    Hello,
    Registering(usize),
    Ready,
    CreatingSurface,
    AwaitingConfigure,
    Done,
}

/// The picker's protocol client.
pub struct Session {
    picker: Picker,
    style: Style<'static>,
    phase: Phase,
    buffers: [Option<ClientBufferId>; BUFFER_COUNT],
    busy: [bool; BUFFER_COUNT],
    surface: Option<SurfaceId>,
    window: Option<WindowId>,
    shown: bool,
    /// A repaint waits for a free buffer.
    dirty: bool,
    pointer: Point,
    /// When the window last gained keyboard focus (`now_ns` of that event); `None` while it
    /// does not have focus.
    focused_at_ns: Option<u64>,
    records: Vec<FolderRecord>,
    note: Note,
    /// The serial of the pick session open now (#572): from its `PickerBegin` until its
    /// `PickerDone` is sent or its `PickerCancel` comes.
    pick: Option<Serial>,
}

/// The pixel layout of both buffers.
pub fn buffer_layout() -> Option<BufferLayout> {
    BufferLayout::packed(PICKER_SIZE.width, PICKER_SIZE.height, PixelFormat::Xrgb8888).ok()
}

fn point(x: Fixed24_8, y: Fixed24_8) -> Point {
    Point {
        x: x.0 >> 8,
        y: y.0 >> 8,
    }
}

impl Session {
    /// A picker whose top folder is `root`, painting at `tier`.
    pub const fn new(root: u64, tier: QualityTier) -> Self {
        Self {
            picker: Picker::new(root),
            style: Style::new(&CLEAN_SLATE_DARK, tier),
            phase: Phase::New,
            buffers: [None; BUFFER_COUNT],
            busy: [false; BUFFER_COUNT],
            surface: None,
            window: None,
            shown: false,
            dirty: false,
            pointer: Point { x: 0, y: 0 },
            focused_at_ns: None,
            records: Vec::new(),
            note: Note::Quiet,
            pick: None,
        }
    }

    /// The state machine.
    pub fn picker(&self) -> &Picker {
        &self.picker
    }

    /// Whether the window is shown.
    pub fn is_shown(&self) -> bool {
        self.shown
    }

    /// What the last event did.
    pub fn take_note(&mut self) -> Note {
        core::mem::replace(&mut self.note, Note::Quiet)
    }

    /// Sends `Hello`.
    pub fn start(&mut self, host: &mut dyn Host) -> Outcome {
        self.phase = Phase::Hello;
        let hello = Request::Hello {
            version: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
            },
            features: Features(Features::FILE_PICKER | Features::TEXT_INPUT),
        };
        self.send(host, &hello, None)
    }

    /// Handles one compositor event.
    /// `now_ns` is the monotonic clock when the event is handled; it dates a focus change.
    pub fn handle(
        &mut self,
        event: &Event,
        host: &mut dyn Host,
        files: &mut dyn Files,
        now_ns: u64,
    ) -> Outcome {
        match self.phase {
            Phase::New | Phase::Done => Outcome::Continue,
            Phase::Hello | Phase::Registering(_) => self.setup(event, host),
            Phase::Ready | Phase::CreatingSurface | Phase::AwaitingConfigure => {
                self.running(event, host, files, now_ns)
            }
        }
    }

    fn setup(&mut self, event: &Event, host: &mut dyn Host) -> Outcome {
        match (*event, self.phase) {
            (Event::Error { code, .. }, _) => {
                self.phase = Phase::Done;
                Outcome::Exit(ExitReason::SetupFailed(code))
            }
            (Event::Welcome { features, .. }, Phase::Hello) => {
                if !features.contains(Features(Features::FILE_PICKER)) {
                    self.phase = Phase::Done;
                    return Outcome::Exit(ExitReason::SetupFailed(
                        ProtocolError::UnsupportedFeature,
                    ));
                }
                self.register(host, 0)
            }
            (Event::BufferRegistered { buffer }, Phase::Registering(slot)) => {
                self.buffers[slot] = Some(buffer);
                if slot + 1 < BUFFER_COUNT {
                    self.register(host, slot + 1)
                } else {
                    self.phase = Phase::Ready;
                    self.note = Note::Ready;
                    Outcome::Continue
                }
            }
            _ => Outcome::Continue,
        }
    }

    fn register(&mut self, host: &mut dyn Host, slot: usize) -> Outcome {
        let Some(layout) = buffer_layout() else {
            return Outcome::Exit(ExitReason::NoPixels);
        };
        self.phase = Phase::Registering(slot);
        self.send(host, &Request::RegisterBuffer { layout }, Some(slot))
    }

    fn running(
        &mut self,
        event: &Event,
        host: &mut dyn Host,
        files: &mut dyn Files,
        now_ns: u64,
    ) -> Outcome {
        let command = match *event {
            Event::PickerBegin { serial, mode } => {
                self.note = Note::Began(mode);
                self.pick = Some(serial);
                self.picker.begin(mode)
            }
            // A cancel for a pick already answered, or for no pick, closes nothing.
            Event::PickerCancel { serial } if self.pick == Some(serial) => {
                self.pick = None;
                self.picker.cancelled()
            }
            Event::PickerCancel { .. } => Command::None,
            Event::SurfaceCreated { surface } if self.phase == Phase::CreatingSurface => {
                self.surface = Some(surface);
                self.phase = Phase::AwaitingConfigure;
                return self.create_window(host, surface);
            }
            Event::WindowCreated { window } => {
                self.window = Some(window);
                Command::None
            }
            Event::Configure { window, serial, .. } if Some(window) == self.window => {
                if self.phase == Phase::AwaitingConfigure {
                    self.phase = Phase::Ready;
                    return self.first_show(host, serial);
                }
                if let Outcome::Exit(reason) =
                    self.send(host, &Request::AckConfigure { window, serial }, None)
                {
                    return Outcome::Exit(reason);
                }
                Command::None
            }
            Event::BufferReleased { buffer } => {
                if let Some(slot) = self.buffers.iter().position(|b| *b == Some(buffer)) {
                    self.busy[slot] = false;
                }
                Command::None
            }
            Event::CloseRequested { window } if Some(window) == self.window => {
                self.picker.key(clean_slate_graphics::input::KEY_ESCAPE)
            }
            Event::KeyboardFocus { surface } => {
                // Input counts only from [`ARM_DELAY_NS`] after the window gained focus.
                self.focused_at_ns =
                    (surface.is_some() && surface == self.surface).then_some(now_ns);
                self.picker.disarm();
                Command::None
            }
            // Only a press acts, so a key or button pressed before focus moved here (its
            // release, its repeats) does nothing; a repeat never acts at all.
            Event::Key {
                usage,
                state: KeyState::Pressed,
                time_ns,
                ..
            } if self.shown => {
                self.arm_for(time_ns);
                self.picker.key(usage)
            }
            Event::Text { text, time_ns, .. } if self.shown => {
                self.arm_for(time_ns);
                self.picker.text(text.as_str());
                Command::None
            }
            Event::PointerEnter { x, y, .. } | Event::PointerMotion { x, y, .. } => {
                self.pointer = point(x, y);
                Command::None
            }
            Event::PointerButton {
                button: PointerButton::Left,
                state: KeyState::Pressed,
                time_ns,
                ..
            } if self.shown => {
                self.arm_for(time_ns);
                let layout = picker::layout(self.style, PICKER_SIZE, self.kind());
                let rows = self.shown_rows();
                match picker::hit(&layout, self.kind(), rows, self.pointer) {
                    Some(target) => self.picker.click(target),
                    None => Command::None,
                }
            }
            _ => return Outcome::Continue,
        };
        let outcome = self.run(command, host, files);
        if outcome != Outcome::Continue || !self.picker.is_open() {
            return outcome;
        }
        self.dirty = true;
        self.present(host)
    }

    /// Arms the picker for input made at `time_ns` (the compositor's input timestamp, the
    /// kernel's monotonic clock) when the window has focus and has had it for
    /// [`ARM_DELAY_NS`].
    fn arm_for(&mut self, time_ns: u64) {
        let Some(focused_at) = self.focused_at_ns else {
            return;
        };
        if !self.picker.is_armed() && time_ns >= focused_at.saturating_add(ARM_DELAY_NS) {
            self.picker.arm();
        }
    }

    fn kind(&self) -> picker::PickerKind {
        match self.picker.mode() {
            PickMode::Open => picker::PickerKind::Open,
            PickMode::Save => picker::PickerKind::Save,
        }
    }

    fn shown_rows(&self) -> usize {
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        self.picker.view(&mut rows, &mut location).rows.len()
    }

    /// Carries out the state machine's command; storage answers feed straight back in.
    fn run(&mut self, mut command: Command, host: &mut dyn Host, files: &mut dyn Files) -> Outcome {
        loop {
            command = match command {
                Command::None => return Outcome::Continue,
                Command::List(folder) => {
                    self.records.clear();
                    let next = match files.list(folder, &mut self.records) {
                        Ok(()) => {
                            self.picker.listed(&self.records);
                            Command::None
                        }
                        Err(_) => self.picker.list_failed(),
                    };
                    if let Outcome::Exit(reason) = self.show(host) {
                        return Outcome::Exit(reason);
                    }
                    next
                }
                Command::Pick { folder, mode } => {
                    let mut name = [0u8; 32];
                    let picked = self.picker.pick_name();
                    let len = picked.len().min(name.len());
                    name[..len].copy_from_slice(&picked[..len]);
                    // The pick this answers is the one open now: its `PickerBegin`'s serial. A
                    // pick is only made while one is open; without one the kernel refuses serial 0
                    // (no session holds it), so the grant is refused, not made.
                    let serial = self.pick.unwrap_or(Serial(0));
                    match files.grant(folder, &name[..len], mode, serial) {
                        Ok((handle, record)) => self.picker.granted(handle, &record),
                        Err(HostError::Failed(status)) => {
                            self.picker.refused(status);
                            Command::None
                        }
                        Err(HostError::WouldBlock) => {
                            self.picker
                                .refused(clean_slate_native_abi::status::STATUS_EAGAIN);
                            Command::None
                        }
                        Err(error) => {
                            self.picker
                                .refused(clean_slate_native_abi::status::STATUS_EIO);
                            if error == HostError::Gone {
                                return Outcome::Exit(ExitReason::HostFailed(error));
                            }
                            Command::None
                        }
                    }
                }
                Command::Finish(outcome) => {
                    self.note = Note::Ended(outcome);
                    if let Outcome::Exit(reason) = self.hide(host) {
                        return Outcome::Exit(reason);
                    }
                    // Only an open pick finishes, and every pick opens with `PickerBegin`.
                    let Some(serial) = self.pick.take() else {
                        return Outcome::Continue;
                    };
                    return self.send(host, &Request::PickerDone { serial, outcome }, None);
                }
                Command::Close => {
                    self.note = Note::Dropped;
                    return self.hide(host);
                }
                Command::OpenWith { folder } => {
                    let mut name = [0u8; 32];
                    let chosen = self.picker.pick_name();
                    let len = chosen.len().min(name.len());
                    name[..len].copy_from_slice(&chosen[..len]);
                    let answer = files.open_with(folder, &name[..len], &mut || host.hold_events());
                    // Whatever arrived up to init's answer arrived while the window said it
                    // was opening the file: read it now, so its input is dropped too.
                    host.hold_events();
                    match answer {
                        Ok(StartResult::Started) => {
                            // The app that asked is told the pick was cancelled.
                            let finish = self.picker.handed();
                            let outcome = self.run(finish, host, files);
                            self.note = Note::OpenedWith(StartResult::Started);
                            return outcome;
                        }
                        Ok(result) => {
                            self.note = Note::OpenedWith(result);
                            self.picker.hand_refused(match result {
                                StartResult::AlreadyRunning => {
                                    "Documents is already open. Close it, then try again."
                                }
                                StartResult::Busy => "Documents is busy. Try again.",
                                _ => "Documents could not be started with that file.",
                            });
                            Command::None
                        }
                        // #665: the hand-over's request found no slot in the kernel's queue.
                        Err(HostError::WouldBlock) => {
                            self.picker.hand_refused("Storage is busy. Try again.");
                            Command::None
                        }
                        Err(error) => {
                            self.picker
                                .hand_refused("Documents could not be started with that file.");
                            if error == HostError::Gone {
                                return Outcome::Exit(ExitReason::HostFailed(error));
                            }
                            Command::None
                        }
                    }
                }
            };
        }
    }

    /// Shows the window for the pick in progress: creates it on the first pick.
    fn show(&mut self, host: &mut dyn Host) -> Outcome {
        if self.shown {
            return Outcome::Continue;
        }
        match self.window {
            None if self.phase == Phase::Ready => {
                self.phase = Phase::CreatingSurface;
                self.send(host, &Request::CreateSurface, None)
            }
            None => Outcome::Continue,
            Some(window) => {
                self.dirty = true;
                if let Outcome::Exit(reason) = self.present(host) {
                    return Outcome::Exit(reason);
                }
                self.shown = true;
                self.send(host, &Request::Show { window }, None)
            }
        }
    }

    fn hide(&mut self, host: &mut dyn Host) -> Outcome {
        if !self.shown {
            return Outcome::Continue;
        }
        self.shown = false;
        self.focused_at_ns = None;
        self.picker.disarm();
        match self.window {
            Some(window) => self.send(host, &Request::Hide { window }, None),
            None => Outcome::Continue,
        }
    }

    fn create_window(&mut self, host: &mut dyn Host, surface: SurfaceId) -> Outcome {
        let mut opaque = [Rect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; REGION_RECTS_PER_FRAME];
        opaque[0] = Rect {
            x: 0,
            y: 0,
            width: PICKER_SIZE.width,
            height: PICKER_SIZE.height,
        };
        for request in [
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
        ] {
            if let Outcome::Exit(reason) = self.send(host, &request, None) {
                return Outcome::Exit(reason);
            }
        }
        Outcome::Continue
    }

    /// The first configure: paint, commit with the ack, title, size, show.
    fn first_show(&mut self, host: &mut dyn Host, serial: Serial) -> Outcome {
        let (Some(surface), Some(window)) = (self.surface, self.window) else {
            return Outcome::Continue;
        };
        let Some(slot) = self.free_slot() else {
            return Outcome::Exit(ExitReason::NoPixels);
        };
        if !self.paint(host, slot) {
            return Outcome::Exit(ExitReason::NoPixels);
        }
        let title = WindowTitle::from_str_truncating("Choose a file");
        let requests = [
            Request::Attach {
                surface,
                buffer: self.buffers[slot],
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
                min: PICKER_SIZE,
                max: PICKER_SIZE,
            },
        ];
        for request in requests {
            if let Outcome::Exit(reason) = self.send(host, &request, None) {
                return Outcome::Exit(reason);
            }
        }
        self.busy[slot] = true;
        self.dirty = false;
        if self.picker.is_open() {
            self.shown = true;
            return self.send(host, &Request::Show { window }, None);
        }
        Outcome::Continue
    }

    fn free_slot(&self) -> Option<usize> {
        (0..BUFFER_COUNT).find(|slot| !self.busy[*slot] && self.buffers[*slot].is_some())
    }

    /// Repaints the whole window into a free buffer and commits it; waits for a release when
    /// both buffers are busy.
    fn present(&mut self, host: &mut dyn Host) -> Outcome {
        let Some(surface) = self.surface.filter(|_| self.dirty && self.window.is_some()) else {
            return Outcome::Continue;
        };
        if self.phase != Phase::Ready {
            return Outcome::Continue;
        }
        let Some(slot) = self.free_slot() else {
            return Outcome::Continue;
        };
        if !self.paint(host, slot) {
            return Outcome::Exit(ExitReason::NoPixels);
        }
        let mut rects = [BufferRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; DAMAGE_RECTS_PER_FRAME];
        rects[0] = BufferRect {
            x: 0,
            y: 0,
            width: PICKER_SIZE.width as u16,
            height: PICKER_SIZE.height as u16,
        };
        let requests = [
            Request::Attach {
                surface,
                buffer: self.buffers[slot],
                buffer_scale: Scale120::ONE,
            },
            Request::Damage {
                surface,
                rects,
                count: 1,
            },
            Request::Commit {
                surface,
                request_frame: false,
                color_space: ColorSpace::Srgb,
                ack: None,
            },
        ];
        for request in requests {
            if let Outcome::Exit(reason) = self.send(host, &request, None) {
                return Outcome::Exit(reason);
            }
        }
        self.busy[slot] = true;
        self.dirty = false;
        Outcome::Continue
    }

    fn paint(&mut self, host: &mut dyn Host, slot: usize) -> bool {
        let Some(layout) = buffer_layout() else {
            return false;
        };
        let Some(bytes) = host.pixels(slot) else {
            return false;
        };
        let Ok(mut canvas) = Canvas::new(bytes, layout) else {
            return false;
        };
        let mut rows = [PickerRow {
            name: "",
            folder: false,
        }; PICKER_ROWS];
        let mut location = [0u8; 96];
        let view = self.picker.view(&mut rows, &mut location);
        let layout = picker::layout(self.style, PICKER_SIZE, view.kind);
        picker::paint(&mut canvas, self.style, &layout, &view);
        true
    }

    fn send(&mut self, host: &mut dyn Host, request: &Request, transfer: Option<usize>) -> Outcome {
        match host.send(request, transfer) {
            Ok(()) => Outcome::Continue,
            Err(error) => {
                self.phase = Phase::Done;
                Outcome::Exit(ExitReason::HostFailed(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::KEY_DOWN;
    use clean_slate_graphics::ids::ObjectId;
    use clean_slate_graphics::input::{KeyUsage, Modifiers, KEY_ENTER, KEY_ESCAPE};
    use clean_slate_graphics::protocol::picker::PickedFile;
    use clean_slate_native_abi::object::FolderEntryKind;
    use clean_slate_native_abi::status::STATUS_EEXIST;

    const HOME: u64 = 0x004D_0000;
    const NOTES: u64 = (1 << 63) + 3;

    #[derive(Default)]
    struct Recorder {
        sent: Vec<Request>,
        pixels: [Vec<u8>; BUFFER_COUNT],
        /// How often the session read the compositor while it waited on something else.
        held: usize,
        /// What the compositor sends while the session waits, and what it kept of it.
        incoming: Vec<Event>,
        queue: HeldEvents,
    }

    impl Host for Recorder {
        fn send(&mut self, request: &Request, _transfer: Option<usize>) -> Result<(), HostError> {
            self.sent.push(*request);
            Ok(())
        }

        fn pixels(&mut self, slot: usize) -> Option<&mut [u8]> {
            let len = buffer_layout()?.byte_len();
            let pixels = self.pixels.get_mut(slot)?;
            pixels.resize(len, 0);
            Some(pixels)
        }

        fn hold_events(&mut self) {
            self.held += 1;
            while !self.queue.is_full() && !self.incoming.is_empty() {
                self.queue.hold(self.incoming.remove(0));
            }
        }
    }

    #[derive(Default)]
    struct Store {
        listed: Vec<u64>,
        grants: Vec<(u64, Vec<u8>, PickMode, Serial)>,
        refuse: Option<u64>,
        /// #459: the hand-overs asked for, and init's next answer (started when `None`).
        opened: Vec<(u64, Vec<u8>)>,
        open_answer: Option<StartResult>,
    }

    impl Files for Store {
        fn list(&mut self, folder: u64, out: &mut Vec<FolderRecord>) -> Result<(), HostError> {
            self.listed.push(folder);
            out.push(FolderRecord::new(
                NOTES,
                1,
                5,
                FolderEntryKind::File,
                b"notes.txt",
            ));
            Ok(())
        }

        fn grant(
            &mut self,
            folder: u64,
            name: &[u8],
            mode: PickMode,
            serial: Serial,
        ) -> Result<(u64, FolderRecord), HostError> {
            self.grants.push((folder, name.to_vec(), mode, serial));
            if let Some(status) = self.refuse.take() {
                return Err(HostError::Failed(status));
            }
            Ok((
                0x0004_0011,
                FolderRecord::new(NOTES, 1, 5, FolderEntryKind::File, name),
            ))
        }

        fn open_with(
            &mut self,
            folder: u64,
            name: &[u8],
            hold: &mut dyn FnMut(),
        ) -> Result<StartResult, HostError> {
            // Init takes its time: the session keeps reading the compositor meanwhile.
            hold();
            self.opened.push((folder, name.to_vec()));
            Ok(self.open_answer.take().unwrap_or(StartResult::Started))
        }
    }

    fn id(raw: u32) -> ObjectId {
        ObjectId::decode(raw).unwrap()
    }

    const SURFACE: u32 = 0x0001_0003;
    const WINDOW: u32 = 0x0001_0004;
    /// When the window gains focus in these tests.
    const FOCUS_AT: u64 = 10_000_000_000;

    struct Rig {
        session: Session,
        host: Recorder,
        store: Store,
    }

    impl Rig {
        fn send(&mut self, event: Event, now_ns: u64) {
            self.session
                .handle(&event, &mut self.host, &mut self.store, now_ns);
        }

        fn key(&mut self, usage: KeyUsage, state: KeyState, time_ns: u64) {
            self.send(
                Event::Key {
                    serial: Serial(2),
                    time_ns,
                    usage,
                    state,
                    modifiers: Modifiers::from_bits(0).unwrap(),
                },
                time_ns,
            );
        }

        fn repeat(&mut self, usage: KeyUsage, time_ns: u64) {
            self.send(
                Event::KeyRepeat {
                    serial: Serial(3),
                    time_ns,
                    usage,
                    modifiers: Modifiers::from_bits(0).unwrap(),
                },
                time_ns,
            );
        }

        fn click_at(&mut self, at: clean_slate_graphics::Rect, time_ns: u64) {
            let x = Fixed24_8((at.x + 2) << 8);
            let y = Fixed24_8((at.y + 2) << 8);
            self.send(Event::PointerMotion { time_ns, x, y }, time_ns);
            for state in [KeyState::Pressed, KeyState::Released] {
                self.send(
                    Event::PointerButton {
                        serial: Serial(4),
                        time_ns,
                        button: PointerButton::Left,
                        state,
                    },
                    time_ns,
                );
            }
        }

        fn picks(&self) -> usize {
            self.store.grants.len()
        }
    }

    /// A session through setup, its buffers registered.
    fn ready() -> Rig {
        let mut rig = Rig {
            session: Session::new(HOME, QualityTier::Q0),
            host: Recorder::default(),
            store: Store::default(),
        };
        rig.session.start(&mut rig.host);
        let welcome = Event::Welcome {
            version: clean_slate_graphics::protocol::SERVER_VERSION,
            features: Features(Features::FILE_PICKER | Features::TEXT_INPUT),
            output: clean_slate_graphics::mode::OutputInfo {
                id: clean_slate_graphics::ids::OutputId::decode(1 << 8).unwrap(),
                mode: clean_slate_graphics::mode::REFERENCE_MODE,
                logical_size: clean_slate_graphics::Size {
                    width: 1280,
                    height: 800,
                },
            },
        };
        rig.send(welcome, 0);
        for raw in [0x0001_0001, 0x0001_0002] {
            rig.send(
                Event::BufferRegistered {
                    buffer: ClientBufferId(id(raw)),
                },
                0,
            );
        }
        assert_eq!(rig.session.take_note(), Note::Ready);
        rig
    }

    /// A pick in `mode` with its window shown and focused at [`FOCUS_AT`].
    fn shown(mode: PickMode) -> Rig {
        let mut rig = ready();
        assert!(!rig.session.is_shown(), "no window before a pick");
        rig.send(Event::PickerBegin { serial: PICK, mode }, FOCUS_AT);
        assert_eq!(rig.store.listed, [HOME]);
        assert!(rig.host.sent.contains(&Request::CreateSurface));
        let surface = SurfaceId(id(SURFACE));
        rig.send(Event::SurfaceCreated { surface }, FOCUS_AT);
        let window = WindowId(id(WINDOW));
        rig.send(Event::WindowCreated { window }, FOCUS_AT);
        rig.send(
            Event::Configure {
                window,
                serial: Serial(1),
                size: clean_slate_graphics::Size {
                    width: 0,
                    height: 0,
                },
                scale: Scale120::ONE,
                decoration: clean_slate_graphics::window::DecorationMode::Server,
                states: clean_slate_graphics::window::WindowStates::EMPTY,
                bounds: clean_slate_graphics::Size {
                    width: 1024,
                    height: 768,
                },
            },
            FOCUS_AT,
        );
        assert!(rig.session.is_shown());
        assert!(rig.host.sent.contains(&Request::Show { window }));
        rig.send(
            Event::KeyboardFocus {
                surface: Some(surface),
            },
            FOCUS_AT,
        );
        rig
    }

    const ARMED: u64 = FOCUS_AT + ARM_DELAY_NS;
    /// The pick session [`shown`] opens (#572).
    const PICK: Serial = Serial(7);

    /// The `PickerDone` requests sent, with the session each quotes.
    fn answers(rig: &Rig) -> Vec<(Serial, PickOutcome)> {
        rig.host
            .sent
            .iter()
            .filter_map(|r| match r {
                Request::PickerDone { serial, outcome } => Some((*serial, *outcome)),
                _ => None,
            })
            .collect()
    }

    /// Hands the session what the compositor sent while it waited, as the binary does.
    fn replay_held(rig: &mut Rig, now_ns: u64) {
        while let Some(event) = rig.host.queue.pop() {
            rig.send(event, now_ns);
        }
    }

    /// #459: "Open in Documents" on the selected file hands it to Documents, not to the app
    /// that asked, which is told the pick was cancelled; the window closes.
    #[test]
    fn open_with_hands_the_selected_file_to_documents_and_cancels_the_pick() {
        let mut rig = shown(PickMode::Open);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        // Nothing selected: the button does nothing.
        rig.click_at(layout.open_with, ARMED);
        assert!(rig.store.opened.is_empty());
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED + 1);
        rig.click_at(layout.open_with, ARMED + 2);
        assert_eq!(rig.store.opened, [(HOME, b"notes.txt".to_vec())]);
        // L5: while init answered, the compositor was still read, and once more after.
        assert_eq!(rig.host.held, 2);
        assert_eq!(rig.picks(), 0, "the app that asked is handed nothing");
        assert_eq!(answers(&rig), [(PICK, PickOutcome::Cancelled)]);
        assert!(!rig.session.is_shown());
        assert_eq!(
            rig.session.take_note(),
            Note::OpenedWith(StartResult::Started)
        );
    }

    /// #459: Documents already running (or another refusal) keeps the window up with the
    /// reason, and the person may choose again; input before the window is armed does nothing.
    #[test]
    fn open_with_refused_keeps_the_pick_open_and_unarmed_input_does_nothing() {
        let mut rig = shown(PickMode::Open);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        // Before the arming delay, the selection and the button are ignored.
        rig.key(KEY_DOWN, KeyState::Pressed, FOCUS_AT + 1);
        rig.click_at(layout.open_with, FOCUS_AT + 2);
        assert!(rig.store.opened.is_empty());
        rig.store.open_answer = Some(StartResult::AlreadyRunning);
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.click_at(layout.open_with, ARMED + 1);
        assert_eq!(rig.store.opened.len(), 1);
        assert!(rig.session.is_shown());
        assert!(!rig
            .host
            .sent
            .iter()
            .any(|r| matches!(r, Request::PickerDone { .. })));
        assert_eq!(
            rig.session.take_note(),
            Note::OpenedWith(StartResult::AlreadyRunning)
        );
        // Choosing again still works: Enter picks the file for the app that asked.
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED + 2);
        assert_eq!(rig.picks(), 1);
    }

    /// N3b: Enter and a click while the window says it is opening the file in Documents are
    /// dropped, so after `AlreadyRunning` nothing is picked for the app that asked and the
    /// window stays open; pointer and focus events are replayed, and focus regained then arms
    /// input only 500 ms later.
    #[test]
    fn input_while_handing_over_is_dropped_and_arming_still_holds() {
        let mut rig = shown(PickMode::Open);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.store.open_answer = Some(StartResult::AlreadyRunning);
        let mods = Modifiers::from_bits(0).unwrap();
        let (x, y) = (Fixed24_8(4 << 8), Fixed24_8(4 << 8));
        let surface = SurfaceId(id(SURFACE));
        rig.host.incoming = vec![
            Event::Key {
                serial: Serial(9),
                time_ns: ARMED + 2,
                usage: KEY_ENTER,
                state: KeyState::Pressed,
                modifiers: mods,
            },
            Event::PointerMotion {
                time_ns: ARMED + 2,
                x,
                y,
            },
            Event::PointerButton {
                serial: Serial(10),
                time_ns: ARMED + 2,
                button: PointerButton::Left,
                state: KeyState::Pressed,
            },
            Event::PointerMotion {
                time_ns: ARMED + 3,
                x,
                y,
            },
            Event::PointerButton {
                serial: Serial(10),
                time_ns: ARMED + 3,
                button: PointerButton::Left,
                state: KeyState::Released,
            },
            Event::KeyboardFocus { surface: None },
            Event::KeyboardFocus {
                surface: Some(surface),
            },
        ];
        rig.click_at(layout.open_with, ARMED + 1);
        assert_eq!(
            rig.session.take_note(),
            Note::OpenedWith(StartResult::AlreadyRunning)
        );
        // Kept: one motion (the button between two motions was dropped, so they ran together)
        // and the last focus change.
        assert_eq!(rig.host.queue.len(), 2);
        let replay_at = ARMED + 4;
        while let Some(event) = rig.host.queue.pop() {
            assert!(!is_input(&event), "{event:?}");
            rig.send(event, replay_at);
        }
        assert_eq!(rig.picks(), 0, "nothing picked for the app that asked");
        assert!(rig.session.is_shown());
        assert!(!rig
            .host
            .sent
            .iter()
            .any(|r| matches!(r, Request::PickerDone { .. })));
        // Focus came back at the replay: Enter counts only 500 ms after it.
        rig.key(KEY_ENTER, KeyState::Pressed, replay_at + 1);
        assert_eq!(rig.picks(), 0);
        rig.key(KEY_ENTER, KeyState::Pressed, replay_at + ARM_DELAY_NS);
        assert_eq!(rig.picks(), 1);
    }

    /// N3a: the held events stop at [`HELD_EVENTS_MAX`]; input never counts toward it.
    #[test]
    fn the_held_events_are_capped_and_input_takes_no_room() {
        let mut held = HeldEvents::new();
        let surface = SurfaceId(id(SURFACE));
        let mods = Modifiers::from_bits(0).unwrap();
        for n in 0..1000u64 {
            held.hold(Event::Key {
                serial: Serial(1),
                time_ns: n,
                usage: KEY_ENTER,
                state: KeyState::Pressed,
                modifiers: mods,
            });
            held.hold(Event::PointerMotion {
                time_ns: n,
                x: Fixed24_8(0),
                y: Fixed24_8(0),
            });
        }
        assert_eq!(
            held.len(),
            1,
            "a run of motion keeps its last; keys are dropped"
        );
        // The pointer crossing the window's edge again and again: one entry, where it ended.
        let (x, y) = (Fixed24_8(0), Fixed24_8(0));
        for n in 0..1000u64 {
            held.hold(Event::PointerEnter {
                serial: Serial(2),
                surface,
                x,
                y,
            });
            held.hold(Event::PointerMotion { time_ns: n, x, y });
            held.hold(Event::PointerLeave {
                serial: Serial(2),
                surface,
            });
        }
        assert_eq!(held.len(), 1);
        assert!(matches!(held.pop(), Some(Event::PointerLeave { .. })));
        // Focus moving away and back between pointer moves adds entries: the cap holds.
        let mut n = 0u64;
        while !held.is_full() {
            held.hold(Event::KeyboardFocus { surface: None });
            held.hold(Event::PointerMotion { time_ns: n, x, y });
            n += 1;
        }
        assert_eq!(held.len(), HELD_EVENTS_MAX);
        held.hold(Event::KeyboardFocus { surface: None });
        assert_eq!(held.len(), HELD_EVENTS_MAX, "full: nothing more is kept");
        assert!(matches!(held.pop(), Some(Event::KeyboardFocus { .. })));
    }

    /// #459: saving has no open-with button.
    #[test]
    fn a_save_pick_has_no_open_with() {
        let mut rig = shown(PickMode::Save);
        let open = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.click_at(open.open_with, ARMED + 1);
        assert!(rig.store.opened.is_empty());
    }

    #[test]
    fn a_pick_shows_the_window_and_answers_with_the_file() {
        let mut rig = shown(PickMode::Open);
        // Once armed: Down selects the one file, Enter picks it.
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED + 1);
        assert_eq!(
            rig.store.grants,
            [(HOME, b"notes.txt".to_vec(), PickMode::Open, PICK)]
        );
        let done =
            PickOutcome::Picked(PickedFile::new(0x0004_0011, NOTES, false, b"notes.txt").unwrap());
        assert_eq!(
            rig.host.sent.last(),
            Some(&Request::PickerDone {
                serial: PICK,
                outcome: done
            })
        );
        assert!(rig.host.sent.contains(&Request::Hide {
            window: WindowId(id(WINDOW))
        }));
        assert!(!rig.session.is_shown());
        assert_eq!(rig.session.take_note(), Note::Ended(done));
    }

    /// #458 M-1: the app has the person press Down and Enter, or double-click, just as it asks
    /// for a picker. Input dated before the window has had focus for `ARM_DELAY_NS` does
    /// nothing, nor do repeats, and a key held from before the focus change does nothing.
    #[test]
    fn input_aimed_at_the_app_cannot_pick() {
        let mut rig = shown(PickMode::Open);
        let early = FOCUS_AT + ARM_DELAY_NS - 1;
        rig.key(KEY_DOWN, KeyState::Pressed, FOCUS_AT);
        rig.key(KEY_ENTER, KeyState::Pressed, FOCUS_AT + 1);
        rig.key(KEY_DOWN, KeyState::Pressed, early);
        rig.key(KEY_ENTER, KeyState::Pressed, early);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        rig.click_at(layout.rows[0], early);
        rig.click_at(layout.rows[0], early);
        rig.click_at(layout.confirm, early);
        assert_eq!(rig.picks(), 0, "nothing picked before the delay");
        assert!(!rig.session.picker().is_armed());
        // After the delay: a key pressed before focus moved only repeats and releases here.
        rig.repeat(KEY_ENTER, ARMED + 5);
        rig.repeat(KEY_DOWN, ARMED + 6);
        rig.key(KEY_ENTER, KeyState::Released, ARMED + 7);
        assert_eq!(rig.picks(), 0, "repeats and releases never act");
        // The list starts with nothing selected: a fresh Enter or confirm picks nothing.
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED + 8);
        rig.click_at(layout.confirm, ARMED + 9);
        assert_eq!(rig.picks(), 0, "no selection made while armed, no pick");
        // A double-click picks only when both clicks land while armed.
        rig.click_at(layout.rows[0], ARMED + 10);
        assert_eq!(rig.picks(), 0, "the first click only selects");
        rig.click_at(layout.rows[0], ARMED + 11);
        assert_eq!(rig.picks(), 1);
    }

    #[test]
    fn losing_focus_disarms_and_regaining_it_restarts_the_delay() {
        let mut rig = shown(PickMode::Open);
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        assert!(rig.session.picker().is_armed());
        rig.send(Event::KeyboardFocus { surface: None }, ARMED + 1);
        assert!(!rig.session.picker().is_armed());
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED + 2);
        assert_eq!(rig.picks(), 0);
        let back = ARMED + 10;
        rig.send(
            Event::KeyboardFocus {
                surface: Some(SurfaceId(id(SURFACE))),
            },
            back,
        );
        rig.key(KEY_ENTER, KeyState::Pressed, back + ARM_DELAY_NS - 1);
        assert_eq!(rig.picks(), 0, "the delay starts again");
        rig.key(KEY_ENTER, KeyState::Pressed, back + ARM_DELAY_NS);
        assert_eq!(
            rig.picks(),
            1,
            "the selection made while armed before still counts"
        );
    }

    /// Save: a name typed before the window is armed is not taken.
    #[test]
    fn a_save_name_counts_only_when_typed_while_armed() {
        let mut rig = shown(PickMode::Save);
        let text = |time_ns| Event::Text {
            serial: Serial(5),
            time_ns,
            text: clean_slate_graphics::TextRun::new("evil.txt").unwrap(),
        };
        rig.send(text(FOCUS_AT + 1), FOCUS_AT + 1);
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED);
        assert_eq!(rig.picks(), 0, "nothing was typed while armed");
        assert_eq!(rig.session.picker().pick_name(), b"");
        rig.send(text(ARMED + 1), ARMED + 1);
        rig.key(KEY_ENTER, KeyState::Pressed, ARMED + 2);
        assert_eq!(
            rig.store.grants,
            [(HOME, b"evil.txt".to_vec(), PickMode::Save, PICK)]
        );
    }

    #[test]
    fn escape_cancels_at_once_and_a_cancelled_app_gets_no_answer() {
        let mut rig = shown(PickMode::Open);
        rig.key(KEY_ESCAPE, KeyState::Pressed, FOCUS_AT);
        assert_eq!(
            rig.host.sent.last(),
            Some(&Request::PickerDone {
                serial: PICK,
                outcome: PickOutcome::Cancelled
            })
        );
        let mut rig = ready();
        rig.store.refuse = Some(STATUS_EEXIST);
        rig.send(
            Event::PickerBegin {
                serial: Serial(3),
                mode: PickMode::Save,
            },
            0,
        );
        rig.send(Event::PickerCancel { serial: Serial(3) }, 0);
        assert_eq!(rig.session.take_note(), Note::Dropped);
        assert!(!rig
            .host
            .sent
            .iter()
            .any(|r| matches!(r, Request::PickerDone { .. })));
        assert_eq!(rig.picks(), 0);
    }
    /// #572: a cancel for another session than the open one (a pick already answered) closes
    /// nothing; the open pick's own cancel closes it, and its answer is never sent.
    #[test]
    fn a_cancel_closes_only_the_pick_it_names() {
        let mut rig = shown(PickMode::Open);
        rig.send(Event::PickerCancel { serial: Serial(6) }, ARMED);
        assert!(rig.session.is_shown());
        assert!(rig.session.picker().is_open());
        rig.send(Event::PickerCancel { serial: PICK }, ARMED);
        assert!(!rig.session.is_shown());
        assert_eq!(rig.session.take_note(), Note::Dropped);
        // A second cancel for it, or Escape now, sends nothing.
        rig.send(Event::PickerCancel { serial: PICK }, ARMED + 1);
        rig.key(KEY_ESCAPE, KeyState::Pressed, ARMED + 2);
        assert!(answers(&rig).is_empty());
    }

    /// #572 with #459: while the picker waits on init for "Open in Documents", the app that
    /// asked leaves (`PickerCancel`) and another app's pick begins. Both are held. The handed
    /// pick's answer quotes its own session, which the compositor no longer takes; the held
    /// cancel then closes nothing, and the next pick opens with its own session, whose answer
    /// quotes that.
    #[test]
    fn the_serial_holds_through_a_hand_over() {
        let mut rig = shown(PickMode::Open);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        let next = Serial(8);
        rig.host.incoming = vec![
            Event::PickerCancel { serial: PICK },
            Event::PickerBegin {
                serial: next,
                mode: PickMode::Save,
            },
        ];
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.click_at(layout.open_with, ARMED + 1);
        assert_eq!(rig.host.queue.len(), 2, "both were held");
        assert_eq!(answers(&rig), [(PICK, PickOutcome::Cancelled)]);
        replay_held(&mut rig, ARMED + 2);
        assert!(rig.session.picker().is_open(), "the next pick is open");
        assert_eq!(rig.session.picker().mode(), PickMode::Save);
        rig.key(KEY_ESCAPE, KeyState::Pressed, ARMED + 3);
        assert_eq!(
            answers(&rig),
            [
                (PICK, PickOutcome::Cancelled),
                (next, PickOutcome::Cancelled)
            ]
        );
        assert_eq!(rig.picks(), 0);
    }

    /// #572 with #459: init refuses the hand-over while the app that asked has left: the held
    /// cancel names the open pick, so it closes, and no answer is sent for it.
    #[test]
    fn a_cancel_held_through_a_refused_hand_over_closes_the_pick() {
        let mut rig = shown(PickMode::Open);
        let layout = picker::layout(rig.session.style, PICKER_SIZE, picker::PickerKind::Open);
        rig.store.open_answer = Some(StartResult::AlreadyRunning);
        rig.host.incoming = vec![Event::PickerCancel { serial: PICK }];
        rig.key(KEY_DOWN, KeyState::Pressed, ARMED);
        rig.click_at(layout.open_with, ARMED + 1);
        assert!(rig.session.is_shown(), "refused: the window stays");
        replay_held(&mut rig, ARMED + 2);
        assert!(!rig.session.is_shown());
        assert!(!rig.session.picker().is_open());
        assert!(answers(&rig).is_empty());
    }
}
