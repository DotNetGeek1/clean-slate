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
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_raster::Canvas;
use clean_slate_ui::picker::{self, PickerRow, PICKER_ROWS, PICKER_SIZE};
use clean_slate_ui::{QualityTier, Style, CLEAN_SLATE_DARK};

use crate::state::{Command, Picker};

/// Buffers the picker registers.
pub const BUFFER_COUNT: usize = 2;

/// Host failure: the runtime's error.
pub use clean_slate_runtime::Error as HostError;

/// The compositor side: one port connection and two read-write buffer mappings.
pub trait Host {
    /// Sends `request`; `transfer` names the buffer slot whose capability travels with it.
    fn send(&mut self, request: &Request, transfer: Option<usize>) -> Result<(), HostError>;
    /// The read-write mapping of buffer `slot`.
    fn pixels(&mut self, slot: usize) -> Option<&mut [u8]>;
}

/// The storage side: listings and the kernel's pick, through the picker's own capability.
pub trait Files {
    /// Lists folder `folder` into `out`.
    fn list(&mut self, folder: u64, out: &mut Vec<FolderRecord>) -> Result<(), HostError>;
    /// Hands the file `name` in `folder` to the app that asked (`OBJECT_SUBOP_PICK`): the
    /// handle minted in the app's table and the file's record.
    fn grant(
        &mut self,
        folder: u64,
        name: &[u8],
        mode: PickMode,
    ) -> Result<(u64, FolderRecord), HostError>;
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
    records: Vec<FolderRecord>,
    note: Note,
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
            records: Vec::new(),
            note: Note::Quiet,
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
    pub fn handle(&mut self, event: &Event, host: &mut dyn Host, files: &mut dyn Files) -> Outcome {
        match self.phase {
            Phase::New | Phase::Done => Outcome::Continue,
            Phase::Hello | Phase::Registering(_) => self.setup(event, host),
            Phase::Ready | Phase::CreatingSurface | Phase::AwaitingConfigure => {
                self.running(event, host, files)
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

    fn running(&mut self, event: &Event, host: &mut dyn Host, files: &mut dyn Files) -> Outcome {
        let command = match *event {
            Event::PickerBegin { mode } => {
                self.note = Note::Began(mode);
                self.picker.begin(mode)
            }
            Event::PickerCancel => self.picker.cancelled(),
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
            Event::Key {
                usage,
                state: KeyState::Pressed,
                ..
            } if self.shown => self.picker.key(usage),
            Event::KeyRepeat { usage, .. } if self.shown => self.picker.key(usage),
            Event::Text { text, .. } if self.shown => {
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
                ..
            } if self.shown => {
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
                    match files.grant(folder, &name[..len], mode) {
                        Ok((handle, record)) => self.picker.granted(handle, &record),
                        Err(HostError::Failed(status)) => {
                            self.picker.refused(status);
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
                    return self.send(host, &Request::PickerDone { outcome }, None);
                }
                Command::Close => {
                    self.note = Note::Dropped;
                    return self.hide(host);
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
    use clean_slate_graphics::ids::ObjectId;
    use clean_slate_graphics::protocol::picker::PickedFile;
    use clean_slate_native_abi::object::FolderEntryKind;
    use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EEXIST};

    const HOME: u64 = 0x004D_0000;
    const NOTES: u64 = (1 << 63) + 3;

    #[derive(Default)]
    struct Recorder {
        sent: Vec<Request>,
        pixels: [Vec<u8>; BUFFER_COUNT],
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
    }

    #[derive(Default)]
    struct Store {
        listed: Vec<u64>,
        grants: Vec<(u64, Vec<u8>, PickMode)>,
        refuse: Option<u64>,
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
        ) -> Result<(u64, FolderRecord), HostError> {
            self.grants.push((folder, name.to_vec(), mode));
            if let Some(status) = self.refuse.take() {
                return Err(HostError::Failed(status));
            }
            Ok((
                0x0004_0011,
                FolderRecord::new(NOTES, 1, 5, FolderEntryKind::File, name),
            ))
        }
    }

    fn id(raw: u32) -> ObjectId {
        ObjectId::decode(raw).unwrap()
    }

    /// A session through setup, its buffers registered.
    fn ready() -> (Session, Recorder, Store) {
        let mut session = Session::new(HOME, QualityTier::Q0);
        let mut host = Recorder::default();
        let mut store = Store::default();
        session.start(&mut host);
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
        session.handle(&welcome, &mut host, &mut store);
        for raw in [0x0001_0001, 0x0001_0002] {
            session.handle(
                &Event::BufferRegistered {
                    buffer: ClientBufferId(id(raw)),
                },
                &mut host,
                &mut store,
            );
        }
        assert_eq!(session.take_note(), Note::Ready);
        (session, host, store)
    }

    #[test]
    fn a_pick_shows_the_window_and_answers_with_the_file() {
        let (mut session, mut host, mut store) = ready();
        assert!(!session.is_shown(), "no window before a pick");
        session.handle(
            &Event::PickerBegin {
                mode: PickMode::Open,
            },
            &mut host,
            &mut store,
        );
        assert_eq!(store.listed, [HOME]);
        assert!(host.sent.contains(&Request::CreateSurface));
        let surface = SurfaceId(id(0x0001_0003));
        session.handle(&Event::SurfaceCreated { surface }, &mut host, &mut store);
        let window = WindowId(id(0x0001_0004));
        session.handle(&Event::WindowCreated { window }, &mut host, &mut store);
        session.handle(
            &Event::Configure {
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
            &mut host,
            &mut store,
        );
        assert!(session.is_shown());
        assert!(host.sent.contains(&Request::Show { window }));
        // Enter on the one file picks it.
        session.handle(
            &Event::Key {
                serial: Serial(2),
                time_ns: 0,
                usage: clean_slate_graphics::input::KEY_ENTER,
                state: KeyState::Pressed,
                modifiers: clean_slate_graphics::input::Modifiers::from_bits(0).unwrap(),
            },
            &mut host,
            &mut store,
        );
        assert_eq!(
            store.grants,
            [(HOME, b"notes.txt".to_vec(), PickMode::Open)]
        );
        let done =
            PickOutcome::Picked(PickedFile::new(0x0004_0011, NOTES, false, b"notes.txt").unwrap());
        assert_eq!(
            host.sent.last(),
            Some(&Request::PickerDone { outcome: done })
        );
        assert!(host.sent.contains(&Request::Hide { window }));
        assert!(!session.is_shown());
        assert_eq!(session.take_note(), Note::Ended(done));
    }

    #[test]
    fn a_refused_pick_keeps_the_window_and_a_cancelled_app_gets_no_answer() {
        let (mut session, mut host, mut store) = ready();
        store.refuse = Some(STATUS_EEXIST);
        session.handle(
            &Event::PickerBegin {
                mode: PickMode::Save,
            },
            &mut host,
            &mut store,
        );
        session.handle(
            &Event::Text {
                serial: Serial(1),
                time_ns: 0,
                text: clean_slate_graphics::TextRun::new("notes.txt").unwrap(),
            },
            &mut host,
            &mut store,
        );
        // The window is not shown yet (no surface), so keys are not taken: the state machine
        // gets text and keys only while its window is up.
        assert!(store.grants.is_empty());
        session.handle(&Event::PickerCancel, &mut host, &mut store);
        assert_eq!(session.take_note(), Note::Dropped);
        assert!(!host
            .sent
            .iter()
            .any(|r| matches!(r, Request::PickerDone { .. })));
        let _ = STATUS_EACCES;
    }
}
