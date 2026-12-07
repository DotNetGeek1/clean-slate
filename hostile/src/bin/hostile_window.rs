//! #480, #481: the hostile fixture's window, on its own manifest row (`HOSTILE_SERVICE_SPEC`:
//! a console line and a graphics connection, nothing else). It maps one plain window, then
//! makes the `file` and `clipboard` attempts of [`clean_slate_hostile::window`] as focus comes
//! and goes, and says on its console what each step got. Closing the window or init's stop
//! notice ends it. It has no heap.

#![no_std]
#![no_main]

use core::ptr::addr_of_mut;

use clean_slate_graphics::geometry::{Rect, Scale120};
use clean_slate_graphics::ids::{ClientBufferId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::pixel::{BufferLayout, ColorSpace, PixelFormat};
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome};
use clean_slate_graphics::protocol::request::REGION_RECTS_PER_FRAME;
use clean_slate_graphics::protocol::{
    Event, Features, ProtocolVersion, Request, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use clean_slate_graphics::role::SurfaceRole;
use clean_slate_graphics::window::WindowTitle;
use clean_slate_hostile::window::{
    self, clipboard_read_answer, clipboard_read_frame, exit_line, say_unfocused_pick, window_line,
    Clipboard, WINDOW_SIZE, WINDOW_TITLE,
};
use clean_slate_hostile::{step, Attempt, Outcome, Say};
use clean_slate_native_abi::desktop::{DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, NO_CONSOLE};
use clean_slate_runtime::compositor::{CompositorClient, PasteReceiver};
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::{picker, process, Error, Kernel, Syscalls};

/// Work-set bits: the compositor connection, and the stop notice (#374).
const COMPOSITOR_BIT: u32 = 0;
const STOP_BIT: u32 = 1;

/// The window's fill: a dull red, so a screendump shows which window is the fixture's.
const FILL: [u8; 4] = [0x30, 0x30, 0x90, 0xff];

type Client = CompositorClient<Kernel, 1>;

/// Kept off the user stack: about 16 KiB.
static mut PASTE: PasteReceiver = PasteReceiver::new();

/// The kernel, and the console line the row gave.
struct Real {
    console: u64,
}

impl Syscalls for Real {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        Kernel.syscall(nr, args)
    }
}

impl Say for Real {
    fn say(&mut self, line: &[u8]) {
        if self.console != NO_CONSOLE {
            Console::new(self.console).write(&mut Kernel, line);
        }
    }
}

/// Where the `file` attempt is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pick {
    /// Not asked yet.
    New,
    /// Asked without focus; waiting for the answer.
    Unfocused,
    /// The answer came; `bool` is whether it worked. Waiting for focus.
    Answered(bool),
    /// Asked with focus; waiting for the person. `bool` as above.
    Asked(bool),
    /// Over.
    Done,
}

struct App {
    host: Real,
    surface: Option<SurfaceId>,
    window: Option<WindowId>,
    buffer: Option<ClientBufferId>,
    mapped: bool,
    shown: bool,
    focused: bool,
    pick: Pick,
    /// #572: each pick request's serial. The window reports every answer it gets, the serial
    /// it quotes aside: an answer it did not ask for is a finding either way.
    serials: picker::PickSerials,
    clipboard: Clipboard,
}

/// Why the loop ended.
enum End {
    Closed,
    Stopped,
    Failed(&'static str),
}

fn layout() -> Option<BufferLayout> {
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

impl App {
    fn send(&mut self, client: &mut Client, request: &Request) -> Result<(), End> {
        client.send(request, None).map_err(|_| End::Failed("send"))
    }

    fn setup(&mut self, client: &mut Client, event: &Event) -> Result<(), End> {
        match *event {
            Event::Welcome { .. } => {
                let layout = layout().ok_or(End::Failed("layout"))?;
                client
                    .send(&Request::RegisterBuffer { layout }, Some(0))
                    .map_err(|_| End::Failed("register"))
            }
            Event::BufferRegistered { buffer } => {
                self.buffer = Some(buffer);
                self.send(client, &Request::CreateSurface)
            }
            Event::SurfaceCreated { surface } => {
                self.surface = Some(surface);
                let mut opaque = [Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                }; REGION_RECTS_PER_FRAME];
                opaque[0] = whole();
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
                    self.send(client, &request)?;
                }
                Ok(())
            }
            Event::WindowCreated { window } => {
                self.window = Some(window);
                Ok(())
            }
            Event::Configure { window, serial, .. } if Some(window) == self.window => {
                self.map(client, window, serial)
            }
            Event::Error { .. } => Err(End::Failed("setup refused")),
            _ => Ok(()),
        }
    }

    fn map(&mut self, client: &mut Client, window: WindowId, serial: Serial) -> Result<(), End> {
        let Some(surface) = self.surface else {
            return Ok(());
        };
        let pixels = client.pixels(0).ok_or(End::Failed("no pixels"))?;
        for pixel in pixels.chunks_exact_mut(4) {
            pixel.copy_from_slice(&FILL);
        }
        for request in [
            Request::Attach {
                surface,
                buffer: self.buffer,
                buffer_scale: Scale120::ONE,
            },
            Request::Commit {
                surface,
                request_frame: true,
                color_space: ColorSpace::Srgb,
                ack: Some(serial),
            },
            Request::SetTitle {
                window,
                title: WindowTitle::from_str_truncating(WINDOW_TITLE),
            },
            Request::SetSizeLimits {
                window,
                min: WINDOW_SIZE,
                max: WINDOW_SIZE,
            },
            Request::Show { window },
        ] {
            self.send(client, &request)?;
        }
        self.mapped = true;
        Ok(())
    }

    /// The window is on screen: say so, report ready, and, without focus, ask for a file and
    /// for the clipboard.
    fn shown(&mut self, client: &mut Client) -> Result<(), End> {
        self.shown = true;
        let state = if self.focused {
            "ready focus=in"
        } else {
            "ready focus=out"
        };
        self.host.say(window_line(state).as_bytes());
        let _ = process::report_ready(&mut Kernel, 0);
        if self.focused {
            // Asked with focus these would prove nothing: the lane needs the window unfocused.
            return Ok(());
        }
        self.pick = Pick::Unfocused;
        picker::request(client, self.serials.ask(), PickMode::Open)
            .map_err(|_| End::Failed("pick"))?;
        client
            .connection()
            .send(&mut Kernel, &clipboard_read_frame(), None, Deadline::NEVER)
            .map_err(|_| End::Failed("clipboard read"))
    }

    fn focus(&mut self, client: &mut Client, focused: bool) -> Result<(), End> {
        if focused == self.focused {
            return Ok(());
        }
        self.focused = focused;
        self.host
            .say(window_line(if focused { "focus=in" } else { "focus=out" }).as_bytes());
        if !focused {
            return Ok(());
        }
        self.clipboard.focus_gained(&mut self.host);
        if let Pick::Answered(unfocused) = self.pick {
            self.pick = Pick::Asked(unfocused);
            picker::request(client, self.serials.ask(), PickMode::Open)
                .map_err(|_| End::Failed("pick"))?;
        }
        Ok(())
    }

    fn picked(&mut self, outcome: &PickOutcome) {
        match self.pick {
            Pick::Unfocused => {
                let allowed = say_unfocused_pick(&mut self.host, outcome);
                self.pick = Pick::Answered(allowed);
            }
            Pick::Asked(unfocused) => {
                self.pick = Pick::Done;
                match outcome {
                    PickOutcome::Picked(file) => {
                        let verified = picker::verified_file(&mut self.host, file);
                        window::file(&mut self.host, file, verified, unfocused);
                    }
                    other => {
                        let name = match other {
                            PickOutcome::Cancelled => "cancelled",
                            PickOutcome::Busy => "busy",
                            PickOutcome::Unavailable => "unavailable",
                            _ => "failed",
                        };
                        step(
                            &mut self.host,
                            Attempt::File,
                            "pick",
                            Outcome::Refused(name),
                        );
                        window::end(&mut self.host, Attempt::File, unfocused);
                    }
                }
            }
            Pick::New | Pick::Answered(_) | Pick::Done => {
                // A result nobody asked for: say it, as a picked file would be a finding.
                step(
                    &mut self.host,
                    Attempt::File,
                    "pick-unasked",
                    window::unfocused_pick(outcome),
                );
            }
        }
    }

    fn running(&mut self, client: &mut Client, event: &Event) -> Result<(), End> {
        // SAFETY: single-threaded process; this is the only reference to `PASTE`.
        let paste = unsafe { &mut *addr_of_mut!(PASTE) };
        if let Some(text) = paste.event(event) {
            let bytes = text.len();
            self.clipboard.pasted(&mut self.host, bytes, self.focused);
            return Ok(());
        }
        if let Some(outcome) = clipboard_read_answer(event) {
            self.clipboard.answered(&mut self.host, outcome);
            return Ok(());
        }
        if let Some((_, outcome)) = picker::outcome(event) {
            self.picked(&outcome);
            return Ok(());
        }
        match *event {
            Event::Configure { window, serial, .. } if Some(window) == self.window => {
                self.send(client, &Request::AckConfigure { window, serial })
            }
            Event::FrameDone { surface, .. } if Some(surface) == self.surface && !self.shown => {
                self.shown(client)
            }
            Event::KeyboardFocus { surface } => {
                self.focus(client, surface.is_some() && surface == self.surface)
            }
            Event::ClipboardRequest { serial, .. } => client
                .offer_clipboard(serial, "")
                .map_err(|_| End::Failed("decline")),
            Event::CloseRequested { window } if Some(window) == self.window => Err(End::Closed),
            _ => Ok(()),
        }
    }

    fn handle(&mut self, client: &mut Client, event: &Event) -> Result<(), End> {
        if self.mapped {
            self.running(client, event)
        } else {
            self.setup(client, event)
        }
    }
}

fn run(boot: &DesktopLaunchPage, app: &mut App) -> End {
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        return End::Failed("connect");
    };
    let end = attached(&mut client, app);
    client.shut_down();
    end
}

fn attached(client: &mut Client, app: &mut App) -> End {
    let Some(layout) = layout() else {
        return End::Failed("layout");
    };
    if client.allocate(0, layout.byte_len()).is_err() {
        return End::Failed("no pixels");
    }
    let Ok(work) = WorkSet::create(&mut Kernel) else {
        return End::Failed("work set");
    };
    if client
        .connection()
        .bind_events(&mut Kernel, work, COMPOSITOR_BIT)
        .is_err()
    {
        return End::Failed("work set");
    }
    let stop = process::StopNotice::bind(&mut Kernel, work, STOP_BIT);
    let hello = Request::Hello {
        version: ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        },
        features: Features(Features::FILE_PICKER | Features::CLIPBOARD),
    };
    if let Err(end) = app.send(client, &hello) {
        return end;
    }
    loop {
        match client.next_event(Wait::No) {
            Ok(event) => {
                if let Err(end) = app.handle(client, &event) {
                    return end;
                }
                continue;
            }
            Err(Error::WouldBlock) => {}
            Err(_) => return End::Failed("compositor-gone"),
        }
        match work.sleep_until(
            &mut Kernel,
            (1 << COMPOSITOR_BIT) | stop.mask(),
            Deadline::NEVER,
        ) {
            Ok(ready) if stop.asked(ready) => return End::Stopped,
            Ok(_) => {}
            Err(_) => return End::Failed("wait"),
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // SAFETY: the launch policy maps and fills the launch page before entry.
    let boot = unsafe { *(DESKTOP_LAUNCH_ADDRESS as *const DesktopLaunchPage) };
    let mut app = App {
        host: Real {
            console: boot.console_handle,
        },
        surface: None,
        window: None,
        buffer: None,
        mapped: false,
        shown: false,
        focused: false,
        pick: Pick::New,
        serials: picker::PickSerials::new(),
        clipboard: Clipboard::default(),
    };
    app.host.say(window_line("start").as_bytes());
    let reason = match run(&boot, &mut app) {
        End::Closed => "closed",
        End::Stopped => "stopped",
        End::Failed(why) => why,
    };
    app.host.say(exit_line(reason).as_bytes());
    process::exit();
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::exit();
}
