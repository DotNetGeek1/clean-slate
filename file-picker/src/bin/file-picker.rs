//! CPL3 file picker service (#458).
//!
//! Thin adapter over [`clean_slate_file_picker::Session`]: reads its home capability from the
//! launch page, connects to the compositor, registers two pixel buffers, then sleeps on its work
//! set until the compositor has an event. It draws a window only while a pick is open.
//!
//! Authority is exactly what its manifest row grants: `Graphics{GFX_CONNECT}`, its console
//! line, and `READ | WRITE | DIRECTORY` on home, without `DELEGATE`. It reads no file's bytes;
//! it lists folders and asks the kernel to hand one file to the app that asked.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::collections::VecDeque;
use core::alloc::Layout;
use core::ptr::addr_of_mut;

use clean_slate_file_picker::files::RuntimeFiles;
use clean_slate_file_picker::session::{buffer_layout, BUFFER_COUNT};
use clean_slate_file_picker::{diag, ExitReason, Host, HostError, Outcome, Session};
use clean_slate_graphics::protocol::{Event, Request};
use clean_slate_native_abi::desktop::{ConsoleLine, DesktopLaunchPage};
use clean_slate_runtime::compositor::CompositorClient;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::heap::{exit_out_of_memory, RuntimeHeap};
use clean_slate_runtime::port::{Wait, WorkSet};
use clean_slate_runtime::{process, start, Error, Kernel};
use clean_slate_ui::QualityTier;

const WAKE_COMPOSITOR_BIT: u32 = 0;
const WAKE_STOP_BIT: u32 = 1;

#[global_allocator]
static HEAP: RuntimeHeap = RuntimeHeap::new();

/// Kept out of the user stack.
static mut SESSION: Session = Session::new(0, QualityTier::Q1);

type Client = CompositorClient<Kernel, BUFFER_COUNT>;

/// The compositor client, and the events read while the session waited on another service
/// (#459), in order, for the event loop.
struct ClientHost<'a>(&'a mut Client, &'a mut VecDeque<Event>);

impl Host for ClientHost<'_> {
    fn send(&mut self, request: &Request, transfer: Option<usize>) -> Result<(), HostError> {
        self.0.send(request, transfer)
    }

    fn pixels(&mut self, slot: usize) -> Option<&mut [u8]> {
        self.0.pixels(slot)
    }

    /// Reads everything queued, so the compositor's queue for the picker never fills while it
    /// waits for init. Pointer motion in a row is kept as its last one, so a wait of any length
    /// keeps a few events, not one per move.
    fn hold_events(&mut self) {
        while let Ok(event) = self.0.next_event(Wait::No) {
            let motion = matches!(event, Event::PointerMotion { .. });
            if motion && matches!(self.1.back(), Some(Event::PointerMotion { .. })) {
                self.1.pop_back();
            }
            self.1.push_back(event);
        }
    }
}

fn console(boot: &DesktopLaunchPage, line: &ConsoleLine) {
    if let Some(handle) = boot.console() {
        let _ = Console::new(handle).send(&mut Kernel, line.as_bytes());
    }
}

/// The next event (one read while the session waited first), or `Stopped` once init asked
/// the service to stop (#374).
fn next_event(
    client: &mut Client,
    held: &mut VecDeque<Event>,
    work_set: Option<WorkSet>,
    stop: &process::StopNotice,
) -> Result<Event, Outcome> {
    if let Some(event) = held.pop_front() {
        return Ok(event);
    }
    let failed = |error| Outcome::Exit(ExitReason::HostFailed(error));
    let Some(work_set) = work_set else {
        return client.next_event(Wait::FOREVER).map_err(failed);
    };
    loop {
        match client.next_event(Wait::No) {
            Ok(event) => return Ok(event),
            Err(Error::WouldBlock) => {}
            Err(error) => return Err(failed(error)),
        }
        let mask = (1 << WAKE_COMPOSITOR_BIT) | stop.mask();
        match work_set.wait(&mut Kernel, mask, Wait::FOREVER) {
            Ok(ready) if stop.asked(ready) => return Err(Outcome::Exit(ExitReason::Stopped)),
            Ok(_) => {}
            Err(error) => return Err(failed(error)),
        }
    }
}

fn run(boot: &DesktopLaunchPage, session: &mut Session, home: (u64, u64)) -> Outcome {
    let Ok(mut client) = Client::connect(Kernel, boot.graphics_resource_id) else {
        return Outcome::Exit(ExitReason::HostFailed(Error::Gone));
    };
    let Some(len) = buffer_layout().map(|layout| layout.byte_len()) else {
        return Outcome::Exit(ExitReason::NoPixels);
    };
    for slot in 0..BUFFER_COUNT {
        if client.allocate(slot, len).is_err() {
            client.shut_down();
            return Outcome::Exit(ExitReason::NoPixels);
        }
    }
    let work_set = WorkSet::create(&mut Kernel).ok().filter(|work_set| {
        client
            .connection()
            .bind_events(&mut Kernel, *work_set, WAKE_COMPOSITOR_BIT)
            .is_ok()
    });
    let stop = match work_set {
        Some(work_set) => process::StopNotice::bind(&mut Kernel, work_set, WAKE_STOP_BIT),
        None => process::StopNotice::NONE,
    };
    let mut files = RuntimeFiles::new(Kernel, home.0, home.1);
    let mut held = VecDeque::new();
    let mut outcome = session.start(&mut ClientHost(&mut client, &mut held));
    while outcome == Outcome::Continue {
        let event = match next_event(&mut client, &mut held, work_set, &stop) {
            Ok(event) => event,
            Err(ended) => {
                outcome = ended;
                break;
            }
        };
        // A clock that cannot be read dates focus far in the future, so input never arms: the
        // picker then only cancels.
        let now_ns = clean_slate_runtime::clock::monotonic(&mut Kernel).unwrap_or(u64::MAX / 2);
        outcome = session.handle(
            &event,
            &mut ClientHost(&mut client, &mut held),
            &mut files,
            now_ns,
        );
        let note = session.take_note();
        if note == clean_slate_file_picker::Note::Ready {
            let _ = process::report_ready(&mut Kernel, 0);
        }
        if let Some(line) = diag::note_line(note) {
            console(boot, &line);
        }
    }
    client.shut_down();
    if let Some(work_set) = work_set {
        let _ = work_set.destroy(&mut Kernel);
    }
    outcome
}

clean_slate_runtime::entry!(main);

fn main(boot: &DesktopLaunchPage) {
    let Some(home) = boot.home() else {
        console(boot, &diag::exit_line("no-home"));
        return;
    };
    let tier = if boot.is_opaque_tier() {
        QualityTier::Q0
    } else {
        QualityTier::Q1
    };
    // SAFETY: single-threaded process; this is the only reference to `SESSION`.
    let session = unsafe { &mut *addr_of_mut!(SESSION) };
    *session = Session::new(home.1, tier);
    let outcome = run(boot, session, home);
    let reason = match outcome {
        Outcome::Exit(reason) => diag::exit_reason(reason),
        Outcome::Continue => "ended",
    };
    console(boot, &diag::exit_line(reason));
}

#[alloc_error_handler]
fn out_of_memory(layout: Layout) -> ! {
    exit_out_of_memory(start::console(), "[PICK]", layout)
}
