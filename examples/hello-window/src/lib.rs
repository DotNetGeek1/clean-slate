//! hello-window: one window with a line of text, until the compositor asks to close it.
//!
//! Everything but start-up is here, over the runtime's `Syscalls`, so `cargo test --lib` runs
//! it on the host against the runtime's fake kernel.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;

use clean_slate_graphics::geometry::{Scale120, Size};
use clean_slate_graphics::pixel::{BufferLayout, ColorSpace, PixelFormat};
use clean_slate_graphics::protocol::{
    Event, Features, ProtocolError, ProtocolVersion, Request, PROTOCOL_MAJOR, PROTOCOL_MINOR,
};
use clean_slate_graphics::role::SurfaceRole;
use clean_slate_graphics::window::WindowTitle;
use clean_slate_raster::Canvas;
use clean_slate_runtime::compositor::CompositorClient;
use clean_slate_runtime::port::Wait;
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_ui::CLEAN_SLATE_DARK;

/// The window's size. The app keeps it fixed.
pub const SIZE: Size = Size {
    width: 320,
    height: 96,
};

/// A compositor connection with one pixel buffer, slot 0.
pub type Client<S> = CompositorClient<S, 1>;

/// Why the window ended other than by being closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A call failed. `Error::Gone` is a compositor that has exited.
    Kernel(Error),
    /// The compositor refused a request before the window was shown.
    Refused(ProtocolError),
    /// The buffer is not mapped, or is smaller than its layout.
    NoPixels,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

/// The text the window shows, built on the heap.
pub fn greeting(pid: u64) -> String {
    format!("Hello from hello-window, pid {pid}")
}

/// The buffer: the window's size, four bytes a pixel.
pub fn layout() -> BufferLayout {
    BufferLayout::packed(SIZE.width, SIZE.height, PixelFormat::Xrgb8888)
        .expect("SIZE is a valid buffer size")
}

/// Paints the whole window: the theme's surface colour, and `text` in its text colour.
pub fn draw(canvas: &mut Canvas<'_>, text: &str) {
    let theme = &CLEAN_SLATE_DARK;
    canvas.clear(theme.palette.surface.premultiplied());
    let text_color = theme.palette.text_primary.premultiplied();
    canvas.draw_text(theme.font, (16, 40), text, text_color);
}

/// Opens the window, then answers the compositor until it asks to close the window.
///
/// The protocol is a conversation: each step waits for the compositor's answer to the last.
/// `Hello`, then the buffer, then a surface made a top-level window, then the first `Configure`,
/// which the window answers by drawing, committing the buffer and showing itself.
pub fn run<S: Syscalls>(client: &mut Client<S>, text: &str) -> Result<(), Failure> {
    let layout = layout();
    client.allocate(0, layout.byte_len())?;
    let hello = Request::Hello {
        version: ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        },
        features: Features(0),
    };
    client.send(&hello, None)?;
    let mut buffer = None;
    let mut surface = None;
    let mut window = None;
    let mut shown = false;
    loop {
        match client.next_event(Wait::FOREVER)? {
            // The buffer's capability travels with the request that registers it.
            Event::Welcome { .. } => client.send(&Request::RegisterBuffer { layout }, Some(0))?,
            Event::BufferRegistered { buffer: id } => {
                buffer = Some(id);
                client.send(&Request::CreateSurface, None)?;
            }
            Event::SurfaceCreated { surface: id } => {
                surface = Some(id);
                let assign = Request::AssignRole {
                    surface: id,
                    role: SurfaceRole::Toplevel,
                    parent: None,
                };
                client.send(&assign, None)?;
                client.send(&Request::CreateWindow { surface: id }, None)?;
            }
            Event::WindowCreated { window: id } => window = Some(id),
            Event::Configure { serial, .. } => {
                let (Some(id), Some(surface)) = (window, surface) else {
                    continue;
                };
                // Later configures (focus, a move) are acknowledged; the size stays.
                if shown {
                    client.send(&Request::AckConfigure { window: id, serial }, None)?;
                    continue;
                }
                let pixels = client.pixels(0).ok_or(Failure::NoPixels)?;
                let mut canvas = Canvas::new(pixels, layout).map_err(|_| Failure::NoPixels)?;
                draw(&mut canvas, text);
                // The buffer is drawn once. It stays attached, so the compositor never needs
                // another frame.
                let requests = [
                    Request::Attach {
                        surface,
                        buffer,
                        buffer_scale: Scale120::ONE,
                    },
                    Request::Commit {
                        surface,
                        request_frame: false,
                        color_space: ColorSpace::Srgb,
                        ack: Some(serial),
                    },
                    Request::SetTitle {
                        window: id,
                        title: WindowTitle::from_str_truncating("hello-window"),
                    },
                    Request::SetSizeLimits {
                        window: id,
                        min: SIZE,
                        max: SIZE,
                    },
                    Request::Show { window: id },
                ];
                for request in &requests {
                    client.send(request, None)?;
                }
                shown = true;
            }
            // The close control: take down what was made, newest first, and end.
            Event::CloseRequested { window: id } if Some(id) == window => {
                client.send(&Request::DestroyWindow { window: id }, None)?;
                if let Some(surface) = surface {
                    client.send(&Request::DestroySurface { surface }, None)?;
                }
                if let Some(buffer) = buffer {
                    client.send(&Request::UnregisterBuffer { buffer }, None)?;
                }
                return Ok(());
            }
            Event::Error { code, .. } if !shown => return Err(Failure::Refused(code)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use clean_slate_graphics::ids::{ClientBufferId, ObjectId, OutputId, Serial};
    use clean_slate_graphics::ids::{SurfaceId, WindowId};
    use clean_slate_graphics::mode::{OutputInfo, REFERENCE_MODE};
    use clean_slate_graphics::window::{DecorationMode, WindowStates};
    use clean_slate_runtime::fake::FakeKernel;
    use std::vec::Vec;

    fn object(slot: u32) -> ObjectId {
        ObjectId::decode((1 << 8) | slot).unwrap()
    }

    /// What a compositor answers, in order, up to the close control.
    fn compositor(window: WindowId) -> [Event; 6] {
        let output = OutputInfo {
            id: OutputId::decode(1 << 8).unwrap(),
            mode: REFERENCE_MODE,
            logical_size: Size {
                width: 1280,
                height: 800,
            },
        };
        let version = ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        };
        [
            Event::Welcome {
                version,
                features: Features(0),
                output,
            },
            Event::BufferRegistered {
                buffer: ClientBufferId(object(1)),
            },
            Event::SurfaceCreated {
                surface: SurfaceId(object(2)),
            },
            Event::WindowCreated { window },
            Event::Configure {
                window,
                serial: Serial(7),
                size: SIZE,
                scale: Scale120::ONE,
                decoration: DecorationMode::Server,
                states: WindowStates::from_bits(WindowStates::ACTIVATED).unwrap(),
                bounds: SIZE,
            },
            Event::CloseRequested { window },
        ]
    }

    #[test]
    fn opens_draws_and_closes() {
        let sys = FakeKernel::new();
        let id = sys.resource_id();
        let mut client = Client::connect(sys, id).unwrap();
        for event in compositor(WindowId(object(3))) {
            client.sys().server_post(&event.encode(0).unwrap());
        }

        assert_eq!(run(&mut client, "hi"), Ok(()));

        let mut sent = Vec::new();
        while let Some(frame) = client.sys().server_recv_frame() {
            sent.push(Request::decode(&frame).unwrap().message);
        }
        // Each request's name: its `Debug` text up to the fields.
        let names: Vec<String> = sent
            .iter()
            .map(|request| format!("{request:?}"))
            .map(|text| text.chars().take_while(char::is_ascii_alphabetic).collect())
            .collect();
        assert_eq!(
            names,
            [
                "Hello",
                "RegisterBuffer",
                "CreateSurface",
                "AssignRole",
                "CreateWindow",
                "Attach",
                "Commit",
                "SetTitle",
                "SetSizeLimits",
                "Show",
                "DestroyWindow",
                "DestroySurface",
                "UnregisterBuffer",
            ]
        );
        let commit = sent.iter().find_map(|request| match request {
            Request::Commit { ack, .. } => Some(*ack),
            _ => None,
        });
        assert_eq!(
            commit,
            Some(Some(Serial(7))),
            "the commit acks the configure"
        );

        let pixels = client.pixels(0).unwrap();
        let background = &pixels[..4];
        assert!(
            pixels.chunks(4).any(|pixel| pixel != background),
            "the text was drawn"
        );
        client.shut_down();
        assert_eq!(client.sys().live_buffers(), 0);
    }

    #[test]
    fn a_compositor_that_exits_ends_the_app() {
        let sys = FakeKernel::new();
        let id = sys.resource_id();
        let mut client = Client::connect(sys, id).unwrap();
        client.sys().server_exit();
        assert_eq!(run(&mut client, "hi"), Err(Failure::Kernel(Error::Gone)));
    }

    #[test]
    fn the_greeting_names_the_process() {
        assert_eq!(greeting(7), "Hello from hello-window, pid 7");
    }
}
