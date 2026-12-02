//! The runtime's compositor client is the window's [`Host`] and the boot instance's
//! [`Sender`], as it is Documents'.

use clean_slate_graphics::protocol::Request;
use clean_slate_runtime::compositor::CompositorClient;
use clean_slate_runtime::Syscalls;

use crate::apply::Sender;
use crate::session::{buffer_layout, BufferSlot, Host, HostError, BUFFER_COUNT};

/// The client the CPL3 binary runs the session against.
pub type Client<S> = CompositorClient<S, BUFFER_COUNT>;

impl<S: Syscalls> Host for Client<S> {
    fn send(&mut self, request: &Request, transfer: Option<BufferSlot>) -> Result<(), HostError> {
        CompositorClient::send(self, request, transfer.map(|slot| usize::from(slot.0)))
    }

    fn pixels(&mut self, slot: BufferSlot) -> Option<&mut [u8]> {
        CompositorClient::pixels(self, usize::from(slot.0))
    }
}

impl<S: Syscalls> Sender for Client<S> {
    fn send(&mut self, request: &Request) -> Result<(), HostError> {
        CompositorClient::send(self, request, None)
    }
}

/// Allocates and maps both pixel buffers at the size [`buffer_layout`] gives.
pub fn allocate_buffers<S: Syscalls>(client: &mut Client<S>) -> Result<(), HostError> {
    let len = buffer_layout()
        .ok_or(HostError::Failed(
            clean_slate_native_abi::status::STATUS_EINVAL,
        ))?
        .byte_len();
    for slot in BufferSlot::ALL {
        client.allocate(usize::from(slot.0), len)?;
    }
    Ok(())
}

/// The word the exit line gives for `outcome`.
pub const fn exit_reason(outcome: crate::Outcome) -> &'static str {
    use crate::{ExitReason, Outcome};
    match outcome {
        Outcome::Exit(ExitReason::Closed) => "closed",
        Outcome::Continue | Outcome::Exit(ExitReason::HostFailed(HostError::Gone)) => {
            "compositor-gone"
        }
        Outcome::Exit(_) => "failed",
    }
}
