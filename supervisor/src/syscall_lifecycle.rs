//! Kernel lifecycle control via syscall 4 (M4.2 / #36).

use clean_slate_service_lifecycle::{
    ControlRequest, LifecycleEvent, LifecycleMessage, ServiceId, LIFECYCLE_WIRE_MAX_BYTES,
};

use clean_slate_runtime::sys::raw_syscall;

use crate::control::{LifecycleControl, LifecycleControlError};

const SYSCALL_NR_LIFECYCLE_CONTROL: u64 = 4;
const SYSCALL_NR_LIFECYCLE_POLL: u64 = 5;
const SYSCALL_ESTALE: u64 = u64::MAX - 116;
const SYSCALL_EACCES: u64 = clean_slate_capability::syscall_abi::SYSCALL_EACCES;
use clean_slate_native_abi::handover::{LIFECYCLE_HAND_OVER_DISCARD, LIFECYCLE_HAND_OVER_REFUSED};
use clean_slate_native_abi::service_ready::{
    INIT_BOOT_SETTLED_DETAIL, SERVICE_READY_ACCEPTED, SYSCALL_NR_SERVICE_READY,
};

/// Userspace transport for capability-gated lifecycle control.
pub struct SyscallLifecycleControl<const MAX_EVENTS: usize = 16> {
    capability: u64,
    pending: [Option<LifecycleEvent>; MAX_EVENTS],
    pending_count: usize,
}

impl<const MAX_EVENTS: usize> SyscallLifecycleControl<MAX_EVENTS> {
    pub const fn new(capability: u64) -> Self {
        Self {
            capability,
            pending: [None; MAX_EVENTS],
            pending_count: 0,
        }
    }

    fn push_pending(&mut self, event: LifecycleEvent) -> Result<(), LifecycleControlError> {
        if self.pending_count >= MAX_EVENTS {
            return Err(LifecycleControlError::TransportFailed);
        }
        let slot = self
            .pending
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(LifecycleControlError::TransportFailed)?;
        *slot = Some(event);
        self.pending_count += 1;
        Ok(())
    }

    /// `request` over syscall 4; `hand_over_from` is the requester whose staged hand-over a
    /// `Start` attaches (#459, `r9`), 0 for none, or with [`LIFECYCLE_HAND_OVER_DISCARD`] set
    /// the requester whose staged hand-over is discarded.
    fn syscall_lifecycle(
        &mut self,
        request: ControlRequest,
        hand_over_from: u64,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let wire = LifecycleMessage::ControlRequest(request);
        let encoded = wire.encode();
        let mut reply = [0u8; LIFECYCLE_WIRE_MAX_BYTES];
        let result = raw_syscall(
            SYSCALL_NR_LIFECYCLE_CONTROL,
            [
                self.capability,
                encoded.as_ptr() as u64,
                encoded.len() as u64,
                reply.as_mut_ptr() as u64,
                reply.len() as u64,
                hand_over_from,
            ],
        );
        if result == SYSCALL_ESTALE {
            return Err(LifecycleControlError::TransportFailed);
        }
        // Only the kernel's refusal to arm the hand-over is a refused hand-over; any other
        // status (`EACCES` for a caller without the row's lifecycle control, or one from the
        // start itself) is reported as it would be for a plain `Start`.
        if hand_over_from != 0 && result == LIFECYCLE_HAND_OVER_REFUSED {
            return Err(LifecycleControlError::HandOverRefused);
        }
        if result == SYSCALL_EACCES {
            return Err(LifecycleControlError::TransportFailed);
        }
        if result == 0 {
            return Ok(None);
        }
        if result > reply.len() as u64 {
            return Err(LifecycleControlError::TransportFailed);
        }
        let (decoded, _) = LifecycleMessage::decode(&reply[..result as usize])
            .map_err(|_| LifecycleControlError::TransportFailed)?;
        match decoded {
            LifecycleMessage::LifecycleEvent(event) => Ok(Some(event)),
            _ => Err(LifecycleControlError::TransportFailed),
        }
    }

    fn syscall_poll(
        &mut self,
        service: ServiceId,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        let mut reply = [0u8; LIFECYCLE_WIRE_MAX_BYTES];
        let result = raw_syscall(
            SYSCALL_NR_LIFECYCLE_POLL,
            [
                u64::from(service.0),
                self.capability,
                0,
                reply.as_mut_ptr() as u64,
                reply.len() as u64,
                0,
            ],
        );
        if result == 0 {
            return Ok(None);
        }
        if result > reply.len() as u64 {
            return Err(LifecycleControlError::TransportFailed);
        }
        let (decoded, _) = LifecycleMessage::decode(&reply[..result as usize])
            .map_err(|_| LifecycleControlError::TransportFailed)?;
        match decoded {
            LifecycleMessage::LifecycleEvent(event) => Ok(Some(event)),
            _ => Err(LifecycleControlError::TransportFailed),
        }
    }
}

impl<const MAX_EVENTS: usize> LifecycleControl for SyscallLifecycleControl<MAX_EVENTS> {
    fn issue_control(&mut self, request: ControlRequest) -> Result<(), LifecycleControlError> {
        match self.syscall_lifecycle(request, 0)? {
            Some(event) => self.push_pending(event),
            None => Ok(()),
        }
    }

    fn issue_start_with_hand_over(
        &mut self,
        service: ServiceId,
        requester: u64,
    ) -> Result<(), LifecycleControlError> {
        if requester == 0 {
            return Err(LifecycleControlError::HandOverRefused);
        }
        let request = ControlRequest::new(
            service,
            clean_slate_service_lifecycle::ControlRequestKind::Start,
        );
        match self.syscall_lifecycle(request, requester)? {
            Some(event) => self.push_pending(event),
            None => Ok(()),
        }
    }

    fn discard_hand_over(
        &mut self,
        service: ServiceId,
        requester: u64,
    ) -> Result<(), LifecycleControlError> {
        if requester == 0 || requester & LIFECYCLE_HAND_OVER_DISCARD != 0 {
            return Err(LifecycleControlError::Unsupported);
        }
        let request = ControlRequest::new(
            service,
            clean_slate_service_lifecycle::ControlRequestKind::Start,
        );
        match self.syscall_lifecycle(request, requester | LIFECYCLE_HAND_OVER_DISCARD)? {
            // A discard starts nothing, so it answers no event.
            Some(_) => Err(LifecycleControlError::TransportFailed),
            None => Ok(()),
        }
    }

    /// Syscall 22 `SERVICE_READY` with [`INIT_BOOT_SETTLED_DETAIL`]: answered `0` only by a
    /// `system-test-hooks` kernel; any other kernel refuses it as init's ready report.
    fn report_boot_settled(&mut self) -> Result<(), LifecycleControlError> {
        let result = raw_syscall(
            SYSCALL_NR_SERVICE_READY,
            [INIT_BOOT_SETTLED_DETAIL, 0, 0, 0, 0, 0],
        );
        if result == SERVICE_READY_ACCEPTED {
            Ok(())
        } else {
            Err(LifecycleControlError::Unsupported)
        }
    }

    fn poll_event(
        &mut self,
        service: ServiceId,
    ) -> Result<Option<LifecycleEvent>, LifecycleControlError> {
        for entry in &mut self.pending {
            let Some(event) = *entry else {
                continue;
            };
            if event.instance.service == service {
                *entry = None;
                self.pending_count = self.pending_count.saturating_sub(1);
                return Ok(Some(event));
            }
        }
        self.syscall_poll(service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_control_struct_compiles() {
        let _ = SyscallLifecycleControl::<4>::new(1);
    }
}
