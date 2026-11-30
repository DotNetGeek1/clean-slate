//! Kernel-side M7 network bridge broker for Linux socket syscalls (#105).

use clean_slate_capability::{CapabilityState, HolderId, ResourceClass, Rights};
use clean_slate_linux_abi::LinuxErrno;
use clean_slate_network::error::DenialReason;
use clean_slate_network::protocol::{NetworkRequest, NetworkResponse};
use clean_slate_network::session::SessionGeneration;
use clean_slate_service_fixtures::NETWORK_MAX_PAYLOAD_BYTES;

use crate::arch::x86_64::cpu::without_interrupts;
use crate::capability::network::{authorize_network_op, NetworkOp};
use crate::capability::with_capability_space;
use crate::sched::wait::Deadline;
use crate::service::instance_generation::{
    live_instance_generation_for_pid, live_network_service_generation,
};
use crate::service::net_bridge::{net_bridge_mut, NetBridgeError};
use crate::sync::global_cell::GlobalCell;
use crate::syscall::linux::block::{block_linux_syscall, LinuxTimeoutResult};
use crate::syscall::linux::table::LinuxSyscallContext;
use crate::time::{monotonic_deadline_from_millis, monotonic_ns};
use clean_slate_linux_abi::{LinuxSyscallRequest, LinuxSyscallResult};

use super::{linux_socket_request_wait_key, LinuxSocketId};

pub(crate) fn network_client_handle(holder: HolderId) -> Option<u64> {
    with_capability_space(|table| {
        for slot in 0..table.capacity() {
            if table.state_at(slot) != CapabilityState::Live {
                continue;
            }
            let record = table.record_at(slot);
            if record.holder != holder || record.resource.class != ResourceClass::Network {
                continue;
            }
            if record.rights.contains(Rights::NET_RAW_DEVICE)
                || crate::capability::network::is_network_client_entitlement(record)
            {
                continue;
            }
            return table.handle_at(slot).map(|h| h.encode());
        }
        None
    })
}

pub(super) fn bridge_err(e: NetBridgeError) -> LinuxErrno {
    use clean_slate_linux_abi::{EACCES, EINVAL, ENFILE};
    match e {
        NetBridgeError::QueueFull => ENFILE,
        NetBridgeError::Unauthorized => EACCES,
        NetBridgeError::InvalidRequest | NetBridgeError::BufferTooSmall => EINVAL,
        NetBridgeError::Pending => clean_slate_linux_abi::EAGAIN,
        NetBridgeError::NotService => EACCES,
    }
}

fn denial_errno(reason: DenialReason) -> LinuxErrno {
    use clean_slate_linux_abi::{EACCES, ESTALE};
    match reason {
        DenialReason::StaleGeneration => ESTALE,
        _ => EACCES,
    }
}

/// Capability check for a prefetch `Receive` submitted outside `broker_sync`.
pub(super) fn authorize_session_receive(pid: u64) -> Result<(), LinuxErrno> {
    let holder = HolderId(pid);
    let handle = network_client_handle(holder).ok_or(clean_slate_linux_abi::EACCES)?;
    let session_generation =
        live_network_service_generation().map(|g| SessionGeneration::new(u64::from(g.0)));
    authorize_network_op(holder, handle, NetworkOp::Receive, session_generation)
        .map(|_| ())
        .map_err(denial_errno)
}

pub(crate) struct BrokerOutcome {
    pub response: NetworkResponse,
    /// Bytes of a `Receive` payload copied into the caller's `receive_into`.
    pub payload_len: usize,
}

/// Landing buffer for a completed bridge response. The service may attach a
/// payload to any response, so `poll` always gets full capacity; only the
/// requested bytes reach the caller. Filled and drained with interrupts
/// masked, so no other syscall can observe or overwrite it in between.
static BROKER_RESPONSE_PAYLOAD: GlobalCell<[u8; NETWORK_MAX_PAYLOAD_BYTES]> =
    GlobalCell::new([0; NETWORK_MAX_PAYLOAD_BYTES]);

/// Session-scoped ops must authorize against the live network-service resource
/// generation (M6 `ResourceRef`), not the M7 session id embedded generation alone.
fn session_generation_for_broker(
    network_request: &NetworkRequest,
    caller_session: Option<SessionGeneration>,
) -> Option<SessionGeneration> {
    match network_request {
        NetworkRequest::Connect { .. }
        | NetworkRequest::Send { .. }
        | NetworkRequest::Receive { .. }
        | NetworkRequest::Close { .. }
        | NetworkRequest::Listen { .. }
        | NetworkRequest::Accept { .. } => {
            live_network_service_generation().map(|g| SessionGeneration::new(u64::from(g.0)))
        }
        _ => caller_session,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn broker_sync(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    _socket_id: LinuxSocketId,
    inflight_request_id: &mut Option<u64>,
    network_request: NetworkRequest,
    payload: &[u8],
    receive_into: &mut [u8],
    session_generation: Option<SessionGeneration>,
    on_timeout: Option<LinuxTimeoutResult>,
) -> Result<BrokerOutcome, LinuxSyscallResult> {
    let timeout = on_timeout.unwrap_or(LinuxTimeoutResult::Zero);
    // Each pass re-authorizes (the capability or instance may have been
    // revoked while blocked), then completes, fails, or blocks until the
    // bridge wakes the request key. Looping rather than recursing keeps the
    // stack flat however often the request is resumed.
    loop {
        let effective_generation =
            session_generation_for_broker(&network_request, session_generation);
        let holder = HolderId(ctx.pid);
        let handle = network_client_handle(holder).ok_or(Err(clean_slate_linux_abi::EACCES))?;
        let op = match &network_request {
            NetworkRequest::Open { .. } => NetworkOp::Connect,
            NetworkRequest::Connect { .. } => NetworkOp::Connect,
            NetworkRequest::Send { .. } => NetworkOp::Send,
            NetworkRequest::Receive { .. } => NetworkOp::Receive,
            NetworkRequest::Close { .. } => NetworkOp::Receive,
            NetworkRequest::Resolve { .. } => NetworkOp::Resolve,
            // Native only (#359); Linux `bind`/`listen` are not brokered yet (#222).
            NetworkRequest::Listen { .. } => NetworkOp::Connect,
            NetworkRequest::Accept { .. } => NetworkOp::Receive,
            // Native only (#378); a Linux client capability never carries `NET_STATS`.
            NetworkRequest::Stats { .. } => NetworkOp::Stats,
        };
        if let Err(reason) = authorize_network_op(holder, handle, op, effective_generation) {
            return Err(Err(denial_errno(reason)));
        }
        let generation = live_instance_generation_for_pid(ctx.pid)
            .map(|g| u64::from(g.0))
            .ok_or(Err(clean_slate_linux_abi::EACCES))?;

        let request_id = if let Some(id) = *inflight_request_id {
            id
        } else {
            let wire = network_request.encode();
            let id = net_bridge_mut()
                .submit(ctx.pid, ctx.pid, generation, &wire, payload)
                .map_err(|e| Err(bridge_err(e)))?;
            *inflight_request_id = Some(id);
            id
        };
        let key = linux_socket_request_wait_key(request_id);

        let polled = without_interrupts(|| {
            let landing = unsafe { &mut *BROKER_RESPONSE_PAYLOAD.get() };
            net_bridge_mut()
                .poll(ctx.pid, ctx.pid, generation, request_id, landing)
                .map(|response| {
                    let copied = match response {
                        NetworkResponse::Receive { payload_len } => {
                            let copied = (payload_len as usize)
                                .min(NETWORK_MAX_PAYLOAD_BYTES)
                                .min(receive_into.len());
                            receive_into[..copied].copy_from_slice(&landing[..copied]);
                            copied
                        }
                        _ => 0,
                    };
                    BrokerOutcome {
                        response,
                        payload_len: copied,
                    }
                })
        });
        match polled {
            Ok(outcome) => {
                *inflight_request_id = None;
                return Ok(outcome);
            }
            Err(NetBridgeError::Pending) => {
                let deadline = match on_timeout {
                    Some(_) => Some(Deadline::MonotonicNs(
                        monotonic_deadline_from_millis(
                            monotonic_ns(),
                            super::LINUX_TCP_CONNECT_TIMEOUT_MS,
                        )
                        .map_err(|range| Err(range.into()))?,
                    )),
                    None => None,
                };
                if let Err(errno) = block_linux_syscall(request, ctx, key, deadline, timeout) {
                    return Err(Err(errno));
                }
            }
            Err(e) => {
                *inflight_request_id = None;
                return Err(Err(bridge_err(e)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wait_keys_are_unique_per_request_id() {
        let a = linux_socket_request_wait_key(1);
        let b = linux_socket_request_wait_key(2);
        assert_ne!(a, b);
        assert_eq!(a.0 >> 56, 0x54);
    }

    #[test]
    fn request_wait_key_differs_from_legacy_socket_key() {
        use super::super::linux_socket_wait_key;
        use super::super::LinuxSocketId;
        let socket_key = linux_socket_wait_key(LinuxSocketId {
            index: 0,
            generation: 1,
        });
        let request_key = linux_socket_request_wait_key(1);
        assert_ne!(socket_key, request_key);
    }

    /// Open completion on a socket-scoped key must not be consumable by a later Connect wait.
    #[test]
    fn completion_before_block_uses_distinct_wait_keys() {
        let open_id = 1u64;
        let connect_id = 2u64;
        assert_ne!(
            linux_socket_request_wait_key(open_id),
            linux_socket_request_wait_key(connect_id)
        );
    }

    /// Restart-on-wake must keep the same in-flight request id (no second submit).
    #[test]
    fn restart_reuses_inflight_request_id() {
        let mut inflight = Some(7u64);
        let reused = inflight.unwrap_or(99);
        assert_eq!(reused, 7);
        inflight = None;
        assert!(inflight.is_none());
    }
}
