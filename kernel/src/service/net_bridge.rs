//! Kernel-hosted network bridge: client queue, loopback raw link, CPL3 service seam.

use crate::device::virtio::net::{net_interrupt_stats, InterruptRoute, VirtioNetDevice};
use crate::diagnostics::log::kernel_log_fmt;
use crate::sync::global_cell::GlobalCell;
use clean_slate_network::addr::MacAddr;
use clean_slate_network::buffer::FrameBuf;
use clean_slate_network::device::{DeviceState, LinkProperties, NetworkDeviceError, NetworkLink};
use clean_slate_network::protocol::{NetworkRequest, NetworkResponse, TrustedCaller};
use clean_slate_network::rng::SeedError;
use clean_slate_network::session::SessionGeneration;
use clean_slate_service_fixtures::{
    NetworkServiceBootstrap, NETWORK_DEVICE_ID, NETWORK_MAX_PAYLOAD_BYTES, NETWORK_REQUEST_SLOTS,
    NETWORK_SERVICE_AUX_NO_ENTROPY, NETWORK_SERVICE_AUX_NO_ENTROPY_REASON_MASK,
    NETWORK_SERVICE_RESULT_ERROR,
};
use core::sync::atomic::{AtomicBool, Ordering};

/// Start of the one line logged when the network service fails closed for lack of entropy
/// (#221). It is a guest failure line, so only a lane that requires it accepts it.
pub(crate) const ENTROPY_FAIL_CLOSED_LINE: &str = "[NET ] FAIL no hardware entropy:";

/// Why the network service exited before it started, when the reason is that it could not
/// seed its CSPRNG from RDSEED/RDRAND.
pub(crate) fn entropy_failure(report: &NetworkServiceBootstrap) -> Option<SeedError> {
    if report.result_code != NETWORK_SERVICE_RESULT_ERROR
        || report.aux_status & !NETWORK_SERVICE_AUX_NO_ENTROPY_REASON_MASK
            != NETWORK_SERVICE_AUX_NO_ENTROPY
    {
        return None;
    }
    SeedError::from_code(report.aux_status & NETWORK_SERVICE_AUX_NO_ENTROPY_REASON_MASK)
}

/// Logs [`ENTROPY_FAIL_CLOSED_LINE`] if `report` is a fail-closed entropy exit.
pub(crate) fn log_entropy_failure(report: &NetworkServiceBootstrap) -> bool {
    let Some(error) = entropy_failure(report) else {
        return false;
    };
    kernel_log_fmt(format_args!(
        "{ENTROPY_FAIL_CLOSED_LINE} {}; network service failed closed and did not start\n",
        error.reason()
    ));
    true
}

/// Exit-trap hook for supervised processes: `pid` is leaving through `int 0x80` and its
/// address space is still current, so the network service's bootstrap page is readable.
pub(crate) fn on_exit_trap(pid: u64) {
    let live = crate::service::control::with_service_lifecycle_controller(|controller| {
        controller.live_pid(clean_slate_service_fixtures::NETWORK_SERVICE_ID)
    });
    if live != Some(pid) {
        return;
    }
    if let Ok(report) = crate::mm::user_access::read_user::<NetworkServiceBootstrap>(
        clean_slate_service_fixtures::NETWORK_SERVICE_BOOTSTRAP_ADDRESS,
    ) {
        log_entropy_failure(&report);
    }
}

const LOOPBACK_MAC: MacAddr = MacAddr([0x02, 0x10, 0x77, 0, 0, 1]);
/// Callers the live service may hold state for. A `Live` entry belongs to a registered
/// process, so at most `PROCESS_REGISTRY_CAPACITY` are live; the other half holds exits the
/// service has not acknowledged yet. An exit reuses its holder's entry, so it is never dropped;
/// when every entry is taken, a new caller's first submit fails with `QueueFull` instead.
const NET_HOLDER_SLOTS: usize = 2 * crate::process::PROCESS_REGISTRY_CAPACITY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HolderState {
    Free,
    /// Has submitted to the live service instance and has not exited.
    Live,
    /// Exited; the service has not popped the exit yet.
    ExitPending,
    /// Popped by the service, awaiting `NET_SUBOP_ACK_HOLDER_EXIT`.
    ExitPopped,
}

#[derive(Clone, Copy)]
struct HolderEntry {
    state: HolderState,
    caller: TrustedCaller,
}

impl HolderEntry {
    const fn free() -> Self {
        Self {
            state: HolderState::Free,
            caller: TrustedCaller::new(0, 0, 0),
        }
    }
}

#[derive(Clone, Copy)]
struct RingSlot {
    len: u16,
    bytes: [u8; clean_slate_network::limits::MAX_ETHERNET_FRAME_BYTES],
}

impl RingSlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; clean_slate_network::limits::MAX_ETHERNET_FRAME_BYTES],
        }
    }
}

/// In-kernel loopback [`NetworkLink`] (FakeLink-equivalent until #82).
pub struct KernelLoopbackLink {
    link: LinkProperties,
    state: DeviceState,
    rx: [RingSlot; clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as usize],
    rx_head: u8,
    rx_tail: u8,
    rx_count: u8,
}

/// Host tests never discover a NIC (`ensure_virtio_backend`), so they never leave `Loopback`.
#[cfg_attr(test, allow(dead_code))]
enum RawBackend {
    Loopback,
    Virtio,
    /// A NIC is present but could not be brought up (e.g. no interrupt route):
    /// raw I/O fails closed instead of silently falling back to loopback.
    Failed,
}

impl RawBackend {
    const fn loopback() -> Self {
        Self::Loopback
    }

    const fn name(&self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Virtio => "virtio",
            Self::Failed => "failed",
        }
    }

    fn reset(
        &mut self,
        loopback: &mut KernelLoopbackLink,
        virtio: Option<&mut VirtioNetDevice>,
    ) -> Result<(), NetworkDeviceError> {
        match self {
            Self::Loopback => loopback.reset(),
            Self::Virtio => virtio
                .map(VirtioNetDevice::reset)
                .unwrap_or(Err(NetworkDeviceError::NotReady)),
            Self::Failed => Err(NetworkDeviceError::Poisoned),
        }
    }

    fn geometry(
        &self,
        loopback: &KernelLoopbackLink,
        virtio: Option<&VirtioNetDevice>,
    ) -> LinkProperties {
        match self {
            Self::Loopback => loopback.link(),
            Self::Virtio => virtio
                .map(VirtioNetDevice::link)
                .unwrap_or(LinkProperties::new(LOOPBACK_MAC, false)),
            Self::Failed => LinkProperties::new(LOOPBACK_MAC, false),
        }
    }
}

impl KernelLoopbackLink {
    pub const fn new() -> Self {
        Self {
            link: LinkProperties::new(LOOPBACK_MAC, true),
            state: DeviceState::Ready,
            rx: [RingSlot::empty();
                clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as usize],
            rx_head: 0,
            rx_tail: 0,
            rx_count: 0,
        }
    }

    fn push_rx(&mut self, frame: FrameBuf) -> Result<(), NetworkDeviceError> {
        if self.rx_count as usize >= clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as usize
        {
            return Err(NetworkDeviceError::QueueFull);
        }
        let bytes = frame.as_slice();
        if bytes.len() > clean_slate_network::limits::MAX_ETHERNET_FRAME_BYTES {
            return Err(NetworkDeviceError::Oversized);
        }
        let slot = &mut self.rx[self.rx_tail as usize];
        slot.len = bytes.len() as u16;
        slot.bytes[..bytes.len()].copy_from_slice(bytes);
        self.rx_tail =
            (self.rx_tail + 1) % clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as u8;
        self.rx_count += 1;
        crate::service::net_request_wake::wake_net_service_work();
        Ok(())
    }
}

impl NetworkLink for KernelLoopbackLink {
    fn link(&self) -> LinkProperties {
        self.link
    }

    fn state(&self) -> DeviceState {
        self.state
    }

    fn transmit(&mut self, frame: FrameBuf) -> Result<(), (NetworkDeviceError, FrameBuf)> {
        if self.state != DeviceState::Ready {
            return Err((NetworkDeviceError::NotReady, frame));
        }
        match self.push_rx(frame.clone()) {
            Ok(()) => Ok(()),
            Err(err) => Err((err, frame)),
        }
    }

    fn receive(&mut self) -> Result<Option<FrameBuf>, NetworkDeviceError> {
        if self.rx_count == 0 {
            return Ok(None);
        }
        let slot = &self.rx[self.rx_head as usize];
        let len = slot.len as usize;
        let frame =
            FrameBuf::from_slice(&slot.bytes[..len]).map_err(|_| NetworkDeviceError::Malformed)?;
        self.rx_head =
            (self.rx_head + 1) % clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as u8;
        self.rx_count -= 1;
        Ok(Some(frame))
    }

    fn reset(&mut self) -> Result<(), NetworkDeviceError> {
        self.rx_head = 0;
        self.rx_tail = 0;
        self.rx_count = 0;
        self.state = DeviceState::Ready;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientSlotState {
    Free,
    Pending,
    InService,
    Done,
}

#[derive(Clone, Copy)]
struct ClientSlot {
    state: ClientSlotState,
    client: TrustedCaller,
    request_id: u64,
    request: NetworkRequest,
    payload_len: u32,
    payload: [u8; NETWORK_MAX_PAYLOAD_BYTES],
    response: NetworkResponse,
    response_payload_len: u32,
    response_payload: [u8; NETWORK_MAX_PAYLOAD_BYTES],
    /// The client released its interest: the slot is freed when the service completes it.
    discard_result: bool,
}

impl ClientSlot {
    const fn free() -> Self {
        Self {
            state: ClientSlotState::Free,
            client: TrustedCaller::new(0, 0, 0),
            request_id: 0,
            request: NetworkRequest::Close {
                session: clean_slate_network::session::SessionId::from_raw(0),
            },
            payload_len: 0,
            payload: [0; NETWORK_MAX_PAYLOAD_BYTES],
            response: NetworkResponse::Close,
            response_payload_len: 0,
            response_payload: [0; NETWORK_MAX_PAYLOAD_BYTES],
            discard_result: false,
        }
    }

    /// Resets this slot to [`Self::free`] in place: a by-value `ClientSlot` is ~8 KiB of stack.
    fn release(&mut self) {
        self.state = ClientSlotState::Free;
        self.client = TrustedCaller::new(0, 0, 0);
        self.request_id = 0;
        self.request = NetworkRequest::Close {
            session: clean_slate_network::session::SessionId::from_raw(0),
        };
        self.payload_len = 0;
        self.payload.fill(0);
        self.response = NetworkResponse::Close;
        self.response_payload_len = 0;
        self.response_payload.fill(0);
        self.discard_result = false;
    }
}

/// Upper bound on peer-controlled bad frames (runt/oversized) one `RAW_RECEIVE`
/// skips while looking for a deliverable frame: at most one ring's worth.
const RAW_RECEIVE_SKIP_BUDGET: usize =
    clean_slate_network::limits::MAX_DEVICE_RX_QUEUE_DEPTH as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VirtioRxStats {
    pub delivered: u32,
    /// Peer-controlled bad frames the device recycled without delivering.
    pub dropped_bad_frame: u32,
    pub device_err: u32,
    /// `RAW_TRANSMIT` found every TX slot in flight and had to wait.
    pub tx_ring_full: u32,
}

impl VirtioRxStats {
    const fn zero() -> Self {
        Self {
            delivered: 0,
            dropped_bad_frame: 0,
            device_err: 0,
            tx_ring_full: 0,
        }
    }
}

static RX_DIAGNOSTIC_LOGGED: AtomicBool = AtomicBool::new(false);

pub(crate) struct NetBridge {
    service_pid: u64,
    service_domain: u64,
    session_generation: SessionGeneration,
    loopback: KernelLoopbackLink,
    raw_backend: RawBackend,
    virtio: Option<VirtioNetDevice>,
    virtio_rx_stats: VirtioRxStats,
    slots: [ClientSlot; NETWORK_REQUEST_SLOTS],
    next_request_id: u64,
    inflight_failed: u32,
    holders: [HolderEntry; NET_HOLDER_SLOTS],
    #[cfg(feature = "m7-net-service-self-test")]
    holder_exit_acked_pid: Option<u64>,
}

impl NetBridge {
    const fn new() -> Self {
        Self {
            service_pid: 0,
            service_domain: 0,
            session_generation: SessionGeneration::new(0),
            loopback: KernelLoopbackLink::new(),
            raw_backend: RawBackend::loopback(),
            virtio: None,
            virtio_rx_stats: VirtioRxStats::zero(),
            slots: [ClientSlot::free(); NETWORK_REQUEST_SLOTS],
            next_request_id: 1,
            inflight_failed: 0,
            holders: [HolderEntry::free(); NET_HOLDER_SLOTS],
            #[cfg(feature = "m7-net-service-self-test")]
            holder_exit_acked_pid: None,
        }
    }

    /// Client request slots not yet released (pending, in service, or awaiting pickup).
    #[cfg(feature = "m9-userspace-self-test")]
    pub(crate) fn occupied_request_slots(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.state != ClientSlotState::Free)
            .count()
    }

    /// Request slots the service has taken with `SERVICE_NEXT` but not completed.
    #[cfg(feature = "m9-userspace-self-test")]
    pub(crate) fn in_service_request_slots(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.state == ClientSlotState::InService)
            .count()
    }

    /// Holder exits queued for the service or popped and not yet acknowledged.
    #[cfg(any(test, feature = "m9-userspace-self-test"))]
    pub(crate) fn outstanding_holder_exits(&self) -> usize {
        self.holders
            .iter()
            .filter(|entry| {
                matches!(
                    entry.state,
                    HolderState::ExitPending | HolderState::ExitPopped
                )
            })
            .count()
    }

    /// Holder entries in any non-free state (live callers plus unacknowledged exits).
    #[cfg(feature = "m9-userspace-self-test")]
    pub(crate) fn holder_entries_in_use(&self) -> usize {
        self.holders
            .iter()
            .filter(|entry| entry.state != HolderState::Free)
            .count()
    }

    pub fn register_service_instance(
        &mut self,
        pid: u64,
        domain: u64,
        generation: u64,
    ) -> SessionGeneration {
        self.ensure_virtio_backend();
        // A new instance holds no per-caller state, except for requests still queued for it.
        // Their callers are live processes (exit reclaims a holder's slots), so they fit.
        self.holders = [HolderEntry::free(); NET_HOLDER_SLOTS];
        for index in 0..self.slots.len() {
            if self.slots[index].state == ClientSlotState::Pending {
                let admitted = self.admit_holder(self.slots[index].client);
                debug_assert!(admitted.is_ok(), "queued callers exceed NET_HOLDER_SLOTS");
            }
        }
        let _ = self
            .raw_backend
            .reset(&mut self.loopback, self.virtio.as_mut());
        #[cfg(feature = "m7-net-service-self-test")]
        {
            self.holder_exit_acked_pid = None;
        }
        self.service_pid = pid;
        self.service_domain = domain;
        self.session_generation = SessionGeneration::new(generation);
        self.session_generation
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn install_virtio_backend(&mut self, device: VirtioNetDevice) {
        let mac = device.link().mac;
        self.virtio = Some(device);
        self.raw_backend = RawBackend::Virtio;
        kernel_log_fmt(format_args!(
            "[NET ] raw backend=virtio mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
            mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5],
        ));
    }

    /// No NIC keeps the loopback backend; a NIC that cannot be brought up
    /// (including one without any interrupt route) fails the raw backend closed.
    fn ensure_virtio_backend(&mut self) {
        #[cfg(not(test))]
        {
            if !matches!(self.raw_backend, RawBackend::Loopback) {
                return;
            }
            let sinks = crate::device::virtio::net::NetInterruptSinks {
                rx: crate::service::net_request_wake::wake_net_service_work,
                tx: crate::service::net_request_wake::wake_net_tx_space,
            };
            match VirtioNetDevice::discover(sinks) {
                Ok(device) => self.install_virtio_backend(device),
                Err(reason) if reason == crate::device::virtio::net::VIRTIO_NET_NOT_FOUND => {}
                Err(reason) => {
                    kernel_log_fmt(format_args!("[NET ] virtio init failed: {reason}\n"));
                    self.raw_backend = RawBackend::Failed;
                }
            }
        }
    }

    #[allow(dead_code)]
    pub fn session_generation(&self) -> SessionGeneration {
        self.session_generation
    }

    pub fn service_pid(&self) -> u64 {
        self.service_pid
    }

    #[cfg(feature = "m7-net-service-self-test")]
    pub fn inflight_failed(&self) -> u32 {
        self.inflight_failed
    }

    /// `(pending, in_service)` request counts held by client `pid`.
    #[cfg(feature = "m7-net-service-self-test")]
    pub fn unfinished_requests_for(&self, pid: u64) -> (usize, usize) {
        self.slots
            .iter()
            .filter(|slot| slot.client.pid == pid)
            .fold((0, 0), |(pending, in_service), slot| match slot.state {
                ClientSlotState::Pending => (pending + 1, in_service),
                ClientSlotState::InService => (pending, in_service + 1),
                _ => (pending, in_service),
            })
    }

    #[allow(dead_code)]
    pub fn clear_inflight_failed(&mut self) {
        self.inflight_failed = 0;
    }

    pub fn is_live_service(&self, pid: u64) -> bool {
        self.service_pid != 0 && self.service_pid == pid
    }

    fn trusted_caller(&self, pid: u64, domain: u64, instance_generation: u64) -> TrustedCaller {
        TrustedCaller::new(pid, domain, instance_generation)
    }

    /// Records `caller` as a holder the service may keep state for. Idempotent for a live caller.
    fn admit_holder(&mut self, caller: TrustedCaller) -> Result<(), NetBridgeError> {
        if self
            .holders
            .iter()
            .any(|entry| entry.state == HolderState::Live && entry.caller == caller)
        {
            return Ok(());
        }
        let entry = self
            .holders
            .iter_mut()
            .find(|entry| entry.state == HolderState::Free)
            .ok_or(NetBridgeError::QueueFull)?;
        *entry = HolderEntry {
            state: HolderState::Live,
            caller,
        };
        Ok(())
    }

    /// Whether the service holds state for the caller `(pid, instance_generation)`: a live
    /// holder, or one whose exit the service has not acknowledged yet.
    pub fn serves_holder(&self, pid: u64, instance_generation: u64) -> bool {
        self.holders.iter().any(|entry| {
            entry.state != HolderState::Free
                && entry.caller.pid == pid
                && entry.caller.instance_generation == instance_generation
        })
    }

    /// Marks every live entry of `pid` exited. Needs no allocation, so it cannot fail.
    pub fn mark_holder_exit(&mut self, pid: u64) -> usize {
        let mut marked = 0usize;
        for entry in &mut self.holders {
            if entry.state == HolderState::Live && entry.caller.pid == pid {
                entry.state = HolderState::ExitPending;
                marked += 1;
            }
        }
        if marked > 0 {
            crate::service::net_request_wake::wake_net_service_work();
        }
        marked
    }

    #[cfg(feature = "m7-net-service-self-test")]
    pub fn holder_exit_acked_for(&self, pid: u64) -> bool {
        self.holder_exit_acked_pid == Some(pid)
    }

    /// Next exit for the service. An exit popped but not yet acknowledged is returned again,
    /// so a second pop cannot orphan it.
    pub fn pop_holder_exit(&mut self) -> Option<TrustedCaller> {
        if let Some(entry) = self
            .holders
            .iter()
            .find(|entry| entry.state == HolderState::ExitPopped)
        {
            return Some(entry.caller);
        }
        let entry = self
            .holders
            .iter_mut()
            .find(|entry| entry.state == HolderState::ExitPending)?;
        entry.state = HolderState::ExitPopped;
        Some(entry.caller)
    }

    pub fn ack_holder_exit(
        &mut self,
        service_pid: u64,
        sessions: u64,
        pending: u64,
    ) -> Result<(), NetBridgeError> {
        if !self.is_live_service(service_pid) {
            return Err(NetBridgeError::NotService);
        }
        let entry = self
            .holders
            .iter_mut()
            .find(|entry| entry.state == HolderState::ExitPopped)
            .ok_or(NetBridgeError::InvalidRequest)?;
        let caller = entry.caller;
        *entry = HolderEntry::free();
        kernel_log_fmt(format_args!(
            "[NET ] holder exit reclaimed sessions={sessions} pending={pending}\n"
        ));
        #[cfg(feature = "m7-net-service-self-test")]
        {
            self.holder_exit_acked_pid = Some(caller.pid);
            crate::selftest::m7_net_service::on_holder_exit_acked(caller.pid, sessions, pending);
        }
        #[cfg(not(feature = "m7-net-service-self-test"))]
        let _ = caller;
        Ok(())
    }

    pub fn submit(
        &mut self,
        pid: u64,
        domain: u64,
        instance_generation: u64,
        request_wire: &[u8; 64],
        payload: &[u8],
    ) -> Result<u64, NetBridgeError> {
        let request =
            NetworkRequest::decode(request_wire).map_err(|_| NetBridgeError::InvalidRequest)?;
        let slot_index = self
            .slots
            .iter()
            .position(|slot| slot.state == ClientSlotState::Free)
            .ok_or(NetBridgeError::QueueFull)?;
        let caller = self.trusted_caller(pid, domain, instance_generation);
        self.admit_holder(caller)?;
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        let slot = &mut self.slots[slot_index];
        slot.release();
        slot.state = ClientSlotState::Pending;
        slot.client = caller;
        slot.request_id = request_id;
        slot.request = request;
        let copy_len = payload.len().min(NETWORK_MAX_PAYLOAD_BYTES);
        slot.payload[..copy_len].copy_from_slice(&payload[..copy_len]);
        slot.payload_len = copy_len as u32;
        crate::service::net_request_wake::wake_net_service_work();
        Ok(request_id)
    }

    pub fn poll(
        &mut self,
        pid: u64,
        domain: u64,
        instance_generation: u64,
        request_id: u64,
        out_payload: &mut [u8],
    ) -> Result<NetworkResponse, NetBridgeError> {
        let caller = self.trusted_caller(pid, domain, instance_generation);
        let index = self
            .slots
            .iter()
            .position(|slot| slot.request_id == request_id)
            .ok_or(NetBridgeError::InvalidRequest)?;
        let slot = &self.slots[index];
        if slot.client != caller {
            return Err(NetBridgeError::Unauthorized);
        }
        match slot.state {
            ClientSlotState::Pending | ClientSlotState::InService => Err(NetBridgeError::Pending),
            ClientSlotState::Done => {
                let slot = &self.slots[index];
                let len = slot.response_payload_len as usize;
                if len > out_payload.len() {
                    return Err(NetBridgeError::BufferTooSmall);
                }
                out_payload[..len].copy_from_slice(&slot.response_payload[..len]);
                let response = slot.response;
                self.slots[index].release();
                Ok(response)
            }
            ClientSlotState::Free => Err(NetBridgeError::InvalidRequest),
        }
    }

    /// Whether the caller's `request_id` has completed, without consuming it (#353
    /// `NET_SUBOP_WAIT`).
    pub fn request_done(
        &self,
        pid: u64,
        domain: u64,
        instance_generation: u64,
        request_id: u64,
    ) -> Result<bool, NetBridgeError> {
        let caller = self.trusted_caller(pid, domain, instance_generation);
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.state != ClientSlotState::Free && slot.request_id == request_id)
            .ok_or(NetBridgeError::InvalidRequest)?;
        if slot.client != caller {
            return Err(NetBridgeError::Unauthorized);
        }
        Ok(slot.state == ClientSlotState::Done)
    }

    pub(crate) fn net_service_has_work(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.state == ClientSlotState::Pending)
            || self
                .holders
                .iter()
                .any(|entry| entry.state == HolderState::ExitPending)
    }

    /// The client no longer wants `request_id`'s response (e.g. its socket was released):
    /// a completed slot is freed now; an outstanding one is still serviced (a fire-and-forget
    /// `Close` must reach the service) and freed on completion instead of lingering `Done`.
    pub fn discard_result(
        &mut self,
        pid: u64,
        domain: u64,
        instance_generation: u64,
        request_id: u64,
    ) -> Result<(), NetBridgeError> {
        let caller = self.trusted_caller(pid, domain, instance_generation);
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.state != ClientSlotState::Free && slot.request_id == request_id)
            .ok_or(NetBridgeError::InvalidRequest)?;
        if slot.client != caller {
            return Err(NetBridgeError::Unauthorized);
        }
        if slot.state == ClientSlotState::Done {
            slot.release();
        } else {
            slot.discard_result = true;
        }
        Ok(())
    }

    /// Frees `request_id` of a socket whose network instance is gone, so no replacement
    /// instance serves it. A request still in service (none is once the instance's death was
    /// handled) only has its result discarded. Only Linux sockets have such requests (#441).
    #[cfg(clean_slate_linux)]
    pub fn drop_request_for_lost_instance(
        &mut self,
        pid: u64,
        domain: u64,
        instance_generation: u64,
        request_id: u64,
    ) {
        let caller = self.trusted_caller(pid, domain, instance_generation);
        let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.state != ClientSlotState::Free
                && slot.request_id == request_id
                && slot.client == caller
        }) else {
            return;
        };
        if slot.state == ClientSlotState::InService {
            slot.discard_result = true;
        } else {
            slot.release();
        }
    }

    /// #405: `pid`'s client capability was revoked with the instance that went away, and no
    /// later instance knows the sessions its requests name. Fails each request still waiting
    /// for service with `NetworkError::Reset`, as [`Self::shutdown_service`] does, and wakes its
    /// waiter: the wait then fails its capability check at once, instead of waiting for the next
    /// instance to answer for a session it never had. The failed request stays for the client
    /// to poll or discard with its reissued capability. Returns the number failed.
    pub fn fail_requests_of_revoked_client(&mut self, pid: u64) -> usize {
        let mut failed = 0usize;
        for slot in &mut self.slots {
            if slot.client.pid != pid
                || !matches!(
                    slot.state,
                    ClientSlotState::Pending | ClientSlotState::InService
                )
            {
                continue;
            }
            if slot.discard_result {
                slot.release();
                continue;
            }
            slot.response = NetworkResponse::Error {
                code: clean_slate_network::error::NetworkError::Reset.code(),
            };
            slot.response_payload_len = 0;
            slot.state = ClientSlotState::Done;
            crate::service::net_request_wake::notify_net_request_complete(slot.request_id);
            failed += 1;
        }
        failed
    }

    pub fn service_next(&mut self) -> Option<(u64, NetworkRequest, u32, TrustedCaller)> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.state == ClientSlotState::Pending)?;
        self.slots[index].state = ClientSlotState::InService;
        let slot = &self.slots[index];
        Some((slot.request_id, slot.request, slot.payload_len, slot.client))
    }

    pub fn service_complete(
        &mut self,
        request_id: u64,
        response: NetworkResponse,
        payload: &[u8],
    ) -> Result<(), NetBridgeError> {
        let index = self
            .slots
            .iter()
            .position(|slot| {
                slot.request_id == request_id && slot.state == ClientSlotState::InService
            })
            .ok_or(NetBridgeError::InvalidRequest)?;
        let len = payload.len().min(NETWORK_MAX_PAYLOAD_BYTES);
        if self.slots[index].discard_result {
            self.slots[index].release();
            return Ok(());
        }
        let slot = &mut self.slots[index];
        slot.response = response;
        slot.response_payload_len = len as u32;
        slot.response_payload[..len].copy_from_slice(&payload[..len]);
        slot.state = ClientSlotState::Done;
        Ok(())
    }

    pub fn service_payload(&self, request_id: u64) -> Option<&[u8]> {
        let slot = self.slots.iter().find(|s| s.request_id == request_id)?;
        Some(&slot.payload[..slot.payload_len as usize])
    }

    pub fn reclaim_for_holder(&mut self, pid: u64) -> usize {
        let mut reclaimed = 0usize;
        for slot in &mut self.slots {
            if slot.state != ClientSlotState::Free && slot.client.pid == pid {
                slot.release();
                reclaimed += 1;
            }
        }
        reclaimed
    }

    pub fn shutdown_service(&mut self) -> u32 {
        let mut failed = 0u32;
        for slot in &mut self.slots {
            if slot.state == ClientSlotState::Pending || slot.state == ClientSlotState::InService {
                if slot.discard_result {
                    slot.release();
                    continue;
                }
                slot.response = NetworkResponse::Error {
                    code: clean_slate_network::error::NetworkError::Reset.code(),
                };
                slot.response_payload_len = 0;
                slot.state = ClientSlotState::Done;
                // Clients block in `NET_SUBOP_POLL` on the completion key without a deadline.
                crate::service::net_request_wake::notify_net_request_complete(slot.request_id);
                failed += 1;
            }
        }
        self.inflight_failed = self.inflight_failed.saturating_add(failed);
        self.log_virtio_rx_diagnostic_once("service-shutdown");
        self.service_pid = 0;
        let _ = self
            .raw_backend
            .reset(&mut self.loopback, self.virtio.as_mut());
        failed
    }

    /// Teardown: the raw link is no longer bound to the gone instance's pid. Queued requests
    /// wait for the next instance's registration.
    pub fn unbind_service_pid(&mut self) {
        self.service_pid = 0;
    }

    pub fn requeue_in_service(&mut self) -> usize {
        let mut requeued = 0usize;
        for slot in &mut self.slots {
            if slot.state == ClientSlotState::InService {
                slot.state = ClientSlotState::Pending;
                requeued += 1;
            }
        }
        if requeued > 0 {
            crate::service::net_request_wake::wake_net_service_work();
        }
        requeued
    }

    pub fn raw_transmit(
        &mut self,
        service_pid: u64,
        frame: FrameBuf,
    ) -> Result<(), NetworkDeviceError> {
        if !self.is_live_service(service_pid) {
            return Err(NetworkDeviceError::NotReady);
        }
        let result = match &mut self.raw_backend {
            RawBackend::Loopback => self.loopback.transmit(frame).map_err(|(err, _)| err),
            RawBackend::Virtio => match self.virtio.as_mut() {
                Some(device) => device.transmit_slice(frame.as_slice()),
                None => Err(NetworkDeviceError::NotReady),
            },
            RawBackend::Failed => Err(NetworkDeviceError::Poisoned),
        };
        if result == Err(NetworkDeviceError::QueueFull) {
            self.virtio_rx_stats.tx_ring_full = self.virtio_rx_stats.tx_ring_full.saturating_add(1);
        }
        result
    }

    /// One-shot virtio interrupt/RX accounting line (first device error or
    /// service shutdown, whichever comes first).
    pub(crate) fn log_virtio_rx_diagnostic_once(&self, reason: &'static str) {
        let Some(device) = self.virtio.as_ref() else {
            return;
        };
        if RX_DIAGNOSTIC_LOGGED
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let (used_idx, last_used) = device.rx_ring_snapshot();
        let (mode, vector) = match device.interrupt_route() {
            InterruptRoute::Msix { rx_vector, .. } => ("msix", rx_vector),
            InterruptRoute::Intx { vector, .. } => ("intx", vector),
        };
        let interrupts = net_interrupt_stats();
        let stats = self.virtio_rx_stats;
        kernel_log_fmt(format_args!(
            "[NET ] rx-diag reason={reason} mode={mode} vector={vector} rx_irq={} tx_irq={} \
             spurious_irq={} unhandled_irq={} used={used_idx} last={last_used} del={} drop={} \
             err={} tx_full={}\n",
            interrupts.rx,
            interrupts.tx,
            interrupts.spurious,
            crate::interrupt::irq::unhandled_device_interrupts(),
            stats.delivered,
            stats.dropped_bad_frame,
            stats.device_err,
            stats.tx_ring_full,
        ));
    }

    /// Pull the next deliverable frame from the NIC in thread context. Bad
    /// frames from the peer are recycled by the device and counted; device
    /// faults surface as errors.
    fn receive_virtio_frame(&mut self) -> Result<Option<FrameBuf>, NetworkDeviceError> {
        let Some(device) = self.virtio.as_mut() else {
            return Err(NetworkDeviceError::NotReady);
        };
        // `received` is returned as-is rather than re-wrapped per arm: each `FrameBuf` move
        // costs a frame-sized stack slot in debug builds.
        for _ in 0..RAW_RECEIVE_SKIP_BUDGET {
            let received = device.receive();
            match &received {
                Ok(Some(_)) => {
                    self.virtio_rx_stats.delivered =
                        self.virtio_rx_stats.delivered.saturating_add(1);
                    return received;
                }
                Ok(None) => return received,
                Err(NetworkDeviceError::Malformed | NetworkDeviceError::Oversized)
                    if device.state() == DeviceState::Ready =>
                {
                    self.virtio_rx_stats.dropped_bad_frame =
                        self.virtio_rx_stats.dropped_bad_frame.saturating_add(1);
                }
                Err(_) => {
                    self.virtio_rx_stats.device_err =
                        self.virtio_rx_stats.device_err.saturating_add(1);
                    self.log_virtio_rx_diagnostic_once("device-error");
                    return received;
                }
            }
        }
        Ok(None)
    }

    pub fn raw_receive(
        &mut self,
        service_pid: u64,
    ) -> Result<Option<FrameBuf>, NetworkDeviceError> {
        if !self.is_live_service(service_pid) {
            return Err(NetworkDeviceError::NotReady);
        }
        match self.raw_backend {
            RawBackend::Loopback => self.loopback.receive(),
            RawBackend::Virtio => self.receive_virtio_frame(),
            RawBackend::Failed => Err(NetworkDeviceError::Poisoned),
        }
    }

    /// Whether a `RAW_RECEIVE` would find a frame (or a completion to consume) now.
    /// Caller masks interrupts so this check and a following block see one state.
    pub(crate) fn raw_rx_ready(&mut self) -> bool {
        if self.service_pid == 0 {
            return false;
        }
        match self.raw_backend {
            RawBackend::Loopback => self.loopback.rx_count > 0,
            RawBackend::Virtio => self
                .virtio
                .as_ref()
                .is_some_and(VirtioNetDevice::rx_completion_pending),
            RawBackend::Failed => false,
        }
    }

    /// The device behind the network service's raw link: `loopback` when no NIC was found.
    pub fn raw_backend_name(&self) -> &'static str {
        self.raw_backend.name()
    }

    pub fn raw_geometry(&self, service_pid: u64) -> LinkProperties {
        if self.is_live_service(service_pid) {
            self.raw_backend
                .geometry(&self.loopback, self.virtio.as_ref())
        } else {
            LinkProperties::new(LOOPBACK_MAC, false)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetBridgeError {
    QueueFull,
    InvalidRequest,
    Unauthorized,
    Pending,
    BufferTooSmall,
    NotService,
}

static NET_BRIDGE: GlobalCell<NetBridge> = GlobalCell::new(NetBridge::new());

pub(crate) fn net_bridge_mut() -> &'static mut NetBridge {
    unsafe { &mut *NET_BRIDGE.get() }
}

pub(crate) fn recover_net_queue_for_service_holder_exit(service_pid: u64) {
    if net_bridge_mut().service_pid() != service_pid {
        return;
    }
    let requeued = net_bridge_mut().requeue_in_service();
    if requeued > 0 {
        kernel_log_fmt(format_args!(
            "[NET ] requeued in-service={requeued} service_pid={service_pid}\n"
        ));
    }
    net_bridge_mut().unbind_service_pid();
    on_service_instance_gone();
}

/// #218 S7: the instance behind the bridge is gone. Linux sockets opened against it become
/// unusable and their waiters are woken; client capabilities derived from a `NetworkClient`
/// entitlement are revoked until the next instance registers. Runs after the bridge has
/// failed or requeued the instance's requests, so a lost socket's requests can be freed.
fn on_service_instance_gone() {
    #[cfg(clean_slate_linux)]
    crate::process::linux_socket::on_network_instance_gone();
    let mut failed = 0usize;
    crate::capability::network::on_network_instance_gone(|holder| {
        failed += net_bridge_mut().fail_requests_of_revoked_client(holder.0);
    });
    if failed > 0 {
        kernel_log_fmt(format_args!(
            "[NET ] client requests reset count={failed} reason=instance-gone\n"
        ));
    }
}

pub(crate) fn reclaim_net_requests_for_holder(pid: u64) -> usize {
    let reclaimed = net_bridge_mut().reclaim_for_holder(pid);
    if reclaimed > 0 {
        kernel_log_fmt(format_args!(
            "[NET ] queue reclaimed holder={pid} requests={reclaimed}\n"
        ));
    }
    reclaimed
}

/// Queues the service's cleanup for `process_id` if it ever submitted to the live instance.
pub(crate) fn notify_holder_exit_for_process(process_id: u64) {
    net_bridge_mut().mark_holder_exit(process_id);
}

pub(crate) fn shutdown_net_service_instance() -> u32 {
    let failed = net_bridge_mut().shutdown_service();
    on_service_instance_gone();
    failed
}

#[allow(dead_code)]
pub(crate) fn network_device_id() -> u64 {
    NETWORK_DEVICE_ID
}

pub(crate) fn log_network_denied(pid: u64) {
    kernel_log_fmt(format_args!(
        "[NET ] denied pid={pid} reason=no-authority\n"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_network::session::SocketKind;
    use clean_slate_service_fixtures::NETWORK_SERVICE_MODE_ACCEPTANCE;

    #[test]
    fn entropy_failure_is_decoded_only_from_a_fail_closed_exit() {
        let report = |result_code, aux_status| NetworkServiceBootstrap {
            result_code,
            aux_status,
            ..NetworkServiceBootstrap::new(NETWORK_SERVICE_MODE_ACCEPTANCE, 1)
        };
        for error in [
            SeedError::Unavailable,
            SeedError::Exhausted,
            SeedError::Unhealthy,
        ] {
            let exit = report(
                NETWORK_SERVICE_RESULT_ERROR,
                NETWORK_SERVICE_AUX_NO_ENTROPY | error.code(),
            );
            assert_eq!(entropy_failure(&exit), Some(error));
        }
        assert_eq!(
            entropy_failure(&report(
                NETWORK_SERVICE_RESULT_ERROR,
                NETWORK_SERVICE_AUX_NO_ENTROPY
            )),
            None
        );
        assert_eq!(
            entropy_failure(&report(
                NETWORK_SERVICE_RESULT_ERROR,
                SeedError::Unavailable.code()
            )),
            None
        );
        assert_eq!(
            entropy_failure(&report(
                clean_slate_service_fixtures::NETWORK_SERVICE_RESULT_OK,
                NETWORK_SERVICE_AUX_NO_ENTROPY | SeedError::Unavailable.code()
            )),
            None
        );
    }

    #[test]
    fn loopback_transmit_receive_round_trip() {
        let mut link = KernelLoopbackLink::new();
        let frame = FrameBuf::from_slice(b"ping").unwrap();
        link.transmit(frame).unwrap();
        let received = link.receive().unwrap().expect("frame");
        assert_eq!(received.as_slice(), b"ping");
    }

    #[test]
    fn bridge_submit_poll_without_service_leaves_pending() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let open = NetworkRequest::Open {
            kind: SocketKind::Udp,
        }
        .encode();
        let id = bridge.submit(20, 1, 1, &open, &[]).unwrap();
        let mut payload = [0u8; 64];
        assert!(matches!(
            bridge.poll(20, 1, 1, id, &mut payload),
            Err(NetBridgeError::Pending)
        ));
    }

    #[test]
    fn bridge_poll_rejects_replacement_process_generation() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let open = NetworkRequest::Open {
            kind: SocketKind::Udp,
        }
        .encode();
        let id = bridge.submit(20, 20, 1, &open, &[]).unwrap();
        let mut payload = [0u8; 64];
        assert!(matches!(
            bridge.poll(20, 20, 2, id, &mut payload),
            Err(NetBridgeError::Unauthorized)
        ));
    }

    fn open_wire() -> [u8; 64] {
        NetworkRequest::Open {
            kind: SocketKind::Udp,
        }
        .encode()
    }

    /// Submits, has the service complete, and collects one request for `pid`, leaving the
    /// caller admitted with no request slot held.
    fn round_trip(bridge: &mut NetBridge, pid: u64, generation: u64) {
        let id = bridge
            .submit(pid, pid, generation, &open_wire(), &[])
            .unwrap();
        let (taken, ..) = bridge.service_next().unwrap();
        assert_eq!(taken, id);
        bridge
            .service_complete(id, NetworkResponse::Connect, &[])
            .unwrap();
        let mut payload = [0u8; 64];
        bridge.poll(pid, pid, generation, id, &mut payload).unwrap();
    }

    /// Completions that land before the client polls, and requests failed by a service
    /// shutdown, must not fill the pending-wake table that `NativeOutcome` waiters (the net
    /// service's `WAIT_WORK`) rely on (#287).
    #[test]
    fn request_completions_before_poll_leave_the_pending_wake_table_free() {
        use crate::sched::wait::{consume_pending_wake_for_tests, pending_wake_keys_for_tests};
        use crate::sched::wait::{WaitKey, MAX_WAITERS};
        let is_request_key = |key: u64| key >> 56 == 0x54;
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let mut payload = [0u8; 64];
        for _ in 0..2 * MAX_WAITERS {
            let id = bridge.submit(20, 20, 1, &open_wire(), &[]).unwrap();
            let (taken, ..) = bridge.service_next().unwrap();
            bridge
                .service_complete(taken, NetworkResponse::Connect, &[])
                .unwrap();
            #[cfg(clean_slate_linux)]
            crate::process::linux_socket::deliver_prefetch_receive(taken);
            #[cfg(not(clean_slate_linux))]
            crate::service::net_request_wake::notify_net_request_complete(taken);
            bridge.poll(20, 20, 1, id, &mut payload).unwrap();
        }
        for _ in 0..2 * MAX_WAITERS {
            bridge.register_service_instance(10, 1, 3);
            let id = bridge.submit(21, 21, 1, &open_wire(), &[]).unwrap();
            assert_eq!(bridge.shutdown_service(), 1);
            bridge.poll(21, 21, 1, id, &mut payload).unwrap();
        }
        let recorded: Vec<u64> = pending_wake_keys_for_tests()
            .into_iter()
            .filter(|&key| is_request_key(key))
            .collect();
        assert!(
            recorded.is_empty(),
            "request keys hold pending-wake slots: {recorded:#x?}"
        );

        crate::service::net_request_wake::wake_net_service_work();
        assert!(
            consume_pending_wake_for_tests(WaitKey(0x55 << 56)),
            "the net service's WAIT_WORK wake was dropped"
        );
    }

    /// #405: a revoked client's requests fail with a reset when its instance goes, whether queued
    /// or requeued from service, and stay for it to poll; other clients' requests and results
    /// the client already discarded are not reported to it.
    #[test]
    fn a_revoked_clients_requests_fail_with_a_reset_and_wait_for_its_poll() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let served = bridge.submit(20, 20, 1, &open_wire(), &[]).unwrap();
        let (taken, ..) = bridge.service_next().unwrap();
        assert_eq!(taken, served);
        let queued = bridge.submit(20, 20, 1, &open_wire(), &[]).unwrap();
        let discarded = bridge.submit(20, 20, 1, &open_wire(), &[]).unwrap();
        bridge.discard_result(20, 20, 1, discarded).unwrap();
        let other = bridge.submit(21, 21, 1, &open_wire(), &[]).unwrap();
        // The instance faults: what it had in service goes back to the queue first.
        assert_eq!(bridge.requeue_in_service(), 1);
        bridge.unbind_service_pid();

        assert_eq!(bridge.fail_requests_of_revoked_client(20), 2);
        let mut payload = [0u8; 64];
        for id in [served, queued] {
            assert_eq!(bridge.request_done(20, 20, 1, id), Ok(true));
            assert_eq!(
                bridge.poll(20, 20, 1, id, &mut payload),
                Ok(NetworkResponse::Error {
                    code: clean_slate_network::error::NetworkError::Reset.code()
                })
            );
        }
        assert!(bridge.request_done(20, 20, 1, discarded).is_err());
        assert_eq!(bridge.request_done(21, 21, 1, other), Ok(false));
        assert_eq!(bridge.fail_requests_of_revoked_client(20), 0);
    }

    /// #419: a reset request the client never polls is freed by its discard, which only its own
    /// pid and generation can make.
    #[test]
    fn a_reset_request_is_freed_by_its_clients_discard_alone() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let id = bridge.submit(20, 20, 1, &open_wire(), &[]).unwrap();
        bridge.service_next().unwrap();
        bridge.requeue_in_service();
        bridge.unbind_service_pid();
        assert_eq!(bridge.fail_requests_of_revoked_client(20), 1);
        assert!(bridge.discard_result(21, 21, 1, id).is_err(), "another pid");
        assert!(
            bridge.discard_result(20, 20, 2, id).is_err(),
            "a later process"
        );
        assert_eq!(bridge.request_done(20, 20, 1, id), Ok(true));
        bridge.discard_result(20, 20, 1, id).unwrap();
        assert!(
            bridge.request_done(20, 20, 1, id).is_err(),
            "the slot is free"
        );
    }

    fn drain_exits(bridge: &mut NetBridge, service_pid: u64) -> Vec<TrustedCaller> {
        let mut exits = Vec::new();
        while let Some(caller) = bridge.pop_holder_exit() {
            exits.push(caller);
            bridge.ack_holder_exit(service_pid, 0, 0).unwrap();
        }
        exits
    }

    #[test]
    fn holder_exit_preserves_original_trusted_caller_generation() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        bridge.submit(20, 20, 7, &open_wire(), &[]).unwrap();
        assert_eq!(bridge.reclaim_for_holder(20), 1);
        assert_eq!(bridge.mark_holder_exit(20), 1);
        assert_eq!(
            bridge.pop_holder_exit(),
            Some(TrustedCaller::new(20, 20, 7))
        );
    }

    #[test]
    fn the_service_serves_a_holder_until_it_acknowledges_the_exit() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        assert!(!bridge.serves_holder(20, 7));
        bridge.submit(20, 20, 7, &open_wire(), &[]).unwrap();
        assert!(bridge.serves_holder(20, 7));
        assert!(!bridge.serves_holder(20, 8), "another instance of the pid");
        assert_eq!(bridge.mark_holder_exit(20), 1);
        assert!(bridge.serves_holder(20, 7), "exit not yet taken");
        assert_eq!(drain_exits(&mut bridge, 10).len(), 1);
        assert!(!bridge.serves_holder(20, 7));
    }

    #[test]
    fn more_simultaneous_holder_exits_than_the_old_queue_are_all_delivered() {
        const OLD_QUEUE_CAPACITY: usize = 8;
        let holders = OLD_QUEUE_CAPACITY + 4;
        assert!(holders <= NET_HOLDER_SLOTS);
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        for pid in 100..100 + holders as u64 {
            round_trip(&mut bridge, pid, pid + 1);
        }
        for pid in 100..100 + holders as u64 {
            assert_eq!(bridge.mark_holder_exit(pid), 1);
        }
        assert_eq!(bridge.outstanding_holder_exits(), holders);
        assert!(bridge.net_service_has_work());

        let mut exits = drain_exits(&mut bridge, 10);
        exits.sort_by_key(|caller| caller.pid);
        let expected: Vec<_> = (100..100 + holders as u64)
            .map(|pid| TrustedCaller::new(pid, pid, pid + 1))
            .collect();
        assert_eq!(exits, expected);
        assert_eq!(bridge.outstanding_holder_exits(), 0);
        assert!(!bridge.net_service_has_work());
    }

    #[test]
    fn full_holder_table_refuses_new_callers_without_losing_exits() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        let slots = NET_HOLDER_SLOTS as u64;
        for pid in 100..100 + slots {
            round_trip(&mut bridge, pid, 1);
            bridge.mark_holder_exit(pid);
        }
        assert!(matches!(
            bridge.submit(500, 500, 1, &open_wire(), &[]),
            Err(NetBridgeError::QueueFull)
        ));
        assert!(bridge
            .slots
            .iter()
            .all(|slot| slot.state == ClientSlotState::Free));

        let exits = drain_exits(&mut bridge, 10);
        assert_eq!(exits.len(), NET_HOLDER_SLOTS);
        bridge.submit(500, 500, 1, &open_wire(), &[]).unwrap();
    }

    #[test]
    fn unacknowledged_pop_is_redelivered_not_orphaned() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        round_trip(&mut bridge, 20, 1);
        round_trip(&mut bridge, 21, 1);
        bridge.mark_holder_exit(20);
        bridge.mark_holder_exit(21);
        let first = bridge.pop_holder_exit().unwrap();
        assert_eq!(bridge.pop_holder_exit(), Some(first));
        bridge.ack_holder_exit(10, 0, 0).unwrap();
        let second = bridge.pop_holder_exit().unwrap();
        assert_ne!(second, first);
        bridge.ack_holder_exit(10, 0, 0).unwrap();
        assert_eq!(bridge.pop_holder_exit(), None);
        assert!(bridge.ack_holder_exit(10, 0, 0).is_err());
    }

    #[test]
    fn exit_of_a_holder_that_never_submitted_queues_nothing() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        assert_eq!(bridge.mark_holder_exit(20), 0);
        assert_eq!(bridge.pop_holder_exit(), None);
    }

    #[test]
    fn service_restart_keeps_callers_of_still_queued_requests() {
        let mut bridge = NetBridge::new();
        bridge.register_service_instance(10, 1, 3);
        round_trip(&mut bridge, 20, 1);
        bridge.submit(21, 21, 1, &open_wire(), &[]).unwrap();
        bridge.register_service_instance(11, 1, 4);
        assert_eq!(bridge.mark_holder_exit(20), 0);
        assert_eq!(bridge.mark_holder_exit(21), 1);
        assert_eq!(
            bridge.pop_holder_exit(),
            Some(TrustedCaller::new(21, 21, 1))
        );
    }
}
