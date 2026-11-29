#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::boxed::Box;
use clean_slate_capability::syscall_abi::{
    SYSCALL_EACCES, SYSCALL_ESTALE, SYSCALL_NR_NETWORK_CAPABILITY, SYSCALL_NR_NETWORK_REQUEST,
};
use clean_slate_capability::{NetDestination, NetTransport, Rights};
use clean_slate_native_abi::clock::{
    decode_wall, CLOCK_SUBOP_WALL, NANOS_PER_SECOND, SYSCALL_NR_CLOCK,
};
use clean_slate_native_abi::service_ready::SYSCALL_NR_SERVICE_READY;
use clean_slate_native_abi::service_stop::{
    StopQuery, SERVICE_STOP_OP_QUERY, SYSCALL_NR_SERVICE_STOP,
};
use clean_slate_network::addr::{
    BoundedHostname, EtherType, IpProtocol, Ipv4Addr, MacAddr, SocketAddrV4,
};
use clean_slate_network::buffer::FrameBuf;
use clean_slate_network::config::{ServiceNetwork, TrustAnchorSet, TrustAnchors};
use clean_slate_network::device::{DeviceState, LinkProperties, NetworkDeviceError, NetworkLink};
use clean_slate_network::dhcp::{is_dhcp_reply, DhcpClient, DhcpEvent, DhcpLease};
use clean_slate_network::dns::{
    tcp_message_len, DnsError, DnsResolver, DnsTcpQuery, ResolveOutcome, DNS_TCP_MAX_MESSAGE,
};
use clean_slate_network::error::{DenialReason, NetworkError};
use clean_slate_network::ethernet::EthernetFrame;
use clean_slate_network::ipv4::Ipv4Header;
use clean_slate_network::limits::MAX_SESSIONS;
use clean_slate_network::protocol::{
    NetworkRequest, NetworkResponse, NETWORK_REQUEST_BYTES, NETWORK_RESPONSE_BYTES,
};
use clean_slate_network::rng::NetRng;
use clean_slate_network::session::{SessionGeneration, SessionId, SocketKind};
use clean_slate_network::stack::L3Stack;
use clean_slate_network::tcp::TcpState;
use clean_slate_network::tcp::{ListenerId, TcpTransport};
use clean_slate_network::tls::{
    tls_transaction, TlsConfig, TlsError, TlsTransactionBudget, TlsTransactionClock,
    TLS_RECORD_BUFFER_BYTES, TLS_SCRATCH_PAGES,
};
use clean_slate_runtime::heap::{ArenaPages, Heap};
use clean_slate_service_fixtures::network_ledger::{LedgerReport, NetLedger};
use clean_slate_service_fixtures::network_stats::{AppNetStats, NetStatsEvent};
use clean_slate_service_fixtures::ready_detail::NetworkReadyDetail;
use clean_slate_service_fixtures::{
    audit_destination, AppPolicyAuthorizer, NetworkProbe, NetworkRefusal, NetworkService,
    NetworkServiceBootstrap, NetworkServiceLaunch, NetworkTarget, RefusalReports,
    NETWORK_CAPABILITY_VERSION, NETWORK_CLIENT_DEVICE_ID, NETWORK_DEVICE_ID,
    NETWORK_MAX_PAYLOAD_BYTES, NETWORK_POLICIES, NETWORK_SERVICE_AUX_BAD_LAUNCH,
    NETWORK_SERVICE_AUX_NO_ENTROPY, NETWORK_SERVICE_BOOTSTRAP_ADDRESS,
    NETWORK_SERVICE_LAUNCH_ADDRESS, NETWORK_SERVICE_MODE_ACCEPTANCE,
    NETWORK_SERVICE_MODE_CAPACITY_LOOP, NETWORK_SERVICE_MODE_CLIENT,
    NETWORK_SERVICE_MODE_CONVERGED_CLIENT, NETWORK_SERVICE_MODE_INFLIGHT_ARM,
    NETWORK_SERVICE_MODE_STALE_CLOSE, NETWORK_SERVICE_MODE_UNAUTHORIZED_PROBE,
    NETWORK_SERVICE_NEXT_METADATA_BYTES, NETWORK_SERVICE_NEXT_WIRE_BYTES,
    NETWORK_SERVICE_RESULT_ERROR, NETWORK_SERVICE_RESULT_OK, NETWORK_SERVICE_TRUST_ADDRESS,
    NETWORK_STATUS_PENDING, NET_SUBOP_ACK_HOLDER_EXIT, NET_SUBOP_AUDIT_ACCESS,
    NET_SUBOP_AUDIT_REFUSAL, NET_SUBOP_MONOTONIC_TICKS, NET_SUBOP_POLL, NET_SUBOP_POP_HOLDER_EXIT,
    NET_SUBOP_PUBLISH_RESOLVER, NET_SUBOP_RAW_GEOMETRY, NET_SUBOP_RAW_RECEIVE,
    NET_SUBOP_RAW_TRANSMIT, NET_SUBOP_SERVICE_COMPLETE, NET_SUBOP_SERVICE_NEXT, NET_SUBOP_SUBMIT,
    NET_SUBOP_TICK_PERIOD_NS, NET_SUBOP_WAIT_WORK, NET_WAIT_WORK_REQUESTS, NET_WAIT_WORK_RX,
    NET_WAIT_WORK_STOP,
};
use clean_slate_service_fixtures::{NetLeaseEvent, NetLeaseReport};
use core::alloc::{GlobalAlloc, Layout};
use core::future::Future;
use core::mem::{size_of, MaybeUninit};
use core::pin::{pin, Pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

/// ARP cache TTL (~40 s wall time at production 1 ms LAPIC tick).
const ARP_TTL_MS: u64 = 40_000;
/// TCP connect plus TLS handshake budget for one service TLS transaction.
const TLS_HANDSHAKE_TIMEOUT_MS: u64 = 8_192;
/// Budget for the TLS request write, and separately for the response read.
const TLS_IO_TIMEOUT_MS: u64 = 2_000;
/// Active-open timeout while waiting for SYN-ACK (matches `TCP_CONNECT_TIMEOUT_TICKS` at 1 ms/tick).
const TCP_CONNECT_TIMEOUT_MS: u64 = 500;

struct BumpAllocator;

#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

static NEXT_HEAP_OFFSET: AtomicUsize = AtomicUsize::new(0);
const PHASE_HEAP_MARGIN_BYTES: usize = 16 * 1024;
const DNS_PHASE_HEAP_REQUIRED_BYTES: usize =
    size_of::<DnsResolver<ServiceLink>>() + PHASE_HEAP_MARGIN_BYTES;
const HEAP_BYTES: usize = DNS_PHASE_HEAP_REQUIRED_BYTES;
static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static TLS_SCRATCH_ACTIVE: AtomicBool = AtomicBool::new(false);
static TLS_HEAP_CHECKPOINT: AtomicUsize = AtomicUsize::new(0);

/// TLS scratch heap (#221): what a TLS transaction allocates (`embedded-tls`'s certificate
/// parser, RSA verification's big integers) comes from `clean_slate_runtime`'s size-class
/// heap over these pages, only while the service loop polls the transaction
/// ([`with_tls_scratch`]). The heap is reset once the transaction's future is dropped
/// ([`drop_tls_future`]). The main heap never moves during a transaction, as before. Running
/// out fails the allocation, which stops the service (`alloc_error`).
#[repr(C, align(4096))]
struct ScratchPages([u8; TLS_SCRATCH_PAGES * 4096]);

static mut TLS_SCRATCH_PAGES_MEM: ScratchPages = ScratchPages([0; TLS_SCRATCH_PAGES * 4096]);
static mut TLS_SCRATCH_HEAP: Heap<ArenaPages> = Heap::new(ArenaPages::empty());
static TLS_SCRATCH_POLLING: AtomicBool = AtomicBool::new(false);

/// Bumps `next` within `base[..cap]` for `layout`; null when it does not fit.
fn bump(next: &AtomicUsize, base: *mut u8, cap: usize, layout: Layout) -> *mut u8 {
    let align_mask = layout.align().saturating_sub(1);
    let mut current = next.load(Ordering::Relaxed);
    loop {
        let aligned = current.saturating_add(align_mask) & !align_mask;
        let end = match aligned.checked_add(layout.size()) {
            Some(end) if end <= cap => end,
            _ => return ptr::null_mut(),
        };
        match next.compare_exchange(current, end, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return unsafe { base.add(aligned) },
            Err(observed) => current = observed,
        }
    }
}

/// The scratch heap. The service is single-threaded and the allocator below is its only
/// other user, never while this reference is held.
fn tls_scratch_heap() -> &'static mut Heap<ArenaPages> {
    unsafe { &mut *core::ptr::addr_of_mut!(TLS_SCRATCH_HEAP) }
}

/// An empty scratch heap over the scratch pages.
fn reset_tls_scratch() {
    let base = core::ptr::addr_of_mut!(TLS_SCRATCH_PAGES_MEM) as *mut u8;
    // SAFETY: the pages are only ever handed out by this heap, and nothing from the previous
    // heap is live (its only user, the TLS future, was dropped).
    *tls_scratch_heap() = Heap::new(unsafe {
        ArenaPages::new(core::ptr::NonNull::new_unchecked(base), TLS_SCRATCH_PAGES)
    });
}

/// Runs `poll` (one poll of the TLS transaction) with allocations going to the scratch heap.
fn with_tls_scratch<T>(poll: impl FnOnce() -> T) -> T {
    TLS_SCRATCH_POLLING.store(true, Ordering::SeqCst);
    let out = poll();
    TLS_SCRATCH_POLLING.store(false, Ordering::SeqCst);
    out
}

/// Drops the TLS transaction's future, then resets the scratch heap: only that future
/// allocated from it, so nothing there is live any more.
fn drop_tls_future<F>(future: &mut Pin<&mut Option<F>>) {
    future.set(None);
    reset_tls_scratch();
}

unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TLS_SCRATCH_POLLING.load(Ordering::Relaxed) {
            return tls_scratch_heap().allocate(layout);
        }
        let heap = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        bump(&NEXT_HEAP_OFFSET, heap, HEAP_BYTES, layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let scratch = tls_scratch_heap();
        if scratch.source().contains(ptr) {
            // SAFETY: the scratch heap handed out `ptr` for `layout`.
            unsafe { scratch.deallocate(ptr, layout) };
        }
    }
}

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    bootstrap_mut().result_code = NETWORK_SERVICE_RESULT_ERROR;
    finish()
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    bootstrap_mut().result_code = NETWORK_SERVICE_RESULT_ERROR;
    finish()
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let bootstrap = bootstrap_mut();
    bootstrap.result_code = NETWORK_SERVICE_RESULT_ERROR;
    bootstrap.aux_status = 0;
    bootstrap.net_role_handle = 0;
    // `session_id_raw` is an input for the stale-close fixture.
    bootstrap.echo_len = 0;
    bootstrap.reclaimed_sessions = 0;
    bootstrap.reclaimed_pending = 0;
    bootstrap.inflight_failed = 0;
    bootstrap.tls_transactions = 0;
    bootstrap.tls_heap_checkpoint = 0;
    bootstrap.tls_heap_after_last = 0;

    bootstrap.result_code = match run(bootstrap) {
        Ok(code) => code,
        Err(code) => {
            bootstrap.aux_status = code;
            NETWORK_SERVICE_RESULT_ERROR
        }
    };
    finish()
}

fn bootstrap_mut() -> &'static mut NetworkServiceBootstrap {
    unsafe { &mut *(NETWORK_SERVICE_BOOTSTRAP_ADDRESS as *mut NetworkServiceBootstrap) }
}

/// What the launcher handed this instance (#221 stage D). Read only.
fn launch() -> &'static NetworkServiceLaunch {
    unsafe { &*(NETWORK_SERVICE_LAUNCH_ADDRESS as *const NetworkServiceLaunch) }
}

/// The launcher's trust anchors, on their own read-only pages (#221).
fn trust_store() -> &'static TrustAnchors {
    unsafe { &*(NETWORK_SERVICE_TRUST_ADDRESS as *const TrustAnchors) }
}

fn probe() -> &'static NetworkProbe {
    &launch().probe
}

/// The checked launch configuration; set once by `run_service_loop` before any stack exists.
static mut SERVICE_NETWORK: ServiceNetwork = ServiceNetwork::UNCONFIGURED;
/// The launch trust anchors (borrowed from the bootstrap page); set with `SERVICE_NETWORK`.
static mut TRUST_ANCHORS: TrustAnchorSet<'static> = TrustAnchorSet::EMPTY;

fn service_network() -> &'static ServiceNetwork {
    unsafe { &*core::ptr::addr_of!(SERVICE_NETWORK) }
}

fn trust_anchors() -> &'static [&'static [u8]] {
    unsafe { (*core::ptr::addr_of!(TRUST_ANCHORS)).as_slice() }
}

/// Pins `dest`'s next hop to the MAC the launch configuration names, if it names one;
/// otherwise the stack resolves the next hop with ARP.
fn pin_next_hop<L: NetworkLink>(stack: &mut L3Stack<L>, dest: Ipv4Addr, now: u64) {
    if let Some((hop, mac)) = service_network().pinned_neighbour(dest) {
        stack.arp_cache_mut().insert(hop, mac, now);
    }
}

/// Wall-clock Unix seconds, or `None` when this boot has no wall clock (or the call fails).
fn wall_clock_unix() -> Option<u64> {
    let raw = raw_syscall(SYSCALL_NR_CLOCK, [CLOCK_SUBOP_WALL, 0, 0, 0, 0, 0]);
    match decode_wall(raw) {
        Ok(Some(ns)) => Some(ns / NANOS_PER_SECOND),
        Ok(None) | Err(_) => None,
    }
}

fn finish() -> ! {
    unsafe {
        core::arch::asm!("int 0x80", options(noreturn));
    }
}

/// Phase fixtures start only once the kernel self-test spawns them for their phase, so no
/// mode waits for a release signal.
fn run(bootstrap: &mut NetworkServiceBootstrap) -> Result<u64, u64> {
    match bootstrap.mode {
        NETWORK_SERVICE_MODE_ACCEPTANCE => {
            run_service_loop(bootstrap);
        }
        NETWORK_SERVICE_MODE_UNAUTHORIZED_PROBE => run_unauthorized_probe(),
        NETWORK_SERVICE_MODE_CLIENT => run_client_echo(bootstrap),
        NETWORK_SERVICE_MODE_CONVERGED_CLIENT => run_converged_client(bootstrap),
        NETWORK_SERVICE_MODE_INFLIGHT_ARM => run_inflight_arm(),
        NETWORK_SERVICE_MODE_STALE_CLOSE => run_stale_close(bootstrap),
        NETWORK_SERVICE_MODE_CAPACITY_LOOP => run_capacity_loop(bootstrap),
        _ => Err(0),
    }
}

fn raw_syscall(nr: u64, args: [u64; 6]) -> u64 {
    let result: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") nr,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            in("r10") args[3],
            in("r8") args[4],
            in("r9") args[5],
            lateout("rax") result,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

/// Idle point of the service loop, entered after `drain_ingress` fed both stacks and no
/// parked request, TLS transaction or new request made progress. Loops at once while
/// frames are stashed; otherwise blocks until a client request, a NIC frame, or
/// `deadline` (the earliest stack timer or parked-work deadline).
fn wait_for_service_work(
    parked: &ParkedRequests,
    tls_active: bool,
    now: u64,
    deadline: Option<u64>,
) {
    if nic_ingress_stashed(StackConsumer::Udp) > 0
        || nic_ingress_stashed(StackConsumer::Tcp) > 0
        || unsafe { (*core::ptr::addr_of!(NIC_INGRESS)).pending_dhcp.len } > 0
    {
        return;
    }
    publish_occupancy(parked, tls_active);
    let mask = NET_WAIT_WORK_REQUESTS | NET_WAIT_WORK_RX | NET_WAIT_WORK_STOP;
    if wait_net_work(mask, now, deadline).is_err() {
        finish();
    }
}

/// Whether init has asked this instance to stop (#374). A fixture instance, which is no
/// declared service, is never asked.
fn stop_requested() -> bool {
    let raw = raw_syscall(
        SYSCALL_NR_SERVICE_STOP,
        [SERVICE_STOP_OP_QUERY, 0, 0, 0, 0, 0],
    );
    matches!(StopQuery::decode(raw), StopQuery::StopRequested { .. })
}

/// How long the stopping service keeps driving TCP so its FINs (and the peers' answers) go
/// out, well inside the 2 s stop grace period.
const STOP_FLUSH_MS: u64 = 300;

/// #374: the service's answer to the stop notice. Every app connection gets a FIN and every
/// listener is closed, so peers see a close rather than a connection that goes quiet; the
/// DHCP lease, if the address came from one, is given back with DHCPRELEASE and the kernel
/// logs `[NET ] dhcp released`; then the instance exits, which init logs as a clean stop.
fn stop_service(ctx: &mut ServiceContext<'_>) -> ! {
    // #408: connections still open are closed in the ledger, and what it holds is reported.
    let raw_handle = ctx.raw_handle;
    ledger().flush_all(ledger_now(), &mut |report| {
        send_access_report(raw_handle, report)
    });
    close_every_tcp_session(ctx.service_generation);
    flush_tcp_closes();
    if let Some(dhcp) = dhcp_runtime() {
        let lease = dhcp.client.lease();
        if let Some(frame) = dhcp.client.release() {
            let _ = DemuxLink::for_udp().transmit(frame);
            if let Some(lease) = lease {
                // The resolver came with the lease, so `/etc/resolv.conf` empties with it.
                publish_resolver(
                    ctx.raw_handle,
                    None,
                    Some(lease_report_for(NetLeaseEvent::Released, &lease)),
                );
            }
        }
    }
    finish()
}

/// Closes every app TCP connection (FIN, or a reset when it cannot close) and listener,
/// whoever holds it.
fn close_every_tcp_session(service_generation: u64) {
    let mappings = unsafe { &mut *core::ptr::addr_of_mut!(PLAIN_TCP_BY_SESSION) };
    for slot in mappings.iter_mut() {
        if let Some(mapping) = *slot {
            close_tcp_mapping_owned_by(service_generation, mapping.owner, slot);
        }
    }
    let listeners = unsafe { &mut *core::ptr::addr_of_mut!(PLAIN_TCP_LISTENER_BY_SESSION) };
    for slot in listeners.iter_mut() {
        if let Some(mapping) = *slot {
            close_tcp_listener_owned_by(service_generation, mapping.owner, slot);
        }
    }
}

/// Drives the shared TCP transport until no connection is left or [`STOP_FLUSH_MS`] passes.
/// The waits leave out `NET_WAIT_WORK_STOP`, which would return at once now.
fn flush_tcp_closes() {
    let Ok(start) = monotonic_ticks() else {
        return;
    };
    let deadline = start.saturating_add(ms_to_irq_ticks(STOP_FLUSH_MS));
    while shared_tcp_transport_mut().connections_in_use() > 0 {
        drain_ingress();
        let Ok(now) = monotonic_ticks() else {
            return;
        };
        if now >= deadline || wait_net_work(NET_WAIT_WORK_RX, now, Some(deadline)).is_err() {
            return;
        }
    }
}

fn occupied<T>(rows: &[Option<T>]) -> u64 {
    rows.iter().filter(|row| row.is_some()).count() as u64
}

/// Counts every bounded table the service keeps across requests into the bootstrap page
/// (see `NetworkServiceOccupancy`). Runs only at the idle point, right before blocking.
fn publish_occupancy(parked: &ParkedRequests, tls_active: bool) {
    let (sessions, session_pending) =
        unsafe { service_state().map(|state| &*state) }.map_or((0, 0), |service| {
            (
                u64::from(service.sessions_in_use()),
                u64::from(service.pending_requests()),
            )
        });
    let (udp_endpoints, udp_queued, dns_queries) = match udp_resolver() {
        Ok(resolver) => {
            let dns_queries = resolver.pending_queries() as u64;
            let table = resolver.udp_mut().table();
            (
                table.endpoints_in_use() as u64,
                table.queued_datagrams() as u64,
                dns_queries,
            )
        }
        Err(_) => (0, 0, 0),
    };
    let occupancy = &mut bootstrap_mut().occupancy;
    occupancy.sessions = sessions;
    occupancy.session_pending = session_pending;
    occupancy.tcp_connections = shared_tcp_transport_mut().connections_in_use() as u64;
    occupancy.tcp_mappings = occupied(unsafe { &*core::ptr::addr_of!(PLAIN_TCP_BY_SESSION) });
    occupancy.udp_endpoints = udp_endpoints;
    occupancy.udp_mappings = occupied(unsafe { &*core::ptr::addr_of!(UDP_ENDPOINT_BY_SESSION) });
    occupancy.udp_queued = udp_queued;
    let parked_kind = |kind: fn(&ParkedWork) -> bool| {
        parked
            .slots
            .iter()
            .flatten()
            .filter(|entry| kind(&entry.work))
            .count() as u64
    };
    occupancy.parked_connects = parked_kind(|work| matches!(work, ParkedWork::TcpConnect { .. }));
    occupancy.parked_tcp_receives =
        parked_kind(|work| matches!(work, ParkedWork::TcpReceive { .. }));
    occupancy.parked_udp_receives =
        parked_kind(|work| matches!(work, ParkedWork::UdpReceive { .. }));
    occupancy.parked_resolves = parked_kind(|work| matches!(work, ParkedWork::Resolve { .. }));
    occupancy.tls_jobs = u64::from(tls_active);
    occupancy.dns_queries = dns_queries;
    occupancy.heap_bytes = current_heap_offset() as u64;
    occupancy.publications = occupancy.publications.wrapping_add(1);
}

fn monotonic_ticks() -> Result<u64, u64> {
    let ticks = net_request([NET_SUBOP_MONOTONIC_TICKS, 0, 0, 0, 0, 0]);
    if ticks >= u64::MAX - 4095 {
        return Err(ticks);
    }
    Ok(ticks)
}

/// Reads the kernel IRQ-tick period once. Every service deadline is derived from it, so
/// the service refuses to start without one instead of assuming a period.
fn init_tick_period() -> Result<(), u64> {
    let period = net_request([NET_SUBOP_TICK_PERIOD_NS, 0, 0, 0, 0, 0]);
    if period == 0 || period >= u64::MAX - 4095 {
        return Err(period);
    }
    TICK_PERIOD_NS.store(period, Ordering::Relaxed);
    Ok(())
}

fn tick_period_ns() -> u64 {
    TICK_PERIOD_NS.load(Ordering::Relaxed)
}

fn ms_to_irq_ticks(ms: u64) -> u64 {
    if ms == 0 {
        return 0;
    }
    let ns = ms.saturating_mul(1_000_000);
    ns.div_ceil(tick_period_ns()).max(1)
}

fn network_capability(device_id: u64) -> Result<u64, u64> {
    let raw = raw_syscall(
        SYSCALL_NR_NETWORK_CAPABILITY,
        [device_id, u64::from(NETWORK_CAPABILITY_VERSION), 0, 0, 0, 0],
    );
    if raw >= u64::MAX - 4095 {
        return Err(raw);
    }
    Ok(raw)
}

fn net_request(args: [u64; 6]) -> u64 {
    raw_syscall(SYSCALL_NR_NETWORK_REQUEST, args)
}

/// Tells the kernel the resolver this service uses (`NET_SUBOP_PUBLISH_RESOLVER`, #354), so
/// Linux programs read the same one from `/etc/resolv.conf`. A failed report leaves the file
/// empty (or on the launch configuration's resolver); the service itself is unaffected.
fn publish_resolver(
    raw_handle: u64,
    resolver: Option<SocketAddrV4>,
    lease: Option<NetLeaseReport>,
) {
    let (present, addr, port) = match resolver {
        Some(resolver) => (
            1,
            u64::from(u32::from_be_bytes(resolver.addr.octets())),
            u64::from(resolver.port),
        ),
        None => (0, 0, 0),
    };
    let _ = net_request([
        NET_SUBOP_PUBLISH_RESOLVER,
        raw_handle,
        present,
        addr,
        port,
        lease.map_or(0, NetLeaseReport::encode),
    ]);
}

/// Blocks in `NET_SUBOP_WAIT_WORK` until a source in `mask` is ready or the IRQ-tick
/// `deadline` passes (`None` = no timeout). Returns at once when `deadline <= now`.
fn wait_net_work(mask: u64, now: u64, deadline: Option<u64>) -> Result<(), u64> {
    let timeout_ns = match deadline {
        None => 0,
        Some(deadline) if deadline <= now => return Ok(()),
        Some(deadline) => (deadline - now).saturating_mul(tick_period_ns()),
    };
    let handle = unsafe { NIC_INGRESS.raw_handle };
    let status = net_request([NET_SUBOP_WAIT_WORK, handle, mask, timeout_ns, 0, 0]);
    if status >= u64::MAX - 4095 {
        return Err(status);
    }
    Ok(())
}

fn run_unauthorized_probe() -> Result<u64, u64> {
    match network_capability(NETWORK_CLIENT_DEVICE_ID) {
        Err(SYSCALL_EACCES) => {}
        Ok(_) => return Err(1),
        Err(other) => return Err(other),
    }
    // Without a granted handle, a bridge submit must also be refused by the capability
    // broker (audited as `op=connect outcome=deny`), not just the handle lookup above.
    let open = NetworkRequest::Open {
        kind: SocketKind::Udp,
    }
    .encode();
    match client_submit(0, &open, &[]) {
        Err(SYSCALL_EACCES) => Ok(NETWORK_SERVICE_RESULT_OK),
        Ok(_) => Err(2),
        Err(other) => Err(other),
    }
}

/// One raw NIC reader demuxes frames into bounded per-stack queues (depth 4). Raw reads
/// stop while either queue is full, so frames wait in the kernel RX ring (whose own
/// overflow is counted in rx-diag) instead of being evicted here.
const INGRESS_DEPTH: usize = 4;
/// Max kernel `RAW_RECEIVE` pulls per demux dequeue when the consumer queue is empty.
const INGRESS_READ_BUDGET: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StackConsumer {
    Udp,
    Tcp,
}

struct PendingFrames {
    slots: [Option<FrameBuf>; INGRESS_DEPTH],
    len: usize,
}

impl PendingFrames {
    const fn empty() -> Self {
        Self {
            slots: [const { None }; INGRESS_DEPTH],
            len: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.len >= INGRESS_DEPTH
    }

    /// Callers only read raw frames while every queue has room (see `nic_ingress_dequeue`);
    /// a push into a full queue is still refused and counted rather than evicting.
    fn push(&mut self, frame: FrameBuf) {
        if self.is_full() {
            INGRESS_DROP_FULL.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.slots[self.len] = Some(frame);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<FrameBuf> {
        if self.len == 0 {
            return None;
        }
        let frame = self.slots[0].take();
        for i in 1..self.len {
            self.slots[i - 1] = self.slots[i].take();
        }
        self.len -= 1;
        frame
    }
}

struct NicIngress {
    raw_handle: u64,
    pending_udp: PendingFrames,
    pending_tcp: PendingFrames,
    /// DHCP replies (UDP 67 -> 68) for the lease client, not the UDP stack (#360).
    pending_dhcp: PendingFrames,
}

static INGRESS_DROP_FULL: AtomicUsize = AtomicUsize::new(0);
/// Frames that are neither ARP nor IPv4 UDP/TCP; no stack consumes them.
static INGRESS_DROP_UNHANDLED: AtomicUsize = AtomicUsize::new(0);
static TICK_PERIOD_NS: AtomicU64 = AtomicU64::new(0);

static mut NIC_INGRESS: NicIngress = NicIngress {
    raw_handle: 0,
    pending_udp: PendingFrames::empty(),
    pending_tcp: PendingFrames::empty(),
    pending_dhcp: PendingFrames::empty(),
};

fn frame_ipv4_protocol(frame: &FrameBuf) -> Option<IpProtocol> {
    let data = frame.as_slice();
    let (_, l3) = EthernetFrame::parse_frame(data).ok()?;
    let (ipv4, _) = Ipv4Header::parse(l3).ok()?;
    Some(ipv4.protocol)
}

fn frame_is_arp(frame: &FrameBuf) -> bool {
    EthernetFrame::parse_frame(frame.as_slice())
        .ok()
        .is_some_and(|(eth, _)| eth.ethertype == EtherType::ARP)
}

fn nic_ingress_init(raw_handle: u64) {
    unsafe {
        NIC_INGRESS.raw_handle = raw_handle;
        NIC_INGRESS.pending_udp = PendingFrames::empty();
        NIC_INGRESS.pending_tcp = PendingFrames::empty();
        NIC_INGRESS.pending_dhcp = PendingFrames::empty();
    }
}

fn nic_ingress_read_raw() -> Result<Option<FrameBuf>, NetworkDeviceError> {
    let handle = unsafe { NIC_INGRESS.raw_handle };
    let mut buf = [0u8; clean_slate_network::limits::MAX_ETHERNET_FRAME_BYTES];
    let status = net_request([
        NET_SUBOP_RAW_RECEIVE,
        handle,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
        0,
    ]);
    if status == u64::MAX {
        return Ok(None);
    }
    if status >= u64::MAX - 4095 {
        return Err(NetworkDeviceError::NotReady);
    }
    let len = status as usize;
    FrameBuf::from_slice(&buf[..len])
        .map(Some)
        .map_err(|_| NetworkDeviceError::Malformed)
}

#[allow(static_mut_refs)]
fn nic_ingress_stash_udp(frame: FrameBuf) {
    unsafe {
        NIC_INGRESS.pending_udp.push(frame);
    }
}

#[allow(static_mut_refs)]
fn nic_ingress_stash_tcp(frame: FrameBuf) {
    unsafe {
        NIC_INGRESS.pending_tcp.push(frame);
    }
}

fn nic_ingress_enqueue(frame: FrameBuf) {
    if frame_is_arp(&frame) {
        // ARP is L2: both stacks may consume it; one frame is enough per queue slot budget.
        nic_ingress_stash_udp(frame.clone());
        nic_ingress_stash_tcp(frame);
        return;
    }
    if is_dhcp_reply(frame.as_slice()) {
        // SAFETY: the service is single-threaded; only the loop touches the ingress queues.
        unsafe {
            (*core::ptr::addr_of_mut!(NIC_INGRESS))
                .pending_dhcp
                .push(frame)
        };
        return;
    }
    match frame_ipv4_protocol(&frame) {
        Some(IpProtocol::UDP) => nic_ingress_stash_udp(frame),
        Some(IpProtocol::TCP) => nic_ingress_stash_tcp(frame),
        _ => {
            INGRESS_DROP_UNHANDLED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(static_mut_refs)]
fn nic_ingress_stashed(consumer: StackConsumer) -> usize {
    unsafe {
        match consumer {
            StackConsumer::Udp => NIC_INGRESS.pending_udp.len,
            StackConsumer::Tcp => NIC_INGRESS.pending_tcp.len,
        }
    }
}

#[allow(static_mut_refs)]
fn nic_ingress_take_pending(consumer: StackConsumer) -> Option<FrameBuf> {
    unsafe {
        match consumer {
            StackConsumer::Udp => NIC_INGRESS.pending_udp.pop(),
            StackConsumer::Tcp => NIC_INGRESS.pending_tcp.pop(),
        }
    }
}

#[allow(static_mut_refs)]
fn nic_ingress_has_room() -> bool {
    unsafe { !NIC_INGRESS.pending_udp.is_full() && !NIC_INGRESS.pending_tcp.is_full() }
}

fn nic_ingress_dequeue(consumer: StackConsumer) -> Result<Option<FrameBuf>, NetworkDeviceError> {
    if let Some(frame) = nic_ingress_take_pending(consumer) {
        return Ok(Some(frame));
    }
    for _ in 0..INGRESS_READ_BUDGET {
        if !nic_ingress_has_room() {
            break;
        }
        let frame = match nic_ingress_read_raw()? {
            Some(frame) => frame,
            None => break,
        };
        nic_ingress_enqueue(frame);
        if let Some(frame) = nic_ingress_take_pending(consumer) {
            return Ok(Some(frame));
        }
    }
    Ok(None)
}

struct DemuxLink {
    consumer: StackConsumer,
}

impl DemuxLink {
    fn for_udp() -> Self {
        Self {
            consumer: StackConsumer::Udp,
        }
    }

    fn for_tcp() -> Self {
        Self {
            consumer: StackConsumer::Tcp,
        }
    }

    fn raw_geometry() -> LinkProperties {
        let handle = unsafe { NIC_INGRESS.raw_handle };
        let mut mac = [0u8; 6];
        let status = net_request([
            NET_SUBOP_RAW_GEOMETRY,
            handle,
            mac.as_mut_ptr() as u64,
            0,
            0,
            0,
        ]);
        if status >= u64::MAX - 4095 {
            return LinkProperties::new(clean_slate_network::addr::MacAddr([0; 6]), false);
        }
        LinkProperties::new(clean_slate_network::addr::MacAddr(mac), status != 0)
    }
}

impl NetworkLink for DemuxLink {
    fn link(&self) -> LinkProperties {
        Self::raw_geometry()
    }

    fn state(&self) -> DeviceState {
        DeviceState::Ready
    }

    fn transmit(&mut self, frame: FrameBuf) -> Result<(), (NetworkDeviceError, FrameBuf)> {
        let handle = unsafe { NIC_INGRESS.raw_handle };
        let bytes = frame.as_slice();
        let status = net_request([
            NET_SUBOP_RAW_TRANSMIT,
            handle,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            0,
            0,
        ]);
        if status != 0 {
            return Err((NetworkDeviceError::NotReady, frame));
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<FrameBuf>, NetworkDeviceError> {
        nic_ingress_dequeue(self.consumer)
    }

    fn reset(&mut self) -> Result<(), NetworkDeviceError> {
        Ok(())
    }
}

type ServiceLink = DemuxLink;
type ServiceState = NetworkService<ServiceLink, AppPolicyAuthorizer>;

static mut SERVICE_STATE: MaybeUninit<ServiceState> = MaybeUninit::uninit();
static SERVICE_STATE_READY: AtomicBool = AtomicBool::new(false);
static mut SERVICE_DNS_RESOLVER: Option<Box<DnsResolver<ServiceLink>>> = None;
static mut SERVICE_TLS_TRANSPORT: MaybeUninit<TcpTransport<ServiceLink>> = MaybeUninit::uninit();

/// The DNS-over-TCP exchange in flight, when the launch configuration asks for DNS over TCP
/// (`CONFIG_FLAG_DNS_TCP`): one query at a time, each on its own connection from the service.
struct DnsTcpExchange {
    query: DnsTcpQuery,
    connection: SessionId,
    sent: usize,
    reply: [u8; DNS_TCP_MAX_MESSAGE],
    received: usize,
}

static mut DNS_TCP_EXCHANGE: Option<DnsTcpExchange> = None;
/// Linux TCP session -> shared-transport connection, owned by the caller that connected it.
#[derive(Clone, Copy)]
struct LinuxTcpConnection {
    owner: clean_slate_network::protocol::TrustedCaller,
    connection: SessionId,
}

static mut PLAIN_TCP_BY_SESSION: [Option<LinuxTcpConnection>; MAX_SESSIONS as usize] =
    [None; MAX_SESSIONS as usize];
/// Stream session -> shared-transport listener, owned by the caller that asked to listen
/// (#359). A session listens or holds a connection, never both.
#[derive(Clone, Copy)]
struct PlainTcpListener {
    owner: clean_slate_network::protocol::TrustedCaller,
    listener: ListenerId,
}

static mut PLAIN_TCP_LISTENER_BY_SESSION: [Option<PlainTcpListener>; MAX_SESSIONS as usize] =
    [None; MAX_SESSIONS as usize];
/// Linux UDP session -> datagram endpoint, owned by the caller that connected it.
#[derive(Clone, Copy)]
struct LinuxUdpEndpoint {
    owner: clean_slate_network::protocol::TrustedCaller,
    endpoint: SessionId,
}

static mut UDP_ENDPOINT_BY_SESSION: [Option<LinuxUdpEndpoint>; MAX_SESSIONS as usize] =
    [None; MAX_SESSIONS as usize];
static mut SERVICE_TLS_READ_BUF: [u8; TLS_RECORD_BUFFER_BYTES] = [0; TLS_RECORD_BUFFER_BYTES];
static mut SERVICE_TLS_WRITE_BUF: [u8; TLS_RECORD_BUFFER_BYTES] = [0; TLS_RECORD_BUFFER_BYTES];
static mut SERVICE_REQUEST_BUF: [u8; NETWORK_REQUEST_BYTES] = [0; NETWORK_REQUEST_BYTES];
static mut SERVICE_PAYLOAD_BUF: [u8; NETWORK_SERVICE_NEXT_WIRE_BYTES] =
    [0; NETWORK_SERVICE_NEXT_WIRE_BYTES];
static mut SERVICE_RESPONSE_BUF: [u8; NETWORK_RESPONSE_BYTES] = [0; NETWORK_RESPONSE_BYTES];
static mut SERVICE_RESPONSE_PAYLOAD: [u8; NETWORK_MAX_PAYLOAD_BYTES] =
    [0; NETWORK_MAX_PAYLOAD_BYTES];

/// Clock and phase deadline shared with the in-flight TLS transaction future.
static TLS_CLOCK: TlsTransactionClock = TlsTransactionClock::new();
/// Requests refused because the table they would park in was full.
static PARKED_REFUSED_FULL: AtomicUsize = AtomicUsize::new(0);
/// TLS sends refused because a transaction was already in flight.
static TLS_REFUSED_BUSY: AtomicUsize = AtomicUsize::new(0);

/// Parked requests: one per Linux socket session, plus the resolver's in-flight queries.
const MAX_PARKED_REQUESTS: usize = MAX_SESSIONS as usize;

/// A request whose response waits on the network. The service loop keeps serving other
/// requests and completes it from `pump_parked_requests` when its condition holds.
#[derive(Clone, Copy)]
enum ParkedWork {
    /// Linux UDP receive: completes when the endpoint holds a datagram. No service
    /// deadline; the client owns the timeout and cancels by closing.
    UdpReceive { session: SessionId, max_len: u32 },
    /// Linux TCP receive: completes on data, end of stream or a connection error. No
    /// service deadline, as for UDP.
    TcpReceive { session: SessionId, max_len: u32 },
    /// Accept on a listening stream session (#359): completes when the listener has an
    /// established connection. No service deadline; the client cancels by closing.
    TcpAccept { session: SessionId },
    /// Linux TCP connect waiting for the handshake to finish by `deadline`.
    TcpConnect {
        session: SessionId,
        dest: SocketAddrV4,
        connection: SessionId,
        deadline: u64,
    },
    /// Cache-miss resolve; the resolver enforces the query deadline. The name is kept for
    /// the privacy ledger (#408).
    Resolve {
        query_id: u32,
        name: BoundedHostname,
    },
}

#[derive(Clone, Copy)]
struct ParkedRequest {
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    work: ParkedWork,
}

impl ParkedRequest {
    /// The client request this parked work answers.
    fn request(&self) -> NetworkRequest {
        match self.work {
            ParkedWork::UdpReceive { session, max_len }
            | ParkedWork::TcpReceive { session, max_len } => {
                NetworkRequest::Receive { session, max_len }
            }
            ParkedWork::TcpAccept { session } => NetworkRequest::Accept { session },
            ParkedWork::TcpConnect { session, dest, .. } => {
                NetworkRequest::Connect { session, dest }
            }
            ParkedWork::Resolve { name, .. } => NetworkRequest::Resolve { name },
        }
    }

    fn session(&self) -> Option<SessionId> {
        match self.work {
            ParkedWork::UdpReceive { session, .. }
            | ParkedWork::TcpReceive { session, .. }
            | ParkedWork::TcpAccept { session }
            | ParkedWork::TcpConnect { session, .. } => Some(session),
            ParkedWork::Resolve { .. } => None,
        }
    }
}

struct ParkedRequests {
    slots: [Option<ParkedRequest>; MAX_PARKED_REQUESTS],
}

impl ParkedRequests {
    const fn new() -> Self {
        Self {
            slots: [None; MAX_PARKED_REQUESTS],
        }
    }

    fn contains(&self, request_id: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.is_some_and(|entry| entry.request_id == request_id))
    }

    fn has_room(&self) -> bool {
        self.slots.iter().any(Option::is_none)
    }

    /// Callers check `has_room` first when parking has side effects to undo.
    fn park(&mut self, entry: ParkedRequest) -> bool {
        match self.slots.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(entry);
                true
            }
            None => {
                PARKED_REFUSED_FULL.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Earliest deadline the service itself enforces for parked work.
    fn next_deadline(&self) -> Option<u64> {
        self.slots
            .iter()
            .flatten()
            .filter_map(|entry| match entry.work {
                ParkedWork::TcpConnect { deadline, .. } => Some(deadline),
                _ => None,
            })
            .min()
    }
}

fn queue_full() -> NetworkResponse {
    NetworkResponse::Error {
        code: NetworkError::QueueFull.code(),
    }
}

/// The request that owns the in-flight TLS transaction.
struct ActiveTls {
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    bytes_sent: u32,
    scratch: TlsScratchGuard,
}

struct TlsJobInput {
    remote: SocketAddrV4,
    owner: clean_slate_network::protocol::TrustedCaller,
    budget: TlsTransactionBudget,
    rng: NetRng,
    request: [u8; NETWORK_MAX_PAYLOAD_BYTES],
    request_len: usize,
    /// Wall-clock seconds read when the request arrived; `None` fails the job closed.
    wall_unix: Option<u64>,
}

struct TlsJobOutput {
    result: Result<usize, TlsError>,
    response: [u8; NETWORK_MAX_PAYLOAD_BYTES],
}

/// The service's single TLS transaction slot. The future lives in `run_service_loop`'s
/// frame (the loop never returns), which keeps it pinned without static storage.
struct TlsJob<'a, F> {
    future: Pin<&'a mut Option<F>>,
    start: fn(TlsJobInput) -> F,
    active: Option<ActiveTls>,
}

async fn start_tls_job(input: TlsJobInput) -> TlsJobOutput {
    let mut response = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    // No configured peer name: the empty name fails the transaction before it connects.
    let server_name = service_network()
        .tls_peer_name
        .as_ref()
        .and_then(|name| name.as_str().ok())
        .unwrap_or("");
    let config = TlsConfig::new(server_name, trust_anchors(), input.wall_unix);
    // SAFETY: only the service loop uses the TLS buffers and the shared transport, and
    // it holds no reference to either while it polls or drops this future.
    let transaction = unsafe {
        let read_buf = &mut *service_tls_read_buf_ptr();
        let write_buf = &mut *service_tls_write_buf_ptr();
        read_buf.fill(0);
        write_buf.fill(0);
        tls_transaction(
            service_tls_transport_ptr(),
            &TLS_CLOCK,
            input.budget,
            input.owner,
            input.remote,
            config,
            input.rng,
            read_buf,
            write_buf,
            &input.request[..input.request_len],
            &mut response,
        )
    };
    let result = transaction.await;
    TlsJobOutput { result, response }
}

/// An empty TLS slot for futures made by `start`, pinned by the caller.
fn empty_tls_slot<F>(_start: fn(TlsJobInput) -> F) -> Option<F> {
    None
}

/// Single-threaded service loop; use raw pointers to satisfy `static_mut_refs` under `-D warnings`.
unsafe fn service_state_ptr() -> *mut ServiceState {
    core::ptr::addr_of_mut!(SERVICE_STATE).cast::<ServiceState>()
}

/// The service state once `run_service_loop` has initialized it in place.
unsafe fn service_state() -> Option<*mut ServiceState> {
    SERVICE_STATE_READY
        .load(Ordering::Acquire)
        .then(|| unsafe { service_state_ptr() })
}

unsafe fn service_dns_resolver_slot() -> *mut Option<Box<DnsResolver<ServiceLink>>> {
    core::ptr::addr_of_mut!(SERVICE_DNS_RESOLVER)
}

unsafe fn service_request_buf_ptr() -> *mut [u8; NETWORK_REQUEST_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_REQUEST_BUF)
}

unsafe fn service_tls_transport_ptr() -> *mut TcpTransport<ServiceLink> {
    core::ptr::addr_of_mut!(SERVICE_TLS_TRANSPORT) as *mut TcpTransport<ServiceLink>
}

fn shared_tcp_transport_mut() -> &'static mut TcpTransport<ServiceLink> {
    unsafe { &mut *service_tls_transport_ptr() }
}

fn plain_tcp_owner(service_generation: u64) -> clean_slate_network::protocol::TrustedCaller {
    clean_slate_network::protocol::TrustedCaller::new(0x5200, 0, service_generation)
}

unsafe fn service_tls_read_buf_ptr() -> *mut [u8; TLS_RECORD_BUFFER_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_TLS_READ_BUF)
}

unsafe fn service_tls_write_buf_ptr() -> *mut [u8; TLS_RECORD_BUFFER_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_TLS_WRITE_BUF)
}

unsafe fn service_payload_buf_ptr() -> *mut [u8; NETWORK_SERVICE_NEXT_WIRE_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_PAYLOAD_BUF)
}

unsafe fn service_response_buf_ptr() -> *mut [u8; NETWORK_RESPONSE_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_RESPONSE_BUF)
}

unsafe fn service_response_payload_ptr() -> *mut [u8; NETWORK_MAX_PAYLOAD_BYTES] {
    core::ptr::addr_of_mut!(SERVICE_RESPONSE_PAYLOAD)
}

fn run_service_loop(bootstrap: &mut NetworkServiceBootstrap) -> ! {
    // #221: no hardware entropy, no service. Nothing below runs, so no capability is taken,
    // no frame is sent and readiness is never reported.
    let mut rng = match NetRng::from_hardware() {
        Ok(rng) => rng,
        Err(error) => {
            bootstrap.result_code = NETWORK_SERVICE_RESULT_ERROR;
            bootstrap.aux_status = NETWORK_SERVICE_AUX_NO_ENTROPY | error.code();
            finish()
        }
    };
    // #221 stage D: the network and the trust anchors come from the launcher. A launch block
    // that does not check out stops the service before it takes the device or is ready.
    let launch = launch();
    let (network, anchors) = match (launch.network.parse(), trust_store().set()) {
        (Ok(network), Ok(anchors)) => (network, anchors),
        _ => {
            bootstrap.result_code = NETWORK_SERVICE_RESULT_ERROR;
            bootstrap.aux_status = NETWORK_SERVICE_AUX_BAD_LAUNCH;
            finish()
        }
    };
    unsafe {
        *core::ptr::addr_of_mut!(SERVICE_NETWORK) = network;
        *core::ptr::addr_of_mut!(TRUST_ANCHORS) = anchors;
    }
    let raw_handle = match network_capability(NETWORK_DEVICE_ID) {
        Ok(handle) => handle,
        Err(_) => finish(),
    };
    if init_tick_period().is_err() {
        finish();
    }
    unsafe {
        *core::ptr::addr_of_mut!(REFUSAL_REPORTS) =
            RefusalReports::new(ms_to_irq_ticks(REFUSAL_REPORT_INTERVAL_MS));
        *core::ptr::addr_of_mut!(LEDGER) =
            NetLedger::new(ms_to_irq_ticks(LEDGER_REPORT_INTERVAL_MS));
    }
    bootstrap.net_role_handle = raw_handle;
    let generation = SessionGeneration::new(bootstrap.service_generation);
    nic_ingress_init(raw_handle);
    let raw_link = DemuxLink::raw_geometry();
    let raw_mac = raw_link.mac;
    // A DHCP launch leases its route before either stack exists; without a lease the service
    // still comes up, unconfigured (every send unreachable).
    let (network, leased, lease_report) = if network.dhcp {
        let max_lease_secs = launch.network.dhcp_max_lease_secs().map(u32::from);
        let (leased_network, client) = lease_network(&network, raw_mac, max_lease_secs, &mut rng);
        let lease = client
            .lease()
            .filter(|_| leased_network.route.is_configured());
        unsafe {
            *core::ptr::addr_of_mut!(SERVICE_NETWORK) = leased_network;
            // #360: the client keeps running in the service loop (`pump_dhcp`), renewing the
            // lease, or still looking for one when none came in time.
            *core::ptr::addr_of_mut!(DHCP) = Some(DhcpRuntime {
                client,
                launch: network,
            });
        }
        (
            leased_network,
            lease.map(|lease| lease.address.octets()),
            lease.map(|lease| lease_report_for(NetLeaseEvent::Bound, &lease)),
        )
    } else {
        (network, None, None)
    };
    publish_resolver(raw_handle, network.resolver, lease_report);
    unsafe {
        // #221 stage E: each caller reaches what its app's policy names, judged against the
        // resolver in use: the launch configuration's, or for a DHCP launch without one, the
        // lease's (`with_lease` above). A later lease may change it (`apply_network`, #360).
        let authorizer = AppPolicyAuthorizer::new(NETWORK_POLICIES, network.resolver);
        NetworkService::init_in_place(service_state_ptr(), generation, authorizer);
        (*service_state_ptr()).attach_backend(DemuxLink::for_udp());
        SERVICE_STATE_READY.store(true, Ordering::Release);
        *service_dns_resolver_slot() = Some(DnsResolver::alloc_boxed(
            L3Stack::with_route(
                DemuxLink::for_udp(),
                raw_mac,
                network.route,
                ms_to_irq_ticks(ARP_TTL_MS),
            ),
            generation,
            // No resolver: queries go to 0.0.0.0, which has no route, so resolves fail.
            network
                .resolver
                .unwrap_or(SocketAddrV4::new(Ipv4Addr::new([0; 4]), 53)),
            DnsResolver::<ServiceLink>::DEFAULT_TICKS_PER_SEC,
            rng.fork(),
        ));
        if let Some(resolver) = (*service_dns_resolver_slot()).as_deref_mut() {
            resolver.set_over_tcp(network.resolver_tcp);
        }
        TcpTransport::init_in_place(
            service_tls_transport_ptr(),
            L3Stack::with_route(
                DemuxLink::for_tcp(),
                raw_mac,
                network.route,
                ms_to_irq_ticks(ARP_TTL_MS),
            ),
            generation,
            rng.fork(),
        );
        shared_tcp_transport_mut().set_tick_period_ns(tick_period_ns());
        reset_tls_scratch();
        let heap_checkpoint = current_heap_offset();
        TLS_HEAP_CHECKPOINT.store(heap_checkpoint, Ordering::SeqCst);
        bootstrap.tls_heap_checkpoint = heap_checkpoint as u64;
        bootstrap.tls_heap_after_last = heap_checkpoint as u64;
    }
    // Every stream is forked; dropping the root zeroes its own key storage. Copies left in dead
    // stack memory (block-function locals, by-value moves) are not wiped.
    drop(rng);
    let Some(service) = (unsafe { service_state().map(|state| &mut *state) }) else {
        finish();
    };
    let mut parked = ParkedRequests::new();
    let start: fn(TlsJobInput) -> _ = start_tls_job;
    let tls_future = pin!(empty_tls_slot(start));
    let mut tls = TlsJob {
        future: tls_future,
        start,
        active: None,
    };
    let mut ctx = ServiceContext {
        service,
        service_generation: bootstrap.service_generation,
        raw_handle,
        parked: &mut parked,
        response_buf: unsafe { &mut *service_response_buf_ptr() },
        response_payload: unsafe { &mut *service_response_payload_ptr() },
    };
    // Ready once both stacks are up and the loop is about to take requests. A refusal (no
    // supervised instance, or already reported) changes nothing in the kernel.
    raw_syscall(
        SYSCALL_NR_SERVICE_READY,
        [
            NetworkReadyDetail {
                link_up: raw_link.link_up,
                leased,
            }
            .encode(),
            0,
            0,
            0,
            0,
            0,
        ],
    );
    loop {
        let request_buf = unsafe { &mut *service_request_buf_ptr() };
        let payload_buf = unsafe { &mut *service_payload_buf_ptr() };
        drain_holder_exits(&mut ctx, &mut tls);
        drain_ingress();
        let Ok(now) = monotonic_ticks() else {
            finish();
        };
        let raw_handle = ctx.raw_handle;
        ledger().pump(now, &mut |report| send_access_report(raw_handle, report));
        let progressed = pump_dhcp(&mut ctx, now)
            | pump_dns_over_tcp(ctx.service_generation, now)
            | pump_parked_requests(&mut ctx, now)
            | pump_tls_job(&mut ctx, &mut tls, now);
        let Ok(found) = service_next(raw_handle, request_buf, payload_buf) else {
            // Denied or stale authority is permanent for this instance.
            finish();
        };
        if found == 0 {
            // Idle: every queued request was answered, so a stop can be taken now (#374).
            if stop_requested() {
                stop_service(&mut ctx);
            }
            if !progressed {
                let deadline = next_service_deadline(&ctx, &tls);
                wait_for_service_work(ctx.parked, tls.future.is_some(), now, deadline);
            }
            continue;
        }
        let request_id = found;
        let Some((request, caller, payload)) = decode_service_request(request_buf, payload_buf)
        else {
            let response = NetworkResponse::Error {
                code: NetworkError::InvalidRequest.code(),
            };
            ctx.complete(request_id, response, 0);
            continue;
        };
        if let Some((response, out_len)) =
            handle_service_request(&mut ctx, &mut tls, request_id, caller, request, payload)
        {
            if !matches!(request, NetworkRequest::Stats { .. }) {
                count_response(&caller, &response);
                record_access(&ctx, caller, &request, &response);
            }
            ctx.complete(request_id, response, out_len);
        }
    }
}

/// How long the DHCP client may take at launch before the service gives up and comes up
/// unconfigured. Init stops a service that is not ready within 10 s
/// (`INIT_READY_TIMEOUT_NS`), so the lease has to arrive well inside that: with the client's
/// backoff this is a DISCOVER at 0, 1 and 3 s.
const DHCP_LAUNCH_BUDGET_MS: u64 = 6_000;

/// Leases `network`'s route with DHCP over the raw NIC (no stack exists yet). Frames that
/// are not a reply for this client are dropped. Gives `network` unconfigured, no longer
/// marked DHCP, when no usable lease arrives within [`DHCP_LAUNCH_BUDGET_MS`], and the client
/// either way, for the service loop to keep running.
fn lease_network(
    network: &ServiceNetwork,
    mac: MacAddr,
    max_lease_secs: Option<u32>,
    rng: &mut NetRng,
) -> (ServiceNetwork, DhcpClient) {
    let unconfigured = unconfigured(network);
    let mut client = DhcpClient::new(mac, rng.next_u32()).with_max_lease_secs(max_lease_secs);
    let Ok(started) = monotonic_ms() else {
        return (unconfigured, client);
    };
    let give_up = started.saturating_add(DHCP_LAUNCH_BUDGET_MS);
    let mut link = DemuxLink::for_udp();
    loop {
        let Ok(now) = monotonic_ms() else {
            break;
        };
        if let Some(frame) = client.transmit(now) {
            let _ = link.transmit(frame);
        }
        while let Ok(Some(frame)) = nic_ingress_read_raw() {
            let Ok(now) = monotonic_ms() else {
                break;
            };
            if let DhcpEvent::Bound(lease) = client.handle_frame(frame.as_slice(), now) {
                return (network.with_lease(&lease).unwrap_or(unconfigured), client);
            }
        }
        let Ok(now_ticks) = monotonic_ticks() else {
            break;
        };
        if ticks_to_ms(now_ticks) >= give_up {
            break;
        }
        let deadline = client.next_deadline_ms().unwrap_or(give_up).min(give_up);
        if wait_net_work(NET_WAIT_WORK_RX, now_ticks, Some(ms_to_irq_ticks(deadline))).is_err() {
            break;
        }
    }
    (unconfigured, client)
}

/// `network` with nothing leased: every send unreachable, the resolver only if the launch
/// configuration names one.
fn unconfigured(network: &ServiceNetwork) -> ServiceNetwork {
    ServiceNetwork {
        dhcp: false,
        ..*network
    }
}

/// The DHCP client after launch (#360), and the launch configuration each lease applies to.
struct DhcpRuntime {
    client: DhcpClient,
    launch: ServiceNetwork,
}

static mut DHCP: Option<DhcpRuntime> = None;

fn dhcp_runtime() -> Option<&'static mut DhcpRuntime> {
    // SAFETY: single-threaded service; only the loop touches the client.
    unsafe { (*core::ptr::addr_of_mut!(DHCP)).as_mut() }
}

fn ticks_to_ms(ticks: u64) -> u64 {
    ticks.saturating_mul(tick_period_ns()) / 1_000_000
}

fn monotonic_ms() -> Result<u64, u64> {
    monotonic_ticks().map(ticks_to_ms)
}

fn lease_report_for(event: NetLeaseEvent, lease: &DhcpLease) -> NetLeaseReport {
    NetLeaseReport {
        event,
        address: lease.address.octets(),
        prefix_len: lease.prefix_len,
    }
}

/// Runs the DHCP client (#360): its lease timers, the replies the ingress set aside, and the
/// frame it has due. A lease that is granted, renewed or lost is applied at once
/// ([`apply_network`]). Without a client (a static launch) the set-aside replies are
/// dropped. Returns whether anything moved.
fn pump_dhcp(ctx: &mut ServiceContext<'_>, now_ticks: u64) -> bool {
    let now = ticks_to_ms(now_ticks);
    let mut progressed = false;
    let Some(dhcp) = dhcp_runtime() else {
        while nic_ingress_take_dhcp().is_some() {
            progressed = true;
        }
        return progressed;
    };
    let mut changes = [DhcpEvent::Ignored; INGRESS_DEPTH + 1];
    changes[0] = dhcp.client.poll(now);
    for change in &mut changes[1..] {
        let Some(frame) = nic_ingress_take_dhcp() else {
            break;
        };
        progressed = true;
        *change = dhcp.client.handle_frame(frame.as_slice(), now);
    }
    if let Some(frame) = dhcp.client.transmit(now) {
        let _ = DemuxLink::for_udp().transmit(frame);
        progressed = true;
    }
    let launch = dhcp.launch;
    for change in changes {
        let (network, report) = match change {
            DhcpEvent::Bound(lease) => (
                launch.with_lease(&lease).ok(),
                lease_report_for(NetLeaseEvent::Bound, &lease),
            ),
            DhcpEvent::Renewed(lease) => (
                launch.with_lease(&lease).ok(),
                lease_report_for(NetLeaseEvent::Renewed, &lease),
            ),
            DhcpEvent::Expired(lease) => (None, lease_report_for(NetLeaseEvent::Expired, &lease)),
            DhcpEvent::Ignored | DhcpEvent::Offered | DhcpEvent::Restarted => continue,
        };
        // A lease that does not pass as a configuration leaves the service unconfigured.
        apply_network(ctx, network.unwrap_or(unconfigured(&launch)), report);
        progressed = true;
    }
    progressed
}

fn nic_ingress_take_dhcp() -> Option<FrameBuf> {
    // SAFETY: single-threaded service; only the loop touches the ingress queues.
    unsafe { (*core::ptr::addr_of_mut!(NIC_INGRESS)).pending_dhcp.pop() }
}

/// Moves the service to `network` after a lease change (#360): both stacks' route, the
/// resolver queries go to, the resolver the app policies are judged against, and the one
/// published for `/etc/resolv.conf`. The kernel logs `report` on serial. Connections from
/// an address the service no longer holds fail on their own (unreachable or reset).
fn apply_network(ctx: &mut ServiceContext<'_>, network: ServiceNetwork, report: NetLeaseReport) {
    let old = *service_network();
    unsafe {
        *core::ptr::addr_of_mut!(SERVICE_NETWORK) = network;
    }
    if network.route != old.route {
        if let Ok(resolver) = udp_resolver() {
            resolver.udp_mut().stack_mut().set_route(network.route);
        }
        shared_tcp_transport_mut()
            .stack_mut()
            .set_route(network.route);
    }
    if network.resolver != old.resolver {
        if let Ok(resolver) = udp_resolver() {
            resolver.set_server(
                network
                    .resolver
                    .unwrap_or(SocketAddrV4::new(Ipv4Addr::new([0; 4]), 53)),
            );
        }
        ctx.service.authorizer_mut().set_resolver(network.resolver);
    }
    publish_resolver(ctx.raw_handle, network.resolver, Some(report));
}

/// State every request handler needs; built once by `run_service_loop`.
struct ServiceContext<'a> {
    service: &'a mut ServiceState,
    service_generation: u64,
    raw_handle: u64,
    parked: &'a mut ParkedRequests,
    response_buf: &'a mut [u8; NETWORK_RESPONSE_BYTES],
    response_payload: &'a mut [u8; NETWORK_MAX_PAYLOAD_BYTES],
}

impl ServiceContext<'_> {
    /// Completes `request_id` with `response` and the first `out_len` bytes of
    /// `response_payload`.
    fn complete(&mut self, request_id: u64, response: NetworkResponse, out_len: u32) {
        self.response_buf.copy_from_slice(&response.encode());
        let _ = service_complete(
            self.raw_handle,
            request_id,
            self.response_buf,
            out_len,
            &self.response_payload[..out_len as usize],
        );
    }

    /// Completes (with `Reset`) every parked request matching `matches`, releasing what
    /// the parked work holds.
    fn cancel_parked_where(&mut self, matches: impl Fn(&ParkedRequest) -> bool) {
        let reset = NetworkResponse::Error {
            code: NetworkError::Reset.code(),
        };
        for index in 0..MAX_PARKED_REQUESTS {
            let Some(entry) = self.parked.slots[index].filter(|entry| matches(entry)) else {
                continue;
            };
            self.parked.slots[index] = None;
            if let ParkedWork::TcpConnect { connection, .. } = entry.work {
                let owner = plain_tcp_owner(self.service_generation);
                let _ = shared_tcp_transport_mut().abort(connection, owner);
            }
            self.complete(entry.request_id, reset, 0);
        }
    }

    fn cancel_session(
        &mut self,
        caller: clean_slate_network::protocol::TrustedCaller,
        session: SessionId,
    ) {
        self.cancel_parked_where(|entry| {
            entry.caller == caller && entry.session() == Some(session)
        });
    }
}

/// Earliest tick at which the loop must run even without a request or frame: the TCP
/// stack's timers, parked connect deadlines, the resolver's query deadline, and the TLS
/// transaction's phase deadline.
fn next_service_deadline<F>(ctx: &ServiceContext<'_>, tls: &TlsJob<'_, F>) -> Option<u64> {
    let tls_deadline = tls.active.as_ref().map(|_| TLS_CLOCK.phase_deadline());
    let resolver_deadline = udp_resolver()
        .ok()
        .and_then(|resolver| resolver.next_deadline());
    let dhcp_deadline = dhcp_runtime()
        .and_then(|dhcp| dhcp.client.next_deadline_ms())
        .map(ms_to_irq_ticks);
    [
        shared_tcp_transport_mut().next_timer_deadline(),
        ctx.parked.next_deadline(),
        resolver_deadline,
        tls_deadline,
        dhcp_deadline,
        ledger().next_deadline(),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Splits a `SERVICE_NEXT` record into the request, its trusted caller, and its payload.
#[inline(never)]
fn decode_service_request<'a>(
    request_buf: &[u8; NETWORK_REQUEST_BYTES],
    payload_buf: &'a [u8; NETWORK_SERVICE_NEXT_WIRE_BYTES],
) -> Option<(
    NetworkRequest,
    clean_slate_network::protocol::TrustedCaller,
    &'a [u8],
)> {
    let request = NetworkRequest::decode(request_buf).ok()?;
    let word = |range: core::ops::Range<usize>| -> Option<u64> {
        Some(u64::from_le_bytes(payload_buf.get(range)?.try_into().ok()?))
    };
    let caller =
        clean_slate_network::protocol::TrustedCaller::new(word(0..8)?, word(8..16)?, word(16..24)?);
    let payload_len = u32::from_le_bytes(payload_buf.get(24..28)?.try_into().ok()?) as usize;
    if payload_len > NETWORK_MAX_PAYLOAD_BYTES {
        return None;
    }
    let payload_start = NETWORK_SERVICE_NEXT_METADATA_BYTES;
    let payload = payload_buf.get(payload_start..payload_start.checked_add(payload_len)?)?;
    Some((request, caller, payload))
}

fn plain_tcp_slot(session: SessionId) -> Option<&'static mut Option<LinuxTcpConnection>> {
    let index = session.index() as usize;
    if index >= MAX_SESSIONS as usize {
        return None;
    }
    unsafe { Some(&mut *core::ptr::addr_of_mut!(PLAIN_TCP_BY_SESSION[index])) }
}

fn linux_tcp_connection(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) -> Option<SessionId> {
    plain_tcp_slot(session)
        .and_then(|slot| *slot)
        .filter(|mapping| mapping.owner == caller)
        .map(|mapping| mapping.connection)
}

/// Linux TCP `close` (also run when the holder exits): sends FIN; the shared transport
/// finishes the teardown in `poll` and frees the connection.
fn close_linux_tcp_connection(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) {
    if let Some(slot) = plain_tcp_slot(session) {
        close_tcp_mapping_owned_by(service_generation, caller, slot);
    }
}

fn close_linux_tcp_connections_for_caller(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
) {
    let mappings = unsafe { &mut *core::ptr::addr_of_mut!(PLAIN_TCP_BY_SESSION) };
    for slot in mappings.iter_mut() {
        close_tcp_mapping_owned_by(service_generation, caller, slot);
    }
    let listeners = unsafe { &mut *core::ptr::addr_of_mut!(PLAIN_TCP_LISTENER_BY_SESSION) };
    for slot in listeners.iter_mut() {
        close_tcp_listener_owned_by(service_generation, caller, slot);
    }
}

fn plain_tcp_listener_slot(session: SessionId) -> Option<&'static mut Option<PlainTcpListener>> {
    let index = session.index() as usize;
    if index >= MAX_SESSIONS as usize {
        return None;
    }
    unsafe {
        Some(&mut *core::ptr::addr_of_mut!(
            PLAIN_TCP_LISTENER_BY_SESSION[index]
        ))
    }
}

fn plain_tcp_listener(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) -> Option<ListenerId> {
    plain_tcp_listener_slot(session)
        .and_then(|slot| *slot)
        .filter(|mapping| mapping.owner == caller)
        .map(|mapping| mapping.listener)
}

/// Stops a listener: connections it holds that nobody accepted are reset; accepted ones are
/// sessions of their own and stay open.
fn close_tcp_listener_owned_by(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    slot: &mut Option<PlainTcpListener>,
) {
    let Some(mapping) = slot.filter(|mapping| mapping.owner == caller) else {
        return;
    };
    *slot = None;
    let now = monotonic_ticks().unwrap_or(0);
    let _ = shared_tcp_transport_mut().close_listener(
        now,
        mapping.listener,
        plain_tcp_owner(service_generation),
    );
}

#[inline(never)]
fn close_tcp_mapping_owned_by(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    slot: &mut Option<LinuxTcpConnection>,
) {
    let Some(mapping) = slot.filter(|mapping| mapping.owner == caller) else {
        return;
    };
    *slot = None;
    let tcp = shared_tcp_transport_mut();
    let owner = plain_tcp_owner(service_generation);
    let is_closing = monotonic_ticks()
        .ok()
        .is_some_and(|now| tcp.close(now, mapping.connection, owner).is_ok());
    if !is_closing {
        let _ = tcp.abort(mapping.connection, owner);
    }
}

fn udp_endpoint_slot(session: SessionId) -> Option<&'static mut Option<LinuxUdpEndpoint>> {
    let index = session.index() as usize;
    if index >= MAX_SESSIONS as usize {
        return None;
    }
    unsafe {
        Some(&mut *core::ptr::addr_of_mut!(
            UDP_ENDPOINT_BY_SESSION[index]
        ))
    }
}

fn udp_resolver() -> Result<&'static mut DnsResolver<ServiceLink>, NetworkResponse> {
    unsafe { (*service_dns_resolver_slot()).as_deref_mut() }.ok_or(NetworkResponse::Error {
        code: NetworkError::Protocol.code(),
    })
}

fn close_linux_udp_endpoint(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) {
    let Some(slot) = udp_endpoint_slot(session) else {
        return;
    };
    let Some(mapping) = slot.filter(|mapping| mapping.owner == caller) else {
        return;
    };
    *slot = None;
    if let Ok(resolver) = udp_resolver() {
        let _ = resolver
            .udp_mut()
            .table_mut()
            .close(mapping.endpoint, caller);
    }
}

/// Linux UDP `connect` (the kernel connects before the first send): opens the session's
/// datagram endpoint, or re-points an existing one at the new peer.
fn connect_linux_udp_endpoint(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    dest: SocketAddrV4,
) -> Result<(), NetworkResponse> {
    let slot = udp_endpoint_slot(session).ok_or(NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    })?;
    let tick = monotonic_ticks().map_err(|_| NetworkResponse::Error {
        code: NetworkError::Timeout.code(),
    })?;
    let udp = udp_resolver()?.udp_mut();
    let to_response = |err: NetworkError| NetworkResponse::Error { code: err.code() };
    pin_next_hop(udp.stack_mut(), dest.addr, tick);
    if let Some(mapping) = slot.filter(|mapping| mapping.owner == caller) {
        return udp
            .table_mut()
            .connect(mapping.endpoint, caller, dest)
            .map_err(to_response);
    }
    let endpoint = udp.table_mut().open(caller, None).map_err(to_response)?;
    if let Err(err) = udp.table_mut().connect(endpoint, caller, dest) {
        let _ = udp.table_mut().close(endpoint, caller);
        return Err(to_response(err));
    }
    *slot = Some(LinuxUdpEndpoint {
        owner: caller,
        endpoint,
    });
    Ok(())
}

/// Send and receive only use the endpoint `connect` created; a missing one is an error.
fn linux_udp_endpoint(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) -> Result<SessionId, NetworkResponse> {
    udp_endpoint_slot(session)
        .and_then(|slot| *slot)
        .filter(|mapping| mapping.owner == caller)
        .map(|mapping| mapping.endpoint)
        .ok_or(NetworkResponse::Error {
            code: NetworkError::InvalidRequest.code(),
        })
}

fn forget_linux_udp_endpoints_for_caller(caller: clean_slate_network::protocol::TrustedCaller) {
    let mappings = unsafe { &mut *core::ptr::addr_of_mut!(UDP_ENDPOINT_BY_SESSION) };
    for slot in mappings.iter_mut() {
        if slot.is_some_and(|mapping| mapping.owner == caller) {
            *slot = None;
        }
    }
}

fn handle_service_udp_send(
    service: &mut ServiceState,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    payload: &[u8],
) -> Result<u32, NetworkResponse> {
    let dest = match service.connected_dest(caller, session) {
        Ok(Some(dest)) => dest,
        Ok(None) => {
            return Err(NetworkResponse::Error {
                code: NetworkError::InvalidRequest.code(),
            });
        }
        Err(response) => return Err(response),
    };
    let now = monotonic_ticks().map_err(|_| NetworkResponse::Error {
        code: NetworkError::Timeout.code(),
    })?;
    let udp_sid = linux_udp_endpoint(caller, session)?;
    let udp = udp_resolver()?.udp_mut();
    // When the launch configuration pins the next hop, refresh the pin so a send after the
    // ARP TTL never waits on neighbour discovery; otherwise the stack resolves it with ARP.
    pin_next_hop(udp.stack_mut(), dest.addr, now);
    let sent = udp
        .send(now, udp_sid, caller, Some(dest), payload)
        .map_err(|err| NetworkResponse::Error { code: err.code() })?;
    let _ = udp.poll(now);
    Ok(sent as u32)
}

/// One non-blocking receive attempt on the session's endpoint. Ingress is drained by
/// the service loop, not here.
fn try_udp_receive_once(
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    max_len: u32,
    response_payload: &mut [u8],
) -> Result<Option<u32>, NetworkResponse> {
    let udp_sid = linux_udp_endpoint(caller, session)?;
    let want = (max_len as usize).min(response_payload.len());
    match udp_resolver()?
        .udp_mut()
        .receive(udp_sid, caller, &mut response_payload[..want])
    {
        // `receive` reports the full datagram length; only `want` bytes were copied.
        Ok(Some((_from, datagram_len))) => Ok(Some(datagram_len.min(want) as u32)),
        Ok(None) => Ok(None),
        Err(err) => Err(NetworkResponse::Error { code: err.code() }),
    }
}

/// Moves buffered NIC ingress into the UDP endpoint queues (bounded by the ingress
/// queue depth; overflow is counted by the UDP stack) and drives the shared TCP
/// transport (inbound segments, retransmit and close timers).
#[inline(never)]
fn drain_ingress() {
    let Ok(now) = monotonic_ticks() else {
        return;
    };
    if let Ok(resolver) = udp_resolver() {
        for _ in 0..INGRESS_DEPTH {
            let _ = resolver.poll(now);
        }
    }
    let _ = shared_tcp_transport_mut().poll(now);
}

/// Drives the DNS-over-TCP exchange: starts the next unsent query on a new connection, sends
/// it, and hands the reply (or the failure) back to the resolver, whose parked resolve then
/// completes. The resolver's query deadline bounds the exchange: once the query is no longer
/// waiting (timed out, or its holder exited) the connection is aborted. Returns whether
/// anything moved.
fn pump_dns_over_tcp(service_generation: u64, now: u64) -> bool {
    let Ok(resolver) = udp_resolver() else {
        return false;
    };
    if !resolver.over_tcp() {
        return false;
    }
    let owner = plain_tcp_owner(service_generation);
    let tcp = shared_tcp_transport_mut();
    // SAFETY: only the service loop touches the exchange.
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(DNS_TCP_EXCHANGE) };
    let mut progressed = false;
    if let Some(exchange) = slot.as_mut() {
        let outcome = if !resolver.tcp_query_waiting(exchange.query.query_id) {
            Some(Err(DnsError::Timeout))
        } else {
            step_dns_tcp_exchange(tcp, owner, exchange, now)
        };
        if let Some(result) = outcome {
            if result.is_ok() {
                let _ = tcp.close(now, exchange.connection, owner);
            } else {
                let _ = tcp.abort(exchange.connection, owner);
            }
            let message = &exchange.reply[..exchange.received];
            resolver.complete_tcp_query(exchange.query.query_id, result.map(|()| message), now);
            *slot = None;
            progressed = true;
        }
    }
    if slot.is_none() {
        if let Some(query) = resolver.start_tcp_query() {
            pin_next_hop(tcp.stack_mut(), query.server.addr, now);
            match tcp.connect(now, owner, query.server) {
                Ok(connection) => {
                    *slot = Some(DnsTcpExchange {
                        query,
                        connection,
                        sent: 0,
                        reply: [0; DNS_TCP_MAX_MESSAGE],
                        received: 0,
                    });
                }
                Err(err) => {
                    resolver.complete_tcp_query(query.query_id, Err(DnsError::Transport(err)), now)
                }
            }
            progressed = true;
        }
    }
    progressed
}

/// One step of `exchange`: `Some(Ok)` once the whole reply is in, `Some(Err)` when the
/// connection failed, `None` while it is still under way.
fn step_dns_tcp_exchange(
    tcp: &mut TcpTransport<ServiceLink>,
    owner: clean_slate_network::protocol::TrustedCaller,
    exchange: &mut DnsTcpExchange,
    now: u64,
) -> Option<Result<(), DnsError>> {
    match tcp.state(exchange.connection, owner) {
        Ok(TcpState::SynSent | TcpState::SynReceived) => return None,
        Ok(TcpState::Reset) => return Some(Err(DnsError::Transport(NetworkError::Reset))),
        Ok(_) => {}
        Err(err) => return Some(Err(DnsError::Transport(err))),
    }
    let message = exchange.query.message();
    if exchange.sent < message.len() {
        match tcp.send(now, exchange.connection, owner, &message[exchange.sent..]) {
            Ok(n) => exchange.sent += n,
            Err(err) => return Some(Err(DnsError::Transport(err))),
        }
    }
    loop {
        let want = tcp_message_len(&exchange.reply[..exchange.received])
            .unwrap_or(2)
            .min(DNS_TCP_MAX_MESSAGE);
        if exchange.received >= want {
            return match tcp_message_len(&exchange.reply[..exchange.received]) {
                Some(len) if len <= DNS_TCP_MAX_MESSAGE => Some(Ok(())),
                _ => Some(Err(DnsError::Truncated)),
            };
        }
        match tcp.receive(
            exchange.connection,
            owner,
            &mut exchange.reply[exchange.received..want],
        ) {
            Ok(0) => return None,
            Ok(n) => exchange.received += n,
            Err(err) => return Some(Err(DnsError::Transport(err))),
        }
    }
}

/// Completes parked requests whose condition now holds (after `drain_ingress` fed the
/// stacks). Each completion is sent before the next one reuses `response_payload`.
/// Returns whether any request completed.
fn pump_parked_requests(ctx: &mut ServiceContext<'_>, now: u64) -> bool {
    let mut completed = false;
    for index in 0..MAX_PARKED_REQUESTS {
        let Some(entry) = ctx.parked.slots[index] else {
            continue;
        };
        let Some((response, out_len)) = poll_parked(ctx, &entry, now) else {
            continue;
        };
        ctx.parked.slots[index] = None;
        count_response(&entry.caller, &response);
        record_access(ctx, entry.caller, &entry.request(), &response);
        ctx.complete(entry.request_id, response, out_len);
        completed = true;
    }
    completed
}

/// One non-blocking check of a parked request; `None` while it must keep waiting.
fn poll_parked(
    ctx: &mut ServiceContext<'_>,
    entry: &ParkedRequest,
    now: u64,
) -> Option<(NetworkResponse, u32)> {
    let caller = entry.caller;
    let received = |result: Result<Option<u32>, NetworkResponse>| match result {
        Ok(None) => None,
        Ok(Some(n)) => Some((NetworkResponse::Receive { payload_len: n }, n)),
        Err(response) => Some((response, 0)),
    };
    match entry.work {
        ParkedWork::UdpReceive { session, max_len } => received(try_udp_receive_once(
            caller,
            session,
            max_len,
            &mut ctx.response_payload[..],
        )),
        ParkedWork::TcpReceive { session, max_len } => received(try_tcp_receive_once(
            ctx.service_generation,
            caller,
            session,
            max_len,
            &mut ctx.response_payload[..],
        )),
        ParkedWork::TcpConnect {
            session,
            dest,
            connection,
            deadline,
        } => match plain_tcp_connect_progress(ctx.service_generation, connection) {
            Ok(false) if now < deadline => None,
            Ok(false) => {
                let _ = shared_tcp_transport_mut()
                    .abort(connection, plain_tcp_owner(ctx.service_generation));
                Some((
                    NetworkResponse::Error {
                        code: NetworkError::Timeout.code(),
                    },
                    0,
                ))
            }
            Ok(true) => Some((
                attach_plain_tcp_connection(ctx, caller, session, dest, connection),
                0,
            )),
            Err(response) => {
                let _ = shared_tcp_transport_mut()
                    .abort(connection, plain_tcp_owner(ctx.service_generation));
                Some((response, 0))
            }
        },
        ParkedWork::TcpAccept { session } => match try_tcp_accept_once(ctx, caller, session) {
            Ok(None) => None,
            Ok(Some(response)) | Err(response) => Some((response, 0)),
        },
        ParkedWork::Resolve { query_id, .. } => {
            let result = udp_resolver().ok()?.take_result(query_id, caller)?;
            Some((resolve_response(result), 0))
        }
    }
}

enum LinuxSocketDispatch {
    NotHandled,
    Done(NetworkResponse, u32),
    Deferred,
}

/// Answers at once when `attempt` has a result, otherwise parks `work` until the pump sees
/// its condition hold.
fn receive_or_park(
    ctx: &mut ServiceContext<'_>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    work: ParkedWork,
    attempt: Result<Option<u32>, NetworkResponse>,
) -> LinuxSocketDispatch {
    match attempt {
        Ok(Some(n)) => LinuxSocketDispatch::Done(NetworkResponse::Receive { payload_len: n }, n),
        Ok(None) => park_or_refuse(ctx, request_id, caller, work),
        Err(response) => LinuxSocketDispatch::Done(response, 0),
    }
}

fn park_or_refuse(
    ctx: &mut ServiceContext<'_>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    work: ParkedWork,
) -> LinuxSocketDispatch {
    if ctx.parked.park(ParkedRequest {
        request_id,
        caller,
        work,
    }) {
        LinuxSocketDispatch::Deferred
    } else {
        LinuxSocketDispatch::Done(queue_full(), 0)
    }
}

/// Whether the handshake of `connection` finished (`Ok(true)`), is still running
/// (`Ok(false)`), or failed.
fn plain_tcp_connect_progress(
    service_generation: u64,
    connection: SessionId,
) -> Result<bool, NetworkResponse> {
    let reset = NetworkResponse::Error {
        code: NetworkError::Reset.code(),
    };
    match shared_tcp_transport_mut().state(connection, plain_tcp_owner(service_generation)) {
        // The peer may send data and FIN before the pump observes the connection.
        Ok(TcpState::Established) | Ok(TcpState::CloseWait) => Ok(true),
        Ok(TcpState::Reset) | Ok(TcpState::Closed) => Err(reset),
        Ok(_) => Ok(false),
        // `poll` frees the slot after an acceptable RST; connect must still fail closed.
        Err(NetworkError::NotFound) => Err(reset),
        Err(err) => Err(NetworkResponse::Error { code: err.code() }),
    }
}

/// Records an established connection as the session's stream and answers the connect.
fn attach_plain_tcp_connection(
    ctx: &mut ServiceContext<'_>,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    dest: SocketAddrV4,
    connection: SessionId,
) -> NetworkResponse {
    let owner = plain_tcp_owner(ctx.service_generation);
    let Some(slot) = plain_tcp_slot(session).filter(|slot| slot.is_none()) else {
        let _ = shared_tcp_transport_mut().abort(connection, owner);
        return NetworkResponse::Error {
            code: NetworkError::InvalidRequest.code(),
        };
    };
    if let Err(response) = ctx.service.attach_connected_dest(caller, session, dest) {
        let _ = shared_tcp_transport_mut().abort(connection, owner);
        return response;
    }
    *slot = Some(LinuxTcpConnection {
        owner: caller,
        connection,
    });
    NetworkResponse::Connect
}

/// Linux TCP `connect`: opens a shared-transport connection and parks the request until
/// the handshake finishes or `TCP_CONNECT_TIMEOUT_MS` passes. A session that already
/// holds a connection answers from its state at once.
fn handle_service_plain_tcp_connect(
    ctx: &mut ServiceContext<'_>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    dest: SocketAddrV4,
) -> LinuxSocketDispatch {
    let invalid = NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    };
    let Some(slot) = plain_tcp_slot(session) else {
        return LinuxSocketDispatch::Done(invalid, 0);
    };
    if plain_tcp_listener_slot(session).is_some_and(|listener| listener.is_some()) {
        return LinuxSocketDispatch::Done(invalid, 0);
    }
    match *slot {
        Some(mapping) if mapping.owner == caller => {
            let response =
                match plain_tcp_connect_progress(ctx.service_generation, mapping.connection) {
                    Ok(true) => NetworkResponse::Connect,
                    Ok(false) => invalid,
                    Err(response) => response,
                };
            return LinuxSocketDispatch::Done(response, 0);
        }
        Some(_) => return LinuxSocketDispatch::Done(invalid, 0),
        None => {}
    }
    let connecting = ctx.parked.slots.iter().flatten().any(|entry| {
        entry.caller == caller
            && matches!(entry.work, ParkedWork::TcpConnect { session: s, .. } if s == session)
    });
    if connecting || !ctx.parked.has_room() {
        if !connecting {
            PARKED_REFUSED_FULL.fetch_add(1, Ordering::Relaxed);
        }
        return LinuxSocketDispatch::Done(if connecting { invalid } else { queue_full() }, 0);
    }
    let Ok(now) = monotonic_ticks() else {
        return LinuxSocketDispatch::Done(
            NetworkResponse::Error {
                code: NetworkError::Timeout.code(),
            },
            0,
        );
    };
    let tcp = shared_tcp_transport_mut();
    pin_next_hop(tcp.stack_mut(), dest.addr, now);
    let connection = match tcp.connect(now, plain_tcp_owner(ctx.service_generation), dest) {
        Ok(connection) => connection,
        Err(err) => {
            return LinuxSocketDispatch::Done(NetworkResponse::Error { code: err.code() }, 0)
        }
    };
    park_or_refuse(
        ctx,
        request_id,
        caller,
        ParkedWork::TcpConnect {
            session,
            dest,
            connection,
            deadline: now.saturating_add(ms_to_irq_ticks(TCP_CONNECT_TIMEOUT_MS)),
        },
    )
}

fn handle_service_plain_tcp_send(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    payload: &[u8],
) -> Result<u32, NetworkResponse> {
    let connection = linux_tcp_connection(caller, session).ok_or(NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    })?;
    let tick = monotonic_ticks().map_err(|_| NetworkResponse::Error {
        code: NetworkError::Timeout.code(),
    })?;
    let sent = shared_tcp_transport_mut()
        .send(
            tick,
            connection,
            plain_tcp_owner(service_generation),
            payload,
        )
        .map_err(|err| NetworkResponse::Error { code: err.code() })? as u32;
    Ok(sent)
}

/// Stream `listen` (#359): the session becomes a listener on `port` of the service's address.
/// The policy decision (`authorize_request`) has already let the caller's app listen there.
fn handle_service_plain_tcp_listen(
    ctx: &ServiceContext<'_>,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    port: u16,
) -> NetworkResponse {
    let invalid = NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    };
    let (Some(listener_slot), Some(stream_slot)) =
        (plain_tcp_listener_slot(session), plain_tcp_slot(session))
    else {
        return invalid;
    };
    let connecting = ctx.parked.slots.iter().flatten().any(|entry| {
        entry.caller == caller
            && matches!(entry.work, ParkedWork::TcpConnect { session: s, .. } if s == session)
    });
    if listener_slot.is_some() || stream_slot.is_some() || connecting {
        return invalid;
    }
    let owner = plain_tcp_owner(ctx.service_generation);
    match shared_tcp_transport_mut().listen(owner, port) {
        Ok(listener) => {
            *listener_slot = Some(PlainTcpListener {
                owner: caller,
                listener,
            });
            NetworkResponse::Listen
        }
        Err(err) => NetworkResponse::Error { code: err.code() },
    }
}

/// One non-blocking accept on a listening session: the oldest established connection, now a
/// stream session of the caller's, or `None` while the listener has none ready.
fn try_tcp_accept_once(
    ctx: &mut ServiceContext<'_>,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
) -> Result<Option<NetworkResponse>, NetworkResponse> {
    let error = |err: NetworkError| NetworkResponse::Error { code: err.code() };
    // A listener closed while the accept waited (`close` cancels it first) reads as a reset.
    let listener = plain_tcp_listener(caller, session).ok_or(error(NetworkError::Reset))?;
    let owner = plain_tcp_owner(ctx.service_generation);
    let tcp = shared_tcp_transport_mut();
    let Some(connection) = tcp.accept(listener, owner).map_err(error)? else {
        return Ok(None);
    };
    let peer = match tcp.table().get(connection, owner) {
        Ok(conn) => conn.remote,
        Err(err) => return Err(error(err)),
    };
    let accepted = match ctx.service.open_accepted(caller, peer) {
        Ok(accepted) => accepted,
        Err(response) => {
            let _ = tcp.abort(connection, owner);
            return Err(response);
        }
    };
    match plain_tcp_slot(accepted) {
        Some(slot) if slot.is_none() => {
            *slot = Some(LinuxTcpConnection {
                owner: caller,
                connection,
            });
            Ok(Some(NetworkResponse::Accept {
                session: accepted,
                peer,
            }))
        }
        _ => {
            let _ = tcp.abort(connection, owner);
            let mut out = [0u8; 0];
            let _ = ctx.service.handle_request(
                caller,
                NetworkRequest::Close { session: accepted },
                &[],
                &mut out,
            );
            Err(error(NetworkError::InvalidRequest))
        }
    }
}

/// One non-blocking receive attempt on the session's stream: bytes, `Some(0)` at end of
/// stream, or `None` while the connection has nothing buffered.
fn try_tcp_receive_once(
    service_generation: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    max_len: u32,
    response_payload: &mut [u8],
) -> Result<Option<u32>, NetworkResponse> {
    let connection = linux_tcp_connection(caller, session).ok_or(NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    })?;
    let want = (max_len as usize).min(response_payload.len());
    match shared_tcp_transport_mut().receive(
        connection,
        plain_tcp_owner(service_generation),
        &mut response_payload[..want],
    ) {
        Ok(0) => Ok(None),
        Ok(n) => Ok(Some(n as u32)),
        Err(NetworkError::Closed) => Ok(Some(0)),
        Err(err) => Err(NetworkResponse::Error { code: err.code() }),
    }
}
/// Linux UDP/TCP session requests. Anything else (M7 sessions, resolve) is `NotHandled`.
fn handle_linux_socket_data_plane(
    ctx: &mut ServiceContext<'_>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    request: NetworkRequest,
    payload: &[u8],
) -> LinuxSocketDispatch {
    let Some(session) = request.session() else {
        return LinuxSocketDispatch::NotHandled;
    };
    let kind = match ctx.service.session_kind(caller, session) {
        Ok(kind @ (SocketKind::LinuxUdp | SocketKind::LinuxTcp)) => kind,
        _ => return LinuxSocketDispatch::NotHandled,
    };
    let invalid = NetworkResponse::Error {
        code: NetworkError::InvalidRequest.code(),
    };
    let sent = |result: Result<u32, NetworkResponse>| match result {
        Ok(bytes_sent) => LinuxSocketDispatch::Done(NetworkResponse::Send { bytes_sent }, 0),
        Err(response) => LinuxSocketDispatch::Done(response, 0),
    };
    match (request, kind) {
        (NetworkRequest::Connect { dest, .. }, SocketKind::LinuxUdp) => {
            let (response, out_len) =
                ctx.service
                    .handle_request(caller, request, payload, &mut ctx.response_payload[..]);
            if !matches!(response, NetworkResponse::Connect) {
                return LinuxSocketDispatch::Done(response, out_len);
            }
            match connect_linux_udp_endpoint(caller, session, dest) {
                Ok(()) => LinuxSocketDispatch::Done(response, out_len),
                Err(response) => LinuxSocketDispatch::Done(response, 0),
            }
        }
        (NetworkRequest::Connect { dest, .. }, _) => {
            handle_service_plain_tcp_connect(ctx, request_id, caller, session, dest)
        }
        // #359: only stream sessions listen.
        (NetworkRequest::Listen { .. } | NetworkRequest::Accept { .. }, SocketKind::LinuxUdp) => {
            LinuxSocketDispatch::Done(invalid, 0)
        }
        (NetworkRequest::Listen { port, .. }, _) => LinuxSocketDispatch::Done(
            handle_service_plain_tcp_listen(ctx, caller, session, port),
            0,
        ),
        (NetworkRequest::Accept { .. }, _) => {
            let accepting = ctx.parked.slots.iter().flatten().any(|entry| {
                entry.caller == caller
                    && matches!(entry.work, ParkedWork::TcpAccept { session: s } if s == session)
            });
            if accepting {
                return LinuxSocketDispatch::Done(invalid, 0);
            }
            match try_tcp_accept_once(ctx, caller, session) {
                Ok(Some(response)) | Err(response) => LinuxSocketDispatch::Done(response, 0),
                Ok(None) => {
                    park_or_refuse(ctx, request_id, caller, ParkedWork::TcpAccept { session })
                }
            }
        }
        (NetworkRequest::Send { payload_len, .. }, _) if payload.len() != payload_len as usize => {
            LinuxSocketDispatch::Done(invalid, 0)
        }
        (NetworkRequest::Send { .. }, SocketKind::LinuxUdp) => sent(handle_service_udp_send(
            ctx.service,
            caller,
            session,
            payload,
        )),
        (NetworkRequest::Send { .. }, _) => sent(handle_service_plain_tcp_send(
            ctx.service_generation,
            caller,
            session,
            payload,
        )),
        (NetworkRequest::Receive { max_len, .. }, SocketKind::LinuxUdp) => {
            let attempt =
                try_udp_receive_once(caller, session, max_len, &mut ctx.response_payload[..]);
            let work = ParkedWork::UdpReceive { session, max_len };
            receive_or_park(ctx, request_id, caller, work, attempt)
        }
        (NetworkRequest::Receive { max_len, .. }, _) => {
            let attempt = try_tcp_receive_once(
                ctx.service_generation,
                caller,
                session,
                max_len,
                &mut ctx.response_payload[..],
            );
            let work = ParkedWork::TcpReceive { session, max_len };
            receive_or_park(ctx, request_id, caller, work, attempt)
        }
        (NetworkRequest::Close { .. }, _) => {
            ctx.cancel_session(caller, session);
            if kind == SocketKind::LinuxUdp {
                close_linux_udp_endpoint(caller, session);
            } else {
                close_linux_tcp_connection(ctx.service_generation, caller, session);
                if let Some(slot) = plain_tcp_listener_slot(session) {
                    close_tcp_listener_owned_by(ctx.service_generation, caller, slot);
                }
            }
            let (response, out_len) =
                ctx.service
                    .handle_request(caller, request, payload, &mut ctx.response_payload[..]);
            LinuxSocketDispatch::Done(response, out_len)
        }
        _ => LinuxSocketDispatch::NotHandled,
    }
}

/// Answers `request` at once, or returns `None` when it was parked or started a TLS
/// transaction; the pumps complete those later.
fn handle_service_request<F: Future<Output = TlsJobOutput>>(
    ctx: &mut ServiceContext<'_>,
    tls: &mut TlsJob<'_, F>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    request: NetworkRequest,
    payload: &[u8],
) -> Option<(NetworkResponse, u32)> {
    if ctx.parked.contains(request_id)
        || tls
            .active
            .as_ref()
            .is_some_and(|active| active.request_id == request_id)
    {
        return None;
    }
    // #221 stage E: one policy decision per request, before any handler sees it, so a path
    // that bypasses `NetworkService::handle_request` (resolve, TLS send, plain TCP connect)
    // is judged the same way.
    if let Err(refusal) = ctx.service.authorize_request(&caller, &request) {
        app_stats().record(&caller, NetStatsEvent::Refusal);
        report_refusal(ctx, caller, &request, refusal);
        let code = NetworkError::Denied(refusal.reason).code();
        return Some((NetworkResponse::Error { code }, 0));
    }
    if let NetworkRequest::Stats { max_len } = request {
        return Some(answer_stats(ctx, max_len));
    }
    match handle_linux_socket_data_plane(ctx, request_id, caller, request, payload) {
        LinuxSocketDispatch::Done(response, out_len) => return Some((response, out_len)),
        LinuxSocketDispatch::Deferred => return None,
        LinuxSocketDispatch::NotHandled => {}
    }
    match request {
        NetworkRequest::Resolve { name } => handle_service_resolve(ctx, request_id, caller, name),
        NetworkRequest::Send {
            session,
            payload_len,
        } if matches!(
            ctx.service.session_kind(caller, session),
            Ok(SocketKind::Tcp)
        ) =>
        {
            if payload.len() != payload_len as usize {
                return Some((
                    NetworkResponse::Error {
                        code: NetworkError::InvalidRequest.code(),
                    },
                    0,
                ));
            }
            match start_service_tls_send(ctx, tls, request_id, caller, session, payload) {
                Ok(()) => None,
                Err(response) => Some((response, 0)),
            }
        }
        other => {
            Some(
                ctx.service
                    .handle_request(caller, other, payload, &mut ctx.response_payload[..]),
            )
        }
    }
}

/// #378: the per-app counters. Only the service loop touches them.
static mut APP_STATS: AppNetStats = AppNetStats::new();

fn app_stats() -> &'static mut AppNetStats {
    unsafe { &mut *core::ptr::addr_of_mut!(APP_STATS) }
}

/// Counts what a completed request did for `caller`'s app. Bytes are application bytes: what a
/// `Send` accepted and a `Receive` returned. A resolve is counted when its query goes out
/// (`handle_service_resolve`), a refusal when the policy refuses (`handle_service_request`).
/// Requests cancelled for a close or an exit are not counted.
fn count_response(
    caller: &clean_slate_network::protocol::TrustedCaller,
    response: &NetworkResponse,
) {
    let event = match *response {
        NetworkResponse::Send { bytes_sent } => NetStatsEvent::Sent(bytes_sent),
        NetworkResponse::Receive { payload_len } => NetStatsEvent::Received(payload_len),
        NetworkResponse::Connect | NetworkResponse::Accept { .. } => NetStatsEvent::Connection,
        NetworkResponse::Listen => NetStatsEvent::Listener,
        NetworkResponse::Stats { .. } => return,
        NetworkResponse::Resolve { .. }
        | NetworkResponse::Open { .. }
        | NetworkResponse::Close
        | NetworkResponse::Error { .. } => NetStatsEvent::Seen,
    };
    app_stats().record(caller, event);
}

/// `STATS` (#378): the kernel admitted it on `NET_STATS`, so any caller here may read every
/// app's row. As many rows as fit `max_len`; the response says how many the table holds.
fn answer_stats(ctx: &mut ServiceContext<'_>, max_len: u32) -> (NetworkResponse, u32) {
    let want = (max_len as usize).min(ctx.response_payload.len());
    let table = app_stats().encode(&mut ctx.response_payload[..want]);
    let len = u32::from(table.rows) * clean_slate_native_abi::net::NET_APP_STATS_ROW_BYTES as u32;
    (
        NetworkResponse::Stats {
            rows: table.rows,
            apps: table.apps,
            untracked: table.untracked,
        },
        len,
    )
}

/// A retried refusal is reported at most once per this many milliseconds.
const REFUSAL_REPORT_INTERVAL_MS: u64 = 10_000;

static mut REFUSAL_REPORTS: RefusalReports = RefusalReports::new(0);

fn refusal_reports() -> &'static mut RefusalReports {
    unsafe { &mut *core::ptr::addr_of_mut!(REFUSAL_REPORTS) }
}

/// Sends a policy refusal to the audit log (`NET_SUBOP_AUDIT_REFUSAL`). Allowed decisions are
/// not sent: the kernel already records each client's use of its capability, and the audit
/// store keeps every refusal, so only refusals, and a retried one only once per interval, cost
/// a disk write. A failed report changes nothing for the caller, who is refused either way.
fn report_refusal(
    ctx: &ServiceContext<'_>,
    caller: clean_slate_network::protocol::TrustedCaller,
    request: &NetworkRequest,
    refusal: NetworkRefusal,
) {
    let target = refusal.target.or(match *request {
        NetworkRequest::Resolve { .. } => Some(NetworkTarget::Resolve),
        NetworkRequest::Connect { session, dest } => {
            let transport = match ctx.service.session_kind(caller, session) {
                Ok(SocketKind::Udp | SocketKind::LinuxUdp) => NetTransport::Udp,
                _ => NetTransport::Tcp,
            };
            Some(NetworkTarget::Destination { transport, dest })
        }
        _ => None,
    });
    let destination = match (target, *request) {
        (Some(target), _) => audit_destination(target),
        (None, NetworkRequest::Open { kind }) => NetDestination {
            transport: match kind {
                SocketKind::Udp | SocketKind::LinuxUdp => NetTransport::Udp,
                SocketKind::Tcp | SocketKind::LinuxTcp => NetTransport::Tcp,
            },
            addr: [0; 4],
            port: 0,
        },
        (None, _) => return,
    };
    let requested = match request {
        NetworkRequest::Resolve { .. } => Rights::NET_RESOLVE,
        _ => Rights::NET_CONNECT,
    };
    let Ok(now) = monotonic_ticks() else {
        return;
    };
    let reports = refusal_reports();
    if !reports.should_report(caller, destination.encode(), now) {
        return;
    }
    let _ = net_request([
        NET_SUBOP_AUDIT_REFUSAL,
        ctx.raw_handle,
        caller.pid,
        caller.instance_generation,
        destination.encode(),
        u64::from(requested.bits()),
    ]);
}

/// #408: the shortest time between two reports of one ledger entry.
const LEDGER_REPORT_INTERVAL_MS: u64 = 10_000;

/// #408: the privacy-ledger table. Only the service loop touches it.
static mut LEDGER: NetLedger = NetLedger::new(0);

fn ledger() -> &'static mut NetLedger {
    unsafe { &mut *core::ptr::addr_of_mut!(LEDGER) }
}

/// Ledger time; a clock that fails reads as 0, which only delays reports.
fn ledger_now() -> u64 {
    monotonic_ticks().unwrap_or(0)
}

/// Sends one allowed access to the audit ring (`NET_SUBOP_AUDIT_ACCESS`). The kernel names the
/// app. A failed report changes nothing for the client, whose access went ahead either way.
fn send_access_report(raw_handle: u64, report: LedgerReport<'_>) {
    let wire = report.report.encode();
    let name = if report.name.is_empty() {
        0
    } else {
        report.name.as_ptr() as u64
    };
    let _ = net_request([
        NET_SUBOP_AUDIT_ACCESS,
        raw_handle,
        wire.as_ptr() as u64,
        name,
        report.name.len() as u64,
        0,
    ]);
}

fn net_destination(transport: NetTransport, dest: SocketAddrV4) -> NetDestination {
    NetDestination {
        transport,
        addr: dest.addr.octets(),
        port: dest.port,
    }
}

/// Tells the ledger what a completed request did for `caller`: a connection opened or
/// accepted, bytes moved, a session closed, a name looked up. Called beside `count_response`,
/// so cancelled requests record nothing.
fn record_access(
    ctx: &ServiceContext<'_>,
    caller: clean_slate_network::protocol::TrustedCaller,
    request: &NetworkRequest,
    response: &NetworkResponse,
) {
    let raw_handle = ctx.raw_handle;
    let mut report = |report: LedgerReport<'_>| send_access_report(raw_handle, report);
    let now = ledger_now();
    match (*request, *response) {
        (NetworkRequest::Connect { session, dest }, NetworkResponse::Connect) => {
            let transport = match ctx.service.session_kind(caller, session) {
                Ok(SocketKind::Udp | SocketKind::LinuxUdp) => NetTransport::Udp,
                Ok(SocketKind::Tcp | SocketKind::LinuxTcp) => NetTransport::Tcp,
                Err(_) => return,
            };
            let dest = net_destination(transport, dest);
            ledger().opened(caller, session.index(), dest, now, &mut report);
        }
        (NetworkRequest::Accept { .. }, NetworkResponse::Accept { session, peer }) => {
            let owner = plain_tcp_owner(ctx.service_generation);
            let local_port = plain_tcp_slot(session)
                .and_then(|slot| *slot)
                .and_then(|mapping| {
                    shared_tcp_transport_mut()
                        .table()
                        .get(mapping.connection, owner)
                        .ok()
                        .map(|conn| conn.local.port)
                })
                .unwrap_or(0);
            let dest = NetDestination {
                transport: NetTransport::TcpListen,
                addr: peer.addr.octets(),
                port: local_port,
            };
            ledger().opened(caller, session.index(), dest, now, &mut report);
        }
        (NetworkRequest::Send { session, .. }, NetworkResponse::Send { bytes_sent }) => {
            ledger().sent(session.index(), bytes_sent);
        }
        (NetworkRequest::Receive { session, .. }, NetworkResponse::Receive { payload_len }) => {
            ledger().received(session.index(), payload_len);
        }
        (NetworkRequest::Close { session }, NetworkResponse::Close) => {
            ledger().closed(session.index(), now, &mut report);
        }
        (NetworkRequest::Resolve { name }, NetworkResponse::Resolve { addr, .. }) => {
            ledger().looked_up(caller, name.as_bytes(), 1, addr.octets(), now, &mut report);
        }
        (NetworkRequest::Resolve { name }, NetworkResponse::Error { code })
            if code == NetworkError::NotFound.code() =>
        {
            ledger().looked_up(caller, name.as_bytes(), 0, [0; 4], now, &mut report);
        }
        _ => {}
    }
}

fn resolve_response(
    result: Result<(Ipv4Addr, u32), clean_slate_network::dns::DnsError>,
) -> NetworkResponse {
    match result {
        Ok((addr, ttl)) => NetworkResponse::Resolve { addr, ttl },
        Err(err) => NetworkResponse::Error {
            code: NetworkError::from(err).code(),
        },
    }
}

/// Answers from the cache, or starts a query and parks the request; the resolver's own
/// deadline (enforced in `drain_ingress`) bounds the wait.
fn handle_service_resolve(
    ctx: &mut ServiceContext<'_>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    name: BoundedHostname,
) -> Option<(NetworkResponse, u32)> {
    let error = |err: NetworkError| Some((NetworkResponse::Error { code: err.code() }, 0));
    let hostname = name;
    let Ok(name) = name.as_str() else {
        return error(NetworkError::InvalidRequest);
    };
    let Ok(resolver) = udp_resolver() else {
        return error(NetworkError::NotFound);
    };
    let Ok(now) = monotonic_ticks() else {
        return error(NetworkError::Timeout);
    };
    if !ctx.parked.has_room() {
        PARKED_REFUSED_FULL.fetch_add(1, Ordering::Relaxed);
        return Some((queue_full(), 0));
    }
    let query_id = match resolver.resolve(now, caller, name) {
        Ok(ResolveOutcome::Cached { addr, ttl }) => {
            return Some((NetworkResponse::Resolve { addr, ttl }, 0));
        }
        Ok(ResolveOutcome::Pending { query_id }) => query_id,
        Err(err) => return error(NetworkError::from(err)),
    };
    app_stats().record(&caller, NetStatsEvent::DnsLookup);
    ctx.parked.park(ParkedRequest {
        request_id,
        caller,
        work: ParkedWork::Resolve {
            query_id,
            name: hostname,
        },
    });
    None
}

/// Starts the TLS transaction for an M7 TCP `Send`: copies the request, claims the TLS
/// scratch, and installs the transaction future that `pump_tls_job` drives.
fn start_service_tls_send<F: Future<Output = TlsJobOutput>>(
    ctx: &mut ServiceContext<'_>,
    tls: &mut TlsJob<'_, F>,
    request_id: u64,
    caller: clean_slate_network::protocol::TrustedCaller,
    session: SessionId,
    payload: &[u8],
) -> Result<(), NetworkResponse> {
    if tls.active.is_some() {
        TLS_REFUSED_BUSY.fetch_add(1, Ordering::Relaxed);
        return Err(queue_full());
    }
    let scratch = TlsScratchGuard::claim()?;
    let remote = match ctx.service.connected_dest(caller, session) {
        Ok(Some(dest)) => dest,
        Ok(None) => {
            return Err(NetworkResponse::Error {
                code: NetworkError::InvalidRequest.code(),
            });
        }
        Err(response) => return Err(response),
    };
    let now = monotonic_ticks().map_err(|_| NetworkResponse::Error {
        code: NetworkError::Timeout.code(),
    })?;
    let rng = shared_tcp_transport_mut().fork_rng();
    pin_next_hop(shared_tcp_transport_mut().stack_mut(), remote.addr, now);
    let mut input = TlsJobInput {
        remote,
        owner: plain_tcp_owner(ctx.service_generation),
        budget: TlsTransactionBudget {
            handshake_ticks: ms_to_irq_ticks(TLS_HANDSHAKE_TIMEOUT_MS),
            io_ticks: ms_to_irq_ticks(TLS_IO_TIMEOUT_MS),
        },
        rng,
        request: [0u8; NETWORK_MAX_PAYLOAD_BYTES],
        request_len: payload.len(),
        wall_unix: wall_clock_unix(),
    };
    input
        .request
        .get_mut(..payload.len())
        .ok_or(NetworkResponse::Error {
            code: NetworkError::InvalidRequest.code(),
        })?
        .copy_from_slice(payload);
    tls.future.set(Some((tls.start)(input)));
    tls.active = Some(ActiveTls {
        request_id,
        caller,
        session,
        bytes_sent: payload.len() as u32,
        scratch,
    });
    Ok(())
}

/// Polls the in-flight TLS transaction once and completes its request when it resolves or
/// its phase deadline passes. Returns whether the request completed.
fn pump_tls_job<F: Future<Output = TlsJobOutput>>(
    ctx: &mut ServiceContext<'_>,
    tls: &mut TlsJob<'_, F>,
    now: u64,
) -> bool {
    let Some(future) = tls.future.as_mut().as_pin_mut() else {
        return false;
    };
    TLS_CLOCK.set_now(now);
    let output = match with_tls_scratch(|| future.poll(&mut Context::from_waker(Waker::noop()))) {
        Poll::Ready(output) => Some(output),
        Poll::Pending if now >= TLS_CLOCK.phase_deadline() => None,
        Poll::Pending => return false,
    };
    // Dropping an unfinished transaction aborts its TCP connection.
    drop_tls_future(&mut tls.future);
    let Some(active) = tls.active.take() else {
        return true;
    };
    let tls_error = |err| NetworkResponse::Error {
        code: map_tls_error_code(err) as u16,
    };
    let response = match output {
        None => tls_error(TlsError::Timeout),
        Some(TlsJobOutput {
            result: Ok(len),
            response,
        }) => match active.scratch.verify_reused().and_then(|()| {
            ctx.service
                .stage_response_payload(active.caller, active.session, &response[..len])
        }) {
            Ok(()) => NetworkResponse::Send {
                bytes_sent: active.bytes_sent,
            },
            Err(response) => response,
        },
        Some(TlsJobOutput {
            result: Err(err), ..
        }) => tls_error(err),
    };
    count_response(&active.caller, &response);
    let request = NetworkRequest::Send {
        session: active.session,
        payload_len: active.bytes_sent,
    };
    record_access(ctx, active.caller, &request, &response);
    ctx.complete(active.request_id, response, 0);
    true
}

/// Drops the in-flight TLS transaction (aborting its connection) if `caller` owns it.
fn cancel_tls_job_for<F>(
    ctx: &mut ServiceContext<'_>,
    tls: &mut TlsJob<'_, F>,
    caller: clean_slate_network::protocol::TrustedCaller,
) {
    if !tls
        .active
        .as_ref()
        .is_some_and(|active| active.caller == caller)
    {
        return;
    }
    drop_tls_future(&mut tls.future);
    if let Some(active) = tls.active.take() {
        let reset = NetworkResponse::Error {
            code: NetworkError::Reset.code(),
        };
        ctx.complete(active.request_id, reset, 0);
    }
}

fn current_heap_offset() -> usize {
    NEXT_HEAP_OFFSET.load(Ordering::SeqCst)
}

struct TlsScratchGuard {
    checkpoint: usize,
}

impl TlsScratchGuard {
    fn claim() -> Result<Self, NetworkResponse> {
        if TLS_SCRATCH_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(NetworkResponse::Error {
                code: NetworkError::Protocol.code(),
            });
        }
        let checkpoint = TLS_HEAP_CHECKPOINT.load(Ordering::SeqCst);
        if current_heap_offset() != checkpoint {
            TLS_SCRATCH_ACTIVE.store(false, Ordering::SeqCst);
            return Err(NetworkResponse::Error {
                code: NetworkError::Protocol.code(),
            });
        }
        Ok(Self { checkpoint })
    }

    fn verify_reused(&self) -> Result<(), NetworkResponse> {
        let current = current_heap_offset();
        let bootstrap = bootstrap_mut();
        bootstrap.tls_heap_after_last = current as u64;
        if current != self.checkpoint {
            return Err(NetworkResponse::Error {
                code: NetworkError::Protocol.code(),
            });
        }
        bootstrap.tls_transactions = bootstrap.tls_transactions.saturating_add(1);
        Ok(())
    }
}

impl Drop for TlsScratchGuard {
    fn drop(&mut self) {
        TLS_SCRATCH_ACTIVE.store(false, Ordering::SeqCst);
    }
}

fn drain_holder_exits<F>(ctx: &mut ServiceContext<'_>, tls: &mut TlsJob<'_, F>) {
    loop {
        let mut caller_buf = [0u8; 24];
        let status = net_request([
            NET_SUBOP_POP_HOLDER_EXIT,
            0,
            caller_buf.as_mut_ptr() as u64,
            0,
            0,
            0,
        ]);
        if status == 0 {
            return;
        }
        if status >= u64::MAX - 4095 {
            return;
        }
        let caller = clean_slate_network::protocol::TrustedCaller::new(
            u64::from_le_bytes(caller_buf[0..8].try_into().unwrap()),
            u64::from_le_bytes(caller_buf[8..16].try_into().unwrap()),
            u64::from_le_bytes(caller_buf[16..24].try_into().unwrap()),
        );
        ctx.cancel_parked_where(|entry| entry.caller == caller);
        cancel_tls_job_for(ctx, tls, caller);
        if let Some(resolver) = unsafe { (*service_dns_resolver_slot()).as_mut() } {
            resolver.on_holder_exit(caller);
        }
        forget_linux_udp_endpoints_for_caller(caller);
        close_linux_tcp_connections_for_caller(ctx.service_generation, caller);
        refusal_reports().forget(caller);
        app_stats().on_holder_exit(&caller);
        // Before the exit is acknowledged, while the kernel still counts the caller a client.
        let raw_handle = ctx.raw_handle;
        ledger().holder_exit(caller, ledger_now(), &mut |report| {
            send_access_report(raw_handle, report)
        });
        let (sessions, pending) = ctx.service.on_holder_exit(caller);
        let ack = net_request([
            NET_SUBOP_ACK_HOLDER_EXIT,
            sessions as u64,
            pending as u64,
            0,
            0,
            0,
        ]);
        if ack >= u64::MAX - 4095 {
            return;
        }
    }
}

fn service_next(
    role_handle: u64,
    request_buf: &mut [u8; NETWORK_REQUEST_BYTES],
    payload_buf: &mut [u8; NETWORK_SERVICE_NEXT_WIRE_BYTES],
) -> Result<u64, u64> {
    let status = net_request([
        NET_SUBOP_SERVICE_NEXT,
        role_handle,
        request_buf.as_mut_ptr() as u64,
        payload_buf.as_mut_ptr() as u64,
        payload_buf.len() as u64,
        0,
    ]);
    if status >= u64::MAX - 4095 {
        return Err(status);
    }
    Ok(status)
}

fn service_complete(
    role_handle: u64,
    request_id: u64,
    response_wire: &[u8; NETWORK_RESPONSE_BYTES],
    payload_len: u32,
    payload: &[u8],
) -> Result<(), u64> {
    let status = net_request([
        NET_SUBOP_SERVICE_COMPLETE,
        role_handle,
        request_id,
        response_wire.as_ptr() as u64,
        payload.as_ptr() as u64,
        payload_len as u64,
    ]);
    if status >= u64::MAX - 4095 {
        return Err(status);
    }
    Ok(())
}

fn open_session(handle: u64, kind: SocketKind) -> Result<SessionId, u64> {
    let open = NetworkRequest::Open { kind }.encode();
    let open_id = client_submit(handle, &open, &[])?;
    let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    match poll_until_done(handle, open_id, &mut payload)? {
        NetworkResponse::Open { session } => Ok(session),
        _ => Err(0),
    }
}

fn open_udp_session(handle: u64) -> Result<SessionId, u64> {
    open_session(handle, SocketKind::Udp)
}

fn open_tcp_session(handle: u64) -> Result<SessionId, u64> {
    open_session(handle, SocketKind::Tcp)
}

fn connect_session(handle: u64, session: SessionId, dest: SocketAddrV4) -> Result<(), u64> {
    let request = NetworkRequest::Connect { session, dest }.encode();
    let request_id = client_submit(handle, &request, &[])?;
    let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    match poll_until_done(handle, request_id, &mut payload)? {
        NetworkResponse::Connect => Ok(()),
        NetworkResponse::Error { code } => Err(code as u64),
        _ => Err(0),
    }
}

fn send_session(handle: u64, session: SessionId, payload: &[u8]) -> Result<u32, u64> {
    let request = NetworkRequest::Send {
        session,
        payload_len: payload.len() as u32,
    }
    .encode();
    let request_id = client_submit(handle, &request, payload)?;
    let mut response_payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    match poll_until_done(handle, request_id, &mut response_payload)? {
        NetworkResponse::Send { bytes_sent } => Ok(bytes_sent),
        NetworkResponse::Error { code } => Err(code as u64),
        _ => Err(0),
    }
}

fn receive_session(handle: u64, session: SessionId, out: &mut [u8]) -> Result<usize, u64> {
    let request = NetworkRequest::Receive {
        session,
        max_len: out.len() as u32,
    }
    .encode();
    let request_id = client_submit(handle, &request, &[])?;
    match poll_until_done(handle, request_id, out)? {
        NetworkResponse::Receive { payload_len } => Ok(payload_len as usize),
        NetworkResponse::Error { code } => Err(code as u64),
        _ => Err(0),
    }
}

fn client_handle() -> Result<u64, u64> {
    network_capability(NETWORK_CLIENT_DEVICE_ID)
}

fn client_submit(
    handle: u64,
    request_wire: &[u8; NETWORK_REQUEST_BYTES],
    payload: &[u8],
) -> Result<u64, u64> {
    let status = net_request([
        NET_SUBOP_SUBMIT,
        handle,
        request_wire.as_ptr() as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
    ]);
    if status >= u64::MAX - 4095 {
        return Err(status);
    }
    Ok(status)
}

fn client_poll(
    handle: u64,
    request_id: u64,
    response_wire: &mut [u8; NETWORK_RESPONSE_BYTES],
    out_payload: &mut [u8],
) -> Result<u64, u64> {
    let status = net_request([
        NET_SUBOP_POLL,
        handle,
        request_id,
        response_wire.as_mut_ptr() as u64,
        out_payload.as_mut_ptr() as u64,
        out_payload.len() as u64,
    ]);
    if status == NETWORK_STATUS_PENDING {
        return Err(NETWORK_STATUS_PENDING);
    }
    if status >= u64::MAX - 4095 {
        return Err(status);
    }
    Ok(status)
}

/// The kernel blocks `POLL` until the request completes; it only answers `PENDING` when
/// that wait was cancelled, which the fixtures treat as a failure rather than re-polling.
fn poll_until_done(
    handle: u64,
    request_id: u64,
    out_payload: &mut [u8],
) -> Result<NetworkResponse, u64> {
    let mut response_wire = [0u8; NETWORK_RESPONSE_BYTES];
    client_poll(handle, request_id, &mut response_wire, out_payload)?;
    NetworkResponse::decode(&response_wire).map_err(|_| 0u64)
}

fn run_converged_client(bootstrap: &mut NetworkServiceBootstrap) -> Result<u64, u64> {
    bootstrap.aux_status = 1;
    bootstrap.aux_status = 2;
    let resolved_addr = run_dns_phase()?;
    bootstrap.aux_status = 3;
    bootstrap.aux_status = 4;
    let first_len = run_tls_phase(resolved_addr)?;
    bootstrap.aux_status = 5;
    let second_len = run_tls_phase(resolved_addr)?;
    bootstrap.echo_len = (first_len + second_len) as u64;
    // Like `run_client_echo`, leave exactly one session open at exit: the kernel test
    // expects holder-exit reclamation of that session and reuses its id for the
    // stale-generation-denial phase.
    let handle = client_handle()?;
    bootstrap.net_role_handle = handle;
    let lingering = open_udp_session(handle)?;
    bootstrap.session_id_raw = lingering.raw();
    bootstrap.aux_status = 6;
    Ok(NETWORK_SERVICE_RESULT_OK)
}

fn run_dns_phase() -> Result<Ipv4Addr, u64> {
    let handle = client_handle()?;
    let probe = probe();
    let name = core::str::from_utf8(probe.resolve_name()).map_err(|_| 0u64)?;
    let name = BoundedHostname::try_from_str(name).map_err(|_| 0u64)?;
    let request = NetworkRequest::Resolve { name }.encode();
    let request_id = client_submit(handle, &request, &[])?;
    let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    let response = poll_until_done(handle, request_id, &mut payload)?;
    match response {
        NetworkResponse::Resolve { addr, ttl }
            if addr == Ipv4Addr::new(probe.expect_ipv4) && ttl == probe.expect_ttl =>
        {
            Ok(addr)
        }
        NetworkResponse::Error { code } => Err(code as u64),
        _ => Err(0),
    }
}

fn run_tls_phase(resolved_addr: Ipv4Addr) -> Result<usize, u64> {
    let handle = client_handle()?;
    let session = open_tcp_session(handle)?;
    let probe = probe();
    let remote_tls = SocketAddrV4::new(resolved_addr, probe.tls_port);
    connect_session(handle, session, remote_tls)?;
    let bytes_sent = send_session(handle, session, probe.request())?;
    if bytes_sent as usize != probe.request().len() {
        return Err(0);
    }
    let mut app_buf = [0u8; 64];
    let n = receive_session(handle, session, &mut app_buf)?;
    if &app_buf[..n] != probe.response() {
        return Err(0);
    }
    let close = NetworkRequest::Close { session }.encode();
    let close_id = client_submit(handle, &close, &[])?;
    let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    match poll_until_done(handle, close_id, &mut payload)? {
        NetworkResponse::Close => Ok(n),
        NetworkResponse::Error { code } => Err(code as u64),
        _ => Err(0),
    }
}

fn map_tls_error_code(err: TlsError) -> u64 {
    match err {
        TlsError::Tcp(_) => 7,
        TlsError::Handshake => 7,
        TlsError::PeerIdentity => 7,
        TlsError::Protocol => 7,
        TlsError::TruncatedRecord => 7,
        TlsError::Timeout => 7,
        TlsError::Closed => 7,
        TlsError::BufferTooSmall => 7,
        TlsError::Rng => 7,
        TlsError::NoClock => 7,
    }
}

fn run_client_echo(bootstrap: &mut NetworkServiceBootstrap) -> Result<u64, u64> {
    let handle = client_handle()?;
    bootstrap.net_role_handle = handle;
    let open = NetworkRequest::Open {
        kind: SocketKind::Udp,
    }
    .encode();
    let open_id = client_submit(handle, &open, &[])?;
    let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
    let open_response = poll_until_done(handle, open_id, &mut payload)?;
    let session = match open_response {
        NetworkResponse::Open { session } => session,
        _ => return Err(0),
    };
    bootstrap.session_id_raw = session.raw();
    let echo = b"m7-echo-payload";
    let send = NetworkRequest::Send {
        session,
        payload_len: echo.len() as u32,
    }
    .encode();
    let send_id = client_submit(handle, &send, echo)?;
    let _ = poll_until_done(handle, send_id, &mut payload)?;
    let recv = NetworkRequest::Receive {
        session,
        max_len: payload.len() as u32,
    }
    .encode();
    let recv_id = client_submit(handle, &recv, &[])?;
    let recv_response = poll_until_done(handle, recv_id, &mut payload)?;
    let len = match recv_response {
        NetworkResponse::Receive { payload_len } => payload_len as u64,
        _ => return Err(0),
    };
    if &payload[..len as usize] != echo {
        return Err(0);
    }
    bootstrap.echo_len = len;
    Ok(NETWORK_SERVICE_RESULT_OK)
}

/// Leaves exactly one request parked in the service for the kernel to fail at termination.
///
/// The receive waits on a connected UDP endpoint whose peer never sends, so only shutdown
/// can end it. The service takes pending requests lowest slot first and the receive was
/// queued first, so once the follow-up open completes the receive is already parked.
fn run_inflight_arm() -> Result<u64, u64> {
    let handle = client_handle()?;
    let session = open_session(handle, SocketKind::LinuxUdp)?;
    // A peer port that never answers (the launcher's probe names it).
    let silent = SocketAddrV4::new(Ipv4Addr::new(probe().silent_ipv4), probe().silent_port);
    connect_session(handle, session, silent)?;
    let receive = NetworkRequest::Receive {
        session,
        max_len: 64,
    }
    .encode();
    let _ = client_submit(handle, &receive, &[])?;
    let _ = open_udp_session(handle)?;
    Ok(NETWORK_SERVICE_RESULT_OK)
}

fn run_stale_close(bootstrap: &mut NetworkServiceBootstrap) -> Result<u64, u64> {
    let handle = client_handle()?;
    let session = SessionId::from_raw(bootstrap.session_id_raw);
    let close = NetworkRequest::Close { session }.encode();
    let close_id = match client_submit(handle, &close, &[]) {
        Err(SYSCALL_ESTALE) => {
            bootstrap.aux_status = session.generation().get();
            return Ok(NETWORK_SERVICE_RESULT_OK);
        }
        other => other?,
    };
    let mut payload = [0u8; 64];
    let response = poll_until_done(handle, close_id, &mut payload)?;
    match response {
        NetworkResponse::Error { code }
            if code == NetworkError::Denied(DenialReason::StaleGeneration).code() =>
        {
            bootstrap.aux_status = session.generation().get();
            Ok(NETWORK_SERVICE_RESULT_OK)
        }
        _ => Err(0),
    }
}

fn run_capacity_loop(bootstrap: &mut NetworkServiceBootstrap) -> Result<u64, u64> {
    let handle = client_handle()?;
    let generation = SessionGeneration::new(bootstrap.service_generation);
    bootstrap.aux_status = 0;
    for _ in 0..=(MAX_SESSIONS * 4) {
        let open = NetworkRequest::Open {
            kind: SocketKind::Udp,
        }
        .encode();
        let open_id = client_submit(handle, &open, &[])?;
        let mut payload = [0u8; NETWORK_MAX_PAYLOAD_BYTES];
        let open_response = poll_until_done(handle, open_id, &mut payload)?;
        let session = match open_response {
            NetworkResponse::Open { session } => {
                if !session.matches_generation(generation) {
                    return Err(0);
                }
                session
            }
            _ => return Err(0),
        };
        let send = NetworkRequest::Send {
            session,
            payload_len: 1,
        }
        .encode();
        let send_id = client_submit(handle, &send, b"x")?;
        let _ = poll_until_done(handle, send_id, &mut payload)?;
        let recv = NetworkRequest::Receive {
            session,
            max_len: payload.len() as u32,
        }
        .encode();
        let recv_id = client_submit(handle, &recv, &[])?;
        let _ = poll_until_done(handle, recv_id, &mut payload)?;
        let close = NetworkRequest::Close { session }.encode();
        let close_id = client_submit(handle, &close, &[])?;
        let _ = poll_until_done(handle, close_id, &mut payload)?;
        bootstrap.aux_status += 1;
    }
    bootstrap.result_code = NETWORK_SERVICE_RESULT_OK;
    Ok(NETWORK_SERVICE_RESULT_OK)
}
