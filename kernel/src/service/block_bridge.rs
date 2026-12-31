//! Kernel side of the storage service's block transport.
//!
//! The bridge drives the virtio-blk device through the queued block interface
//! (`clean_slate_block::queue::BlockQueue`, #539): a [`DeviceBlockQueue`] of
//! one slot over the driver, whose one buffer is the driver's DMA region. A
//! syscall leases that buffer, copies a write's payload into it, submits the
//! request and blocks on [`BLOCK_COMPLETION_KEY`] until the queue's next
//! deadline; the device's queue interrupt wakes the key, and the restarted
//! syscall takes the completion, copies a read's data out and drops the
//! buffer back into the pool. A request still on the device at its deadline
//! ends `TimedOut`: the queue resets the device first (#199), which stops its
//! DMA, and the request completes as reset-required. If the reset fails,
//! every later request fails closed as reset-required.
//!
//! The syscall itself stays synchronous, one request per call, so the storage
//! service runs on the queue unchanged; that is the queue at depth 1.
//!
//! A request is two console lines, one when it arrives and one when it completes, except for a
//! storage-service instance that takes session ends (#550): its reads, writes and flushes are
//! counted ([`BlockCounts`]) and the counts printed when it exits. That is the one caller whose
//! `SERVICE_NEXT` mode says so (`capability::object::session`); the v4 service, a service that
//! refused its volume, any other program and every start-up request still log each line. So does
//! any completion that is not `ok`, whoever the caller.

use crate::capability::object::session;
use crate::device::virtio::block::{VirtioBlockDevice, BLOCK_COMPLETION_TIMEOUT_NS};
use crate::device::virtio::block_queue::{DeviceBlockQueue, QueueHardware, VirtioBlockHardware};
use crate::diagnostics::log::kernel_log_fmt;
use crate::sched::wait::{wake_all_registered, WaitKey};
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
use crate::selftest::slatefs_service;
use crate::sync::global_cell::GlobalCell;
use crate::time::{monotonic_ns, tsc_hz};
use clean_slate_block::queue::{
    BlockQueue, BlockRequest, Completion, Outcome, RequestId, SubmitError,
};
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_capability::HolderId;
use clean_slate_service_fixtures::{
    block_io_status, block_response, classify_block_request, BlockRequestAction, BlockTransportOp,
    BlockTransportRequest, BlockTransportResponse, BlockTransportStatus, STORAGE_BLOCK_DEVICE_ID,
};
use clean_slate_service_lifecycle::InstanceGeneration;

const KERNEL_BLOCK_SIZE: u32 = 512;
const KERNEL_BLOCK_COUNT: u64 = 8;
const KERNEL_MAX_TRANSFER_BLOCKS: u32 = 4;

/// Woken by the virtio-block queue interrupt: the queue's completion
/// notification.
pub(crate) const BLOCK_COMPLETION_KEY: WaitKey = WaitKey(0x48_u64 << 56);

/// The bridge's queue: one slot, so one request at the device at a time.
type KernelBlockQueue = DeviceBlockQueue<VirtioBlockHardware, 1>;

/// Process instance that submitted a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockCaller {
    pub(crate) pid: u64,
    pub(crate) generation: InstanceGeneration,
}

/// What the syscall does next with a block request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockRequestStep {
    /// Write this response to the caller; the request is finished.
    Complete(BlockTransportResponse),
    /// Block on [`BLOCK_COMPLETION_KEY`] until this monotonic deadline, then retry.
    Wait { deadline_ns: u64 },
}

/// The request in the queue's one slot and who asked for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlightRequest {
    owner: BlockCaller,
    request: BlockTransportRequest,
    id: RequestId,
}

/// Write requests received from the most recent process that sent one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WriteRequestCount {
    pid: u64,
    requests: u64,
}

impl WriteRequestCount {
    fn record(&mut self, pid: u64) {
        if self.pid != pid {
            *self = Self { pid, requests: 0 };
        }
        self.requests = self.requests.saturating_add(1);
    }

    fn requests_from(&self, pid: u64) -> u64 {
        if self.pid == pid {
            self.requests
        } else {
            0
        }
    }
}

/// The block requests of one storage-service instance since it first asked for session ends
/// (module documentation). A request is counted when it arrives, so one its caller never
/// harvested is counted too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BlockCounts {
    reads: u64,
    writes: u64,
    flushes: u64,
    /// Bytes read and written by the requests that completed `ok`.
    bytes: u64,
    /// Completions that were not `ok`; each was logged as well.
    failures: u64,
}

impl core::fmt::Display for BlockCounts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "reads={} writes={} flushes={} bytes={} failures={}",
            self.reads, self.writes, self.flushes, self.bytes, self.failures
        )
    }
}

/// Where a request of `op` from `pid` is counted instead of logged; `None` to log it. A geometry
/// request has no count, so it is always logged.
fn counted_for(pid: u64, op: BlockTransportOp) -> Option<&'static mut BlockCounts> {
    if op == BlockTransportOp::Geometry {
        return None;
    }
    session::block_counts(HolderId(pid))
}

/// `request` from `pid` arrived: counted or logged (module documentation).
fn log_block_request(pid: u64, request: &BlockTransportRequest) {
    if let Some(counts) = counted_for(pid, request.operation) {
        let count = match request.operation {
            BlockTransportOp::Read => &mut counts.reads,
            BlockTransportOp::Write => &mut counts.writes,
            BlockTransportOp::Flush => &mut counts.flushes,
            BlockTransportOp::Geometry => return,
        };
        *count = count.saturating_add(1);
        return;
    }
    log_request_line(request);
}

fn log_request_line(request: &BlockTransportRequest) {
    kernel_log_fmt(format_args!(
        "[BLK ] request op={} id={}\n",
        block_op_name(request.operation),
        request.request_id
    ));
}

/// `request` from `pid` completed with `status`: counted or logged (module documentation), a
/// failure always logged, after the request's own line if that was only counted.
pub(crate) fn log_block_completion(
    pid: u64,
    request: &BlockTransportRequest,
    status: BlockTransportStatus,
) {
    if let Some(counts) = counted_for(pid, request.operation) {
        if status == BlockTransportStatus::Ok {
            counts.bytes = counts.bytes.saturating_add(u64::from(request.buffer_len));
            return;
        }
        counts.failures = counts.failures.saturating_add(1);
        log_request_line(request);
    }
    kernel_log_fmt(format_args!(
        "[BLK ] completion id={} status={}\n",
        request.request_id,
        block_status_name(status as u8)
    ));
}

fn block_status_name(raw: u8) -> &'static str {
    match raw {
        0 => "ok",
        1 => "invalid-protocol",
        2 => "invalid-request",
        3 => "unsupported",
        4 => "device-fault",
        5 => "timeout",
        6 => "reset-required",
        _ => "unknown",
    }
}

struct KernelBlockBackend {
    transport_initialized: bool,
    queue: Option<KernelBlockQueue>,
    in_flight: Option<InFlightRequest>,
    reported_uncalibrated_clock: bool,
    write_requests: WriteRequestCount,
}

impl KernelBlockBackend {
    const fn new() -> Self {
        Self {
            transport_initialized: false,
            queue: None,
            in_flight: None,
            reported_uncalibrated_clock: false,
            write_requests: WriteRequestCount {
                pid: 0,
                requests: 0,
            },
        }
    }

    fn ensure_transport(&mut self) {
        if self.transport_initialized {
            return;
        }
        self.transport_initialized = true;
        match VirtioBlockDevice::discover(wake_block_completion) {
            Ok(device) => {
                let geometry = device.geometry();
                kernel_log_fmt(format_args!(
                    "[BLK ] virtio-block ready blocks={} block-size={}\n",
                    geometry.block_count(),
                    geometry.logical_block_size()
                ));
                self.queue = Some(DeviceBlockQueue::new(
                    VirtioBlockHardware::new(device),
                    BLOCK_COMPLETION_TIMEOUT_NS,
                ));
            }
            Err(message) => {
                kernel_log_fmt(format_args!(
                    "[BLK ] virtio block discovery failed: {message}\n"
                ));
            }
        }
    }
}

static BLOCK_BACKEND: GlobalCell<KernelBlockBackend> = GlobalCell::new(KernelBlockBackend::new());

/// Block write requests the bridge has received from `pid`, counted on each request's first
/// syscall entry (a resumed request is not counted again). 0 once another process has written.
pub(crate) fn write_requests_from(pid: u64) -> u64 {
    let backend = unsafe { &*BLOCK_BACKEND.get() };
    backend.write_requests.requests_from(pid)
}

/// Whether a request is on the device and not yet harvested by its caller's syscall. The
/// hooks build's resource snapshot waits for it (#602). Read from the idle hook with interrupts
/// masked: the backend is only changed inside a block syscall, which also runs masked and holds
/// no borrow across its block, and the completion interrupt only wakes the waiter.
#[cfg(feature = "system-test-hooks")]
pub(crate) fn request_in_flight() -> bool {
    let backend = unsafe { &*BLOCK_BACKEND.get() };
    backend.in_flight.is_some()
}

/// Interrupt context: only wakes the waiter; the harvest runs in its syscall.
fn wake_block_completion() {
    wake_all_registered(BLOCK_COMPLETION_KEY);
}

/// Advance `request` for `caller` by one syscall entry. `payload` is the
/// caller's buffer: the source of a write, the destination of a read.
///
/// Runs with interrupts masked (syscall context), so a completion interrupt
/// cannot slip between the harvest check here and the caller's block.
pub(crate) fn step_kernel_block_request(
    caller: BlockCaller,
    request: &BlockTransportRequest,
    payload: &mut [u8],
) -> BlockRequestStep {
    let backend = unsafe { &mut *BLOCK_BACKEND.get() };
    // Logged or counted on every entry except a resume of the caller's own in-flight request.
    let resuming = matches!(backend.in_flight, Some(current) if current.owner == caller && current.request == *request);
    if !resuming {
        log_block_request(caller.pid, request);
        if request.operation == BlockTransportOp::Write {
            backend.write_requests.record(caller.pid);
        }
    }
    backend.ensure_transport();
    let Some(queue) = backend.queue.as_mut() else {
        return BlockRequestStep::Complete(transport_fault_response(request));
    };
    if tsc_hz().is_none() {
        if !backend.reported_uncalibrated_clock {
            backend.reported_uncalibrated_clock = true;
            kernel_log_fmt(format_args!(
                "[BLK ] block completion deadlines require a calibrated TSC\n"
            ));
        }
        let geometry = publish_contract_geometry(queue.geometry());
        return BlockRequestStep::Complete(block_response(
            request,
            geometry,
            BlockTransportStatus::DeviceFault,
        ));
    }
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    match slatefs_service::before_block_request(caller.pid, request, resuming) {
        slatefs_service::BlockFault::None => {}
        slatefs_service::BlockFault::Fail => {
            let geometry = publish_contract_geometry(queue.geometry());
            let status = BlockTransportStatus::DeviceFault;
            return BlockRequestStep::Complete(block_response(request, geometry, status));
        }
        slatefs_service::BlockFault::Hold => return slatefs_service::HELD,
    }
    let step = step_request(
        &mut backend.in_flight,
        queue,
        caller,
        request,
        payload,
        monotonic_ns(),
        |owner| crate::process::live_instance_generation(owner.pid) == Some(owner.generation),
    );
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    let step = slatefs_service::after_block_step(caller.pid, request, payload, step);
    step
}

fn step_request<H: QueueHardware>(
    in_flight: &mut Option<InFlightRequest>,
    queue: &mut DeviceBlockQueue<H, 1>,
    caller: BlockCaller,
    request: &BlockTransportRequest,
    payload: &mut [u8],
    now_ns: u64,
    owner_is_live: impl Fn(BlockCaller) -> bool,
) -> BlockRequestStep {
    let geometry = publish_contract_geometry(queue.geometry());
    if let Some(current) = *in_flight {
        let resuming = current.owner == caller && current.request == *request;
        // The caller moved on (or its instance died): nobody will harvest the
        // request, so drain it here instead of waiting for its owner.
        let orphaned = current.owner == caller || !owner_is_live(current.owner);
        // Anyone may end a request past its deadline. One that is not on the
        // device any more (no deadline) is already terminal.
        let expired = queue
            .next_deadline()
            .is_none_or(|deadline_ns| now_ns >= deadline_ns);
        if !(resuming || orphaned || expired) {
            return wait_for(queue, now_ns);
        }
        let Some(completion) = queue.take_completion() else {
            return wait_for(queue, now_ns);
        };
        *in_flight = None;
        report_timeout(queue, &current, &completion);
        if resuming {
            return BlockRequestStep::Complete(finish(request, geometry, completion, payload));
        }
        // Dropping the completion returns its buffer to the pool.
    }
    start_request(in_flight, queue, geometry, caller, request, payload, now_ns)
}

fn start_request<H: QueueHardware>(
    in_flight: &mut Option<InFlightRequest>,
    queue: &mut DeviceBlockQueue<H, 1>,
    geometry: BlockGeometry,
    caller: BlockCaller,
    request: &BlockTransportRequest,
    payload: &mut [u8],
    now_ns: u64,
) -> BlockRequestStep {
    let queued = match classify_block_request(request, geometry, payload.len()) {
        BlockRequestAction::Respond(status) => {
            return BlockRequestStep::Complete(block_response(request, geometry, status));
        }
        BlockRequestAction::Flush => BlockRequest::Flush,
        action @ (BlockRequestAction::Read | BlockRequestAction::Write) => {
            // The slot is empty, so the pool's buffer is free unless the
            // device was failed closed with it.
            let Some(mut buffer) = queue.lease_buffer(payload.len()) else {
                return BlockRequestStep::Complete(block_response(
                    request,
                    geometry,
                    BlockTransportStatus::ResetRequired,
                ));
            };
            let (lba, blocks) = (request.lba, request.blocks);
            if action == BlockRequestAction::Read {
                BlockRequest::Read {
                    lba,
                    blocks,
                    buffer,
                }
            } else {
                buffer.as_mut().copy_from_slice(payload);
                BlockRequest::Write {
                    lba,
                    blocks,
                    buffer,
                }
            }
        }
    };
    let id = match queue.submit(queued) {
        Ok(id) => id,
        Err(rejected) => {
            let status = match rejected.error {
                SubmitError::Invalid(error) => block_io_status(error),
                SubmitError::QueueFull | SubmitError::IdsExhausted => {
                    BlockTransportStatus::DeviceFault
                }
            };
            return BlockRequestStep::Complete(block_response(request, geometry, status));
        }
    };
    let current = InFlightRequest {
        owner: caller,
        request: *request,
        id,
    };
    *in_flight = Some(current);
    // A request the device refused is already terminal.
    match queue.take_completion() {
        Some(completion) => {
            *in_flight = None;
            report_timeout(queue, &current, &completion);
            BlockRequestStep::Complete(finish(request, geometry, completion, payload))
        }
        None => wait_for(queue, now_ns),
    }
}

/// Sleep until the request's deadline; the completion interrupt ends it early.
fn wait_for<H: QueueHardware>(queue: &DeviceBlockQueue<H, 1>, now_ns: u64) -> BlockRequestStep {
    BlockRequestStep::Wait {
        deadline_ns: queue
            .next_deadline()
            .unwrap_or(now_ns.saturating_add(BLOCK_COMPLETION_TIMEOUT_NS)),
    }
}

/// The response for a completed request; a completed read's data goes to
/// `payload`.
fn finish<B: AsRef<[u8]>>(
    request: &BlockTransportRequest,
    geometry: BlockGeometry,
    completion: Completion<B>,
    payload: &mut [u8],
) -> BlockTransportResponse {
    let mut status = completion_status(completion.outcome);
    if status == BlockTransportStatus::Ok && request.operation == BlockTransportOp::Read {
        match completion.buffer {
            Some(buffer) if buffer.as_ref().len() == payload.len() => {
                payload.copy_from_slice(buffer.as_ref())
            }
            _ => status = BlockTransportStatus::DeviceFault,
        }
    }
    block_response(request, geometry, status)
}

fn report_timeout<H: QueueHardware, B>(
    queue: &DeviceBlockQueue<H, 1>,
    current: &InFlightRequest,
    completion: &Completion<B>,
) {
    if completion.id != current.id || completion.outcome != Outcome::TimedOut {
        return;
    }
    if queue.hardware().is_ready() {
        kernel_log_fmt(format_args!(
            "[BLK ] request id={} timed out; device reset\n",
            current.request.request_id
        ));
    } else {
        kernel_log_fmt(format_args!(
            "[BLK ] request id={} timed out; device reset failed\n",
            current.request.request_id
        ));
    }
}

/// A request that timed out, was reset or never started has an unknown or no
/// effect; the storage service treats all three as reset-required.
fn completion_status(outcome: Outcome) -> BlockTransportStatus {
    match outcome {
        Outcome::Completed => BlockTransportStatus::Ok,
        Outcome::Failed(error) => block_io_status(error),
        Outcome::TimedOut | Outcome::Reset | Outcome::Cancelled => {
            BlockTransportStatus::ResetRequired
        }
    }
}

fn block_op_name(op: BlockTransportOp) -> &'static str {
    match op {
        BlockTransportOp::Geometry => "geometry",
        BlockTransportOp::Read => "read",
        BlockTransportOp::Write => "write",
        BlockTransportOp::Flush => "flush",
    }
}

fn transport_fault_response(request: &BlockTransportRequest) -> BlockTransportResponse {
    block_response(
        request,
        contract_geometry_fallback(),
        BlockTransportStatus::DeviceFault,
    )
}

fn contract_geometry_fallback() -> BlockGeometry {
    BlockGeometry::new(
        BlockDeviceId::new(STORAGE_BLOCK_DEVICE_ID),
        KERNEL_BLOCK_SIZE,
        KERNEL_BLOCK_COUNT,
        KERNEL_MAX_TRANSFER_BLOCKS,
        false,
    )
    .expect("fallback geometry must be valid")
}

fn publish_contract_geometry(transport_geometry: BlockGeometry) -> BlockGeometry {
    BlockGeometry::new(
        BlockDeviceId::new(STORAGE_BLOCK_DEVICE_ID),
        transport_geometry.logical_block_size(),
        transport_geometry.block_count(),
        transport_geometry.max_transfer_blocks(),
        transport_geometry.is_read_only(),
    )
    .expect("virtio geometry should stay valid when published with contract device id")
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::device::virtio::block_queue::test_device::{
        test_hardware, DeviceState, TestHardware,
    };
    use clean_slate_block::{BlockIoError, BlockTransportError};

    #[test]
    fn write_requests_are_counted_for_the_latest_writer_only() {
        let mut count = WriteRequestCount {
            pid: 0,
            requests: 0,
        };
        assert_eq!(count.requests_from(7), 0);
        count.record(7);
        count.record(7);
        assert_eq!(count.requests_from(7), 2);
        assert_eq!(count.requests_from(8), 0);
        // A replacement instance starts from zero; the old pid no longer reports a count.
        count.record(8);
        assert_eq!(count.requests_from(8), 1);
        assert_eq!(count.requests_from(7), 0);
    }

    /// `service` asks `SERVICE_NEXT` for the first time, which fixes its mode. Taking session
    /// ends needs the boot epoch reported first.
    fn ask_service_next(service: BlockCaller, takes_session_ends: bool) {
        session::ask_service_next_for_test(HolderId(service.pid), takes_session_ends);
    }

    /// `service` holds the service role and reported this boot's epoch.
    fn report_epoch(service: BlockCaller) {
        let role = crate::capability::grant_root(
            HolderId(service.pid),
            clean_slate_capability::ResourceRef::object(
                clean_slate_service_fixtures::OBJECT_SERVICE_ROLE_ID,
            ),
            clean_slate_capability::Rights::INSPECT,
        )
        .expect("grant")
        .encode();
        let holder = HolderId(service.pid);
        assert_eq!(session::report_boot_epoch(holder, role, 3), 0);
    }

    /// What the console shows of one request of `caller` that ends with `status`, through the
    /// bridge's own entry. The test has no device, so the entry itself answers a fault; the
    /// completion is logged as the syscall does it, with `status`.
    fn lines_of(
        caller: BlockCaller,
        request: &BlockTransportRequest,
        status: BlockTransportStatus,
    ) -> std::string::String {
        unsafe { &mut *BLOCK_BACKEND.get() }.transport_initialized = true;
        crate::diagnostics::log::capture_test_log();
        step_kernel_block_request(caller, request, &mut [0; 512]);
        log_block_completion(caller.pid, request, status);
        crate::diagnostics::log::take_test_log()
    }

    fn flush_request(request_id: u64) -> BlockTransportRequest {
        BlockTransportRequest {
            operation: BlockTransportOp::Flush,
            blocks: 0,
            buffer_len: 0,
            ..read_request(request_id)
        }
    }

    const BOTH_LINES: &str = "[BLK ] request op=read id=7\n[BLK ] completion id=7 status=ok\n";

    /// #550: an instance's start-up requests, and every request of one that takes no session
    /// ends (v4, a refused volume), are two lines each, and its exit adds none.
    #[test]
    fn a_service_that_takes_no_session_ends_logs_every_request() {
        let ok = BlockTransportStatus::Ok;
        assert_eq!(lines_of(OWNER, &read_request(7), ok), BOTH_LINES);
        ask_service_next(OWNER, false);
        assert_eq!(lines_of(OWNER, &read_request(7), ok), BOTH_LINES);
        assert_eq!(
            lines_of(OWNER, &write_request(8), ok),
            "[BLK ] request op=write id=8\n[BLK ] completion id=8 status=ok\n"
        );
        assert_eq!(
            lines_of(OWNER, &flush_request(9), ok),
            "[BLK ] request op=flush id=9\n[BLK ] completion id=9 status=ok\n"
        );
        crate::capability::object::reclaim_object_requests_for_holder(HolderId(OWNER.pid));
        assert_eq!(crate::diagnostics::log::take_test_log(), "");
    }

    /// #550: from its first `SERVICE_NEXT` taking session ends, an instance's reads, writes and
    /// flushes are counts, on one line at its exit. What it asked before is not in them.
    #[test]
    fn a_service_that_takes_session_ends_has_counts_and_one_line_at_exit() {
        let ok = BlockTransportStatus::Ok;
        report_epoch(OWNER);
        assert_eq!(
            lines_of(OWNER, &read_request(7), ok),
            BOTH_LINES,
            "start-up"
        );
        ask_service_next(OWNER, true);
        for id in 1..=3 {
            assert_eq!(lines_of(OWNER, &read_request(id), ok), "");
        }
        for id in 4..=5 {
            assert_eq!(lines_of(OWNER, &write_request(id), ok), "");
        }
        assert_eq!(lines_of(OWNER, &flush_request(6), ok), "");
        // Not one of the counts, so still logged.
        let geometry = BlockTransportRequest {
            operation: BlockTransportOp::Geometry,
            ..flush_request(9)
        };
        assert_eq!(
            lines_of(OWNER, &geometry, ok),
            "[BLK ] request op=geometry id=9\n[BLK ] completion id=9 status=ok\n"
        );
        let exit = || {
            crate::capability::object::reclaim_object_requests_for_holder(HolderId(OWNER.pid));
            crate::diagnostics::log::take_test_log()
        };
        assert_eq!(
            exit(),
            "[STOR] storage service blocks pid=4 reads=3 writes=2 flushes=1 bytes=2560 \
             failures=0\n"
        );
        assert_eq!(exit(), "", "once");
        // The counts went with the instance.
        assert_eq!(lines_of(OWNER, &read_request(7), ok), BOTH_LINES);
    }

    /// #550: a completion that is not `ok` is logged in either mode with its request, and counted
    /// as a failure with no bytes where the request is counted.
    #[test]
    fn a_failed_completion_is_always_logged() {
        let failures = [
            (BlockTransportStatus::InvalidRequest, "invalid-request"),
            (BlockTransportStatus::DeviceFault, "device-fault"),
            (BlockTransportStatus::ResetRequired, "reset-required"),
        ];
        report_epoch(OWNER);
        ask_service_next(OWNER, true);
        ask_service_next(OTHER, false);
        for (status, name) in failures {
            let both = std::format!(
                "[BLK ] request op=write id=8\n[BLK ] completion id=8 status={name}\n"
            );
            assert_eq!(lines_of(OWNER, &write_request(8), status), both);
            assert_eq!(lines_of(OTHER, &write_request(8), status), both);
        }
        assert_eq!(
            session::block_counts(HolderId(OWNER.pid)).copied(),
            Some(BlockCounts {
                writes: 3,
                failures: 3,
                ..BlockCounts::default()
            })
        );
    }

    /// #550: another program's requests are logged while a counted instance lives, are not in
    /// that instance's counts, and its exit prints no counts.
    #[test]
    fn another_caller_is_logged_beside_a_counted_service() {
        let ok = BlockTransportStatus::Ok;
        report_epoch(OWNER);
        ask_service_next(OWNER, true);
        assert_eq!(lines_of(OTHER, &read_request(7), ok), BOTH_LINES);
        assert_eq!(
            session::block_counts(HolderId(OWNER.pid)).copied(),
            Some(BlockCounts::default())
        );
        crate::capability::object::reclaim_object_requests_for_holder(HolderId(OTHER.pid));
        assert_eq!(crate::diagnostics::log::take_test_log(), "");
        assert_eq!(lines_of(OWNER, &read_request(7), ok), "", "still counted");
    }

    /// #550: a request that waited for the device is counted once, not at each entry.
    #[test]
    fn a_resumed_request_is_counted_once() {
        report_epoch(OWNER);
        ask_service_next(OWNER, true);
        let request = read_request(1);
        lines_of(OWNER, &request, BlockTransportStatus::Ok);
        let (mut queue, _state) = test_queue();
        let id = queue.submit(BlockRequest::Flush).expect("submit");
        unsafe { &mut *BLOCK_BACKEND.get() }.in_flight = Some(InFlightRequest {
            owner: OWNER,
            request,
            id,
        });
        step_kernel_block_request(OWNER, &request, &mut [0; 512]);
        assert_eq!(
            session::block_counts(HolderId(OWNER.pid)).map(|counts| counts.reads),
            Some(1)
        );
    }

    const OWNER: BlockCaller = BlockCaller {
        pid: 4,
        generation: InstanceGeneration(1),
    };
    const OTHER: BlockCaller = BlockCaller {
        pid: 5,
        generation: InstanceGeneration(1),
    };

    type TestQueue = DeviceBlockQueue<TestHardware, 1>;

    /// The bridge's queue over the host test device: depth 1, one buffer.
    fn test_queue() -> (TestQueue, Rc<RefCell<DeviceState>>) {
        let (hardware, state) = test_hardware(1, 1);
        (
            DeviceBlockQueue::new(hardware, BLOCK_COMPLETION_TIMEOUT_NS),
            state,
        )
    }

    fn read_request(request_id: u64) -> BlockTransportRequest {
        BlockTransportRequest {
            request_id,
            device_id: STORAGE_BLOCK_DEVICE_ID,
            operation: BlockTransportOp::Read,
            lba: 2,
            blocks: 1,
            buffer_len: 512,
        }
    }

    fn write_request(request_id: u64) -> BlockTransportRequest {
        BlockTransportRequest {
            operation: BlockTransportOp::Write,
            ..read_request(request_id)
        }
    }

    struct Bridge {
        in_flight: Option<InFlightRequest>,
        queue: TestQueue,
        state: Rc<RefCell<DeviceState>>,
    }

    impl Bridge {
        fn new() -> Self {
            let (queue, state) = test_queue();
            Self {
                in_flight: None,
                queue,
                state,
            }
        }

        fn step_with(
            &mut self,
            caller: BlockCaller,
            request: &BlockTransportRequest,
            payload: &mut [u8],
            now_ns: u64,
            owner_is_live: impl Fn(BlockCaller) -> bool,
        ) -> BlockRequestStep {
            self.state.borrow_mut().now_ns = now_ns;
            step_request(
                &mut self.in_flight,
                &mut self.queue,
                caller,
                request,
                payload,
                now_ns,
                owner_is_live,
            )
        }

        fn step(
            &mut self,
            caller: BlockCaller,
            request: &BlockTransportRequest,
            payload: &mut [u8],
            now_ns: u64,
        ) -> BlockRequestStep {
            self.step_with(caller, request, payload, now_ns, |_| true)
        }

        /// The device finishes the request it holds.
        fn complete(&self) {
            let id = self.state.borrow().held[0].id;
            self.state.borrow_mut().finish(id, Ok(()));
        }
    }

    fn completed_status(step: BlockRequestStep) -> BlockTransportStatus {
        match step {
            BlockRequestStep::Complete(response) => response.status,
            BlockRequestStep::Wait { .. } => panic!("expected a completed request"),
        }
    }

    #[test]
    fn read_waits_for_interrupt_then_harvests_into_payload() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().fill_block(2, 0x5a);
        let request = read_request(3);
        let mut payload = [0u8; 512];

        let first = bridge.step(OWNER, &request, &mut payload, 10);
        assert_eq!(
            first,
            BlockRequestStep::Wait {
                deadline_ns: 10 + BLOCK_COMPLETION_TIMEOUT_NS
            }
        );
        let spurious = bridge.step(OWNER, &request, &mut payload, 20);
        assert!(matches!(spurious, BlockRequestStep::Wait { .. }));

        bridge.complete();
        let done = bridge.step(OWNER, &request, &mut payload, 30);
        assert_eq!(completed_status(done), BlockTransportStatus::Ok);
        assert_eq!(payload, [0x5a; 512]);
        assert!(bridge.in_flight.is_none());
        assert_eq!(bridge.state.borrow().lent(), 0);
    }

    #[test]
    fn write_goes_to_the_device_from_the_leased_buffer() {
        let mut bridge = Bridge::new();
        let request = write_request(4);
        let mut payload = [0x6b; 512];

        assert!(matches!(
            bridge.step(OWNER, &request, &mut payload, 0),
            BlockRequestStep::Wait { .. }
        ));
        bridge.complete();
        let done = bridge.step(OWNER, &request, &mut payload, 1);
        assert_eq!(completed_status(done), BlockTransportStatus::Ok);
        let state = bridge.state.borrow();
        assert_eq!(state.block(&state.disk, 2), [0x6b; 512]);
    }

    #[test]
    fn deadline_abandons_request_and_fails_closed() {
        let mut bridge = Bridge::new();
        let request = read_request(4);
        let mut payload = [0u8; 512];

        bridge.step(OWNER, &request, &mut payload, 0);
        let expired = bridge.step(OWNER, &request, &mut payload, BLOCK_COMPLETION_TIMEOUT_NS);
        assert_eq!(
            completed_status(expired),
            BlockTransportStatus::ResetRequired
        );
        assert_eq!(bridge.state.borrow().resets, 1);
        assert!(bridge.in_flight.is_none());
    }

    /// #539: until the timed-out write's terminal completion, its buffer stays
    /// with the device and no other request can lease it; the reset comes
    /// before the buffer is back in the pool.
    #[test]
    fn a_timed_out_write_keeps_its_buffer_until_the_reset() {
        let mut bridge = Bridge::new();
        let mut payload = [0x7c; 512];
        bridge.step(OWNER, &write_request(5), &mut payload, 0);

        let mut other_payload = [0u8; 512];
        let blocked = bridge.step(OTHER, &read_request(6), &mut other_payload, 1);
        assert_eq!(
            blocked,
            BlockRequestStep::Wait {
                deadline_ns: BLOCK_COMPLETION_TIMEOUT_NS
            }
        );
        assert_eq!(bridge.state.borrow().lent(), 1);
        assert!(bridge.queue.lease_buffer(512).is_none());
        assert_eq!(bridge.state.borrow().resets, 0);

        let expired = bridge.step(
            OWNER,
            &write_request(5),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert_eq!(
            completed_status(expired),
            BlockTransportStatus::ResetRequired
        );
        assert_eq!(bridge.state.borrow().resets, 1);
        assert!(bridge.state.borrow().held.is_empty());
        assert_eq!(bridge.state.borrow().lent(), 0);
    }

    /// #199: the timed-out caller fails, the device is reset, and the next
    /// request (the same caller retrying) is submitted and completes.
    #[test]
    fn timeout_resets_device_and_next_request_succeeds() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().fill_block(2, 0x3c);
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(9), &mut payload, 0);
        let expired = bridge.step(
            OWNER,
            &read_request(9),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert_eq!(
            completed_status(expired),
            BlockTransportStatus::ResetRequired
        );
        assert_eq!(bridge.state.borrow().resets, 1);
        assert_eq!(
            payload, [0u8; 512],
            "a failed read leaves the payload alone"
        );

        let now = BLOCK_COMPLETION_TIMEOUT_NS + 1;
        let retry = bridge.step(OWNER, &read_request(10), &mut payload, now);
        assert!(matches!(retry, BlockRequestStep::Wait { .. }));
        bridge.complete();
        let done = bridge.step(OWNER, &read_request(10), &mut payload, now);
        assert_eq!(completed_status(done), BlockTransportStatus::Ok);
        assert_eq!(payload, [0x3c; 512]);
    }

    #[test]
    fn failed_reset_fails_later_requests_closed() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().reset_fails = true;
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(11), &mut payload, 0);
        let expired = bridge.step(
            OWNER,
            &read_request(11),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert_eq!(
            completed_status(expired),
            BlockTransportStatus::ResetRequired
        );
        let later = bridge.step(
            OTHER,
            &read_request(12),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS + 1,
        );
        assert_eq!(completed_status(later), BlockTransportStatus::ResetRequired);
        assert!(bridge.in_flight.is_none());
        assert_eq!(bridge.state.borrow().lent(), 0);
    }

    #[test]
    fn second_caller_waits_behind_live_owner_until_deadline() {
        let mut bridge = Bridge::new();
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(5), &mut payload, 0);

        let mut other_payload = [0u8; 512];
        let blocked = bridge.step(OTHER, &read_request(6), &mut other_payload, 1);
        assert_eq!(
            blocked,
            BlockRequestStep::Wait {
                deadline_ns: BLOCK_COMPLETION_TIMEOUT_NS
            }
        );
        assert_eq!(bridge.in_flight.map(|f| f.owner), Some(OWNER));

        let after_deadline = bridge.step(
            OTHER,
            &read_request(6),
            &mut other_payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert_eq!(
            bridge.state.borrow().resets,
            1,
            "stuck request is abandoned at its deadline"
        );
        assert!(matches!(after_deadline, BlockRequestStep::Wait { .. }));
        assert_eq!(bridge.in_flight.map(|f| f.owner), Some(OTHER));
    }

    #[test]
    fn a_completed_request_waits_for_its_live_owner() {
        let mut bridge = Bridge::new();
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(13), &mut payload, 0);
        bridge.complete();

        let mut other_payload = [0u8; 512];
        let blocked = bridge.step(OTHER, &read_request(14), &mut other_payload, 1);
        assert!(matches!(blocked, BlockRequestStep::Wait { .. }));
        assert_eq!(bridge.in_flight.map(|f| f.owner), Some(OWNER));

        let done = bridge.step(OWNER, &read_request(13), &mut payload, 2);
        assert_eq!(completed_status(done), BlockTransportStatus::Ok);
    }

    #[test]
    fn dead_owner_completion_is_drained_without_touching_new_payload() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().fill_block(2, 0x11);
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(7), &mut payload, 0);
        bridge.complete();

        let mut other_payload = [0u8; 512];
        let started = bridge.step_with(OTHER, &read_request(8), &mut other_payload, 1, |owner| {
            owner != OWNER
        });
        assert!(matches!(started, BlockRequestStep::Wait { .. }));
        assert_eq!(other_payload, [0u8; 512]);
        assert_eq!(bridge.in_flight.map(|f| f.request.request_id), Some(8));
    }

    #[test]
    fn a_request_the_device_finishes_while_starting_completes_at_once() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().fill_block(2, 0x4e);
        bridge.state.borrow_mut().finish_on_start = true;
        let mut payload = [0u8; 512];

        let done = bridge.step(OWNER, &read_request(16), &mut payload, 0);
        assert_eq!(completed_status(done), BlockTransportStatus::Ok);
        assert_eq!(payload, [0x4e; 512]);
        assert!(bridge.in_flight.is_none());
        assert_eq!(bridge.state.borrow().lent(), 0);
    }

    /// Pinned behaviour: a second caller arriving after the deadline drains
    /// the owner's request even though the device completed it. Nothing is
    /// reset, and the owner's retry finds another request in the slot and
    /// later runs its own again.
    #[test]
    fn a_late_second_caller_drains_a_completed_request_and_the_owner_reruns() {
        let mut bridge = Bridge::new();
        let mut payload = [0u8; 512];
        bridge.step(OWNER, &read_request(17), &mut payload, 0);
        let owners = bridge.state.borrow().started[0];
        bridge.complete();

        let mut other_payload = [0u8; 512];
        let other = bridge.step(
            OTHER,
            &read_request(18),
            &mut other_payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert!(matches!(other, BlockRequestStep::Wait { .. }));
        assert_eq!(bridge.state.borrow().resets, 0);
        assert_eq!(bridge.in_flight.map(|f| f.owner), Some(OTHER));

        let owner_retry = bridge.step(
            OWNER,
            &read_request(17),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS,
        );
        assert!(matches!(owner_retry, BlockRequestStep::Wait { .. }));
        bridge.complete();
        let other_done = bridge.step(
            OTHER,
            &read_request(18),
            &mut other_payload,
            BLOCK_COMPLETION_TIMEOUT_NS + 1,
        );
        assert_eq!(completed_status(other_done), BlockTransportStatus::Ok);

        let rerun = bridge.step(
            OWNER,
            &read_request(17),
            &mut payload,
            BLOCK_COMPLETION_TIMEOUT_NS + 2,
        );
        assert!(matches!(rerun, BlockRequestStep::Wait { .. }));
        let started = bridge.state.borrow().started.clone();
        assert_eq!(started.len(), 3);
        assert_eq!(started[0], owners);
        assert!(started[2] > started[1], "the owner's request runs again");
        assert_eq!(bridge.state.borrow().resets, 0);
    }

    #[test]
    fn a_request_the_device_refuses_completes_at_once() {
        let mut bridge = Bridge::new();
        bridge.state.borrow_mut().refuse_next_start =
            Some(BlockIoError::Transport(BlockTransportError::DeviceFault));
        let mut payload = [0u8; 512];

        let refused = bridge.step(OWNER, &read_request(15), &mut payload, 0);
        assert_eq!(completed_status(refused), BlockTransportStatus::DeviceFault);
        assert!(bridge.in_flight.is_none());
        assert_eq!(bridge.state.borrow().lent(), 0);
    }

    #[test]
    fn geometry_and_invalid_requests_complete_without_submission() {
        let mut bridge = Bridge::new();
        let geometry = BlockTransportRequest::geometry(1, STORAGE_BLOCK_DEVICE_ID);
        let done = bridge.step(OWNER, &geometry, &mut [], 0);
        let BlockRequestStep::Complete(response) = done else {
            panic!("geometry completes immediately");
        };
        assert_eq!(response.status, BlockTransportStatus::Ok);
        assert_eq!(response.device_id, STORAGE_BLOCK_DEVICE_ID);
        assert_eq!(response.block_count, 8);

        let mut out_of_range = read_request(2);
        out_of_range.lba = 8;
        let mut payload = [0u8; 512];
        let rejected = bridge.step(OWNER, &out_of_range, &mut payload, 0);
        assert_eq!(
            completed_status(rejected),
            BlockTransportStatus::InvalidRequest
        );
        assert!(bridge.state.borrow().started.is_empty());
        assert!(bridge.in_flight.is_none());
    }

    #[test]
    fn outcomes_map_to_transport_status() {
        assert_eq!(
            completion_status(Outcome::Failed(BlockIoError::Transport(
                BlockTransportError::DeviceFault
            ))),
            BlockTransportStatus::DeviceFault
        );
        for outcome in [Outcome::TimedOut, Outcome::Reset, Outcome::Cancelled] {
            assert_eq!(
                completion_status(outcome),
                BlockTransportStatus::ResetRequired
            );
        }
        assert_eq!(
            completion_status(Outcome::Completed),
            BlockTransportStatus::Ok
        );
    }

    #[test]
    fn transport_fault_response_marks_device_fault() {
        let request = BlockTransportRequest::geometry(7, STORAGE_BLOCK_DEVICE_ID);
        let response = transport_fault_response(&request);
        assert_eq!(response.request_id, 7);
        assert_eq!(response.device_id, STORAGE_BLOCK_DEVICE_ID);
        assert_eq!(response.operation, BlockTransportOp::Geometry);
        assert_eq!(response.status, BlockTransportStatus::DeviceFault);
    }
}
