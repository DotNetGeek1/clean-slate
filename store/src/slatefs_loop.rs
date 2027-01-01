//! The storage service on a SlateFS volume as a program (#550): which engine serves the disk
//! ([`choose_engine`]) and the loop that runs [`SlateService`] against the kernel ([`run`]), which
//! the service binary implements as [`ServiceKernel`].
//!
//! The loop decides nothing about a request: [`SlateService::serve`] does for a v2 one, and
//! [`SlateService::serve_v1`] for a v1 one, of which only the reads through a fixed folder are
//! served. It reports the file accesses of those to the kernel, by the rules of the v4 service
//! ([`AccessLedger`]); a v2 request's wait for #552. Its own rules are what may be formatted, the
//! start order, when the service wakes by itself, which session ends a closed volume lets go of,
//! and that no request, whatever is in it, stops the instance. If one did, the kernel would hand
//! the same request to every instance after it.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use clean_slate_block::{BlockDevice, BlockIoError};
use clean_slate_native_abi::clock::{CLOCK_SUBOP_MONOTONIC, SYSCALL_NR_CLOCK};
use clean_slate_native_abi::directory::is_ledgered;
use clean_slate_native_abi::object::{
    FileAccess, OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_STATUS_OK, OBJECT_STATUS_STORE_ERROR,
    SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::service_ready::SYSCALL_NR_SERVICE_READY;
use clean_slate_native_abi::status::{is_status, STATUS_EINVAL};
use clean_slate_native_abi::storage_report::{StorageReport, StorageReportCode};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, OBJECT_SERVICE_NEXT_GOT_SESSION_END, OBJECT_SERVICE_NEXT_TIMED_OUT,
    OBJECT_SUBOP_REPORT_BOOT_EPOCH, OBJECT_SUBOP_SESSION_END_DONE,
};
use clean_slate_native_abi::storage_v2::V2_MAX_SLICE_BYTES;
use clean_slate_service_fixtures::ready_detail::StorageReadyDetail;
use clean_slate_service_fixtures::{
    decode_session_end, ObjectServiceRequest, OBJECT_SERVICE_REQUEST_BYTES,
};

use crate::access::AccessLedger;
use crate::slatefs::PAGE_SIZE;
use crate::slatefs_service::{
    decode_v2_frame, detect, send_reports, AliasScopes, DiskKind, HeapFigures, SlateService,
};
use crate::{probe, ObjectStore, OpenError, Opened, Probe, Refusal, StoreError};

/// How much of the start of a disk must be zero before it is formatted as new (owner decision
/// 2026-12-30); a smaller disk is read whole.
pub const NEW_DISK_ZERO_BYTES: u64 = 1024 * 1024;

/// The wait between two timer ticks while work is pending.
pub const TICK_US: u64 = 1_000_000;

/// A deadline that has always passed: the call hands what is ready and never blocks.
const NO_WAIT_US: u64 = 1;

/// The most idle steps before one call for work on a machine without a readable clock, where the
/// call cannot be told not to block. What is left then waits for the next request or session end.
pub const IDLE_STEPS_WITHOUT_CLOCK: usize = 16;

/// The engine that serves a disk, and what it needs to go on.
#[derive(Debug)]
pub enum Engine<D> {
    /// [`run`] serves it.
    SlateFs(D),
    /// The v4 store, open.
    V4(ObjectStore<D>, Opened),
}

/// Chooses the engine for `device`. `handed_over` is the boot epoch the kernel handed this
/// instance.
///
/// Only a disk whose first [`NEW_DISK_ZERO_BYTES`] were read as zero reaches the code that formats.
/// Every other disk is opened as what it is or refused with nothing written, and stays so if the
/// device answers a second read differently.
pub fn choose_engine<D: BlockDevice>(
    mut device: D,
    handed_over: Option<u64>,
) -> Result<Engine<D>, OpenError> {
    // This boot already served SlateFS from this disk, whatever it looks like now.
    // `SlateService::start` refuses a wrong one without writing.
    if handed_over.is_some() {
        return Ok(Engine::SlateFs(device));
    }
    match detect(&mut device).map_err(StoreError::Block)? {
        DiskKind::SlateFs => Ok(Engine::SlateFs(device)),
        DiskKind::V4 => Ok(Engine::V4(
            ObjectStore::open_existing(device)?,
            Opened::Mounted,
        )),
        DiskKind::Unknown => Err(OpenError::Refused(match probe(&mut device)? {
            Probe::Refused(refusal) => refusal,
            // The two sectors v4 looks at say nothing of what `detect` found behind them.
            Probe::Blank | Probe::Mountable => Refusal::NotAStore,
        })),
        DiskKind::Blank if starts_with_zeros(&mut device).map_err(StoreError::Block)? => {
            let (store, opened) = ObjectStore::open(device)?;
            Ok(Engine::V4(store, opened))
        }
        DiskKind::Blank => Err(OpenError::Refused(Refusal::NotAStore)),
    }
}

/// Whether the first [`NEW_DISK_ZERO_BYTES`] of `device`, or all of a smaller one, are zero. Reads
/// whole blocks of any size, at most a page a request where a block is no larger.
fn starts_with_zeros<D: BlockDevice>(device: &mut D) -> Result<bool, BlockIoError> {
    let geometry = device.geometry();
    let block = geometry.logical_block_size();
    let end = NEW_DISK_ZERO_BYTES
        .div_ceil(u64::from(block))
        .min(geometry.block_count());
    let most = (PAGE_SIZE as u32 / block).clamp(1, geometry.max_transfer_blocks());
    let mut bytes = vec![0u8; most as usize * block as usize];
    let mut lba = 0;
    while lba < end {
        let blocks = u64::from(most).min(end - lba) as u32;
        let bytes = &mut bytes[..blocks as usize * block as usize];
        device.read_blocks(lba, blocks, bytes)?;
        if bytes.iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
        lba += u64::from(blocks);
    }
    Ok(true)
}

/// The kernel as the service calls it. Every answer is the raw one of the syscall.
pub trait ServiceKernel {
    /// Syscall `nr`. No argument the loop passes here is a pointer.
    fn call(&mut self, nr: u64, args: [u64; 6]) -> u64;

    /// `OBJECT_SUBOP_SERVICE_NEXT` under the service role handle `role`, `r9` being
    /// [`ServiceNextArgs`] encoded.
    fn service_next(&mut self, role: u64, r9: u64, frame: &mut [u8], staging: &mut [u8]) -> u64;

    /// `OBJECT_SUBOP_SERVICE_COMPLETE` of `request` with `output`.
    fn service_complete(&mut self, role: u64, request: u64, status: u64, output: &[u8]) -> u64;

    /// The service heap's figures now.
    fn heap_figures(&self) -> HeapFigures;
}

/// Serves the SlateFS volume on `device` until init asks the instance to stop. An error is the
/// status that ended it.
pub fn run<D: BlockDevice, K: ServiceKernel>(
    device: D,
    handed_over: Option<u64>,
    role: u64,
    kernel: &mut K,
) -> Result<(), u64> {
    let mut service = ServiceLoop::start(device, handed_over, role, kernel)?;
    while service.pass(kernel)? {}
    service.report_page_cache(kernel);
    Ok(())
}

/// The service and what its loop keeps between two passes.
pub struct ServiceLoop<D> {
    service: Box<SlateService<D, AliasScopes>>,
    role: u64,
    /// The mode of every `SERVICE_NEXT` of the instance: the kernel fixes it at the first.
    takes_session_ends: bool,
    frame: Vec<u8>,
    /// Where the kernel copies a request's input. A v1 read has none, and its output is built here:
    /// it can be larger than `reply`.
    staging: Vec<u8>,
    /// The completion and its output.
    reply: Vec<u8>,
    /// When the next timer tick is due, in monotonic microseconds; `None` while nothing is pending.
    tick_at_us: Option<u64>,
    /// Whether an idle step is to run as soon as nothing is handed out.
    idle_due: bool,
    /// The file accesses of v1 requests, at most
    /// [`ACCESS_LEDGER_CAPACITY`](crate::access::ACCESS_LEDGER_CAPACITY) entries; a restarted
    /// instance starts empty.
    accesses: AccessLedger,
}

impl<D: BlockDevice> ServiceLoop<D> {
    /// Opens the volume, reports its boot epoch if this instance started the boot, says why a
    /// volume is refused and then that the service is ready, all before the first `SERVICE_NEXT`.
    /// A refused volume is served too: every request is answered `Corrupt`.
    pub fn start<K: ServiceKernel>(
        device: D,
        handed_over: Option<u64>,
        role: u64,
        kernel: &mut K,
    ) -> Result<Self, u64> {
        let mut service = Box::new(SlateService::start(device, handed_over, AliasScopes));
        // A volume closed as it opened started no boot: its epoch is still the last boot's. Were
        // that reported, an instance after this one that finds the volume sound (a read error can
        // close one) would resume it and take new sessions for that boot's.
        if service.is_open() && handed_over.is_none() {
            let epoch = service.boot_epoch();
            let report = [OBJECT_SUBOP_REPORT_BOOT_EPOCH, role, epoch, 0, 0, 0];
            let status = kernel.call(SYSCALL_NR_CAP_OBJECT, report);
            if status != 0 {
                return Err(status);
            }
        }
        service.report_notices(role, |nr, args| kernel.call(nr, args));
        let detail = StorageReadyDetail {
            formatted: false,
            generation: service
                .coordinator()
                .map_or(0, |coordinator| coordinator.volume().generation()),
            home_pending: 0,
        };
        // A refusal changes nothing in the kernel, so the service serves either way.
        kernel.call(SYSCALL_NR_SERVICE_READY, [detail.encode(), 0, 0, 0, 0, 0]);
        Ok(Self {
            // A volume closed from the start can finish no session end. When not asked, the
            // kernel drops each session this instance serves at its client's exit. It keeps those
            // that an earlier instance asking for ends had served, until an instance that opens the
            // volume takes them, or a reboot.
            takes_session_ends: service.is_open(),
            service,
            role,
            frame: vec![0; OBJECT_SERVICE_REQUEST_BYTES],
            staging: vec![0; OBJECT_MAX_BUFFER_PAYLOAD_BYTES],
            reply: vec![0; V2_MAX_SLICE_BYTES],
            tick_at_us: None,
            idle_due: false,
            accesses: AccessLedger::new(),
        })
    }

    /// Asks the kernel for one piece of work and does it. `false` once init has asked the instance
    /// to stop: every completed change is durable already, so nothing is flushed, and an end that is
    /// not finished stays the kernel's.
    pub fn pass<K: ServiceKernel>(&mut self, kernel: &mut K) -> Result<bool, u64> {
        let deadline_us = self.deadline(kernel);
        if deadline_us.is_none() {
            self.idle_without_clock(kernel);
        }
        let next = ServiceNextArgs {
            takes_session_ends: self.takes_session_ends,
            deadline_us,
        };
        match kernel.service_next(self.role, next.encode(), &mut self.frame, &mut self.staging) {
            0 => {
                let figures = kernel.heap_figures();
                send_reports(self.role, figures.reports(), |nr, args| {
                    kernel.call(nr, args)
                });
                return Ok(false);
            }
            1 => {
                self.answer(kernel)?;
                self.idle_due = true;
            }
            OBJECT_SERVICE_NEXT_GOT_SESSION_END => {
                self.end_session(kernel)?;
                self.idle_due = true;
            }
            // Not due, it was the tick's time that passed: the next pass ticks.
            OBJECT_SERVICE_NEXT_TIMED_OUT => {
                self.idle_due = self.idle_due && self.service.idle();
            }
            other => return Err(other),
        }
        self.tell(kernel);
        Ok(true)
    }

    /// Reports the bytes the page cache holds, 0 without a volume: the last thing a clean stop
    /// sends, after the heap's figures, which count those bytes too.
    pub fn report_page_cache<K: ServiceKernel>(&self, kernel: &mut K) {
        let held = self.service.coordinator().map_or(0, |coordinator| {
            coordinator.volume().cache_stats().resident_bytes
        });
        let report = StorageReport::new(StorageReportCode::PageCacheHeld, held as u64, 0);
        send_reports(self.role, [report], |nr, args| kernel.call(nr, args));
    }

    /// Tells the kernel what the last work finished: the session ends that are done, and the
    /// notices.
    fn tell<K: ServiceKernel>(&mut self, kernel: &mut K) {
        for end in self.service.take_acknowledgeable() {
            self.acknowledge(end.session, kernel);
        }
        self.service
            .report_notices(self.role, |nr, args| kernel.call(nr, args));
    }

    /// The idle steps that are due, [`IDLE_STEPS_WITHOUT_CLOCK`] at most, ahead of a call that has
    /// no deadline and may block for ever. Without pending work none is due.
    fn idle_without_clock<K: ServiceKernel>(&mut self, kernel: &mut K) {
        for _ in 0..IDLE_STEPS_WITHOUT_CLOCK {
            if !self.idle_due {
                break;
            }
            self.idle_due = self.service.idle();
        }
        self.tell(kernel);
    }

    /// Ticks if it is time, and says how long the next call may wait. With no work pending there is
    /// no tick and no deadline, so a quiet machine is never woken. The next tick is counted from
    /// now, not from the last one's time, so after a clean-up that failed the service really waits.
    fn deadline<K: ServiceKernel>(&mut self, kernel: &mut K) -> Option<u64> {
        if !self.work_pending() {
            self.tick_at_us = None;
            self.idle_due = false;
            return None;
        }
        let now = kernel.call(SYSCALL_NR_CLOCK, [CLOCK_SUBOP_MONOTONIC, 0, 0, 0, 0, 0]);
        if is_status(now) {
            // Without a clock the kernel refuses every deadline.
            return None;
        }
        let now = now / 1_000;
        let tick_at = match self.tick_at_us {
            Some(at) if now < at => at,
            armed => {
                if armed.is_some() {
                    self.service.timer_tick();
                    self.idle_due = true;
                }
                now.saturating_add(TICK_US)
            }
        };
        self.tick_at_us = Some(tick_at);
        Some(if self.idle_due { NO_WAIT_US } else { tick_at })
    }

    /// Whether anything waits that a scheduled step could do.
    fn work_pending(&self) -> bool {
        self.service.is_open()
            && (self.service.ended_sessions().1 > 0
                || self
                    .service
                    .coordinator()
                    .is_some_and(|coordinator| coordinator.housekeeping_pending()))
    }

    /// Answers the request in the frame. One that does not decode is a store error by its number
    /// alone and reaches nothing.
    fn answer<K: ServiceKernel>(&mut self, kernel: &mut K) -> Result<(), u64> {
        let number = self.frame[..8].try_into().map_or(0, u64::from_le_bytes);
        let frame = ObjectServiceRequest::decode(&self.frame).ok();
        let request = frame.as_ref().and_then(|frame| {
            let input = self.staging.get(..usize::try_from(frame.len).ok()?)?;
            Some((decode_v2_frame(frame)?, input))
        });
        let done = if let Some((request, input)) = request {
            let len = self.service.serve(&request, input, &mut self.reply);
            kernel.service_complete(self.role, number, OBJECT_STATUS_OK, &self.reply[..len])
        } else {
            // A v2 frame that is no request is refused there too.
            let (status, len) = frame
                .as_ref()
                .map_or((OBJECT_STATUS_STORE_ERROR, 0), |frame| {
                    self.service.serve_v1(frame, &mut self.staging)
                });
            if let (OBJECT_STATUS_OK, Some(frame)) = (status, &frame) {
                self.report_access(frame, kernel);
            }
            let done = kernel.service_complete(self.role, number, status, &self.staging[..len]);
            // The kernel leaves a v1 request whose answer it refuses in service, and its client
            // waiting: it is failed instead.
            if done == STATUS_EINVAL && status != OBJECT_STATUS_STORE_ERROR {
                kernel.service_complete(self.role, number, OBJECT_STATUS_STORE_ERROR, &[])
            } else {
                done
            }
        };
        // `EINVAL`: the kernel no longer tracks the request, or has failed it over its answer.
        if is_status(done) && done != STATUS_EINVAL {
            return Err(done);
        }
        self.service.after_completion();
        Ok(())
    }

    /// Reports the access of a v1 read that was served, before it is completed, if it came through
    /// a folder a user keeps files in.
    fn report_access<K: ServiceKernel>(&mut self, read: &ObjectServiceRequest, kernel: &mut K) {
        if !is_ledgered(read.directory) {
            return;
        }
        let now = kernel.call(SYSCALL_NR_CLOCK, [CLOCK_SUBOP_MONOTONIC, 0, 0, 0, 0, 0]);
        // Without a clock repeats are only held back.
        let now_ms = if is_status(now) { 0 } else { now / 1_000_000 };
        let (role, number) = (self.role, read.request_id);
        self.accesses.record(
            read.app,
            read.directory,
            &[(read.object_id, FileAccess::Read)],
            now_ms,
            |kind, object, mode, count| {
                let mode = u64::from(mode.as_u8());
                let report = [kind, role, number, object, mode, count];
                kernel.call(SYSCALL_NR_CAP_OBJECT, report) == 0
            },
        );
    }

    /// Takes the session end in the frame. A closed volume finishes none, and the kernel keeps each
    /// until it is acknowledged, so an end that left nothing on the volume is let go at once:
    /// otherwise its table fills and new programs are told to try again instead of `Corrupt`.
    fn end_session<K: ServiceKernel>(&mut self, kernel: &mut K) -> Result<(), u64> {
        // Only the kernel writes this frame.
        let end = decode_session_end(&self.frame).ok_or(0u64)?;
        if !self.service.is_open() && self.service.left_nothing(end.session) {
            self.acknowledge(end.session, kernel);
        } else {
            self.service.session_ended(end.holder, end.session);
        }
        Ok(())
    }

    fn acknowledge<K: ServiceKernel>(&self, session: u64, kernel: &mut K) {
        kernel.call(
            SYSCALL_NR_CAP_OBJECT,
            [OBJECT_SUBOP_SESSION_END_DONE, self.role, session, 0, 0, 0],
        );
    }

    /// The service (tests only: to look at it and to damage its volume).
    #[cfg(feature = "test-hooks")]
    pub fn service_mut(&mut self) -> &mut SlateService<D, AliasScopes> {
        &mut self.service
    }
}
