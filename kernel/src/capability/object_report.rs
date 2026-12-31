//! #550: what the running storage service tells the person
//! (`clean_slate_native_abi::storage_report`). The service sends a code and up to two values;
//! the text is here, so it costs the capped storage image nothing and the service cannot choose
//! what the console says.
//!
//! **Where the lines go.** To the console only, as the service's other claims about its disk do
//! (`service::storage_refusal`, the boot epoch's line): the kernel cannot attest what a line
//! says. The audit log has the use of the object service role, allowed or refused, as for every
//! service sub-operation.
//!
//! **The bound** ([`ReportLimit`]), all kept here and none of it trusting the service. An
//! ordinary report takes one of [`REPORT_BURST`] tokens; one comes back every
//! [`REPORT_REFILL_NS`]. Restarting the service does not refill them. With none left the report
//! is dropped and counted: the first dropped report says so at once, and the count is printed
//! before the next report that is printed, or when the instance exits.
//!
//! Ten codes ([`exempt_bit`]) take no token the first time an instance sends each, so a flood
//! before them, of this instance or an earlier one, cannot hide them: the six that say why
//! nothing is served, and the heap's four figures. Sent again they are ordinary reports, also
//! with another reason: it is printed or counted as the tokens allow, and the line with the
//! first reason stands. The service sends each of the six at most once in its life. The
//! exemption belongs to the first holder that uses it until that holder exits, so holders taking
//! turns cannot renew it.
//!
//! A printed report brings at most two lines with it (that reports are being dropped, and their
//! count), so the console gets at most three lines a token, thirty an instance for the ten codes,
//! and two at its exit.

use clean_slate_native_abi::storage_report::{
    StorageErrorCode, StorageReportCode, STORAGE_CLOSED_BY_ALIASES, STORAGE_FEATURE_ENCRYPTED,
};

use super::*;

/// Reports printed at once before the rate counts: more than one start or one step of the
/// service makes.
const REPORT_BURST: u32 = 16;
/// One more report may be printed each second.
const REPORT_REFILL_NS: u64 = 1_000_000_000;

/// The code's bit in [`ReportLimit::exempt`]; `None` for a code always under the rate limit.
/// Exhaustive: a new code does not compile until it is said which it is.
const fn exempt_bit(code: Option<StorageReportCode>) -> Option<u32> {
    match code {
        Some(StorageReportCode::HeapAllocations) => Some(1),
        Some(StorageReportCode::HeapInUse) => Some(1 << 1),
        Some(StorageReportCode::HeapPeak) => Some(1 << 2),
        Some(StorageReportCode::HeapHighWater) => Some(1 << 3),
        // Why nothing is served: at the start, after a reopen, or once cleanup failed closed.
        Some(StorageReportCode::MountRefused) => Some(1 << 4),
        Some(StorageReportCode::BootRefused) => Some(1 << 5),
        Some(StorageReportCode::MissingFeatures) => Some(1 << 6),
        Some(StorageReportCode::UnservableFeatures) => Some(1 << 7),
        Some(StorageReportCode::OpenFailed) => Some(1 << 8),
        Some(StorageReportCode::CleanupFailedClosed) => Some(1 << 9),
        Some(
            StorageReportCode::OutcomeBacklog
            | StorageReportCode::BelowSessionEndReserve
            | StorageReportCode::SmallVolume
            | StorageReportCode::Serving
            | StorageReportCode::DegradedRedundancy
            | StorageReportCode::HousekeepingSuspended
            | StorageReportCode::Reopened
            | StorageReportCode::NoticesDropped
            | StorageReportCode::PageCacheHeld,
        )
        | None => None,
    }
}

/// What to do with a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    /// Print it, after the count of those dropped before it (0: none).
    Print { dropped: u64 },
    /// Count it. `first`: none was dropped since the last line.
    Drop { first: bool },
}

/// The rate limit on the service's reports (module documentation).
struct ReportLimit {
    tokens: u32,
    /// When the last token came back; `None` until a time is known.
    refilled_at: Option<u64>,
    dropped: u64,
    /// The instance whose reports were printed past the limit, and which codes. Held until it
    /// exits, so no other holder is exempt meanwhile and none can clear it by taking turns.
    exempt: Option<(HolderId, u32)>,
}

impl ReportLimit {
    const fn new() -> Self {
        Self {
            tokens: REPORT_BURST,
            refilled_at: None,
            dropped: 0,
            exempt: None,
        }
    }

    /// Decides on `code` from `holder` at `now`, `None` while the clock is not calibrated, when
    /// no token comes back.
    fn decide(
        &mut self,
        holder: HolderId,
        code: Option<StorageReportCode>,
        now: Option<u64>,
    ) -> Decision {
        self.refill(now);
        if !self.take_exemption(holder, code) {
            if self.tokens == 0 {
                self.dropped = self.dropped.saturating_add(1);
                return Decision::Drop {
                    first: self.dropped == 1,
                };
            }
            self.tokens -= 1;
        }
        Decision::Print {
            dropped: core::mem::take(&mut self.dropped),
        }
    }

    fn refill(&mut self, now: Option<u64>) {
        let Some(now) = now else {
            return;
        };
        let since = *self.refilled_at.get_or_insert(now);
        let back = now.saturating_sub(since) / REPORT_REFILL_NS;
        self.tokens = u32::try_from(back)
            .unwrap_or(u32::MAX)
            .saturating_add(self.tokens)
            .min(REPORT_BURST);
        self.refilled_at = Some(since.saturating_add(back.saturating_mul(REPORT_REFILL_NS)));
    }

    /// Whether `code` passes the limit: an exempt one that `holder` has not sent before.
    fn take_exemption(&mut self, holder: HolderId, code: Option<StorageReportCode>) -> bool {
        let Some(bit) = exempt_bit(code) else {
            return false;
        };
        let (owner, sent) = self.exempt.get_or_insert((holder, 0));
        let exempt = *owner == holder && *sent & bit == 0;
        if exempt {
            *sent |= bit;
        }
        exempt
    }

    /// `holder` is gone: the next instance has its own exemption. Returns the reports dropped and
    /// not yet said, if `holder` is the storage service.
    fn holder_exit(&mut self, holder: HolderId, is_service: bool) -> u64 {
        if self.exempt.is_some_and(|(owner, _)| owner == holder) {
            self.exempt = None;
        }
        if is_service {
            core::mem::take(&mut self.dropped)
        } else {
            0
        }
    }
}

static REPORT_LIMIT: GlobalCell<ReportLimit> = GlobalCell::new(ReportLimit::new());

fn report_limit() -> &'static mut ReportLimit {
    unsafe { &mut *REPORT_LIMIT.get() }
}

/// `OBJECT_SUBOP_SERVICE_REPORT`: `rsi` = service role handle, `rdx` = the code, `r10` and
/// `r8` = its values.
pub(super) fn handle_service_report(frame: &mut SyscallContext) {
    match current_holder() {
        Ok(holder) => report_from(holder, frame),
        Err(_) => frame.rax = SYSCALL_EACCES,
    }
}

/// The call in `frame`, made by `holder` now.
fn report_from(holder: HolderId, frame: &mut SyscallContext) {
    let now = tsc_hz().map(|_| monotonic_ns());
    frame.rax = service_report(holder, frame.rsi, frame.rdx, [frame.r10, frame.r8], now);
}

/// `holder`'s report of `number` with `values` through its role handle `raw_role`: the role
/// check audited and its refusal logged as every role use's is. 0 when the line was printed,
/// `EAGAIN` when it was dropped and counted.
fn service_report(
    holder: HolderId,
    raw_role: u64,
    number: u64,
    values: [u64; 2],
    now: Option<u64>,
) -> u64 {
    if let Err(error) = session::authorize_role_for(holder, raw_role) {
        log_deny(holder, OBJECT_SERVICE_ROLE_ID, 0, error);
        return error.syscall_status();
    }
    let code = StorageReportCode::from_u64(number);
    let decision = report_limit().decide(holder, code, now);
    #[cfg(clean_slate_userspace_selftest = "slatefs-service")]
    crate::selftest::slatefs_service::on_service_report(
        code,
        match decision {
            Decision::Print { dropped } => Some(dropped),
            Decision::Drop { .. } => None,
        },
    );
    match decision {
        Decision::Print { dropped } => {
            log_dropped(dropped);
            let text = ReportText { code, values };
            kernel_log_fmt(format_args!("[STOR] service report {number}: {text}\n"));
            0
        }
        Decision::Drop { first } => {
            if first {
                kernel_log_fmt(format_args!(
                    "[STOR] service reports come too fast: dropping and counting them\n"
                ));
            }
            STATUS_EAGAIN
        }
    }
}

/// `holder` is exiting: a count it left is printed now, as no report of its follows.
pub(super) fn on_holder_exit(holder: HolderId) {
    // Asked only with a count to say: the role is still the holder's at this teardown step.
    let is_service = report_limit().dropped > 0 && holder_holds_object_service_role(holder);
    log_dropped(report_limit().holder_exit(holder, is_service));
}

fn log_dropped(dropped: u64) {
    if dropped > 0 {
        kernel_log_fmt(format_args!("[STOR] service reports dropped: {dropped}\n"));
    }
}

/// The text of a report. Every number in it is the service's own claim.
struct ReportText {
    /// `None` for a code this kernel does not know.
    code: Option<StorageReportCode>,
    values: [u64; 2],
}

impl core::fmt::Display for ReportText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [first, second] = self.values;
        let Some(code) = self.code else {
            return write!(f, "unknown code, values {first:#x} {second:#x}");
        };
        match code {
            StorageReportCode::MountRefused => write!(
                f,
                "SlateFS volume refused, reason={} detail={second:#x}; nothing is served and no \
                 older state is mounted",
                ErrorName(first)
            ),
            StorageReportCode::BootRefused if first == 0 => f.write_str(
                "SlateFS volume not opened, the kernel handed over boot epoch 0; nothing is served",
            ),
            StorageReportCode::BootRefused => write!(
                f,
                "SlateFS volume not opened, this boot's epoch is {first} but the volume's is \
                 {second}; nothing is served"
            ),
            StorageReportCode::MissingFeatures => write!(
                f,
                "SlateFS volume refused, it lacks features {first:#x} the service needs; nothing \
                 is served"
            ),
            StorageReportCode::UnservableFeatures => write!(
                f,
                "SlateFS volume refused, this service cannot serve its features {first:#x}{}; \
                 nothing is served or written",
                if first & STORAGE_FEATURE_ENCRYPTED != 0 {
                    " (encrypted)"
                } else {
                    ""
                }
            ),
            StorageReportCode::OpenFailed => write!(
                f,
                "SlateFS volume could not be opened for writing, reason={}; nothing is served",
                ErrorName(first)
            ),
            StorageReportCode::OutcomeBacklog => write!(
                f,
                "{first} outcome records of earlier boots wait for retirement; they are removed \
                 in the background"
            ),
            StorageReportCode::BelowSessionEndReserve => write!(
                f,
                "WARNING: the volume is too full, {first} pages available of {second} needed to \
                 end sessions reliably; delete files to free space"
            ),
            StorageReportCode::SmallVolume => write!(
                f,
                "WARNING: the volume has only {first} pages; if it fills up, session ends may \
                 stall until space is freed"
            ),
            StorageReportCode::Serving => write!(
                f,
                "SlateFS volume serving, boot epoch={first} resumed={second}"
            ),
            StorageReportCode::DegradedRedundancy if first == 0 => {
                f.write_str("the volume's selector copies were degraded and could not be restored")
            }
            StorageReportCode::DegradedRedundancy => {
                f.write_str("the volume's selector copies were degraded; they were restored")
            }
            StorageReportCode::CleanupFailedClosed if second == STORAGE_CLOSED_BY_ALIASES => {
                write!(
                    f,
                    "the records of which folder a program's permission names are damaged or \
                     could not be read, reason={}; every request is refused, and no repair tool \
                     exists",
                    ErrorName(first)
                )
            }
            StorageReportCode::CleanupFailedClosed => write!(
                f,
                "orphan cleanup found an inconsistent state, reason={}; every request is refused, \
                 and no repair tool exists",
                ErrorName(first)
            ),
            StorageReportCode::HousekeepingSuspended => write!(
                f,
                "housekeeping suspended after repeated failures, reason={}",
                ErrorName(first)
            ),
            StorageReportCode::Reopened => {
                f.write_str("a commit's outcome was unknown; the volume was reopened")
            }
            StorageReportCode::NoticesDropped => {
                write!(
                    f,
                    "{second} repeats of report {first} dropped by the service"
                )
            }
            StorageReportCode::HeapAllocations => write!(f, "heap allocations={first}"),
            StorageReportCode::HeapInUse => write!(f, "heap in-use={first}"),
            StorageReportCode::HeapPeak => write!(f, "heap peak={first}"),
            StorageReportCode::HeapHighWater => write!(f, "heap high-water={first}"),
            StorageReportCode::PageCacheHeld => write!(f, "page cache held={first}"),
        }
    }
}

/// The error a report names by its [`StorageErrorCode`] number: what kind it is, and which.
struct ErrorName(u64);

impl core::fmt::Display for ErrorName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(code) = StorageErrorCode::from_u64(self.0) else {
            return write!(f, "unknown({:#x})", self.0);
        };
        let kind = match self.0 >> 8 {
            1 => "disk",
            2 => "geometry",
            3 => "damaged",
            4 => "encryption",
            _ => "volume",
        };
        write!(f, "{kind}:{code:?}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::log::{capture_test_log, take_test_log};
    use clean_slate_native_abi::storage_report::{StorageReport, OBJECT_SUBOP_SERVICE_REPORT};

    const SERVICE: HolderId = HolderId(71);
    const RESTARTED: HolderId = HolderId(72);
    const CLIENT: HolderId = HolderId(73);
    const SECOND: u64 = REPORT_REFILL_NS;

    fn role(holder: HolderId) -> u64 {
        crate::capability::grant_root(
            holder,
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        )
        .expect("grant")
        .encode()
    }

    fn send(holder: HolderId, role: u64, code: StorageReportCode, now: Option<u64>) -> u64 {
        service_report(holder, role, code.as_u64(), [0, 0], now)
    }

    fn text(code: StorageReportCode, first: u64, second: u64) -> std::string::String {
        std::format!(
            "{}",
            ReportText {
                code: Some(code),
                values: [first, second],
            }
        )
    }

    /// Uses of the service role by `holder` in the audit log that were allowed, or refused.
    fn role_uses(holder: HolderId, allowed: bool) -> u64 {
        crate::capability::audit::with_audit_log(|log| {
            (1..=log.newest_sequence().unwrap_or(0))
                .filter_map(|sequence| log.get(sequence))
                .filter(|event| {
                    event.kind == AuditKind::Authorize
                        && event.actor == holder
                        && event.resource_id == OBJECT_SERVICE_ROLE_ID
                        && event.is_allowed() == allowed
                })
                .map(|event| u64::from(event.count.max(1)))
                .sum()
        })
    }

    #[test]
    fn a_report_from_the_role_holder_is_printed_and_its_role_use_audited() {
        let service = role(SERVICE);
        let before = role_uses(SERVICE, true);
        capture_test_log();
        let refused = StorageErrorCode::SelectorChecksum.as_u64();
        assert_eq!(service_report(SERVICE, service, 1, [refused, 0], None), 0);
        assert_eq!(
            take_test_log(),
            "[STOR] service report 1: SlateFS volume refused, reason=damaged:SelectorChecksum \
             detail=0x0; nothing is served and no older state is mounted\n"
        );
        assert_eq!(role_uses(SERVICE, true), before + 1);
        assert_eq!(role_uses(SERVICE, false), 0);
    }

    /// A caller without the role (with a handle of its own, the service's or none) is refused,
    /// logged and audited as at the neighbouring sub-operations, prints no report, takes no
    /// token and uses up no exemption.
    #[test]
    fn a_caller_without_the_role_is_refused_and_audited() {
        let service = role(SERVICE);
        let own = crate::capability::grant_root(
            CLIENT,
            ResourceRef::object(directory::HOME_DIRECTORY_ID),
            Rights::READ,
        )
        .unwrap()
        .encode();
        let refusals = || {
            crate::capability::audit::with_audit_log(|log| {
                (1..=log.newest_sequence().unwrap_or(0))
                    .filter_map(|sequence| log.get(sequence))
                    .filter(|event| event.actor == CLIENT && !event.is_allowed())
                    .map(|event| u64::from(event.count.max(1)))
                    .sum::<u64>()
            })
        };
        capture_test_log();
        for (at, handle) in [own, service, 0].into_iter().enumerate() {
            let status = send(CLIENT, handle, StorageReportCode::HeapPeak, None);
            assert!(clean_slate_native_abi::status::is_status(status));
            assert_ne!(status, STATUS_EAGAIN);
            assert_eq!(refusals(), at as u64 + 1);
        }
        let log = take_test_log();
        assert_eq!(log.matches("[CAP ] deny holder=73").count(), 3, "{log}");
        assert!(!log.contains("[STOR]"), "{log}");
        assert_eq!(report_limit().tokens, REPORT_BURST);
        assert_eq!(report_limit().exempt, None);
    }

    /// The frame of the call the service makes for `report` under `role`.
    fn frame(report: StorageReport, role: u64) -> SyscallContext {
        let args = report.syscall_args(role);
        SyscallContext {
            rax: SYSCALL_NR_CAP_OBJECT,
            rdx: args[2],
            rbx: 0,
            rbp: 0,
            rsi: args[1],
            rdi: args[0],
            r8: args[4],
            r9: args[5],
            r10: args[3],
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            user_rip: 0x40_1002,
            user_rflags: 0x202,
            user_rsp: 0x7fff_0000,
        }
    }

    /// The sub-operation reaches its handler (a caller that is no process is refused there, not
    /// answered `ENOSYS`).
    #[test]
    fn the_subop_reaches_its_handler() {
        let mut frame = frame(StorageReport::new(StorageReportCode::Reopened, 0, 0), 1);
        assert_eq!(frame.rdi, OBJECT_SUBOP_SERVICE_REPORT);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
    }

    /// The handler takes the time from the calibrated clock: no token comes back before it is
    /// calibrated or while it stands, and one does for each second it goes on.
    #[test]
    fn the_handler_gives_tokens_back_by_the_calibrated_clock() {
        // So fast that the time the test itself takes is under a millisecond a second. The steps
        // below end half a second past a whole one, so that time decides nothing.
        const HZ: u64 = 10_000_000_000_000;
        let service = role(SERVICE);
        let report = StorageReport::new(StorageReportCode::BelowSessionEndReserve, 10, 90);
        let printed = || {
            (0..100)
                .filter(|_| {
                    let mut frame = frame(report, service);
                    report_from(SERVICE, &mut frame);
                    assert!([0, STATUS_EAGAIN].contains(&frame.rax));
                    frame.rax == 0
                })
                .count()
        };
        let clock_reads = |ms: u64| {
            let tsc = crate::time::calibration::read_tsc();
            crate::time::set_test_monotonic_tsc(HZ, tsc.wrapping_sub(ms * (HZ / 1000)));
        };
        crate::time::set_test_monotonic_tsc(0, 0);
        capture_test_log();
        assert_eq!(printed(), REPORT_BURST as usize);
        assert!(
            take_test_log().starts_with(
                "[STOR] service report 7: WARNING: the volume is too full, 10 pages available of \
                 90 needed"
            ),
            "the values are the call's"
        );
        assert_eq!(printed(), 0, "not calibrated");
        clock_reads(100_000);
        assert_eq!(printed(), 0, "the clock starts");
        clock_reads(103_500);
        assert_eq!(printed(), 3);
        clock_reads(1_000_500);
        assert_eq!(printed(), REPORT_BURST as usize);
        crate::time::set_test_monotonic_tsc(0, 0);
    }

    #[test]
    fn an_unknown_code_is_printed_with_its_number_and_values() {
        let service = role(SERVICE);
        capture_test_log();
        assert_eq!(service_report(SERVICE, service, 999, [7, 0xab], None), 0);
        assert_eq!(service_report(SERVICE, service, 0, [0, 0], None), 0);
        assert_eq!(
            take_test_log(),
            "[STOR] service report 999: unknown code, values 0x7 0xab\n\
             [STOR] service report 0: unknown code, values 0x0 0x0\n"
        );
        // An error this kernel does not know, in a report it does.
        assert_eq!(
            text(StorageReportCode::OpenFailed, 0xbeef, 0),
            "SlateFS volume could not be opened for writing, reason=unknown(0xbeef); nothing is \
             served"
        );
    }

    /// Unknown codes are under the limit too.
    #[test]
    fn a_flood_is_dropped_counted_and_the_count_shown() {
        let service = role(SERVICE);
        capture_test_log();
        for at in 0..1000 {
            let expected = if at < u64::from(REPORT_BURST) {
                0
            } else {
                STATUS_EAGAIN
            };
            assert_eq!(
                service_report(SERVICE, service, 5000 + at, [0, 0], Some(SECOND)),
                expected
            );
        }
        let log = take_test_log();
        assert_eq!(log.lines().count(), REPORT_BURST as usize + 1, "{log}");
        assert!(log.ends_with("[STOR] service reports come too fast: dropping and counting them\n"));
        // Not a whole second later: still dropped, and not said again.
        assert_eq!(
            send(
                SERVICE,
                service,
                StorageReportCode::Reopened,
                Some(2 * SECOND - 1)
            ),
            STATUS_EAGAIN
        );
        assert_eq!(take_test_log(), "");
        // One second later, one line, after the count.
        assert_eq!(
            send(
                SERVICE,
                service,
                StorageReportCode::Reopened,
                Some(2 * SECOND)
            ),
            0
        );
        assert_eq!(
            take_test_log(),
            "[STOR] service reports dropped: 985\n\
             [STOR] service report 13: a commit's outcome was unknown; the volume was reopened\n"
        );
        assert_eq!(
            send(
                SERVICE,
                service,
                StorageReportCode::Reopened,
                Some(2 * SECOND)
            ),
            STATUS_EAGAIN
        );
    }

    #[test]
    fn tokens_come_back_with_time_up_to_the_burst_and_never_without_a_clock() {
        let code = Some(StorageReportCode::Reopened);
        let printed = |limit: &mut ReportLimit, now| {
            (0..100)
                .filter(|_| matches!(limit.decide(SERVICE, code, now), Decision::Print { .. }))
                .count()
        };
        let mut limit = ReportLimit::new();
        assert_eq!(printed(&mut limit, None), REPORT_BURST as usize);
        assert_eq!(printed(&mut limit, None), 0);
        assert_eq!(printed(&mut limit, Some(SECOND)), 0, "the clock starts");
        assert_eq!(printed(&mut limit, Some(SECOND + SECOND / 2)), 0);
        // The half second is kept, not lost.
        assert_eq!(printed(&mut limit, Some(4 * SECOND + SECOND / 2)), 3);
        assert_eq!(printed(&mut limit, Some(5 * SECOND)), 1);
        assert_eq!(printed(&mut limit, Some(SECOND)), 0, "time never runs back");
        assert_eq!(printed(&mut limit, Some(u64::MAX)), REPORT_BURST as usize);
    }

    const FIGURES: [StorageReportCode; 4] = [
        StorageReportCode::HeapAllocations,
        StorageReportCode::HeapInUse,
        StorageReportCode::HeapPeak,
        StorageReportCode::HeapHighWater,
    ];

    /// The figures are printed whatever came before them, once each: a service that loops them
    /// gets one line of each and then the limit every report has.
    #[test]
    fn the_heap_figures_pass_the_limit_once_and_cannot_flood() {
        let service = role(SERVICE);
        capture_test_log();
        for _ in 0..100 {
            send(SERVICE, service, StorageReportCode::Reopened, None);
        }
        take_test_log();
        for figure in FIGURES {
            let sent = service_report(SERVICE, service, figure.as_u64(), [4096, 0], None);
            assert_eq!(sent, 0, "{figure:?}");
        }
        assert_eq!(
            take_test_log(),
            "[STOR] service reports dropped: 84\n\
             [STOR] service report 257: heap allocations=4096\n\
             [STOR] service report 258: heap in-use=4096\n\
             [STOR] service report 259: heap peak=4096\n\
             [STOR] service report 260: heap high-water=4096\n"
        );
        for _ in 0..1000 {
            for figure in FIGURES {
                assert_eq!(send(SERVICE, service, figure, None), STATUS_EAGAIN);
            }
        }
        assert_eq!(take_test_log().lines().count(), 1, "the drop notice only");
        // Sent first, they take no token from the reports after them; repeats do.
        let mut limit = ReportLimit::new();
        for figure in FIGURES {
            limit.decide(SERVICE, Some(figure), None);
        }
        assert_eq!(limit.tokens, REPORT_BURST);
        limit.decide(SERVICE, Some(StorageReportCode::HeapPeak), None);
        assert_eq!(limit.tokens, REPORT_BURST - 1);
    }

    /// #550: the page cache's figure is one value on one line, and an ordinary report: it takes
    /// a token, and is dropped and counted when none is left.
    #[test]
    fn the_page_cache_figure_is_one_value_under_the_limit() {
        let service = role(SERVICE);
        let held = || service_report(SERVICE, service, 0x106, [4_194_304, 7], None);
        capture_test_log();
        assert_eq!(held(), 0);
        assert_eq!(
            take_test_log(),
            "[STOR] service report 262: page cache held=4194304\n"
        );
        assert_eq!(report_limit().tokens, REPORT_BURST - 1);
        while report_limit().tokens > 0 {
            assert_eq!(held(), 0);
        }
        assert_eq!(held(), STATUS_EAGAIN);
        assert_eq!(report_limit().dropped, 1);
    }

    /// The codes that say why nothing is served.
    const TERMINAL: [StorageReportCode; 6] = [
        StorageReportCode::MountRefused,
        StorageReportCode::BootRefused,
        StorageReportCode::MissingFeatures,
        StorageReportCode::UnservableFeatures,
        StorageReportCode::OpenFailed,
        StorageReportCode::CleanupFailedClosed,
    ];

    /// The exempt codes are the ten, each with a bit of its own, and no text that says requests
    /// are not served belongs to another code.
    #[test]
    fn the_exempt_codes_are_the_figures_and_every_reason_nothing_is_served() {
        let mut bits = 0;
        for code in StorageReportCode::ALL {
            let expected = FIGURES.contains(code) || TERMINAL.contains(code);
            let bit = exempt_bit(Some(*code));
            assert_eq!(bit.is_some(), expected, "{code:?}");
            assert_eq!(bits & bit.unwrap_or(0), 0, "{code:?}");
            bits |= bit.unwrap_or(0);
            let text = text(*code, 1, 0);
            let refuses = text.contains("nothing is served") || text.contains("request is refused");
            assert_eq!(refuses, TERMINAL.contains(code), "{code:?}: {text}");
        }
        assert_eq!(bits.count_ones(), 10);
        assert_eq!(exempt_bit(None), None);
    }

    /// #550 review: a disk that fails under a writing client reopens the volume often enough to
    /// use up the tokens; the reopen that is refused is still printed, with its reason, once.
    #[test]
    fn a_refusal_after_a_flood_is_printed_once_with_its_reason() {
        let service = role(SERVICE);
        let refused = |reason: StorageErrorCode| {
            let code = StorageReportCode::MountRefused.as_u64();
            service_report(SERVICE, service, code, [reason.as_u64(), 0], Some(SECOND))
        };
        capture_test_log();
        for _ in 0..REPORT_BURST + 4 {
            send(SERVICE, service, StorageReportCode::Reopened, Some(SECOND));
        }
        take_test_log();
        assert_eq!(refused(StorageErrorCode::LatestStateNotEstablished), 0);
        assert_eq!(
            take_test_log(),
            "[STOR] service reports dropped: 4\n\
             [STOR] service report 1: SlateFS volume refused, \
             reason=volume:LatestStateNotEstablished detail=0x0; nothing is served and no older \
             state is mounted\n"
        );
        // Again, with the same reason or another: an ordinary report, dropped and counted.
        for _ in 0..500 {
            assert_eq!(
                refused(StorageErrorCode::LatestStateNotEstablished),
                STATUS_EAGAIN
            );
            assert_eq!(refused(StorageErrorCode::DeviceFault), STATUS_EAGAIN);
        }
        assert_eq!(
            take_test_log(),
            "[STOR] service reports come too fast: dropping and counting them\n"
        );
        // With a token, a second reason is printed too.
        let code = StorageReportCode::MountRefused.as_u64();
        let fault = StorageErrorCode::DeviceFault.as_u64();
        let later = Some(2 * SECOND);
        assert_eq!(service_report(SERVICE, service, code, [fault, 0], later), 0);
        let log = take_test_log();
        assert!(
            log.starts_with("[STOR] service reports dropped: 1000\n"),
            "{log}"
        );
        assert!(log.contains("reason=disk:DeviceFault"), "{log}");
    }

    /// Every terminal code passes the limit once an instance, a restarted instance's too, and
    /// however an instance orders and repeats its reports its lines are bounded.
    #[test]
    fn each_reason_nothing_is_served_passes_the_limit_once_an_instance() {
        let mut limit = ReportLimit::new();
        while limit.tokens > 0 {
            limit.decide(CLIENT, None, None);
        }
        for holder in [SERVICE, RESTARTED] {
            let mut printed = std::vec::Vec::new();
            let mut lines = 0;
            for _ in 0..50 {
                for code in StorageReportCode::ALL {
                    match limit.decide(holder, Some(*code), None) {
                        Decision::Print { dropped } => {
                            printed.push(*code);
                            lines += 1 + u32::from(dropped > 0);
                        }
                        Decision::Drop { first } => lines += u32::from(first),
                    }
                }
            }
            assert!(printed.starts_with(&TERMINAL[..5]), "{printed:?}");
            assert!(printed.contains(&StorageReportCode::CleanupFailedClosed));
            assert_eq!(printed.len(), TERMINAL.len() + FIGURES.len());
            assert!(lines <= 30, "{lines}");
            assert!(limit.holder_exit(holder, true) > 0);
        }
    }

    /// The exemption is one instance's until it exits; the tokens are the boot's.
    #[test]
    fn a_restarted_instance_has_its_own_figures_but_no_new_burst() {
        let mut limit = ReportLimit::new();
        let peak = Some(StorageReportCode::HeapPeak);
        for _ in 0..REPORT_BURST {
            limit.decide(SERVICE, None, None);
        }
        assert_eq!(
            limit.decide(SERVICE, peak, None),
            Decision::Print { dropped: 0 }
        );
        // Another holder is not exempt while the first lives, not even for codes the first has
        // not sent, and neither clears its use nor takes them from it.
        let in_use = Some(StorageReportCode::HeapInUse);
        let refused = Some(StorageReportCode::MountRefused);
        assert_eq!(
            limit.decide(RESTARTED, in_use, None),
            Decision::Drop { first: true }
        );
        assert_eq!(
            limit.decide(RESTARTED, refused, None),
            Decision::Drop { first: false }
        );
        assert_eq!(
            limit.decide(SERVICE, in_use, None),
            Decision::Print { dropped: 2 }
        );
        assert_eq!(
            limit.decide(SERVICE, refused, None),
            Decision::Print { dropped: 0 }
        );
        assert_eq!(
            limit.decide(SERVICE, peak, None),
            Decision::Drop { first: true }
        );
        assert_eq!(
            limit.decide(RESTARTED, peak, None),
            Decision::Drop { first: false }
        );
        // A client's exit changes nothing.
        assert_eq!(limit.holder_exit(CLIENT, false), 0);
        assert_eq!(
            limit.decide(SERVICE, peak, None),
            Decision::Drop { first: false }
        );
        assert_eq!(limit.holder_exit(SERVICE, true), 3);
        assert_eq!(
            limit.decide(RESTARTED, peak, None),
            Decision::Print { dropped: 0 }
        );
        assert_eq!(
            limit.decide(RESTARTED, peak, None),
            Decision::Drop { first: true }
        );
    }

    /// The count an instance leaves is printed at its teardown, and not at a client's.
    #[test]
    fn a_count_left_at_exit_is_printed_by_the_teardown() {
        let service = role(SERVICE);
        for _ in 0..20 {
            send(SERVICE, service, StorageReportCode::Reopened, None);
        }
        capture_test_log();
        reclaim_object_requests_for_holder(CLIENT);
        assert_eq!(take_test_log(), "");
        reclaim_object_requests_for_holder(SERVICE);
        assert_eq!(take_test_log(), "[STOR] service reports dropped: 4\n");
        reclaim_object_requests_for_holder(SERVICE);
        assert_eq!(take_test_log(), "");
    }

    /// Every code has a text of one line, and each reason nothing is served says so.
    #[test]
    fn every_code_has_a_one_line_text() {
        for code in StorageReportCode::ALL {
            for first in [0, 1, 0x305] {
                let text = text(*code, first, 2);
                assert!(!text.is_empty() && !text.contains('\n'), "{code:?}");
                assert!(!text.contains("unknown code"), "{code:?}: {text}");
            }
        }
        for code in [
            StorageReportCode::MountRefused,
            StorageReportCode::BootRefused,
            StorageReportCode::MissingFeatures,
            StorageReportCode::UnservableFeatures,
            StorageReportCode::OpenFailed,
        ] {
            for first in [0, 9] {
                assert!(
                    text(code, first, 0).contains("nothing is served"),
                    "{code:?}"
                );
            }
        }
        assert!(text(StorageReportCode::UnservableFeatures, 1, 0).contains("(encrypted)"));
        assert!(!text(StorageReportCode::UnservableFeatures, 2, 0).contains("(encrypted)"));
        assert_eq!(
            text(StorageReportCode::NoticesDropped, 13, 5),
            "5 repeats of report 13 dropped by the service"
        );
    }

    /// Which value is printed where, for every text with two.
    #[test]
    fn each_value_is_printed_in_its_place() {
        use StorageReportCode as Code;
        for (code, first, second, expected) in [
            (
                Code::MountRefused,
                StorageErrorCode::UnsupportedVersion.as_u64(),
                9,
                "SlateFS volume refused, reason=damaged:UnsupportedVersion detail=0x9; nothing \
                 is served and no older state is mounted",
            ),
            (
                Code::BootRefused,
                5,
                7,
                "SlateFS volume not opened, this boot's epoch is 5 but the volume's is 7; \
                 nothing is served",
            ),
            (
                Code::BelowSessionEndReserve,
                10,
                90,
                "WARNING: the volume is too full, 10 pages available of 90 needed to end \
                 sessions reliably; delete files to free space",
            ),
            (
                Code::Serving,
                6,
                1,
                "SlateFS volume serving, boot epoch=6 resumed=1",
            ),
            (
                Code::NoticesDropped,
                13,
                5,
                "5 repeats of report 13 dropped by the service",
            ),
        ] {
            assert_eq!(text(code, first, second), expected, "{code:?}");
        }
        // The other texts have no second value.
        for code in Code::ALL {
            let two = matches!(
                code,
                Code::MountRefused
                    | Code::BootRefused
                    | Code::BelowSessionEndReserve
                    | Code::Serving
                    | Code::NoticesDropped
            );
            assert_eq!(text(*code, 3, 11) != text(*code, 3, 12), two, "{code:?}");
        }
    }

    /// The volume closed over its alias records says so, and not that cleanup did it (#706).
    #[test]
    fn a_volume_closed_by_its_alias_records_says_so() {
        let corrupt = StorageErrorCode::ObjectCorrupt.as_u64();
        let closed = |second| text(StorageReportCode::CleanupFailedClosed, corrupt, second);
        assert_eq!(
            closed(STORAGE_CLOSED_BY_ALIASES),
            "the records of which folder a program's permission names are damaged or could not be \
             read, reason=volume:ObjectCorrupt; every request is refused, and no repair tool exists"
        );
        assert_eq!(
            closed(0),
            "orphan cleanup found an inconsistent state, reason=volume:ObjectCorrupt; every \
             request is refused, and no repair tool exists"
        );
    }

    #[test]
    fn an_error_is_named_with_its_kind() {
        for (code, name) in [
            (
                StorageErrorCode::LatestStateNotEstablished,
                "volume:LatestStateNotEstablished",
            ),
            (StorageErrorCode::DeviceFault, "disk:DeviceFault"),
            (StorageErrorCode::TooFewPages, "geometry:TooFewPages"),
            (StorageErrorCode::BadMagic, "damaged:BadMagic"),
            (
                StorageErrorCode::AuthenticationFailed,
                "encryption:AuthenticationFailed",
            ),
            (StorageErrorCode::ObjectCorrupt, "volume:ObjectCorrupt"),
        ] {
            assert_eq!(std::format!("{}", ErrorName(code.as_u64())), name);
        }
    }
}
