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
//! before the next report that is printed, or when the instance exits. The heap's figures
//! ([`exempt_bit`]) take no token the first time an instance sends each, so they are never lost
//! to a flood before them; sent again, they are ordinary reports. A printed report brings at most
//! two lines with it (that reports are being dropped, and their count), so the console gets at
//! most three lines a token, twelve an instance for its figures, and two at its exit.

use clean_slate_native_abi::storage_report::{
    StorageErrorCode, StorageReportCode, STORAGE_FEATURE_ENCRYPTED,
};

use super::*;

/// Reports printed at once before the rate counts: more than one start or one step of the
/// service makes.
const REPORT_BURST: u32 = 16;
/// One more report may be printed each second.
const REPORT_REFILL_NS: u64 = 1_000_000_000;

/// The figure's bit in [`ReportLimit::exempt`]; `None` for a code the rate limit covers.
const fn exempt_bit(code: Option<StorageReportCode>) -> Option<u32> {
    match code {
        Some(StorageReportCode::HeapAllocations) => Some(1),
        Some(StorageReportCode::HeapInUse) => Some(1 << 1),
        Some(StorageReportCode::HeapPeak) => Some(1 << 2),
        Some(StorageReportCode::HeapHighWater) => Some(1 << 3),
        _ => None,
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
    /// The instance whose figures were printed past the limit, and which. Held until it exits,
    /// so no other holder is exempt meanwhile and none can clear it by taking turns.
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

    /// Whether `code` is a figure `holder` has not sent before.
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

    /// `holder` is gone: the next instance has its own figures. Returns the reports dropped and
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
    let holder = match current_holder() {
        Ok(holder) => holder,
        Err(_) => {
            frame.rax = SYSCALL_EACCES;
            return;
        }
    };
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
    match report_limit().decide(holder, code, now) {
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

    /// The sub-operation reaches its handler (a caller that is no process is refused there, not
    /// answered `ENOSYS`).
    #[test]
    fn the_subop_reaches_its_handler() {
        let args = StorageReport::new(StorageReportCode::Reopened, 0, 0).syscall_args(1);
        let mut frame = SyscallContext {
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
        };
        assert_eq!(frame.rdi, OBJECT_SUBOP_SERVICE_REPORT);
        handle_syscall(&mut frame);
        assert_eq!(frame.rax, SYSCALL_EACCES);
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
        // Another holder is not exempt while the first lives, and does not clear its use.
        assert_eq!(
            limit.decide(RESTARTED, peak, None),
            Decision::Drop { first: true }
        );
        assert_eq!(
            limit.decide(SERVICE, peak, None),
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
