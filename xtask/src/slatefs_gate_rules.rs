//! The verdict of the SlateFS memory gate (#550, #719) on a run's serial text and the host's scrub
//! of its disk. Pure functions: they boot nothing and read no file.
//!
//! **Two kinds of failure**, both of which fail the run ([`GateFailure`]): the transcript is
//! incomplete, so nothing is known, or a rule failed. A run that breaks a rule has failed whatever
//! else is missing. A line that cannot be read counts as missing.
//!
//! The gate's own lines are `slatefs_gate_lines`'; the storage service's reports, its exit line
//! and its block counts are the shipped kernel's, whose texts a test here checks against the
//! kernel's source.
//!
//! **Bounds that are measured** have no default. The least high-water mark comes from the first
//! guest run ([`HighWaterFloor`]); until it is set a run says what it measured and fails.

use std::fmt;

use clean_slate_native_abi::storage_report::StorageReportCode;
use clean_slate_service_fixtures::slatefs_gate_lines::{
    ended_by_churn, ended_in_run, Call, Ends, GateLine, Groups, HeapScan, Line, ListedAt, Listing,
    Measured, Moment, MomentState, Operations, Planted, Program, Programs, Progress, Reading, Run,
    Script, Tables, BASELINE_SESSIONS, CHURN_SESSIONS, GATE_FAILED, GATE_PASSED, GATE_READERS,
    GATE_TAG, GATE_WRITERS, KEPT_READERS, KEPT_WRITERS, MEASURED_REQUESTS, PLANTED_LEAK_BYTES,
    READINGS, TEMPORARIES_EACH, TEMPORARY_WRITERS,
};
use clean_slate_service_fixtures::STORAGE_SERVICE_RESULT_OK;
use clean_slate_store::slatefs::PAGE_SIZE;
use clean_slate_store::slatefs_service::{
    CACHE_INDEX_BYTES_PER_PAGE, HEADROOM_FLOOR_BYTES, SERVICE_CACHE_BYTES, SERVICE_HEAP_BYTES,
    TRANSACTION_WORKING_BYTES,
};

use crate::marker_spec::guest_failure;
use crate::slatefs_disks::ScrubFigures;
use crate::storage_stack::{stack_used, ENDED, EXITED};

pub(crate) const HEAP: u64 = SERVICE_HEAP_BYTES as u64;
pub(crate) const HEADROOM: u64 = HEADROOM_FLOOR_BYTES as u64;
const FULL_CACHE: u64 = SERVICE_CACHE_BYTES as u64;
/// The most the cache's index may take when the cache is full: 163,840 bytes.
const MOST_INDEX: u64 = (SERVICE_CACHE_BYTES / PAGE_SIZE * CACHE_INDEX_BYTES_PER_PAGE) as u64;
const MOST_WORKING: u64 = TRANSACTION_WORKING_BYTES as u64;
/// How far past the high-water mark the last non-zero word of the heap may end (`HeapStats`).
pub(crate) const SCAN_SLACK: u64 = 16;
/// The most of its 64 KiB stack the service may have used.
pub(crate) const MOST_STACK: u64 = 48 * 1024;
/// How much `in_use` of the shipped program may differ between the short and the full churn: the
/// cache's index moves by itself, by 8 KiB at most in what was measured (P7b). One smallest block
/// leaked by each further session is 122,880 bytes.
const SHIPPED_ALLOWANCE: u64 = 32 * 1024;
/// How far below its peak `in_use` of the shipped program must be at the stop of a feeder run: a
/// figure that is the peak itself could not show a leak. MEASURED: 347,840 bytes under it and more.
const IN_USE_MARGIN: u64 = 256 * 1024;
/// The fewest ended sessions whose records wait at every measured moment of M2. MEASURED: all 959
/// that ended just before it. A maintenance step that retires records takes 64 of them, so one such
/// step in between fails. Never to be lowered.
const WAITING_FLOOR: u64 = 927;
/// The floor before M2 was put directly after the ends; the design asks for 256.
const _: () = assert!(WAITING_FLOOR >= 352);
/// The fewest places taken in the writer table at every measured moment, by live writers and by
/// ended ones whose record waits. MEASURED: all 1,024; one such step fewer fails.
const TABLE_FLOOR: u64 = GATE_WRITERS - 32;
/// The fewest sessions of real programs.
const PROGRAM_SESSIONS: u64 = 60;
/// More groups than the search for the largest one can take: it halves a range of 448.
const MOST_GROUPS: u64 = 64;
/// The high half of the exit line's `aux` when the service's heap could not serve an allocation
/// (`AUX_HEAP_EXHAUSTED` of the storage program); the low half is the size.
const AUX_HEAP_EXHAUSTED: u64 = 0xA110_C000;

const REPORT: &str = "[STOR] service report ";
/// The kernel prints a burst of reports and counts the others: one of those may have said anything.
const REPORTS_TOO_FAST: &str = "[STOR] service reports come too fast";
const REPORTS_DROPPED: &str = "[STOR] service reports dropped: ";
const BLOCKS: &str = "[STOR] storage service blocks ";
const REFUSED: &str = "[STOR] refusing data disk: ";

// --- What a run is judged by ---------------------------------------------------------------------

/// The least high-water mark of a build. A figure below it means that the workload did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HighWaterFloor(u64);

impl HighWaterFloor {
    /// `tolerance` bytes below what a guest run `measured`.
    pub(crate) fn from_measured(measured: u64, tolerance: u64) -> Result<Self, String> {
        if measured > HEAP - HEADROOM {
            return Err(format!("a high-water mark of {measured} fails the gate"));
        }
        match measured.checked_sub(tolerance) {
            Some(floor) if floor > FULL_CACHE => Ok(Self(floor)),
            _ => Err(format!(
                "{tolerance} below {measured} is no more than the page cache alone"
            )),
        }
    }
}

/// The names each full listing of the feeder must return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListedNames {
    pub start: u64,
    pub m1: u64,
    pub after_m2: u64,
    pub after_churn: u64,
    pub last: u64,
}

/// What a feeder run of one build is judged by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FeederRules {
    pub names: ListedNames,
    /// `None` until the first guest run of this build was measured: every run then fails.
    pub high_water: Option<HighWaterFloor>,
}

/// What the run with real programs is judged by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProgramRules {
    /// The full listings the programs make, at least one, and the names in each.
    pub listings: u64,
    pub names: u64,
    pub operations: Operations,
    /// As [`FeederRules::high_water`].
    pub high_water: Option<HighWaterFloor>,
}

/// One boot: what the guest printed, and what the host's scrub of its disk found afterwards, `None`
/// if it was not made.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Boot<'a> {
    pub serial: &'a str,
    pub scrub: Option<Result<ScrubFigures, &'a str>>,
}

/// Why a run failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GateFailure {
    /// No rule is known to have failed, but lines are missing or cannot be read.
    NoVerdict { missing: Vec<String> },
    /// At least one rule failed.
    RuleFailed {
        broken: Vec<String>,
        missing: Vec<String>,
    },
}

impl fmt::Display for GateFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoVerdict { missing } => write!(
                f,
                "no verdict, the transcript is incomplete: {}",
                missing.join("; ")
            ),
            Self::RuleFailed { broken, missing } => {
                write!(f, "rule failed: {}", broken.join("; "))?;
                if !missing.is_empty() {
                    write!(f, " (and missing: {})", missing.join("; "))?;
                }
                Ok(())
            }
        }
    }
}

/// The figures of a boot that passed, for the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootFigures {
    pub allocations: u64,
    pub in_use: u64,
    pub peak: u64,
    pub high_water: u64,
    /// What is left of the heap above the high-water mark.
    pub headroom: u64,
    pub cache_held: u64,
    pub stack_used: u64,
    pub blocks: BlockCounts,
    /// The fewest records that waited at a measured moment of M2, in a feeder run.
    pub least_waiting: Option<u64>,
    pub programs: Option<Programs>,
}

/// The requests of the service's life, from the kernel's line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockCounts {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub bytes: u64,
}

/// What the labelled run adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LabelledFigures {
    pub boot: BootFigures,
    /// `working + pages + payload`, the same after every reading.
    pub exact: u64,
    /// The most the cache's index took at a reading.
    pub most_index: u64,
    /// The highest working memory of any measured request or group.
    pub most_working: u64,
    /// The measured request with the highest transient.
    pub largest_call: Call,
    pub groups: Groups,
}

// --- The runs --------------------------------------------------------------------------------------

/// Q9a: the shipped program under the feeder's script, on two fresh copies of the disk.
/// `baseline` made [`BASELINE_SESSIONS`] churn sessions and `full` made [`CHURN_SESSIONS`].
pub(crate) fn check_shipped(
    baseline: &Boot<'_>,
    full: &Boot<'_>,
    rules: &FeederRules,
) -> Result<(BootFigures, BootFigures), GateFailure> {
    let mut found = Findings::default();
    let mut boot = |name: &str, boot: &Boot<'_>, sessions| {
        let mut own = Findings::default();
        let lines = Transcript::read(boot.serial, &mut own);
        let figures = check_feeder(&lines, boot, Program::Shipped, sessions, rules, &mut own);
        found.take(name, own);
        (figures, lines.report(StorageReportCode::HeapInUse))
    };
    let (baseline, short) = boot("short churn", baseline, BASELINE_SESSIONS);
    let (full, long) = boot("full churn", full, CHURN_SESSIONS);
    // Without either figure its line is missing or doubled, which is already said.
    if let (Some(short), Some(long)) = (short, long) {
        if let Err(leak) = shipped_leak_rule(short, long) {
            found.broken(leak);
        }
    }
    found.finish(baseline.zip(full))
}

/// The figures of a boot for the record, whatever its verdict; `None` if the service did not stop
/// with all of them.
pub(crate) fn known_figures(boot: &Boot<'_>) -> Option<BootFigures> {
    let mut unjudged = Findings::default();
    let lines = Transcript::read(boot.serial, &mut unjudged);
    let figures = check_boot(&lines, boot, None, None, &mut unjudged)?;
    Some(BootFigures {
        least_waiting: lines.least_waiting(),
        ..figures
    })
}

/// Q9b: the labelled program under the same script with [`CHURN_SESSIONS`], and the groups at M2.
pub(crate) fn check_labelled(
    boot: &Boot<'_>,
    rules: &FeederRules,
) -> Result<LabelledFigures, GateFailure> {
    let mut found = Findings::default();
    let lines = Transcript::read(boot.serial, &mut found);
    let program = Program::Labelled;
    let figures = check_feeder(&lines, boot, program, CHURN_SESSIONS, rules, &mut found);
    let groups = lines.only::<Groups>("groups", &mut found);
    if let Some(groups) = groups {
        found.require(groups.reached, || {
            format!("the groups did not reach the budgets: {groups}")
        });
        let some = (1..=MOST_GROUPS).contains(&groups.run);
        found.require(some, || format!("not 1 to {MOST_GROUPS} groups: {groups}"));
        found.require(groups.working <= MOST_WORKING, || {
            format!("a group's working memory is over {MOST_WORKING}: {groups}")
        });
        let numbers = lines.moments(Moment::M2, Measured::Group);
        if some {
            found.numbered("M2 moment before group", numbers, groups.run);
        }
    }
    let calls = lines.all::<Call>();
    for at in [Moment::M1, Moment::M2] {
        let numbers = calls.iter().filter(|call| call.at == at);
        let numbers = numbers.map(|call| call.number).collect();
        found.numbered(&format!("{at:?} call"), numbers, MEASURED_REQUESTS);
    }
    for call in &calls {
        found.require(call.working <= MOST_WORKING, || {
            format!("a request's working memory is over {MOST_WORKING}: {call}")
        });
    }
    let exact = check_readings(&lines, &mut found);
    let largest = calls.iter().copied().max_by_key(|call| call.requested);
    let labelled = (|| {
        let (groups, largest_call) = (groups?, largest?);
        let (exact, most_index) = exact?;
        let working = calls.iter().map(|call| call.working).max()?;
        Some(LabelledFigures {
            boot: figures?,
            exact,
            most_index,
            most_working: working.max(groups.working),
            largest_call,
            groups,
        })
    })();
    found.finish(labelled)
}

/// Q9c: the shipped program and real ones. They reach neither full tables nor the backlog, so the
/// cache's figure is only required and bounded, not full.
pub(crate) fn check_programs(
    boot: &Boot<'_>,
    rules: &ProgramRules,
) -> Result<BootFigures, GateFailure> {
    let mut found = Findings::default();
    let lines = Transcript::read(boot.serial, &mut found);
    lines.in_order(programs_place, &mut found);
    let run = lines.only::<Run>("run", &mut found);
    let programs = lines.only::<Programs>("programs", &mut found);
    if let (Some(run), Some(programs)) = (run, programs) {
        let expected = Run {
            program: Program::Shipped,
            script: Script::Programs,
            sessions: programs.sessions,
        };
        found.require(run == expected, || format!("not this run: {run}"));
        found.require(
            programs.sessions >= PROGRAM_SESSIONS && programs.finished == programs.sessions,
            || format!("fewer than {PROGRAM_SESSIONS} sessions, or one failed: {programs}"),
        );
    }
    let listings = lines.all::<Listing>();
    found.require(rules.listings > 0, || "no listing is asked for".to_owned());
    if (listings.len() as u64) < rules.listings {
        found.missing(format!("{} of {} listings", listings.len(), rules.listings));
    }
    found.require(listings.len() as u64 <= rules.listings, || {
        format!("{} listings, not {}", listings.len(), rules.listings)
    });
    for listing in listings {
        found.require(
            listing.at == ListedAt::Program && listing.names == rules.names,
            || format!("not a listing of {} names: {listing}", rules.names),
        );
    }
    lines.foreign::<Tables>("shipped", &mut found);
    lines.foreign::<MomentState>("shipped", &mut found);
    lines.foreign::<Progress>("shipped", &mut found);
    lines.not_labelled(&mut found);
    check_operations(&lines, &rules.operations, &mut found);
    let ended = programs.map(|programs| programs.sessions);
    let figures = check_boot(&lines, boot, rules.high_water, ended, &mut found);
    if let Some(figures) = figures {
        found.require(figures.cache_held <= FULL_CACHE, || {
            format!(
                "the page cache held {}, over its budget",
                figures.cache_held
            )
        });
    }
    let figures = figures
        .zip(programs)
        .map(|(figures, programs)| BootFigures {
            programs: Some(programs),
            ..figures
        });
    found.finish(figures)
}

// --- The leak rules ----------------------------------------------------------------------------------

/// The shipped build: `in_use` after the short churn and after the full one.
pub(crate) fn shipped_leak_rule(short: u64, full: u64) -> Result<(), String> {
    let moved = short.abs_diff(full);
    if moved <= SHIPPED_ALLOWANCE {
        return Ok(());
    }
    Err(format!(
        "leak: bytes in use went from {short} to {full}, {moved} apart; {SHIPPED_ALLOWANCE} are \
         allowed"
    ))
}

/// The labelled build: the bytes in use without the cache and its index, after so many sessions,
/// are all equal. The figure, if they are.
pub(crate) fn exact_leak_rule(readings: &[(u64, u64)]) -> Result<u64, String> {
    let Some(&(first_at, first)) = readings.first() else {
        return Err("leak: there is no reading to compare".to_owned());
    };
    match readings.iter().find(|(_, exact)| *exact != first) {
        None => Ok(first),
        Some((at, exact)) => Err(format!(
            "leak: {exact} bytes in use without the cache after {at} sessions, {first} after \
             {first_at}"
        )),
    }
}

/// `working + pages + payload` of a reading.
fn exact(reading: &Reading) -> u64 {
    reading
        .working
        .saturating_add(reading.pages)
        .saturating_add(reading.payload)
}

/// The five readings, their state, and the planted leak that the same comparison must catch. The
/// exact figure and the most the cache's index took.
fn check_readings(lines: &Transcript<'_>, found: &mut Findings) -> Option<(u64, u64)> {
    let readings = lines.all::<Reading>();
    for sessions in READINGS {
        found.once(
            &format!("reading after {sessions} sessions"),
            readings
                .iter()
                .filter(|read| read.sessions == sessions)
                .count(),
        );
    }
    for reading in &readings {
        found.require(READINGS.contains(&reading.sessions), || {
            format!("a reading nobody asked for: {reading}")
        });
    }
    let planted = lines
        .only::<Planted>("planted", found)
        .map(|planted| Reading {
            sessions: planted.sessions,
            requested: planted.requested,
            pages: planted.pages,
            payload: planted.payload,
            working: planted.working,
            writers: planted.writers,
            readers: planted.readers,
            queued: planted.queued,
            unacknowledged: planted.unacknowledged,
            housekeeping: planted.housekeeping,
            quiet: planted.quiet,
        });
    let mut most_index = 0;
    for reading in readings.iter().chain(&planted) {
        let at_rest = reading.quiet
            && !reading.housekeeping
            && (reading.writers, reading.readers) == (0, KEPT_READERS)
            && (reading.queued, reading.unacknowledged) == (0, 0);
        found.require(at_rest, || {
            format!("a reading of a service not at rest with {KEPT_READERS} readers: {reading}")
        });
        let index = reading
            .requested
            .checked_sub(exact(reading))
            .and_then(|cache| cache.checked_sub(FULL_CACHE));
        match index {
            Some(index) if index <= MOST_INDEX => most_index = most_index.max(index),
            _ => found.broken(format!(
                "what the exact figure leaves out is not a full cache of {FULL_CACHE} and at most \
                 {MOST_INDEX} of index: {reading}"
            )),
        }
    }
    let mut pairs: Vec<(u64, u64)> = readings.iter().map(|r| (r.sessions, exact(r))).collect();
    if pairs.is_empty() {
        return None;
    }
    let same = exact_leak_rule(&pairs);
    if let Err(leak) = &same {
        found.broken(leak.clone());
    }
    if let Some(planted) = planted {
        // The rule itself must see it, and nothing else may have moved meanwhile.
        let last = pairs[pairs.len() - 1].1;
        pairs.push((planted.sessions, exact(&planted)));
        found.require(
            exact_leak_rule(&pairs).is_err()
                && exact(&planted) == last.saturating_add(PLANTED_LEAK_BYTES)
                && planted.sessions == CHURN_SESSIONS,
            || format!("the planted leak of {PLANTED_LEAK_BYTES} byte is not seen: {planted}"),
        );
    }
    same.ok().map(|exact| (exact, most_index))
}

// --- The feeder's script -------------------------------------------------------------------------------

/// Everything both builds must show of the script, and the rules for every run.
fn check_feeder(
    lines: &Transcript<'_>,
    boot: &Boot<'_>,
    program: Program,
    sessions: u64,
    rules: &FeederRules,
    found: &mut Findings,
) -> Option<BootFigures> {
    lines.in_order(feeder_place, found);
    if let Some(run) = lines.only::<Run>("run", found) {
        let expected = Run {
            program,
            script: Script::Feeder,
            sessions,
        };
        found.require(run == expected, || {
            format!("not the run that was asked for, {expected}: {run}")
        });
    }
    if let Some(tables) = lines.only::<Tables>("tables", found) {
        let full = Tables {
            writers: GATE_WRITERS,
            readers: GATE_READERS,
            temporaries: TEMPORARY_WRITERS * TEMPORARIES_EACH,
            refused_writers: 1,
            refused_readers: 1,
            refused_temporaries: 1,
        };
        found.require(tables == full, || {
            format!("the tables were not filled, {full}: {tables}")
        });
    }
    let listings = lines.all::<Listing>();
    for (at, names) in [
        (ListedAt::Start, rules.names.start),
        (ListedAt::M1, rules.names.m1),
        (ListedAt::AfterM2, rules.names.after_m2),
        (ListedAt::AfterChurn, rules.names.after_churn),
        (ListedAt::Last, rules.names.last),
    ] {
        let here: Vec<_> = listings.iter().filter(|listing| listing.at == at).collect();
        found.once(&format!("{at:?} listing"), here.len());
        for listing in here {
            found.require(listing.names == names, || {
                format!("a listing of other than {names} names: {listing}")
            });
        }
    }
    lines.foreign::<Programs>("feeder", found);
    check_moments(lines, program, found);
    if program == Program::Shipped {
        lines.not_labelled(found);
    }
    let progress = lines.all::<Progress>();
    for quarter in 1..=4 {
        let done = sessions / 4 * quarter;
        let ended = ended_by_churn(done);
        let expected = Progress {
            sessions: done,
            ended,
            acknowledged: ended,
        };
        let here: Vec<_> = progress
            .iter()
            .filter(|line| line.sessions == done)
            .collect();
        found.once(&format!("progress after {done} sessions"), here.len());
        for line in here {
            found.require(*line == expected, || {
                format!("not every end was acknowledged, {expected}: {line}")
            });
        }
    }
    for line in &progress {
        found.require(
            line.sessions % (sessions / 4) == 0 && (1..=sessions).contains(&line.sessions),
            || format!("progress of another run: {line}"),
        );
    }
    check_operations(lines, &Operations::of_churn(sessions), found);
    let ended = Some(ended_in_run(sessions));
    let figures = check_boot(lines, boot, rules.high_water, ended, found)?;
    // The feeder's last act fills the cache, and the service reports it as it stops.
    found.require(figures.cache_held == FULL_CACHE, || {
        format!(
            "the page cache held {}, not {FULL_CACHE}",
            figures.cache_held
        )
    });
    // The labelled run is judged by its own readings.
    let under_peak = figures.in_use.checked_add(IN_USE_MARGIN);
    found.require(
        program == Program::Labelled || under_peak.is_some_and(|most| most <= figures.peak),
        || {
            format!(
                "{} bytes in use at the stop are not {IN_USE_MARGIN} under the peak of {}",
                figures.in_use, figures.peak
            )
        },
    );
    Some(BootFigures {
        least_waiting: lines.least_waiting(),
        ..figures
    })
}

/// The state before every measured request and group: #719's conditions, all of them each time. The
/// labelled build's own tables must agree with the feeder's count of the sessions; the shipped build
/// cannot be asked, and its cache is judged at the stop alone.
fn check_moments(lines: &Transcript<'_>, program: Program, found: &mut Findings) {
    for at in [Moment::M1, Moment::M2] {
        let numbers = lines.moments(at, Measured::Request);
        found.numbered(
            &format!("{at:?} moment before request"),
            numbers,
            MEASURED_REQUESTS,
        );
    }
    let labelled = program == Program::Labelled;
    for moment in lines.all::<MomentState>() {
        let writers = match moment.at {
            Moment::M1 => GATE_WRITERS,
            Moment::M2 => KEPT_WRITERS,
        };
        found.require(
            (moment.writers, moment.readers) == (writers, GATE_READERS),
            || format!("not {writers} writers and {GATE_READERS} readers: {moment}"),
        );
        let taken = moment.writers.saturating_add(moment.waiting);
        found.require(taken >= TABLE_FLOOR, || {
            format!("fewer than {TABLE_FLOOR} places of the writer table are taken: {moment}")
        });
        let own = (
            (moment.table_writers, moment.table_readers),
            (moment.retiring, moment.queued),
        );
        let counted = (
            (labelled.then_some(taken), labelled.then_some(GATE_READERS)),
            (labelled.then_some(moment.waiting), labelled.then_some(0)),
        );
        found.require(own == counted, || {
            format!("the service's own tables are not as this build must read them: {moment}")
        });
        found.require(moment.cache == labelled.then_some(FULL_CACHE), || {
            format!("the page cache is not as this build must read it: {moment}")
        });
        found.require(
            moment.at == Moment::M1 || moment.waiting >= WAITING_FLOOR,
            || format!("fewer than {WAITING_FLOOR} records wait: {moment}"),
        );
        found.require(
            moment.before == Measured::Request
                || (program, moment.at) == (Program::Labelled, Moment::M2),
            || format!("a group that is not in the script: {moment}"),
        );
    }
}

fn check_operations(lines: &Transcript<'_>, expected: &Operations, found: &mut Findings) {
    if let Some(operations) = lines.only::<Operations>("operations", found) {
        found.require(operations == *expected, || {
            format!("not the operations expected, {expected}: {operations}")
        });
    }
}

// --- The rules for every run -----------------------------------------------------------------------------

/// The rules that hold whatever gave the service its work. `ended` is how many sessions ended, if
/// it is known.
fn check_boot(
    lines: &Transcript<'_>,
    boot: &Boot<'_>,
    floor: Option<HighWaterFloor>,
    ended: Option<u64>,
    found: &mut Findings,
) -> Option<BootFigures> {
    for fault in &lines.faults {
        found.broken(format!("the guest reports a fault: {fault}"));
    }
    match lines.passed.as_slice() {
        [] if lines.faults.is_empty() => found.missing(format!("{GATE_PASSED:?}, the last line")),
        [] => {}
        [at] => found.require(*at == lines.last_gate_line, || {
            format!("{GATE_PASSED:?} is not the gate's last line")
        }),
        _ => found.broken(format!("{GATE_PASSED:?} more than once")),
    }
    match boot.scrub {
        None => found.missing("the host's scrub".to_owned()),
        // The service was quiet when it was stopped, so its clean-up was done and its last commit
        // whole. Of a boot that was cut off these two say nothing yet.
        Some(Ok(disk)) => {
            found.require(disk.orphans == 0 || lines.passed.is_empty(), || {
                format!("{} temporaries or removed files are left", disk.orphans)
            });
            found.require(disk.redundant || lines.passed.is_empty(), || {
                "a selector copy is lost".to_owned()
            });
        }
        Some(Err(why)) => found.broken(format!("the disk is not sound: {why}")),
    }
    for number in &lines.trouble {
        found.broken(format!("the service reports trouble: {number}"));
    }
    let mut figure = |code: StorageReportCode| {
        let here = lines.reports.iter().filter(|(sent, _)| *sent == code);
        let values: Vec<u64> = here.map(|(_, value)| *value).collect();
        found.once(&format!("{code:?} report"), values.len());
        <[u64; 1]>::try_from(values).ok().map(|[value]| value)
    };
    let allocations = figure(StorageReportCode::HeapAllocations);
    let in_use = figure(StorageReportCode::HeapInUse);
    let peak = figure(StorageReportCode::HeapPeak);
    let high_water = figure(StorageReportCode::HeapHighWater);
    let cache_held = figure(StorageReportCode::PageCacheHeld);
    let scan = lines.only::<HeapScan>("heap-scan", found);
    if let Some(high_water) = high_water {
        found.require(high_water <= HEAP - HEADROOM, || {
            format!("a high-water mark of {high_water} leaves less than {HEADROOM} of {HEAP}")
        });
        match floor {
            None => found.missing(format!(
                "the least high-water mark of this build, which was never set; this run measured \
                 {high_water}"
            )),
            Some(HighWaterFloor(floor)) => found.require(high_water >= floor, || {
                format!(
                    "a high-water mark of {high_water}, under {floor}: the workload did not happen"
                )
            }),
        }
        if let Some(scan) = scan {
            let past = scan.end.checked_sub(high_water);
            found.require(past.is_some_and(|past| past <= SCAN_SLACK), || {
                format!("the kernel's scan does not fit a high-water mark of {high_water}: {scan}")
            });
        }
    }
    if let Some(scan) = scan {
        found.require(scan.of == HEAP, || format!("not a heap of {HEAP}: {scan}"));
    }
    if let Some(ends) = lines.only::<Ends>("ends", found) {
        let once = Ends {
            handed: ended.unwrap_or(ends.handed),
            acknowledged: ended.unwrap_or(ends.handed),
            twice: 0,
            unknown: 0,
        };
        found.require(ends == once, || {
            format!("not every end was acknowledged exactly once, {once}: {ends}")
        });
    }
    let stack_used = check_exit(lines, found);
    let blocks = check_blocks(lines, found);
    let high_water = high_water?;
    Some(BootFigures {
        allocations: allocations?,
        in_use: in_use?,
        peak: peak?,
        high_water,
        headroom: HEAP.saturating_sub(high_water),
        cache_held: cache_held?,
        stack_used: stack_used?,
        blocks: blocks?,
        least_waiting: None,
        programs: None,
    })
}

/// One clean stop of the service, within its stack. The stack it used.
fn check_exit(lines: &Transcript<'_>, found: &mut Findings) -> Option<u64> {
    found.once("the service's exit line", lines.exits.len());
    let [line] = lines.exits.as_slice() else {
        return None;
    };
    let mut fields = line[EXITED.len()..].split(' ');
    let mut number = |key: &str| {
        let text = fields.next()?.strip_prefix(key)?;
        match text.strip_prefix("0x") {
            Some(digits) => u64::from_str_radix(digits, 16).ok(),
            None => text.parse().ok(),
        }
    };
    let (Some(result), Some(aux), Ok(used)) = (number("result="), number("aux="), stack_used(line))
    else {
        found.missing(format!("a readable exit line of the service: {line:?}"));
        return None;
    };
    if aux >> 32 == AUX_HEAP_EXHAUSTED {
        let size = aux as u32;
        found.broken(format!(
            "the heap could not serve an allocation of {size}: {line}"
        ));
    } else {
        found.require((result, aux) == (STORAGE_SERVICE_RESULT_OK, 0), || {
            format!("the service did not stop cleanly: {line}")
        });
    }
    found.require(used <= MOST_STACK, || {
        format!("the service used {used} of its stack, over {MOST_STACK}")
    });
    Some(used)
}

/// `[STOR] storage service blocks pid=N reads=N writes=N flushes=N bytes=N failures=N`.
fn check_blocks(lines: &Transcript<'_>, found: &mut Findings) -> Option<BlockCounts> {
    found.once("the service's block counts", lines.blocks.len());
    let [line] = lines.blocks.as_slice() else {
        return None;
    };
    let mut fields = line[BLOCKS.len()..].split(' ');
    let mut field = |key: &str| fields.next()?.strip_prefix(key)?.parse::<u64>().ok();
    let counts = (|| {
        field("pid=")?;
        let counts = BlockCounts {
            reads: field("reads=")?,
            writes: field("writes=")?,
            flushes: field("flushes=")?,
            bytes: field("bytes=")?,
        };
        Some((counts, field("failures=")?))
    })();
    let Some((counts, failures)) = counts else {
        found.missing(format!("readable block counts of the service: {line:?}"));
        return None;
    };
    found.require(failures == 0, || {
        format!("block requests of the service failed: {line}")
    });
    found.require(counts.flushes > 0 || counts.writes == 0, || {
        format!("the service wrote and never flushed the disk: {line}")
    });
    Some(counts)
}

// --- The transcript --------------------------------------------------------------------------------------

/// What was found wrong with a run.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    broken: Vec<String>,
    missing: Vec<String>,
}

impl Findings {
    pub(crate) fn broken(&mut self, what: String) {
        self.broken.push(what);
    }

    pub(crate) fn missing(&mut self, what: String) {
        self.missing.push(what);
    }

    pub(crate) fn require(&mut self, holds: bool, otherwise: impl FnOnce() -> String) {
        if !holds {
            self.broken(otherwise());
        }
    }

    /// `what` was printed `count` times, and must have been once.
    pub(crate) fn once(&mut self, what: &str, count: usize) {
        match count {
            0 => self.missing(what.to_owned()),
            1 => {}
            _ => self.broken(format!("{count} times: {what}")),
        }
    }

    /// `numbers` must be 1 to `last`, each once.
    fn numbered(&mut self, what: &str, numbers: Vec<u64>, last: u64) {
        for number in 1..=last {
            let count = numbers.iter().filter(|found| **found == number).count();
            self.once(&format!("{what} {number}"), count);
        }
        for number in numbers {
            self.require((1..=last).contains(&number), || {
                format!("{what} {number}, and there are {last}")
            });
        }
    }

    /// Takes over what was found in the boot `name`.
    fn take(&mut self, name: &str, other: Self) {
        let named = |found: String| format!("{name}: {found}");
        self.broken.extend(other.broken.into_iter().map(named));
        self.missing.extend(other.missing.into_iter().map(named));
    }

    /// `figures` if nothing was found; `None` of it always comes with a finding.
    pub(crate) fn finish<T>(self, figures: Option<T>) -> Result<T, GateFailure> {
        let Self {
            broken,
            mut missing,
        } = self;
        if !broken.is_empty() {
            return Err(GateFailure::RuleFailed { broken, missing });
        }
        match figures {
            Some(figures) if missing.is_empty() => Ok(figures),
            _ => {
                if missing.is_empty() {
                    missing.push("a figure".to_owned());
                }
                Err(GateFailure::NoVerdict { missing })
            }
        }
    }
}

/// The lines of a boot's serial text that the rules look at, each with its line number where the
/// order matters.
struct Transcript<'a> {
    gate: Vec<(usize, GateLine)>,
    /// Where [`GATE_PASSED`] is, and the last line of the gate of any kind.
    passed: Vec<usize>,
    last_gate_line: usize,
    /// Where the first of the service's own closing lines is.
    stopping: Option<usize>,
    /// The figures the service sent.
    reports: Vec<(StorageReportCode, u64)>,
    /// Reports that something went wrong with the volume or its room, and the kernel's word that
    /// it dropped some.
    trouble: Vec<&'a str>,
    exits: Vec<&'a str>,
    blocks: Vec<&'a str>,
    faults: Vec<&'a str>,
}

impl<'a> Transcript<'a> {
    /// Reads the complete lines of `serial`: the end of a last one without its newline is lost.
    /// Kernel lines can follow other text on their line.
    fn read(serial: &'a str, found: &mut Findings) -> Self {
        let mut lines = Self {
            gate: Vec::new(),
            passed: Vec::new(),
            last_gate_line: 0,
            stopping: None,
            reports: Vec::new(),
            trouble: Vec::new(),
            exits: Vec::new(),
            blocks: Vec::new(),
            faults: Vec::new(),
        };
        let complete = serial.rfind('\n').map_or("", |end| &serial[..end]);
        for (at, line) in complete.lines().enumerate() {
            let line = line.trim_end_matches('\r');
            let from = |prefix: &str| line.find(prefix).map(|start| &line[start..]);
            if let Some(fault) = guest_failure(line)
                .or_else(|| from("[EXC ] "))
                .or_else(|| from(ENDED))
                .or_else(|| from(REFUSED))
            {
                lines.faults.push(fault);
                if fault.starts_with(GATE_FAILED) {
                    lines.last_gate_line = at;
                }
            } else if let Some(line) = from(GATE_TAG) {
                lines.last_gate_line = at;
                if line == GATE_PASSED {
                    lines.passed.push(at);
                } else if let Some(line) = GateLine::parse(line) {
                    lines.gate.push((at, line));
                } else {
                    found.missing(format!("a line that cannot be read: {line:?}"));
                }
            } else if let Some(line) = from(REPORTS_TOO_FAST).or_else(|| from(REPORTS_DROPPED)) {
                lines.trouble.push(line);
            } else if let Some(line) = from(REPORT) {
                lines.report_line(at, line, found);
            } else if let Some(line) = from(EXITED) {
                lines.stopping.get_or_insert(at);
                lines.exits.push(line);
            } else if let Some(line) = from(BLOCKS) {
                lines.blocks.push(line);
            }
        }
        lines
    }

    /// `[STOR] service report N: text`.
    fn report_line(&mut self, at: usize, line: &'a str, found: &mut Findings) {
        let unreadable = || format!("a report that cannot be read: {line:?}");
        let Some((number, text)) = line[REPORT.len()..].split_once(": ") else {
            return found.missing(unreadable());
        };
        let Some(code) = number.parse().ok().and_then(StorageReportCode::from_u64) else {
            return found.missing(unreadable());
        };
        let key = match code {
            StorageReportCode::HeapAllocations => "heap allocations=",
            StorageReportCode::HeapInUse => "heap in-use=",
            StorageReportCode::HeapPeak => "heap peak=",
            StorageReportCode::HeapHighWater => "heap high-water=",
            StorageReportCode::PageCacheHeld => "page cache held=",
            // The volume was refused, closed, reopened after a failed write, not cleaned up, short
            // of room for session ends or of a selector copy; or the service lost a notice.
            StorageReportCode::MountRefused
            | StorageReportCode::BootRefused
            | StorageReportCode::MissingFeatures
            | StorageReportCode::UnservableFeatures
            | StorageReportCode::OpenFailed
            | StorageReportCode::CleanupFailedClosed
            | StorageReportCode::HousekeepingSuspended
            | StorageReportCode::Reopened
            | StorageReportCode::BelowSessionEndReserve
            | StorageReportCode::DegradedRedundancy
            | StorageReportCode::NoticesDropped => return self.trouble.push(line),
            StorageReportCode::OutcomeBacklog
            | StorageReportCode::SmallVolume
            | StorageReportCode::Serving => return,
        };
        self.stopping.get_or_insert(at);
        match text.strip_prefix(key).and_then(|value| value.parse().ok()) {
            Some(value) => self.reports.push((code, value)),
            None => found.missing(unreadable()),
        }
    }

    /// Every line of one kind, in order.
    fn all<T: Line>(&self) -> Vec<T> {
        self.gate
            .iter()
            .filter_map(|(_, line)| T::of(line))
            .collect()
    }

    /// The one line of a kind that a run has once.
    fn only<T: Line>(&self, what: &str, found: &mut Findings) -> Option<T> {
        let lines = self.all::<T>();
        found.once(&format!("{GATE_TAG}{what} line"), lines.len());
        match lines.as_slice() {
            [line] => Some(*line),
            _ => None,
        }
    }

    /// A figure the service sent once.
    fn report(&self, code: StorageReportCode) -> Option<u64> {
        let mut values = self.reports.iter().filter(|(sent, _)| *sent == code);
        match (values.next(), values.next()) {
            (Some((_, value)), None) => Some(*value),
            _ => None,
        }
    }

    /// The fewest records waiting at a measured moment of M2.
    fn least_waiting(&self) -> Option<u64> {
        let moments = self.all::<MomentState>().into_iter();
        let at_m2 = moments.filter(|moment| moment.at == Moment::M2);
        at_m2.map(|moment| moment.waiting).min()
    }

    /// The numbers of the moments of one kind.
    fn moments(&self, at: Moment, before: Measured) -> Vec<u64> {
        let moments = self.all::<MomentState>().into_iter();
        moments
            .filter(|moment| (moment.at, moment.before) == (at, before))
            .map(|moment| moment.number)
            .collect()
    }

    /// Lines of a kind that a run of `kind` does not print.
    fn foreign<T: Line + fmt::Display>(&self, kind: &str, found: &mut Findings) {
        for line in self.all::<T>() {
            found.broken(format!("a line of another run than the {kind} one: {line}"));
        }
    }

    /// The shipped program cannot be measured, so nothing of the labelled one may show.
    fn not_labelled(&self, found: &mut Findings) {
        self.foreign::<Call>("shipped", found);
        self.foreign::<Groups>("shipped", found);
        self.foreign::<Reading>("shipped", found);
        self.foreign::<Planted>("shipped", found);
    }

    /// The gate's lines come in the order of `place`, and the service stops, with its cache as the
    /// last work left it, after the lines of its work and before the counts of its end.
    fn in_order(&self, place: impl Fn(&GateLine) -> u8, found: &mut Findings) {
        let mut before: Option<GateLine> = None;
        for (at, line) in &self.gate {
            if before.is_some_and(|before| place(&before) > place(line)) {
                found.broken(format!("a line out of the script's order: {line}"));
            }
            before = Some(*line);
            let stopped = self.stopping.map(|stopping| stopping < *at);
            if stopped.is_some_and(|stopped| stopped != (place(line) == STOPPED)) {
                found.broken(format!("on the wrong side of the service's stop: {line}"));
            }
        }
    }
}

/// The place of the lines printed once the service has stopped.
const STOPPED: u8 = 20;

/// Where in the feeder's script a line belongs.
fn feeder_place(line: &GateLine) -> u8 {
    let moment = |at| match at {
        Moment::M1 => 4,
        Moment::M2 => 5,
    };
    match line {
        GateLine::Run(_) => 0,
        GateLine::Listing(listing) => match listing.at {
            ListedAt::Start => 1,
            ListedAt::M1 => 3,
            ListedAt::AfterM2 => 7,
            ListedAt::AfterChurn => 11,
            ListedAt::Last | ListedAt::Program => 12,
        },
        GateLine::Tables(_) => 2,
        GateLine::MomentState(state) => moment(state.at),
        GateLine::Call(call) => moment(call.at),
        GateLine::Groups(_) => 6,
        GateLine::Progress(_) | GateLine::Reading(_) => 8,
        GateLine::Planted(_) => 9,
        GateLine::Operations(_) | GateLine::Programs(_) => 10,
        GateLine::Ends(_) | GateLine::HeapScan(_) => STOPPED,
    }
}

/// The same with real programs.
fn programs_place(line: &GateLine) -> u8 {
    match line {
        GateLine::Run(_) => 0,
        GateLine::Operations(_) => 2,
        GateLine::Programs(_) => 3,
        GateLine::Ends(_) | GateLine::HeapScan(_) => STOPPED,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: ListedNames = ListedNames {
        start: 18_048,
        m1: 18_050,
        after_m2: 18_050,
        after_churn: 18_051,
        last: 18_052,
    };
    const EXACT: u64 = 248_904;
    const HIGH_WATER: u64 = 5_000_000;
    const PROGRAM_NAMES: u64 = 18_048;

    fn floor() -> Option<HighWaterFloor> {
        Some(HighWaterFloor::from_measured(HIGH_WATER + 50_000, 100_000).unwrap())
    }

    fn rules() -> FeederRules {
        FeederRules {
            names: NAMES,
            high_water: floor(),
        }
    }

    fn program_rules() -> ProgramRules {
        ProgramRules {
            listings: 2,
            names: PROGRAM_NAMES,
            operations: Operations::of_churn(64),
            high_water: floor(),
        }
    }

    const SOUND: ScrubFigures = ScrubFigures {
        generation: 13,
        boot_epoch: 3,
        used_pages: 7,
        free_pages: 16_356,
        outcome_records: 0,
        orphans: 0,
        redundant: true,
    };

    fn boot(serial: &str) -> Boot<'_> {
        Boot {
            serial,
            scrub: Some(Ok(SOUND)),
        }
    }

    /// The service's and the kernel's lines from the stop on. None may be left out.
    fn stop(in_use: u64, ended: u64) -> Vec<String> {
        let mut lines: Vec<String> = [
            "[STOR] service report 257: heap allocations=533387305",
            "[STOR] service report 258: heap in-use=IN_USE",
            "[STOR] service report 259: heap peak=4900000",
            "[STOR] service report 260: heap high-water=5000000",
            "[STOR] service report 262: page cache held=4194304",
            "[STOR] storage service exited result=1 aux=0x0 heap=0x400001000000+0x800000 \
             stack>=32632/65536",
            "[STOR] storage service blocks pid=4 reads=9 writes=8 flushes=7 bytes=69632 failures=0",
            "[GATE] heap-scan end=5000016 of=8388608",
        ]
        .map(|line| line.replace("IN_USE", &in_use.to_string()))
        .into();
        let ends = Ends {
            handed: ended,
            acknowledged: ended,
            twice: 0,
            unknown: 0,
        };
        lines.push(ends.to_string());
        lines.push(GATE_PASSED.to_owned());
        lines
    }

    fn listing(at: ListedAt, names: u64) -> String {
        Listing { at, names }.to_string()
    }

    fn reading(sessions: u64, working: u64) -> Reading {
        Reading {
            sessions,
            requested: FULL_CACHE + 115_872 + working,
            pages: 0,
            payload: 0,
            working,
            writers: 0,
            readers: KEPT_READERS,
            queued: 0,
            unacknowledged: 0,
            housekeeping: false,
            quiet: true,
        }
    }

    /// A feeder run every rule passes, and only lines that it must have.
    fn feeder(program: Program, sessions: u64) -> Vec<String> {
        let labelled = program == Program::Labelled;
        let run = Run {
            program,
            script: Script::Feeder,
            sessions,
        };
        let mut lines = vec![
            run.to_string(),
            listing(ListedAt::Start, NAMES.start),
            "[GATE] tables writers=1024 readers=1024 temporaries=1024 refused-writers=1 \
             refused-readers=1 refused-temporaries=1"
                .to_owned(),
        ];
        let state = |at, before, number, waiting| {
            let state = MomentState {
                at,
                before,
                number,
                writers: if at == Moment::M1 { 1024 } else { 65 },
                readers: 1024,
                waiting,
                table_writers: labelled.then_some(1024),
                table_readers: labelled.then_some(1024),
                retiring: labelled.then_some(waiting),
                queued: labelled.then_some(0),
                cache: labelled.then_some(4_194_304),
            };
            state.to_string()
        };
        lines.push(listing(ListedAt::M1, NAMES.m1));
        for (at, waiting) in [(Moment::M1, 0), (Moment::M2, 959)] {
            for number in 1..=7 {
                lines.push(state(at, Measured::Request, number, waiting));
                if labelled {
                    let call = Call {
                        at,
                        number,
                        requested: 300_000 + number,
                        pages: 184_320,
                        payload: 65_536,
                        working: 110_108,
                    };
                    lines.push(call.to_string());
                }
            }
        }
        if labelled {
            for number in 1..=3 {
                lines.push(state(Moment::M2, Measured::Group, number, 959));
            }
            lines.push(
                "[GATE] groups run=3 reached=yes joint=102 requested=1488391 pages=1200000 \
                 payload=65536 working=163271"
                    .to_owned(),
            );
        }
        lines.push(listing(ListedAt::AfterM2, NAMES.after_m2));
        for quarter in 1..=4 {
            let done = sessions / 4 * quarter;
            if labelled && quarter == 1 {
                lines.push(reading(256, EXACT).to_string());
            }
            let progress = Progress {
                sessions: done,
                ended: 1088 + done,
                acknowledged: 1088 + done,
            };
            lines.push(progress.to_string());
            if labelled {
                lines.push(reading(done, EXACT).to_string());
            }
        }
        if labelled {
            let planted = reading(4096, EXACT + 1).to_string();
            lines.push(planted.replace("] reading ", "] planted "));
        }
        lines.push(Operations::of_churn(sessions).to_string());
        lines.push(listing(ListedAt::AfterChurn, NAMES.after_churn));
        lines.push(listing(ListedAt::Last, NAMES.last));
        lines.extend(stop(4_579_360, 1024 + 64 + sessions + 959));
        lines
    }

    fn programs() -> Vec<String> {
        let mut lines = vec![
            "[GATE] run program=shipped script=programs sessions=72".to_owned(),
            listing(ListedAt::Program, PROGRAM_NAMES),
            listing(ListedAt::Program, PROGRAM_NAMES),
            Operations::of_churn(64).to_string(),
            "[GATE] programs sessions=72 finished=72 rounds=4 most-live=18 most-tracked=18"
                .to_owned(),
        ];
        lines.extend(stop(4_579_360, 72));
        lines
    }

    fn text(lines: &[String]) -> String {
        lines.iter().map(|line| format!("{line}\r\n")).collect()
    }

    /// One of the three verdicts on a transcript, with the figures dropped.
    type Verdict = fn(&str) -> Result<(), GateFailure>;

    fn shipped(serial: &str) -> Result<(), GateFailure> {
        let short = text(&feeder(Program::Shipped, BASELINE_SESSIONS));
        check_shipped(&boot(&short), &boot(serial), &rules()).map(drop)
    }

    fn labelled(serial: &str) -> Result<(), GateFailure> {
        check_labelled(&boot(serial), &rules()).map(drop)
    }

    fn real_programs(serial: &str) -> Result<(), GateFailure> {
        check_programs(&boot(serial), &program_rules()).map(drop)
    }

    fn runs() -> [(Verdict, Vec<String>); 3] {
        [
            (shipped, feeder(Program::Shipped, CHURN_SESSIONS)),
            (labelled, feeder(Program::Labelled, CHURN_SESSIONS)),
            (real_programs, programs()),
        ]
    }

    /// `verdict` says that a rule failed, and `why` is among the reasons.
    fn assert_broken(verdict: Result<(), GateFailure>, why: &str, what: &str) {
        match verdict {
            Err(GateFailure::RuleFailed { broken, .. }) => assert!(
                broken.iter().any(|found| found.contains(why)),
                "{what}: {why:?} is not in {broken:?}"
            ),
            other => panic!("{what}: {other:?}"),
        }
    }

    fn assert_no_verdict(verdict: Result<(), GateFailure>, what: &str) {
        match verdict {
            Err(GateFailure::NoVerdict { missing }) => assert!(!missing.is_empty(), "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }

    /// Changes `from` to `to` in the one line of `lines` that holds both `line` and `from`.
    fn planted(lines: &[String], line: &str, from: &str, to: &str) -> String {
        let mut lines = lines.to_vec();
        let mut hit = lines
            .iter_mut()
            .filter(|text| text.contains(line) && text.contains(from));
        let text_of = hit
            .next()
            .unwrap_or_else(|| panic!("no {line:?} with {from:?}"));
        *text_of = text_of.replacen(from, to, 1);
        assert!(hit.next().is_none(), "{line:?} with {from:?} twice");
        text(&lines)
    }

    /// The verdict with so many records waiting at one moment, which the service's own tables of a
    /// labelled run agree on.
    fn planted_moment(
        verdict: Verdict,
        lines: &[String],
        moment: &str,
        waiting: u64,
    ) -> Result<(), GateFailure> {
        let changed = |line: &String| match line.contains(moment) {
            true => line
                .replace("waiting=959", &format!("waiting={waiting}"))
                .replace("retiring=959", &format!("retiring={waiting}"))
                .replace(
                    "table-writers=1024",
                    &format!("table-writers={}", KEPT_WRITERS + waiting),
                ),
            false => line.clone(),
        };
        let lines: Vec<String> = lines.iter().map(changed).collect();
        verdict(&text(&lines))
    }

    /// Each fault: the line, what it says and what it is changed to, and what the verdict names.
    type Fault = (&'static str, &'static str, &'static str, &'static str);

    fn assert_each(verdict: Verdict, lines: &[String], faults: &[Fault]) {
        assert_eq!(verdict(&text(lines)), Ok(()));
        for &(line, from, to, why) in faults {
            let what = format!("{line}: {from} -> {to}");
            assert_broken(verdict(&planted(lines, line, from, to)), why, &what);
        }
    }

    #[test]
    fn a_good_transcript_passes_and_gives_its_figures() {
        let short = text(&feeder(Program::Shipped, BASELINE_SESSIONS));
        let full = text(&feeder(Program::Shipped, CHURN_SESSIONS));
        let (_, figures) = check_shipped(&boot(&short), &boot(&full), &rules()).unwrap();
        let expected = BootFigures {
            allocations: 533_387_305,
            in_use: 4_579_360,
            peak: 4_900_000,
            high_water: HIGH_WATER,
            headroom: 8_388_608 - HIGH_WATER,
            cache_held: 4_194_304,
            stack_used: 32_632,
            blocks: BlockCounts {
                reads: 9,
                writes: 8,
                flushes: 7,
                bytes: 69_632,
            },
            least_waiting: Some(959),
            programs: None,
        };
        assert_eq!(figures, expected);

        let full = text(&feeder(Program::Labelled, CHURN_SESSIONS));
        let figures = check_labelled(&boot(&full), &rules()).unwrap();
        assert_eq!(figures.boot, expected);
        assert_eq!((figures.exact, figures.most_index), (EXACT, 115_872));
        assert_eq!(figures.most_working, 163_271);
        assert_eq!(figures.largest_call.requested, 300_007);

        let figures = check_programs(&boot(&text(&programs())), &program_rules()).unwrap();
        assert_eq!(figures.programs.unwrap().most_tracked, 18);
        assert_eq!(figures.least_waiting, None);
    }

    /// Other output of a boot, before a kernel line on its own line too, changes nothing.
    #[test]
    fn other_lines_do_not_matter() {
        for (verdict, lines) in runs() {
            let mut noisy = vec!["[BOOT] ok".to_owned(), String::new()];
            for line in lines {
                noisy.push("[SVC ] ready service=20736 pid=4 gen=1".to_owned());
                noisy.push(format!("nsh> {line}"));
            }
            noisy.push(
                "[STOR] service report 9: SlateFS volume serving, boot epoch=3 resumed=0".into(),
            );
            assert_eq!(verdict(&text(&noisy)), Ok(()));
        }
    }

    /// Every line of the good transcripts is one the verdict needs.
    #[test]
    fn each_line_missing_gives_no_verdict_and_each_line_doubled_fails() {
        for (verdict, lines) in runs() {
            for at in 0..lines.len() {
                let mut without = lines.clone();
                let line = without.remove(at);
                assert_no_verdict(verdict(&text(&without)), &line);
                let mut twice = lines.clone();
                twice.insert(at, line.clone());
                assert_broken(verdict(&text(&twice)), "", &line);
            }
        }
    }

    /// Wherever it is cut off, a good run has no verdict, and never passes.
    #[test]
    fn a_transcript_cut_short_gives_no_verdict() {
        for (verdict, lines) in runs() {
            let whole = text(&lines);
            for at in 0..lines.len() {
                let cut = text(&lines[..at]);
                assert_no_verdict(verdict(&cut), &format!("cut before {:?}", lines[at]));
                let half = &lines[at][..lines[at].len() - 1];
                assert_no_verdict(verdict(&format!("{cut}{half}")), half);
            }
            assert_no_verdict(verdict(whole.trim_end()), "the last line has no end");
            assert_no_verdict(verdict(""), "nothing");
        }
    }

    #[test]
    fn a_line_that_cannot_be_read_gives_no_verdict() {
        let unread = |verdict: Result<(), GateFailure>, line: &str| {
            let Err(GateFailure::NoVerdict { missing }) = verdict else {
                panic!("{line}: {verdict:?}");
            };
            // It is named as such, and not only by what is then missing.
            let named = |why: &String| why.contains("read") && why.contains(line);
            assert!(missing.iter().any(named), "{line}: {missing:?}");
        };
        for (verdict, lines) in runs() {
            for (at, line) in lines.iter().enumerate() {
                let mut garbled = lines.clone();
                garbled[at] = match line.split_once('=') {
                    Some((key, value)) => format!("{key}=?{value}"),
                    None => format!("{line}?"),
                };
                unread(verdict(&text(&garbled)), &garbled[at]);
            }
            for extra in [
                "[GATE] something new=1",
                "[STOR] service report 261: unknown code, values 0x0 0x0",
                "[STOR] service report 9",
            ] {
                let mut lines = lines.clone();
                lines.insert(1, extra.to_owned());
                unread(verdict(&text(&lines)), extra);
            }
        }
    }

    /// The rules for every run, in each of the three.
    #[test]
    fn each_rule_for_every_run_fails_on_its_fault() {
        let faults: &[Fault] = &[
            // Exactly 1 MiB left passes the first rule; one byte less does not.
            (
                "high-water=",
                "5000000",
                "7340033",
                "leaves less than 1048576",
            ),
            (
                "high-water=",
                "5000000",
                "4949999",
                "the workload did not happen",
            ),
            (
                "heap-scan",
                "end=5000016",
                "end=5000017",
                "scan does not fit",
            ),
            (
                "heap-scan",
                "end=5000016",
                "end=4999999",
                "scan does not fit",
            ),
            ("heap-scan", "of=8388608", "of=4194304", "not a heap of"),
            (
                "exited",
                "aux=0x0",
                "aux=0xa110c00000010000",
                "could not serve an allocation of 65536",
            ),
            (
                "exited",
                "aux=0x0",
                "aux=0xdead000000000000",
                "did not stop cleanly",
            ),
            ("exited", "result=1", "result=2", "did not stop cleanly"),
            ("exited", "stack>=32632", "stack>=49153", "over 49152"),
            ("blocks pid", "failures=0", "failures=1", "block requests"),
            ("blocks pid", "flushes=7", "flushes=0", "never flushed"),
            ("[GATE] ends", "twice=0", "twice=1", "exactly once"),
            ("[GATE] ends", "unknown=0", "unknown=1", "exactly once"),
            (
                "[GATE] PASS",
                "PASS",
                "FAIL wrong status",
                "the guest reports a fault: [GATE] FAIL",
            ),
            (
                "[GATE] operations",
                "creates=",
                "creates=1",
                "not the operations",
            ),
            (
                "[GATE] operations",
                "links=",
                "links=1",
                "not the operations",
            ),
            (
                "[GATE] operations",
                "reads=",
                "reads=1",
                "not the operations",
            ),
        ];
        for (verdict, lines) in runs() {
            assert_each(verdict, &lines, faults);
            for (line, why) in [
                ("[STOR] service report 13: a commit's outcome was unknown; the volume was reopened", "trouble"),
                ("[STOR] service report 12: housekeeping suspended", "trouble"),
                ("[STOR] service report 7: free space below the reserve", "trouble"),
                ("[STOR] service report 10: selector copies were degraded", "trouble"),
                ("[STOR] service report 14: notices dropped", "trouble"),
                ("[STOR] service reports come too fast; dropping", "trouble"),
                ("[STOR] service reports dropped: 900", "trouble"),
                ("[STOR] storage service ended pid=4 stack>=11160/65536", "a fault"),
                ("[STOR] refusing data disk: not a store", "a fault"),
                ("[EXC ] vector=14 name=page-fault err=0x2", "a fault"),
                ("[FAIL] kernel page fault cr2=0x0", "a fault"),
                ("[DNS ] FAIL reason=x", "a fault"),
            ] {
                let mut faulty = lines.clone();
                faulty.insert(1, line.to_owned());
                assert_broken(verdict(&text(&faulty)), why, line);
                // Known to have failed even where the run ends there.
                assert_broken(verdict(&text(&faulty[..2])), why, line);
            }
        }
    }

    #[test]
    fn the_bounds_themselves_pass() {
        for (verdict, lines) in runs() {
            let stack = planted(&lines, "exited", "stack>=32632", "stack>=49152");
            assert_eq!(verdict(&stack), Ok(()));
            // The least mark allowed here and the one that leaves 1 MiB, with the scan at either
            // end of its 16 bytes.
            for (mark, scan) in [(4_950_000, 4_950_000), (7_340_032, 7_340_048)] {
                let text = planted(&lines, "high-water=", "5000000", &format!("{mark}"));
                let text = text.replace("end=5000016", &format!("end={scan}"));
                assert_eq!(verdict(&text), Ok(()));
            }
        }
    }

    #[test]
    fn a_scrub_that_fails_or_was_not_made_is_never_a_pass() {
        let serial = text(&feeder(Program::Labelled, CHURN_SESSIONS));
        let with = |scrub| {
            let boot = Boot {
                serial: &serial,
                scrub,
            };
            check_labelled(&boot, &rules()).map(drop)
        };
        assert_eq!(with(Some(Ok(SOUND))), Ok(()));
        assert_broken(with(Some(Err("leaked 7"))), "leaked 7", "scrub");
        assert_no_verdict(with(None), "no scrub");
    }

    /// Left on the disk of a whole boot they are the service's fault; one that was cut off had not
    /// come to its clean-up, or was between a commit's two writes of its selector.
    #[test]
    fn orphans_or_a_lost_selector_copy_left_by_a_whole_boot_fail() {
        for (lines, check) in [
            (feeder(Program::Labelled, CHURN_SESSIONS), true),
            (programs(), false),
        ] {
            let with = |lines: &[String], disk| {
                let serial = text(lines);
                let scrub = Some(Ok(disk));
                let boot = Boot {
                    serial: &serial,
                    scrub,
                };
                match check {
                    true => check_labelled(&boot, &rules()).map(drop),
                    false => check_programs(&boot, &program_rules()).map(drop),
                }
            };
            assert_eq!(with(&lines, SOUND), Ok(()));
            let (orphans, redundant) = (21, false);
            for (disk, why) in [
                (ScrubFigures { orphans, ..SOUND }, "21 temporaries"),
                (
                    ScrubFigures { redundant, ..SOUND },
                    "a selector copy is lost",
                ),
            ] {
                assert_broken(with(&lines, disk), why, why);
                assert_no_verdict(with(&lines[..lines.len() - 1], disk), why);
            }
        }
    }

    /// `in_use` wired to the peak passes the comparison of the two boots, and nothing else sees it.
    #[test]
    fn memory_in_use_is_well_under_the_peak_or_says_nothing() {
        let peak = |sessions, in_use: u64| {
            let lines = feeder(Program::Shipped, sessions);
            planted(&lines, "heap in-use", "4579360", &in_use.to_string())
        };
        let verdict = |in_use| {
            let (short, full) = (
                peak(BASELINE_SESSIONS, in_use),
                peak(CHURN_SESSIONS, in_use),
            );
            check_shipped(&boot(&short), &boot(&full), &rules()).map(drop)
        };
        assert_eq!(verdict(4_900_000 - IN_USE_MARGIN), Ok(()));
        for in_use in [4_900_000 - IN_USE_MARGIN + 1, 4_900_000, u64::MAX] {
            assert_broken(verdict(in_use), "under the peak", "in use");
        }
    }

    /// The record of a run that failed has the figures too, and that of one cut off has none.
    #[test]
    fn the_figures_are_known_without_a_pass() {
        let lines = feeder(Program::Labelled, CHURN_SESSIONS);
        let good = check_labelled(&boot(&text(&lines)), &rules()).unwrap().boot;
        let failed = planted(&lines, "[GATE] ends", "twice=0", "twice=1");
        assert!(labelled(&failed).is_err());
        assert_eq!(known_figures(&boot(&failed)), Some(good));
        assert_eq!(known_figures(&boot(&text(&lines[..9]))), None);
    }

    /// No bound, no pass; and the bound cannot be one that says nothing.
    #[test]
    fn the_least_high_water_mark_must_be_set() {
        let unset = FeederRules {
            high_water: None,
            ..rules()
        };
        let serial = text(&feeder(Program::Labelled, CHURN_SESSIONS));
        let failure = check_labelled(&boot(&serial), &unset).unwrap_err();
        assert!(
            failure.to_string().contains("this run measured 5000000"),
            "{failure}"
        );
        assert_no_verdict(Err(failure), "unset");
        let unset = ProgramRules {
            high_water: None,
            ..program_rules()
        };
        let failure = check_programs(&boot(&text(&programs())), &unset).map(drop);
        assert_no_verdict(failure, "unset");
        assert!(HighWaterFloor::from_measured(5_000_000, 100_000).is_ok());
        for (measured, tolerance) in [
            (0, 0),
            (5_000_000, 5_000_001),
            (5_000_000, 900_000),
            (7_340_033, 0),
        ] {
            assert!(HighWaterFloor::from_measured(measured, tolerance).is_err());
        }
    }

    #[test]
    fn each_rule_of_the_script_fails_on_its_fault() {
        let faults: &[Fault] = &[
            ("[GATE] run", "sessions=4096", "sessions=256", "not the run"),
            (
                "[GATE] run",
                "script=feeder",
                "script=programs",
                "not the run",
            ),
            (
                "[GATE] tables",
                "writers=1024",
                "writers=1023",
                "tables were not filled",
            ),
            (
                "[GATE] tables",
                "readers=1024",
                "readers=1023",
                "tables were not filled",
            ),
            (
                "[GATE] tables",
                "temporaries=1024",
                "temporaries=1008",
                "tables were not filled",
            ),
            (
                "[GATE] tables",
                "refused-writers=1",
                "refused-writers=0",
                "tables were not filled",
            ),
            (
                "[GATE] tables",
                "refused-readers=1",
                "refused-readers=0",
                "tables were not filled",
            ),
            (
                "[GATE] tables",
                "refused-temporaries=1",
                "refused-temporaries=0",
                "tables were not filled",
            ),
            ("at=start", "names=18048", "names=18047", "18048 names"),
            ("listing at=m1", "names=18050", "names=18049", "18050 names"),
            ("at=after-m2", "names=18050", "names=18051", "18050 names"),
            ("at=after-churn", "names=18051", "names=0", "18051 names"),
            ("at=last", "names=18052", "names=18053", "18052 names"),
            (
                "at=m1 before=request number=1",
                "writers=1024",
                "writers=1023",
                "1024 writers",
            ),
            (
                "at=m2 before=request number=7",
                "readers=1024",
                "readers=1023",
                "1024 readers",
            ),
            (
                "at=m2 before=request number=7",
                "writers=65",
                "writers=64",
                "65 writers",
            ),
            (
                "at=m2 before=request number=7",
                "waiting=959",
                "waiting=926",
                "fewer than 927 records",
            ),
            // One retirement step.
            (
                "at=m2 before=request number=2",
                "waiting=959",
                "waiting=895",
                "fewer than 992 places",
            ),
            (
                "progress sessions=2048",
                "acknowledged=3136",
                "acknowledged=3135",
                "not every end",
            ),
            (
                "progress sessions=2048",
                "ended=3136",
                "ended=3137",
                "not every end",
            ),
            (
                "[GATE] operations",
                "renames=1024",
                "renames=1023",
                "not the operations",
            ),
            (
                "[GATE] operations",
                "truncates=1024",
                "truncates=1023",
                "not the operations",
            ),
            (
                "[GATE] ends",
                "acknowledged=6143",
                "acknowledged=6142",
                "exactly once",
            ),
            (
                "[GATE] ends",
                "acknowledged=6143",
                "acknowledged=6144",
                "exactly once",
            ),
            ("[GATE] ends", "handed=6143", "handed=6142", "exactly once"),
            (
                "page cache held",
                "4194304",
                "4190208",
                "the page cache held 4190208",
            ),
        ];
        for (verdict, lines) in runs().into_iter().take(2) {
            assert_each(verdict, &lines, faults);
            let floor = "at=m2 before=request number=7";
            assert_eq!(planted_moment(verdict, &lines, floor, 927), Ok(()));
        }
        // The other build, and what only it can print.
        let shipped_lines = feeder(Program::Shipped, CHURN_SESSIONS);
        assert_each(
            shipped,
            &shipped_lines,
            &[
                (
                    "[GATE] run",
                    "program=shipped",
                    "program=labelled",
                    "not the run",
                ),
                (
                    "at=m1 before=request number=2",
                    "cache=unread",
                    "cache=4194304",
                    "as this build must",
                ),
                (
                    "at=m2 before=request number=2",
                    "table-writers=unread",
                    "table-writers=1024",
                    "own tables",
                ),
            ],
        );
        for only_labelled in feeder(Program::Labelled, CHURN_SESSIONS) {
            if [
                "] call ",
                "] groups ",
                "] reading ",
                "] planted ",
                "before=group",
            ]
            .iter()
            .any(|word| only_labelled.contains(word))
            {
                let mut lines = shipped_lines.clone();
                lines.insert(3, only_labelled.clone());
                assert_broken(shipped(&text(&lines)), "", &only_labelled);
            }
        }
    }

    /// Lines of a kind the run has, about something that is not in its script.
    #[test]
    fn a_line_the_script_does_not_have_fails() {
        let lines = feeder(Program::Labelled, CHURN_SESSIONS);
        for (like, from, to, why) in [
            (
                "reading sessions=256",
                "=256",
                "=512",
                "a reading nobody asked for",
            ),
            (
                "progress sessions=1024",
                "=1024",
                "=512",
                "progress of another run",
            ),
            (
                "progress sessions=4096",
                "=4096",
                "=5120",
                "progress of another run",
            ),
            (
                "at=m1 before=request number=7",
                "request number=7",
                "group number=1",
                "a group that is not",
            ),
        ] {
            let at = lines.iter().position(|line| line.contains(like)).unwrap();
            let mut more = lines.clone();
            more.insert(at + 1, lines[at].replacen(from, to, 1));
            assert_broken(labelled(&text(&more)), why, like);
        }
    }

    /// The feeder's last act is the listing that fills the cache, and nothing overtakes the script.
    #[test]
    fn a_line_out_of_its_place_fails() {
        for (verdict, lines) in runs() {
            let (stop, ends) = ("heap allocations=", "[GATE] ends");
            let at = |what: &str| lines.iter().position(|line| line.contains(what)).unwrap();
            for (from, to) in [
                (at(stop) - 1, 1),
                (at(ends), 1),
                (0, 1),
                (at(stop) - 1, at(stop) + 1),
            ] {
                let mut moved = lines.clone();
                let line = moved.remove(from);
                moved.insert(to, line.clone());
                assert_broken(verdict(&text(&moved)), "", &format!("{line} at {to}"));
            }
            let mut early = lines.clone();
            let pass = early.pop().unwrap();
            early.insert(at(ends), pass);
            assert_broken(verdict(&text(&early)), "not the gate's last line", "PASS");
        }
    }

    #[test]
    fn each_rule_of_the_labelled_run_fails_on_its_fault() {
        let lines = feeder(Program::Labelled, CHURN_SESSIONS);
        assert_each(
            labelled,
            &lines,
            &[
                (
                    "[GATE] run",
                    "program=labelled",
                    "program=shipped",
                    "not the run",
                ),
                (
                    "at=m1 before=request number=1",
                    "cache=4194304",
                    "cache=4190208",
                    "as this build must",
                ),
                (
                    "at=m1 before=request number=1",
                    "cache=4194304",
                    "cache=unread",
                    "as this build must",
                ),
                (
                    "before=group number=3",
                    "cache=4194304",
                    "cache=0",
                    "as this build must",
                ),
                (
                    "before=group number=3",
                    "waiting=959",
                    "waiting=895",
                    "fewer than 927",
                ),
                // The service's own tables say something else than the feeder's count.
                (
                    "before=group number=3",
                    "table-writers=1024",
                    "table-writers=960",
                    "own tables",
                ),
                (
                    "at=m2 before=request number=1",
                    "table-readers=1024",
                    "table-readers=1023",
                    "own tables",
                ),
                (
                    "at=m2 before=request number=1",
                    "retiring=959",
                    "retiring=958",
                    "own tables",
                ),
                (
                    "at=m2 before=request number=1",
                    "queued=0",
                    "queued=1",
                    "own tables",
                ),
                (
                    "at=m1 before=request number=1",
                    "queued=0",
                    "queued=unread",
                    "own tables",
                ),
                (
                    "[GATE] groups",
                    "reached=yes",
                    "reached=no",
                    "did not reach the budgets",
                ),
                (
                    "[GATE] groups",
                    "working=163271",
                    "working=196609",
                    "over 196608",
                ),
                (
                    "[GATE] groups",
                    "run=3",
                    "run=2",
                    "group 3, and there are 2",
                ),
                ("[GATE] groups", "run=3", "run=0", "not 1 to 64 groups"),
                (
                    "[GATE] groups",
                    "run=3",
                    "run=18446744073709551615",
                    "not 1 to 64 groups",
                ),
                (
                    "call at=m1 number=4",
                    "working=110108",
                    "working=196609",
                    "over 196608",
                ),
                // One byte, wherever it is.
                (
                    "reading sessions=2048",
                    "working=248904",
                    "working=248905",
                    "leak: ",
                ),
                (
                    "reading sessions=256",
                    "working=248904",
                    "working=248903",
                    "leak: ",
                ),
                ("reading sessions=4096", "pages=0", "pages=1", "leak: "),
                ("reading sessions=3072", "payload=0", "payload=1", "leak: "),
                // The state of a reading.
                (
                    "reading sessions=1024",
                    "writers=0",
                    "writers=1",
                    "not at rest",
                ),
                (
                    "reading sessions=1024",
                    "readers=960",
                    "readers=959",
                    "not at rest",
                ),
                (
                    "reading sessions=1024",
                    "queued=0",
                    "queued=1",
                    "not at rest",
                ),
                (
                    "reading sessions=1024",
                    "unacknowledged=0",
                    "unacknowledged=1",
                    "not at rest",
                ),
                (
                    "reading sessions=1024",
                    "housekeeping=no",
                    "housekeeping=yes",
                    "not at rest",
                ),
                (
                    "reading sessions=1024",
                    "quiet=yes",
                    "quiet=no",
                    "not at rest",
                ),
                ("planted", "quiet=yes", "quiet=no", "not at rest"),
                // The cache and its index: 4,194,304 and up to 163,840 more.
                (
                    "reading sessions=1024",
                    "requested=4559080",
                    "requested=4443207",
                    "leaves out",
                ),
                (
                    "reading sessions=1024",
                    "requested=4559080",
                    "requested=4607049",
                    "leaves out",
                ),
                (
                    "reading sessions=1024",
                    "requested=4559080",
                    "requested=0",
                    "leaves out",
                ),
                // The planted leak was not seen, or something else moved with it.
                (
                    "planted",
                    "working=248905",
                    "working=248904",
                    "planted leak",
                ),
                (
                    "planted",
                    "working=248905",
                    "working=248906",
                    "planted leak",
                ),
            ],
        );
        for within in ["requested=4443208", "requested=4607048"] {
            let bound = planted(&lines, "reading sessions=1024", "requested=4559080", within);
            assert_eq!(labelled(&bound), Ok(()), "{within}");
        }
    }

    #[test]
    fn each_rule_of_the_real_programs_fails_on_its_fault() {
        let lines = programs();
        assert_each(
            real_programs,
            &lines,
            &[
                ("[GATE] run", "sessions=72", "sessions=60", "not this run"),
                (
                    "[GATE] run",
                    "script=programs",
                    "script=feeder",
                    "not this run",
                ),
                (
                    "[GATE] run",
                    "program=shipped",
                    "program=labelled",
                    "not this run",
                ),
                (
                    "[GATE] programs",
                    "sessions=72",
                    "sessions=59",
                    "fewer than 60",
                ),
                (
                    "[GATE] programs",
                    "finished=72",
                    "finished=71",
                    "one failed",
                ),
                (
                    "[GATE] ends",
                    "acknowledged=72",
                    "acknowledged=71",
                    "exactly once",
                ),
                ("[GATE] ends", "handed=72", "handed=73", "exactly once"),
                ("page cache held", "4194304", "4194305", "over its budget"),
            ],
        );
        let mut wrong = lines.clone();
        wrong[2] = listing(ListedAt::Program, PROGRAM_NAMES - 1);
        assert_broken(real_programs(&text(&wrong)), "18048 names", "names");
        wrong[2] = listing(ListedAt::Last, PROGRAM_NAMES);
        assert_broken(real_programs(&text(&wrong)), "18048 names", "by the feeder");
        for line in feeder(Program::Labelled, CHURN_SESSIONS) {
            if line.starts_with(GATE_TAG) && line != GATE_PASSED {
                let mut lines = lines.clone();
                lines.insert(1, line.clone());
                assert_broken(real_programs(&text(&lines)), "", &line);
            }
        }
        let none = ProgramRules {
            listings: 0,
            ..program_rules()
        };
        let verdict = check_programs(&boot(&text(&lines)), &none).map(drop);
        assert_broken(verdict, "no listing is asked for", "listings");
    }

    /// 32,768 bytes pass and 32,769 fail, either way; so does one smallest block a session.
    #[test]
    fn the_shipped_leak_rule_has_its_allowance_and_no_more() {
        for (moved, passes) in [
            (0, true),
            (8_224, true),
            (30_720, true),
            (32_768, true),
            (32_769, false),
            (3_840 * 32, false),
        ] {
            assert_eq!(
                shipped_leak_rule(4_579_360, 4_579_360 + moved).is_ok(),
                passes,
                "{moved}"
            );
            assert_eq!(
                shipped_leak_rule(4_579_360, 4_579_360 - moved).is_ok(),
                passes,
                "-{moved}"
            );
            let full = format!("in-use={}", 4_579_360 + moved);
            let lines = feeder(Program::Shipped, CHURN_SESSIONS);
            let verdict = shipped(&planted(&lines, "heap in-use", "in-use=4579360", &full));
            match passes {
                true => assert_eq!(verdict, Ok(()), "{moved}"),
                false => assert_broken(verdict, "leak: ", &moved.to_string()),
            }
        }
        assert_eq!(3_840 * 32, 122_880);
    }

    #[test]
    fn the_exact_rule_has_no_allowance() {
        assert_eq!(exact_leak_rule(&[(256, EXACT), (1024, EXACT)]), Ok(EXACT));
        assert!(exact_leak_rule(&[(256, EXACT), (1024, EXACT), (2048, EXACT + 1)]).is_err());
        // A block every fourth session, which the shipped rule cannot see.
        assert!(exact_leak_rule(&[(256, EXACT), (4096, EXACT + 30_720)]).is_err());
        assert!(exact_leak_rule(&[]).is_err());
    }

    /// The shipped verdict is about both boots, and says which one failed.
    #[test]
    fn the_short_churn_is_judged_too() {
        let short = feeder(Program::Shipped, BASELINE_SESSIONS);
        let full = text(&feeder(Program::Shipped, CHURN_SESSIONS));
        let faulty = planted(&short, "exited", "stack>=32632", "stack>=49153");
        let verdict = check_shipped(&boot(&faulty), &boot(&full), &rules()).map(drop);
        assert_broken(verdict, "short churn: the service used 49153", "stack");
        let verdict = check_shipped(&boot(""), &boot(&full), &rules()).map(drop);
        assert_no_verdict(verdict, "no short churn");
        // Taken for each other, neither is the run it should be.
        let verdict = check_shipped(&boot(&full), &boot(&text(&short)), &rules()).map(drop);
        assert_broken(verdict, "full churn: not the run", "swapped");
    }

    #[test]
    fn the_two_failures_read_differently() {
        let none = labelled("").unwrap_err().to_string();
        assert!(
            none.starts_with("no verdict, the transcript is incomplete: "),
            "{none}"
        );
        let lines = feeder(Program::Labelled, CHURN_SESSIONS);
        let mut lines = lines.clone();
        lines.retain(|line| !line.contains("heap peak"));
        let failed = planted(&lines, "exited", "result=1", "result=2");
        let failed = labelled(&failed).unwrap_err().to_string();
        assert!(
            failed.starts_with("rule failed: the service did not stop cleanly"),
            "{failed}"
        );
        assert!(
            failed.ends_with("(and missing: HeapPeak report)"),
            "{failed}"
        );
    }

    /// The lines the shipped kernel prints, as its source has them.
    #[test]
    fn the_kernels_texts_are_the_ones_read_here() {
        let reports = include_str!("../../kernel/src/capability/object_report.rs");
        for text in [
            "\"[STOR] service report {number}: {text}\\n\"",
            "\"heap allocations={first}\"",
            "\"heap in-use={first}\"",
            "\"heap peak={first}\"",
            "\"heap high-water={first}\"",
            "\"page cache held={first}\"",
            "[STOR] service reports come too fast",
            "\"[STOR] service reports dropped: {dropped}\\n\"",
        ] {
            assert!(reports.contains(text), "{text}");
        }
        let endings = include_str!("../../kernel/src/service/storage_refusal.rs");
        for text in [
            "\"[STOR] storage service blocks pid={pid} {blocks}\\n\"",
            "\"[STOR] storage service exited result={} aux={:#x} heap={:#x}+{:#x} {}\\n\"",
            "\"[STOR] storage service ended pid={pid} {stack}\\n\"",
            "\"[STOR] refusing data disk: {reason}\\n\"",
        ] {
            assert!(endings.contains(text), "{text}");
        }
        let blocks = include_str!("../../kernel/src/service/block_bridge.rs");
        assert!(blocks.contains("\"reads={} writes={} flushes={} bytes={} failures={}\""));
        let program = include_str!("../../store/src/bin/userspace.rs");
        assert!(program.contains("const AUX_HEAP_EXHAUSTED: u64 = 0xA110_C000_0000_0000;"));
    }
}
