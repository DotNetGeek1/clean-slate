//! #219 stage B: the audit service's drain of the kernel capability audit log.
//!
//! The service reads with `CAP_AUDIT_READ` (12) from the first sequence it has not been handed.
//! The kernel records each read as an allowed use before answering it, so a read always returns
//! at least that record, and the log is caught up once a read returns fewer records than asked
//! for. Gaps come back as `lost` records. The drain also checks that the sequences it is handed
//! are contiguous, so a gap the kernel did not report is a `FAIL` line rather than silence.
//!
//! Lines, each at most one console message, and ending in `~` where one had to be cut:
//! - `[ADT ] lost first=S missing=N[ who=H]` for each lost run, `H` being its holder when the
//!   kernel could say, and `[ADT ] lost first=S prog=NAME` after it for that holder's program;
//! - `[ADT ] #S WHO OUTCOME [KIND] CLASS` for each denied or refused record, where `WHO` is the
//!   actor `A`, `A>H` when it acted on another holder `H`, `A>kernel` when that holder is the
//!   kernel, `kernel>H` when the kernel acted on `H`, or `kernel` alone; `KIND` is named only
//!   when it is not an authorization; and the outcome, kind and class are fixed short names
//!   (`noright`, `mismatch`, `deleg`, `process`, ...; see docs/ARCHITECTURE.md), so a record
//!   fits one message while its numbers stay within [`RECORD_LINE_MAX_NUMBER`];
//! - `[ADT ] #S WHO VERB CLASS ...` for each privacy-ledger access record (#407,
//!   [`AccessRecord`]), whose verb and fields depend on the class: for `net` (#408) `allow
//!   DEST app=APP` for a first connection, `accept PEER:PORT/tcp-listen app=APP` for a first
//!   accepted one, `close DEST n=N in=I out=O` for closed connections, and `lookup NAME a=A
//!   n=N` for name lookups, the name joined from the `Name` records after it;
//!   For `file` (#409, class `PersistentObject`) `MODE file OBJECT app=APP` for the first
//!   access per (app, object, mode), where `MODE` is `read`, `write`, `create`, `delete` or
//!   `rename`, and `OUTCOME file OBJECT app=APP` for an access a directory capability
//!   refused (an object outside the directory); and (#561) `install PROGRAM allow=GRANTS
//!   sha=HASH8` or `remove ...` for an app installed or removed in the apps folder, followed
//!   by `appname @OFFSET NAME` for each part of its name; and (#623) `uncounted-files n=N
//!   app=?` for `N` repeat file accesses the storage service lost before counting them
//!   ([`UNCOUNTED_FILES`]), charged to the service and naming no app;
//! - after a record line, `[ADT ] #S n=COUNT[ folded][ prog=NAME]` for a summarised record or
//!   a spawned program's (#504, #478), and `[ADT ] #S package=NAME` for a refused start of an
//!   installed app (#594). A program goes by its program-table name; an installed one by the
//!   name the privacy ledger learned from its install record (#561, #594: the sink's
//!   [`AuditSink::installed_names`]), on a line of its own (`[ADT ] #S prog=NAME`; a lost run's
//!   program always, `[ADT ] lost first=S prog=NAME`, as its line has no room for it); else by
//!   its number;
//! - `[ADT ] drained through=S records=R lost=L`, which the service prints after its first
//!   drain and after any drain that printed one of the above.
//!
//! Everything one drain reads is handed to an [`AuditSink`] (stage D: the persisted log) at once,
//! before any of its lines are printed, so a printed record is already kept, and the sink's own
//! storage requests, which are audited too, come once per drain rather than once per read. A restarted service
//! [resumes](AuditDrain::resume) from the cursor it persisted, without printing again the
//! records an earlier instance of the boot printed.

use core::fmt::{self, Write};
use core::mem::offset_of;

use clean_slate_capability::access::{
    net_name_chunk_bytes, NetCloseBytes, NetLookup, NET_NAME_CHUNK_BYTES,
};
use clean_slate_capability::{
    AccessRecord, AuditEvent, AuditKind, AuditOutcome, CapabilityError, HolderId, NetAccessPhase,
    NetDestination, PolicyRefusal, ResourceClass, Rights, AUDIT_EVENT_SIZE_BYTES,
    AUDIT_FLAG_FOLDED, AUDIT_FLAG_HANDLE_RANGE, AUDIT_FLAG_REPEATS,
};
use clean_slate_native_abi::apps::{app_audit_name_chunk, AppAudit, APP_AUDIT_PHASE_NAME};
use clean_slate_native_abi::object::{
    FileAccess, FILE_ACCESS_PHASE_NAME, FILE_ACCESS_PHASE_REPEATS_LOST,
};
use clean_slate_native_abi::spawn::app_program;
use clean_slate_service_fixtures::native_programs::program_by_id;

use crate::ledger::InstalledNames;

/// The kernel returns at most this many records per read.
pub const AUDIT_READ_BATCH: usize = 8;
/// Reads one drain makes at most; a log still not caught up is finished by the next drain.
pub const AUDIT_DRAIN_MAX_READS: usize = 16;
/// Records one drain hands its sink at most.
pub const AUDIT_DRAIN_MAX_RECORDS: usize = AUDIT_READ_BATCH * AUDIT_DRAIN_MAX_READS;
/// The console refuses longer messages; a longer line is cut to this length, its last byte `~`.
pub const AUDIT_LINE_MAX_BYTES: usize = 64;

pub type AuditReadBuffer = [[u8; AUDIT_EVENT_SIZE_BYTES]; AUDIT_READ_BATCH];

pub trait AuditLogSource {
    /// Reads the records from `since` into `out`. Returns how many, or the kernel's status.
    fn read(&mut self, since: u64, out: &mut AuditReadBuffer) -> Result<usize, u64>;
}

/// Where the drain keeps what it reads.
pub trait AuditSink {
    /// Keeps `batch`, one drain's records (at most [`AUDIT_DRAIN_MAX_RECORDS`]) in the order
    /// the kernel handed them, after which the drain's cursor is `next_since`.
    fn persist(
        &mut self,
        batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
        next_since: u64,
    ) -> Result<(), clean_slate_runtime::Error>;

    /// The installed programs' names the privacy ledger has learned from the install records
    /// it kept (#561), through the batch [`Self::persist`] last kept; `None` when the sink keeps
    /// no ledger. The drain prints an installed program by the name here (#594), else by its
    /// number.
    fn installed_names(&self) -> Option<&InstalledNames> {
        None
    }
}

/// Keeps nothing.
pub struct NoSink;

impl AuditSink for NoSink {
    fn persist(
        &mut self,
        _: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
        _: u64,
    ) -> Result<(), clean_slate_runtime::Error> {
        Ok(())
    }
}

/// Why a drain stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainError {
    /// The kernel refused a read, with this status.
    Read(u64),
    /// The sink could not keep a batch; nothing of it was printed.
    Persist(clean_slate_runtime::Error),
}

/// #649: consecutive busy drains after which, and every this many after, the audit service
/// says the store's queue is still busy.
pub const AUDIT_BUSY_DRAINS_REPORTED: u32 = 8;

/// #649: what the audit service does about a batch its sink could not keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistFailure {
    /// The kernel's storage queue had no room for the request
    /// (`EAGAIN` at submit, `Error::WouldBlock`, #665): nothing of the batch is kept and the
    /// drain's cursor has not moved, so the next drain reads the same records again.
    Retry,
    /// [`Self::Retry`], and say so: the store has been busy for this many drains in a row.
    RetryAndReport(u32),
    /// The store refused the batch: the service cannot keep its records.
    Abort,
}

/// #649: the drains in a row whose batch the store's queue had no room for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BusyDrains(u32);

impl BusyDrains {
    /// A drain failed with `error`.
    pub fn failed(&mut self, error: clean_slate_runtime::Error) -> PersistFailure {
        if error != clean_slate_runtime::Error::WouldBlock {
            return PersistFailure::Abort;
        }
        self.0 = self.0.saturating_add(1);
        if self.0 % AUDIT_BUSY_DRAINS_REPORTED == 0 {
            PersistFailure::RetryAndReport(self.0)
        } else {
            PersistFailure::Retry
        }
    }

    /// A drain kept its batch.
    pub fn kept(&mut self) {
        self.0 = 0;
    }
}

/// #649: how many times the stop's drain is tried while the store's queue is busy, and the wait
/// before each try after the first. Shutdown is when the queue is busiest, so the last batch
/// gets half a second of room; the whole wait stays within a quarter of the stop's grace
/// period, leaving the rest for the drain itself and the ledger's flush.
pub const AUDIT_STOP_BUSY_TRIES: u32 = 11;
pub const AUDIT_STOP_BUSY_WAIT_NS: u64 = 50_000_000;
const _: () = assert!(
    (AUDIT_STOP_BUSY_TRIES as u64 - 1) * AUDIT_STOP_BUSY_WAIT_NS
        <= clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS / 4
);

/// The fields of one [`AuditEvent`] the reader uses. Decoded byte by byte, so an enum byte the
/// reader does not know stays a number instead of becoming an invalid value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub actor: u64,
    pub subject: u64,
    pub resource_id: u64,
    /// The capability handle the use named (#504: the first of a summarised run's range).
    pub handle: u64,
    pub class: u8,
    pub kind: u8,
    pub outcome: AuditOutcome,
    /// [`AUDIT_FLAG_REPEATS`], [`AUDIT_FLAG_FOLDED`] (#504).
    pub flags: u8,
    /// The spawned program the charged holder is (#478), 0 for none.
    pub program: u16,
    pub count: u32,
}

/// The access record `bytes` holds (#407), if it is one of a known class.
pub fn decode_access(bytes: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Option<AccessRecord> {
    let record = AuditRecord::decode(bytes);
    if !record.is_access() {
        return None;
    }
    let word = |offset: usize| {
        let mut le = [0u8; 8];
        le.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(le)
    };
    let requested = offset_of!(AuditEvent, requested);
    let mut rights = [0u8; 4];
    rights.copy_from_slice(&bytes[requested..requested + 4]);
    let count = offset_of!(AuditEvent, count);
    let mut count_le = [0u8; 4];
    count_le.copy_from_slice(&bytes[count..count + 4]);
    Some(AccessRecord {
        sequence: record.sequence,
        timestamp_ns: word(offset_of!(AuditEvent, timestamp_ns)),
        actor: HolderId(record.actor),
        app: word(offset_of!(AuditEvent, handle)),
        class: ResourceClass::from_u8(record.class)?,
        resource_id: record.resource_id,
        detail: record.subject,
        requested: Rights::from_bits(u32::from_le_bytes(rights))?,
        phase: bytes[offset_of!(AuditEvent, depth)],
        count: u32::from_le_bytes(count_le),
    })
}

/// A file access a directory capability refused (#409): an access record of class
/// `PersistentObject` the kernel wrote with a denied outcome, for an object outside the
/// directory. The record's outcome is in `AuditRecord`; this is the rest of it.
pub fn decode_file_refusal(bytes: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Option<AccessRecord> {
    let record = AuditRecord::decode(bytes);
    let refused_file = record.kind == AuditKind::Access as u8
        && record.class == ResourceClass::PersistentObject as u8
        && record.outcome.tag == AuditOutcome::TAG_DENIED;
    if !refused_file {
        return None;
    }
    let mut allowed = *bytes;
    let outcome = offset_of!(AuditEvent, outcome);
    allowed[outcome] = AuditOutcome::TAG_ALLOWED;
    allowed[outcome + 1] = 0;
    decode_access(&allowed)
}

impl AuditRecord {
    pub fn decode(bytes: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Self {
        let word = |offset: usize| {
            let mut le = [0u8; 8];
            le.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(le)
        };
        let outcome = offset_of!(AuditEvent, outcome);
        let program = offset_of!(AuditEvent, program);
        let count = offset_of!(AuditEvent, count);
        let mut count_le = [0u8; 4];
        count_le.copy_from_slice(&bytes[count..count + 4]);
        Self {
            sequence: word(offset_of!(AuditEvent, sequence)),
            actor: word(offset_of!(AuditEvent, actor)),
            subject: word(offset_of!(AuditEvent, subject)),
            resource_id: word(offset_of!(AuditEvent, resource_id)),
            handle: word(offset_of!(AuditEvent, handle)),
            class: bytes[offset_of!(AuditEvent, class)],
            kind: bytes[offset_of!(AuditEvent, kind)],
            outcome: AuditOutcome {
                tag: bytes[outcome + offset_of!(AuditOutcome, tag)],
                error_code: bytes[outcome + offset_of!(AuditOutcome, error_code)],
            },
            flags: bytes[offset_of!(AuditEvent, flags)],
            program: u16::from_le_bytes([bytes[program], bytes[program + 1]]),
            count: u32::from_le_bytes(count_le),
        }
    }

    /// Whether the ring summarised more than one refusal into this record (#504).
    pub fn is_summary(&self) -> bool {
        self.flags & (AUDIT_FLAG_REPEATS | AUDIT_FLAG_FOLDED) != 0
    }

    /// How many refusals a denied or refused record stands for: its count when the ring
    /// summarised it, else one.
    pub fn refusals(&self) -> u64 {
        if self.is_summary() {
            u64::from(self.count.max(1))
        } else {
            1
        }
    }

    fn is_lost(&self) -> bool {
        self.kind == AuditKind::Lost as u8
    }

    fn is_access(&self) -> bool {
        self.kind == AuditKind::Access as u8 && self.outcome == AuditOutcome::allowed()
    }

    /// The first sequence after this record, or after the run it reports lost.
    fn after(&self) -> u64 {
        if self.is_lost() {
            self.sequence.saturating_add(self.resource_id)
        } else {
            self.sequence.saturating_add(1)
        }
    }
}

/// What one drain was handed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainSummary {
    /// The highest sequence handed over so far, by this drain or an earlier one.
    pub through: u64,
    /// Stored records handed over (lost runs are not records).
    pub records: u64,
    /// Denied and refused records printed (an earlier instance's are not printed again).
    pub denied: u64,
    pub refused: u64,
    /// Sequences the kernel reported lost.
    pub lost: u64,
    /// Sequence jumps the kernel did not report as lost.
    pub unreported_gaps: u64,
    /// Access records printed (#407).
    pub accesses: u64,
    /// Refusals the printed summarised records stand for (#504).
    pub summarised: u64,
}

impl DrainSummary {
    /// Whether the drain printed a line for a record, a lost run or a gap.
    pub fn printed_anything(&self) -> bool {
        self.denied > 0
            || self.refused > 0
            || self.lost > 0
            || self.unreported_gaps > 0
            || self.accesses > 0
    }
}

pub struct AuditDrain {
    /// The records the last read handed over, and the cursor after them.
    batch: [[u8; AUDIT_EVENT_SIZE_BYTES]; AUDIT_DRAIN_MAX_RECORDS],
    batch_len: usize,
    batch_cursor: u64,
    /// #649: the sink could not keep [`Self::batch`]; the next drain persists it before it
    /// reads the log again, so at most one batch is ever read and not kept.
    held: bool,
    next_since: u64,
    /// Records and lost runs at or below this sequence were printed by an earlier instance.
    printed_through: u64,
    /// A network lookup whose name is still being joined from its `Name` records.
    lookup: Option<PendingLookup>,
}

/// A `Lookup` record and the part of its name read so far.
#[derive(Clone, Copy)]
struct PendingLookup {
    record: AccessRecord,
    name: [u8; 255],
    len: usize,
}

impl PendingLookup {
    fn name_len(&self) -> usize {
        usize::from(NetLookup::decode(self.record.detail).name_len)
    }

    fn complete(&self) -> bool {
        self.len >= self.name_len()
    }
}

impl Default for AuditDrain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditDrain {
    /// Starts at sequence 1, so whatever the log lost before the first read is reported too.
    pub const fn new() -> Self {
        Self::resume(1, 0)
    }

    /// Starts at `next_since`, printing nothing about sequences at or below `printed_through`.
    pub const fn resume(next_since: u64, printed_through: u64) -> Self {
        Self {
            batch: [[0; AUDIT_EVENT_SIZE_BYTES]; AUDIT_DRAIN_MAX_RECORDS],
            batch_len: 0,
            batch_cursor: 0,
            held: false,
            next_since: if next_since == 0 { 1 } else { next_since },
            printed_through,
            lookup: None,
        }
    }

    /// The first sequence not yet handed over.
    pub const fn next_since(&self) -> u64 {
        self.next_since
    }

    /// Reads until the log is caught up or [`AUDIT_DRAIN_MAX_READS`] reads have been made, hands
    /// everything read to `sink`, then emits a line for every denied or refused record, lost run
    /// and unreported gap among it.
    pub fn drain(
        &mut self,
        source: &mut impl AuditLogSource,
        sink: &mut impl AuditSink,
        emit: &mut impl FnMut(&str),
    ) -> Result<DrainSummary, DrainError> {
        let mut summary = DrainSummary::default();
        // #649: a batch the sink could not keep is persisted first, and nothing more is read.
        if !self.held {
            let mut len = 0;
            let mut cursor = self.next_since;
            for _ in 0..AUDIT_DRAIN_MAX_READS {
                let mut buffer = [[0u8; AUDIT_EVENT_SIZE_BYTES]; AUDIT_READ_BATCH];
                let count = source
                    .read(cursor, &mut buffer)
                    .map_err(DrainError::Read)?
                    .min(AUDIT_READ_BATCH);
                for raw in &buffer[..count] {
                    cursor = cursor.max(AuditRecord::decode(raw).after());
                }
                self.batch[len..len + count].copy_from_slice(&buffer[..count]);
                len += count;
                if count < AUDIT_READ_BATCH {
                    break;
                }
            }
            self.batch_len = len;
            self.batch_cursor = cursor;
        }
        let len = self.batch_len;
        if len > 0 {
            if let Err(error) = sink.persist(&self.batch[..len], self.batch_cursor) {
                self.held = true;
                return Err(DrainError::Persist(error));
            }
        }
        self.held = false;
        // The sink kept the batch first, so a name an install record in it gave is known here.
        let names = sink.installed_names();
        for index in 0..len {
            let raw = self.batch[index];
            self.take(
                AuditRecord::decode(&raw),
                decode_access(&raw).or_else(|| decode_file_refusal(&raw)),
                names,
                &mut summary,
                emit,
            );
        }
        self.flush_lookup(&mut summary, emit);
        summary.through = self.next_since - 1;
        Ok(summary)
    }

    /// #649: the stop's last [`Self::drain`], tried again while the store's queue is busy (the
    /// sink fails `WouldBlock`), `wait` between tries, at most [`AUDIT_STOP_BUSY_TRIES`] times.
    pub fn drain_at_stop(
        &mut self,
        source: &mut impl AuditLogSource,
        sink: &mut impl AuditSink,
        emit: &mut impl FnMut(&str),
        wait: &mut impl FnMut(),
    ) -> Result<DrainSummary, DrainError> {
        let mut tries = 1;
        loop {
            match self.drain(source, sink, emit) {
                Err(DrainError::Persist(clean_slate_runtime::Error::WouldBlock))
                    if tries < AUDIT_STOP_BUSY_TRIES =>
                {
                    wait();
                    tries += 1;
                }
                drained => return drained,
            }
        }
    }

    fn take(
        &mut self,
        record: AuditRecord,
        access: Option<AccessRecord>,
        names: Option<&InstalledNames>,
        summary: &mut DrainSummary,
        emit: &mut impl FnMut(&str),
    ) {
        if record.sequence != self.next_since {
            summary.unreported_gaps += 1;
            emit_line(
                emit,
                format_args!(
                    "[ADT ] FAIL unreported gap expected={} got={}",
                    self.next_since, record.sequence
                ),
            );
        }
        let after = record.after();
        let printed = after.saturating_sub(1) <= self.printed_through;
        if record.is_lost() {
            summary.lost = summary.lost.saturating_add(record.resource_id);
            if !printed {
                emit_line(emit, format_args!("{}", LostLine(&record)));
                if record.subject != HolderId::KERNEL.0 && record.program != 0 {
                    emit_line(
                        emit,
                        format_args!(
                            "[ADT ] lost first={} prog={}",
                            record.sequence,
                            ProgramName(record.program, names)
                        ),
                    );
                }
            }
        } else {
            summary.records = summary.records.saturating_add(1);
            match record.outcome.tag {
                AuditOutcome::TAG_ALLOWED => {
                    if let Some(access) = access.filter(|_| !printed) {
                        self.take_access(access, summary, emit);
                    }
                }
                _ if printed => {}
                AuditOutcome::TAG_DENIED => {
                    summary.denied += 1;
                    match access {
                        Some(file) => {
                            emit_line(emit, format_args!("{}", FileRefusalLine(&record, &file)))
                        }
                        None => emit_line(emit, format_args!("{}", RecordLine(&record))),
                    }
                    take_summary(&record, names, summary, emit);
                }
                _ => {
                    summary.refused += 1;
                    emit_line(emit, format_args!("{}", RecordLine(&record)));
                    take_summary(&record, names, summary, emit);
                    if let Some(program) = refused_package(&record) {
                        emit_line(
                            emit,
                            format_args!(
                                "[ADT ] #{} package={}",
                                record.sequence,
                                ProgramName(program, names)
                            ),
                        );
                    }
                }
            }
        }
        // Never back: a sequence below the cursor is already reported as a gap.
        self.next_since = self.next_since.max(after);
    }
}

impl AuditDrain {
    /// Prints an access record, joining a network lookup's name from the `Name` records that
    /// follow it for the same client before printing the lookup.
    fn take_access(
        &mut self,
        access: AccessRecord,
        summary: &mut DrainSummary,
        emit: &mut impl FnMut(&str),
    ) {
        // #625: a file's name is never printed; its access record's line stands for it.
        if access.class == ResourceClass::PersistentObject && access.phase == FILE_ACCESS_PHASE_NAME
        {
            return;
        }
        let phase = access.net_phase();
        if phase == Some(NetAccessPhase::Name) {
            if let Some(pending) = self.lookup.as_mut().filter(|pending| {
                pending.record.actor == access.actor && pending.len == access.count as usize
            }) {
                let chunk = net_name_chunk_bytes(access.resource_id, access.detail);
                let take = NET_NAME_CHUNK_BYTES.min(pending.name_len() - pending.len);
                pending.name[pending.len..pending.len + take].copy_from_slice(&chunk[..take]);
                pending.len += take;
                if pending.complete() {
                    self.flush_lookup(summary, emit);
                }
            }
            return;
        }
        self.flush_lookup(summary, emit);
        if phase == Some(NetAccessPhase::Lookup) {
            let pending = PendingLookup {
                record: access,
                name: [0; 255],
                len: 0,
            };
            if pending.complete() {
                summary.accesses += 1;
                emit_line(emit, format_args!("{}", LookupLine(&pending)));
            } else {
                self.lookup = Some(pending);
            }
            return;
        }
        summary.accesses += 1;
        emit_line(emit, format_args!("{}", AccessLine(&access)));
    }

    /// Prints the pending lookup, with as much of its name as arrived (cut names end in `~`).
    fn flush_lookup(&mut self, summary: &mut DrainSummary, emit: &mut impl FnMut(&str)) {
        if let Some(pending) = self.lookup.take() {
            summary.accesses += 1;
            emit_line(emit, format_args!("{}", LookupLine(&pending)));
        }
    }
}

/// After a printed denial or refusal that the ring summarised (#504) or that a spawned program
/// made (#478), its second line: `[ADT ] #S n=COUNT[ folded][ prog=NAME]`, counted in
/// [`DrainSummary::summarised`] when summarised. A summarised record of an installed program
/// the audit service has a name for (#594) gives the program a line of its own,
/// `[ADT ] #S prog=NAME`, as the name would not fit after the widest counts.
fn take_summary(
    record: &AuditRecord,
    names: Option<&InstalledNames>,
    summary: &mut DrainSummary,
    emit: &mut impl FnMut(&str),
) {
    if record.is_summary() {
        summary.summarised = summary.summarised.saturating_add(record.refusals());
    }
    if record.is_summary() || record.program != 0 {
        emit_line(emit, format_args!("{}", SummaryLine(record, names)));
    }
    if record.is_summary() {
        if let Some(name) = installed_name(record.program, names) {
            emit_line(
                emit,
                format_args!("[ADT ] #{} prog={}", record.sequence, Printable(name)),
            );
        }
    }
}

/// `[ADT ] #S n=COUNT[ folded][ prog=NAME]`: how many refusals the record stands for, whether
/// it also counts others the holder made past its budget, and the program the holder is. (The
/// #480 `AUDIT_FLAG_INTERLEAVED` mark is only ever on allowed uses, which the service does not
/// print: it is in the persisted record and the kernel's audit line.)
struct SummaryLine<'a>(&'a AuditRecord, Option<&'a InstalledNames>);

impl fmt::Display for SummaryLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (record, names) = (self.0, self.1);
        write!(f, "[ADT ] #{}", record.sequence)?;
        if record.is_summary() {
            write!(f, " n={}", record.refusals())?;
            if record.flags & AUDIT_FLAG_FOLDED != 0 {
                f.write_str(" folded")?;
            }
            // #504: a run of handles that named nothing, first to last.
            if record.flags & AUDIT_FLAG_HANDLE_RANGE != 0 {
                write!(f, " h={:#x}..{:#x}", record.handle, record.resource_id)?;
            }
            // An installed program's name has a line of its own (`take_summary`).
            if installed_name(record.program, names).is_some() {
                return Ok(());
            }
        }
        write_program(f, record.program, names)
    }
}

/// ` prog=NAME` for a spawned program (#478); nothing for 0.
fn write_program(
    f: &mut fmt::Formatter<'_>,
    program: u16,
    names: Option<&InstalledNames>,
) -> fmt::Result {
    if program == 0 {
        return Ok(());
    }
    write!(f, " prog={}", ProgramName(program, names))
}

/// A program by name: the program table's name for a built-in number; for an installed
/// program (#594) the name the privacy ledger learned from its install record (#561), by the
/// ledger's own rules (`crate::ledger::InstalledNames`); else the number.
struct ProgramName<'a>(u16, Option<&'a InstalledNames>);

impl fmt::Display for ProgramName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (program, names) = (self.0, self.1);
        if let Some(entry) = program_by_id(program) {
            return f.write_str(entry.name);
        }
        match installed_name(program, names) {
            Some(name) => write!(f, "{}", Printable(name)),
            None => write!(f, "{program}"),
        }
    }
}

/// The name the ledger learned for installed program `program`, when it has one a reader can
/// tell from a number: a name of digits alone (an installable name may be one) would read as
/// another program's number, so such a program is printed by its own number.
fn installed_name(program: u16, names: Option<&InstalledNames>) -> Option<&[u8]> {
    names?
        .name_of(program)
        .filter(|name| !name.iter().all(u8::is_ascii_digit))
}

/// Bytes as ASCII, `?` for any byte that is not a printable one. A learned name is printable
/// ASCII already (`audited_app_name`); this keeps the console line ASCII whatever it holds.
struct Printable<'a>(&'a [u8]);

impl fmt::Display for Printable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|&byte| {
            f.write_char(if byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            })
        })
    }
}

/// The installed program a refused package start was for (#594): the kernel writes the refusal
/// (`GrantNotHeld`, the caller's own process the resource) with the app word the package would
/// have run as in its handle (`package_refusal_event`), where the plain refusal of a start
/// (`refusal_event`) has 0. `None` for any other record, for a summarised one (its handle may
/// be the first of a run), and when the app word names no program.
fn refused_package(record: &AuditRecord) -> Option<u16> {
    let package_start = record.kind == AuditKind::Authorize as u8
        && record.class == ResourceClass::ProcessControl as u8
        && record.outcome == AuditOutcome::refused(PolicyRefusal::GrantNotHeld)
        && record.actor == record.subject
        && !record.is_summary()
        && record.flags & AUDIT_FLAG_HANDLE_RANGE == 0;
    Some(app_program(record.handle)).filter(|&program| package_start && program != 0)
}

/// `[ADT ] lost first=S missing=N[ who=H]`: a run of sequences the log no longer had, with the
/// holder whose records they all were when the kernel could say (#504). `who` is the word the
/// record lines use for the holder (`h=` is a summary's handle range). A run whose holder had a
/// program is followed by `[ADT ] lost first=S prog=NAME`, which the drain prints next: the
/// holder's number and its program do not fit one message together.
struct LostLine<'a>(&'a AuditRecord);

impl fmt::Display for LostLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let record = self.0;
        write!(
            f,
            "[ADT ] lost first={} missing={}",
            record.sequence, record.resource_id
        )?;
        if record.subject != HolderId::KERNEL.0 {
            write!(f, " who={}", record.subject)?;
        }
        Ok(())
    }
}

fn write_who(f: &mut fmt::Formatter<'_>, access: &AccessRecord) -> fmt::Result {
    write!(f, "[ADT ] #{} {}", access.sequence, access.actor.0)
}

/// One access record other than a network lookup.
struct AccessLine<'a>(&'a AccessRecord);

impl fmt::Display for AccessLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let access = self.0;
        write_who(f, access)?;
        let class = Class(access.class as u8);
        let dest = NetDestination::decode(access.resource_id);
        match (access.net_phase(), dest) {
            (Some(NetAccessPhase::Connected), Some(dest)) => {
                write!(f, " allow {class} ")?;
                dest.write_to(f)?;
                write!(f, " app={:#x}", access.app)
            }
            (Some(NetAccessPhase::Accepted), Some(dest)) => {
                write!(f, " accept {class} ")?;
                dest.write_to(f)?;
                write!(f, " app={:#x}", access.app)
            }
            (Some(NetAccessPhase::Closed), Some(dest)) => {
                let bytes = NetCloseBytes::decode(access.detail);
                write!(f, " close {class} ")?;
                dest.write_to(f)?;
                write!(
                    f,
                    " n={} in={} out={}",
                    access.count, bytes.bytes_in, bytes.bytes_out
                )
            }
            (None, _) if access.class == ResourceClass::PersistentObject => {
                let installed = AppAudit::from_head(
                    access.phase,
                    access.resource_id,
                    access.detail,
                    access.count,
                );
                match (FileAccess::from_u8(access.phase), installed) {
                    // #623: repeats the storage service lost uncounted, naming no app.
                    (None, None) if access.phase == FILE_ACCESS_PHASE_REPEATS_LOST => {
                        write!(f, "{UNCOUNTED_FILES}{} app=?", access.count)
                    }
                    (Some(mode), _) => write!(
                        f,
                        " {} file {:#x} app={:#x}",
                        mode.name(),
                        access.resource_id,
                        access.app
                    ),
                    // #561: an install or removal, then its name.
                    (None, Some(audit)) => {
                        let verb = if audit.removed { "remove" } else { "install" };
                        write!(
                            f,
                            " {verb} {} allow={:#x} sha=",
                            audit.program, audit.allowed
                        )?;
                        audit
                            .hash_prefix
                            .iter()
                            .try_for_each(|byte| write!(f, "{byte:02x}"))
                    }
                    (None, None) if access.phase == APP_AUDIT_PHASE_NAME => {
                        let chunk = app_audit_name_chunk(access.resource_id, access.detail);
                        write!(f, " appname @{} ", access.count)?;
                        chunk
                            .iter()
                            .take_while(|byte| **byte != 0)
                            .try_for_each(|&byte| {
                                f.write_char(if byte.is_ascii_graphic() {
                                    char::from(byte)
                                } else {
                                    '?'
                                })
                            })
                    }
                    (None, _) => write!(
                        f,
                        " allow {class} app={:#x} res={:#x} p={} n={}",
                        access.app, access.resource_id, access.phase, access.count
                    ),
                }
            }
            _ => write!(
                f,
                " allow {class} app={:#x} res={:#x} p={} n={}",
                access.app, access.resource_id, access.phase, access.count
            ),
        }
    }
}

/// A refused file access (#409): `OUTCOME file OBJECT app=APP`. The mode stays in the stored
/// record: the widest line has no room for it.
struct FileRefusalLine<'a>(&'a AuditRecord, &'a AccessRecord);

impl fmt::Display for FileRefusalLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (record, access) = (self.0, self.1);
        write_who(f, access)?;
        write!(
            f,
            " {} file {:#x} app={:#x}",
            Outcome(record.outcome),
            access.resource_id,
            access.app
        )
    }
}

/// A network lookup: `lookup net NAME a=ANSWERS n=COUNT`.
struct LookupLine<'a>(&'a PendingLookup);

impl fmt::Display for LookupLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.0;
        write_who(f, &pending.record)?;
        f.write_str(" lookup net ")?;
        for &byte in &pending.name[..pending.len] {
            let shown = if byte.is_ascii_graphic() { byte } else { b'?' };
            write!(f, "{}", char::from(shown))?;
        }
        if !pending.complete() {
            f.write_str("~")?;
        }
        let lookup = NetLookup::decode(pending.record.detail);
        write!(f, " a={} n={}", lookup.answers, pending.record.count)
    }
}

/// The summary line the service prints after a drain. Its records are at most
/// [`AUDIT_READ_BATCH`] × [`AUDIT_DRAIN_MAX_READS`], so the line is cut only once `through` and
/// `lost` together pass 23 digits.
pub fn format_drain_summary(summary: &DrainSummary, emit: &mut impl FnMut(&str)) {
    emit_line(
        emit,
        format_args!(
            "[ADT ] drained through={} records={} lost={}",
            summary.through, summary.records, summary.lost
        ),
    );
}

/// A record line fits one console message while its sequence, actor and subject are each
/// below 10^10, which covers the whole `u32` range.
pub const RECORD_LINE_MAX_NUMBER: u64 = 9_999_999_999;

/// #623: what the line of a repeats-lost record says after its sequence and actor, up to its
/// count: lanes that forbid a lost record forbid this too.
pub const UNCOUNTED_FILES: &str = " uncounted-files n=";

struct RecordLine<'a>(&'a AuditRecord);

impl fmt::Display for RecordLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let record = self.0;
        write!(f, "[ADT ] #{} ", record.sequence)?;
        let kernel = HolderId::KERNEL.0;
        match (record.actor, record.subject) {
            (actor, subject) if actor == kernel && subject == kernel => f.write_str("kernel")?,
            (actor, subject) if actor == kernel => write!(f, "kernel>{subject}")?,
            (actor, subject) if subject == kernel => write!(f, "{actor}>kernel")?,
            (actor, subject) if subject == actor => write!(f, "{actor}")?,
            (actor, subject) => write!(f, "{actor}>{subject}")?,
        }
        write!(f, " {}", Outcome(record.outcome))?;
        if record.kind != AuditKind::Authorize as u8 {
            write!(f, " {}", Kind(record.kind))?;
        }
        write!(f, " {}", Class(record.class))?;
        match refused_destination(record) {
            Some(destination) => {
                f.write_str(" ")?;
                destination.write_to(f)
            }
            None => Ok(()),
        }
    }
}

/// The destination of a network policy refusal (#221 stage E), which its `resource_id` holds.
/// The kernel writes those only as a use by the refused holder, so the line has room for the
/// longest address; any other shape is printed without it.
fn refused_destination(record: &AuditRecord) -> Option<NetDestination> {
    let refusal = AuditOutcome::refused(PolicyRefusal::DestinationDenied);
    (record.class == ResourceClass::Network as u8
        && record.outcome == refusal
        && record.kind == AuditKind::Authorize as u8
        && record.actor == record.subject)
        .then(|| NetDestination::decode(record.resource_id))
        .flatten()
}

struct Outcome(AuditOutcome);

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.0.error_code;
        match self.0.tag {
            AuditOutcome::TAG_ALLOWED => f.write_str("allowed"),
            AuditOutcome::TAG_DENIED => match CapabilityError::from_u8(code) {
                Some(error) => f.write_str(denial_name(error)),
                None => write!(f, "deny{code}"),
            },
            AuditOutcome::TAG_REFUSED => match PolicyRefusal::from_u8(code) {
                Some(refusal) => f.write_str(refusal_name(refusal)),
                None => write!(f, "rfsd{code}"),
            },
            tag => write!(f, "tag{tag}"),
        }
    }
}

struct Kind(u8);

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match AuditKind::from_u8(self.0) {
            Some(kind) => f.write_str(kind_name(kind)),
            None => write!(f, "k{}", self.0),
        }
    }
}

struct Class(u8);

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match ResourceClass::from_u8(self.0) {
            Some(class) => f.write_str(class_name(class)),
            None => write!(f, "c{}", self.0),
        }
    }
}

const fn denial_name(error: CapabilityError) -> &'static str {
    match error {
        CapabilityError::InvalidHandle => "invalid",
        CapabilityError::StaleHandle => "stale",
        CapabilityError::Revoked => "revoked",
        CapabilityError::UnauthorizedHolder => "wronghld",
        CapabilityError::WrongResource => "wrongres",
        CapabilityError::MissingRight => "noright",
        CapabilityError::InvalidRights => "badright",
        CapabilityError::RightsWidening => "widening",
        CapabilityError::DelegationDepthExceeded => "depth",
        CapabilityError::CapacityExhausted => "capacity",
        CapabilityError::GenerationExhausted => "genexh",
        CapabilityError::NotDelegable => "nodeleg",
        CapabilityError::QuotaExceeded => "quota",
    }
}

const fn refusal_name(refusal: PolicyRefusal) -> &'static str {
    match refusal {
        PolicyRefusal::StaleTarget => "staletgt",
        PolicyRefusal::SelfTerminate => "selfterm",
        PolicyRefusal::TargetNotLive => "notlive",
        PolicyRefusal::InvalidRequest => "badreq",
        PolicyRefusal::AuthorityMismatch => "mismatch",
        PolicyRefusal::Unavailable => "unavail",
        PolicyRefusal::Busy => "busy",
        PolicyRefusal::DestinationDenied => "dest",
        PolicyRefusal::GrantNotHeld => "nogrant",
        PolicyRefusal::SystemStopping => "stopping",
        PolicyRefusal::NotListed => "unlisted",
    }
}

const fn kind_name(kind: AuditKind) -> &'static str {
    match kind {
        AuditKind::Authorize => "auth",
        AuditKind::Grant => "grant",
        AuditKind::Delegate => "deleg",
        AuditKind::Revoke => "revoke",
        AuditKind::Drop => "drop",
        AuditKind::Inherit => "fork",
        AuditKind::Lost => "lost",
        AuditKind::Access => "access",
    }
}

const fn class_name(class: ResourceClass) -> &'static str {
    match class {
        ResourceClass::PersistentObject => "object",
        ResourceClass::ProcessControl => "process",
        ResourceClass::IpcEndpoint => "ipc",
        ResourceClass::BlockDevice => "block",
        ResourceClass::LifecycleControl => "svcctl",
        ResourceClass::Audit => "audit",
        ResourceClass::Network => "net",
        ResourceClass::SharedBuffer => "buffer",
        ResourceClass::Graphics => "gfx",
        ResourceClass::Display => "display",
        ResourceClass::Input => "input",
        ResourceClass::Console => "console",
        ResourceClass::Launcher => "launch",
        ResourceClass::Power => "power",
        ResourceClass::SystemObserve => "observe",
        ResourceClass::Ledger => "ledger",
    }
}

/// Formats into one console message. What does not fit is cut, and the cut is marked by
/// replacing the last byte with `~`, so a cut number is never read as a whole one.
pub fn emit_line(emit: &mut impl FnMut(&str), args: fmt::Arguments<'_>) {
    let mut line = Line {
        bytes: [0; AUDIT_LINE_MAX_BYTES],
        len: 0,
        cut: false,
    };
    let _ = line.write_fmt(args);
    if line.cut {
        line.bytes[AUDIT_LINE_MAX_BYTES - 1] = b'~';
    }
    // Every field is ASCII, so a cut never splits a character.
    emit(core::str::from_utf8(&line.bytes[..line.len]).unwrap_or("[ADT ] ?"));
}

struct Line {
    bytes: [u8; AUDIT_LINE_MAX_BYTES],
    len: usize,
    cut: bool,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let take = s.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        self.cut |= take < s.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{
        CapabilityError, CapabilityHandle, PolicyRefusal, ResourceRef, Rights,
    };
    use std::collections::VecDeque;
    use std::string::{String, ToString};
    use std::vec::Vec;

    const AUDIT: ResourceRef = ResourceRef {
        class: ResourceClass::Audit,
        id: 0,
        instance_generation: 0,
    };

    fn bytes_of(event: &AuditEvent) -> [u8; AUDIT_EVENT_SIZE_BYTES] {
        let mut bytes = [0u8; AUDIT_EVENT_SIZE_BYTES];
        // SAFETY: `AuditEvent` is `repr(C)`, 64 bytes, with its padding spelled out as fields.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (event as *const AuditEvent).cast::<u8>(),
                bytes.as_mut_ptr(),
                AUDIT_EVENT_SIZE_BYTES,
            );
        }
        bytes
    }

    fn use_by(sequence: u64, actor: u64, result: Result<(), CapabilityError>) -> AuditEvent {
        clean_slate_capability::event_for(
            sequence,
            HolderId(actor),
            AUDIT,
            Rights::AUDIT_READ,
            CapabilityHandle::INVALID,
            0,
            result,
        )
    }

    fn denied(sequence: u64, actor: u64) -> AuditEvent {
        use_by(sequence, actor, Err(CapabilityError::MissingRight))
    }

    fn allowed(sequence: u64, actor: u64) -> AuditEvent {
        use_by(sequence, actor, Ok(()))
    }

    /// Hands out scripted reads and records the `since` of each.
    struct Script {
        reads: VecDeque<Vec<AuditEvent>>,
        since: Vec<u64>,
    }

    impl Script {
        fn new(reads: Vec<Vec<AuditEvent>>) -> Self {
            Self {
                reads: reads.into(),
                since: Vec::new(),
            }
        }
    }

    impl AuditLogSource for Script {
        fn read(&mut self, since: u64, out: &mut AuditReadBuffer) -> Result<usize, u64> {
            self.since.push(since);
            let batch = self.reads.pop_front().expect("an unscripted read");
            assert!(batch.len() <= AUDIT_READ_BATCH);
            for (slot, event) in out.iter_mut().zip(&batch) {
                *slot = bytes_of(event);
            }
            Ok(batch.len())
        }
    }

    fn drain(drain: &mut AuditDrain, script: &mut Script) -> (DrainSummary, Vec<String>) {
        let mut lines = Vec::new();
        let summary = drain
            .drain(script, &mut NoSink, &mut |line: &str| {
                lines.push(String::from(line))
            })
            .expect("drain");
        (summary, lines)
    }

    #[test]
    fn decoding_reads_every_field_the_kernel_writes() {
        let mut event = AuditEvent::new(AuditKind::Delegate, HolderId(9), AUDIT, Rights::empty())
            .with_subject(HolderId(12))
            .refused(PolicyRefusal::TargetNotLive);
        event.sequence = 0x0102_0304_0506_0708;
        event.resource_id = 77;
        event.flags = AUDIT_FLAG_FOLDED;
        event.program = 0x0203;
        event.count = 0x0405_0607;
        assert_eq!(
            AuditRecord::decode(&bytes_of(&event)),
            AuditRecord {
                sequence: 0x0102_0304_0506_0708,
                actor: 9,
                subject: 12,
                resource_id: 77,
                class: ResourceClass::Audit as u8,
                kind: AuditKind::Delegate as u8,
                outcome: AuditOutcome::refused(PolicyRefusal::TargetNotLive),
                handle: 0,
                flags: AUDIT_FLAG_FOLDED,
                program: 0x0203,
                count: 0x0405_0607,
            }
        );
    }

    #[test]
    fn a_short_read_ends_the_drain_and_allowed_records_print_nothing() {
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![allowed(1, 0), allowed(2, 4), allowed(3, 7)]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(script.since, [1]);
        assert!(lines.is_empty());
        assert!(!summary.printed_anything());
        assert_eq!(
            summary,
            DrainSummary {
                through: 3,
                records: 3,
                ..DrainSummary::default()
            }
        );
        assert_eq!(reader.next_since, 4);
    }

    #[test]
    fn a_full_read_is_followed_by_another_from_the_next_sequence() {
        let mut reader = AuditDrain::new();
        let first: Vec<_> = (1..=8).map(|seq| allowed(seq, 3)).collect();
        let mut script = Script::new(vec![first, vec![allowed(9, 7)]]);
        let (summary, _) = drain(&mut reader, &mut script);
        assert_eq!(script.since, [1, 9]);
        assert_eq!((summary.through, summary.records), (9, 9));
    }

    #[test]
    fn a_drain_stops_after_its_read_budget() {
        let mut reader = AuditDrain::new();
        let reads: Vec<Vec<_>> = (0..AUDIT_DRAIN_MAX_READS as u64)
            .map(|read| (1..=8).map(|seq| allowed(read * 8 + seq, 3)).collect())
            .collect();
        let mut script = Script::new(reads);
        let (summary, _) = drain(&mut reader, &mut script);
        assert_eq!(script.since.len(), AUDIT_DRAIN_MAX_READS);
        assert_eq!(summary.through, 8 * AUDIT_DRAIN_MAX_READS as u64);
    }

    #[test]
    fn a_network_policy_refusal_names_its_destination() {
        use clean_slate_capability::NetTransport;
        let refusal = |sequence, destination: NetDestination, requested| {
            let mut event = AuditEvent::new(
                AuditKind::Authorize,
                HolderId(12),
                ResourceRef {
                    class: ResourceClass::Network,
                    id: destination.encode(),
                    instance_generation: 0,
                },
                requested,
            )
            .refused(PolicyRefusal::DestinationDenied);
            event.sequence = sequence;
            event
        };
        let udp = NetDestination {
            transport: NetTransport::Udp,
            addr: [10, 77, 0, 50],
            port: 53,
        };
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![
            refusal(1, udp, Rights::NET_CONNECT),
            refusal(2, NetDestination::RESOLVE, Rights::NET_RESOLVE),
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            [
                "[ADT ] #1 12 dest net 10.77.0.50:53/udp",
                "[ADT ] #2 12 dest net resolve",
            ]
        );
        assert_eq!(summary.refused, 2);
        // The longest destination at the largest numbers still fits one message.
        let widest = NetDestination {
            transport: NetTransport::Tcp,
            addr: [255; 4],
            port: u16::MAX,
        };
        let mut event = refusal(RECORD_LINE_MAX_NUMBER, widest, Rights::NET_CONNECT);
        event.actor = HolderId(RECORD_LINE_MAX_NUMBER);
        event.subject = event.actor;
        let line = record_line(&AuditRecord::decode(&bytes_of(&event)));
        assert_eq!(
            line,
            "[ADT ] #9999999999 9999999999 dest net 255.255.255.255:65535/tcp"
        );
        assert_eq!(line.len(), AUDIT_LINE_MAX_BYTES);
    }

    #[test]
    fn denials_refusals_and_lost_runs_are_printed_exactly() {
        let mut reader = AuditDrain::new();
        let refused = AuditEvent::new(
            AuditKind::Grant,
            HolderId::KERNEL,
            ResourceRef::process(5, 0),
            Rights::empty(),
        )
        .with_subject(HolderId(5))
        .refused(PolicyRefusal::AuthorityMismatch);
        let mut refused = refused;
        refused.sequence = 3;
        let mut script = Script::new(vec![vec![
            AuditEvent::lost(1, 2),
            refused,
            denied(4, 6),
            AuditEvent::lost(5, 84),
            denied(89, 6),
            allowed(90, 8),
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            [
                "[ADT ] lost first=1 missing=2",
                "[ADT ] #3 kernel>5 mismatch grant process",
                "[ADT ] #4 6 noright audit",
                "[ADT ] lost first=5 missing=84",
                "[ADT ] #89 6 noright audit",
            ]
        );
        assert_eq!(
            summary,
            DrainSummary {
                through: 90,
                records: 4,
                denied: 2,
                refused: 1,
                lost: 86,
                unreported_gaps: 0,
                accesses: 0,
                summarised: 0,
            }
        );
        let mut summary_lines = Vec::new();
        format_drain_summary(&summary, &mut |line: &str| {
            summary_lines.push(String::from(line))
        });
        assert_eq!(
            summary_lines,
            ["[ADT ] drained through=90 records=4 lost=86"]
        );
    }

    /// #504 and #478: a summarised record says how many refusals it stands for, a spawned
    /// program's records and lost runs name the program, and a lost run all one holder's
    /// names the holder.
    #[test]
    fn summaries_programs_and_lost_holders_are_printed() {
        let mut reader = AuditDrain::new();
        let mut repeated = denied(1, 9).with_program(2).with_count(1270);
        repeated.flags = AUDIT_FLAG_REPEATS;
        let mut folded = denied(2, 9).with_count(40);
        folded.flags = AUDIT_FLAG_REPEATS | AUDIT_FLAG_FOLDED;
        let mut script = Script::new(vec![vec![
            repeated,
            folded,
            denied(3, 9).with_program(2),
            AuditEvent::lost_by(4, 7, HolderId(9), 2),
            AuditEvent::lost_by(11, 1, HolderId(6), 0),
            AuditEvent::lost_by(12, 1, HolderId(6), 0x7000),
            denied(13, 6),
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            [
                "[ADT ] #1 9 noright audit",
                "[ADT ] #1 n=1270 prog=hostile",
                "[ADT ] #2 9 noright audit",
                "[ADT ] #2 n=40 folded",
                "[ADT ] #3 9 noright audit",
                "[ADT ] #3 prog=hostile",
                "[ADT ] lost first=4 missing=7 who=9",
                "[ADT ] lost first=4 prog=hostile",
                "[ADT ] lost first=11 missing=1 who=6",
                "[ADT ] lost first=12 missing=1 who=6",
                "[ADT ] lost first=12 prog=28672",
                "[ADT ] #13 6 noright audit",
            ]
        );
        assert_eq!(summary.summarised, 1310);
        assert_eq!(summary.denied, 4);
        // A walk of handles that named nothing shows its range.
        let mut walk = denied(20, 9).with_program(2).with_count(208);
        walk.flags = AUDIT_FLAG_REPEATS | AUDIT_FLAG_HANDLE_RANGE;
        walk.handle = 0x1_0001;
        walk.resource_id = 0x1_00ff;
        let line = record_line_of(&SummaryLine(&AuditRecord::decode(&bytes_of(&walk)), None));
        assert_eq!(line, "[ADT ] #20 n=208 h=0x10001..0x100ff prog=hostile");
        // The widest summary line still fits one message.
        let mut widest = denied(9_999_999_999, 9).with_count(u32::MAX as usize);
        widest.flags = AUDIT_FLAG_REPEATS | AUDIT_FLAG_FOLDED;
        widest.program = 2;
        let line = record_line_of(&SummaryLine(&AuditRecord::decode(&bytes_of(&widest)), None));
        assert!(
            line.len() <= AUDIT_LINE_MAX_BYTES && !line.ends_with('~'),
            "{line}"
        );
    }

    fn record_line_of(display: &impl fmt::Display) -> String {
        let mut out = String::new();
        emit_line(
            &mut |line: &str| out.push_str(line),
            format_args!("{display}"),
        );
        out
    }

    #[test]
    fn a_summary_fits_until_its_figures_pass_23_digits_and_a_cut_one_is_marked() {
        let summary_line = |through: u64, lost: u64| {
            let mut lines = Vec::new();
            let summary = DrainSummary {
                through,
                records: (AUDIT_READ_BATCH * AUDIT_DRAIN_MAX_READS) as u64,
                lost,
                ..DrainSummary::default()
            };
            format_drain_summary(&summary, &mut |line: &str| lines.push(String::from(line)));
            lines.remove(0)
        };
        let fits = summary_line(99_999_999_999, 99_999_999_999);
        assert_eq!(
            fits,
            "[ADT ] drained through=99999999999 records=128 lost=99999999999"
        );
        assert_eq!(summary_line(999_999_999_999, 99_999_999_999).len(), 64);
        let cut = summary_line(9_999_999_999_999, 99_999_999_999);
        assert_eq!(cut.len(), AUDIT_LINE_MAX_BYTES);
        assert!(cut.ends_with(" lost=999999999~"), "{cut}");
    }

    #[test]
    fn a_gap_the_kernel_did_not_report_is_a_failure_line() {
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![allowed(1, 2), allowed(5, 2)]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(lines, ["[ADT ] FAIL unreported gap expected=2 got=5"]);
        assert_eq!(summary.unreported_gaps, 1);
        assert!(summary.printed_anything());
        assert_eq!(reader.next_since, 6);
    }

    #[test]
    fn the_cursor_never_moves_back() {
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![allowed(1, 2), allowed(2, 2), allowed(1, 2)]]);
        let (_, lines) = drain(&mut reader, &mut script);
        assert_eq!(lines, ["[ADT ] FAIL unreported gap expected=3 got=1"]);
        assert_eq!(reader.next_since, 3);
    }

    fn record_line(record: &AuditRecord) -> String {
        let mut lines = Vec::new();
        emit_line(
            &mut |line: &str| lines.push(String::from(line)),
            format_args!("{}", RecordLine(record)),
        );
        lines.remove(0)
    }

    /// Longest outcome, kind and class names a record line may print, unknown values included:
    /// with three 10-digit numbers they make a 64-byte line.
    const OUTCOME_MAX_BYTES: usize = 8;
    const KIND_MAX_BYTES: usize = 6;
    const CLASS_MAX_BYTES: usize = 7;

    #[test]
    fn every_short_name_keeps_to_its_width_unknown_values_included() {
        for byte in 0..=u8::MAX {
            assert!(
                Kind(byte).to_string().len() <= KIND_MAX_BYTES,
                "kind {byte}"
            );
            assert!(
                Class(byte).to_string().len() <= CLASS_MAX_BYTES,
                "class {byte}"
            );
            for tag in 0..=u8::MAX {
                let outcome = Outcome(AuditOutcome {
                    tag,
                    error_code: byte,
                });
                assert!(
                    outcome.to_string().len() <= OUTCOME_MAX_BYTES,
                    "{tag}/{byte}"
                );
            }
        }
    }

    /// Every kind, class and outcome byte the kernel can write today plus an unknown one of each,
    /// with each of the five ways of naming who acted, at the largest numbers the bound allows.
    #[test]
    fn every_record_fits_one_message_uncut_at_the_largest_numbers() {
        let max = RECORD_LINE_MAX_NUMBER;
        let kernel = HolderId::KERNEL.0;
        let known_and_unknown = |known: fn(u8) -> bool| -> Vec<u8> {
            assert!(!known(u8::MAX));
            (0..=u8::MAX)
                .filter(|&byte| known(byte) || byte == u8::MAX)
                .collect()
        };
        let kinds = known_and_unknown(|byte| AuditKind::from_u8(byte).is_some());
        let classes = known_and_unknown(|byte| ResourceClass::from_u8(byte).is_some());
        let denials = known_and_unknown(|byte| CapabilityError::from_u8(byte).is_some());
        let refusals = known_and_unknown(|byte| PolicyRefusal::from_u8(byte).is_some());
        let mut outcomes = vec![AuditOutcome::allowed()];
        for (tag, codes) in [
            (AuditOutcome::TAG_DENIED, &denials),
            (AuditOutcome::TAG_REFUSED, &refusals),
            (u8::MAX, &vec![u8::MAX]),
        ] {
            outcomes.extend(
                codes
                    .iter()
                    .map(|&error_code| AuditOutcome { tag, error_code }),
            );
        }
        let parties = [
            (max, max),
            (max, max - 1),
            (max, kernel),
            (kernel, max),
            (kernel, kernel),
        ];
        let mut longest = String::new();
        for &kind in &kinds {
            for &class in &classes {
                for &outcome in &outcomes {
                    for (actor, subject) in parties {
                        let line = record_line(&AuditRecord {
                            sequence: max,
                            actor,
                            subject,
                            resource_id: max,
                            class,
                            kind,
                            outcome,
                            handle: 0,
                            flags: 0,
                            program: 0,
                            count: 0,
                        });
                        assert!(!line.ends_with('~'), "{line}");
                        if line.len() > longest.len() {
                            longest = line;
                        }
                    }
                }
            }
        }
        assert_eq!(longest.len(), AUDIT_LINE_MAX_BYTES, "{longest}");

        // #594: the lines that name a program, at the largest sequence, count and program
        // number, with the longest installed name, learned and not, and a summary's widest
        // flags.
        use clean_slate_native_abi::apps::APP_NAME_MAX;
        let longest_name = "w".repeat(APP_NAME_MAX);
        for named in [false, true] {
            let mut sink = LedgerSink(crate::ledger::LedgerIndex::new());
            let mut reader = AuditDrain::new();
            let installs = install_events(1, 12, 12, longest_name.as_bytes(), u16::MAX);
            if named {
                drain_into(&mut reader, &mut sink, installs);
                assert!(sink.0.installed_names().name_of(u16::MAX).is_some());
            }
            let first = max - 2;
            let mut reader = AuditDrain::resume(first, 0);
            let mut widest = denied(first, max).with_count(u32::MAX as usize);
            widest.flags = AUDIT_FLAG_REPEATS | AUDIT_FLAG_FOLDED;
            widest.program = u16::MAX;
            let mut plain = denied(first + 1, max);
            plain.program = u16::MAX;
            let lines = drain_into(
                &mut reader,
                &mut sink,
                vec![widest, plain, package_refused(first + 2, max, u16::MAX)],
            );
            assert_eq!(lines.len(), if named { 7 } else { 6 }, "{lines:?}");
            for line in &lines {
                assert!(
                    line.len() <= AUDIT_LINE_MAX_BYTES && !line.ends_with('~'),
                    "{line}"
                );
            }
            let wanted = if named {
                format!("prog={longest_name}")
            } else {
                "prog=65535".to_owned()
            };
            assert!(
                lines.iter().any(|line| line.ends_with(&wanted)),
                "{lines:?}"
            );
            assert!(lines[lines.len() - 1].contains(" package="), "{lines:?}");
            // A lost run at the largest numbers in each of its forms: the kernel's own, a
            // holder's, and a holder's program by number, table name or installed name, which
            // is on the line after the run's.
            for event in [
                AuditEvent::lost(max, max),
                AuditEvent::lost_by(max, max, HolderId(max), 0),
                AuditEvent::lost_by(max, max, HolderId(max), 2),
                AuditEvent::lost_by(max, max, HolderId(max), u16::MAX),
            ] {
                let mut reader = AuditDrain::resume(max, 0);
                let lines = drain_into(&mut reader, &mut sink, vec![event]);
                for line in &lines {
                    assert!(
                        line.len() <= AUDIT_LINE_MAX_BYTES && !line.ends_with('~'),
                        "{line}"
                    );
                }
            }
            let mut reader = AuditDrain::resume(max, 0);
            let lines = drain_into(
                &mut reader,
                &mut sink,
                vec![AuditEvent::lost_by(max, max, HolderId(max), u16::MAX)],
            );
            let name = if named {
                longest_name.clone()
            } else {
                u16::MAX.to_string()
            };
            assert_eq!(
                lines[0],
                format!("[ADT ] lost first={max} missing={max} who={max}")
            );
            assert_eq!(lines[1], format!("[ADT ] lost first={max} prog={name}"));
        }
    }

    #[test]
    fn a_record_past_the_bound_is_cut_and_marked() {
        let mut long = AuditEvent::new(
            AuditKind::Delegate,
            HolderId(u64::MAX),
            ResourceRef::object(1),
            Rights::empty(),
        )
        .with_subject(HolderId(u64::MAX - 1))
        .with_result(Err(CapabilityError::GenerationExhausted));
        long.sequence = u64::MAX;
        let line = record_line(&AuditRecord::decode(&bytes_of(&long)));
        assert_eq!(line.len(), AUDIT_LINE_MAX_BYTES);
        assert!(line.starts_with("[ADT ] #18446744073709551615 18446744073709551615>"));
        assert!(line.ends_with('~'));
    }

    #[test]
    fn who_acted_on_whom_is_named_in_each_of_five_forms() {
        let line = |actor: u64, subject: u64| {
            let mut event = denied(7, actor).with_subject(HolderId(subject));
            event.sequence = 7;
            record_line(&AuditRecord::decode(&bytes_of(&event)))
        };
        assert_eq!(line(4, 4), "[ADT ] #7 4 noright audit");
        assert_eq!(line(4, 9), "[ADT ] #7 4>9 noright audit");
        assert_eq!(line(4, 0), "[ADT ] #7 4>kernel noright audit");
        assert_eq!(line(0, 9), "[ADT ] #7 kernel>9 noright audit");
        assert_eq!(line(0, 0), "[ADT ] #7 kernel noright audit");
    }

    #[test]
    fn an_unknown_kind_or_class_byte_is_printed_as_a_number() {
        let mut bytes = bytes_of(&denied(1, 4));
        bytes[offset_of!(AuditEvent, kind)] = 0xee;
        bytes[offset_of!(AuditEvent, class)] = 0xdd;
        let line = std::format!("{}", RecordLine(&AuditRecord::decode(&bytes)));
        assert_eq!(line, "[ADT ] #1 4 noright k238 c221");
    }

    /// Records what it was handed, and fails when told to.
    #[derive(Default)]
    struct Keeper {
        batches: Vec<(Vec<u64>, u64)>,
        fail: bool,
    }

    impl AuditSink for Keeper {
        fn persist(
            &mut self,
            batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
            next_since: u64,
        ) -> Result<(), clean_slate_runtime::Error> {
            if self.fail {
                return Err(clean_slate_runtime::Error::Failed(7));
            }
            let sequences = batch
                .iter()
                .map(|raw| AuditRecord::decode(raw).sequence)
                .collect();
            self.batches.push((sequences, next_since));
            Ok(())
        }
    }

    #[test]
    fn a_drain_is_kept_with_the_cursor_after_it_before_anything_is_printed() {
        let mut reader = AuditDrain::new();
        let first: Vec<_> = (1..=8).map(|seq| allowed(seq, 3)).collect();
        let mut script = Script::new(vec![first, vec![AuditEvent::lost(9, 5), denied(14, 6)]]);
        let mut keeper = Keeper::default();
        let mut lines = Vec::new();
        reader
            .drain(&mut script, &mut keeper, &mut |line: &str| {
                lines.push(String::from(line))
            })
            .unwrap();
        assert_eq!(
            keeper.batches,
            [((1..=8).chain([9, 14]).collect(), 15)],
            "one batch per drain"
        );
        assert_eq!(
            lines,
            [
                "[ADT ] lost first=9 missing=5",
                "[ADT ] #14 6 noright audit"
            ]
        );

        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![denied(1, 6)]]);
        let mut keeper = Keeper {
            fail: true,
            ..Keeper::default()
        };
        let mut lines = Vec::new();
        assert_eq!(
            reader.drain(&mut script, &mut keeper, &mut |line: &str| {
                lines.push(String::from(line))
            }),
            Err(DrainError::Persist(clean_slate_runtime::Error::Failed(7)))
        );
        assert!(lines.is_empty(), "a record not kept is not printed");
        assert_eq!(reader.next_since(), 1);
    }

    #[test]
    fn a_resumed_drain_starts_at_its_cursor_and_does_not_print_again() {
        let mut reader = AuditDrain::resume(4, 6);
        let mut script = Script::new(vec![vec![
            denied(4, 6),
            AuditEvent::lost(5, 2),
            denied(7, 6),
            AuditEvent::lost(8, 3),
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(script.since, [4]);
        assert_eq!(
            lines,
            ["[ADT ] #7 6 noright audit", "[ADT ] lost first=8 missing=3"]
        );
        assert_eq!(
            summary,
            DrainSummary {
                through: 10,
                records: 2,
                denied: 1,
                refused: 0,
                lost: 5,
                unreported_gaps: 0,
                accesses: 0,
                summarised: 0,
            }
        );
        assert_eq!(AuditDrain::resume(0, 0).next_since(), 1);
    }

    #[test]
    fn a_read_refusal_is_returned() {
        struct Refuses;
        impl AuditLogSource for Refuses {
            fn read(&mut self, _: u64, _: &mut AuditReadBuffer) -> Result<usize, u64> {
                Err(0xdead)
            }
        }
        let mut reader = AuditDrain::new();
        assert_eq!(
            reader.drain(&mut Refuses, &mut NoSink, &mut |_: &str| {}),
            Err(DrainError::Read(0xdead))
        );
    }

    fn net_access(
        sequence: u64,
        phase: NetAccessPhase,
        resource_id: u64,
        detail: u64,
        count: u32,
    ) -> AuditEvent {
        let mut record = AccessRecord::new(
            HolderId(12),
            0x5304,
            ResourceClass::Network,
            resource_id,
            Rights::NET_CONNECT,
            phase as u8,
        )
        .with_detail(detail)
        .with_count(count);
        record.sequence = sequence;
        record.into_event()
    }

    #[test]
    fn network_access_records_print_their_destination_and_app() {
        use clean_slate_capability::NetTransport;
        let dest = NetDestination {
            transport: NetTransport::Tcp,
            addr: [10, 0, 2, 2],
            port: 8080,
        };
        let bytes = NetCloseBytes {
            bytes_in: 512,
            bytes_out: 77,
        };
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![
            net_access(1, NetAccessPhase::Connected, dest.encode(), 0, 1),
            allowed(2, 4),
            net_access(3, NetAccessPhase::Closed, dest.encode(), bytes.encode(), 10),
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            [
                "[ADT ] #1 12 allow net 10.0.2.2:8080/tcp app=0x5304",
                "[ADT ] #3 12 close net 10.0.2.2:8080/tcp n=10 in=512 out=77",
            ]
        );
        assert_eq!((summary.accesses, summary.records), (2, 3));
        assert!(summary.printed_anything());
    }

    fn file_access(sequence: u64, object: u64, mode: FileAccess) -> AuditEvent {
        let mut record = AccessRecord::new(
            HolderId(12),
            0x15,
            ResourceClass::PersistentObject,
            object,
            Rights::READ,
            mode.as_u8(),
        )
        .with_detail(0x004D_0000);
        record.sequence = sequence;
        record.into_event()
    }

    /// #625: a file's name records print nothing: the console gets the access record's line
    /// alone, which names the file by its id, and the name is in no line.
    #[test]
    fn a_files_name_records_are_never_printed() {
        use clean_slate_native_abi::object::{file_name_words, FILE_ACCESS_PHASE_NAME};
        let mut events = vec![file_access(1, 0x004D_0001, FileAccess::Create)];
        let (words, count) = file_name_words(b"the-secret-plans.txt");
        assert_eq!(count, 2);
        for (index, (resource, detail, chunk)) in words[..count].iter().enumerate() {
            let mut name = AccessRecord::new(
                HolderId(12),
                0x15,
                ResourceClass::PersistentObject,
                *resource,
                Rights::WRITE,
                FILE_ACCESS_PHASE_NAME,
            )
            .with_detail(*detail)
            .with_count(*chunk);
            name.sequence = 2 + index as u64;
            events.push(name.into_event());
        }
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![events]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(lines, ["[ADT ] #1 12 create file 0x4d0001 app=0x15"]);
        assert_eq!((summary.accesses, summary.records), (1, 3));
    }

    #[test]
    fn file_access_records_print_their_mode_object_and_app() {
        let mut refused = file_access(4, 0x004D_0040, FileAccess::Write);
        refused.outcome = AuditOutcome::denied(CapabilityError::WrongResource);
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![
            file_access(1, 0x004D_0001, FileAccess::Create),
            allowed(2, 4),
            file_access(3, 0x004D_0001, FileAccess::Rename),
            refused,
        ]]);
        let (summary, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            [
                "[ADT ] #1 12 create file 0x4d0001 app=0x15",
                "[ADT ] #3 12 rename file 0x4d0001 app=0x15",
                "[ADT ] #4 12 wrongres file 0x4d0040 app=0x15",
            ]
        );
        assert_eq!((summary.accesses, summary.denied), (2, 1));
        // The widest file line fits one message.
        let widest = format!(
            "{}",
            FileRefusalLine(
                &AuditRecord {
                    sequence: RECORD_LINE_MAX_NUMBER,
                    actor: RECORD_LINE_MAX_NUMBER,
                    subject: 0,
                    resource_id: 0x004D_000F,
                    class: ResourceClass::PersistentObject as u8,
                    kind: AuditKind::Access as u8,
                    outcome: AuditOutcome::denied(CapabilityError::WrongResource),
                    handle: 0,
                    flags: 0,
                    program: 0,
                    count: 0,
                },
                &AccessRecord {
                    sequence: RECORD_LINE_MAX_NUMBER,
                    actor: HolderId(RECORD_LINE_MAX_NUMBER),
                    app: 0xffff,
                    ..AccessRecord::from_event(&file_access(1, 0x004D_000F, FileAccess::Delete))
                        .unwrap()
                }
            )
        );
        assert!(widest.len() <= AUDIT_LINE_MAX_BYTES, "{widest}");
        let mut widest_access =
            AccessRecord::from_event(&file_access(1, 0x004D_000F, FileAccess::Create)).unwrap();
        widest_access.sequence = RECORD_LINE_MAX_NUMBER;
        widest_access.actor = HolderId(RECORD_LINE_MAX_NUMBER);
        widest_access.app = 0xffff;
        let widest = format!("{}", AccessLine(&widest_access));
        assert!(widest.len() <= AUDIT_LINE_MAX_BYTES, "{widest}");
    }

    /// #623: a repeats-lost record has a line of its own, never read as an allowed access by
    /// app 0, and it fits one message at the largest sequence, actor and count.
    #[test]
    fn a_repeats_lost_record_has_its_own_line_that_fits() {
        use clean_slate_native_abi::object::FILE_ACCESS_PHASE_REPEATS_LOST;
        let mut lost = AccessRecord::new(
            HolderId(2),
            0,
            ResourceClass::PersistentObject,
            0,
            Rights::empty(),
            FILE_ACCESS_PHASE_REPEATS_LOST,
        )
        .with_count(5);
        lost.sequence = 40;
        assert_eq!(
            format!("{}", AccessLine(&lost)),
            "[ADT ] #40 2 uncounted-files n=5 app=?"
        );
        assert!(format!("{}", AccessLine(&lost)).contains(UNCOUNTED_FILES));
        lost.sequence = RECORD_LINE_MAX_NUMBER;
        lost.actor = HolderId(RECORD_LINE_MAX_NUMBER);
        lost.count = u32::MAX;
        let widest = format!("{}", AccessLine(&lost));
        assert!(widest.len() <= AUDIT_LINE_MAX_BYTES, "{widest}");
        assert!(!widest.contains("allow"), "{widest}");
    }

    /// Keeps each batch in a ledger index, as the audit service does, and hands the drain the
    /// names it learned (#594).
    struct LedgerSink(crate::ledger::LedgerIndex);

    impl AuditSink for LedgerSink {
        fn persist(
            &mut self,
            batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
            _: u64,
        ) -> Result<(), clean_slate_runtime::Error> {
            self.0.apply_kept(batch, |_| true, None, 1);
            Ok(())
        }

        fn installed_names(&self) -> Option<&InstalledNames> {
            Some(self.0.installed_names())
        }
    }

    /// The records the kernel writes when `actor` installs `name` as `program`, from
    /// `sequence` on; the name records are by `name_actor`.
    fn install_events(
        sequence: u64,
        actor: u64,
        name_actor: u64,
        name: &[u8],
        program: u16,
    ) -> Vec<AuditEvent> {
        use clean_slate_native_abi::apps::{app_audit_words, InstallRecord};
        let record = InstallRecord::new(name, program, [1, 0, 0], 0b10, 0b10, 9, [0xAB; 32])
            .expect("an installable name");
        let (words, count) = app_audit_words(&record, false);
        words[..count]
            .iter()
            .enumerate()
            .map(|(index, &(phase, resource, detail, count))| {
                let by = if index == 0 { actor } else { name_actor };
                let mut event = AccessRecord::new(
                    HolderId(by),
                    0x5400,
                    ResourceClass::PersistentObject,
                    resource,
                    Rights::WRITE,
                    phase,
                )
                .with_detail(detail)
                .with_count(count)
                .into_event();
                event.sequence = sequence + index as u64;
                event.flags = clean_slate_capability::AUDIT_FLAG_INSTALL;
                event
            })
            .collect()
    }

    /// A refused start by `caller` of the installed app that would have run as `program`
    /// under its row (`package_refusal_event` in the kernel).
    fn package_refused(sequence: u64, caller: u64, program: u16) -> AuditEvent {
        let mut event = AuditEvent::new(
            AuditKind::Authorize,
            HolderId(caller),
            ResourceRef::process(caller, 1),
            Rights::empty(),
        )
        .refused(PolicyRefusal::GrantNotHeld)
        .with_count(1 << 16);
        event.handle = clean_slate_native_abi::spawn::app_with_program(0x5301, program);
        event.sequence = sequence;
        event
    }

    fn drain_into(
        reader: &mut AuditDrain,
        sink: &mut impl AuditSink,
        events: Vec<AuditEvent>,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        let mut script = Script::new(vec![events]);
        reader
            .drain(&mut script, sink, &mut |line: &str| {
                lines.push(String::from(line))
            })
            .expect("drain");
        lines
            .into_iter()
            .filter(|line| !line.contains(" appname ") && !line.contains(" install "))
            .collect()
    }

    /// #594: an installed program is printed by the name the ledger learned from its install
    /// record, in every line that names a program; one the ledger has no name for, by number.
    #[test]
    fn installed_programs_are_printed_by_the_name_the_ledger_learned() {
        let mut sink = LedgerSink(crate::ledger::LedgerIndex::new());
        let mut reader = AuditDrain::new();
        let mut events = install_events(1, 12, 12, b"greeter", 0x8000);
        let next = events.len() as u64 + 1;
        let mut summarised = denied(next + 1, 14).with_program(0x8000).with_count(5);
        summarised.flags = AUDIT_FLAG_REPEATS;
        events.extend([
            denied(next, 14).with_program(0x8000),
            summarised,
            AuditEvent::lost_by(next + 2, 3, HolderId(14), 0x8000),
            denied(next + 5, 15).with_program(0x8001),
        ]);
        let lines = drain_into(&mut reader, &mut sink, events);
        let at = |offset: u64| next + offset;
        assert_eq!(
            lines,
            [
                format!("[ADT ] #{} 14 noright audit", at(0)),
                format!("[ADT ] #{} prog=greeter", at(0)),
                format!("[ADT ] #{} 14 noright audit", at(1)),
                format!("[ADT ] #{} n=5", at(1)),
                format!("[ADT ] #{} prog=greeter", at(1)),
                format!("[ADT ] lost first={} missing=3 who=14", at(2)),
                format!("[ADT ] lost first={} prog=greeter", at(2)),
                format!("[ADT ] #{} 15 noright audit", at(5)),
                format!("[ADT ] #{} prog=32769", at(5)),
            ]
        );
        // A sink with no ledger: numbers, as before.
        let mut reader = AuditDrain::new();
        let mut events = install_events(1, 12, 12, b"greeter", 0x8000);
        events.push(denied(next, 14).with_program(0x8000));
        let lines = drain_into(&mut reader, &mut NoSink, events);
        assert_eq!(lines[1], format!("[ADT ] #{next} prog=32768"));
    }

    /// #594: the drain takes a name only as the ledger does (#561): never one that did not
    /// arrive whole from the installer, nor a built-in's; and a name of digits alone, which
    /// would read as a number, is printed as the program's own number.
    #[test]
    fn a_name_the_ledger_did_not_learn_is_never_printed() {
        for (name_actor, name, program) in [
            (13, &b"greeter"[..], 0x8000u16),
            (12, b"hello", 0x8001),
            (12, b"NSH", 0x8002),
            (12, b"12345", 0x8003),
        ] {
            let mut sink = LedgerSink(crate::ledger::LedgerIndex::new());
            let mut reader = AuditDrain::new();
            let mut events = install_events(1, 12, name_actor, name, program);
            let next = events.len() as u64 + 1;
            events.push(denied(next, 14).with_program(program));
            events.push(package_refused(next + 1, 9, program));
            let lines = drain_into(&mut reader, &mut sink, events);
            assert_eq!(
                lines[1..],
                [
                    format!("[ADT ] #{next} prog={program}"),
                    format!("[ADT ] #{} 9 nogrant process", next + 1),
                    format!("[ADT ] #{} package={program}", next + 1),
                ],
                "{name:?}"
            );
        }
    }

    /// #594: a refused start of an installed app names the app; a start refused for a grant the
    /// caller does not hold (no app word), a summarised refusal and any other record do not.
    #[test]
    fn a_refused_package_start_names_the_app() {
        let mut sink = LedgerSink(crate::ledger::LedgerIndex::new());
        let mut reader = AuditDrain::new();
        let mut events = install_events(1, 12, 12, b"netcheck", 0x8001);
        let next = events.len() as u64 + 1;
        let mut plain = package_refused(next + 1, 9, 0);
        plain.handle = 0;
        let mut repeated = package_refused(next + 2, 9, 0x8001).with_count(3);
        repeated.flags = AUDIT_FLAG_REPEATS;
        let mut other = denied(next + 3, 9);
        other.handle = package_refused(0, 9, 0x8001).handle;
        events.extend([package_refused(next, 9, 0x8001), plain, repeated, other]);
        let lines = drain_into(&mut reader, &mut sink, events);
        assert_eq!(
            lines,
            [
                format!("[ADT ] #{next} 9 nogrant process"),
                format!("[ADT ] #{next} package=netcheck"),
                format!("[ADT ] #{} 9 nogrant process", next + 1),
                format!("[ADT ] #{} 9 nogrant process", next + 2),
                format!("[ADT ] #{} n=3", next + 2),
                format!("[ADT ] #{} 9 noright audit", next + 3),
            ]
        );
        // Without the ledger's names: the number.
        let mut reader = AuditDrain::resume(next, 0);
        let lines = drain_into(
            &mut reader,
            &mut NoSink,
            vec![package_refused(next, 9, 0x8001)],
        );
        assert_eq!(lines[1], format!("[ADT ] #{next} package=32769"));
    }

    /// #561: an install prints its program, allowed grants and hash prefix, then its name.
    #[test]
    fn an_install_prints_its_number_grants_hash_and_name() {
        use clean_slate_native_abi::apps::{app_audit_words, InstallRecord};
        let record =
            InstallRecord::new(b"greeter", 0x8000, [1, 2, 3], 0b10, 0b10, 9, [0xAB; 32]).unwrap();
        let (words, count) = app_audit_words(&record, false);
        let lines: Vec<String> = words[..count]
            .iter()
            .enumerate()
            .map(|(index, &(phase, resource, detail, count))| {
                let mut access = AccessRecord::new(
                    HolderId(12),
                    0x5401,
                    ResourceClass::PersistentObject,
                    resource,
                    Rights::WRITE,
                    phase,
                )
                .with_detail(detail)
                .with_count(count);
                access.sequence = 40 + index as u64;
                format!("{}", AccessLine(&access))
            })
            .collect();
        assert_eq!(
            lines,
            [
                "[ADT ] #40 12 install 32768 allow=0x2 sha=abababababababab",
                "[ADT ] #41 12 appname @0 greeter",
            ]
        );
        let (words, _) = app_audit_words(&record, true);
        let head = AccessRecord::new(
            HolderId(12),
            0x5401,
            ResourceClass::PersistentObject,
            words[0].1,
            Rights::WRITE,
            words[0].0,
        )
        .with_detail(words[0].2)
        .with_count(words[0].3);
        assert!(format!("{}", AccessLine(&head)).contains(" remove 32768 "));
    }

    #[test]
    fn a_lookup_prints_once_its_name_has_arrived() {
        use clean_slate_capability::access::net_name_chunk_words;
        let name = b"downloads.example.org";
        let lookup = NetLookup {
            name_len: name.len() as u8,
            record_type: NetLookup::TYPE_A,
            answers: 1,
        };
        let (a0, a1) = net_name_chunk_words(&name[..16]);
        let (b0, b1) = net_name_chunk_words(&name[16..]);
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![
            net_access(1, NetAccessPhase::Lookup, 0, lookup.encode(), 2),
            net_access(2, NetAccessPhase::Name, a0, a1, 0),
            allowed(3, 4),
            net_access(4, NetAccessPhase::Name, b0, b1, 16),
        ]]);
        let (_, lines) = drain(&mut reader, &mut script);
        assert_eq!(
            lines,
            ["[ADT ] #1 12 lookup net downloads.example.org a=1 n=2"]
        );

        // A name cut off by the end of the drain is printed with what arrived, marked.
        let mut reader = AuditDrain::new();
        let mut script = Script::new(vec![vec![
            net_access(1, NetAccessPhase::Lookup, 0, lookup.encode(), 1),
            net_access(2, NetAccessPhase::Name, a0, a1, 0),
        ]]);
        let (_, lines) = drain(&mut reader, &mut script);
        assert_eq!(lines, ["[ADT ] #1 12 lookup net downloads.exampl~ a=1 n=1"]);
    }
}
