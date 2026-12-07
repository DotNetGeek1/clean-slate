//! #219 audit service: the default image's reader of the capability audit log.
//!
//! At start it reads the wall clock, then opens its audit store (`Grant::AuditStore`) and
//! verifies the persisted hash chain (stage D, `clean_slate_supervisor::audit_store`). The
//! boot's first instance, the one launched before any reader was handed a record, starts a new
//! boot in the store before its first read; a later instance of the same boot resumes from the
//! cursor the store holds, and does not print again what an earlier instance printed.
//!
//! It then drains the log through `CAP_AUDIT_READ` (12) with the handle its manifest row
//! grants, keeping each drain's records in the store before printing anything about them,
//! reports ready after the first drain, then drains once every [`AUDIT_DRAIN_PERIOD_NS`],
//! sleeping in `WORK_SET` `WAIT` until the deadline. On the stop notice (#374) it drains once
//! more, so what the log holds is in the store with its cursor, and exits. A refused read, a failed store request or
//! a failed clock or wait is a `FAIL` line and `ud2`, which init's restart policy handles like
//! any other service fault.
//!
//! #410: it also keeps the privacy ledger. After the chain is open it loads the ledger index
//! (`clean_slate_supervisor::ledger_store`), catching it up with the chain or rebuilding it,
//! adds each drain's kept records to it, and writes it every few drains and when it stops. It
//! serves the ledger port (`Grant::LedgerService`) between drains, answering each request at
//! once from the index and looking file names up in the home and `Documents/` name tables. An
//! index that cannot be opened is a `FAIL` line, and the port then answers `Unavailable`; the
//! chain is kept either way.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_AUDIT_READ;
use clean_slate_capability::{ResourceClass, AUDIT_EVENT_SIZE_BYTES, LEDGER_PORT_ID};
use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::ledger::LEDGER_DISCONNECT_OVERRUN;
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::service_ready::ServiceReadyResult;
use clean_slate_native_abi::status::is_status;
use clean_slate_native_abi::RecvKind;
use clean_slate_runtime::clock;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::{now, Deadline, Server, WorkSet};
use clean_slate_runtime::storage::{Directory, Folder};
use clean_slate_runtime::{process, Error, Kernel, Syscalls};
use clean_slate_service_fixtures::audit_service::{
    AuditServiceBootstrap, AUDIT_DRAIN_PERIOD_NS, AUDIT_SERVICE_BOOTSTRAP_ADDRESS,
};
use clean_slate_supervisor::audit_reader::{
    emit_line, format_drain_summary, AuditDrain, AuditLogSource, AuditReadBuffer, AuditSink,
    BusyDrains, DrainError, PersistFailure, AUDIT_READ_BATCH, AUDIT_STOP_BUSY_WAIT_NS,
};
use clean_slate_supervisor::audit_store::{
    is_file_name_record, worth_keeping, AuditStore, Damage, OpenReport,
};
use clean_slate_supervisor::ledger::{InstalledNames, LedgerIndex};
use clean_slate_supervisor::ledger_query::{
    answer, format_clear_recorded, format_cleared, FolderNames,
};
use clean_slate_supervisor::ledger_store::{serve_clear, LedgerSource, LedgerStore};

/// Nothing ever sets this bit, so a wait on it ends only at its deadline.
const WAIT_MASK: u32 = 1;
/// The stop notice's bit (#374).
const STOP_BIT: u32 = 1;
/// The ledger port's request and notice bits (#410).
const LEDGER_REQUEST_BIT: u32 = 2;
const LEDGER_NOTICE_BIT: u32 = 3;

/// The ledger index: 64 KiB, so it lives in the image's zeroed data rather than on the stack.
struct IndexCell(UnsafeCell<LedgerIndex>);

// SAFETY: the service is one thread, and `index` is its only accessor.
unsafe impl Sync for IndexCell {}

static INDEX: IndexCell = IndexCell(UnsafeCell::new(LedgerIndex::new()));

/// The ledger index. Called once, at start; the one reference is passed on from there.
fn index() -> &'static mut LedgerIndex {
    // SAFETY: one thread, and `_start` calls this once.
    unsafe { &mut *INDEX.0.get() }
}

struct KernelAuditLog {
    capability: u64,
}

impl AuditLogSource for KernelAuditLog {
    fn read(&mut self, since: u64, out: &mut AuditReadBuffer) -> Result<usize, u64> {
        let raw = Kernel.syscall(
            SYSCALL_NR_CAP_AUDIT_READ,
            [
                self.capability,
                since,
                out.as_mut_ptr() as u64,
                AUDIT_READ_BATCH as u64,
                0,
                0,
            ],
        );
        if is_status(raw) {
            return Err(raw);
        }
        Ok(raw as usize)
    }
}

/// Keeps every record worth keeping in the store, with its wall-clock time, and adds them to
/// the ledger index (#410).
struct StoreSink {
    store: AuditStore,
    boot_epoch_ns: Option<u64>,
    reader: u64,
    store_id: u64,
    index: &'static mut LedgerIndex,
    /// `None` when the index could not be opened.
    ledger: Option<LedgerStore>,
    /// Where the lines for allowed clears go (#642).
    console: Console,
}

impl AuditSink for StoreSink {
    fn persist(
        &mut self,
        batch: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
        next_since: u64,
    ) -> Result<(), Error> {
        let (reader, store) = (self.reader, self.store_id);
        let keep = |event: &[u8; AUDIT_EVENT_SIZE_BYTES]| worth_keeping(event, reader, store);
        // #649/#665: a request the kernel's queue had no room for fails `WouldBlock` (`EAGAIN`
        // at submit; never the store's own `ENOSPC`, which ends the service). The store's
        // header moves only once its commit is done, so the next drain appends the same
        // records again over whatever this one staged.
        self.store
            .append(&mut Kernel, batch, keep, self.boot_epoch_ns, next_since)?;
        // #642: the kernel's allowed clears, which the drain prints no line for, once kept.
        let console = self.console;
        for event in batch.iter().filter(|event| keep(event)) {
            format_clear_recorded(event, &mut |line: &str| {
                let _ = console.send(&mut Kernel, line.as_bytes());
            });
        }
        let Some(ledger) = self.ledger.as_mut() else {
            return Ok(());
        };
        let boot = self.store.header().boot;
        // #625: file name records go to the index, never to the store.
        let index_keeps =
            |event: &[u8; AUDIT_EVENT_SIZE_BYTES]| keep(event) || is_file_name_record(event);
        self.index
            .apply_kept(batch, index_keeps, self.boot_epoch_ns, boot);
        // #649: the batch is in the store now and must not be appended again; an index write
        // with no room in the queue keeps its changes for the next drain's write.
        match ledger.after_drain(&mut Kernel, self.index, self.store.header(), false) {
            Ok(_) | Err(Error::WouldBlock) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The ledger's names (#594): the drain prints installed programs by them.
    fn installed_names(&self) -> Option<&InstalledNames> {
        self.ledger.as_ref().map(|_| self.index.installed_names())
    }
}

impl StoreSink {
    /// Writes the index if it is behind the chain (at stop).
    fn flush_ledger(&mut self) -> Result<(), Error> {
        match self.ledger.as_mut() {
            Some(ledger) => ledger
                .after_drain(&mut Kernel, self.index, self.store.header(), true)
                .map(drop),
            None => Ok(()),
        }
    }
}

/// The ledger port (#410): its serve capability and the home and Documents folders' handles
/// it names files through (#509), and the apps folder's (#561).
struct LedgerPort {
    server: Server,
    home_names: u64,
    documents_names: u64,
    apps_names: u64,
}

impl LedgerPort {
    /// Lists `folder` for the ledger's file names, calling `visit` on each child until it
    /// returns false; false when the folder cannot be listed. Home's capability reaches
    /// Documents too; Documents' alone reaches nothing of home's, so it names nothing a walk
    /// from home needs. #561: the apps folder is reached through its own handle alone.
    fn list(&self, folder: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool) -> bool {
        let handle = if folder == APPS_DIRECTORY_ID {
            self.apps_names
        } else if folder == DOCUMENTS_DIRECTORY_ID && self.documents_names != 0 {
            // #573: the Documents folder by its fixed id, through its own capability.
            self.documents_names
        } else if self.home_names != 0 {
            self.home_names
        } else {
            self.documents_names
        };
        if handle == 0 {
            return false;
        }
        let mut entries = Folder::new(handle, folder).entries();
        while let Some(entry) = entries.next(&mut Kernel) {
            match entry {
                Ok(child) if !visit(&child) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// #573: after a drain, walks the app folders whose files had new activity, so such a file
    /// deleted or replaced later is still shown by the name it had. Says what it learned, how
    /// many children it listed and how long it took, in one line, when it learned a name. Since
    /// #625 a file's create, rename or removal record carries its name already, so a file made
    /// and replaced before this walk is named without it.
    fn learn_names(&self, sink: &mut StoreSink, emit: &mut impl FnMut(&str)) {
        if sink.ledger.is_none() || !sink.index.wants_names() {
            return;
        }
        let started = now(&mut Kernel).unwrap_or(0);
        let mut listed = 0u64;
        let mut names = FolderNames::new(|folder, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            self.list(folder, &mut |child| {
                listed += 1;
                visit(child)
            })
        });
        let learned = sink.index.learn_names(&mut names);
        if learned > 0 {
            let ms = now(&mut Kernel).unwrap_or(started).saturating_sub(started) / 1_000_000;
            emit_line(
                emit,
                format_args!("[ADT ] ledger names learned={learned} listed={listed} ms={ms}"),
            );
        }
    }

    /// Answers every queued request; a client whose queue is full is disconnected. #624: a
    /// clear of kept names (which the kernel recorded as the request was received) is carried
    /// out on the index, which is written at once, and said on the console without names.
    fn serve(&self, sink: &mut StoreSink, emit: &mut impl FnMut(&str)) {
        while let Ok(Some(record)) = self.server.recv(&mut Kernel) {
            if record.kind != RecvKind::Request {
                continue;
            }
            let connection = record.envelope.connection;
            let mut overrun = false;
            let mut post = |frame: &[u8; 64]| match self.server.post(&mut Kernel, connection, frame)
            {
                Ok(()) => true,
                Err(Error::WouldBlock) => {
                    overrun = true;
                    false
                }
                Err(_) => false,
            };
            let served = serve_clear(
                &mut Kernel,
                sink.ledger.as_mut(),
                sink.index,
                sink.store.header(),
                &record.frame,
                record.envelope.rights,
            );
            if let Some(served) = served {
                if let Some(cleared) = served.cleared {
                    format_cleared(&cleared, emit);
                }
                // A failed write keeps everything unwritten for the next write (the next clear
                // or the next periodic write) and is answered `Unavailable`.
                if let Some(error) = served.write_failed {
                    emit_line(
                        emit,
                        format_args!("[ADT ] FAIL ledger write status={:#x}", status(error)),
                    );
                }
                post(&served.answer);
            } else {
                let index = sink.ledger.as_ref().map(|_| &*sink.index);
                let mut names = FolderNames::new(|folder, visit| self.list(folder, visit));
                answer(index, &record.frame, &mut names, post);
            }
            if overrun {
                let _ = self
                    .server
                    .disconnect(&mut Kernel, connection, LEDGER_DISCONNECT_OVERRUN);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let bootstrap = unsafe { *(AUDIT_SERVICE_BOOTSTRAP_ADDRESS as *const AuditServiceBootstrap) };
    let console = Console::new(bootstrap.console_capability);
    let mut log = KernelAuditLog {
        capability: bootstrap.audit_capability,
    };
    let Ok(work_set) = WorkSet::create(&mut Kernel) else {
        fail(console, b"[ADT ] FAIL WORK_SET CREATE refused");
    };
    let stop = process::StopNotice::bind(&mut Kernel, work_set, STOP_BIT);
    let mut emit = |line: &str| {
        let _ = console.send(&mut Kernel, line.as_bytes());
    };

    let Ok(boot_epoch_ns) = boot_epoch() else {
        fail(console, b"[ADT ] FAIL CLOCK failed");
    };
    match boot_epoch_ns {
        Some(epoch) => {
            let time = clock::WallTime::from_unix_ns(epoch).civil();
            emit_line(
                &mut emit,
                format_args!(
                    "[ADT ] wall boot={:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    time.year, time.month, time.day, time.hour, time.minute, time.second
                ),
            );
        }
        None => emit("[ADT ] wall none"),
    }

    let directory = Directory::new(bootstrap.store_capability, bootstrap.store_directory_id);
    // #686: a loss is said before the removal is committed, so none is ever durable unsaid.
    let opened = AuditStore::open_reporting(&mut Kernel, directory, |name, damage, bytes| {
        report_loss(name, damage, bytes, &mut emit)
    });
    let (mut store, report) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            emit_line(
                &mut emit,
                format_args!("[ADT ] FAIL store open status={:#x}", status(error)),
            );
            process::abort();
        }
    };
    report_damage(&report, &mut emit);
    // The boot's first instance (no reader handed a record yet) starts a boot in the store
    // before it reads, so a later instance that finds the log read knows the store's cursor is
    // this boot's. A store that cannot be this boot's (never started one, or a cursor past what
    // the log handed out) is started afresh too.
    let printed_through = bootstrap.log_read_through;
    let header = *store.header();
    let resume = printed_through > 0
        && header.boot > 0
        && header.next_since <= printed_through.saturating_add(1);
    let drain = if resume {
        AuditDrain::resume(header.next_since, printed_through)
    } else {
        if let Err(error) = store.begin_boot(&mut Kernel) {
            emit_line(
                &mut emit,
                format_args!("[ADT ] FAIL store boot status={:#x}", status(error)),
            );
            process::abort();
        }
        AuditDrain::resume(1, printed_through)
    };
    let header = *store.header();
    emit_line(
        &mut emit,
        format_args!(
            "[ADT ] store boot={} segment={} records={} verified={}",
            header.boot, header.segment, header.records, report.verified
        ),
    );
    if resume {
        emit_line(
            &mut emit,
            format_args!(
                "[ADT ] store resumed next={} printed={}",
                header.next_since, printed_through
            ),
        );
    }
    let index = index();
    let ledger = match LedgerStore::open(&mut Kernel, directory, store.header(), index) {
        Ok((ledger, source)) => {
            let (how, records) = match source {
                LedgerSource::Index => ("index", 0),
                LedgerSource::CaughtUp(records) => ("caught-up", records),
                LedgerSource::Rebuilt(records) => ("rebuilt", records),
            };
            emit_line(
                &mut emit,
                format_args!(
                    "[ADT ] ledger apps={} source={how} records={records} unfiled={}",
                    index.apps().len(),
                    index.unfiled
                ),
            );
            Some(ledger)
        }
        Err(error) => {
            emit_line(
                &mut emit,
                format_args!("[ADT ] FAIL ledger open status={:#x}", status(error)),
            );
            None
        }
    };
    let mut sink = StoreSink {
        store,
        boot_epoch_ns,
        reader: bootstrap.self_pid,
        store_id: bootstrap.store_directory_id,
        index,
        ledger,
        console,
    };
    // The port is there when the row holds `Grant::LedgerService`; without it the service
    // keeps the index and answers no one.
    let port = Server::find(&mut Kernel, ResourceClass::Ledger, LEDGER_PORT_ID)
        .ok()
        .filter(|server| {
            server
                .bind_wake(&mut Kernel, work_set, LEDGER_REQUEST_BIT, LEDGER_NOTICE_BIT)
                .is_ok()
        })
        .map(|server| LedgerPort {
            server,
            home_names: bootstrap.home_names_capability,
            documents_names: bootstrap.documents_names_capability,
            apps_names: bootstrap.apps_names_capability,
        });
    let port_mask = if port.is_some() {
        (1 << LEDGER_REQUEST_BIT) | (1 << LEDGER_NOTICE_BIT)
    } else {
        0
    };

    let mut drain = drain;
    let mut first = true;
    let mut stopping = false;
    let mut busy = BusyDrains::default();
    loop {
        let drained = if stopping {
            // #649: the stop's drain waits a little for room in the store's queue.
            let mut wait = || {
                if let Ok(at) = now(&mut Kernel) {
                    let deadline = Deadline::after(at, AUDIT_STOP_BUSY_WAIT_NS);
                    let _ = work_set.sleep_until(&mut Kernel, WAIT_MASK, deadline);
                }
            };
            drain.drain_at_stop(&mut log, &mut sink, &mut emit, &mut wait)
        } else {
            drain.drain(&mut log, &mut sink, &mut emit)
        };
        let summary = match drained {
            Ok(summary) => {
                busy.kept();
                Some(summary)
            }
            Err(DrainError::Read(_)) => fail(console, b"[ADT ] FAIL CAP_AUDIT_READ refused"),
            Err(DrainError::Persist(error)) => match busy.failed(error) {
                PersistFailure::Abort => {
                    emit_line(
                        &mut emit,
                        format_args!("[ADT ] FAIL store write status={:#x}", status(error)),
                    );
                    process::abort();
                }
                PersistFailure::RetryAndReport(drains) => {
                    emit_line(
                        &mut emit,
                        format_args!("[ADT ] FAIL store busy drains={drains}"),
                    );
                    None
                }
                PersistFailure::Retry => None,
            },
        };
        // #649: with no room in the store's queue the drain keeps the batch it read, and the
        // next drain persists it before reading more. A stop waits only a bounded time.
        let kept = summary.is_some();
        let summary = summary.unwrap_or_default();
        if kept && (first || summary.printed_anything()) {
            format_drain_summary(&summary, &mut emit);
        }
        if kept && first {
            first = false;
            if process::report_ready(&mut Kernel, summary.records) != ServiceReadyResult::Accepted {
                fail(console, b"[ADT ] FAIL SERVICE_READY refused");
            }
        }
        // #573: after the ready report, and never on the stopping drain.
        if kept && !stopping {
            if let Some(port) = port.as_ref() {
                port.learn_names(&mut sink, &mut emit);
            }
        }
        if stopping && !kept {
            emit_line(&mut emit, format_args!("[ADT ] FAIL store busy at stop"));
            process::exit();
        }
        if stopping {
            // #374: that drain was the last. Every record it read is in the store, and the
            // store's cursor with them, so the next boot's instance verifies a chain with no
            // gap and does not read the same records again. The ledger index follows it, so
            // the next boot uses it as it is.
            if let Err(error) = sink.flush_ledger() {
                emit_line(
                    &mut emit,
                    format_args!("[ADT ] FAIL ledger write status={:#x}", status(error)),
                );
            }
            let header = *sink.store.header();
            emit_line(
                &mut emit,
                format_args!(
                    "[ADT ] stopped records={} next={}",
                    header.records, header.next_since
                ),
            );
            process::exit();
        }
        let Ok(start) = now(&mut Kernel) else {
            fail(console, b"[ADT ] FAIL WORK_SET NOW failed");
        };
        let deadline = Deadline::after(start, AUDIT_DRAIN_PERIOD_NS);
        // Until the next drain is due: answer the ledger port as requests come.
        loop {
            let mask = WAIT_MASK | stop.mask() | port_mask;
            match work_set.sleep_until(&mut Kernel, mask, deadline) {
                Ok(ready) => stopping = stop.asked(ready),
                Err(_) => fail(console, b"[ADT ] FAIL WORK_SET WAIT failed"),
            }
            if let Some(port) = port.as_ref() {
                port.serve(&mut sink, &mut emit);
            }
            let Ok(at) = now(&mut Kernel) else {
                fail(console, b"[ADT ] FAIL WORK_SET NOW failed");
            };
            if stopping || at >= deadline.raw() {
                break;
            }
        }
    }
}

/// The boot's epoch, the Unix time at monotonic 0, or `None` when the boot has no wall clock.
/// Records carry monotonic timestamps; the epoch plus one is the record's wall-clock time.
fn boot_epoch() -> Result<Option<u64>, Error> {
    let before = clock::monotonic(&mut Kernel)?;
    Ok(clock::wall(&mut Kernel)?.map(|wall| wall.unix_ns().saturating_sub(before)))
}

/// What a damage is called on the console, and the record it was found at (0 but for `chain`).
fn damage_words(damage: Damage) -> (&'static str, u64) {
    match damage {
        Damage::Header => ("header", 0),
        Damage::Length => ("length", 0),
        Damage::Chain(record) => ("chain", record),
        Damage::Link => ("link", 0),
    }
}

/// #686: a damaged segment about to be removed, since `audit.bad` already holds one. Two lines,
/// each within `AUDIT_LINE_MAX_BYTES` at a segment's largest (`at=2047`, `bytes=1048576`).
fn report_loss(name: &[u8], damage: Damage, bytes: u64, emit: &mut impl FnMut(&str)) {
    let name = core::str::from_utf8(name).unwrap_or("segment");
    let (what, at) = damage_words(damage);
    emit_line(
        emit,
        format_args!("[ADT ] FAIL {name} damaged {what} at={at}; audit.bad held"),
    );
    emit_line(
        emit,
        format_args!("[ADT ] FAIL LOST EVIDENCE {name} removed bytes={bytes}"),
    );
}

fn report_damage(report: &OpenReport, emit: &mut impl FnMut(&str)) {
    for (name, damage, lost) in [
        ("audit.old", report.old_damage, report.old_lost),
        ("audit.log", report.log_damage, report.log_lost),
    ] {
        // A lost segment was reported before its removal (`report_loss`).
        let (Some(damage), None) = (damage, lost) else {
            continue;
        };
        let (what, at) = damage_words(damage);
        emit_line(
            emit,
            format_args!("[ADT ] FAIL {name} damaged {what} at={at}; kept as audit.bad"),
        );
    }
    // #665: not damage, but said: the last commit was interrupted and open finished it.
    if let Some(records) = report.finished_commit {
        emit_line(
            emit,
            format_args!("[ADT ] store finished an interrupted commit records={records}"),
        );
    }
    // #665 review N1: the finish's length commit was refused; the next commit makes it durable.
    if let Some(error) = report.finish_pending {
        emit_line(
            emit,
            format_args!(
                "[ADT ] store finish commit pending status={:#x}",
                status(error)
            ),
        );
    }
}

fn status(error: Error) -> u64 {
    match error {
        Error::Failed(status) => status,
        Error::Gone => clean_slate_native_abi::status::STATUS_ESTALE,
        Error::TimedOut => clean_slate_native_abi::status::STATUS_ETIMEDOUT,
        Error::WouldBlock => clean_slate_native_abi::status::STATUS_EAGAIN,
    }
}

fn fail(console: Console, line: &[u8]) -> ! {
    let _ = console.send(&mut Kernel, line);
    process::abort();
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    process::abort();
}
