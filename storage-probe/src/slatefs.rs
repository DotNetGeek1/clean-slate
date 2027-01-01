//! #550 (P8): the probe's roles on a SlateFS volume, for the `test-slatefs-service` lane and the
//! memory gate's run with real programs. What each role checks, how it reports and what it asks the
//! test kernel for is the contract in `clean_slate_service_fixtures::slatefs_lane`; this is its
//! client side.
//!
//! Every request is a v2 one through `StorageV2` with the process's one `WriteCounter`, but for the
//! re-sends of `restart` and the v1 requests of `v1`, of which the service serves the reads.

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_GRANT;
use clean_slate_capability::Rights;
use clean_slate_native_abi::directory::FOLDER_ID_BASE;
use clean_slate_native_abi::object::{FolderEntryKind, FolderRecord, FOLDER_LIST_RECORDS};
use clean_slate_native_abi::status::{
    is_status, STATUS_EACCES, STATUS_EAGAIN, STATUS_EINVAL, STATUS_EIO, STATUS_ENOSPC,
    STATUS_ESTALE, STATUS_ETIMEDOUT,
};
use clean_slate_native_abi::storage_v2::{
    V2Record, V2Status, V2_LIST_MAX_RESULTS, V2_MAX_SLICE_BYTES, V2_NAME_MAX, V2_NO_REVISION_CHECK,
};
use clean_slate_runtime::buffer::SharedBuffer;
use clean_slate_runtime::port::{self, Deadline, WorkSet};
use clean_slate_runtime::storage::{Folder, Object, StorageV2, V2Reply, V2Target, WriteCounter};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_service_fixtures::slatefs_lane::*;

const ANY: u64 = V2_NO_REVISION_CHECK;
const FILE: FolderEntryKind = FolderEntryKind::File;
const FOLDER: FolderEntryKind = FolderEntryKind::Folder;
/// An epoch no object of a lane's disk has.
const NO_EPOCH: u64 = 1 << 40;

/// The content numbers of [`slate_byte`].
const LARGE: u8 = 0;
const LINKED: u8 = 1;
const LONG_NAMED: u8 = 2;
const MOVED: u8 = 3;
const OWN: u8 = 4;
const STREAMED: u8 = 5;
const FILLING: u8 = 6;

/// `fill` stops here if it never finds the disk full: no lane's disk is larger.
const FILL_BYTES_MAX: u64 = 64 * 1024 * 1024;
/// The additions of one unit of `compute`: 0.2 ms natively on the PC this was written on, and about
/// 2 ms in the guest there (Q3's first run: 6,416 units in 14.2 s, for 28.3e9 ticks).
const UNIT_STEPS: u64 = 1_000_000;

type Checked<T = ()> = Result<T, SlateFailure>;

/// Runs the role in `page`, reports its verdict and says whether it passed.
pub fn run<S: Syscalls>(sys: &mut S, page: &SlateProbeBootstrap) -> bool {
    let mut lane = Lane {
        sys,
        step: SlateStep::Setup,
        busy: 0,
    };
    let ran = match SlateRole::from_code(page.role) {
        Some(role) => lane.run(role, page).map(|()| role),
        None => Err(lane.wrong(page.role)),
    };
    if ran.is_ok() {
        lane.figure(SlateFigure::BusyRetries, lane.busy);
    }
    lane.report(match ran {
        Ok(role) => SlateReport::Passed(role),
        Err(failure) => SlateReport::Failed(failure),
    });
    ran.is_ok()
}

/// What an answer said, without its output, which is in the slice the next request uses.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Answer {
    status: V2Status,
    generation: u64,
    len: usize,
}

impl Answer {
    fn of(reply: V2Reply<'_>) -> Self {
        Self {
            status: reply.status,
            generation: reply.generation,
            len: reply.output.len(),
        }
    }
}

/// The object of an answer that is one record.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Made {
    target: V2Target,
    revision: u64,
    generation: u64,
}

/// The slice of a request that moves the most data, and that data.
struct Buffers {
    slice: SharedBuffer,
    data: SharedBuffer,
}

/// The process: its kernel, the step it is at and how often it was told to try again.
struct Lane<'s, S> {
    sys: &'s mut S,
    step: SlateStep,
    busy: u64,
}

impl<S: Syscalls> Lane<'_, S> {
    fn run(&mut self, role: SlateRole, page: &SlateProbeBootstrap) -> Checked {
        self.enter(SlateStep::Setup);
        let writes = WriteCounter::new();
        let handle = page.probe.folder_handle;
        // The capability's own fixed ID, with epoch 0: the service knows its folder's.
        let root = V2Target {
            id: page.probe.folder_id,
            epoch: 0,
        };
        let mut buffers = self.buffers()?;
        let done = StorageV2::with_write_counter(
            handle,
            &mut buffers.slice,
            0,
            V2_MAX_SLICE_BYTES,
            &writes,
        )
        .map_err(|error| self.failed(error))
        .and_then(|mut client| {
            let data = &mut buffers.data;
            match role {
                SlateRole::Basic => self.basic(&mut client, data, root),
                SlateRole::Scope => self.scope(&mut client, root),
                SlateRole::Restart => self.restart(&mut client, data, handle, root),
                SlateRole::ChangedDisk => self.changed_disk(&mut client, root),
                SlateRole::Reread => self.reread(&mut client, root),
                SlateRole::Refused => self.refused(&mut client, root),
                SlateRole::Damage => self.damage(&mut client, root),
                SlateRole::OneRequest => self.one_request(&mut client, root),
                SlateRole::LeaveTemporary => self.leave_temporary(&mut client, data, root),
                SlateRole::V1 => self.v1(&mut client, handle, root),
                SlateRole::Faults => self.faults(&mut client, &writes, root),
                SlateRole::Session => self.session(&mut client, data, root, page.probe.self_pid),
                SlateRole::ListAll => self.list_all(&mut client, root),
                SlateRole::Stream => self.stream(&mut client, data, root, page.probe.self_pid),
                SlateRole::Peer => self.peer(&mut client, data, root, page.probe.self_pid),
                SlateRole::Compute => self.compute(),
                SlateRole::Holder => self.holder(&mut client, data, root),
                SlateRole::Fill => self.fill(&mut client, data, root),
            }
        });
        // A session that waits must not keep others from starting: the kernel has 32 buffers for all.
        self.release(buffers);
        done?;
        if matches!(role, SlateRole::Session | SlateRole::Holder) {
            self.enter(SlateStep::Release);
            self.ask(SlateAsk::Release, 0)?;
        }
        Ok(())
    }

    // --- The kernel -----------------------------------------------------------------------

    fn call(&mut self, call: SlateCall) -> u64 {
        let (check, argument) = call.encode();
        self.sys.syscall(
            SYSCALL_NR_CAP_GRANT,
            [SLATE_SUBOP_LANE_CHECK, check, argument, 0, 0, 0],
        )
    }

    fn report(&mut self, report: SlateReport) {
        self.call(SlateCall::Report(report));
    }

    fn figure(&mut self, figure: SlateFigure, value: u64) {
        self.report(SlateReport::Figure(figure, value));
    }

    fn enter(&mut self, step: SlateStep) {
        self.step = step;
        self.report(SlateReport::Step(step));
    }

    fn fail(&self, detail: SlateDetail) -> SlateFailure {
        SlateFailure {
            step: self.step,
            detail,
        }
    }

    fn wrong(&self, value: u64) -> SlateFailure {
        self.fail(SlateDetail::Value(value))
    }

    fn failed(&self, error: Error) -> SlateFailure {
        self.fail(SlateDetail::Status(status_of(error)))
    }

    /// Asks until the kernel has done it; its value.
    fn ask(&mut self, ask: SlateAsk, argument: u64) -> Checked<u64> {
        let until = self.now()?.saturating_add(SLATE_ASK_LIMIT_NS);
        loop {
            match self.call(SlateCall::Ask(ask, argument)) {
                STATUS_EAGAIN if self.now()? < until => self.sleep(SLATE_ASK_PAUSE_NS)?,
                STATUS_EAGAIN => return Err(self.failed(Error::TimedOut)),
                status if is_status(status) => {
                    return Err(self.fail(SlateDetail::Status(status)));
                }
                value => return Ok(value),
            }
        }
    }

    fn quiet(&mut self) -> Checked {
        self.enter(SlateStep::Quiet);
        self.ask(SlateAsk::Quiet, 0).map(drop)
    }

    /// Monotonic nanoseconds.
    fn now(&mut self) -> Checked<u64> {
        port::now(self.sys).map_err(|error| self.failed(error))
    }

    fn sleep(&mut self, ns: u64) -> Checked {
        let until = self.now()?.saturating_add(ns);
        while self.now()? < until {
            // The kernel has 16 work sets for all programs: one is held only for the sleep, and with
            // none free the clock is looked at again.
            if let Ok(set) = WorkSet::create(self.sys) {
                let slept = set.sleep_until(self.sys, 1, Deadline::at(until));
                let _ = set.destroy(self.sys);
                slept.map_err(|error| self.failed(error))?;
            }
        }
        Ok(())
    }

    /// `send`, again while the kernel's queue is busy, up to the limit. The answer or the error it
    /// ends with.
    fn send<T>(
        &mut self,
        mut send: impl FnMut(&mut S) -> Result<T, Error>,
    ) -> Checked<Result<T, Error>> {
        let mut until = None;
        loop {
            let sent = send(self.sys);
            if !matches!(sent, Err(Error::WouldBlock)) {
                return Ok(sent);
            }
            self.busy += 1;
            let now = self.now()?;
            if now >= *until.get_or_insert(now.saturating_add(SLATE_RETRY_LIMIT_NS)) {
                return Ok(sent);
            }
            self.sleep(SLATE_RETRY_NS)?;
        }
    }

    /// Both buffers or neither: programs that each held one and waited for another would wait for
    /// ever.
    fn buffers(&mut self) -> Checked<Buffers> {
        let both = self.send(|sys| {
            let busy = |error| match error {
                Error::Failed(STATUS_ENOSPC) => Error::WouldBlock,
                other => other,
            };
            let slice = SharedBuffer::allocate(sys, V2_MAX_SLICE_BYTES).map_err(busy)?;
            match SharedBuffer::allocate(sys, SLATE_REQUEST_BYTES) {
                Ok(data) => Ok(Buffers { slice, data }),
                Err(error) => {
                    let _ = slice.release(sys);
                    Err(busy(error))
                }
            }
        })?;
        both.map_err(|error| self.failed(error))
    }

    fn release(&mut self, buffers: Buffers) {
        let _ = buffers.slice.release(self.sys);
        let _ = buffers.data.release(self.sys);
    }

    // --- Requests ------------------------------------------------------------------------

    fn answer(&mut self, mut send: impl FnMut(&mut S) -> Result<Answer, Error>) -> Checked<Answer> {
        self.send(&mut send)?.map_err(|error| self.failed(error))
    }

    /// A request answered `Ok`; every answer that is carries the volume's generation.
    fn done(&mut self, send: impl FnMut(&mut S) -> Result<Answer, Error>) -> Checked<Answer> {
        let answer = self.answer(send)?;
        self.succeeded(answer)?;
        Ok(answer)
    }

    fn succeeded(&self, answer: Answer) -> Checked {
        self.expect(answer, V2Status::Ok)?;
        if answer.generation == 0 {
            return Err(self.wrong(0));
        }
        Ok(())
    }

    /// A request answered `wanted` with nothing returned.
    fn refusal(
        &mut self,
        wanted: V2Status,
        send: impl FnMut(&mut S) -> Result<Answer, Error>,
    ) -> Checked<Answer> {
        let answer = self.answer(send)?;
        self.expect(answer, wanted)?;
        if answer.len != 0 {
            return Err(self.wrong(answer.len as u64));
        }
        Ok(answer)
    }

    fn expect(&self, answer: Answer, wanted: V2Status) -> Checked {
        if answer.status == wanted {
            return Ok(());
        }
        Err(self.fail(SlateDetail::Answer {
            got: answer.status,
            wanted,
        }))
    }

    /// A request answered with the one record of `name`, a `kind` of `size` bytes.
    fn record(
        &mut self,
        (name, kind, size): (&[u8], FolderEntryKind, u64),
        mut send: impl FnMut(&mut S, &mut dyn FnMut(V2Reply<'_>) -> Answer) -> Result<Answer, Error>,
    ) -> Checked<Made> {
        let mut made = None;
        let answer = self.done(|sys| {
            send(sys, &mut |reply| {
                made = V2Record::decode(reply.output)
                    .filter(|(record, len)| {
                        *len == reply.output.len()
                            && (record.name, record.kind, record.size) == (name, kind, size)
                    })
                    .map(|(record, _)| (target_of(&record), record.revision));
                Answer::of(reply)
            })
        })?;
        let (target, revision) = made.ok_or(self.wrong(answer.len as u64))?;
        Ok(Made {
            target,
            revision,
            generation: answer.generation,
        })
    }

    fn lookup(
        &mut self,
        client: &mut StorageV2<'_>,
        folder: V2Target,
        wanted: (&[u8], FolderEntryKind, u64),
    ) -> Checked<Made> {
        self.record(wanted, |sys, take| {
            client.lookup(sys, folder, wanted.0).map(take)
        })
    }

    fn absent(&mut self, client: &mut StorageV2<'_>, folder: V2Target, name: &[u8]) -> Checked {
        self.refusal(V2Status::NotFound, |sys| {
            client.lookup(sys, folder, name).map(Answer::of)
        })
        .map(drop)
    }

    fn create(
        &mut self,
        client: &mut StorageV2<'_>,
        folder: V2Target,
        name: &[u8],
        kind: FolderEntryKind,
    ) -> Checked<Made> {
        self.record((name, kind, 0), |sys, take| {
            match kind {
                FILE => client.create_file(sys, folder, name, ANY),
                FOLDER => client.create_folder(sys, folder, name, ANY),
            }
            .map(take)
        })
    }

    fn remove(&mut self, client: &mut StorageV2<'_>, folder: V2Target, name: &[u8]) -> Checked {
        self.done(|sys| client.remove(sys, folder, name, ANY).map(Answer::of))?;
        self.absent(client, folder, name)
    }

    /// Writes the first `len` bytes of content `number`, the largest requests first.
    fn write(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        file: V2Target,
        number: u8,
        len: u64,
    ) -> Checked {
        let mut offset = 0;
        while offset < len {
            let count = (len - offset).min(data.len() as u64);
            let written = self.write_piece(client, data, file, number, (offset, count))?;
            self.succeeded(written)?;
            offset += count;
        }
        Ok(())
    }

    /// One request that writes `count` bytes of content `number` at `offset`, and its answer.
    fn write_piece(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        file: V2Target,
        number: u8,
        (offset, count): (u64, u64),
    ) -> Checked<Answer> {
        let bytes = &mut data.bytes()[..count as usize];
        for (at, byte) in (offset..).zip(bytes.iter_mut()) {
            *byte = slate_byte(number, at);
        }
        self.answer(|sys| {
            client
                .write_at(sys, file, offset, bytes, ANY)
                .map(Answer::of)
        })
    }

    /// Reads all of `file`: content `number` up to `len`, then zeros up to `end`, and there it ends.
    /// A failure's value is the first wrong offset.
    fn read(
        &mut self,
        client: &mut StorageV2<'_>,
        file: V2Target,
        number: u8,
        len: u64,
        end: u64,
    ) -> Checked {
        let mut offset = 0;
        loop {
            // The request that finds the end asks for bytes past it.
            let wanted = SLATE_REQUEST_BYTES as u64;
            let mut wrong = None;
            let read = self.done(|sys| {
                client.read_at(sys, file, offset, wanted).map(|reply| {
                    wrong = (offset..).zip(reply.output).find_map(|(at, byte)| {
                        let right = match at {
                            at if at < len => slate_byte(number, at),
                            _ => 0,
                        };
                        (at >= end || *byte != right).then_some(at)
                    });
                    Answer::of(reply)
                })
            })?;
            if let Some(at) = wrong {
                return Err(self.wrong(at));
            }
            offset += read.len as u64;
            if (read.len as u64) < wanted {
                break;
            }
        }
        if offset != end {
            return Err(self.wrong(offset));
        }
        Ok(())
    }

    /// Gives `each` every child of `folder` in order, `limit` a request, and returns how many there
    /// are. `each` says whether the child of that index is right; a failure's value is its index.
    fn list(
        &mut self,
        client: &mut StorageV2<'_>,
        folder: V2Target,
        limit: u64,
        mut each: impl FnMut(u64, &V2Record<'_>) -> bool,
    ) -> Checked<u64> {
        let mut last = [0u8; V2_NAME_MAX];
        let mut last_len = 0;
        let mut count = 0;
        loop {
            let after = last;
            let mut wrong = false;
            let page = self.done(|sys| {
                client
                    .list(sys, folder, &after[..last_len], limit, ANY)
                    .map(|reply| {
                        let mut records = reply.output;
                        while !records.is_empty() && !wrong {
                            match V2Record::decode(records) {
                                Some((record, len)) if each(count, &record) => {
                                    last_len = record.name.len();
                                    last[..last_len].copy_from_slice(record.name);
                                    records = &records[len..];
                                    count += 1;
                                }
                                _ => wrong = true,
                            }
                        }
                        Answer::of(reply)
                    })
            })?;
            if wrong {
                return Err(self.wrong(count));
            }
            if page.len == 0 {
                return Ok(count);
            }
        }
    }

    /// `folder` holds exactly `children`, in this order.
    fn children(
        &mut self,
        client: &mut StorageV2<'_>,
        folder: V2Target,
        children: &[(&[u8], FolderEntryKind, u64)],
    ) -> Checked {
        // Two a request, so that the cursor is used.
        let count = self.list(client, folder, 2, |at, record| {
            children.get(at as usize) == Some(&(record.name, record.kind, record.size))
        })?;
        if count != children.len() as u64 {
            return Err(self.wrong(count));
        }
        Ok(())
    }

    // --- Q1 and Q5 -----------------------------------------------------------------------

    fn basic(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
    ) -> Checked {
        self.enter(SlateStep::List);
        self.children(client, root, &[])?;
        self.enter(SlateStep::CreateFolder);
        let folder = self
            .create(client, root, SLATE_BASIC_FOLDER, FOLDER)?
            .target;
        self.children(client, root, &[(SLATE_BASIC_FOLDER, FOLDER, 0)])?;

        self.enter(SlateStep::CreateFile);
        let large = self.create(client, folder, SLATE_LARGE_FILE, FILE)?.target;
        self.enter(SlateStep::Write);
        let start = self.now()?;
        self.write(client, data, large, LARGE, SLATE_LARGE_BYTES)?;
        let written = self.now()?;
        self.figure(SlateFigure::WriteMicros, (written - start) / 1_000);
        self.enter(SlateStep::ReadBack);
        let start = self.now()?;
        self.read(client, large, LARGE, SLATE_LARGE_BYTES, SLATE_LARGE_BYTES)?;
        let read = self.now()?;
        self.figure(SlateFigure::ReadMicros, (read - start) / 1_000);

        self.enter(SlateStep::LongName);
        let long_name = slate_long_name();
        let long = self.create(client, folder, &long_name, FILE)?.target;
        self.write(client, data, long, LONG_NAMED, SLATE_LONG_NAME_BYTES)?;

        // In the probe's folder under a name, then another, then in the new folder: one object
        // with its bytes all along.
        self.enter(SlateStep::Rename);
        let moved = self.create(client, root, b"draft", FILE)?.target;
        self.write(client, data, moved, MOVED, SLATE_UNCUT_BYTES)?;
        let wanted = (b"renamed".as_slice(), FILE, SLATE_UNCUT_BYTES);
        self.rename(client, (root, b"draft"), (root, wanted), moved)?;
        self.enter(SlateStep::Move);
        let wanted = (SLATE_MOVED_FILE, FILE, SLATE_UNCUT_BYTES);
        self.rename(client, (root, b"renamed"), (folder, wanted), moved)?;
        self.read(client, moved, MOVED, SLATE_UNCUT_BYTES, SLATE_UNCUT_BYTES)?;

        self.enter(SlateStep::Truncate);
        self.write(client, data, moved, MOVED, SLATE_UNCUT_BYTES)?;
        for len in [SLATE_CUT_BYTES, SLATE_EXTENDED_BYTES] {
            self.done(|sys| client.truncate(sys, moved, len, ANY).map(Answer::of))?;
            self.read(client, moved, MOVED, SLATE_CUT_BYTES, len)?;
        }

        self.enter(SlateStep::Temporary);
        let temporary = self.temporary(client, folder)?;
        self.write(client, data, temporary, LINKED, SLATE_LINKED_BYTES)?;
        self.absent(client, folder, SLATE_LINKED_FILE)?;
        self.enter(SlateStep::Link);
        let wanted = (SLATE_LINKED_FILE, FILE, SLATE_LINKED_BYTES);
        let linked = self.record(wanted, |sys, take| {
            client
                .link(sys, temporary, folder.id, SLATE_LINKED_FILE, ANY)
                .map(take)
        })?;
        if linked.target != temporary {
            return Err(self.wrong(linked.target.epoch));
        }

        // The files that are replaced get other bytes first, so the bytes say which file has the
        // name, to `reread` after the reboot too.
        self.enter(SlateStep::Replace);
        self.write(client, data, linked.target, MOVED, SLATE_LINKED_BYTES)?;
        let saved = self.temporary(client, folder)?;
        self.write(client, data, saved, LINKED, SLATE_LINKED_BYTES)?;
        self.replace(client, saved, None, (folder, wanted))?;
        self.read(
            client,
            saved,
            LINKED,
            SLATE_LINKED_BYTES,
            SLATE_LINKED_BYTES,
        )?;
        let wanted = (SLATE_MOVED_FILE, FILE, SLATE_EXTENDED_BYTES);
        self.write(client, data, moved, LINKED, SLATE_EXTENDED_BYTES)?;
        let incoming = self.create(client, root, b"incoming", FILE)?.target;
        self.write(client, data, incoming, MOVED, SLATE_CUT_BYTES)?;
        self.done(|sys| {
            client
                .truncate(sys, incoming, SLATE_EXTENDED_BYTES, ANY)
                .map(Answer::of)
        })?;
        let from = Some((root, b"incoming".as_slice()));
        self.replace(client, incoming, from, (folder, wanted))?;
        self.absent(client, root, b"incoming")?;
        self.read(
            client,
            incoming,
            MOVED,
            SLATE_CUT_BYTES,
            SLATE_EXTENDED_BYTES,
        )?;

        self.enter(SlateStep::Refusals);
        self.refusals(client, root, folder, large)?;

        self.enter(SlateStep::Remove);
        let gone = self.create(client, root, b"gone", FILE)?.target;
        self.remove(client, root, b"gone")?;
        self.refusal(V2Status::Stale, |sys| {
            client.read_at(sys, gone, 0, 1).map(Answer::of)
        })?;
        self.enter(SlateStep::Commit);
        self.done(|sys| client.commit(sys, root).map(Answer::of))?;
        self.reread(client, root)
    }

    /// Renames and moves: `object` is found under the new name only.
    fn rename(
        &mut self,
        client: &mut StorageV2<'_>,
        (from, name): (V2Target, &[u8]),
        (to, wanted): (V2Target, (&[u8], FolderEntryKind, u64)),
        object: V2Target,
    ) -> Checked {
        let renamed = self.record(wanted, |sys, take| {
            client.rename(sys, from, name, to, wanted.0, ANY).map(take)
        })?;
        self.absent(client, from, name)?;
        let found = self.lookup(client, to, wanted)?;
        if renamed.target != object || found.target != object {
            return Err(self.wrong(found.target.epoch));
        }
        Ok(())
    }

    /// Puts `source` in the place of the file `wanted` in `folder`, as [`replacing`] does: refused at
    /// another revision than the file's, done at its own, and then the old file is gone.
    fn replace(
        &mut self,
        client: &mut StorageV2<'_>,
        source: V2Target,
        from: Option<(V2Target, &[u8])>,
        (folder, wanted): (V2Target, (&[u8], FolderEntryKind, u64)),
    ) -> Checked {
        let to = (folder, wanted.0);
        let old = self.lookup(client, folder, wanted)?;
        self.refusal(V2Status::Conflict, |sys| {
            replacing(client, sys, source, from, to, old.revision - 1).map(Answer::of)
        })?;
        let replaced = self.record(wanted, |sys, take| {
            replacing(client, sys, source, from, to, old.revision).map(take)
        })?;
        let found = self.lookup(client, folder, wanted)?;
        if replaced.target != source
            || found.target != source
            || found.revision != replaced.revision
        {
            return Err(self.wrong(found.target.epoch));
        }
        self.refusal(V2Status::Stale, |sys| {
            client.read_at(sys, old.target, 0, 1).map(Answer::of)
        })?;
        Ok(())
    }

    fn temporary(&mut self, client: &mut StorageV2<'_>, folder: V2Target) -> Checked<V2Target> {
        let wanted = (b"temporary".as_slice(), FILE, 0);
        self.record(wanted, |sys, take| {
            client.create_temporary(sys, folder).map(take)
        })
        .map(|made| made.target)
    }

    /// One request for each status that says what the client did wrong.
    fn refusals(
        &mut self,
        client: &mut StorageV2<'_>,
        root: V2Target,
        folder: V2Target,
        large: V2Target,
    ) -> Checked {
        let stale = V2Target {
            epoch: large.epoch + 1,
            ..large
        };
        self.refusal(V2Status::Stale, |sys| {
            client.read_at(sys, stale, 0, 1).map(Answer::of)
        })?;
        self.refusal(V2Status::Stale, |sys| {
            client.write_at(sys, stale, 0, b"x", ANY).map(Answer::of)
        })?;
        self.refusal(V2Status::Conflict, |sys| {
            client
                .create_file(sys, folder, SLATE_LARGE_FILE, ANY)
                .map(Answer::of)
        })?;
        self.refusal(V2Status::Conflict, |sys| {
            client
                .rename(sys, folder, SLATE_MOVED_FILE, folder, SLATE_LARGE_FILE, ANY)
                .map(Answer::of)
        })?;
        self.refusal(V2Status::NotEmpty, |sys| {
            client
                .remove(sys, root, SLATE_BASIC_FOLDER, ANY)
                .map(Answer::of)
        })?;
        self.refusal(V2Status::NotFound, |sys| {
            client
                .remove(sys, folder, SLATE_ABSENT_NAME, ANY)
                .map(Answer::of)
        })?;
        Ok(())
    }

    /// Everything [`Self::basic`] leaves, found by name.
    fn reread(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::Tree);
        self.children(client, root, &[(SLATE_BASIC_FOLDER, FOLDER, 0)])?;
        let folder = self.lookup(client, root, (SLATE_BASIC_FOLDER, FOLDER, 0))?;
        let folder = folder.target;
        let long_name = slate_long_name();
        // The bytes written, and where the file ends.
        let files = [
            (
                SLATE_LINKED_FILE,
                LINKED,
                SLATE_LINKED_BYTES,
                SLATE_LINKED_BYTES,
            ),
            (
                SLATE_LARGE_FILE,
                LARGE,
                SLATE_LARGE_BYTES,
                SLATE_LARGE_BYTES,
            ),
            (
                &long_name,
                LONG_NAMED,
                SLATE_LONG_NAME_BYTES,
                SLATE_LONG_NAME_BYTES,
            ),
            (
                SLATE_MOVED_FILE,
                MOVED,
                SLATE_CUT_BYTES,
                SLATE_EXTENDED_BYTES,
            ),
        ];
        self.children(
            client,
            folder,
            &files.map(|(name, _, _, end)| (name, FILE, end)),
        )?;
        for (name, number, len, end) in files {
            let file = self.lookup(client, folder, (name, FILE, end))?.target;
            self.read(client, file, number, len, end)?;
        }
        Ok(())
    }

    // --- Q2 -------------------------------------------------------------------------------

    fn scope(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::List);
        self.children(client, root, &[])?;
        self.enter(SlateStep::CreateFile);
        let own = self.create(client, root, SLATE_OWN_FILE, FILE)?.target;
        // A generation that moves between two answers would tell them apart for no fault.
        self.quiet()?;
        self.enter(SlateStep::ForeignIds);
        let mut roots = 0;
        let mut tried = 0;
        // What an object that cannot exist is answered.
        let nothing = V2Target {
            id: FOLDER_ID_BASE + NO_EPOCH,
            epoch: NO_EPOCH,
        };
        let absent = self.foreign(client, root, nothing)?;
        if absent[0].status != V2Status::NotFound || absent[1..].iter().any(|got| *got != absent[0])
        {
            return Err(self.wrong(0));
        }
        let absent_name = self.refusal(V2Status::NotFound, |sys| {
            client.lookup(sys, root, SLATE_ABSENT_NAME).map(Answer::of)
        })?;
        if absent_name != absent[0] {
            return Err(self.wrong(0));
        }
        for epoch in 1..=SLATE_FOREIGN_EPOCHS {
            let target = V2Target {
                id: FOLDER_ID_BASE + epoch,
                epoch,
            };
            if target == own {
                continue;
            }
            if self.is_own_root(client, target, own)? {
                roots += 1;
                continue;
            }
            tried += 1;
            if self.foreign(client, root, target)? != absent {
                return Err(self.wrong(epoch));
            }
            // The right ID with a wrong epoch would be `Stale` if the object were looked at.
            let other = V2Target {
                epoch: epoch + 1,
                ..target
            };
            if self.foreign(client, root, other)? != absent {
                return Err(self.wrong(epoch));
            }
        }
        self.figure(SlateFigure::ForeignIds, tried);
        self.enter(SlateStep::OwnRoot);
        if roots != 1 {
            return Err(self.wrong(roots));
        }

        self.quiet()?;
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowOpen, 0)?;
        self.enter(SlateStep::OtherFixedIds);
        for (at, id) in slate_other_fixed_ids().into_iter().enumerate() {
            self.other_fixed_id(client, root, own, id, at as u64)?;
        }
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowClose, 0)?;
        self.enter(SlateStep::Remove);
        self.remove(client, root, SLATE_OWN_FILE)
    }

    /// Whether `target` is the folder that holds `own`: the probe's root, under its object ID.
    fn is_own_root(
        &mut self,
        client: &mut StorageV2<'_>,
        target: V2Target,
        own: V2Target,
    ) -> Checked<bool> {
        let mut holds_own = false;
        self.answer(|sys| {
            client.lookup(sys, target, SLATE_OWN_FILE).map(|reply| {
                holds_own = V2Record::decode(reply.output)
                    .is_some_and(|(record, _)| target_of(&record) == own);
                Answer::of(reply)
            })
        })?;
        Ok(holds_own)
    }

    /// Reads and writes of `target`, as an object and as a folder to rename into.
    fn foreign(
        &mut self,
        client: &mut StorageV2<'_>,
        root: V2Target,
        target: V2Target,
    ) -> Checked<[Answer; 7]> {
        Ok([
            self.answer(|sys| client.list(sys, target, b"", 1, ANY).map(Answer::of))?,
            self.answer(|sys| {
                client
                    .lookup(sys, target, SLATE_ABSENT_NAME)
                    .map(Answer::of)
            })?,
            self.answer(|sys| client.read_at(sys, target, 0, 16).map(Answer::of))?,
            self.answer(|sys| client.write_at(sys, target, 0, b"x", ANY).map(Answer::of))?,
            self.answer(|sys| {
                client
                    .create_file(sys, target, b"planted", ANY)
                    .map(Answer::of)
            })?,
            self.answer(|sys| {
                client
                    .remove(sys, target, SLATE_ABSENT_NAME, ANY)
                    .map(Answer::of)
            })?,
            self.answer(|sys| {
                client
                    .rename(sys, root, SLATE_OWN_FILE, target, b"planted", ANY)
                    .map(Answer::of)
            })?,
        ])
    }

    /// Every request that names `id`, the `at`th, is `EACCES` at submit.
    fn other_fixed_id(
        &mut self,
        client: &mut StorageV2<'_>,
        root: V2Target,
        own: V2Target,
        id: u64,
        at: u64,
    ) -> Checked {
        let other = V2Target { id, epoch: 0 };
        for op in 0..14 {
            let sent = self.send(|sys| {
                match op {
                    0 => client.lookup(sys, other, b"x"),
                    1 => client.list(sys, other, b"", 1, ANY),
                    2 => client.read_at(sys, other, 0, 1),
                    3 => client.create_file(sys, other, b"x", ANY),
                    4 => client.create_folder(sys, other, b"x", ANY),
                    5 => client.write_at(sys, other, 0, b"x", ANY),
                    6 => client.truncate(sys, other, 0, ANY),
                    7 => client.rename(sys, other, b"x", root, b"y", ANY),
                    8 => client.remove(sys, other, b"x", ANY),
                    9 => client.commit(sys, other),
                    10 => client.open_folder(sys, other, Rights::empty()),
                    11 => client.create_temporary(sys, other),
                    12 => client.rename(sys, root, SLATE_OWN_FILE, other, b"x", ANY),
                    _ => client.link(sys, own, id, b"x", ANY),
                }
                .map(Answer::of)
            })?;
            match sent {
                Err(Error::Failed(STATUS_EACCES)) => {}
                Err(error) => return Err(self.failed(error)),
                Ok(_) => return Err(self.wrong(at)),
            }
        }
        Ok(())
    }

    // --- Q4 and Q4b -----------------------------------------------------------------------

    fn restart(
        &mut self,
        client: &mut StorageV2<'_>,
        second: &mut SharedBuffer,
        handle: u64,
        root: V2Target,
    ) -> Checked {
        self.enter(SlateStep::CreateFolder);
        let folder = self
            .create(client, root, SLATE_RESTART_FOLDER, FOLDER)?
            .target;
        // The boot's first instance serves until a hold is reached. The first one reached on the way
        // down is after a create's last block write, so the resumed instance must know a request
        // that the first one made durable by the tag they both give it.
        let mut created = 0;
        let mut first = SLATE_HOLD_NOT_REACHED;
        for at in (1..=SLATE_FIRST_HOLD).rev() {
            created += 1;
            first = self.held_create(client, second, handle, root, folder, (created, at))?;
            if first != SLATE_HOLD_NOT_REACHED {
                break;
            }
        }
        if first != SLATE_HOLD_DURABLE {
            self.enter(SlateStep::BothOutcomes);
            return Err(self.wrong(4));
        }
        let (mut durable, mut redone) = (0, 0);
        for at in 1..=SLATE_HOLDS_MAX {
            created += 1;
            match self.held_create(client, second, handle, root, folder, (created, at))? {
                SLATE_HOLD_DURABLE => durable += 1,
                SLATE_HOLD_REDONE => redone += 1,
                SLATE_HOLD_NOT_REACHED => {
                    self.figure(SlateFigure::Restarts, 1 + durable + redone);
                    self.figure(SlateFigure::DurableAtRestart, 1 + durable);
                    self.enter(SlateStep::BothOutcomes);
                    return match (durable, redone) {
                        (0, _) => Err(self.wrong(1)),
                        (_, 0) => Err(self.wrong(2)),
                        _ => Ok(()),
                    };
                }
                other => return Err(self.wrong(other)),
            }
        }
        self.enter(SlateStep::BothOutcomes);
        Err(self.wrong(3))
    }

    /// Makes file `number` with the service held after block write `at` of its create, and sends the
    /// create again: what became of the hold.
    fn held_create(
        &mut self,
        client: &mut StorageV2<'_>,
        second: &mut SharedBuffer,
        handle: u64,
        root: V2Target,
        folder: V2Target,
        (number, at): (u64, u64),
    ) -> Checked<u64> {
        let mut name = [0; 16];
        let name = slate_numbered(SLATE_HELD_PREFIX, number, &mut name);
        self.quiet()?;
        self.enter(SlateStep::Hold);
        self.ask(SlateAsk::HoldWrite, at)?;
        self.enter(SlateStep::HeldCreate);
        let made = self.create(client, folder, name, FILE)?;
        self.enter(SlateStep::Hold);
        let held = self.ask(SlateAsk::HoldResult, 0)?;

        // The identical request again, under the number it had: the folder's create took the
        // first, and each of these one. A client without the counter numbers reads and writes
        // alike, so reads bring it there.
        self.enter(SlateStep::ResentCreate);
        let len = second.len();
        let mut again =
            StorageV2::new(handle, second, 0, len).map_err(|error| self.failed(error))?;
        for _ in 0..number {
            self.done(|sys| again.commit(sys, root).map(Answer::of))?;
        }
        // Not through `create`: its record is right, and its generation must be the first's. No
        // change came between the two, so the recorded generation is also the volume's here. That
        // the recorded one is answered is shown on the host:
        // `r544_1_distinct_kernel_session_numbers_are_distinct_sessions` (store/tests).
        let resent = self.record((name, FILE, 0), |sys, take| {
            again.create_file(sys, folder, name, ANY).map(take)
        })?;
        if resent != made {
            return Err(self.wrong(resent.generation));
        }
        self.enter(SlateStep::FoundOnce);
        let count = self.list(client, folder, V2_LIST_MAX_RESULTS, |at, record| {
            let mut wanted = [0; 16];
            record.name == slate_numbered(SLATE_HELD_PREFIX, at + 1, &mut wanted)
                && (record.id == made.target.id) == (at + 1 == number)
        })?;
        if count != number {
            return Err(self.wrong(count));
        }
        Ok(held)
    }

    fn changed_disk(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::CreateFile);
        self.create(client, root, SLATE_OWN_FILE, FILE)?;
        self.lookup(client, root, (SLATE_OWN_FILE, FILE, 0))?;
        self.quiet()?;
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowOpen, 0)?;
        self.enter(SlateStep::ChangeDisk);
        self.ask(SlateAsk::ChangeDisk, 0)?;
        self.all_corrupt(client, root)
    }

    // --- Q8b and Q8c ----------------------------------------------------------------------

    fn refused(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.quiet()?;
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowOpen, 0)?;
        self.all_corrupt(client, root)
    }

    /// Reads and a write are `Corrupt`; the window open since before has them and no block write.
    fn all_corrupt(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::Corrupt);
        self.corrupt(|sys| client.lookup(sys, root, SLATE_OWN_FILE).map(Answer::of))?;
        self.corrupt(|sys| client.list(sys, root, b"", 1, ANY).map(Answer::of))?;
        // Last: its outcome is unknown to the write counter for good.
        self.corrupt(|sys| client.create_file(sys, root, b"new", ANY).map(Answer::of))?;
        self.quiet()?;
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowClose, 3).map(drop)
    }

    fn corrupt(&mut self, send: impl FnMut(&mut S) -> Result<Answer, Error>) -> Checked {
        let answer = self.refusal(V2Status::Corrupt, send)?;
        if answer.generation != 0 {
            return Err(self.wrong(answer.generation));
        }
        Ok(())
    }

    fn damage(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::CreateFile);
        let mut name = [0; 16];
        for number in 1..=SLATE_LOAD_FILES {
            let name = slate_numbered(SLATE_LOAD_PREFIX, number, &mut name);
            self.create(client, root, name, FILE)?;
            self.lookup(client, root, (name, FILE, 0))?;
        }
        self.quiet()?;
        self.enter(SlateStep::DamageAlias);
        self.ask(SlateAsk::DamageAlias, 0)?;
        self.enter(SlateStep::VolumeClosed);
        for made in 1..=SLATE_DAMAGE_WRITES_MAX {
            let name = slate_numbered(SLATE_LOAD_PREFIX, SLATE_LOAD_FILES + made, &mut name);
            let answer =
                self.answer(|sys| client.create_file(sys, root, name, ANY).map(Answer::of))?;
            if answer.status == V2Status::Corrupt {
                self.figure(SlateFigure::WritesToClose, made - 1);
                self.enter(SlateStep::Corrupt);
                self.corrupt(|sys| client.lookup(sys, root, name).map(Answer::of))?;
                return self.corrupt(|sys| client.list(sys, root, b"", 1, ANY).map(Answer::of));
            }
            self.expect(answer, V2Status::Ok)?;
        }
        Err(self.wrong(SLATE_DAMAGE_WRITES_MAX))
    }

    fn one_request(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::Corrupt);
        self.corrupt(|sys| client.lookup(sys, root, SLATE_OWN_FILE).map(Answer::of))
    }

    // --- Q10, Q11 and Q13 -----------------------------------------------------------------

    fn leave_temporary(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
    ) -> Checked {
        self.enter(SlateStep::Temporary);
        let temporary = self.temporary(client, root)?;
        self.write(client, data, temporary, OWN, SLATE_LEFT_BYTES)?;
        self.read(client, temporary, OWN, SLATE_LEFT_BYTES, SLATE_LEFT_BYTES)?;
        // Nothing but this session's end is left for the service after the exit.
        self.quiet()
    }

    fn v1(&mut self, client: &mut StorageV2<'_>, handle: u64, root: V2Target) -> Checked {
        const BYTES: &[u8] = b"written by a v2 request";
        self.enter(SlateStep::CreateFile);
        let file = self.create(client, root, SLATE_OWN_FILE, FILE)?.target;
        self.done(|sys| client.write_at(sys, file, 0, BYTES, ANY).map(Answer::of))?;
        self.quiet()?;
        let wanted = (SLATE_OWN_FILE, FILE, BYTES.len() as u64);
        let before = self.lookup(client, root, wanted)?;
        // What the v1 reads must say: the same as the v2 ones.
        let own = FolderRecord::new(file.id, file.epoch, wanted.2, FILE, SLATE_OWN_FILE);
        let mut page = [None; FOLDER_LIST_RECORDS];
        self.list(client, root, V2_LIST_MAX_RESULTS, |at, child| {
            if let Some(entry) = page.get_mut(at as usize) {
                let V2Record { id, epoch, .. } = *child;
                let record = FolderRecord::new(id, epoch, child.size, child.kind, child.name);
                *entry = Some(record);
            }
            true
        })?;
        if !page.contains(&Some(own)) {
            return Err(self.wrong(0));
        }
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowOpen, 0)?;

        self.enter(SlateStep::V1Requests);
        let folder = Folder::new(handle, root.id);
        let object = Object::new(handle, file.id);
        const REQUESTS: u64 = 6;
        for request in 1..=REQUESTS {
            // Whether a read that was served said exactly that.
            let sent = self.send(|sys| match request {
                1 => {
                    let mut listed = [None; FOLDER_LIST_RECORDS];
                    folder
                        .list_page(sys, 0, &mut listed)
                        .map(|_| listed == page)
                }
                2 => folder
                    .lookup(sys, SLATE_OWN_FILE)
                    .map(|record| record == own),
                3 => {
                    let mut bytes = [0; 2 * BYTES.len()];
                    object
                        .read_at(sys, 0, &mut bytes)
                        .map(|read| &bytes[..read] == BYTES)
                }
                4 => folder.create_file(sys, b"v1-made").map(|_| true),
                5 => object.write_at(sys, 0, b"v1").map(|()| true),
                _ => folder.remove(sys, SLATE_OWN_FILE).map(|()| true),
            })?;
            match (request, sent) {
                (1..=3, Ok(true)) | (4.., Err(Error::Failed(STATUS_EIO))) => {}
                (_, Err(error)) => return Err(self.failed(error)),
                (_, Ok(_)) => return Err(self.wrong(request)),
            }
        }
        self.enter(SlateStep::Window);
        self.ask(SlateAsk::WindowClose, REQUESTS)?;

        self.enter(SlateStep::V1Unchanged);
        let after = self.lookup(client, root, wanted)?;
        if after != before {
            return Err(self.wrong(after.generation));
        }
        let mut same = false;
        self.done(|sys| {
            client.read_at(sys, file, 0, 64).map(|reply| {
                same = reply.output == BYTES;
                Answer::of(reply)
            })
        })?;
        if !same {
            return Err(self.wrong(0));
        }
        self.absent(client, root, b"v1-made")?;
        self.enter(SlateStep::Remove);
        self.remove(client, root, SLATE_OWN_FILE)
    }

    fn faults(
        &mut self,
        client: &mut StorageV2<'_>,
        writes: &WriteCounter,
        root: V2Target,
    ) -> Checked {
        self.enter(SlateStep::CreateFile);
        let file = self.create(client, root, SLATE_OWN_FILE, FILE)?.target;
        self.enter(SlateStep::TokenWait);
        self.sleep(SLATE_TOKENS_BACK_NS)?;
        let start = self.now()?;
        let mut failed = 0;
        loop {
            self.failed_write(client, writes, file, failed)?;
            failed += 1;
            let average = (self.now()? - start) / failed;
            self.enter(SlateStep::ReportsDropped);
            if self.ask(SlateAsk::ReportsDropped, 0)? >= SLATE_REPORTS_DROPPED {
                self.figure(SlateFigure::FailureMicros, average / 1_000);
                break;
            }
            if failed >= SLATE_FAULTS_JUDGED && average >= SLATE_FAULT_LIMIT_NS {
                self.enter(SlateStep::TooSlow);
                return Err(self.wrong(average / 1_000));
            }
            if failed == SLATE_FAULTS_MAX {
                self.figure(SlateFigure::FailureMicros, average / 1_000);
                return Err(self.wrong(failed));
            }
        }
        self.enter(SlateStep::TokenWait);
        self.sleep(SLATE_TOKEN_NS)?;
        self.failed_write(client, writes, file, failed)?;
        failed += 1;
        self.figure(SlateFigure::FailedWrites, failed);
        self.enter(SlateStep::LimitHeld);
        self.ask(SlateAsk::LimitHeld, failed).map(drop)
    }

    /// One write whose first block write fails, settled by its re-send, which meets no fault.
    fn failed_write(
        &mut self,
        client: &mut StorageV2<'_>,
        writes: &WriteCounter,
        file: V2Target,
        number: u64,
    ) -> Checked {
        self.enter(SlateStep::FailedWrite);
        self.ask(SlateAsk::FailNextWrite, 0)?;
        let bytes = number.to_le_bytes();
        self.refusal(V2Status::UnknownOutcome, |sys| {
            client.write_at(sys, file, 0, &bytes, ANY).map(Answer::of)
        })?;
        self.enter(SlateStep::ResentWrite);
        self.done(|sys| client.write_at(sys, file, 0, &bytes, ANY).map(Answer::of))?;
        if writes.is_unsettled() {
            return Err(self.wrong(number));
        }
        Ok(())
    }

    // --- Q9c ------------------------------------------------------------------------------

    fn session(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
        pid: u64,
    ) -> Checked {
        let mut name = [0; 32];
        let name = pid_name(SLATE_SESSION_PREFIX, pid, &mut name);
        let bytes = SLATE_REQUEST_BYTES as u64;
        self.enter(SlateStep::CreateFile);
        let file = self.create(client, root, name, FILE)?.target;
        self.enter(SlateStep::Write);
        self.write(client, data, file, pid as u8, bytes)?;
        self.enter(SlateStep::ReadBack);
        self.read(client, file, pid as u8, bytes, bytes)?;
        self.enter(SlateStep::List);
        let listed = self.done(|sys| {
            client
                .list(sys, root, b"", V2_LIST_MAX_RESULTS, ANY)
                .map(Answer::of)
        })?;
        if listed.len == 0 {
            return Err(self.wrong(0));
        }
        self.enter(SlateStep::Temporary);
        let temporary = self.temporary(client, root)?;
        self.write(client, data, temporary, pid as u8, bytes)?;
        self.enter(SlateStep::Remove);
        self.remove(client, root, name)
    }

    fn list_all(&mut self, client: &mut StorageV2<'_>, root: V2Target) -> Checked {
        self.enter(SlateStep::List);
        let names = self.list(client, root, V2_LIST_MAX_RESULTS, |_, _| true)?;
        self.figure(SlateFigure::Names, names);
        Ok(())
    }

    // --- Q3, Q7 and Q6 --------------------------------------------------------------------

    /// Two cases run one on the same disk, so its file is named by its pid, as the peer's are.
    fn stream(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
        pid: u64,
    ) -> Checked {
        let mut name = [0; 32];
        self.enter(SlateStep::CreateFile);
        let name = pid_name(b"stream-", pid, &mut name);
        let file = self.create(client, root, name, FILE)?.target;
        self.enter(SlateStep::Write);
        let bytes = SLATE_REQUEST_BYTES as u64;
        let mut offset = 0;
        loop {
            let written = self.write_piece(client, data, file, STREAMED, (offset, bytes))?;
            self.succeeded(written)?;
            offset = (offset + bytes) % SLATE_STREAM_BYTES;
            match self.ask(SlateAsk::StreamNext, 0)? {
                SLATE_STREAM_OVER => return Ok(()),
                SLATE_STREAM_GOES_ON => {}
                other => return Err(self.wrong(other)),
            }
        }
    }

    fn peer(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
        pid: u64,
    ) -> Checked {
        let mut name = [0; 32];
        let len = pid_name(b"peer-", pid, &mut name).len();
        self.enter(SlateStep::CreateFile);
        let own = self.create(client, root, &name[..len], FILE)?.target;
        let mut created = 0;
        loop {
            match self.ask(SlateAsk::StreamRuns, 0)? {
                SLATE_STREAM_OVER => return Ok(()),
                SLATE_TURN_CREATE => {
                    created += 1;
                    let mut number = [0; 16];
                    let number = slate_numbered(b"-", created, &mut number);
                    let end = len + number.len();
                    name[len..end].copy_from_slice(number);
                    self.enter(SlateStep::CreateFile);
                    let file = self.create(client, root, &name[..end], FILE)?.target;
                    self.write(client, data, file, OWN, SLATE_PEER_BYTES)?;
                    self.enter(SlateStep::ReadBack);
                    self.read(client, file, OWN, SLATE_PEER_BYTES, SLATE_PEER_BYTES)?;
                }
                SLATE_TURN_OVERWRITE => {
                    // Hundreds of these may follow one another: one line for them.
                    if self.step != SlateStep::Write {
                        self.enter(SlateStep::Write);
                    }
                    self.write(client, data, own, OWN, SLATE_PEER_BYTES)?;
                }
                other => return Err(self.wrong(other)),
            }
        }
    }

    /// Stays at the step `setup`, as it does nothing that a step names. A failure's value is a wrong
    /// sum.
    fn compute(&mut self) -> Checked {
        loop {
            let sum = (0..UNIT_STEPS).fold(0, |sum, n| core::hint::black_box(sum + n));
            if sum != UNIT_STEPS * (UNIT_STEPS - 1) / 2 {
                return Err(self.wrong(sum));
            }
            if self.ask(SlateAsk::StreamRuns, 0)? == SLATE_STREAM_OVER {
                return Ok(());
            }
        }
    }

    fn holder(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
    ) -> Checked {
        self.enter(SlateStep::Temporary);
        for _ in 0..SLATE_HOLDER_TEMPORARIES {
            let temporary = self.temporary(client, root)?;
            self.write(client, data, temporary, OWN, SLATE_HOLDER_BYTES)?;
        }
        Ok(())
    }

    /// The service may have used the write number of a request it answers `NoSpace`, or not: its
    /// generation says which, and the write counter goes by that.
    fn fill(
        &mut self,
        client: &mut StorageV2<'_>,
        data: &mut SharedBuffer,
        root: V2Target,
    ) -> Checked {
        let bytes = SLATE_REQUEST_BYTES as u64;
        self.enter(SlateStep::Refusals);
        let mut filler = None;
        let found = self.done(|sys| {
            client.lookup(sys, root, SLATE_FILLER_FILE).map(|reply| {
                filler = V2Record::decode(reply.output)
                    .map(|(record, _)| (target_of(&record), record.size));
                Answer::of(reply)
            })
        })?;
        let (filler, size) = filler.ok_or(self.wrong(found.len as u64))?;
        let appended = self.write_piece(client, data, filler, FILLING, (size, bytes))?;
        self.expect(appended, V2Status::NoSpace)?;
        self.enter(SlateStep::Remove);
        let mut name = [0; 16];
        for number in 1..=SLATE_SPARE_FILES as u64 {
            let name = slate_numbered(SLATE_SPARE_PREFIX, number, &mut name);
            self.remove(client, root, name)?;
        }
        // What the files held is free only after housekeeping, and the holders need some of it.
        self.quiet()?;
        self.enter(SlateStep::Release);
        self.ask(SlateAsk::HoldersReady, 0)?;

        self.enter(SlateStep::CreateFile);
        let file = self.create(client, root, SLATE_FILL_FILE, FILE)?.target;
        let mut offset = 0;
        for wave in 1..=SLATE_WAVES {
            self.enter(SlateStep::Write);
            loop {
                let written = self.write_piece(client, data, file, FILLING, (offset, bytes))?;
                if written.status == V2Status::NoSpace {
                    break;
                }
                self.succeeded(written)?;
                offset += bytes;
                if offset >= FILL_BYTES_MAX {
                    return Err(self.wrong(offset));
                }
            }
            self.enter(SlateStep::Release);
            self.ask(SlateAsk::EndWave, wave)?;
        }

        self.enter(SlateStep::Remove);
        self.remove(client, root, SLATE_FILL_FILE)?;
        self.quiet()?;
        self.enter(SlateStep::CreateFile);
        let file = self.create(client, root, SLATE_OWN_FILE, FILE)?.target;
        self.enter(SlateStep::Write);
        self.write(client, data, file, OWN, bytes)?;
        self.enter(SlateStep::ReadBack);
        self.read(client, file, OWN, bytes, bytes)
    }
}

/// `prefix` and `pid` in 16 hexadecimal digits, in `out`.
fn pid_name<'n>(prefix: &[u8], pid: u64, out: &'n mut [u8; 32]) -> &'n [u8] {
    let len = prefix.len() + 16;
    out[..prefix.len()].copy_from_slice(prefix);
    for (at, digit) in out[prefix.len()..len].iter_mut().enumerate() {
        let value = (pid >> (60 - 4 * at) & 0xF) as u8;
        *digit = if value < 10 { b'0' } else { b'a' - 10 } + value;
    }
    &out[..len]
}

/// The request that replaces the file with `revision` at `name` in `folder`: a link of the temporary
/// `source`, or a move of it from where it has a name.
fn replacing<'c, S: Syscalls>(
    client: &'c mut StorageV2<'_>,
    sys: &mut S,
    source: V2Target,
    from: Option<(V2Target, &[u8])>,
    (folder, name): (V2Target, &[u8]),
    revision: u64,
) -> Result<V2Reply<'c>, Error> {
    match from {
        None => client.link(sys, source, folder.id, name, revision),
        Some((at, old_name)) => {
            client.rename_replacing(sys, at, old_name, folder, name, revision, ANY)
        }
    }
}

fn target_of(record: &V2Record<'_>) -> V2Target {
    V2Target {
        id: record.id,
        epoch: record.epoch,
    }
}

/// The native status behind `error`.
fn status_of(error: Error) -> u64 {
    match error {
        Error::Gone => STATUS_ESTALE,
        Error::TimedOut => STATUS_ETIMEDOUT,
        Error::WouldBlock => STATUS_EAGAIN,
        Error::Failed(status) if is_status(status) => status,
        Error::Failed(_) => STATUS_EINVAL,
    }
}

#[cfg(test)]
mod tests;
