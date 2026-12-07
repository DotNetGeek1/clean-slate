//! M6.7 bounded audit-event ring (`AuditSink` implementation, host-testable).

use crate::audit::{
    AuditEvent, AuditKind, AuditOutcome, AuditSink, PolicyRefusal, AUDIT_FLAG_FOLDED,
    AUDIT_FLAG_HANDLE_RANGE, AUDIT_FLAG_INSTALL, AUDIT_FLAG_INTERLEAVED, AUDIT_FLAG_LAUNCH,
    AUDIT_FLAG_REPEATS,
};
use crate::{CapabilityError, HolderId, ResourceClass, Rights};

/// Most ordinary records one holder ([`AuditEvent::charged_holder`]) may have in the ring at
/// once (#219). The kernel's own records, granted to or revoking the kernel, share one budget.
/// Privacy-ledger records are counted apart, against [`AUDIT_LEDGER_BUDGET`]. 64 (a quarter
/// of the ring, as 16 was of 64) since #504: before the audit service's first read, the
/// service itself makes about 21 distinct uses of its store and ledger opening them, and on the
/// desktop init is granted and the compositor uses more than 32 records' worth; 16 pushed
/// records of each out unread.
pub const AUDIT_HOLDER_BUDGET: usize = 64;

/// Most privacy-ledger records ([`AuditEvent::is_ledger_record`]) one holder may have in the
/// ring at once (#432). A separate budget, so a busy app's own object uses between two drains
/// of the audit service displace only its older ordinary records, never its ledger records;
/// and still a bound, so an app (or a service reporting on its behalf) cannot flood the ring
/// with them. One holder holds at most `AUDIT_HOLDER_BUDGET + AUDIT_LEDGER_BUDGET` records.
/// 32 since #504 H-2: a row's descendants share half of it and each holds at most a quarter,
/// and a forked `wget` (a lookup, its name, a connection, two closes) needs more than the 2 a
/// budget of 8 left it.
pub const AUDIT_LEDGER_BUDGET: usize = 32;

/// Most launch and end records of spawned programs ([`AUDIT_FLAG_LAUNCH`], #478) the ring holds
/// at once (#504 H-3), in a lane of their own charged to the kernel: no other record pushes
/// them out, and they push out no other record. The kernel keeps at most
/// `MAX_NATIVE_CHILDREN` (6) programs alive at once, each with one launch record and no end
/// record while it lives. So at most 6 unread records here are live programs' launches and at
/// most 6 are ends of programs whose launch a reader has (those alive at its last read): with
/// 12 + 1 below this budget, the lane never pushes out either while it holds an ended
/// program's unread pair (see `launch_victim`).
///
/// Which pair goes (#523): the recording row's own oldest while it has one; otherwise the
/// oldest pair of the row holding the most unread pairs. So a row's churn pays with its own
/// ended programs, and a row's started-and-ended program loses its records to another row's
/// recording only when the recording row holds no pair of its own and no row holds more pairs
/// than the losing row. A quiet row with one pair keeps it while any row holds two.
pub const AUDIT_LAUNCH_BUDGET: usize = 32;

/// Most install and removal records ([`AUDIT_FLAG_INSTALL`], #561) one principal may have in
/// the ring at once, in a lane of their own: the installer's ordinary and ledger records never
/// push them out, and they push out none of those. Four installs or removals between two reads
/// of the audit service (each a head and at most two name records); a principal past it gives
/// up its own oldest such record, a loss the reader is told of and that names its holder.
pub const AUDIT_INSTALL_BUDGET: usize = 12;

/// The share of a principal's budget in a lane its row's own instance keeps for itself
/// (#504 H-2): the processes the instance spawned or forked together hold at most
/// `budget - budget * AUDIT_INSTANCE_RESERVE_PERCENT / 100`, and each of them at most
/// [`AUDIT_DESCENDANT_SHARE_PERCENT`] of the budget. With the ordinary budget of 64: the
/// instance keeps 32, its descendants share 32, each at most 16. With the ledger budget 32: 16,
/// 16, and 8 each.
pub const AUDIT_INSTANCE_RESERVE_PERCENT: usize = 50;
/// See [`AUDIT_INSTANCE_RESERVE_PERCENT`].
pub const AUDIT_DESCENDANT_SHARE_PERCENT: usize = 25;

/// The lanes a record is budgeted in: ordinary, privacy ledger (#432), program launches (#478),
/// app installs and removals (#561).
const LANES: usize = 4;
const ORDINARY: usize = 0;
const LEDGER: usize = 1;
const LAUNCH: usize = 2;
const INSTALL: usize = 3;

/// Whose budget a record counts against (#504): a principal (one per app row, chosen by the
/// kernel), and whether the record's holder is a process the row's instance spawned or forked
/// rather than the instance itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charge {
    pub principal: u64,
    pub descendant: bool,
    /// For a launch or end record ([`AUDIT_FLAG_LAUNCH`], charged to the kernel): the manifest
    /// row of the program it is about, so the launch lane can make a row's spawn churn pay with
    /// its own ended programs' records (#523). 0 for every other record, and when unknown.
    pub row: u64,
}

impl Charge {
    /// A holder that is its own principal.
    pub const fn holder(holder: HolderId) -> Self {
        Self {
            principal: holder.0,
            descendant: false,
            row: 0,
        }
    }

    /// The kernel's charge for a program's launch or end record, about a program of `row`.
    pub const fn launch(row: u64) -> Self {
        Self {
            principal: HolderId::KERNEL.0,
            descendant: false,
            row,
        }
    }
}

/// A principal's records in the ring, kept as records come and go (#504 H-4), so choosing what
/// a full ring pushes out costs work in the number of principals, not of records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    principal: u64,
    held: [u16; LANES],
    descendants: [u16; LANES],
    /// Ordinary records no reader has been handed: what the principal recorded since the last
    /// read.
    unread: u16,
    /// The sequence of its oldest ordinary record, 0 for none: ties go to the oldest.
    oldest: u64,
}

const NO_TALLY: Tally = Tally {
    principal: 0,
    held: [0; LANES],
    descendants: [0; LANES],
    unread: 0,
    oldest: 0,
};

/// Where [`BoundedAuditLog::record_event`] put an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// Stored as a new record with this sequence.
    Stored(u64),
    /// A repeat, merged into the earlier record with this sequence (its `count` went up).
    Merged(u64),
    /// Took this sequence but was not kept (#504 H-2): a spawned or forked process past its
    /// share with no record of its own to give up. Readers are told, as a loss naming it.
    Lost(u64),
}

/// Fixed-capacity log of [`AuditEvent`] records with contiguous kernel-assigned sequences,
/// held in sequence order.
///
/// Records come in two lanes: privacy-ledger records ([`AuditEvent::is_ledger_record`]) and
/// ordinary ones. Each holder has a budget in each lane ([`AUDIT_LEDGER_BUDGET`],
/// [`AUDIT_HOLDER_BUDGET`]). A new record always goes in. To make room, a holder that
/// already has its budget of records in the new record's lane loses its own oldest record in
/// that lane; otherwise, when the log is full, the oldest ordinary record overall goes (the
/// oldest record when all are ledger records). So a holder flooding the log only ever
/// displaces its own records once it is at its budget, cannot push out another holder's,
/// and cannot push out its own ledger records with ordinary uses (#432).
///
/// An allowed use identical to the same holder's newest record, which no reader has been
/// handed yet ([`Self::mark_read`]), is merged into it: the record's `count` becomes the
/// number of uses it stands for (2, 3, ...; saturating, after which a new record starts).
/// A read of this log merges even into a record already handed over, and into the reader's
/// newest read even when the reader's other uses came after it, so a reader polling an idle log
/// holds one read record and consumes no sequences, also when it writes what it read to storage
/// between polls (#219 stage D).
/// Since #480 an allowed use in the ordinary lane that changes no authority
/// ([`is_foldable_use`]) is also merged into an earlier unread identical record of the
/// holder's when every record of the holder's held after that one is such a use or an access
/// record (install records, #561, included: they are passed over and never changed) (a compositor that presents and
/// inspects the display on every frame holds two records, not two per frame). The record is
/// marked [`AUDIT_FLAG_INTERLEAVED`]: its count no longer says where the uses fell among the
/// holder's others. A record of a refusal or of a use that changes authority held between ends
/// the run. A refusal that was itself counted into an earlier refusal record leaves no record
/// between, so it does not end a run (that record's count says it happened, not where).
/// Merging consumes no sequence and no space.
///
/// Refusals are summarised rather than repeated (#504). A refusal ([`is_summarisable`]) by a
/// holder that already has an unread record of the same refusal ([`same_refusal`]: same
/// operation and reason, and the same resource when its handle resolved one) is merged into
/// that record ([`AUDIT_FLAG_REPEATS`], its `count` the number of refusals), however many of the
/// holder's records came between. Refusals of handles that named nothing (a handle walk)
/// collapse per operation and reason and keep the first and last handle tried
/// ([`AUDIT_FLAG_HANDLE_RANGE`]). At its budget, an allowed use of the very target of an unread
/// record of the holder's is counted there ([`AUDIT_FLAG_FOLDED`]); no other record is ever
/// merged into a record naming something else. Records a reader has been handed are never
/// changed.
///
/// Budgets are per principal (#504), not per process: [`Self::record_event_as`] names it, and
/// the kernel charges a row's instance and every process it spawned or forked to the row. A
/// principal at its budget makes room by pushing out its own oldest record (a read one costs
/// nothing; an unread one is a loss that names its holder). A full log makes room by
/// [`Self::full_victim`]: a read record, else the recorder's own when it holds at least its
/// fair share, else from the principal most over its fair share. So a principal within its
/// fair share loses an unread record to another's activity only when no principal is over
/// its own, however many processes the others have.
///
/// Nothing is lost silently: every stored record consumes a sequence; [`Self::dropped`]
/// counts the ones no longer held; and [`Self::read_from`] returns an [`AuditKind::Lost`]
/// record for every gap a reader's cursor runs into, wherever it is. A gap whose every record
/// was one holder's, pushed out before the reader saw it, is a [`AuditEvent::lost_by`] record
/// naming that holder: the ring notes each unread record it pushes out ([`LOSS_NOTES`] at most;
/// a gap with a record it no longer has a note of, or with records [`Self::record_lost`] never
/// stored, names no holder).
pub struct BoundedAuditLog<const N: usize> {
    events: [AuditEvent; N],
    /// The budget each held record counts against, by index (#504).
    charges: [Charge; N],
    /// Per principal holding records, in no order (#504 H-4).
    tallies: [Tally; N],
    tally_count: usize,
    /// Tally entries visited since the last [`Self::take_work`] (tests: per-record work).
    #[cfg(test)]
    work: core::cell::Cell<usize>,
    len: usize,
    next_sequence: u64,
    dropped: u64,
    /// Of [Self::dropped], the records a full log aged out (rather than a holder's own oldest).
    aged_out: u64,
    holder_budget: usize,
    ledger_budget: usize,
    /// Highest sequence handed to a reader; records at or below it are merged into only by a
    /// repeat of a read of this log (see `is_log_read`).
    read_through: u64,
    /// Whose the unread records pushed out were, as runs, oldest run first.
    loss_notes: [LossNote; LOSS_NOTES],
    loss_note_count: usize,
}

/// Runs of unread records pushed out whose holder the ring remembers for the reader (#504).
///
/// When every note is taken, the oldest note of the principal holding the most notes goes
/// (#524): a principal whose losses keep opening notes (two of a row's processes losing records
/// in turn, so no two of one holder's losses are adjacent) only ever drops its own older notes
/// while another principal holds fewer, so it cannot flush another principal's note. A dropped
/// note leaves its run's gap naming no holder; it never widens or merges another note, so a
/// loss is never put on a holder that did not lose it, and the counts, which come from the
/// sequences and not the notes, stay exact.
///
/// The property assumes few principals losing records at once (#524 review L-2): a principal
/// recording with no note of its own, among principals holding one note each, drops the oldest
/// note of all. A principal is an app row, shared by every process the row spawned or forked;
/// a process of no row (one the kernel launched outside the manifest, a fork of such a
/// process) and a pid already forgotten (records about it written after its release) are each
/// their own principal. With 32 or more of those losing records between two reads, an earlier
/// loss can still reach the reader naming no holder; it is never put on another holder.
pub const LOSS_NOTES: usize = 32;

/// Unread records pushed out, sequences `first..=last`, all of them `holder`'s, charged to
/// `principal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LossNote {
    first: u64,
    last: u64,
    holder: HolderId,
    program: u16,
    principal: u64,
}

const NO_NOTE: LossNote = LossNote {
    first: 0,
    last: 0,
    holder: HolderId::KERNEL,
    program: 0,
    principal: 0,
};

impl<const N: usize> BoundedAuditLog<N> {
    pub const fn new() -> Self {
        Self::with_holder_budget(AUDIT_HOLDER_BUDGET)
    }

    pub const fn with_holder_budget(holder_budget: usize) -> Self {
        Self::with_budgets(holder_budget, AUDIT_LEDGER_BUDGET)
    }

    /// A log with `holder_budget` ordinary and `ledger_budget` ledger records per holder.
    pub const fn with_budgets(holder_budget: usize, ledger_budget: usize) -> Self {
        Self {
            events: [AuditEvent::EMPTY; N],
            charges: [Charge {
                principal: 0,
                descendant: false,
                row: 0,
            }; N],
            tallies: [NO_TALLY; N],
            tally_count: 0,
            #[cfg(test)]
            work: core::cell::Cell::new(0),
            len: 0,
            next_sequence: 1,
            dropped: 0,
            aged_out: 0,
            holder_budget,
            ledger_budget,
            read_through: 0,
            loss_notes: [NO_NOTE; LOSS_NOTES],
            loss_note_count: 0,
        }
    }

    pub const fn holder_budget(&self) -> usize {
        self.holder_budget
    }

    pub const fn ledger_budget(&self) -> usize {
        self.ledger_budget
    }

    /// Ordinary records in the log charged to `holder`: the ones [`AUDIT_HOLDER_BUDGET`]
    /// bounds. Its ledger records are [`Self::ledger_held_by`].
    pub fn held_by(&self, holder: HolderId) -> usize {
        self.held_in_lane(holder, false)
    }

    /// Privacy-ledger records in the log charged to `holder` (bounded by
    /// [`AUDIT_LEDGER_BUDGET`]).
    pub fn ledger_held_by(&self, holder: HolderId) -> usize {
        self.held_in_lane(holder, true)
    }

    fn held_in_lane(&self, holder: HolderId, ledger: bool) -> usize {
        self.held()
            .iter()
            .filter(|event| {
                event.charged_holder() == holder
                    && lane_of(event) == if ledger { LEDGER } else { ORDINARY }
            })
            .count()
    }

    /// Records sequences up to `sequence` as handed to a reader. Notes of records lost at or
    /// below it are no longer needed: the reader has been told of those gaps.
    pub fn mark_read(&mut self, sequence: u64) {
        let before = self.read_through;
        self.read_through = self.read_through.max(sequence);
        for index in 0..self.len {
            let read = self.events[index].sequence;
            if read > before
                && read <= self.read_through
                && lane_of(&self.events[index]) == ORDINARY
            {
                let principal = self.charges[index].principal;
                if let Some(tally) = self.tally_index(principal) {
                    self.tallies[tally].unread = self.tallies[tally].unread.saturating_sub(1);
                }
            }
        }
        let mut kept = 0;
        for index in 0..self.loss_note_count {
            if self.loss_notes[index].last > self.read_through {
                self.loss_notes[kept] = self.loss_notes[index];
                kept += 1;
            }
        }
        self.loss_note_count = kept;
    }

    /// Highest sequence handed to a reader; 0 before the first read.
    pub fn read_through(&self) -> u64 {
        self.read_through
    }

    /// Records of `principal` in the log, ordinary ones or ledger ones: what its budget counts.
    pub fn held_by_principal(&self, principal: u64, ledger: bool) -> usize {
        let lane = if ledger { LEDGER } else { ORDINARY };
        self.tally_index(principal)
            .map_or(0, |tally| usize::from(self.tallies[tally].held[lane]))
    }

    /// Tally entries the ring has visited since the last call (tests only): the work of keeping
    /// budgets and choosing what to push out, which must stay within a small multiple of the
    /// number of principals per record (#504 H-4).
    #[cfg(test)]
    pub(crate) fn take_work(&self) -> usize {
        self.work.replace(0)
    }

    /// Principals holding records.
    pub fn principals(&self) -> usize {
        self.tally_count
    }

    fn tally_index(&self, principal: u64) -> Option<usize> {
        let found = self.tallies[..self.tally_count]
            .iter()
            .position(|tally| tally.principal == principal);
        #[cfg(test)]
        self.work
            .set(self.work.get() + found.map_or(self.tally_count, |index| index + 1));
        found
    }

    fn tally(&self, principal: u64) -> Tally {
        self.tally_index(principal)
            .map_or(NO_TALLY, |index| self.tallies[index])
    }

    /// Counts a record into its principal's tally (added) or out of it.
    fn count(&mut self, index: usize, added: bool) {
        let event = self.events[index];
        let charge = self.charges[index];
        let lane = lane_of(&event);
        let unread = event.sequence > self.read_through && lane == ORDINARY;
        let tally = match self.tally_index(charge.principal) {
            Some(tally) => tally,
            None => {
                self.tallies[self.tally_count] = Tally {
                    principal: charge.principal,
                    ..NO_TALLY
                };
                self.tally_count += 1;
                self.tally_count - 1
            }
        };
        let entry = &mut self.tallies[tally];
        let step = |value: u16| {
            if added {
                value.saturating_add(1)
            } else {
                value.saturating_sub(1)
            }
        };
        entry.held[lane] = step(entry.held[lane]);
        if charge.descendant {
            entry.descendants[lane] = step(entry.descendants[lane]);
        }
        if unread {
            entry.unread = step(entry.unread);
        }
        if lane == ORDINARY {
            if added && entry.oldest == 0 {
                entry.oldest = event.sequence;
            } else if !added && entry.oldest == event.sequence {
                let principal = charge.principal;
                let next = (0..self.len)
                    .filter(|&other| other != index)
                    .filter(|&other| {
                        self.charges[other].principal == principal
                            && lane_of(&self.events[other]) == ORDINARY
                    })
                    .map(|other| self.events[other].sequence)
                    .min()
                    .unwrap_or(0);
                self.tallies[tally].oldest = next;
            }
        }
        let entry = &mut self.tallies[tally];
        if entry.held.iter().all(|&held| held == 0) {
            self.tally_count -= 1;
            self.tallies[tally] = self.tallies[self.tally_count];
        }
    }

    /// Adds `event` (its sequence is assigned here), charged to its own holder's budget, and
    /// says where it went.
    pub fn record_event(&mut self, event: AuditEvent) -> Recorded {
        self.record_event_as(event, Charge::holder(event.charged_holder()))
    }

    /// Adds `event`, charged to `charge` (#504): the kernel charges every process of one app
    /// row (its instance, the programs it spawned, the processes it forked) to one principal,
    /// so children cannot multiply the row's share, and marks the instance's descendants, so
    /// they cannot spend the instance's share either.
    pub fn record_event_as(&mut self, mut event: AuditEvent, charge: Charge) -> Recorded {
        let holder = event.charged_holder();
        let log_read = is_log_read(&event) && event.kind == AuditKind::Authorize;
        // Access records (#407) are never merged into, and an authorization looks past them,
        // so a service's report between two identical uses does not split their record.
        let newest_of_holder = self.held().iter().rposition(|held| {
            held.charged_holder() == holder
                && held.kind != AuditKind::Access
                && (!log_read || is_log_read(held))
        });
        if let Some(index) = newest_of_holder {
            if self.is_repeat(&self.events[index], &event) {
                let merged = &mut self.events[index];
                merged.count = merged.count.max(1) + 1;
                return Recorded::Merged(merged.sequence);
            }
        }
        // #480: an allowed use identical to an unread record of the holder's is counted there
        // too when only other such uses of the holder's (and access records) are held after
        // it. A holder that alternates between a few uses (the compositor presents and checks
        // the display on every frame) then holds one record per use rather than one per
        // repetition, and does not push out its own unread records at its budget. The record
        // is marked: it no longer says where these uses fell among the others. A record of a
        // refusal or of a use that changes authority held between ends the run; a refusal
        // counted into an earlier refusal record holds no record between, so it does not.
        // Only within the ordinary lane: a launch, install (#561) or ledger record is never a
        // target, and never merges into one.
        if is_foldable_use(&event) && lane_of(&event) == ORDINARY {
            if let Some(index) = self.unread_repeat_across_uses(holder, &event) {
                let merged = &mut self.events[index];
                merged.count = merged.count.max(1) + 1;
                merged.flags |= AUDIT_FLAG_INTERLEAVED;
                return Recorded::Merged(merged.sequence);
            }
        }
        // #504: a refusal the holder already has an unread record of is counted there.
        if is_summarisable(&event) {
            let same = self.newest_unread_summarisable(holder, |held| same_refusal(held, &event));
            if let Some(index) = same {
                return self.summarise_repeat(index, &event);
            }
        }
        let lane = lane_of(&event);
        let room = self.room_in_principal(&event, charge, lane);
        // #504: rather than push out an unread record, or lose this one, an allowed use of the
        // very target an unread record of the holder's names (same class, resource, rights) is
        // counted there. Nothing else is folded: a use of another target, or one that changes
        // authority, pushes out a record of the holder's own, a loss the reader is told of and
        // that names its holder.
        let costs_an_unread = match room {
            Some(Some(index)) => self.events[index].sequence > self.read_through,
            Some(None) => true,
            None => false,
        };
        if costs_an_unread && is_foldable_use(&event) {
            let same = self.held().iter().rposition(|held| {
                held.sequence > self.read_through
                    && held.count < u32::MAX
                    && is_foldable_use(held)
                    && same_target(held, &event)
            });
            if let Some(index) = same {
                return self.summarise_into(index, AUDIT_FLAG_FOLDED);
            }
        }
        event.sequence = self.next_sequence;
        self.next_sequence += 1;
        match room {
            Some(Some(index)) if lane == LAUNCH => self.evict_launch(index),
            Some(Some(index)) => self.evict(index),
            Some(None) => {
                // #504 H-2: a descendant past its share with nothing of its own to give up
                // loses this record, not its instance's or a sibling's.
                self.note_loss(event.sequence, holder, event.program, charge.principal);
                self.dropped += 1;
                return Recorded::Lost(event.sequence);
            }
            None if self.len == N => match self.full_victim(&event, charge) {
                Some(victim) => {
                    self.aged_out += 1;
                    self.evict(victim);
                }
                None => {
                    self.note_loss(event.sequence, holder, event.program, charge.principal);
                    self.dropped += 1;
                    return Recorded::Lost(event.sequence);
                }
            },
            None => {}
        }
        self.events[self.len] = event;
        self.charges[self.len] = charge;
        self.len += 1;
        self.count(self.len - 1, true);
        Recorded::Stored(event.sequence)
    }

    /// Whether `event`, charged to `charge`, needs room made in its own principal's share of
    /// `lane`, and where: `None` for no need, `Some(Some(index))` for the record to push out,
    /// `Some(None)` when the event itself must go.
    ///
    /// The principal's budget in the lane bounds all of it (#504 M3). Within it (H-2) the
    /// instance keeps [`AUDIT_INSTANCE_RESERVE_PERCENT`]: its descendants together, and each
    /// of them alone ([`AUDIT_DESCENDANT_SHARE_PERCENT`]), have a smaller cap. The invariant:
    /// **a descendant's activity never pushes out an unread record of its row's instance or
    /// of a sibling.** A descendant over a cap gives up a record a reader already has, else its
    /// own oldest, else the new record. The instance at the budget gives up a read record,
    /// else its own oldest, else its row's oldest. Launch records have their own rule
    /// ([`Self::launch_victim`]).
    fn room_in_principal(
        &self,
        event: &AuditEvent,
        charge: Charge,
        lane: usize,
    ) -> Option<Option<usize>> {
        let budget = self.budget(lane);
        let tally = self.tally(charge.principal);
        let holder = event.charged_holder();
        let full = usize::from(tally.held[lane]) >= budget;
        let over_share = charge.descendant
            && (usize::from(tally.descendants[lane])
                >= budget - budget * AUDIT_INSTANCE_RESERVE_PERCENT / 100
                || self.held_in_charge(holder, charge.principal, lane)
                    >= (budget * AUDIT_DESCENDANT_SHARE_PERCENT / 100).max(1));
        if !full && !over_share {
            return None;
        }
        if lane == LAUNCH {
            return Some(Some(self.launch_victim(charge.row)));
        }
        let mine = |pick: &dyn Fn(usize) -> bool| {
            (0..self.len).find(|&index| {
                self.charges[index].principal == charge.principal
                    && lane_of(&self.events[index]) == lane
                    && pick(index)
            })
        };
        let read = |index: usize| self.events[index].sequence <= self.read_through;
        let own = |index: usize| self.events[index].charged_holder() == holder;
        if charge.descendant {
            // Only what the reader has, or the descendant's own.
            let read_of_descendants =
                mine(&|index| read(index) && (self.charges[index].descendant || full));
            return Some(read_of_descendants.or_else(|| mine(&own)));
        }
        let oldest = mine(&|_| true);
        Some(match oldest {
            Some(index) if read(index) => Some(index),
            _ => mine(&own).or(oldest),
        })
    }

    /// Ordinary or ledger or launch records of `holder` charged to `principal`.
    fn held_in_charge(&self, holder: HolderId, principal: u64, lane: usize) -> usize {
        (0..self.len)
            .filter(|&index| {
                self.charges[index].principal == principal
                    && lane_of(&self.events[index]) == lane
                    && self.events[index].charged_holder() == holder
            })
            .count()
    }

    const fn budget(&self, lane: usize) -> usize {
        match lane {
            ORDINARY => self.holder_budget,
            LEDGER => self.ledger_budget,
            INSTALL => AUDIT_INSTALL_BUDGET,
            _ => AUDIT_LAUNCH_BUDGET,
        }
    }

    /// The launch-lane record to push out when the lane is full, for a record about a program
    /// of `row` (#504 H-3, #523), in this order:
    ///
    /// 1. the oldest record the reader has;
    /// 2. the oldest unread launch of an ended program (its end is held too) of `row`, else of
    ///    the row holding the most such pairs (#523 review L-1): [`Self::evict_launch`] takes
    ///    its end with it, so the reader learns of neither and nothing it was told is left
    ///    without its end;
    /// 3. the oldest end whose launch is gone, of `row`, then of any row: since unread pairs go
    ///    together, the reader was handed that launch, and the end is what tells it the program
    ///    is gone;
    /// 4. the oldest record, a live program's launch.
    ///
    /// So a row's spawn churn pays with its own ended programs' records while it has any, and
    /// not with another row's program that started, was refused something and ended since the
    /// last read. The kernel keeps at most `MAX_NATIVE_CHILDREN` (6) programs alive at once, so
    /// at most 6 unread launches are of live programs and at most 6 unread ends are of programs
    /// whose launch the reader has (those alive when it last read); with
    /// [`AUDIT_LAUNCH_BUDGET`] above twice that, steps 3 and 4 are never reached.
    fn launch_victim(&self, row: u64) -> usize {
        let launches = || (0..self.len).filter(|&index| lane_of(&self.events[index]) == LAUNCH);
        let held = |kind: AuditKind, subject: HolderId| {
            launches().any(|index| {
                self.events[index].kind == kind && self.events[index].subject == subject
            })
        };
        let first = launches().next().unwrap_or(0);
        if self.events[first].sequence <= self.read_through {
            return first;
        }
        let ended_launch = |index: usize| {
            let event = &self.events[index];
            event.kind != AuditKind::Revoke && held(AuditKind::Revoke, event.subject)
        };
        let lone_end = |index: usize| {
            let event = &self.events[index];
            event.kind == AuditKind::Revoke && !held(AuditKind::Grant, event.subject)
        };
        let of_row = |index: usize| self.charges[index].row == row;
        // The unread pairs, oldest first: at most the lane's records. Finding them checks each
        // launch-lane record's partner over the held records, O(len²) at a full lane (about
        // 32 * 256 checks with the kernel's ring), paid only when the launch lane is full; the
        // per-row counts after it are O(pairs²).
        let mut pairs = [0usize; AUDIT_LAUNCH_BUDGET];
        let mut pair_count = 0;
        for index in launches().filter(|&index| ended_launch(index)) {
            if pair_count < pairs.len() {
                pairs[pair_count] = index;
                pair_count += 1;
            }
        }
        let pairs = &pairs[..pair_count];
        let pairs_of = |row: u64| {
            pairs
                .iter()
                .filter(|&&index| self.charges[index].row == row)
                .count()
        };
        // The recording row's oldest pair; else (#523 review L-1) the oldest pair of the row
        // holding the most, the oldest such row's on a tie, so a row with fewer pairs pays only
        // when no row holds more.
        let mut busiest: Option<(usize, usize)> = None;
        for &index in pairs {
            let held = pairs_of(self.charges[index].row);
            if busiest.is_none_or(|(_, most)| held > most) {
                busiest = Some((index, held));
            }
        }
        pairs
            .iter()
            .copied()
            .find(|&index| of_row(index))
            .or(busiest.map(|(index, _)| index))
            .or_else(|| launches().find(|&index| of_row(index) && lone_end(index)))
            .or_else(|| launches().find(|&index| lone_end(index)))
            .unwrap_or(first)
    }

    /// Pushes out launch-lane record `index` and, when it is an unread launch whose program's
    /// end is held unread too, that end with it (#523): a reader then never sees a launch
    /// without its end, nor an end it can mistake for one of a program it was told of.
    fn evict_launch(&mut self, index: usize) {
        let launch = self.events[index];
        let end = (launch.kind != AuditKind::Revoke && launch.sequence > self.read_through)
            .then(|| {
                (index + 1..self.len).find(|&other| {
                    let event = &self.events[other];
                    lane_of(event) == LAUNCH
                        && event.kind == AuditKind::Revoke
                        && event.subject == launch.subject
                })
            })
            .flatten();
        self.evict(index);
        if let Some(end) = end {
            // `evict` moved every later record down one.
            self.evict(end - 1);
        }
    }

    /// The record a full log pushes out for a record that its principal's share has room for
    /// (#504). A record a reader already has goes first, which loses nothing. Otherwise, from
    /// the ordinary records (launch records are never taken here):
    ///
    /// - when the principal recording holds at least its fair share (the ring's capacity over
    ///   the principals holding records), its own, as [`Self::room_in_principal`] picks;
    /// - else from the principal most over its fair share, by records since the last read,
    ///   then by records held;
    /// - else from the principal with the most records since the last read.
    ///
    /// So a principal within its fair share never loses an unread record while another is over
    /// it, and one recording past its fair share pays for its own records (the framing case: a
    /// principal one below another cannot make the other the victim). The choice costs a pass
    /// over the principals, not over the records.
    ///
    /// Only when no ordinary record may be taken (the ring holds ledger and launch records,
    /// and none of the recorder's own): a descendant loses its new record (`None`), so it never
    /// takes its instance's, a sibling's or another row's ledger record; any other recorder
    /// takes the oldest ledger record, a loss the reader is told of.
    fn full_victim(&self, event: &AuditEvent, charge: Charge) -> Option<usize> {
        if self.events[0].sequence <= self.read_through {
            return Some(0);
        }
        let principals = self.tally_count.max(1);
        let fair = N / principals;
        let mine = self.tally(charge.principal);
        if usize::from(mine.held[ORDINARY]) >= fair {
            // A descendant with nothing of its own gives up the new record (H-2).
            return self.own_oldest(event, charge).or_else(|| {
                (!charge.descendant)
                    .then(|| self.oldest_ordinary_of(charge.principal))
                    .flatten()
            });
        }
        #[cfg(test)]
        self.work.set(self.work.get() + self.tally_count);
        // Most records since the last read, then most held, then the oldest.
        let key = |tally: &Tally| {
            (
                tally.unread,
                tally.held[ORDINARY],
                core::cmp::Reverse(tally.oldest),
            )
        };
        // A descendant never makes its own row the victim (H-2): that would be its instance's
        // or a sibling's record.
        let eligible = |tally: &&Tally| {
            tally.held[ORDINARY] > 0 && !(charge.descendant && tally.principal == charge.principal)
        };
        let over = self.tallies[..self.tally_count]
            .iter()
            .filter(eligible)
            .filter(|tally| usize::from(tally.held[ORDINARY]) > fair)
            .max_by_key(|tally| key(tally));
        let victim = over.or_else(|| {
            self.tallies[..self.tally_count]
                .iter()
                .filter(eligible)
                .max_by_key(|tally| key(tally))
        });
        match victim {
            Some(victim) => self.oldest_ordinary_of(victim.principal),
            // No ordinary record to take. A descendant gives up its new record (H-2); anyone
            // else pushes out the oldest ledger record, still reported.
            None => self.own_oldest(event, charge).or_else(|| {
                (!charge.descendant)
                    .then(|| (0..self.len).find(|&index| lane_of(&self.events[index]) == LEDGER))
                    .flatten()
            }),
        }
    }

    /// The oldest ordinary record charged to `principal`.
    fn oldest_ordinary_of(&self, principal: u64) -> Option<usize> {
        (0..self.len).find(|&index| {
            self.charges[index].principal == principal && lane_of(&self.events[index]) == ORDINARY
        })
    }

    /// The oldest ordinary record of `event`'s own holder under `charge`.
    fn own_oldest(&self, event: &AuditEvent, charge: Charge) -> Option<usize> {
        let holder = event.charged_holder();
        (0..self.len).find(|&index| {
            self.charges[index].principal == charge.principal
                && lane_of(&self.events[index]) == ORDINARY
                && self.events[index].charged_holder() == holder
        })
    }

    /// Counts a repeat of the refusal at `index` (#504). A run of refusals that named no
    /// resource at all also keeps the last handle tried, in `resource_id`
    /// ([`AUDIT_FLAG_HANDLE_RANGE`]), so the run's range is on the record. [`same_refusal`]
    /// matches a walk only with a walk, so this never overwrites a named resource.
    fn summarise_repeat(&mut self, index: usize, event: &AuditEvent) -> Recorded {
        if is_walk(event) {
            let summary = &mut self.events[index];
            summary.flags |= AUDIT_FLAG_HANDLE_RANGE;
            summary.resource_id = event.handle;
        }
        self.summarise_into(index, AUDIT_FLAG_REPEATS)
    }

    /// The newest record of `holder` no reader has been handed that a refusal may be merged
    /// into and that `matches`.
    fn newest_unread_summarisable(
        &self,
        holder: HolderId,
        matches: impl Fn(&AuditEvent) -> bool,
    ) -> Option<usize> {
        self.held().iter().rposition(|held| {
            held.sequence > self.read_through
                && held.charged_holder() == holder
                && is_summarisable(held)
                && held.count < u32::MAX
                && matches(held)
        })
    }

    /// Counts one more refusal into the record at `index`, marked with `flag`.
    fn summarise_into(&mut self, index: usize, flag: u8) -> Recorded {
        let summary = &mut self.events[index];
        summary.count = summary.count.max(1) + 1;
        summary.flags |= flag;
        Recorded::Merged(summary.sequence)
    }

    /// The unread record of `holder`'s that `event` repeats ([`Self::is_repeat`]), when every
    /// record of the holder's after it is an allowed use that changes no authority
    /// ([`is_foldable_use`]): the newest such, searching back from the holder's newest record
    /// and stopping at its first record that is not such a use. Access records are passed
    /// over, as for the newest-record merge.
    fn unread_repeat_across_uses(&self, holder: HolderId, event: &AuditEvent) -> Option<usize> {
        for index in (0..self.len).rev() {
            let held = &self.events[index];
            if held.charged_holder() != holder || held.kind == AuditKind::Access {
                continue;
            }
            if held.sequence <= self.read_through
                || !is_foldable_use(held)
                || lane_of(held) != ORDINARY
            {
                return None;
            }
            if self.is_repeat(held, event) {
                return Some(index);
            }
        }
        None
    }

    /// `event` is an allowed use identical to `earlier` (but for sequence, time and count, and
    /// the [`AUDIT_FLAG_INTERLEAVED`] mark, so a marked record takes further repeats),
    /// `earlier` has not been read (or both are reads of this log), and its count has room.
    fn is_repeat(&self, earlier: &AuditEvent, event: &AuditEvent) -> bool {
        let comparable = |e: &AuditEvent| AuditEvent {
            sequence: 0,
            timestamp_ns: 0,
            count: 0,
            flags: e.flags & !AUDIT_FLAG_INTERLEAVED,
            ..*e
        };
        event.kind == AuditKind::Authorize
            && event.is_allowed()
            && (earlier.sequence > self.read_through || is_log_read(event))
            && earlier.count < u32::MAX
            && comparable(earlier) == comparable(event)
    }

    fn evict(&mut self, index: usize) {
        let gone = self.events[index];
        if gone.sequence > self.read_through {
            let principal = self.charges[index].principal;
            self.note_loss(
                gone.sequence,
                gone.charged_holder(),
                gone.program,
                principal,
            );
        }
        self.count(index, false);
        self.events.copy_within(index + 1..self.len, index);
        self.charges.copy_within(index + 1..self.len, index);
        self.len -= 1;
        self.dropped += 1;
    }

    /// Notes that unread record `sequence`, `holder`'s, charged to `principal`, is gone: a loss
    /// the reader will meet. A note it extends is one of the same holder's ending just before
    /// it or starting just after it; otherwise it takes a new note. When all are taken, the
    /// oldest note of the principal holding the most goes (#524, see [`LOSS_NOTES`]); that
    /// run's gap then names no holder.
    fn note_loss(&mut self, sequence: u64, holder: HolderId, program: u16, principal: u64) {
        let notes = &mut self.loss_notes[..self.loss_note_count];
        let same = |note: &LossNote| {
            note.holder == holder && note.program == program && note.principal == principal
        };
        if let Some(note) = notes
            .iter_mut()
            .find(|note| same(note) && note.last + 1 == sequence)
        {
            note.last = sequence;
            return;
        }
        if let Some(note) = notes
            .iter_mut()
            .find(|note| same(note) && sequence + 1 == note.first)
        {
            note.first = sequence;
            return;
        }
        if self.loss_note_count == LOSS_NOTES {
            let gone = self.busiest_principals_oldest_note(principal);
            self.loss_notes.copy_within(gone + 1.., gone);
            self.loss_note_count -= 1;
        }
        self.loss_notes[self.loss_note_count] = LossNote {
            first: sequence,
            last: sequence,
            holder,
            program,
            principal,
        };
        self.loss_note_count += 1;
    }

    /// The note a full set of notes drops (#524): the oldest of the principal holding the most
    /// notes, counting the one `recording` is about to take; a tie goes to `recording`, else to
    /// the principal whose oldest note is oldest. Notes are kept oldest first.
    ///
    /// Costs O(`LOSS_NOTES`²) comparisons (about a thousand), and only when a loss needs a new
    /// note while all are taken (#524 review N-2).
    fn busiest_principals_oldest_note(&self, recording: u64) -> usize {
        let notes = &self.loss_notes[..self.loss_note_count];
        let held = |principal: u64| {
            notes
                .iter()
                .filter(|note| note.principal == principal)
                .count()
                + usize::from(principal == recording)
        };
        let mut pick = 0;
        let mut most = 0;
        for (index, note) in notes.iter().enumerate() {
            let count = held(note.principal);
            let better = count > most
                || (count == most
                    && note.principal == recording
                    && notes[pick].principal != recording);
            // Notes come oldest first, so the first note seen of a principal is its oldest.
            let first_of_its_principal = notes[..index]
                .iter()
                .all(|earlier| earlier.principal != note.principal);
            if better && first_of_its_principal {
                pick = index;
                most = count;
            }
        }
        pick
    }

    /// The record a read returns for the `missing` sequences from `first` no longer held: one
    /// naming their holder when every one of them is noted as that holder's.
    fn lost_record(&self, first: u64, missing: u64) -> AuditEvent {
        let end = first + missing;
        let mut noted = 0u64;
        let mut owner: Option<(HolderId, u16)> = None;
        for note in &self.loss_notes[..self.loss_note_count] {
            let (from, to) = (note.first.max(first), (note.last + 1).min(end));
            if from >= to {
                continue;
            }
            match owner {
                None => owner = Some((note.holder, note.program)),
                Some(found) if found != (note.holder, note.program) => {
                    return AuditEvent::lost(first, missing)
                }
                Some(_) => {}
            }
            noted += to - from;
        }
        match owner {
            Some((holder, program)) if noted == missing && holder != HolderId::KERNEL => {
                AuditEvent::lost_by(first, missing, holder, program)
            }
            _ => AuditEvent::lost(first, missing),
        }
    }

    fn held(&self) -> &[AuditEvent] {
        &self.events[..self.len]
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Records a full log dropped as the oldest overall. Only these can be the records of a
    /// holder below its budget.
    pub fn aged_out(&self) -> u64 {
        self.aged_out
    }

    pub fn oldest_sequence(&self) -> Option<u64> {
        self.held().first().map(|event| event.sequence)
    }

    pub fn newest_sequence(&self) -> Option<u64> {
        self.held().last().map(|event| event.sequence)
    }

    /// Copies records with `sequence >= since` into `out`, oldest first, with an
    /// [`AuditEvent::lost`] record in place of every run of sequences that is no longer held
    /// (overwritten, or reserved by [`Self::record_lost`]). `since == 0` reads from 1.
    ///
    /// Returns `(count, next_since)` where `next_since` is one past the last sequence the
    /// returned records cover, or `self.next_sequence()` when `since` is past the end.
    pub fn read_from(&self, since: u64, out: &mut [AuditEvent]) -> (usize, u64) {
        let mut cursor = since.max(1);
        if cursor >= self.next_sequence {
            return (0, self.next_sequence);
        }
        let mut written = 0usize;
        for &event in self.held() {
            if event.sequence < cursor {
                continue;
            }
            if event.sequence > cursor {
                if written == out.len() {
                    return (written, cursor);
                }
                out[written] = self.lost_record(cursor, event.sequence - cursor);
                written += 1;
                cursor = event.sequence;
            }
            if written == out.len() {
                return (written, cursor);
            }
            out[written] = event;
            written += 1;
            cursor = event.sequence + 1;
        }
        if cursor < self.next_sequence && written < out.len() {
            out[written] = self.lost_record(cursor, self.next_sequence - cursor);
            written += 1;
            cursor = self.next_sequence;
        }
        (written, cursor)
    }

    /// Accounts for `missing` records that could not be written at all: their sequences are
    /// consumed and counted in [`Self::dropped`], so readers see the gap as a lost record.
    pub fn record_lost(&mut self, missing: u64) {
        self.next_sequence += missing;
        self.dropped += missing;
    }

    pub fn get(&self, sequence: u64) -> Option<AuditEvent> {
        self.held()
            .iter()
            .find(|event| event.sequence == sequence)
            .copied()
    }
}

/// A reader's use of its `AUDIT_READ` capability. A reader that has been handed its own read
/// record already knows of that read, so later identical reads may still merge into it;
/// otherwise every idle poll would store a record for the next poll to read.
///
/// Assumes one live reader: `read_through` is shared, so with a second reader a record handed
/// only to one could still change under it. The kernel grants `AUDIT_READ` without `DELEGATE`
/// and the manifest lets one row hold the grant, which keeps it so.
fn is_log_read(event: &AuditEvent) -> bool {
    event.class == ResourceClass::Audit && event.requested == Rights::AUDIT_READ
}

/// A record the ring may summarise refusals into, or a refusal it may summarise (#504): a
/// denied or refused use that is not a privacy-ledger record (those keep their own budget and
/// every destination), whose `count` is a summary count or unused. A spawn refusal is left
/// alone: its `count` holds the grant bits that were missing.
fn is_summarisable(event: &AuditEvent) -> bool {
    event.kind == AuditKind::Authorize
        && !event.is_allowed()
        && !event.is_ledger_record()
        && event.outcome != AuditOutcome::refused(PolicyRefusal::GrantNotHeld)
        && (event.count == 0 || event.is_summary())
}

/// An allowed use the ring may count into an earlier use of the same target at the holder's
/// budget (#504): an authorization, not a privacy-ledger record nor a read of this log (those
/// keep their own rules), and not one that changes or passes on authority: process and
/// lifecycle control, power, the audit log itself, or any use that asks to delegate. Those are
/// always stored, or the holder's own oldest record makes room.
fn is_foldable_use(event: &AuditEvent) -> bool {
    event.kind == AuditKind::Authorize
        && event.is_allowed()
        && !event.is_ledger_record()
        && !is_log_read(event)
        && !matches!(
            event.class,
            ResourceClass::ProcessControl
                | ResourceClass::LifecycleControl
                | ResourceClass::Power
                | ResourceClass::Audit
        )
        && !event.requested.contains(Rights::DELEGATE)
}

/// Two uses by the same holder of the same target: kind, actor, subject, class, resource,
/// rights, depth and program agree (the handle may differ).
fn same_target(held: &AuditEvent, event: &AuditEvent) -> bool {
    held.kind == event.kind
        && held.actor == event.actor
        && held.subject == event.subject
        && held.class == event.class
        && held.resource_id == event.resource_id
        && held.requested == event.requested
        && held.depth == event.depth
        && held.program == event.program
}

/// Whether a refusal's `resource_id` is a resource its handle resolved to (#504): every refusal
/// but an invalid or stale handle, which named no live capability of the holder.
fn names_its_resource(event: &AuditEvent) -> bool {
    let unresolved = matches!(
        CapabilityError::from_u8(event.outcome.error_code)
            .filter(|_| event.outcome.tag == AuditOutcome::TAG_DENIED),
        Some(CapabilityError::InvalidHandle | CapabilityError::StaleHandle)
    );
    // #504 H-1: a refusal that still names a target (a process-control probe names the pid it
    // aimed at) keeps it: only one naming no resource at all is a handle walk.
    !unresolved || event.resource_id != 0
}

/// The lane a record is budgeted in.
fn lane_of(event: &AuditEvent) -> usize {
    if event.flags & AUDIT_FLAG_LAUNCH != 0 {
        LAUNCH
    } else if event.flags & AUDIT_FLAG_INSTALL != 0 {
        INSTALL
    } else if event.is_ledger_record() {
        LEDGER
    } else {
        ORDINARY
    }
}

/// Whether a refusal record is a handle walk's (#504): one naming no resource, or a summary of
/// such refusals, whose `resource_id` is the last handle tried ([`AUDIT_FLAG_HANDLE_RANGE`]),
/// not a resource.
///
/// An invalid- or stale-handle refusal whose resource really is id 0 (the audit capability,
/// `Audit` class id 0) cannot be told from one naming nothing: it is taken as a walk and may
/// be summarised as a handle range of its operation and reason.
fn is_walk(event: &AuditEvent) -> bool {
    event.flags & AUDIT_FLAG_HANDLE_RANGE != 0 || !names_its_resource(event)
}

/// The same holder refused the same operation for the same reason (#504): kind, actor,
/// subject, class, rights, outcome, depth and program agree, and both are handle walks
/// ([`is_walk`]), which collapse per operation and reason keeping their handle range, or
/// neither is and both name the same resource. A walk is never merged into a record naming a
/// target, nor a refusal naming a target into a walk's range.
fn same_refusal(held: &AuditEvent, event: &AuditEvent) -> bool {
    held.kind == event.kind
        && held.actor == event.actor
        && held.subject == event.subject
        && held.class == event.class
        && held.requested == event.requested
        && held.outcome == event.outcome
        && held.depth == event.depth
        && held.program == event.program
        && match (is_walk(held), is_walk(event)) {
            (true, true) => true,
            (false, false) => held.resource_id == event.resource_id,
            _ => false,
        }
}

impl<const N: usize> AuditSink for BoundedAuditLog<N> {
    fn record(&mut self, event: AuditEvent) {
        self.record_event(event);
    }
}

impl<const N: usize> Default for BoundedAuditLog<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{authorize_audited, format_audit_line, AuditKind, AuditOutcome};
    use crate::AUDIT_FLAG_INSTALL;
    use crate::{
        CapabilityError, CapabilityHandle, CapabilityRecord, CapabilityState, HolderId, Provenance,
        ResourceRef, Rights, AUDIT_EVENT_SIZE_BYTES,
    };

    fn live_record(
        holder: HolderId,
        resource: ResourceRef,
        rights: Rights,
        generation: u32,
    ) -> CapabilityRecord {
        CapabilityRecord {
            state: CapabilityState::Live,
            holder,
            resource,
            rights,
            provenance: Provenance::root(holder),
            generation,
        }
    }

    #[test]
    fn sequences_monotonic_from_log() {
        let mut log = BoundedAuditLog::<4>::new();
        assert_eq!(log.next_sequence(), 1);
        for (slot, seq) in [99u64, 1, 42].into_iter().enumerate() {
            let event = crate::audit::event_for(
                seq,
                HolderId(1),
                ResourceRef::object(1),
                Rights::READ,
                CapabilityHandle::new(slot as u16, 1),
                0,
                Ok(()),
            );
            log.record(event);
        }
        assert_eq!(log.len(), 3);
        assert_eq!(log.oldest_sequence(), Some(1));
        assert_eq!(log.newest_sequence(), Some(3));
        assert_eq!(log.get(2).unwrap().sequence, 2);
    }

    /// A denied use: never merged, so every one takes a sequence.
    fn use_event(actor: u64) -> AuditEvent {
        crate::audit::event_for(
            0,
            HolderId(actor),
            ResourceRef::object(1),
            Rights::READ,
            CapabilityHandle::INVALID,
            0,
            Err(CapabilityError::InvalidHandle),
        )
    }

    fn row_charge(principal: u64, descendant: bool) -> Charge {
        Charge {
            principal,
            descendant,
            row: 0,
        }
    }

    /// The kernel granting `subject` a capability on object `slot`: charged to `subject`.
    fn grant_to(subject: u64, slot: u64) -> AuditEvent {
        AuditEvent::new(
            AuditKind::Grant,
            HolderId::KERNEL,
            ResourceRef::object(slot),
            Rights::READ,
        )
        .with_subject(HolderId(subject))
    }

    fn allowed_use(actor: u64, slot: u16) -> AuditEvent {
        crate::audit::event_for(
            0,
            HolderId(actor),
            ResourceRef::object(1),
            Rights::READ,
            CapabilityHandle::new(slot, 1),
            0,
            Ok(()),
        )
    }

    fn sequences<const N: usize>(log: &BoundedAuditLog<N>) -> alloc::vec::Vec<u64> {
        let mut buf = [AuditEvent::EMPTY; 16];
        let (count, _) = log.read_from(1, &mut buf);
        buf[..count]
            .iter()
            .map(|event| match event.kind {
                AuditKind::Lost => u64::MAX - event.resource_id,
                _ => event.sequence,
            })
            .collect()
    }

    #[test]
    fn a_holder_at_its_budget_displaces_only_its_own_records() {
        let mut log = BoundedAuditLog::<8>::with_holder_budget(3);
        log.record(use_event(1));
        // Grants to holder 2: nothing to merge, summarise or fold them into.
        for slot in 0..10 {
            log.record(grant_to(2, slot));
        }
        assert_eq!(log.held_by(HolderId(1)), 1);
        assert_eq!(log.held_by(HolderId(2)), 3);
        assert_eq!(log.dropped(), 7);
        assert_eq!(log.aged_out(), 0, "holder 2 only displaced its own records");
        assert_eq!(log.next_sequence(), 12);
        // Holder 1's record survives; holder 2's first seven are a lost run behind it, which
        // names holder 2.
        assert_eq!(sequences(&log), [1, u64::MAX - 7, 9, 10, 11]);
        let mut buf = [AuditEvent::EMPTY; 2];
        log.read_from(2, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost_by(2, 7, HolderId(2), 0));
    }

    #[test]
    fn a_full_log_below_the_budget_ages_out_the_oldest_record() {
        let mut log = BoundedAuditLog::<4>::with_holder_budget(3);
        for actor in 1..=6 {
            log.record(use_event(actor));
        }
        assert_eq!(log.dropped(), 2);
        assert_eq!(log.aged_out(), 2);
        assert_eq!(sequences(&log), [u64::MAX - 2, 3, 4, 5, 6]);
    }

    #[test]
    fn the_kernel_acting_on_a_holder_is_charged_to_that_holder() {
        let grant = AuditEvent::new(
            AuditKind::Grant,
            HolderId::KERNEL,
            ResourceRef::object(1),
            Rights::READ,
        )
        .with_subject(HolderId(5));
        assert_eq!(grant.charged_holder(), HolderId(5));
        assert_eq!(use_event(7).charged_holder(), HolderId(7));
        let kernel_only = AuditEvent::new(
            AuditKind::Revoke,
            HolderId::KERNEL,
            ResourceRef::object(1),
            Rights::empty(),
        );
        assert_eq!(kernel_only.charged_holder(), HolderId::KERNEL);
    }

    #[test]
    fn repeated_allowed_uses_merge_into_one_record() {
        let mut log = BoundedAuditLog::<8>::new();
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Stored(1));
        assert_eq!(log.get(1).unwrap().count, 0, "a single use has count 0");
        for _ in 0..4 {
            assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Merged(1));
        }
        // Another holder in between does not end the run.
        assert_eq!(log.record_event(allowed_use(2, 0)), Recorded::Stored(2));
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Merged(1));
        assert_eq!(log.get(1).unwrap().count, 6);
        assert_eq!(log.next_sequence(), 3);
        assert_eq!(log.dropped(), 0);
    }

    #[test]
    fn a_denial_or_a_different_use_ends_the_run() {
        let mut log = BoundedAuditLog::<8>::new();
        log.record(allowed_use(1, 0));
        log.record(allowed_use(1, 0));
        assert_eq!(log.record_event(use_event(1)), Recorded::Stored(2));
        assert_eq!(
            log.record_event(use_event(1)),
            Recorded::Merged(2),
            "a repeated denial is summarised, not merged into the allowed run"
        );
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Stored(3));
        assert_eq!(
            log.record_event(allowed_use(1, 1)),
            Recorded::Stored(4),
            "other handle"
        );
        assert_eq!(log.get(1).unwrap().count, 2);
        assert_eq!(log.get(3).unwrap().count, 0);
    }

    #[test]
    fn a_record_handed_to_a_reader_is_not_merged_into() {
        let mut log = BoundedAuditLog::<8>::new();
        log.record(allowed_use(1, 0));
        log.record(allowed_use(1, 0));
        log.mark_read(1);
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Stored(2));
        assert_eq!(
            log.get(1).unwrap().count,
            2,
            "what the reader saw stays as it was"
        );
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Merged(2));
    }

    #[test]
    fn a_reader_polling_an_idle_log_holds_one_record_and_takes_no_sequences() {
        let reader = HolderId(3);
        let read = crate::audit::event_for(
            0,
            reader,
            ResourceRef {
                class: ResourceClass::Audit,
                id: 0,
                instance_generation: 0,
            },
            Rights::AUDIT_READ,
            CapabilityHandle::new(0, 1),
            0,
            Ok(()),
        );
        let mut log = BoundedAuditLog::<64>::new();
        log.record(use_event(1));
        let mut since = 1;
        let mut poll = |log: &mut BoundedAuditLog<64>| {
            log.record(read);
            let mut buf = [AuditEvent::EMPTY; 8];
            let (count, next_since) = log.read_from(since, &mut buf);
            if count > 0 {
                log.mark_read(next_since - 1);
            }
            since = next_since;
            count
        };
        assert_eq!(poll(&mut log), 2, "the denial and the first read");
        let after_first = log.next_sequence();
        for _ in 0..100 {
            assert_eq!(poll(&mut log), 0);
        }
        assert_eq!(log.next_sequence(), after_first);
        assert_eq!(log.held_by(reader), 1);
        assert_eq!(log.get(2).unwrap().count, 101);

        log.record(use_event(1));
        assert_eq!(poll(&mut log), 1, "new records still reach the reader");
        assert_eq!(log.held_by(reader), 1);

        // The reader's own uses between polls (writing what it read to its store) do not
        // start a new read record.
        let store_write = crate::audit::event_for(
            0,
            reader,
            ResourceRef::object(0x4F_0000),
            Rights::WRITE,
            CapabilityHandle::new(1, 1),
            0,
            Ok(()),
        );
        log.record(store_write);
        assert_eq!(poll(&mut log), 1, "the store write");
        log.record(store_write.with_result(Ok(())));
        log.record(crate::audit::event_for(
            0,
            reader,
            ResourceRef::object(0x4F_0000),
            Rights::READ,
            CapabilityHandle::new(1, 1),
            0,
            Ok(()),
        ));
        assert_eq!(poll(&mut log), 2, "a second write and a read of the store");
        assert_eq!(poll(&mut log), 0);
        let reads = (1..log.next_sequence())
            .filter_map(|sequence| log.get(sequence))
            .filter(is_log_read)
            .count();
        assert_eq!(reads, 1, "still one read record");
    }

    #[test]
    fn read_through_only_moves_forward() {
        let mut log = BoundedAuditLog::<8>::new();
        assert_eq!(log.read_through(), 0);
        log.mark_read(5);
        log.mark_read(3);
        assert_eq!(log.read_through(), 5);
    }

    #[test]
    fn a_saturated_count_starts_a_new_record() {
        let mut log = BoundedAuditLog::<8>::new();
        let nearly_full = allowed_use(1, 0).with_count(u32::MAX as usize - 1);
        assert_eq!(log.record_event(nearly_full), Recorded::Stored(1));
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Merged(1));
        assert_eq!(log.get(1).unwrap().count, u32::MAX);
        assert_eq!(log.record_event(allowed_use(1, 0)), Recorded::Stored(2));
    }

    #[test]
    fn overflow_drops_oldest_and_reports_the_loss() {
        let mut log = BoundedAuditLog::<4>::new();
        for slot in 0..6 {
            log.record(allowed_use(1, slot));
        }
        assert_eq!(log.len(), 4);
        assert_eq!(log.dropped(), 2);
        assert_eq!(log.oldest_sequence(), Some(3));
        assert_eq!(log.newest_sequence(), Some(6));
        let mut buf = [AuditEvent::EMPTY; 8];
        let (count, next) = log.read_from(1, &mut buf);
        assert_eq!(count, 5);
        assert_eq!(next, 7);
        assert_eq!(buf[0].kind, AuditKind::Lost);
        assert_eq!((buf[0].sequence, buf[0].resource_id), (1, 2));
        assert_eq!(buf[0].lost_holder(), Some(HolderId(1)));
        assert_eq!(buf[1].sequence, 3);
        assert_eq!(buf[4].sequence, 6);
        let (count, next) = log.read_from(5, &mut buf[..2]);
        assert_eq!(count, 2);
        assert_eq!(next, 7);
        assert_eq!(buf[0].sequence, 5);
        assert_eq!(buf[1].sequence, 6);
        let (count, next) = log.read_from(99, &mut buf);
        assert_eq!(count, 0);
        assert_eq!(next, 7);
    }

    #[test]
    fn a_reader_that_keeps_up_never_sees_a_lost_record() {
        let mut log = BoundedAuditLog::<4>::new();
        let mut buf = [AuditEvent::EMPTY; 4];
        let mut cursor = 1;
        for round in 0..10u64 {
            for slot in 0..3 {
                log.record(allowed_use(round, slot));
            }
            let (count, next) = log.read_from(cursor, &mut buf);
            assert_eq!(count, 3);
            assert!(buf[..count]
                .iter()
                .all(|event| event.kind != AuditKind::Lost));
            assert_eq!(buf[0].sequence, cursor);
            log.mark_read(next - 1);
            cursor = next;
        }
        assert_eq!(cursor, 31);
        assert_eq!(log.dropped(), 26);
    }

    #[test]
    fn the_lost_count_is_exact_after_many_overwrites() {
        let mut log = BoundedAuditLog::<64>::new();
        for actor in 0..1000 {
            log.record(use_event(actor));
        }
        assert_eq!(log.dropped(), 936);
        let mut buf = [AuditEvent::EMPTY; 8];
        let (count, next) = log.read_from(0, &mut buf);
        assert_eq!(count, 8);
        assert_eq!(buf[0], AuditEvent::lost(1, 936));
        assert_eq!(buf[1].sequence, 937);
        assert_eq!(buf[1].actor, HolderId(936));
        assert_eq!(next, 944);
        assert_eq!(buf[0].sequence + buf[0].resource_id, buf[1].sequence);
    }

    #[test]
    fn unwritable_records_leave_a_gap_readers_are_told_about() {
        let mut log = BoundedAuditLog::<8>::new();
        log.record(use_event(1));
        log.record_lost(3);
        log.record(use_event(2));
        log.record_lost(2);
        assert_eq!(log.dropped(), 5);
        assert_eq!(log.next_sequence(), 8);
        let mut buf = [AuditEvent::EMPTY; 8];
        let (count, next) = log.read_from(1, &mut buf);
        assert_eq!(count, 4);
        assert_eq!(buf[0].sequence, 1);
        assert_eq!(buf[1], AuditEvent::lost(2, 3));
        assert_eq!(buf[2].sequence, 5);
        assert_eq!(buf[3], AuditEvent::lost(6, 2));
        assert_eq!(next, 8);

        let (count, next) = log.read_from(1, &mut buf[..2]);
        assert_eq!(
            (count, next),
            (2, 5),
            "a full buffer stops after the lost record"
        );
    }

    #[test]
    fn authorize_audited_records_errors() {
        let holder = HolderId(3);
        let resource = ResourceRef::object(2);
        let handle = CapabilityHandle::new(1, 2);
        let record = live_record(holder, resource, Rights::READ, 2);
        let mut log = BoundedAuditLog::<8>::new();

        assert!(
            authorize_audited(&mut log, 0, &record, handle, holder, resource, Rights::READ).is_ok()
        );
        assert_eq!(log.get(1).unwrap().outcome.tag, AuditOutcome::TAG_ALLOWED);

        let wrong_holder = HolderId(9);
        assert_eq!(
            authorize_audited(
                &mut log,
                0,
                &record,
                handle,
                wrong_holder,
                resource,
                Rights::READ
            ),
            Err(CapabilityError::UnauthorizedHolder)
        );
        assert_eq!(
            CapabilityError::from_u8(log.get(2).unwrap().outcome.error_code),
            Some(CapabilityError::UnauthorizedHolder)
        );

        assert_eq!(
            authorize_audited(
                &mut log,
                0,
                &record,
                handle,
                holder,
                resource,
                Rights::WRITE
            ),
            Err(CapabilityError::MissingRight)
        );
        assert_eq!(
            CapabilityError::from_u8(log.get(3).unwrap().outcome.error_code),
            Some(CapabilityError::MissingRight)
        );

        let mut stale = record;
        stale.state = CapabilityState::Revoked;
        assert_eq!(
            authorize_audited(&mut log, 0, &stale, handle, holder, resource, Rights::READ),
            Err(CapabilityError::Revoked)
        );
        assert_eq!(
            CapabilityError::from_u8(log.get(4).unwrap().outcome.error_code),
            Some(CapabilityError::Revoked)
        );

        stale.state = CapabilityState::Live;
        stale.generation = 1;
        assert_eq!(
            authorize_audited(&mut log, 0, &stale, handle, holder, resource, Rights::READ),
            Err(CapabilityError::StaleHandle)
        );
        assert_eq!(
            CapabilityError::from_u8(log.get(5).unwrap().outcome.error_code),
            Some(CapabilityError::StaleHandle)
        );
    }

    #[test]
    fn format_audit_line_exact() {
        let allowed = crate::audit::event_for(
            7,
            HolderId(5),
            ResourceRef::process(9, 1),
            Rights::OBSERVE,
            CapabilityHandle::new(2, 3),
            0,
            Ok(()),
        );
        let mut line = alloc::string::String::new();
        format_audit_line(&allowed, &mut line).unwrap();
        assert_eq!(
            line,
            "[AUD ] seq=7 kind=authorize actor=5 class=process-control resource=9 op=observe outcome=allowed depth=0 t=0"
        );

        let denied = crate::audit::event_for(
            8,
            HolderId(5),
            ResourceRef::process(9, 1),
            Rights::TERMINATE,
            CapabilityHandle::new(2, 3),
            0,
            Err(CapabilityError::MissingRight),
        );
        line.clear();
        format_audit_line(&denied, &mut line).unwrap();
        assert_eq!(
            line,
            "[AUD ] seq=8 kind=authorize actor=5 class=process-control resource=9 op=terminate outcome=missing-right depth=0 t=0"
        );

        let revoke = AuditEvent::new(
            AuditKind::Revoke,
            HolderId::KERNEL,
            ResourceRef::process(9, 1),
            Rights::empty(),
        )
        .with_subject(HolderId(5))
        .with_count(3);
        line.clear();
        format_audit_line(&revoke, &mut line).unwrap();
        assert_eq!(
            line,
            "[AUD ] seq=0 kind=revoke actor=0 class=process-control resource=9 op=none outcome=allowed depth=0 subject=5 count=3 t=0"
        );

        let refused = AuditEvent::new(
            AuditKind::Authorize,
            HolderId(5),
            ResourceRef::process(9, 1),
            Rights::TERMINATE,
        )
        .refused(crate::audit::PolicyRefusal::SelfTerminate);
        line.clear();
        format_audit_line(&refused, &mut line).unwrap();
        assert!(line.contains(" outcome=self-terminate "), "{line}");

        line.clear();
        format_audit_line(&AuditEvent::lost(4, 60), &mut line).unwrap();
        assert_eq!(line, "[AUD ] seq=4 kind=lost missing=60");
        line.clear();
        format_audit_line(&AuditEvent::lost_by(4, 60, HolderId(9), 2), &mut line).unwrap();
        assert_eq!(line, "[AUD ] seq=4 kind=lost missing=60 holder=9");
        let mut summary = denied.with_count(7);
        summary.flags = crate::AUDIT_FLAG_REPEATS;
        summary.program = 2;
        line.clear();
        format_audit_line(&summary, &mut line).unwrap();
        assert!(
            line.ends_with(" count=7 summary=repeats program=2 t=0"),
            "{line}"
        );
        assert_eq!(AUDIT_EVENT_SIZE_BYTES, 64);
        assert_eq!(core::mem::size_of::<AuditEvent>(), 64);
    }

    fn net_access(actor: u64, port: u16) -> AuditEvent {
        let dest = crate::NetDestination {
            transport: crate::NetTransport::Tcp,
            addr: [10, 0, 2, 2],
            port,
        };
        crate::AccessRecord::new(
            HolderId(actor),
            0x5304,
            ResourceClass::Network,
            dest.encode(),
            Rights::NET_CONNECT,
            crate::NetAccessPhase::Connected as u8,
        )
        .into_event()
    }

    #[test]
    fn identical_access_records_are_never_merged() {
        let mut log = BoundedAuditLog::<8>::new();
        log.record(net_access(1, 80));
        log.record(net_access(1, 80));
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn an_authorization_merges_past_the_holders_access_records() {
        let mut log = BoundedAuditLog::<8>::new();
        log.record(allowed_use(1, 2));
        log.record(net_access(1, 80));
        assert_eq!(log.record_event(allowed_use(1, 2)), Recorded::Merged(1));
        assert_eq!(log.get(1).unwrap().count, 2);
        assert_eq!(log.len(), 2);
    }

    /// #408: one app opening 100 destinations displaces only its own records.
    #[test]
    fn a_client_reporting_many_destinations_displaces_only_its_own_records() {
        let mut log = BoundedAuditLog::<64>::new();
        for actor in 2..6 {
            log.record(use_event(actor));
            log.record(net_access(actor, 443));
        }
        for port in 0..100 {
            log.record(net_access(1, 1000 + port));
        }
        assert_eq!(log.ledger_held_by(HolderId(1)), AUDIT_LEDGER_BUDGET);
        assert_eq!(log.held_by(HolderId(1)), 0);
        for actor in 2..6 {
            assert_eq!(log.held_by(HolderId(actor)), 1);
            assert_eq!(log.ledger_held_by(HolderId(actor)), 1);
        }
        assert_eq!(log.aged_out(), 0);
        assert_eq!(log.dropped(), 100 - AUDIT_LEDGER_BUDGET as u64);
    }

    fn file_access(actor: u64, object: u64) -> AuditEvent {
        crate::AccessRecord::new(
            HolderId(actor),
            0x5400,
            ResourceClass::PersistentObject,
            object,
            Rights::WRITE,
            1,
        )
        .into_event()
    }

    /// #561 review M3: an installer's install records are budgeted in a lane of their own, so
    /// its file accesses and ordinary records, however many between two reads, never push one
    /// out; past the lane's budget its own oldest install record goes, as a loss naming it.
    #[test]
    fn install_records_survive_the_installers_other_records() {
        let install = |object: u64| {
            let mut event = file_access(7, object);
            event.flags = AUDIT_FLAG_INSTALL;
            event
        };
        let shell = row_charge(0x5400, false);
        let mut log = BoundedAuditLog::<256>::new();
        let Recorded::Stored(head) = log.record_event_as(install(1), shell) else {
            panic!()
        };
        for object in 0..200u64 {
            log.record_event_as(file_access(7, 0x1000 + object), shell);
            log.record_event_as(use_event(7), shell);
        }
        assert_eq!(
            log.get(head).map(|event| event.flags),
            Some(AUDIT_FLAG_INSTALL)
        );
        let dropped = log.dropped();
        // Filling the lane pushes out only the installer's own oldest install record.
        for object in 2..=(AUDIT_INSTALL_BUDGET as u64 + 1) {
            assert!(matches!(
                log.record_event_as(install(object), shell),
                Recorded::Stored(_)
            ));
        }
        assert!(log.get(head).is_none());
        assert_eq!(log.dropped(), dropped + 1);
        let mut out = [AuditEvent::new(
            AuditKind::Access,
            HolderId(0),
            ResourceRef::object(0),
            Rights::empty(),
        ); 256];
        let (read, _) = log.read_from(head, &mut out);
        // The reader meets the gap where the head was, naming the installer.
        assert_eq!((out[0].kind, out[0].sequence), (AuditKind::Lost, head));
        assert_eq!(out[0].lost_holder(), Some(HolderId(7)));
        assert!(read > 0);
    }

    fn net_refusal(actor: u64) -> AuditEvent {
        AuditEvent::new(
            AuditKind::Authorize,
            HolderId(actor),
            ResourceRef {
                class: ResourceClass::Network,
                id: 0x50_0a4d_0032,
                instance_generation: 0,
            },
            Rights::NET_CONNECT,
        )
        .refused(crate::audit::PolicyRefusal::DestinationDenied)
    }

    #[test]
    fn ledger_records_are_access_records_and_destination_refusals() {
        assert!(net_access(1, 80).is_ledger_record());
        assert!(file_access(1, 0x4D_0001).is_ledger_record());
        let refused_file = file_access(1, 0x99).with_result(Err(CapabilityError::WrongResource));
        assert!(refused_file.is_ledger_record());
        assert!(net_refusal(1).is_ledger_record());
        assert!(!use_event(1).is_ledger_record());
        assert!(!allowed_use(1, 0).is_ledger_record());
        let other_refusal = net_refusal(1).refused(crate::audit::PolicyRefusal::StaleTarget);
        assert!(!other_refusal.is_ledger_record());
    }

    /// #432: an app at its object-record budget keeps its access records when its own
    /// object uses keep coming between two drains.
    #[test]
    fn a_busy_app_keeps_its_newest_access_records() {
        let budget = 16;
        let mut log = BoundedAuditLog::<64>::with_budgets(budget, AUDIT_LEDGER_BUDGET);
        let app = HolderId(7);
        log.record(net_access(7, 443));
        log.record(net_refusal(7));
        for object in 0..3 {
            log.record(file_access(7, 0x4D_0001 + object));
        }
        // A burst of object writes, each a distinct (unmerged) use.
        for slot in 0..100 {
            log.record(allowed_use(7, slot));
        }
        assert_eq!(log.held_by(app), budget);
        assert_eq!(log.ledger_held_by(app), 5, "every ledger record kept");
        assert_eq!(log.aged_out(), 0);
        // #504: past its budget its uses are counted into its newest one, not lost.
        assert_eq!(log.dropped(), 0);
        let newest = log.get(log.newest_sequence().unwrap()).unwrap();
        assert_eq!(newest.flags, AUDIT_FLAG_FOLDED);
        assert_eq!(newest.count as usize, 100 - (budget - 1));
        let mut buf = [AuditEvent::EMPTY; 32];
        let (count, _) = log.read_from(1, &mut buf);
        let kept: alloc::vec::Vec<u64> = buf[..count]
            .iter()
            .filter(|event| event.is_ledger_record())
            .map(|event| event.sequence)
            .collect();
        assert_eq!(kept, [1, 2, 3, 4, 5]);
        assert!(buf[..count]
            .iter()
            .all(|event| event.kind != AuditKind::Lost));
    }

    /// The ledger lane is bounded too: past its budget an app loses its own oldest ledger
    /// records (reported lost), never its ordinary ones or anyone else's.
    #[test]
    fn ledger_records_past_their_budget_displace_only_older_ledger_records() {
        let mut log = BoundedAuditLog::<64>::with_budgets(4, 2);
        log.record(use_event(1));
        log.record(use_event(2));
        for object in 0..5 {
            log.record(file_access(2, object));
        }
        assert_eq!(log.held_by(HolderId(2)), 1);
        assert_eq!(log.ledger_held_by(HolderId(2)), 2);
        assert_eq!(log.dropped(), 3);
        assert_eq!(sequences(&log), [1, 2, u64::MAX - 3, 6, 7]);
    }

    /// A refusal of `class` on resource `id` by `actor`, denied with `error`.
    fn refusal(actor: u64, class: ResourceClass, id: u64, error: CapabilityError) -> AuditEvent {
        crate::audit::event_for(
            0,
            HolderId(actor),
            ResourceRef {
                class,
                id,
                instance_generation: 0,
            },
            Rights::READ,
            CapabilityHandle::new(id as u16, 1),
            0,
            Err(error),
        )
    }

    /// A refusal of handle `slot` that names no resource (resource 0): a handle walk's.
    fn walk_probe(
        actor: u64,
        class: ResourceClass,
        slot: u64,
        error: CapabilityError,
    ) -> AuditEvent {
        crate::audit::event_for(
            0,
            HolderId(actor),
            ResourceRef {
                class,
                id: 0,
                instance_generation: 0,
            },
            Rights::READ,
            CapabilityHandle::new(slot as u16, 1),
            0,
            Err(error),
        )
    }

    /// Every record a reader from sequence 1 is handed, read in pages as the audit service does.
    fn read_all<const N: usize>(log: &BoundedAuditLog<N>) -> alloc::vec::Vec<AuditEvent> {
        let mut out = alloc::vec::Vec::new();
        let mut since = 1;
        loop {
            let mut buf = [AuditEvent::EMPTY; 8];
            let (count, next) = log.read_from(since, &mut buf);
            out.extend_from_slice(&buf[..count]);
            if count < buf.len() {
                return out;
            }
            since = next;
        }
    }

    const FAMILIES: [ResourceClass; 5] = [
        ResourceClass::PersistentObject,
        ResourceClass::ProcessControl,
        ResourceClass::IpcEndpoint,
        ResourceClass::Network,
        ResourceClass::Console,
    ];
    const ERRORS: [CapabilityError; 3] = [
        CapabilityError::InvalidHandle,
        CapabilityError::StaleHandle,
        CapabilityError::WrongResource,
    ];

    /// #504: the hostile program's handle walk, 1,280 handle values across five capability
    /// calls, refused for three reasons between two reads, beside another holder's records.
    #[test]
    fn a_refusal_flood_keeps_every_other_holders_records_and_counts_its_own_exactly() {
        let mut log = BoundedAuditLog::<64>::new();
        let (other, walker) = (HolderId(5), HolderId(9));
        log.record(allowed_use(5, 0));
        log.record(use_event(5));
        log.record(allowed_use(5, 1));
        let mut walked = 0u64;
        for family in FAMILIES {
            for handle in 0..256u64 {
                log.record(walk_probe(9, family, handle, ERRORS[(handle % 3) as usize]));
                walked += 1;
            }
        }
        assert_eq!(walked, 1280);
        log.record(allowed_use(5, 2));
        let records = read_all(&log);
        // A reader is handed every sequence: a record, or a lost run.
        let mut next = 1;
        for event in &records {
            assert_eq!(event.sequence, next);
            next = match event.kind {
                AuditKind::Lost => event.sequence + event.resource_id,
                _ => event.sequence + 1,
            };
        }
        assert_eq!(next, log.next_sequence());
        let of = |holder| records.iter().filter(move |e| e.charged_holder() == holder);
        assert_eq!(
            of(other).count(),
            4,
            "the other holder's records are all there"
        );
        // Every loss is the walker's own, and named so.
        let lost: u64 = records
            .iter()
            .filter(|e| e.kind == AuditKind::Lost)
            .inspect(|e| assert_eq!(e.lost_holder(), Some(walker), "{e:?}"))
            .map(|e| e.resource_id)
            .sum();
        assert_eq!(lost, log.dropped());
        // The refusals of handles that named nothing are one record per call and reason, with
        // their handle range; the wrong-resource ones are one record per resource, and the
        // walker's budget, not anyone else's, makes room for them.
        let walk: alloc::vec::Vec<&AuditEvent> = of(walker).collect();
        assert!(walk.len() <= AUDIT_HOLDER_BUDGET);
        for family in FAMILIES {
            let ranges: alloc::vec::Vec<&&AuditEvent> = walk
                .iter()
                .filter(|e| e.class == family && e.flags & AUDIT_FLAG_HANDLE_RANGE != 0)
                .collect();
            assert!(ranges.len() <= 2, "{family:?}: {ranges:?}");
        }
        let unresolved = walk
            .iter()
            .find(|e| e.outcome == AuditOutcome::denied(CapabilityError::InvalidHandle))
            .expect("an invalid-handle run survives");
        assert_eq!(
            unresolved.flags,
            AUDIT_FLAG_REPEATS | AUDIT_FLAG_HANDLE_RANGE
        );
        assert!(unresolved.resource_id > unresolved.handle, "{unresolved:?}");
    }

    /// #504 M1: a holder at its budget cannot hide an allowed use of another target, least of
    /// all one that changes authority, inside a record naming something else.
    #[test]
    fn a_use_past_the_budget_is_never_hidden_in_a_record_of_another_target() {
        let use_of = |class, id, rights| {
            crate::audit::event_for(
                0,
                HolderId(2),
                ResourceRef {
                    class,
                    id,
                    instance_generation: 0,
                },
                rights,
                CapabilityHandle::new(1, 1),
                0,
                Ok(()),
            )
        };
        let mut log = BoundedAuditLog::<256>::new();
        log.record(use_event(3));
        for id in 0..AUDIT_HOLDER_BUDGET as u64 {
            log.record(use_of(ResourceClass::PersistentObject, id, Rights::READ));
        }
        let first_of_holder = 2;
        for (class, id, rights) in [
            (ResourceClass::ProcessControl, 777, Rights::TERMINATE),
            (ResourceClass::IpcEndpoint, 999, Rights::WRITE),
        ] {
            let Recorded::Stored(seq) = log.record_event(use_of(class, id, rights)) else {
                panic!("{class:?} was merged");
            };
            let kept = log.get(seq).unwrap();
            assert_eq!((kept.class, kept.resource_id, kept.flags), (class, id, 0));
        }
        // Room came from the holder's own oldest records, a loss that names it.
        let mut buf = [AuditEvent::EMPTY; 2];
        log.read_from(1, &mut buf);
        assert_eq!(buf[0].sequence, 1, "holder 3's record is kept");
        assert_eq!(
            buf[1],
            AuditEvent::lost_by(first_of_holder, 2, HolderId(2), 0)
        );
        // A repeat of a target it already has unread is counted there instead.
        let again = use_of(ResourceClass::PersistentObject, 40, Rights::READ);
        let Recorded::Merged(seq) = log.record_event(again) else {
            panic!("a use of the same target is folded");
        };
        assert_eq!(log.get(seq).unwrap().resource_id, 40);
        assert_eq!(log.get(seq).unwrap().flags, AUDIT_FLAG_FOLDED);
        // ... but never a use that changes authority.
        let delegate = use_of(ResourceClass::PersistentObject, 41, Rights::DELEGATE);
        log.record(delegate);
        log.record(use_of(ResourceClass::PersistentObject, 42, Rights::WRITE));
        assert!(matches!(log.record_event(delegate), Recorded::Stored(_)));
    }

    /// #504 M2: a dummy refusal does not hide the probe of a real resource after it.
    #[test]
    fn a_refusal_of_another_resource_is_its_own_record() {
        let mut log = BoundedAuditLog::<64>::new();
        let wrong = CapabilityError::WrongResource;
        log.record(refusal(2, ResourceClass::PersistentObject, 1, wrong));
        let probe = refusal(2, ResourceClass::PersistentObject, 0x4D_0001, wrong);
        assert_eq!(log.record_event(probe), Recorded::Stored(2));
        assert_eq!(log.get(2).unwrap().resource_id, 0x4D_0001);
        assert_eq!(log.record_event(probe), Recorded::Merged(2));
        // Handles that named nothing collapse, keeping the first and last tried.
        let mut log = BoundedAuditLog::<64>::new();
        for slot in 3..103u64 {
            log.record(walk_probe(
                2,
                ResourceClass::Console,
                slot,
                CapabilityError::InvalidHandle,
            ));
        }
        let run = log.get(1).unwrap();
        assert_eq!(log.next_sequence(), 2);
        assert_eq!(run.count, 100);
        assert_eq!(run.flags, AUDIT_FLAG_REPEATS | AUDIT_FLAG_HANDLE_RANGE);
        assert_eq!(run.handle, CapabilityHandle::new(3, 1).encode());
        assert_eq!(run.resource_id, CapabilityHandle::new(102, 1).encode());
    }

    /// A refusal naming a target and a handle walk's refusal of the same operation and reason
    /// stay two records, in either order: a walk never overwrites the named target with its
    /// handle range, and a target equal to a walk's last handle is not counted into the walk.
    #[test]
    fn a_named_refusal_and_a_handle_walk_never_merge() {
        let invalid = CapabilityError::InvalidHandle;
        let target = 0x4D_0001;
        // Named, then a walk.
        let mut log = BoundedAuditLog::<64>::new();
        let named = refusal(2, ResourceClass::ProcessControl, target, invalid);
        assert_eq!(log.record_event(named), Recorded::Stored(1));
        let walk = walk_probe(2, ResourceClass::ProcessControl, 9, invalid);
        assert_eq!(log.record_event(walk), Recorded::Stored(2));
        let kept = log.get(1).unwrap();
        assert_eq!((kept.resource_id, kept.count, kept.flags), (target, 0, 0));
        // Two walks still collapse, away from the named record.
        let walk_end = walk_probe(2, ResourceClass::ProcessControl, 10, invalid);
        assert_eq!(log.record_event(walk_end), Recorded::Merged(2));
        assert_eq!(log.get(1).unwrap().resource_id, target);

        // A walk, then a refusal naming the very id the walk's range ends on.
        let mut log = BoundedAuditLog::<64>::new();
        for slot in [3u64, 4] {
            log.record(walk_probe(2, ResourceClass::ProcessControl, slot, invalid));
        }
        let run = log.get(1).unwrap();
        assert_eq!(run.flags & AUDIT_FLAG_HANDLE_RANGE, AUDIT_FLAG_HANDLE_RANGE);
        let aimed = refusal(2, ResourceClass::ProcessControl, run.resource_id, invalid);
        assert_eq!(log.record_event(aimed), Recorded::Stored(2));
        assert_eq!(log.get(1).unwrap().count, 2);
        assert_eq!(log.get(2).unwrap().resource_id, run.resource_id);
    }

    /// #504 L-2: a descendant recording into a full ring that holds no ordinary record it may
    /// take loses its own new record; it never takes a ledger record of its instance.
    #[test]
    fn a_descendant_never_takes_a_ledger_record_to_make_room() {
        const ROW: u64 = 1 << 63 | 0x5400;
        let mut log = BoundedAuditLog::<8>::with_budgets(8, 8);
        for port in 0..8 {
            assert!(matches!(
                log.record_event_as(net_access(1, 1000 + port), row_charge(ROW, false)),
                Recorded::Stored(_)
            ));
        }
        let lost = log.record_event_as(use_event(2), row_charge(ROW, true));
        assert_eq!(lost, Recorded::Lost(9));
        assert!(
            (1..=8).all(|sequence| log.get(sequence).is_some()),
            "every ledger record is kept"
        );
        // Anyone else, with no ordinary record to take, still takes the oldest ledger record.
        assert_eq!(
            log.record_event_as(use_event(3), Charge::holder(HolderId(3))),
            Recorded::Stored(10)
        );
        assert!(log.get(1).is_none());
    }

    /// #504 H-2: inside one row, a spawned program's activity never pushes out an unread record
    /// of the row's instance or of a sibling; each child is held to its share and pays with
    /// its own records.
    #[test]
    fn children_cannot_spend_their_instances_or_siblings_records() {
        let mut log = BoundedAuditLog::<256>::new();
        let (shell, row) = (200, 300);
        for slot in 0..10 {
            log.record_event_as(grant_to(shell, slot), row_charge(row, false));
        }
        let sibling = 201;
        for slot in 0..5 {
            log.record_event_as(grant_to(sibling, slot), row_charge(row, true));
        }
        let mut lost_children = 0;
        for child in 202..207u64 {
            for slot in 0..100 {
                if let Recorded::Lost(_) =
                    log.record_event_as(grant_to(child, slot), row_charge(row, true))
                {
                    lost_children += 1;
                }
            }
        }
        // The shell's and the quiet sibling's records are all still there.
        for slot in 0..10 {
            assert!(log
                .held()
                .iter()
                .any(|e| e.subject == HolderId(shell) && e.resource_id == slot));
        }
        assert_eq!(log.held_in_charge(HolderId(sibling), row, ORDINARY), 5);
        let budget = AUDIT_HOLDER_BUDGET;
        let each = budget * AUDIT_DESCENDANT_SHARE_PERCENT / 100;
        let pool = budget - budget * AUDIT_INSTANCE_RESERVE_PERCENT / 100;
        for child in 202..207u64 {
            assert!(log.held_in_charge(HolderId(child), row, ORDINARY) <= each);
        }
        assert!(usize::from(log.tally(row).descendants[ORDINARY]) <= pool);
        // A child that found the pool full lost its own new records, said so.
        assert!(lost_children > 0);
        // The shell, still within its reserve, records as before.
        assert!(matches!(
            log.record_event_as(grant_to(shell, 99), row_charge(row, false)),
            Recorded::Stored(_)
        ));
        let records = read_all(&log);
        // Losses are the children's (a run spanning two children names neither).
        for event in records.iter().filter(|e| e.kind == AuditKind::Lost) {
            if let Some(holder) = event.lost_holder() {
                assert!((202..207).contains(&holder.0), "{event:?}");
            }
        }
        let held = records.iter().filter(|e| e.kind != AuditKind::Lost).count() as u64;
        assert_eq!(
            held + log.dropped(),
            log.next_sequence() - 1,
            "counts exact"
        );
    }

    /// #504 H-2: a forked process's ledger share still holds an ordinary fetch's records (a
    /// lookup, its name, a connection, its closes), as the BusyBox `wget` makes.
    #[test]
    fn a_descendants_ledger_share_holds_a_fetch() {
        let mut log = BoundedAuditLog::<256>::new();
        for port in 0..5 {
            let recorded = log.record_event_as(net_access(7, 4000 + port), row_charge(300, true));
            assert!(
                matches!(recorded, Recorded::Stored(_)),
                "{port}: {recorded:?}"
            );
        }
        assert_eq!(log.dropped(), 0);
    }

    /// #504 H-3: a row spawning and reaping 200 programs in one drain window cannot push out
    /// another row's live program's launch record.
    #[test]
    fn spawn_churn_cannot_push_out_a_live_programs_launch_record() {
        let launch = |pid: u64, end: bool| {
            let mut event = AuditEvent::new(
                if end {
                    AuditKind::Revoke
                } else {
                    AuditKind::Grant
                },
                HolderId::KERNEL,
                ResourceRef::process(pid, 0),
                Rights::empty(),
            )
            .with_subject(HolderId(pid));
            event.flags = AUDIT_FLAG_LAUNCH;
            event
        };
        let kernel = Charge::holder(HolderId::KERNEL);
        let mut log = BoundedAuditLog::<256>::new();
        let Recorded::Stored(live) = log.record_event_as(launch(900, false), kernel) else {
            panic!()
        };
        for pid in 1000..1200u64 {
            log.record_event_as(launch(pid, false), kernel);
            log.record_event_as(grant_to(pid, 0), row_charge(400, true));
            log.record_event_as(launch(pid, true), kernel);
        }
        assert_eq!(log.get(live).unwrap().subject, HolderId(900));
        assert!(usize::from(log.tally(0).held[LAUNCH]) <= AUDIT_LAUNCH_BUDGET);
    }

    /// A program's launch (`end` false) or end record, as `native_spawn` writes them.
    fn launch_record(pid: u64, end: bool) -> AuditEvent {
        let mut event = AuditEvent::new(
            if end {
                AuditKind::Revoke
            } else {
                AuditKind::Grant
            },
            HolderId::KERNEL,
            ResourceRef::process(pid, 0),
            Rights::empty(),
        )
        .with_subject(HolderId(pid));
        event.flags = AUDIT_FLAG_LAUNCH;
        event
    }

    /// #523: a row running 64 spawn-and-exit cycles between two reads pays with its own ended
    /// programs' records. Another row's program that started and ended in that time keeps both
    /// records, and so does the end of a program whose launch the reader already has.
    #[test]
    fn spawn_churn_pays_with_its_own_rows_ended_programs() {
        let (churning, other) = (0x5400, 0x5304);
        let mut log = BoundedAuditLog::<256>::new();
        let record = |log: &mut BoundedAuditLog<256>, pid, end, row| {
            let Recorded::Stored(sequence) =
                log.record_event_as(launch_record(pid, end), Charge::launch(row))
            else {
                panic!("a launch-lane record is always stored")
            };
            sequence
        };
        // A program of the churning row the reader was told of, still running at the read.
        let told = record(&mut log, 800, false, churning);
        log.mark_read(told);
        let told_end = record(&mut log, 800, true, churning);
        // Another row's program starts and ends.
        let launched = record(&mut log, 900, false, other);
        let ended = record(&mut log, 900, true, other);
        for pid in 1000..1064u64 {
            record(&mut log, pid, false, churning);
            record(&mut log, pid, true, churning);
        }
        assert_eq!(log.get(launched).unwrap().subject, HolderId(900));
        assert_eq!(log.get(ended).unwrap().subject, HolderId(900));
        assert_eq!(log.get(told_end).unwrap().subject, HolderId(800));
        assert!(usize::from(log.tally(0).held[LAUNCH]) <= AUDIT_LAUNCH_BUDGET);
        // No launch is held without its end, but for the told program's (read and pushed out).
        let held = log.held();
        for event in held.iter().filter(|e| lane_of(e) == LAUNCH) {
            let pair = held.iter().any(|e| {
                lane_of(e) == LAUNCH && e.subject == event.subject && e.kind != event.kind
            });
            assert!(pair || event.subject == HolderId(800), "{event:?}");
        }
        // Every loss is reported and counted.
        let records = read_all(&log);
        let held = records.iter().filter(|e| e.kind != AuditKind::Lost).count() as u64;
        assert_eq!(held + log.dropped(), log.next_sequence() - 1);
    }

    /// #523 review L-1: at a full lane, a row with live children and its own ended pairs, and a
    /// third row starting its first program: the pair taken is the busy row's, never the quiet
    /// row's single pair, which is the oldest.
    #[test]
    fn a_full_launch_lane_takes_from_the_row_holding_the_most_pairs() {
        let (quiet, churning, newcomer) = (0x5304, 0x5400, 0x5305);
        let mut log = BoundedAuditLog::<256>::new();
        let mut record = |pid, end, row| {
            let Recorded::Stored(sequence) =
                log.record_event_as(launch_record(pid, end), Charge::launch(row))
            else {
                panic!()
            };
            sequence
        };
        let quiet_pair = [record(900, false, quiet), record(900, true, quiet)];
        for pid in 100..106 {
            record(pid, false, churning);
        }
        for pid in 200..212 {
            record(pid, false, churning);
            record(pid, true, churning);
        }
        assert_eq!(log.tally(0).held[LAUNCH] as usize, AUDIT_LAUNCH_BUDGET);
        let mut churning_pairs = 12;
        // The churning row's pairs pay, one per new launch, while it holds two or more.
        let mut pid = 300;
        while churning_pairs >= 2 {
            log.record_event_as(launch_record(pid, false), Charge::launch(newcomer));
            churning_pairs -= 1;
            pid += 1;
            for sequence in quiet_pair {
                assert!(log.get(sequence).is_some(), "the quiet row's pair is kept");
            }
        }
        // Live launches are never taken while a pair is held.
        for pid in 100..106 {
            assert!(log.held().iter().any(|e| e.subject == HolderId(pid)));
        }
    }

    /// #523 review N-1: a launch-lane record is charged to the kernel's budget but its holder
    /// is the program it is about, so a lost run of one program's launch and end names that
    /// program to the reader; the note is kept for that.
    #[test]
    fn a_lost_launch_pair_names_its_program() {
        let mut log = BoundedAuditLog::<256>::new();
        log.record_event_as(
            launch_record(7, false).with_program(2),
            Charge::launch(0x5400),
        );
        log.record_event_as(
            launch_record(7, true).with_program(2),
            Charge::launch(0x5400),
        );
        for pid in 100..(100 + AUDIT_LAUNCH_BUDGET as u64 - 2) {
            log.record_event_as(launch_record(pid, false), Charge::launch(0x5304));
        }
        log.record_event_as(launch_record(500, false), Charge::launch(0x5305));
        let mut buf = [AuditEvent::EMPTY; 1];
        log.read_from(1, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost_by(1, 2, HolderId(7), 2));
    }

    /// #504 H-4: a full ring with the reader stalled: an attacker one below a busy service
    /// cannot make the service the victim; and choosing costs work in principals, not records.
    #[test]
    fn a_full_ring_takes_from_the_principal_recording_past_its_fair_share() {
        let mut log = BoundedAuditLog::<256>::new();
        let (service, attacker) = (10, 11);
        let fill = |log: &mut BoundedAuditLog<256>, principal: u64, records: u64| {
            for slot in 0..records {
                log.record_event_as(grant_to(principal, slot), row_charge(principal, false));
            }
        };
        fill(&mut log, service, 64);
        fill(&mut log, 12, 64);
        fill(&mut log, 13, 64);
        fill(&mut log, attacker, 63);
        fill(&mut log, 14, 1);
        assert_eq!(log.len(), 256);
        log.take_work();
        log.record_event_as(grant_to(attacker, 1000), row_charge(attacker, false));
        let work = log.take_work();
        assert!(work <= 6 * log.principals() + 6, "work {work}");
        assert_eq!(
            log.held_by_principal(service, false),
            64,
            "the service keeps every record"
        );
        assert_eq!(
            log.held_by_principal(attacker, false),
            63,
            "the attacker paid"
        );
        // A quiet principal recording takes from the one most over its fair share by recent
        // records, never from one within it.
        log.record_event_as(grant_to(14, 5), row_charge(14, false));
        assert_eq!(log.held_by_principal(14, false), 2);
        assert!(log.held_by_principal(attacker, false) >= 62);
    }

    /// #504 H-1: invalid-handle probes that still name their target (a terminate of a pid)
    /// keep each target: they are never a handle range, and never overwritten.
    #[test]
    fn invalid_handle_probes_of_named_targets_keep_each_target() {
        let mut log = BoundedAuditLog::<64>::new();
        let terminate = |pid: u64, slot: u16| {
            crate::audit::event_for(
                0,
                HolderId(2),
                ResourceRef::process(pid, 0),
                Rights::TERMINATE,
                CapabilityHandle::new(slot, 1),
                0,
                Err(CapabilityError::InvalidHandle),
            )
        };
        for (slot, pid) in [(1, 0xA), (2, 0xB), (3, 0xC), (4, 0xA), (5, 0xB)] {
            log.record(terminate(pid, slot));
        }
        let records = read_all(&log);
        let targets: alloc::vec::Vec<(u64, u32, u8)> = records
            .iter()
            .map(|e| (e.resource_id, e.count, e.flags & AUDIT_FLAG_HANDLE_RANGE))
            .collect();
        assert_eq!(targets, [(0xA, 2, 0), (0xB, 2, 0), (0xC, 0, 0)]);
        // The kernel's line shows a range as handles, never as a resource.
        let mut walk = BoundedAuditLog::<8>::new();
        for slot in 7..9 {
            walk.record(walk_probe(2, ResourceClass::Console, slot, ERRORS[0]));
        }
        let mut line = alloc::string::String::new();
        crate::format_audit_line(&walk.get(1).unwrap(), &mut line).unwrap();
        assert!(!line.contains(" resource="), "{line}");
        let first = CapabilityHandle::new(7, 1).encode();
        let last = CapabilityHandle::new(8, 1).encode();
        assert!(
            line.contains(&alloc::format!(" handles={first}..{last} ")),
            "{line}"
        );
    }

    /// #504 M3: a row and its six children, flooding beside five busy rows, cannot push out a
    /// quiet row's unread records; every loss is reported, and names a busy holder.
    #[test]
    fn a_row_and_its_children_cannot_push_out_a_quiet_rows_records() {
        let mut log = BoundedAuditLog::<256>::new();
        let quiet_row = 400;
        for slot in 0..3 {
            log.record_event_as(grant_to(40, slot), row_charge(quiet_row, false));
        }
        for round in 0..300u64 {
            for row in 0..5u64 {
                log.record_event_as(grant_to(100 + row, round), row_charge(1000 + row, false));
            }
            // The row's instance (pid 200) and its six spawned children, one budget.
            for pid in 200..207u64 {
                log.record_event_as(grant_to(pid, round), row_charge(300, pid != 200));
            }
        }
        for seq in 1..=3 {
            assert_eq!(log.get(seq).unwrap().subject, HolderId(40), "seq {seq}");
        }
        assert!(log.held_by_principal(300, false) <= AUDIT_HOLDER_BUDGET);
        let records = read_all(&log);
        let mut next = 1;
        for event in &records {
            assert_eq!(event.sequence, next);
            if event.kind == AuditKind::Lost {
                assert_ne!(event.lost_holder(), Some(HolderId(40)));
                next += event.resource_id;
            } else {
                next += 1;
            }
        }
        assert_eq!(next, log.next_sequence());
        let held = records.iter().filter(|e| e.kind != AuditKind::Lost).count() as u64;
        assert_eq!(
            held + log.dropped(),
            log.next_sequence() - 1,
            "counts exact"
        );
    }

    /// More kinds of refusal than the budget: each is its own record, and the holder's own
    /// oldest makes room, a loss that names it; another holder is unaffected.
    #[test]
    fn refusals_past_the_budget_push_out_the_holders_own_oldest() {
        let mut log = BoundedAuditLog::<16>::with_budgets(4, 2);
        log.record(use_event(1));
        for (index, class) in FAMILIES.into_iter().enumerate() {
            for error in ERRORS {
                log.record(refusal(2, class, index as u64, error));
            }
        }
        assert_eq!(log.held_by(HolderId(2)), 4);
        assert_eq!(log.next_sequence(), 17);
        assert_eq!(log.dropped(), 11);
        let records = read_all(&log);
        assert_eq!(records[0].sequence, 1, "holder 1's record is kept");
        assert_eq!(records[1], AuditEvent::lost_by(2, 11, HolderId(2), 0));
        // A repeat of a kind the holder still has unread goes to that record.
        log.record(refusal(2, FAMILIES[4], 4, ERRORS[2]));
        assert_eq!(log.get(16).unwrap().count, 2);
        assert_eq!(log.get(16).unwrap().flags, AUDIT_FLAG_REPEATS);
        assert_eq!(log.record_event(use_event(3)), Recorded::Stored(17));
    }

    /// #504: past its budget an app's allowed uses of a target it has unread are counted
    /// there; refusals are not folded at all.
    #[test]
    fn allowed_uses_past_the_budget_fold_only_into_the_same_target() {
        let mut log = BoundedAuditLog::<16>::with_budgets(3, 2);
        log.record(allowed_use(2, 0));
        log.record(refusal(2, FAMILIES[0], 0, ERRORS[0]));
        log.record(allowed_use(2, 1));
        // `allowed_use` names object 1 whatever the handle: one target.
        for slot in 2..6 {
            assert_eq!(log.record_event(allowed_use(2, slot)), Recorded::Merged(3));
        }
        assert!(matches!(
            log.record_event(refusal(2, FAMILIES[1], 0, ERRORS[0])),
            Recorded::Stored(4)
        ));
        assert_eq!(
            (log.get(3).unwrap().count, log.get(3).unwrap().flags),
            (5, AUDIT_FLAG_FOLDED)
        );
        assert_eq!(log.dropped(), 1);
        // A read of this log is never folded: it keeps its own merge rule.
        let read = crate::audit::event_for(
            0,
            HolderId(2),
            ResourceRef {
                class: ResourceClass::Audit,
                id: 0,
                instance_generation: 0,
            },
            Rights::AUDIT_READ,
            CapabilityHandle::new(9, 1),
            0,
            Ok(()),
        );
        assert_eq!(log.record_event(read), Recorded::Stored(5));
    }

    /// What a reader has been handed is never changed; a holder at its budget makes room by
    /// dropping a record already read, which loses nothing.
    #[test]
    fn records_already_read_are_never_summarised_into_and_make_room_first() {
        let mut log = BoundedAuditLog::<16>::with_budgets(2, 2);
        log.record(refusal(2, FAMILIES[0], 0, ERRORS[0]));
        log.record(refusal(2, FAMILIES[1], 0, ERRORS[0]));
        log.mark_read(2);
        assert_eq!(
            log.record_event(refusal(2, FAMILIES[0], 1, ERRORS[0])),
            Recorded::Stored(3),
            "a repeat of a record the reader has is a new record"
        );
        assert_eq!(log.get(1), None, "the read record made room");
        assert_eq!(log.get(3).unwrap().flags, 0);
        assert_eq!(
            log.record_event(refusal(2, FAMILIES[2], 0, ERRORS[0])),
            Recorded::Stored(4)
        );
        // Read records made all the room so far: nothing the reader has not seen is gone.
        let mut buf = [AuditEvent::EMPTY; 4];
        let (count, _) = log.read_from(3, &mut buf);
        assert!(buf[..count].iter().all(|e| e.kind != AuditKind::Lost));
        // Now both of its records are unread: a new kind pushes out its oldest, reported.
        assert_eq!(
            log.record_event(refusal(2, FAMILIES[3], 0, ERRORS[0])),
            Recorded::Stored(5)
        );
        log.read_from(3, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost_by(3, 1, HolderId(2), 0));
    }

    #[test]
    fn ledger_records_spawn_refusals_and_allowed_uses_are_not_summarised() {
        let mut log = BoundedAuditLog::<16>::new();
        log.record(net_refusal(1));
        assert_eq!(log.record_event(net_refusal(1)), Recorded::Stored(2));
        let spawn = AuditEvent::new(
            AuditKind::Authorize,
            HolderId(1),
            ResourceRef::process(1, 1),
            Rights::empty(),
        )
        .refused(crate::audit::PolicyRefusal::GrantNotHeld)
        .with_count(4);
        log.record(spawn);
        assert_eq!(log.record_event(spawn), Recorded::Stored(4));
        log.record(file_access(1, 7).with_result(Err(CapabilityError::WrongResource)));
        assert_eq!(
            log.record_event(file_access(1, 7).with_result(Err(CapabilityError::WrongResource))),
            Recorded::Stored(6)
        );
        assert!((1..=6).all(|seq| log.get(seq).unwrap().flags == 0));
    }

    /// A lost run names its holder only when every record in it is noted as that holder's.
    #[test]
    fn a_lost_run_names_its_holder_only_when_it_was_all_that_holders() {
        // Two holders of one principal at its budget each lose their own oldest: one run of
        // two holders' records names neither.
        let mut log = BoundedAuditLog::<8>::with_holder_budget(2);
        log.record_event_as(grant_to(1, 0), row_charge(50, false));
        log.record_event_as(grant_to(2, 0), row_charge(50, true));
        log.record_event_as(grant_to(2, 1), row_charge(50, true));
        let mut buf = [AuditEvent::EMPTY; 1];
        log.read_from(1, &mut buf);
        assert_eq!(buf[0].sequence, 1);
        log.read_from(2, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost_by(2, 1, HolderId(2), 0));
        log.record_event_as(grant_to(1, 1), row_charge(50, false));
        log.read_from(1, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost(1, 2), "holders 1 and 2");
        // Records never stored name nobody.
        let mut log = BoundedAuditLog::<8>::new();
        log.record_lost(2);
        log.read_from(1, &mut buf);
        assert_eq!(buf[0].lost_holder(), None);
        // A spawned program's lost record names it too.
        let mut log = BoundedAuditLog::<8>::with_holder_budget(1);
        log.record(grant_to(4, 0).with_program(2));
        log.record(grant_to(4, 1).with_program(2));
        log.read_from(1, &mut buf);
        assert_eq!(buf[0], AuditEvent::lost_by(1, 1, HolderId(4), 2));
        // Read gaps are forgotten once the reader is past them.
        log.mark_read(2);
        assert_eq!(log.loss_note_count, 0);
    }

    /// #524: two of one row's descendants losing records in turn open a note per loss, but
    /// only ever drop their own row's older notes: another principal's earlier loss still names
    /// it, no gap names a holder that did not lose every record in it, and counts stay exact.
    #[test]
    fn alternating_recorders_cannot_flush_another_principals_loss_note() {
        let mut log = BoundedAuditLog::<64>::with_budgets(2, 2);
        let (a, row_b) = (100, 200);
        for slot in 0..3 {
            log.record_event_as(grant_to(a, slot), row_charge(a, false));
        }
        assert_eq!(log.loss_note_count, 1, "A lost its oldest record");
        let mut lost_by_b = 0;
        for turn in 0..65u64 {
            let child = 201 + turn % 2;
            let before = log.dropped();
            log.record_event_as(grant_to(child, turn), row_charge(row_b, true));
            lost_by_b += log.dropped() - before;
        }
        assert_eq!(lost_by_b, 64, "every turn after the first loses one");
        assert_eq!(log.loss_note_count, LOSS_NOTES);
        let records = read_all(&log);
        assert_eq!(records[0], AuditEvent::lost_by(1, 1, HolderId(a), 0));
        let mut next = 1;
        let mut lost = 0;
        for event in &records {
            assert_eq!(event.sequence, next);
            if event.kind == AuditKind::Lost {
                if let Some(holder) = event.lost_holder() {
                    assert!(
                        (event.sequence == 1 && holder == HolderId(a))
                            || (event.sequence > 3 && (201..=202).contains(&holder.0)),
                        "{event:?}"
                    );
                }
                lost += event.resource_id;
                next += event.resource_id;
            } else {
                next += 1;
            }
        }
        assert_eq!(lost, log.dropped(), "counts exact");
        assert_eq!(next, log.next_sequence());
    }

    /// A full log ages out the oldest ordinary record before any ledger record.
    #[test]
    fn a_full_log_ages_out_ordinary_records_before_ledger_records() {
        let mut log = BoundedAuditLog::<4>::with_budgets(4, 4);
        log.record(file_access(1, 0));
        log.record(use_event(2));
        log.record(file_access(3, 0));
        log.record(use_event(4));
        log.record(use_event(5));
        assert_eq!(log.aged_out(), 1);
        assert_eq!(sequences(&log), [1, u64::MAX - 1, 3, 4, 5]);
        // All ledger records: the oldest goes, still reported.
        let mut log = BoundedAuditLog::<2>::with_budgets(4, 4);
        for actor in 1..=3 {
            log.record(file_access(actor, 0));
        }
        assert_eq!(sequences(&log), [u64::MAX - 1, 2, 3]);
    }

    /// The kernel's ring (`AUDIT_RING_CAPACITY` in `kernel/src/capability/audit.rs`).
    const KERNEL_RING: usize = 256;

    /// One compositor use per frame, as `test-system-isolation` measured it during a pick
    /// (#480): two presents and an inspect of output 0, every frame.
    fn display_use(actor: u64, rights: Rights) -> AuditEvent {
        crate::audit::event_for(
            0,
            HolderId(actor),
            ResourceRef::display(0),
            rights,
            CapabilityHandle::new(10, 1),
            0,
            Ok(()),
        )
    }

    /// #480: during a pick the compositor (pid 4) presented about 75 frames between two of the
    /// audit service's one-second reads, each frame two presents and an inspect of the
    /// display. Merged only into its newest record, every frame took two new records, so it
    /// passed its budget of 64 unread records and the next record of another kind (a client
    /// buffer, an input use) pushed out its own oldest unread one: a loss naming it. Merged
    /// into its unread record of the same use, it holds one record per use, with the count.
    #[test]
    fn uses_repeated_between_other_records_merge_and_a_busy_frame_loop_loses_nothing() {
        const COMPOSITOR: u64 = 4;
        const FRAMES: u32 = 150;
        const CLIENTS: u64 = 8;
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        for frame in 0..FRAMES {
            log.record(display_use(COMPOSITOR, Rights::DISPLAY_PRESENT));
            log.record(display_use(COMPOSITOR, Rights::DISPLAY_PRESENT));
            log.record(display_use(COMPOSITOR, Rights::INSPECT));
            // Now and then a use of another target: each client's buffer, the input seat.
            if u64::from(frame) < CLIENTS {
                log.record(crate::audit::event_for(
                    0,
                    HolderId(COMPOSITOR),
                    ResourceRef::shared_buffer(100 + u64::from(frame)),
                    Rights::READ,
                    CapabilityHandle::new(20 + frame as u16, 1),
                    1,
                    Ok(()),
                ));
            }
        }
        log.record(crate::audit::event_for(
            0,
            HolderId(COMPOSITOR),
            ResourceRef::input(0),
            Rights::INPUT_CONSUME,
            CapabilityHandle::new(11, 1),
            0,
            Ok(()),
        ));
        let read = read_all(&log);
        assert!(
            read.iter().all(|event| event.kind != AuditKind::Lost),
            "nothing lost"
        );
        assert_eq!(log.dropped(), 0);
        // The worst case with eight clients: two display uses, one per client buffer, the
        // input seat.
        let held = log.held_by(HolderId(COMPOSITOR));
        assert_eq!(held, 2 + CLIENTS as usize + 1);
        assert!(held < AUDIT_HOLDER_BUDGET);
        let count_of = |rights: Rights| {
            read.iter()
                .filter(|event| event.class == ResourceClass::Display && event.requested == rights)
                .map(|event| event.count)
                .collect::<alloc::vec::Vec<_>>()
        };
        assert_eq!(count_of(Rights::DISPLAY_PRESENT), [2 * FRAMES]);
        assert_eq!(count_of(Rights::INSPECT), [FRAMES]);
        // Once read, the next use starts a record of its own: a reader is never handed a
        // record that changes after.
        log.mark_read(log.newest_sequence().unwrap());
        log.record(display_use(COMPOSITOR, Rights::INSPECT));
        log.record(display_use(COMPOSITOR, Rights::DISPLAY_PRESENT));
        log.record(display_use(COMPOSITOR, Rights::INSPECT));
        let newest = log.get(log.newest_sequence().unwrap()).unwrap();
        assert_eq!(newest.requested, Rights::DISPLAY_PRESENT);
        assert_eq!(
            log.held_by(HolderId(COMPOSITOR)),
            2 + CLIENTS as usize + 1 + 2
        );
    }

    /// #480: the merge across other records is for allowed uses that change no authority, and
    /// only across such uses: a delegation or a refusal between two uses ends the run, and a
    /// use by another holder never merges into the compositor's.
    #[test]
    fn only_identical_allowed_uses_of_the_same_holder_merge_across_other_records() {
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        let delegate = |actor: u64| {
            crate::audit::event_for(
                0,
                HolderId(actor),
                ResourceRef::shared_buffer(7),
                Rights::DELEGATE,
                CapabilityHandle::new(3, 1),
                0,
                Ok(()),
            )
        };
        for _ in 0..3 {
            log.record(delegate(4));
            log.record(display_use(4, Rights::INSPECT));
            log.record(display_use(5, Rights::INSPECT));
        }
        // The delegations change authority: each keeps a record and ends the run, so the
        // inspects between them do too. Another holder's records do not end a run, and its
        // inspects merge among themselves only.
        assert_eq!(log.held_by(HolderId(4)), 3 + 3);
        assert_eq!(log.held_by(HolderId(5)), 1);
        // A refusal ends the run too.
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(display_use(4, Rights::INSPECT));
        log.record(display_use(4, Rights::DISPLAY_PRESENT));
        log.record(display_use(4, Rights::INSPECT));
        assert_eq!(log.held_by(HolderId(4)), 2, "merged across the other use");
        log.record(display_use(4, Rights::INSPECT).with_result(Err(CapabilityError::Revoked)));
        log.record(display_use(4, Rights::DISPLAY_PRESENT));
        assert_eq!(log.held_by(HolderId(4)), 4, "not across the refusal");
    }

    /// The holder's ordinary records of `rights` uses of the display: their counts.
    fn display_counts<const N: usize>(
        log: &BoundedAuditLog<N>,
        rights: Rights,
    ) -> alloc::vec::Vec<u32> {
        read_all(log)
            .iter()
            .filter(|event| event.class == ResourceClass::Display && event.requested == rights)
            .map(|event| event.count)
            .collect()
    }

    /// #480 review: a merge across other uses marks the record, and the marked record still
    /// takes later repeats, through either merge.
    #[test]
    fn a_merge_across_other_uses_is_marked_and_takes_further_repeats() {
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(display_use(4, Rights::DISPLAY_PRESENT));
        log.record(display_use(4, Rights::INSPECT));
        assert_eq!(
            log.record_event(display_use(4, Rights::DISPLAY_PRESENT)),
            Recorded::Merged(1)
        );
        assert_eq!(log.get(1).unwrap().flags, AUDIT_FLAG_INTERLEAVED);
        // The newest-record merge leaves no mark: nothing came between.
        log.record(display_use(4, Rights::INSPECT));
        assert_eq!(log.get(2).unwrap().flags, 0);
        assert_eq!(
            log.record_event(display_use(4, Rights::DISPLAY_PRESENT)),
            Recorded::Merged(1)
        );
        assert_eq!(log.get(1).unwrap().count, 3);
        assert_eq!(log.get(2).unwrap().count, 2);
        // The kernel's line names the mark.
        let mut log2 = BoundedAuditLog::<KERNEL_RING>::new();
        log2.record(display_use(4, Rights::DISPLAY_PRESENT));
        log2.record(display_use(4, Rights::INSPECT));
        log2.record(display_use(4, Rights::DISPLAY_PRESENT));
        let mut line = alloc::string::String::new();
        format_audit_line(&log2.get(1).unwrap(), &mut line).unwrap();
        assert!(line.contains(" interleaved"), "{line}");
    }

    /// #480 review: which records held between two identical uses end the run. An access
    /// (ledger) record does not, as for the newest-record merge; a ledger refusal does; so does
    /// an allowed use of process control, lifecycle control, power or the audit log.
    #[test]
    fn what_ends_a_run_of_merges_across_other_uses() {
        let present = display_use(4, Rights::DISPLAY_PRESENT);
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(present);
        log.record(file_access(4, 0x4D_0001));
        log.record(display_use(4, Rights::INSPECT));
        log.record(present);
        assert_eq!(display_counts(&log, Rights::DISPLAY_PRESENT), [2]);
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(present);
        log.record(net_refusal(4));
        log.record(present);
        assert_eq!(display_counts(&log, Rights::DISPLAY_PRESENT), [0, 0]);
        for class in [
            ResourceClass::ProcessControl,
            ResourceClass::LifecycleControl,
            ResourceClass::Power,
            ResourceClass::Audit,
        ] {
            let mut between = display_use(4, Rights::INSPECT);
            between.class = class;
            let mut log = BoundedAuditLog::<KERNEL_RING>::new();
            log.record(present);
            log.record(between);
            log.record(present);
            assert_eq!(
                display_counts(&log, Rights::DISPLAY_PRESENT),
                [0, 0],
                "{class:?}"
            );
        }
    }

    /// #480 with #561: the merge across other uses stays in the ordinary lane. An install
    /// record between two uses is passed over like any access record and is not changed; an
    /// authorization carrying the install flag neither merges into an ordinary record nor
    /// takes one; and the install lane's own budget and its loss note are as before.
    #[test]
    fn the_merge_across_other_uses_never_reaches_the_install_lane() {
        let shell = row_charge(0x5400, false);
        let install = |object: u64| {
            let mut event = file_access(4, object);
            event.flags = AUDIT_FLAG_INSTALL;
            event
        };
        let present = display_use(4, Rights::DISPLAY_PRESENT);
        let inspect = display_use(4, Rights::INSPECT);
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record_event_as(present, shell);
        let Recorded::Stored(head) = log.record_event_as(install(1), shell) else {
            panic!()
        };
        log.record_event_as(inspect, shell);
        assert_eq!(log.record_event_as(present, shell), Recorded::Merged(1));
        let kept = log.get(head).unwrap();
        assert_eq!(
            (kept.flags, kept.count),
            (AUDIT_FLAG_INSTALL, install(1).count)
        );
        // An authorization in the install lane never merges with an ordinary one, either way.
        let mut flagged = present;
        flagged.flags = AUDIT_FLAG_INSTALL;
        assert!(matches!(
            log.record_event_as(flagged, shell),
            Recorded::Stored(_)
        ));
        log.record_event_as(inspect, shell);
        let Recorded::Stored(flagged_seq) = log.record_event_as(flagged, shell) else {
            panic!("an install-lane use is not merged across other uses")
        };
        assert_eq!(log.get(flagged_seq).unwrap().flags, AUDIT_FLAG_INSTALL);
        // That install-lane record, held after record 1, ends the run: the next present starts
        // a record of its own rather than reaching back across it.
        assert!(matches!(
            log.record_event_as(present, shell),
            Recorded::Stored(_)
        ));
        // Past the install budget, the installer's own oldest install record goes, a loss
        // naming it; the merged display records are untouched.
        let dropped = log.dropped();
        for object in 2..=(AUDIT_INSTALL_BUDGET as u64 + 1) {
            log.record_event_as(install(object), shell);
            log.record_event_as(inspect, shell);
            log.record_event_as(present, shell);
        }
        assert!(log.get(head).is_none());
        assert!(log.dropped() > dropped);
        let lost: alloc::vec::Vec<AuditEvent> = read_all(&log)
            .into_iter()
            .filter(|event| event.kind == AuditKind::Lost)
            .collect();
        assert!(!lost.is_empty());
        assert!(
            lost.iter().all(|event| event.subject == HolderId(4)),
            "{lost:?}"
        );
        assert!(log.get(1).is_some(), "the merged present record is kept");
    }

    /// #480 review: uses that differ in handle, flags or depth are different records, and a
    /// saturated count or a record a reader has been handed takes no further merge.
    #[test]
    fn different_saturated_or_read_records_take_no_merge_across_other_uses() {
        let present = display_use(4, Rights::DISPLAY_PRESENT);
        let inspect = display_use(4, Rights::INSPECT);
        let mut other_handle = present;
        other_handle.handle = CapabilityHandle::new(11, 1).encode();
        let mut other_flags = present;
        other_flags.flags = AUDIT_FLAG_FOLDED;
        let mut other_depth = present;
        other_depth.depth = 1;
        for (what, other) in [
            ("handle", other_handle),
            ("flags", other_flags),
            ("depth", other_depth),
        ] {
            let mut log = BoundedAuditLog::<KERNEL_RING>::new();
            log.record(present);
            log.record(inspect);
            log.record(other);
            assert_eq!(log.held_by(HolderId(4)), 3, "{what}");
        }
        // A saturated count: the next repeat starts a record of its own.
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(present);
        log.events[0].count = u32::MAX;
        log.record(inspect);
        assert!(matches!(log.record_event(present), Recorded::Stored(3)));
        assert_eq!(log.get(1).unwrap().count, u32::MAX);
        // A read landing inside a run: later repeats go to a new record, never the read one.
        let mut log = BoundedAuditLog::<KERNEL_RING>::new();
        log.record(present);
        log.record(inspect);
        log.mark_read(1);
        assert!(matches!(log.record_event(present), Recorded::Stored(3)));
        assert_eq!(log.get(1).unwrap().count, 0);
        assert_eq!(log.get(1).unwrap().flags, 0);
    }
}
