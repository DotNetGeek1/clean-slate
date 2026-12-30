//! Test hooks only (#550, #719): the maximum coordinator workload, for the storage service's
//! labelled build. No request can form a transaction of 64 operations, so this queues them on the
//! service's own coordinator: the groups `store/tests/slatefs_service_memory_stress.rs` builds on
//! the host, with the same mutations in the same order. `store/tests/slatefs_group_driver.rs` runs
//! both from the same states and requires equal figures.
//!
//! A [`GroupDriver`] runs one group a [`step`](GroupDriver::step), so that its caller can list the
//! folder and fill the page cache before each group that needs it. Memory is the heap's own
//! account of requested bytes by owner ([`crate::heap::HeapOwned`]).
//!
//! The groups run in the coordinator's maximum configuration, not the service's, which holds one
//! operation at a time (#731); each step puts the service's back.

use alloc::vec;
use alloc::vec::Vec;

use clean_slate_block::BlockDevice;

use crate::heap::{FreeListHeap, HeapOwned};
use crate::slatefs::{
    alloc_purpose, Begun, Coordinator, Disposition, Mutation, ObjectError, RequestTag, SessionId,
    MAX_GROUP_OPERATIONS, MAX_OPERATION_MUTATIONS, MAX_OUTSTANDING_OPERATIONS, MAX_PAYLOAD_PAGES,
    PAGE_SIZE,
};
use crate::slatefs_probe_disk::{load_name, LoadedFiles, GROUP_FILES_MIN, GROUP_MUTATIONS};
use crate::slatefs_service::{service_options, ServiceNames, SERVICE_HELD_PAYLOAD_BYTES};

/// Members of a group, each a session's one operation.
pub const GROUP: usize = MAX_GROUP_OPERATIONS;
/// A member's write: a group's are the whole of the payload the service may hold.
const WRITE_BYTES: usize = SERVICE_HELD_PAYLOAD_BYTES / GROUP;

/// What the members of a group do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    /// One write within a page.
    OnePage,
    /// One write over two pages, so the payload budget cuts the group.
    Straddling,
    /// One write and seven truncates that extend other files, so the metadata budget cuts it.
    Metadata,
    /// One write each and this many truncates spread over the members: looking for the most that
    /// still fit one transaction.
    Search(usize),
    /// The same with the most found, from a full cache: both budgets at once.
    Joint(usize),
}

impl GroupKind {
    /// Member `member`'s write, its offset and fill, and how many truncates follow it.
    fn shape(self, member: usize) -> (usize, u8, usize) {
        match self {
            Self::OnePage => (1024, 0xA1, 0),
            Self::Straddling => (PAGE_SIZE - WRITE_BYTES / 2, 0xB2, 0),
            Self::Metadata => (0, 0xC3, MAX_OPERATION_MUTATIONS - 1),
            Self::Search(extra) | Self::Joint(extra) => (
                2048,
                0xD4,
                extra / GROUP + usize::from(member < extra % GROUP),
            ),
        }
    }
}

/// What one group came to. Bytes are requested bytes above what was live when it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupRun {
    pub kind: GroupKind,
    /// The generations it took, and the members in the first.
    pub generations: usize,
    pub first: usize,
    /// The coordinator's count of what the queued members hold, and the heap's.
    pub held: usize,
    pub payload_queued: usize,
    /// The highest each figure was, whenever that was: `requested` is the group's transient.
    pub high: HeapOwned,
    /// For a group of one generation: the pages that generation newly holds.
    pub new_pages: Option<u64>,
    /// Page buffers and payload left once its completions were dropped: both must be 0.
    pub left: (usize, usize),
}

/// The groups together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaximumRun {
    pub one_page: Option<GroupRun>,
    pub straddling: Option<GroupRun>,
    pub metadata: Option<GroupRun>,
    pub joint: Option<GroupRun>,
    /// The fewest extra truncates that cut the group, and the members of its first generation
    /// then.
    pub cut_at: usize,
    pub cut_first: usize,
    /// Groups run, the search's included, and the highest figures in any of them.
    pub groups: usize,
    pub high: HeapOwned,
}

impl MaximumRun {
    /// Whether the groups reached the budgets, which their figures mean nothing without: every
    /// group held the whole payload cap; the first was one transaction of all 64 members; the
    /// second was cut at exactly [`MAX_PAYLOAD_PAGES`]; the third by its metadata; and the joint
    /// group was one transaction that one truncate more cuts.
    pub fn reached_the_budgets(&self) -> bool {
        let (Some(one_page), Some(straddling), Some(metadata), Some(joint)) =
            (self.one_page, self.straddling, self.metadata, self.joint)
        else {
            return false;
        };
        let GroupKind::Joint(extra) = joint.kind else {
            return false;
        };
        [one_page, straddling, metadata, joint].iter().all(|group| {
            group.held == SERVICE_HELD_PAYLOAD_BYTES
                && group.payload_queued == group.held
                && group.left == (0, 0)
        }) && (one_page.generations, one_page.first) == (1, GROUP)
            && (straddling.generations, straddling.first as u64 * 2) == (2, MAX_PAYLOAD_PAGES)
            && metadata.generations > 1
            && metadata.first < GROUP
            && (joint.generations, joint.first) == (1, GROUP)
            && joint
                .new_pages
                .is_some_and(|pages| pages > MAX_PAYLOAD_PAGES)
            && self.cut_at == extra + 1
            && self.cut_first < GROUP
    }
}

/// The heap that serves every allocation of the program.
pub trait HeapAccess {
    /// Runs `f` on it. `f` allocates and frees nothing.
    fn with<T>(&mut self, f: impl FnOnce(&mut FreeListHeap) -> T) -> T;
}

/// Why a group was not run or did not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// The coordinator refused the group, or a request of it.
    Engine(ObjectError),
    /// A member's request was not new: its session has used the sequence.
    NotNew,
    /// A member failed, or had no durable outcome.
    Failed,
    /// The folder does not hold the files [`crate::slatefs_probe_disk::load_probe_disk`] makes.
    Files,
    /// Not even the group of 64 plain writes fits one transaction.
    NothingFits,
}

impl From<ObjectError> for GroupError {
    fn from(error: ObjectError) -> Self {
        Self::Engine(error)
    }
}

/// The files of a loaded folder, found by name: the guest knows the folder and how many files the
/// host made in it, not their IDs. `files.first_epoch` is replaced. Reads the volume, so it is
/// called before a measurement.
pub fn find_files<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    files: LoadedFiles,
) -> Result<LoadedFiles, GroupError> {
    let last = files.count.checked_sub(1).ok_or(GroupError::Files)?;
    let mut epoch = |index: usize| {
        coordinator
            .read(|reader| reader.lookup(&files.scope(), files.folder, load_name(index).as_bytes()))
    };
    let (first, last_epoch) = (epoch(0)?.epoch, epoch(last)?.epoch);
    let found = LoadedFiles {
        first_epoch: first,
        ..files
    };
    if found.file(last).1 == last_epoch {
        Ok(found)
    } else {
        Err(GroupError::Files)
    }
}

/// Runs the groups on a coordinator, one a step.
pub struct GroupDriver {
    files: LoadedFiles,
    /// Kernel session numbers, admitted, with every sequence below `sequence` used.
    sessions: [u64; GROUP],
    sequence: u64,
    /// Extra truncates known to fit one transaction, and known not to.
    fits: usize,
    run: MaximumRun,
}

impl GroupDriver {
    /// `sequence` is the next unused one of every session. Fewer than [`GROUP_FILES_MIN`] files
    /// are refused. With more, a completed run can still have fallen short of the budgets on some
    /// other folder: ask [`MaximumRun::reached_the_budgets`].
    pub fn new(
        files: LoadedFiles,
        sessions: [u64; GROUP],
        sequence: u64,
    ) -> Result<Self, GroupError> {
        if files.count < GROUP_FILES_MIN {
            return Err(GroupError::Files);
        }
        Ok(Self {
            files,
            sessions,
            sequence,
            fits: 0,
            run: MaximumRun {
                cut_at: GROUP * (MAX_OPERATION_MUTATIONS - 1),
                ..MaximumRun::default()
            },
        })
    }

    /// The group the next step runs, `None` when all have been.
    pub fn next(&self) -> Option<GroupKind> {
        let run = &self.run;
        if run.one_page.is_none() {
            Some(GroupKind::OnePage)
        } else if run.straddling.is_none() {
            Some(GroupKind::Straddling)
        } else if run.metadata.is_none() {
            Some(GroupKind::Metadata)
        } else if run.joint.is_some() {
            None
        } else if run.cut_at - self.fits > 1 {
            Some(GroupKind::Search((self.fits + run.cut_at) / 2))
        } else {
            Some(GroupKind::Joint(self.fits))
        }
    }

    /// Whether the page cache must be full before the next step, so that the group's transient
    /// is not the cache filling. The search's groups are not measured on their own.
    pub fn needs_a_full_cache(&self) -> bool {
        !matches!(self.next(), None | Some(GroupKind::Search(_)))
    }

    /// The next unused sequence of the sessions.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// What the groups run so far came to.
    pub fn result(&self) -> &MaximumRun {
        &self.run
    }

    /// Runs the next group; `None` when all have been.
    pub fn step<D: BlockDevice>(
        &mut self,
        coordinator: &mut Coordinator<D, ServiceNames>,
        heap: &mut impl HeapAccess,
    ) -> Result<Option<GroupRun>, GroupError> {
        let Some(kind) = self.next() else {
            return Ok(None);
        };
        coordinator.set_max_outstanding(MAX_OUTSTANDING_OPERATIONS)?;
        let group = self.run_group(kind, coordinator, heap);
        coordinator.set_max_outstanding(service_options().max_outstanding)?;
        let group = group?;
        let run = &mut self.run;
        run.groups += 1;
        run.high = run.high.highest(&group.high);
        match kind {
            GroupKind::OnePage => run.one_page = Some(group),
            GroupKind::Straddling => run.straddling = Some(group),
            GroupKind::Metadata => {
                run.metadata = Some(group);
                run.cut_first = group.first;
            }
            GroupKind::Search(extra) if group.generations == 1 => self.fits = extra,
            GroupKind::Joint(_) if group.generations == 1 => run.joint = Some(group),
            GroupKind::Search(extra) => {
                run.cut_at = extra;
                run.cut_first = group.first;
            }
            // The volume moved on during the search: one truncate fewer.
            GroupKind::Joint(extra) => {
                run.cut_at = extra;
                run.cut_first = group.first;
                self.fits = extra.checked_sub(1).ok_or(GroupError::NothingFits)?;
            }
        }
        Ok(Some(group))
    }

    fn mutations(&self, member: usize, kind: GroupKind) -> Vec<Mutation> {
        let scope = self.files.scope();
        let (offset, fill, truncates) = kind.shape(member);
        let mut mutations = Vec::with_capacity(1 + truncates);
        let (file, epoch) = self.files.file(self.files.group_file(member));
        mutations.push(Mutation::Write {
            scope,
            file,
            epoch,
            offset: offset as u64,
            data: alloc_purpose::during(alloc_purpose::PAYLOAD, || vec![fill; WRITE_BYTES]),
            expected_revision: None,
        });
        // At least 8 (`GROUP_FILES_MIN`), so every truncate of a group has a file of its own.
        let stride = self.files.count / GROUP_MUTATIONS;
        for n in 1..=truncates {
            // Even indices, spread over the folder; the written files' are odd (`group_file`).
            let index = (member * MAX_OPERATION_MUTATIONS + n) * stride / 2 * 2;
            let (file, epoch) = self.files.file(index);
            mutations.push(Mutation::Truncate {
                scope,
                file,
                epoch,
                length: 1 + self.sequence,
                expected_revision: None,
            });
        }
        mutations
    }

    fn run_group<D: BlockDevice>(
        &mut self,
        kind: GroupKind,
        coordinator: &mut Coordinator<D, ServiceNames>,
        heap: &mut impl HeapAccess,
    ) -> Result<GroupRun, GroupError> {
        let start = heap.with(|heap| heap.start_highs());
        let counters = coordinator.volume().allocator().counters();
        let generation = coordinator.volume().generation();
        let boot = coordinator.boot_epoch();
        let sequence = self.sequence;
        for (member, session) in self.sessions.iter().enumerate() {
            let session = SessionId::new(boot, *session);
            let tag = RequestTag(sequence << 32 | member as u64);
            let Begun::Operation(operation) = coordinator.begin(session, sequence, tag)? else {
                return Err(GroupError::NotNew);
            };
            for mutation in self.mutations(member, kind) {
                coordinator.stage(operation, mutation)?;
            }
            coordinator.commit(operation)?;
        }
        self.sequence += 1;
        let held = coordinator.held_payload();
        let queued = heap.with(|heap| heap.owned());
        let done = coordinator.run()?;
        let high = heap.with(|heap| heap.highs());
        // Members by generation.
        let mut generations = [(0u64, 0usize); GROUP];
        let mut used = 0;
        for answer in &done {
            let generation = match &answer.disposition {
                Disposition::Durable(outcome) if outcome.failure().is_none() => outcome.generation,
                _ => return Err(GroupError::Failed),
            };
            match generations[..used].iter_mut().find(|g| g.0 == generation) {
                Some((_, members)) => *members += 1,
                // At most one a member; more answers than members fail below.
                None if used < GROUP => {
                    generations[used] = (generation, 1);
                    used += 1;
                }
                None => return Err(GroupError::Failed),
            }
        }
        if done.len() != GROUP || coordinator.held_payload() != 0 {
            return Err(GroupError::Failed);
        }
        drop(done);
        let after = heap.with(|heap| heap.owned());
        let space = coordinator.volume().allocator().counters();
        // One generation and nothing else published: what it newly holds is the used pages it
        // gained and the pages it retired.
        let alone = used == 1 && coordinator.volume().generation() == generation + 1;
        let new_pages = (space.used + space.retired).checked_sub(counters.used);
        Ok(GroupRun {
            kind,
            generations: used,
            first: generations[..used].iter().min().map_or(0, |first| first.1),
            held,
            payload_queued: queued.payload.saturating_sub(start.payload),
            high: high.above(&start),
            new_pages: new_pages.filter(|_| alone),
            left: (
                after.pages.saturating_sub(start.pages),
                after.payload.saturating_sub(start.payload),
            ),
        })
    }
}
