//! Test hooks only (#550, #719): the storage service of the memory gate's labelled build. It is
//! [`crate::slatefs_loop`]'s service with one private operation more, which measures, fills the
//! page cache, runs the coordinator's maximum groups and leaks a byte
//! ([`clean_slate_service_fixtures::memory_gate`]).
//!
//! The operation never reaches the loop: the pass that is handed one ends before it does
//! anything, and [`run`] answers it between two passes. So it is no request of the service: it
//! makes no housekeeping or idle step come due and binds no session.

use alloc::boxed::Box;
use core::hint::black_box;

use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;
use clean_slate_native_abi::object::{OBJECT_STATUS_OK, OBJECT_STATUS_STORE_ERROR};
use clean_slate_native_abi::status::{is_status, STATUS_EINVAL};
use clean_slate_service_fixtures::memory_gate::{
    MemoryGateCommand, MemoryGateFigures, MEMORY_GATE_OP,
};
use clean_slate_service_fixtures::ObjectServiceRequest;

use crate::heap::HeapOwned;
use crate::slatefs::{
    AliasLookup, Coordinator, ObjectError, ObjectKind, MAX_LIST_ENTRIES, MAX_NAME_BYTES,
};
use crate::slatefs_group_driver::{
    find_files, GroupDriver, GroupError, GroupKind, GroupRun, HeapAccess, GROUP,
};
use crate::slatefs_loop::{ServiceKernel, ServiceLoop};
use crate::slatefs_probe_disk::LoadedFiles;
use crate::slatefs_service::{AliasScopes, HeapFigures, ServiceNames, SlateService};

/// As [`crate::slatefs_loop::run`], with the private operation.
pub fn run<D: BlockDevice, K: ServiceKernel + HeapAccess>(
    device: D,
    handed_over: Option<u64>,
    role: u64,
    kernel: &mut K,
) -> Result<(), u64> {
    let mut service = GateLoop::start(device, handed_over, role, kernel)?;
    while service.pass(kernel)? {}
    service.service.report_page_cache(kernel);
    Ok(())
}

/// The service's loop and the groups' run.
pub struct GateLoop<D> {
    service: ServiceLoop<D>,
    role: u64,
    groups: Option<GroupDriver>,
    /// What was live when the heap's highs were started last.
    measured: HeapOwned,
}

impl<D: BlockDevice> GateLoop<D> {
    /// As [`ServiceLoop::start`].
    pub fn start<K: ServiceKernel>(
        device: D,
        handed_over: Option<u64>,
        role: u64,
        kernel: &mut K,
    ) -> Result<Self, u64> {
        Ok(Self {
            service: ServiceLoop::start(device, handed_over, role, kernel)?,
            role,
            groups: None,
            measured: HeapOwned::default(),
        })
    }

    /// As [`ServiceLoop::pass`], or answers one private operation.
    pub fn pass<K: ServiceKernel + HeapAccess>(&mut self, kernel: &mut K) -> Result<bool, u64> {
        let mut watched = Watched {
            kernel,
            private: None,
        };
        let passed = self.service.pass(&mut watched);
        let Some(request) = watched.private else {
            return passed;
        };
        let answer = self
            .answer(&request, kernel)
            .map(|figures| figures.encode());
        let (status, output) = match &answer {
            Some(answer) => (OBJECT_STATUS_OK, &answer[..]),
            None => (OBJECT_STATUS_STORE_ERROR, &[][..]),
        };
        let done = kernel.service_complete(self.role, request.request_id, status, output);
        if is_status(done) && done != STATUS_EINVAL {
            return Err(done);
        }
        Ok(true)
    }

    /// The service (to look at it).
    pub fn service_mut(&mut self) -> &mut SlateService<D, AliasScopes> {
        self.service.service_mut()
    }

    /// Runs the command; `None` for one that is unknown or failed.
    fn answer(
        &mut self,
        request: &ObjectServiceRequest,
        heap: &mut impl HeapAccess,
    ) -> Option<MemoryGateFigures> {
        let service = self.service.service_mut();
        let mut figures = MemoryGateFigures::default();
        match MemoryGateCommand::from_u64(request.object_id)? {
            MemoryGateCommand::Measure => {}
            MemoryGateCommand::FillCache => {
                figures.listed = list_folder(service.coordinator_mut()?).ok()?;
            }
            MemoryGateCommand::Group => {
                let coordinator = service.coordinator_mut()?;
                if self.groups.is_none() {
                    self.groups = Some(groups(request, coordinator).ok()?);
                }
                let groups = self.groups.as_mut()?;
                if groups.needs_a_full_cache() {
                    figures.listed = list_folder(coordinator).ok()?;
                }
                // `None` when all have run.
                record_group(&mut figures, &groups.step(coordinator, heap).ok()??);
                figures.group_more = u64::from(groups.next().is_some());
                figures.group_sequence = groups.sequence();
                figures.budgets_reached = u64::from(groups.result().reached_the_budgets());
            }
            // `black_box`, or the compiler may leave the allocation out.
            MemoryGateCommand::Leak => {
                black_box(Box::leak(black_box(Box::new(0u8))));
            }
        }
        // A group's own are in the figures already.
        if figures.group == 0 {
            let high = heap.with(|heap| heap.highs());
            record_high(&mut figures, &high.above(&self.measured));
        }
        self.measured = heap.with(|heap| heap.start_highs());
        measure(&mut figures, service, heap)?;
        Some(figures)
    }
}

/// The kernel, with a private operation kept from the loop.
struct Watched<'a, K> {
    kernel: &'a mut K,
    private: Option<ObjectServiceRequest>,
}

impl<K: ServiceKernel> ServiceKernel for Watched<'_, K> {
    fn call(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        self.kernel.call(nr, args)
    }

    fn service_next(&mut self, role: u64, r9: u64, frame: &mut [u8], staging: &mut [u8]) -> u64 {
        let answer = self.kernel.service_next(role, r9, frame, staging);
        if answer == 1 {
            self.private = ObjectServiceRequest::decode(frame)
                .ok()
                .filter(|request| request.op == MEMORY_GATE_OP);
            if self.private.is_some() {
                // No answer of the kernel's: the pass ends here with it as its error.
                return u64::MAX;
            }
        }
        answer
    }

    fn service_complete(&mut self, role: u64, request: u64, status: u64, output: &[u8]) -> u64 {
        self.kernel.service_complete(role, request, status, output)
    }

    fn heap_figures(&self) -> HeapFigures {
        self.kernel.heap_figures()
    }
}

/// The probe's folder, by its fixed ID, as a folder of `count` loaded files.
fn folder<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    count: usize,
) -> Result<LoadedFiles, ObjectError> {
    match coordinator.resolve_alias(STORAGE_PROBE_FOLDER_ID)? {
        AliasLookup::Found(alias) if alias.kind == ObjectKind::Folder => Ok(LoadedFiles {
            dataset: alias.dataset,
            folder: alias.object,
            folder_epoch: alias.epoch,
            first_epoch: 0,
            count,
        }),
        _ => Err(ObjectError::NotFound),
    }
}

/// Reads every name in the probe's folder, as a client's listing does, and counts them.
fn list_folder<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
) -> Result<u64, ObjectError> {
    let files = folder(coordinator, 0)?;
    let scope = files.scope();
    let mut last = [0u8; MAX_NAME_BYTES];
    let mut len = 0;
    let mut listed = 0;
    loop {
        let after = (len > 0).then_some(&last[..len]);
        let entries = coordinator
            .read(|reader| reader.list(&scope, files.folder, after, MAX_LIST_ENTRIES, None))?;
        let Some(entry) = entries.last() else {
            return Ok(listed);
        };
        listed += entries.len() as u64;
        len = entry.name.len();
        last[..len].copy_from_slice(&entry.name);
    }
}

/// The groups `request` names, checked against the folder.
fn groups<D: BlockDevice>(
    request: &ObjectServiceRequest,
    coordinator: &mut Coordinator<D, ServiceNames>,
) -> Result<GroupDriver, GroupError> {
    let mut sessions = [0; GROUP];
    for (session, bytes) in sessions.iter_mut().zip(request.payload.chunks_exact(8)) {
        *session = bytes.try_into().map_or(0, u64::from_le_bytes);
    }
    let files = folder(coordinator, request.epoch as usize)?;
    GroupDriver::new(find_files(coordinator, files)?, sessions, request.offset)
}

fn record_group(figures: &mut MemoryGateFigures, group: &GroupRun) {
    let (kind, extra) = match group.kind {
        GroupKind::OnePage => (1, 0),
        GroupKind::Straddling => (2, 0),
        GroupKind::Metadata => (3, 0),
        GroupKind::Search(extra) => (4, extra),
        GroupKind::Joint(extra) => (5, extra),
    };
    figures.group = kind;
    figures.group_extra = extra as u64;
    figures.group_generations = group.generations as u64;
    figures.group_first = group.first as u64;
    record_high(figures, &group.high);
}

fn record_high(figures: &mut MemoryGateFigures, high: &HeapOwned) {
    figures.high_requested = high.requested as u64;
    figures.high_pages = high.pages as u64;
    figures.high_payload = high.payload as u64;
    figures.high_working = high.working as u64;
}

/// Takes the figures every answer has. Allocates nothing. `None` if no volume is served.
fn measure<D: BlockDevice>(
    figures: &mut MemoryGateFigures,
    service: &SlateService<D, AliasScopes>,
    heap: &mut impl HeapAccess,
) -> Option<()> {
    let coordinator = service.coordinator()?;
    let (stats, owned) = heap.with(|heap| (heap.stats(), heap.owned()));
    figures.allocations = stats.allocations;
    figures.live_bytes = stats.live_bytes as u64;
    figures.peak_block_bytes = stats.peak_block_bytes as u64;
    figures.high_water = stats.high_water as u64;
    figures.requested = owned.requested as u64;
    figures.pages = owned.pages as u64;
    figures.payload = owned.payload as u64;
    figures.working = owned.working as u64;
    figures.cached = coordinator.volume().cache_stats().resident_bytes as u64;
    figures.writers = service.writer_bindings() as u64;
    figures.readers = service.reader_bindings() as u64;
    let (retiring, queued) = service.ended_sessions();
    figures.retiring_sessions = retiring as u64;
    figures.queued_ends = queued as u64;
    figures.housekeeping_pending = u64::from(coordinator.housekeeping_pending());
    Some(())
}
