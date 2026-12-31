//! The private operation of the memory gate's labelled storage program (`slatefs_memory_gate`,
//! #550, #719), against a stand-in for the kernel. The service's allocations come from the
//! service's own heap, as in the guest; the test's own and the disk's do not.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::VecDeque;
use std::ptr::NonNull;
use std::rc::Rc;

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;
use clean_slate_native_abi::object::{OBJECT_STATUS_OK, OBJECT_STATUS_STORE_ERROR};
use clean_slate_native_abi::storage_session::OBJECT_SERVICE_NEXT_TIMED_OUT;
use clean_slate_native_abi::storage_v2::{
    V2Attestation, V2Completion, V2Header, V2Op, V2Status, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2,
    V2_ATTESTATION_BYTES, V2_COMPLETION_BYTES, V2_HEADER_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_service_fixtures::memory_gate::{
    MemoryGateCommand, MemoryGateFigures, MEMORY_GATE_GROUP_SESSIONS, MEMORY_GATE_OP,
};
use clean_slate_service_fixtures::ObjectServiceRequest;
use clean_slate_store::heap::FreeListHeap;
use clean_slate_store::slatefs::MAX_SESSIONS;
use clean_slate_store::slatefs_group_driver::{HeapAccess, GROUP};
use clean_slate_store::slatefs_loop::{ServiceKernel, ServiceLoop};
use clean_slate_store::slatefs_memory_gate::GateLoop;
use clean_slate_store::slatefs_probe_disk::{
    format_probe_disk, load_probe_disk, ProbeLoad, GROUP_FILES_MIN,
};
use clean_slate_store::slatefs_service::{HeapFigures, SERVICE_CACHE_BYTES, SERVICE_HEAP_BYTES};

const PAGES: u64 = 16_384;
const ROLE: u64 = 9;
/// Files in the probe's folder: enough for the groups, and more names than the cache holds.
const FILES: usize = 16_000;
const _: () = assert!(FILES >= GROUP_FILES_MIN);
/// What the stand-in answers when the service waits with no deadline.
const QUIET: u64 = u64::MAX - 1;

// --- The heap ----------------------------------------------------------------------------------

/// The system's allocator, but the service's heap on a thread that is [`in_service`].
struct ServiceHeap(UnsafeCell<FreeListHeap>);

// SAFETY: only the one test's thread is ever `in_service`, and only it holds blocks of this heap.
unsafe impl Sync for ServiceHeap {}

#[global_allocator]
static HEAP: ServiceHeap = ServiceHeap(UnsafeCell::new(FreeListHeap::empty()));

thread_local! {
    static IN_SERVICE: Cell<bool> = const { Cell::new(false) };
}
static REGION: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn in_service<T>(on: bool, f: impl FnOnce() -> T) -> T {
    let before = IN_SERVICE.replace(on);
    let value = f();
    IN_SERVICE.set(before);
    value
}

unsafe impl GlobalAlloc for ServiceHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if IN_SERVICE.get() {
            let block = unsafe { (*self.0.get()).allocate(layout) };
            block.map_or(std::ptr::null_mut(), NonNull::as_ptr)
        } else {
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let start = REGION.load(std::sync::atomic::Ordering::Relaxed);
        if start != 0 && (start..start + SERVICE_HEAP_BYTES).contains(&(ptr as usize)) {
            unsafe { (*self.0.get()).free(NonNull::new_unchecked(ptr)) }
        } else {
            unsafe { System.dealloc(ptr, layout) }
        }
    }
}

// --- The disk and the kernel -------------------------------------------------------------------

#[derive(Clone)]
struct Ram(Rc<RefCell<Vec<u8>>>);

impl Ram {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(vec![0; PAGES as usize * 4096])))
    }
}

impl BlockDevice for Ram {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry::new(BlockDeviceId::new(1), 512, PAGES * 8, 8, false).unwrap()
    }

    fn read_blocks(&mut self, lba: u64, _: u32, out: &mut [u8]) -> Result<(), BlockIoError> {
        let at = lba as usize * 512;
        out.copy_from_slice(&self.0.borrow()[at..at + out.len()]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, _: u32, bytes: &[u8]) -> Result<(), BlockIoError> {
        let at = lba as usize * 512;
        self.0.borrow_mut()[at..at + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

#[derive(Default)]
struct Kernel {
    requests: VecDeque<ObjectServiceRequest>,
    /// Number, status and output of each completion.
    done: Vec<(u64, u64, Vec<u8>)>,
    now_ns: u64,
}

impl ServiceKernel for Kernel {
    fn call(&mut self, nr: u64, _: [u64; 6]) -> u64 {
        if nr == SYSCALL_NR_CLOCK {
            self.now_ns
        } else {
            0
        }
    }

    fn service_next(&mut self, _: u64, r9: u64, frame: &mut [u8], _: &mut [u8]) -> u64 {
        in_service(false, || match self.requests.pop_front() {
            Some(request) => {
                frame.copy_from_slice(&request.encode());
                1
            }
            None if r9 >> 8 == 0 => QUIET,
            None => {
                self.now_ns = self.now_ns.max((r9 >> 8) * 1_000);
                OBJECT_SERVICE_NEXT_TIMED_OUT
            }
        })
    }

    fn service_complete(&mut self, _: u64, request: u64, status: u64, output: &[u8]) -> u64 {
        in_service(false, || self.done.push((request, status, output.to_vec())));
        0
    }

    fn heap_figures(&self) -> HeapFigures {
        HeapFigures::default()
    }
}

impl HeapAccess for Kernel {
    fn with<T>(&mut self, f: impl FnOnce(&mut FreeListHeap) -> T) -> T {
        // SAFETY: this thread's alone, and `f` allocates nothing.
        f(unsafe { &mut *HEAP.0.get() })
    }
}

fn command(command: u64) -> ObjectServiceRequest {
    ObjectServiceRequest::new(77, MEMORY_GATE_OP, command, 0)
}

/// Session `session` makes a temporary, with sequence 1.
fn create(session: u64) -> ObjectServiceRequest {
    let header = V2Header {
        sequence: 1,
        object_id: STORAGE_PROBE_FOLDER_ID,
        ..V2Header::new(V2Op::CreateTemporary)
    };
    let attestation = V2Attestation {
        holder: session,
        session,
        capability: STORAGE_PROBE_FOLDER_ID,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
    };
    let mut frame = ObjectServiceRequest::new(5, OBJECT_OP_V2_REQUEST, header.object_id, 0);
    frame.flags = OBJECT_REQUEST_V2;
    frame.payload[..V2_HEADER_BYTES].copy_from_slice(&header.encode());
    frame.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES]
        .copy_from_slice(&attestation.encode());
    frame
}

/// Hands `request` to the service and gives its completion.
fn ask(
    service: &mut GateLoop<Ram>,
    kernel: &mut Kernel,
    request: ObjectServiceRequest,
) -> (u64, Vec<u8>) {
    kernel.requests.push_back(request);
    assert_eq!(in_service(true, || service.pass(kernel)), Ok(true));
    let (number, status, output) = kernel.done.pop().unwrap();
    assert_eq!(number, request.request_id);
    (status, output)
}

fn figures(
    service: &mut GateLoop<Ram>,
    kernel: &mut Kernel,
    request: ObjectServiceRequest,
) -> MemoryGateFigures {
    let (status, output) = ask(service, kernel, request);
    assert_eq!(status, OBJECT_STATUS_OK);
    MemoryGateFigures::decode(&output).unwrap()
}

/// Everything in one test: the heap is one.
#[test]
fn the_private_operation_measures_fills_runs_the_groups_and_leaks() {
    assert_eq!(GROUP, MEMORY_GATE_GROUP_SESSIONS);
    let ram = Ram::new();
    let (device, disk) = format_probe_disk(ram.clone(), 512, PAGES, [7; 16]).unwrap();
    let load = ProbeLoad {
        probe_files: FILES,
        ..ProbeLoad::MEMORY
    };
    load_probe_disk(device, &disk, &load).unwrap();

    let region = Box::leak(vec![0u128; SERVICE_HEAP_BYTES / 16].into_boxed_slice());
    let base = region.as_mut_ptr().cast::<u8>();
    REGION.store(base as usize, std::sync::atomic::Ordering::Relaxed);
    let mut kernel = Kernel::default();
    // SAFETY: the region is leaked and used by nothing else.
    kernel.with(|heap| unsafe { heap.init(base, SERVICE_HEAP_BYTES) });

    // The shipped loop answers it as any v1 request.
    let mut shipped = in_service(true, || {
        ServiceLoop::start(ram.clone(), None, ROLE, &mut kernel)
    })
    .unwrap();
    kernel.requests.push_back(command(1));
    assert_eq!(in_service(true, || shipped.pass(&mut kernel)), Ok(true));
    assert_eq!(
        kernel.done.pop(),
        Some((77, OBJECT_STATUS_STORE_ERROR, vec![]))
    );
    drop(shipped);
    assert_eq!(kernel.with(|heap| heap.stats().live_bytes), 0);

    let mut service = in_service(true, || GateLoop::start(ram, None, ROLE, &mut kernel)).unwrap();
    let service = &mut service;
    let kernel = &mut kernel;
    // Requests, so that an idle step is due and housekeeping has work throughout.
    let sessions: [u64; GROUP] = std::array::from_fn(|n| 100 + n as u64);
    for session in sessions {
        let (status, output) = ask(service, kernel, create(session));
        assert_eq!(status, OBJECT_STATUS_OK);
        let completion = V2Completion::decode(&output[..V2_COMPLETION_BYTES]).unwrap();
        assert_eq!(completion.status, V2Status::Ok);
    }
    let start = figures(service, kernel, command(MemoryGateCommand::Measure as u64));
    let heap = kernel.with(|heap| (heap.stats(), heap.owned()));
    assert_eq!(
        (start.live_bytes, start.high_water, start.requested),
        (
            heap.0.live_bytes as u64,
            heap.0.high_water as u64,
            heap.1.requested as u64
        )
    );
    assert_eq!((start.writers, start.readers), (GROUP as u64, 0));
    assert_eq!((start.housekeeping_pending, start.listed), (1, 0));

    // What one request took at its highest is between two commands.
    let (status, _) = ask(service, kernel, create(600));
    assert_eq!(status, OBJECT_STATUS_OK);
    let request = figures(service, kernel, command(MemoryGateCommand::Measure as u64));
    assert!(request.high_pages > 0 && request.high_working > 0);
    assert!(request.high_requested >= request.high_pages.max(request.high_working));
    let nothing = figures(service, kernel, command(MemoryGateCommand::Measure as u64));
    assert_eq!((nothing.high_requested, nothing.high_working), (0, 0));

    // Ended sessions of it: their records wait, and an end of one that never was is done at once.
    let ended = [700, 701, 702];
    for session in ended {
        let (status, _) = ask(service, kernel, create(session));
        assert_eq!(status, OBJECT_STATUS_OK);
    }
    in_service(true, || {
        for session in ended {
            service.service_mut().session_ended(session, session);
        }
    });
    let waiting = figures(service, kernel, command(MemoryGateCommand::Measure as u64));
    assert_eq!((waiting.retiring_sessions, waiting.queued_ends), (3, 0));
    let start = waiting;

    let before = service.service_mut().stats();
    let filled = figures(
        service,
        kernel,
        command(MemoryGateCommand::FillCache as u64),
    );
    // The files, and those the earlier boots' sessions made.
    let names = (FILES + load.earlier_boots * MAX_SESSIONS) as u64;
    assert_eq!(filled.listed, names);
    assert_eq!(filled.cached, SERVICE_CACHE_BYTES as u64);
    assert_eq!(filled.working, start.working, "a listing keeps nothing");

    let mut group = command(MemoryGateCommand::Group as u64);
    group.offset = 2;
    group.epoch = FILES as u64;
    for (bytes, session) in group.payload.chunks_exact_mut(8).zip(sessions) {
        bytes.copy_from_slice(&session.to_le_bytes());
    }
    let mut runs = 0;
    let last = loop {
        let run = figures(service, kernel, group);
        runs += 1;
        assert_eq!(run.group_sequence, 2 + runs);
        assert_eq!(run.listed, if run.group == 4 { 0 } else { names });
        assert_eq!((run.pages, run.payload), (0, 0));
        assert_eq!(run.budgets_reached, 1 - run.group_more);
        if run.group_more == 0 {
            break run;
        }
        assert!(runs < 20);
    };
    println!("{runs} groups; {start:?}; {last:?}");
    assert_eq!((last.group, last.group_generations), (5, 1));
    // All have run.
    assert_eq!(
        ask(service, kernel, group),
        (OBJECT_STATUS_STORE_ERROR, vec![])
    );

    let settled = figures(service, kernel, command(MemoryGateCommand::Measure as u64));
    let leaked = figures(service, kernel, command(MemoryGateCommand::Leak as u64));
    assert_eq!(leaked.working, settled.working + 1);
    assert_eq!(leaked.requested, settled.requested + 1);
    assert_eq!(leaked.allocations, settled.allocations + 1);
    for unknown in [0, 5, u64::MAX] {
        let (status, output) = ask(service, kernel, command(unknown));
        assert_eq!((status, output), (OBJECT_STATUS_STORE_ERROR, vec![]));
    }
    // None of it was a request or let a maintenance step run.
    assert_eq!(service.service_mut().stats(), before);
    assert_eq!(figures(service, kernel, command(1)).housekeeping_pending, 1);
    // The service goes on.
    let (_, output) = ask(service, kernel, create(500));
    let completion = V2Completion::decode(&output[..V2_COMPLETION_BYTES]).unwrap();
    assert_eq!(completion.status, V2Status::Ok);
}
