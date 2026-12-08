//! A host measurement of the SlateFS service's peak heap for a representative workload (#550
//! slice 1). It is a host measurement, not the pass/fail gate: that gate runs in QEMU on the
//! service's own heap with slice 4. The only test in this binary, so the counting allocator
//! sees nothing else; the disk is a preallocated RAM device that never allocates, and every
//! buffer the test uses is made before the baseline.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_DATA_BYTES,
    V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::MAX_SESSIONS;
use clean_slate_store::slatefs::{
    commit_objects, format, DatasetClass, MountOptions, ObjectKind, Scope, Volume,
};
use clean_slate_store::slatefs_service::{
    service_format_request, Attested, CapabilityScopes, ServiceNames, SlateService, V2Request,
    SERVICE_HEAP_BYTES, SESSION_TABLE_BYTES_PER_SESSION,
};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(live, Ordering::SeqCst);
            ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A RAM disk that allocates only when made, counting its I/O.
struct Ram {
    bytes: Vec<u8>,
    geometry: BlockGeometry,
    reads: u64,
    writes: u64,
    flushes: u64,
}

impl Ram {
    fn new(pages: u64) -> Self {
        let sectors = pages * 8;
        Self {
            bytes: vec![0; (sectors * 512) as usize],
            geometry: BlockGeometry::new(BlockDeviceId::new(550), 512, sectors, 8, false).unwrap(),
            reads: 0,
            writes: 0,
            flushes: 0,
        }
    }
}

impl BlockDevice for Ram {
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.geometry.validate_read(lba, blocks, buffer.len())?;
        let at = lba as usize * 512;
        buffer.copy_from_slice(&self.bytes[at..at + buffer.len()]);
        self.reads += 1;
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.geometry.validate_write(lba, blocks, buffer.len())?;
        let at = lba as usize * 512;
        self.bytes[at..at + buffer.len()].copy_from_slice(buffer);
        self.writes += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.flushes += 1;
        Ok(())
    }
}

struct Scopes(BTreeMap<u64, Scope>);

impl CapabilityScopes for Scopes {
    fn scope(&mut self, capability: u64, _: u64, _: u64, _: u64) -> Option<Scope> {
        self.0.get(&capability).copied()
    }
}

const CAP: u64 = 0x5550_0001;
/// 32 MiB: room for the workload, and far more metadata than the cache holds.
const PAGES: u64 = 8192;

#[test]
fn host_measurement_of_peak_service_heap_for_a_representative_workload() {
    let mut device = Ram::new(PAGES);
    format(
        &mut device,
        &service_format_request(512, PAGES, *b"service-memory!!"),
    )
    .unwrap();
    let mut volume = Volume::mount(device, MountOptions::default()).unwrap();
    let (home, _) = commit_objects(&mut volume, &ServiceNames, |w| {
        let root = w.create_dataset(DatasetClass::User, 1)?;
        w.create(
            &Scope::dataset(root.dataset),
            root.id,
            b"home",
            ObjectKind::Folder,
            None,
        )
    })
    .unwrap();
    let device = volume.into_device();
    let scope = Scope::folder(home.dataset, home.id, home.epoch);
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let chunk = vec![0x3C; V2_MAX_DATA_BYTES];
    let names: Vec<Vec<u8>> = (0..400)
        .map(|i| format!("file-{i:04}").into_bytes())
        .collect();
    let mut files = Vec::with_capacity(names.len());

    let baseline = LIVE.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let allocations = ALLOCATIONS.load(Ordering::SeqCst);

    let mut service = SlateService::start(device, None, Scopes(BTreeMap::from([(CAP, scope)])));
    assert!(service.is_serving());
    let serve = |service: &mut SlateService<Ram, Scopes>,
                 session: u64,
                 header: V2Header,
                 input: &[u8],
                 out: &mut [u8]| {
        let attested = Attested {
            holder: session,
            session,
            capability: CAP,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        let written = service.serve(&V2Request { header, attested }, input, out);
        let completion = V2Completion::decode(&out[..written]).unwrap();
        assert_eq!(completion.status, V2Status::Ok, "{header:?}");
        written
    };
    // 400 files across 8 sessions; 4 MiB streamed into 16 of them in 64 KiB writes; every
    // file read back in part; the folder listed page by page; idle housekeeping.
    let mut sequences = [0u64; 8];
    for (index, name) in names.iter().enumerate() {
        let session = (index % 8) as u64 + 1;
        let sequence = &mut sequences[index % 8];
        *sequence += 1;
        let header = V2Header {
            sequence: *sequence,
            object_id: home.id,
            epoch: home.epoch,
            input_len: name.len() as u64,
            ..V2Header::new(V2Op::CreateFile)
        };
        let written = serve(&mut service, session, header, name, &mut out);
        let record = V2Record::decode(&out[V2_COMPLETION_BYTES..written])
            .unwrap()
            .0;
        files.push((session, record.id, record.epoch));
    }
    for (session, id, epoch) in files.iter().take(16) {
        for part in 0..4u64 {
            let sequence = &mut sequences[(*session - 1) as usize];
            *sequence += 1;
            let header = V2Header {
                sequence: *sequence,
                object_id: *id,
                epoch: *epoch,
                arg: part * chunk.len() as u64,
                input_len: chunk.len() as u64,
                ..V2Header::new(V2Op::WriteAt)
            };
            serve(&mut service, *session, header, &chunk, &mut out);
        }
    }
    for (session, id, epoch) in &files {
        let header = V2Header {
            object_id: *id,
            epoch: *epoch,
            input_len: 4096,
            ..V2Header::new(V2Op::ReadAt)
        };
        serve(&mut service, *session, header, &[], &mut out);
    }
    // The whole folder, page by page: each page resumes after the last name of the one before.
    let mut cursor = [0u8; 255];
    let mut cursor_len = 0;
    let mut pages = 0;
    let mut listed = 0;
    loop {
        let header = V2Header {
            object_id: home.id,
            epoch: home.epoch,
            arg: 64,
            input_len: cursor_len as u64,
            ..V2Header::new(V2Op::List)
        };
        let written = serve(&mut service, 1, header, &cursor[..cursor_len], &mut out);
        if written == V2_COMPLETION_BYTES {
            break;
        }
        pages += 1;
        let mut at = V2_COMPLETION_BYTES;
        while at < written {
            let (record, len) = V2Record::decode(&out[at..written]).unwrap();
            cursor[..record.name.len()].copy_from_slice(record.name);
            cursor_len = record.name.len();
            listed += 1;
            at += len;
        }
    }
    assert_eq!(listed, names.len());
    service.timer_tick();
    while service.idle() {}

    let peak = PEAK.load(Ordering::SeqCst) - baseline;
    let count = ALLOCATIONS.load(Ordering::SeqCst) - allocations;
    let stats = service.stats();

    // The session tables: 1,024 sessions admitted (a write naming a stale epoch admits the
    // session and records nothing), then all ended.
    let before = LIVE.load(Ordering::SeqCst);
    // The workload's 8 sessions hold records and count against the bound.
    let admit_count = MAX_SESSIONS - 8;
    let (_, id, epoch) = files[0];
    for session in 0..admit_count as u64 {
        let header = V2Header {
            sequence: 1,
            object_id: id,
            epoch: epoch + 1,
            input_len: 1,
            ..V2Header::new(V2Op::WriteAt)
        };
        let attested = Attested {
            holder: 10_000 + session,
            session: 10_000 + session,
            capability: CAP,
            rights: 0,
            capacity: V2_MAX_SLICE_BYTES as u64,
            epoch: 0,
        };
        let written = service.serve(&V2Request { header, attested }, b"x", &mut out);
        let completion = V2Completion::decode(&out[..written]).unwrap();
        assert_eq!(completion.status, V2Status::Stale);
    }
    let admitted = LIVE.load(Ordering::SeqCst) - before;
    for session in 0..admit_count as u64 {
        service.session_ended(10_000 + session, 10_000 + session);
    }
    while service.idle() {}
    // Never recorded: their ends complete at once and nothing of them is kept.
    assert_eq!(service.ended_sessions(), (0, 0));
    assert_eq!(service.take_acknowledgeable().len(), admit_count);
    let kept = LIVE.load(Ordering::SeqCst).saturating_sub(before);
    let per_session = admitted / admit_count;

    let generation = service.coordinator().unwrap().volume().generation();
    let device = service.into_device().unwrap();
    eprintln!(
        "HOST MEASUREMENT (not the QEMU gate): peak service heap {peak} B of the {SERVICE_HEAP_BYTES} B \
         budget; {count} allocations; {} requests ({} reads, {} mutations, {pages} list pages); device {} \
         reads, {} writes, {} flushes; final generation {generation}; session tables {per_session} B per \
         admitted session ({admitted} B for {admit_count}); {kept} B still held after all of them ended",
        stats.requests, stats.reads, stats.mutations, device.reads, device.writes, device.flushes
    );
    assert!(peak < SERVICE_HEAP_BYTES, "peak {peak} B");
    assert!(pages >= 7, "{pages} pages");
    assert!(
        per_session <= SESSION_TABLE_BYTES_PER_SESSION,
        "{per_session} B"
    );
    assert!(kept < admitted / 4, "{kept} B kept after the ends");
}
