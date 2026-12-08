//! The storage service on a SlateFS volume, slice 1 of FS3 (#550): `docs/SLATEFS-CORE.md`
//! section 7 and the #550 slice 1 entry of its amendment log.
//!
//! Everything here runs on the host and is tested against the real engine; nothing here is
//! linked into the storage service binary. The module exists only with the store's
//! `slatefs-service` feature, which the binary does not turn on, so the shipped image is
//! unchanged (slice 4 wires it in, after the size pass of #711). It lives outside the engine
//! (`slatefs/`), so it may use the native ABI's v2 types; the engine is reached only through
//! its public API.
//!
//! **Which engine serves a disk** ([`detect`]). Only what is on the disk decides. The v4
//! superblock magic in either superblock block keeps the v4 path; the SlateFS selector magic
//! in the first sector of any of the four selector copies selects this module; anything
//! else (a blank disk, or one holding something neither knows) goes to the v4 path, which
//! formats only a blank disk and refuses the rest. All four selector copies are looked at
//! because a SlateFS volume whose page-0 copy was destroyed reads blank in both v4
//! superblock blocks, and the v4 path would format it. Detection only reads. Nothing in
//! this module ever formats: a SlateFS volume is made by an explicit formatter (the lane's,
//! on the host), never by the service.
//!
//! **Mount** ([`SlateService::start`]). A read-write mount, with the 4 MiB page cache. A
//! volume normal mount refuses is reported as such ([`Notice::MountRefused`]) and nothing is
//! served: no older generation is mounted, and the read-only administrative inspection is
//! offered, not opened ([`SlateService::into_recovery_inspection`] is the explicit,
//! administrative entry point; no automatic path reaches it). Degraded selector redundancy is
//! reported ([`Notice::DegradedRedundancy`]).
//!
//! **Boot or restart** ([`boot_plan`]). A pure function of what the kernel hands the instance
//! (#709) and the volume record's boot epoch: no epoch handed over is a new boot
//! (`start_boot`); an epoch handed over that equals the volume's is a same-boot restart
//! (`resume` with it); a handed-over 0, or one that differs from the volume's, is refused and
//! nothing is served, since neither call could then keep exactly-once.
//!
//! **Requests** ([`SlateService::serve`]). The kernel-attested values ([`Attested`], read
//! from the kernel-written part of the request frame, never from the client's header) give
//! the session and the capability. The capability is turned into the engine scope it reaches
//! by a [`CapabilityScopes`]; until alias records exist (#706) the service has
//! [`NoAliases`], which resolves nothing, so every request is `NotFound`. Nothing here names
//! a fixed launch ID or maps one by name. A mutation runs `admit`, then `begin`, `stage` and
//! `commit` in one step, then `run`; anything that fails before `commit` is `abandon`ed. Every
//! target is first opened through `read_as` with the capability's scope (source and
//! destination of a rename both), in the same serial step, so the engine checks subtree reach
//! and the handle's epoch; `Denied` and out-of-scope answer `NotFound`, byte for byte as
//! absence does.
//!
//! **Sequences.** Reads (lookup, list, read-at) and commit run nothing durable: their
//! sequence is echoed, never checked. A mutation's sequence is its session's mutation
//! sequence (the coordinator's: the latest recorded plus one). Its completion carries the
//! generation that recorded it, or 0 when it was refused without a record and its sequence
//! is still free. The same sequence again returns the recorded outcome and runs nothing.
//!
//! **Unknown outcomes.** A commit whose outcome is unknown is answered
//! [`V2Status::UnknownOutcome`] and never re-issued by the service: the volume is reopened and
//! the coordinator resumed with the same boot epoch, and the operation is gone from it.
//!
//! **Sessions end** ([`SlateService::session_ended`]) when the kernel says so (#710): the
//! session's temporaries are abandoned and its record retired, and the service never presents
//! it again, even if a request for it arrives.
//!
//! **Housekeeping** ([`SlateService::idle`]): one idle `run_once` per call while
//! `housekeeping_pending()` and neither `housekeeping_blocked()` nor `housekeeping_failed()`;
//! while either is set, only after a client commit or a timer tick ([`SlateService::timer_tick`]),
//! once. It never loops on its own.
//!
//! **Memory** ([`memory_budget`]): the 8 MiB heap split by checked arithmetic over the real
//! constants.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use clean_slate_block::{BlockDevice, BlockIoError};
use clean_slate_native_abi::object::FolderEntryKind;
use clean_slate_native_abi::storage_v2::{
    decode_v2_rename, validate_v2_cursor, validate_v2_name, V2Attestation, V2Completion, V2Header,
    V2Op, V2Record, V2Status, OBJECT_OP_V2_REQUEST, OBJECT_REQUEST_V2, V2_ATTESTATION_BYTES,
    V2_COMPLETION_BYTES, V2_FRAME_PAYLOAD_BYTES, V2_HEADER_BYTES, V2_MAX_SLICE_BYTES,
    V2_NO_REVISION_CHECK,
};
use clean_slate_service_fixtures::{
    ObjectServiceRequest, OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_SERVICE_REQUEST_BYTES,
    STORAGE_SERVICE_HEAP_BYTES,
};

use crate::slatefs::{
    Begun, Coordinator, CoordinatorOptions, Disposition, Features, FormatRequest, MountError,
    MountOptions, Mutation, NameCheck, ObjectError, ObjectInfo, ObjectKind, Outcome, Overwrite,
    RecoveryInspection, ResultObject, Scope, SessionId, SlateError, Volume, DEFAULT_CACHE_BYTES,
    DIRTY_PLAN_BYTES, INCOMPAT_ORPHAN_RECORDS, INCOMPAT_OUTCOME_RECORDS, MAX_IO_BYTES,
    MAX_LIST_ENTRIES, PAGE_SIZE, SELECTOR_MAGIC, TEMPORARY_NAME,
};
use crate::{superblock_format_version, SUPERBLOCK_SLOTS};

// --- Memory -------------------------------------------------------------------------------

/// The service's heap: what the kernel maps for the object service.
pub const SERVICE_HEAP_BYTES: usize = STORAGE_SERVICE_HEAP_BYTES as usize;
/// The clean page cache (section 9: 4 MiB).
pub const SERVICE_CACHE_BYTES: usize = DEFAULT_CACHE_BYTES;
/// The most `Write` payload the coordinator may hold. One request runs at a time and is
/// begun, staged and committed in one step, so it never holds more than one request's data:
/// the 64 KiB a request carries, the least the coordinator accepts.
pub const SERVICE_HELD_PAYLOAD_BYTES: usize = MAX_IO_BYTES;
/// The bound on the cache's index per cached page that the #557 tests pin (125 bytes
/// measured; 160 allowed).
pub const CACHE_INDEX_BYTES_PER_PAGE: usize = 160;

const _: () = assert!(SERVICE_CACHE_BYTES == 4 * 1024 * 1024);
const _: () = assert!(DIRTY_PLAN_BYTES == 5 * 256 * 1024);
const _: () = assert!(SERVICE_HEAP_BYTES == 8 * 1024 * 1024);
// The frame's payload is the header, then the attestation, as `decode_v2_frame` reads it.
const _: () = assert!(V2_HEADER_BYTES + V2_ATTESTATION_BYTES == V2_FRAME_PAYLOAD_BYTES);

/// How the service's heap is spent, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    pub heap: usize,
    pub cache: usize,
    pub dirty_plan: usize,
    pub held_payload: usize,
    /// The cache's index at its full page count.
    pub cache_index: usize,
    /// The request frame, the kernel's staging copy of a request's input and the buffer the
    /// completion and its output are built in.
    pub ipc: usize,
    /// What is left for the engine's other indexes, decoded nodes, scratch and the heap's
    /// own overhead.
    pub remainder: usize,
}

/// Why the budget does not add up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The fixed parts overflow or exceed the heap.
    Exceeded,
}

/// The heap's split for a cache of `cache` bytes and a coordinator holding at most
/// `held_payload` bytes of write payload, by checked arithmetic.
pub fn memory_budget(cache: usize, held_payload: usize) -> Result<MemoryBudget, BudgetError> {
    let cache_index = (cache / PAGE_SIZE)
        .checked_mul(CACHE_INDEX_BYTES_PER_PAGE)
        .ok_or(BudgetError::Exceeded)?;
    let ipc = [
        OBJECT_SERVICE_REQUEST_BYTES,
        OBJECT_MAX_BUFFER_PAYLOAD_BYTES,
        V2_MAX_SLICE_BYTES,
    ]
    .iter()
    .try_fold(0usize, |sum, part| sum.checked_add(*part))
    .ok_or(BudgetError::Exceeded)?;
    let fixed = [cache, DIRTY_PLAN_BYTES, held_payload, cache_index, ipc]
        .iter()
        .try_fold(0usize, |sum, part| sum.checked_add(*part))
        .ok_or(BudgetError::Exceeded)?;
    let remainder = SERVICE_HEAP_BYTES
        .checked_sub(fixed)
        .ok_or(BudgetError::Exceeded)?;
    Ok(MemoryBudget {
        heap: SERVICE_HEAP_BYTES,
        cache,
        dirty_plan: DIRTY_PLAN_BYTES,
        held_payload,
        cache_index,
        ipc,
        remainder,
    })
}

/// The coordinator's bounds in the service.
pub fn service_options() -> CoordinatorOptions {
    CoordinatorOptions {
        max_held_payload: SERVICE_HELD_PAYLOAD_BYTES,
        ..CoordinatorOptions::default()
    }
}

// --- Format -------------------------------------------------------------------------------

/// The incompatible features a volume the service serves must have: outcome records (#544)
/// and orphan records (#545).
pub const SERVICE_INCOMPATIBLE: u64 = INCOMPAT_OUTCOME_RECORDS | INCOMPAT_ORPHAN_RECORDS;

/// The format request for a volume this service will serve, for an explicit formatter (the
/// lane's, on the host; later the authorised user interface). The service itself never
/// formats. Only a blank target is accepted.
pub fn service_format_request(
    sector_size: u32,
    page_count: u64,
    volume_uuid: [u8; 16],
) -> FormatRequest {
    FormatRequest {
        sector_size,
        page_count,
        volume_uuid,
        features: Features {
            incompatible: SERVICE_INCOMPATIBLE,
            ..Features::default()
        },
        unicode_version: clean_slate_names::UNICODE_VERSION,
        overwrite: Overwrite::BlankOnly,
    }
}

// --- Detection ----------------------------------------------------------------------------

/// What the first sectors of a disk say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    /// A v4 store's superblock magic: the v4 path.
    V4,
    /// A SlateFS selector copy's magic: this module.
    SlateFs,
    /// Both v4 superblock blocks and every selector copy's first sector are zero: the v4
    /// path, which formats it as v4.
    Blank,
    /// Something neither knows: the v4 path, which refuses it without writing.
    Unknown,
}

impl DiskKind {
    /// Whether the disk goes to the v4 engine, unchanged.
    pub const fn is_v4_path(self) -> bool {
        !matches!(self, Self::SlateFs)
    }
}

/// Reads the two v4 superblock blocks and the first sector of each SlateFS selector copy
/// (pages 0 to 3) and says which engine the disk belongs to. Reads only.
pub fn detect<D: BlockDevice>(device: &mut D) -> Result<DiskKind, BlockIoError> {
    let geometry = device.geometry();
    let sector = geometry.logical_block_size() as usize;
    let mut bytes = alloc::vec![0u8; sector];
    let mut v4 = false;
    let mut all_zero = true;
    for lba in 0..SUPERBLOCK_SLOTS.min(geometry.block_count()) {
        device.read_blocks(lba, 1, &mut bytes)?;
        v4 |= superblock_format_version(&bytes).is_some();
        all_zero &= bytes.iter().all(|byte| *byte == 0);
    }
    if v4 {
        return Ok(DiskKind::V4);
    }
    let mut slatefs = false;
    if sector == 512 || sector == PAGE_SIZE {
        let per_page = (PAGE_SIZE / sector) as u64;
        for page in 0..4u64 {
            let lba = page * per_page;
            if lba >= geometry.block_count() {
                break;
            }
            device.read_blocks(lba, 1, &mut bytes)?;
            slatefs |= bytes.starts_with(&SELECTOR_MAGIC);
            all_zero &= bytes.iter().all(|byte| *byte == 0);
        }
    }
    Ok(if slatefs {
        DiskKind::SlateFs
    } else if all_zero {
        DiskKind::Blank
    } else {
        DiskKind::Unknown
    })
}

// --- Boot ---------------------------------------------------------------------------------

/// What an instance does with the volume's boot epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPlan {
    /// A new boot: `start_boot`.
    StartBoot,
    /// A same-boot restart: `resume` with this epoch.
    Resume(u64),
    /// Neither is safe: serve nothing.
    Refuse(BootRefusal),
}

/// Why the boot plan refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRefusal {
    /// The kernel handed over epoch 0, which no `start_boot` produces.
    ZeroEpoch,
    /// The kernel handed over an epoch the volume does not hold: another instance moved the
    /// volume on, or this is not the volume the boot started on.
    EpochMismatch { handed_over: u64, volume: u64 },
}

/// The boot plan for an instance the kernel handed `handed_over` (#709: the epoch an earlier
/// instance of this boot reported after its `start_boot` succeeded, or `None` for the boot's
/// first instance) on a volume whose record holds `volume_epoch`.
pub const fn boot_plan(handed_over: Option<u64>, volume_epoch: u64) -> BootPlan {
    match handed_over {
        None => BootPlan::StartBoot,
        Some(0) => BootPlan::Refuse(BootRefusal::ZeroEpoch),
        Some(epoch) if epoch == volume_epoch => BootPlan::Resume(epoch),
        Some(epoch) => BootPlan::Refuse(BootRefusal::EpochMismatch {
            handed_over: epoch,
            volume: volume_epoch,
        }),
    }
}

// --- Housekeeping -------------------------------------------------------------------------

/// Whether an idle call may run one housekeeping commit: work is pending, and housekeeping is
/// neither blocked nor failed, or a client commit or a timer tick armed one more try.
pub const fn housekeeping_may_run(pending: bool, blocked: bool, failed: bool, armed: bool) -> bool {
    pending && (!(blocked || failed) || armed)
}

// --- Attestation and scope ----------------------------------------------------------------

/// What the kernel attests about a v2 request: the frame's kernel-written fields. Nothing in it
/// comes from the client's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attested {
    /// The client's pid.
    pub holder: u64,
    /// The client's kernel session number (its live instance generation; 0 for none).
    pub session: u64,
    /// The resource ID of the capability the request came through.
    pub capability: u64,
    /// That capability's rights bits.
    pub rights: u64,
    /// The slice's capacity.
    pub capacity: u64,
    /// The frame's epoch: the capability's when the request names the capability's own
    /// object, else unbound.
    pub epoch: u64,
}

/// A v2 request as the kernel hands it to the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2Request {
    pub header: V2Header,
    pub attested: Attested,
}

/// The header and the attestation of a v2 frame (`OBJECT_OP_V2_REQUEST`), or `None` for a
/// frame that is not one or does not decode.
pub fn decode_v2_frame(frame: &ObjectServiceRequest) -> Option<V2Request> {
    if frame.op != OBJECT_OP_V2_REQUEST || frame.flags != OBJECT_REQUEST_V2 {
        return None;
    }
    let header = V2Header::decode(&frame.payload[..V2_HEADER_BYTES]).ok()?;
    let attestation: V2Attestation = V2Attestation::decode(
        &frame.payload[V2_HEADER_BYTES..V2_HEADER_BYTES + V2_ATTESTATION_BYTES],
    )?;
    Some(V2Request {
        header,
        attested: Attested {
            holder: attestation.holder,
            session: attestation.session,
            capability: attestation.capability,
            rights: attestation.rights,
            capacity: attestation.capacity,
            epoch: frame.epoch,
        },
    })
}

/// Turns a kernel capability into the engine scope it reaches. The production one is the alias
/// record's (#706); until then the service has [`NoAliases`].
pub trait CapabilityScopes {
    /// The scope capability `capability` (frame epoch `epoch`) reaches, or `None`.
    fn scope(&mut self, capability: u64, epoch: u64) -> Option<Scope>;
}

/// Resolves no capability: until alias records exist (#706), no fixed launch ID or folder
/// handle names a SlateFS folder, so every request is `NotFound`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAliases;

impl CapabilityScopes for NoAliases {
    fn scope(&mut self, _: u64, _: u64) -> Option<Scope> {
        None
    }
}

/// The service's name check: the names crate's `validate` (NFC and the structural rules),
/// pinned to its Unicode version. It never normalises.
#[derive(Clone, Copy, Debug, Default)]
pub struct ServiceNames;

impl NameCheck for ServiceNames {
    fn unicode_version(&self) -> u32 {
        clean_slate_names::UNICODE_VERSION
    }

    fn is_nfc(&self, name: &str) -> bool {
        clean_slate_names::validate(name.as_bytes()).is_ok()
    }
}

// --- Notices ------------------------------------------------------------------------------

/// What the service tells the person (on the console).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Normal mount refused the volume: nothing is served and no older state is mounted.
    MountRefused(SlateError),
    /// The boot plan refused.
    BootRefused(BootRefusal),
    /// The coordinator could not open.
    OpenFailed(ObjectError),
    /// Serving, with this boot epoch (for the kernel's handover, #709).
    Serving { boot_epoch: u64, resumed: bool },
    /// The mount found the selector copies degraded; `restored` says whether the mount put
    /// full redundancy back.
    DegradedRedundancy { restored: bool },
    /// The coordinator failed closed on an inconsistent orphan state.
    CleanupFailedClosed(ObjectError),
    /// Housekeeping suspended after repeated failures.
    HousekeepingSuspended(ObjectError),
    /// A commit's outcome was unknown; the volume was reopened and the coordinator resumed.
    Reopened,
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MountRefused(error) => write!(
                f,
                "storage: the SlateFS volume refused normal mount ({error:?}); nothing is \
                 served and no older state is mounted. Administrative recovery (read-only \
                 inspection) is available on request."
            ),
            Self::BootRefused(refusal) => write!(
                f,
                "storage: the SlateFS volume was not opened ({refusal:?}); nothing is served."
            ),
            Self::OpenFailed(error) => write!(
                f,
                "storage: the SlateFS volume could not be opened for writing ({error:?}); \
                 nothing is served."
            ),
            Self::Serving {
                boot_epoch,
                resumed,
            } => write!(
                f,
                "storage: SlateFS volume serving, boot epoch {boot_epoch}{}",
                if *resumed { " (resumed)" } else { "" }
            ),
            Self::DegradedRedundancy { restored } => write!(
                f,
                "storage: the SlateFS volume's selector copies were degraded{}",
                if *restored {
                    "; full redundancy was restored"
                } else {
                    " and redundancy could not be restored"
                }
            ),
            Self::CleanupFailedClosed(error) => write!(
                f,
                "storage: orphan cleanup found an inconsistent state ({error:?}); the volume \
                 refuses every change. No repair tool exists: an administrator can inspect \
                 it but not repair it, and a restart stops again."
            ),
            Self::HousekeepingSuspended(error) => write!(
                f,
                "storage: housekeeping suspended after repeated failures ({error:?})"
            ),
            Self::Reopened => write!(
                f,
                "storage: a commit's outcome was unknown; the volume was reopened"
            ),
        }
    }
}

// --- The service --------------------------------------------------------------------------

/// Counts kept for the service's measurements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceStats {
    pub requests: u64,
    pub reads: u64,
    pub mutations: u64,
    /// Idle housekeeping `run_once` calls.
    pub housekeeping_runs: u64,
    pub sessions_ended: u64,
}

enum State<D> {
    Serving(Box<Coordinator<D, ServiceNames>>),
    /// Mount refused: the device, untouched by this module after the refusal.
    MountRefused(D),
    /// Mounted but not opened (boot refused, or the coordinator refused to open).
    Closed(Box<Volume<D>>),
    /// Reopening failed after an unknown outcome.
    Lost,
}

/// The storage service's SlateFS side (see the module notes).
pub struct SlateService<D, R> {
    state: State<D>,
    scopes: R,
    boot_epoch: u64,
    /// Kernel session numbers ended in this boot epoch: never presented again.
    ended: BTreeSet<u64>,
    /// Ended sessions whose `end_session` has not succeeded yet.
    pending_ends: BTreeSet<u64>,
    /// One housekeeping try armed by a client commit or a timer tick.
    armed: bool,
    notices: Vec<Notice>,
    cleanup_reported: bool,
    suspension_reported: bool,
    stats: ServiceStats,
}

impl<D: BlockDevice, R: CapabilityScopes> SlateService<D, R> {
    /// Mounts the SlateFS volume on `device` (which [`detect`] classified as SlateFS) and opens
    /// it per [`boot_plan`] with the epoch the kernel handed over.
    pub fn start(device: D, handed_over: Option<u64>, scopes: R) -> Self {
        let mut service = Self {
            state: State::Lost,
            scopes,
            boot_epoch: 0,
            ended: BTreeSet::new(),
            pending_ends: BTreeSet::new(),
            armed: false,
            notices: Vec::new(),
            cleanup_reported: false,
            suspension_reported: false,
            stats: ServiceStats::default(),
        };
        let volume =
            match Volume::mount_with_cache(device, MountOptions::default(), SERVICE_CACHE_BYTES) {
                Ok(volume) => volume,
                Err(MountError { error, device }) => {
                    service.notices.push(Notice::MountRefused(error));
                    service.state = State::MountRefused(device);
                    return service;
                }
            };
        if !volume.mount_report().is_fully_redundant() {
            service.notices.push(Notice::DegradedRedundancy {
                restored: volume.redundancy_restore_error().is_none()
                    && volume.selector_report().is_fully_redundant(),
            });
        }
        // A volume without both record features would be refused by `start_boot` (outcome
        // records) or would refuse every temporary (orphan records): refused here, whole.
        if volume.selector().features.incompatible & SERVICE_INCOMPATIBLE != SERVICE_INCOMPATIBLE {
            service
                .notices
                .push(Notice::OpenFailed(ObjectError::Unsupported));
            service.state = State::Closed(Box::new(volume));
            return service;
        }
        let opened = match boot_plan(handed_over, volume.volume_record().boot_epoch) {
            BootPlan::StartBoot => Coordinator::start_boot(volume, ServiceNames, service_options()),
            BootPlan::Resume(epoch) => {
                Coordinator::resume(volume, ServiceNames, service_options(), epoch)
            }
            BootPlan::Refuse(refusal) => {
                service.notices.push(Notice::BootRefused(refusal));
                service.state = State::Closed(Box::new(volume));
                return service;
            }
        };
        match opened {
            Ok(coordinator) => {
                service.boot_epoch = coordinator.boot_epoch();
                service.notices.push(Notice::Serving {
                    boot_epoch: service.boot_epoch,
                    resumed: handed_over.is_some(),
                });
                service.state = State::Serving(Box::new(coordinator));
                service.check_health();
            }
            Err(error) => {
                service.notices.push(Notice::OpenFailed(error.error));
                service.state = State::Closed(error.volume);
            }
        }
        service
    }

    /// Whether requests are served.
    pub fn is_serving(&self) -> bool {
        matches!(self.state, State::Serving(_))
    }

    /// The boot epoch the service serves with (for the kernel's handover, #709); 0 when not
    /// serving.
    pub fn boot_epoch(&self) -> u64 {
        if self.is_serving() {
            self.boot_epoch
        } else {
            0
        }
    }

    /// What the person must be told, in order, since the last call.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        core::mem::take(&mut self.notices)
    }

    pub fn stats(&self) -> ServiceStats {
        self.stats
    }

    /// The coordinator, for inspection (tests and measurements).
    pub fn coordinator(&self) -> Option<&Coordinator<D, ServiceNames>> {
        match &self.state {
            State::Serving(coordinator) => Some(coordinator),
            _ => None,
        }
    }

    /// The coordinator, mutably (tests only: to arm faults).
    #[cfg(feature = "test-hooks")]
    pub fn coordinator_mut(&mut self) -> Option<&mut Coordinator<D, ServiceNames>> {
        match &mut self.state {
            State::Serving(coordinator) => Some(coordinator),
            _ => None,
        }
    }

    /// The device, giving up the service (a stop, or a restart in tests).
    pub fn into_device(self) -> Option<D> {
        match self.state {
            State::Serving(coordinator) => Some(coordinator.into_parts().0.into_device()),
            State::MountRefused(device) => Some(device),
            State::Closed(volume) => Some(volume.into_device()),
            State::Lost => None,
        }
    }

    /// The administrative path for a volume normal mount refused: read-only inspection. An
    /// explicit call; the service never makes it on its own. `None` when the mount was not
    /// refused; `Some(Err)` when not even inspection can open a generation.
    #[allow(clippy::type_complexity)]
    pub fn into_recovery_inspection(self) -> Option<Result<RecoveryInspection<D>, MountError<D>>> {
        match self.state {
            State::MountRefused(device) => Some(RecoveryInspection::open_for_recovery(device)),
            _ => None,
        }
    }

    /// Serves one v2 request: `input` is the kernel's staging copy of its input, and the
    /// completion and its output are written to the start of `out`, never past the slice's
    /// attested capacity. Returns the bytes written.
    pub fn serve(&mut self, request: &V2Request, input: &[u8], out: &mut [u8]) -> usize {
        self.stats.requests = self.stats.requests.saturating_add(1);
        let capacity = usize::try_from(request.attested.capacity)
            .unwrap_or(usize::MAX)
            .min(out.len())
            .min(V2_MAX_SLICE_BYTES);
        if capacity < V2_COMPLETION_BYTES {
            return 0;
        }
        let body = &mut out[V2_COMPLETION_BYTES..capacity];
        let (status, generation, returned) = match self.answer(request, input, body) {
            Ok((generation, returned)) => (V2Status::Ok, generation, returned),
            Err(Answer { status, generation }) => (status, generation, 0),
        };
        let completion = V2Completion {
            status,
            sequence: request.header.sequence,
            generation,
            returned: returned as u64,
        };
        out[..V2_COMPLETION_BYTES].copy_from_slice(&completion.encode());
        V2_COMPLETION_BYTES + returned
    }

    /// The kernel says session `session` ended (#710): it is never presented again; its
    /// temporaries are abandoned and its record retired. An `end_session` that cannot run now
    /// is retried by [`SlateService::idle`].
    pub fn session_ended(&mut self, session: u64) {
        if session == 0 {
            return;
        }
        self.ended.insert(session);
        self.pending_ends.insert(session);
        self.finish_ends();
    }

    /// A timer tick: arms one more housekeeping try while housekeeping is blocked or failed.
    pub fn timer_tick(&mut self) {
        self.armed = true;
    }

    /// One idle step, when no request waits: a pending session end, else at most one
    /// housekeeping commit (see [`housekeeping_may_run`]). Returns whether another idle step
    /// may do more now; the caller calls again only while it does, and otherwise waits for a
    /// request, a session end or a timer tick. It never loops on its own.
    pub fn idle(&mut self) -> bool {
        if !self.pending_ends.is_empty() {
            let before = self.pending_ends.len();
            self.finish_ends();
            if self.pending_ends.len() < before {
                return true;
            }
        }
        let State::Serving(coordinator) = &mut self.state else {
            return false;
        };
        let may = housekeeping_may_run(
            coordinator.housekeeping_pending(),
            coordinator.housekeeping_blocked().is_some(),
            coordinator.housekeeping_failed().is_some(),
            self.armed,
        );
        if !may {
            return false;
        }
        self.armed = false;
        self.stats.housekeeping_runs = self.stats.housekeeping_runs.saturating_add(1);
        let ran = coordinator.run_once().is_ok();
        let more = ran
            && housekeeping_may_run(
                coordinator.housekeeping_pending(),
                coordinator.housekeeping_blocked().is_some(),
                coordinator.housekeeping_failed().is_some(),
                false,
            );
        self.check_health();
        more && self.is_serving()
    }

    fn finish_ends(&mut self) {
        let State::Serving(coordinator) = &mut self.state else {
            return;
        };
        let epoch = coordinator.boot_epoch();
        let mut done = Vec::new();
        for session in self.pending_ends.iter().copied() {
            match coordinator.end_session(SessionId::new(epoch, session)) {
                // Ended; or never admitted here and holding no record: nothing to end.
                Ok(()) | Err(ObjectError::InvalidName) => done.push(session),
                Err(_) => break,
            }
        }
        for session in done {
            self.pending_ends.remove(&session);
            self.stats.sessions_ended = self.stats.sessions_ended.saturating_add(1);
        }
        self.check_health();
    }

    /// Reports a fail-closed cleanup or suspended housekeeping once, and reopens after a
    /// poisoned commit.
    fn check_health(&mut self) {
        let State::Serving(coordinator) = &self.state else {
            return;
        };
        if let Some(error) = coordinator.cleanup_error() {
            if !self.cleanup_reported {
                self.cleanup_reported = true;
                self.notices.push(Notice::CleanupFailedClosed(error));
            }
        }
        match coordinator.housekeeping_failed() {
            Some(error) if !self.suspension_reported => {
                self.suspension_reported = true;
                self.notices.push(Notice::HousekeepingSuspended(error));
            }
            None => self.suspension_reported = false,
            Some(_) => {}
        }
        if coordinator.is_poisoned() {
            self.reopen();
        }
    }

    /// After a poisoned commit: reopen the volume and resume with the same boot epoch. The
    /// operations it held are gone; none is run again.
    fn reopen(&mut self) {
        let State::Serving(coordinator) = core::mem::replace(&mut self.state, State::Lost) else {
            return;
        };
        let (volume, names) = coordinator.into_parts();
        let volume = match volume.reopen() {
            Ok(volume) => volume,
            Err(MountError { error, device }) => {
                self.notices.push(Notice::MountRefused(error));
                self.state = State::MountRefused(device);
                return;
            }
        };
        match Coordinator::resume(volume, names, service_options(), self.boot_epoch) {
            Ok(coordinator) => {
                self.notices.push(Notice::Reopened);
                self.state = State::Serving(Box::new(coordinator));
            }
            Err(error) => {
                self.notices.push(Notice::OpenFailed(error.error));
                self.state = State::Closed(error.volume);
            }
        }
    }

    fn answer(
        &mut self,
        request: &V2Request,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), Answer> {
        let header = &request.header;
        let attested = &request.attested;
        if !self.is_serving() {
            return Err(Answer::status(V2Status::Corrupt));
        }
        if header.validate().is_err() || input.len() as u64 != header.copy_in_len() {
            return Err(Answer::status(V2Status::Invalid));
        }
        match header.op {
            V2Op::Commit => {
                // Every mutation is durable when it completes: nothing is pending.
                let State::Serving(coordinator) = &self.state else {
                    return Err(Answer::status(V2Status::Corrupt));
                };
                return Ok((coordinator.volume().generation(), 0));
            }
            // The kernel mints no capability from a v2 completion yet.
            V2Op::OpenFolder => return Err(Answer::status(V2Status::Unsupported)),
            // The header cannot carry the replaced incarnation a replacing link names.
            V2Op::Link if header.expected_revision != V2_NO_REVISION_CHECK => {
                return Err(Answer::status(V2Status::Unsupported))
            }
            _ => {}
        }
        // The session is the kernel's; an ended one is never presented again.
        if attested.session == 0 || self.ended.contains(&attested.session) {
            return Err(Answer::status(V2Status::Invalid));
        }
        let scope = self
            .scopes
            .scope(attested.capability, attested.epoch)
            .ok_or(Answer::status(V2Status::NotFound))?;
        let State::Serving(coordinator) = &mut self.state else {
            return Err(Answer::status(V2Status::Corrupt));
        };
        let session = SessionId::new(coordinator.boot_epoch(), attested.session);
        coordinator.admit(session).map_err(Answer::error)?;
        let revision =
            (header.expected_revision != V2_NO_REVISION_CHECK).then_some(header.expected_revision);
        let result = match header.op {
            V2Op::Lookup | V2Op::List | V2Op::ReadAt => {
                self.stats.reads = self.stats.reads.saturating_add(1);
                read(coordinator, session, &scope, header, input, revision, out)
            }
            _ => {
                self.stats.mutations = self.stats.mutations.saturating_add(1);
                let result = mutate(coordinator, session, &scope, header, input, revision, out);
                if result
                    .as_ref()
                    .is_ok_and(|(generation, _)| *generation != 0)
                {
                    // A client commit published: housekeeping may try again.
                    self.armed = true;
                }
                result
            }
        };
        self.check_health();
        result
    }
}

/// A failed request's answer: its status, and the generation that recorded the failure (0:
/// not recorded).
#[derive(Clone, Copy, Debug)]
struct Answer {
    status: V2Status,
    generation: u64,
}

impl Answer {
    const fn status(status: V2Status) -> Self {
        Self {
            status,
            generation: 0,
        }
    }

    fn error(error: ObjectError) -> Self {
        Self::status(status_of(error))
    }
}

/// The v2 status of an engine error: `Denied` is `NotFound`, indistinguishable from absence.
pub fn status_of(error: ObjectError) -> V2Status {
    V2Status::from_u16(error.status()).unwrap_or(V2Status::Corrupt)
}

fn kind_of(kind: ObjectKind) -> FolderEntryKind {
    match kind {
        ObjectKind::File => FolderEntryKind::File,
        ObjectKind::Folder => FolderEntryKind::Folder,
    }
}

/// Writes one record at the start of `out`; `TooLarge` when it does not fit.
fn put_record(out: &mut [u8], object: &ResultObject, name: &[u8]) -> Result<usize, Answer> {
    V2Record {
        dataset: object.dataset,
        id: object.id,
        epoch: object.epoch,
        size: object.length,
        revision: object.revision,
        kind: kind_of(object.kind),
        name,
    }
    .encode_into(out)
    .ok_or(Answer::status(V2Status::TooLarge))
}

fn result_of(info: &ObjectInfo) -> ResultObject {
    ResultObject {
        dataset: info.dataset,
        id: info.id,
        epoch: info.epoch,
        parent: info.parent,
        revision: info.revision,
        length: info.length,
        kind: info.kind,
    }
}

fn read<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: SessionId,
    scope: &Scope,
    header: &V2Header,
    input: &[u8],
    revision: Option<u64>,
    out: &mut [u8],
) -> Result<(u64, usize), Answer> {
    let generation = coordinator.volume().generation();
    let written = match header.op {
        V2Op::Lookup => {
            validate_v2_name(input).map_err(|_| Answer::status(V2Status::Invalid))?;
            let info = coordinator
                .read_as(session, |reader| {
                    reader.open(scope, header.object_id, header.epoch)?;
                    reader.lookup(scope, header.object_id, input)
                })
                .map_err(Answer::error)?;
            put_record(out, &result_of(&info), &info.name)?
        }
        V2Op::List => {
            validate_v2_cursor(input).map_err(|_| Answer::status(V2Status::Invalid))?;
            let limit = usize::try_from(header.arg)
                .unwrap_or(MAX_LIST_ENTRIES)
                .min(MAX_LIST_ENTRIES);
            let after = (!input.is_empty()).then_some(input);
            let entries = coordinator
                .read_as(session, |reader| {
                    reader.open(scope, header.object_id, header.epoch)?;
                    reader.list(scope, header.object_id, after, limit, revision)
                })
                .map_err(Answer::error)?;
            // Only whole records that fit; a name is never cut short.
            let mut at = 0;
            for info in &entries {
                match put_record(&mut out[at..], &result_of(info), &info.name) {
                    Ok(len) => at += len,
                    Err(_) => break,
                }
            }
            if at == 0 && !entries.is_empty() {
                return Err(Answer::status(V2Status::TooLarge));
            }
            at
        }
        V2Op::ReadAt => {
            let wanted = usize::try_from(header.input_len)
                .map_err(|_| Answer::status(V2Status::TooLarge))?;
            if wanted > out.len() {
                return Err(Answer::status(V2Status::TooLarge));
            }
            let buffer = &mut out[..wanted];
            coordinator
                .read_as(session, |reader| {
                    reader.read_at(scope, header.object_id, header.epoch, header.arg, buffer)
                })
                .map_err(Answer::error)?
        }
        _ => return Err(Answer::status(V2Status::Invalid)),
    };
    Ok((generation, written))
}

/// The mutation a request asks for, and the name its record carries.
fn mutation_of<'a>(
    scope: &Scope,
    header: &V2Header,
    input: &'a [u8],
    revision: Option<u64>,
) -> Result<(Mutation, &'a [u8]), Answer> {
    let invalid = || Answer::status(V2Status::Invalid);
    let name = || -> Result<&'a [u8], Answer> {
        validate_v2_name(input).map_err(|_| invalid())?;
        Ok(input)
    };
    Ok(match header.op {
        V2Op::CreateFile | V2Op::CreateFolder => {
            let name = name()?;
            let kind = if header.op == V2Op::CreateFile {
                ObjectKind::File
            } else {
                ObjectKind::Folder
            };
            (
                Mutation::Create {
                    scope: *scope,
                    folder: header.object_id,
                    name: name.to_vec(),
                    kind,
                    expected_revision: revision,
                },
                name,
            )
        }
        V2Op::Remove => {
            let name = name()?;
            (
                Mutation::Remove {
                    scope: *scope,
                    folder: header.object_id,
                    name: name.to_vec(),
                    expected_revision: revision,
                },
                &[],
            )
        }
        V2Op::Rename => {
            let (from, to) = decode_v2_rename(input).map_err(|_| invalid())?;
            (
                Mutation::Rename {
                    from: *scope,
                    from_parent: header.object_id,
                    from_name: from.to_vec(),
                    to: *scope,
                    to_parent: header.arg,
                    to_name: to.to_vec(),
                    replace: false,
                    expected_revision: revision,
                },
                to,
            )
        }
        V2Op::WriteAt => (
            Mutation::Write {
                scope: *scope,
                file: header.object_id,
                epoch: header.epoch,
                offset: header.arg,
                data: input.to_vec(),
                expected_revision: revision,
            },
            &[],
        ),
        V2Op::Truncate => (
            Mutation::Truncate {
                scope: *scope,
                file: header.object_id,
                epoch: header.epoch,
                length: header.arg,
                expected_revision: revision,
            },
            &[],
        ),
        V2Op::CreateTemporary => (
            Mutation::CreateTemporary {
                scope: *scope,
                folder: header.object_id,
            },
            TEMPORARY_NAME,
        ),
        V2Op::Link => {
            let name = name()?;
            (
                Mutation::Link {
                    scope: *scope,
                    file: header.object_id,
                    epoch: header.epoch,
                    folder: header.arg,
                    name: name.to_vec(),
                    expected_replaced: None,
                },
                name,
            )
        }
        _ => return Err(invalid()),
    })
}

/// Opens every object the mutation names through the capability's scope: the folder (and its
/// epoch) of a child op, both folders of a rename, the file of a write, truncate or link and a
/// link's folder. `Denied` comes back as `NotFound`.
fn check_targets<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: SessionId,
    scope: &Scope,
    header: &V2Header,
) -> Result<(), ObjectError> {
    coordinator.read_as(session, |reader| {
        reader.open(scope, header.object_id, header.epoch)?;
        match header.op {
            V2Op::Rename => {
                reader.open(scope, header.arg, header.destination_epoch)?;
            }
            V2Op::Link => {
                reader.inspect(scope, header.arg)?;
            }
            _ => {}
        }
        Ok(())
    })
}

fn mutate<D: BlockDevice>(
    coordinator: &mut Coordinator<D, ServiceNames>,
    session: SessionId,
    scope: &Scope,
    header: &V2Header,
    input: &[u8],
    revision: Option<u64>,
    out: &mut [u8],
) -> Result<(u64, usize), Answer> {
    let (mutation, name) = mutation_of(scope, header, input, revision)?;
    let operation = match coordinator
        .begin(session, header.sequence)
        .map_err(Answer::error)?
    {
        Begun::Duplicate(outcome) => return answer_outcome(&outcome, name, out),
        Begun::Operation(operation) => operation,
    };
    // Everything before `commit` either succeeds or abandons the operation, so no operation
    // outlives this request.
    if let Err(error) = check_targets(coordinator, session, scope, header) {
        let _ = coordinator.abandon(operation);
        return Err(Answer::error(error));
    }
    if let Err(error) = coordinator.stage(operation, mutation) {
        let _ = coordinator.abandon(operation);
        return Err(Answer::error(error));
    }
    // A refused commit drops the operation itself.
    coordinator.commit(operation).map_err(Answer::error)?;
    // Only this operation is queued (or answers a fail-closed coordinator stranded): a few
    // runs find it. Anything else is an unknown outcome, never a retry.
    for _ in 0..3 {
        let done = match coordinator.run() {
            Ok(done) => done,
            Err(_) => return Err(Answer::status(V2Status::UnknownOutcome)),
        };
        if let Some(completion) = done.into_iter().find(|c| c.operation == operation) {
            return match completion.disposition {
                Disposition::Durable(outcome) => answer_outcome(&outcome, name, out),
                Disposition::Refused(error) => Err(Answer::error(error)),
                Disposition::Unknown => Err(Answer::status(V2Status::UnknownOutcome)),
            };
        }
        if coordinator.queued() == 0 {
            break;
        }
    }
    Err(Answer::status(V2Status::UnknownOutcome))
}

/// A recorded outcome as the client's answer: its status and generation, and for a success
/// whose request named something, the object's record under that name.
fn answer_outcome(outcome: &Outcome, name: &[u8], out: &mut [u8]) -> Result<(u64, usize), Answer> {
    if let Some(status) = outcome.failure() {
        return Err(Answer {
            status: V2Status::from_u16(status).unwrap_or(V2Status::Corrupt),
            generation: outcome.generation,
        });
    }
    if name.is_empty() {
        return Ok((outcome.generation, 0));
    }
    let object = ResultObject::decode(&outcome.result).ok_or(Answer {
        status: V2Status::Corrupt,
        generation: outcome.generation,
    })?;
    let written = put_record(out, &object, name).map_err(|answer| Answer {
        generation: outcome.generation,
        ..answer
    })?;
    Ok((outcome.generation, written))
}
