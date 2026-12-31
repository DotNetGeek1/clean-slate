pub const STORAGE_SERVICE_BOOTSTRAP_ADDRESS: u64 = 0x0000_4000_0010_0000;
/// Where the kernel maps the storage service's heap pages, above its code, bootstrap page
/// and stack (#304). The service holds every object in memory and copies them on each
/// commit, so its heap, not the disk, bounds the store's live bytes.
pub const STORAGE_SERVICE_HEAP_ADDRESS: u64 = 0x0000_4000_0100_0000;
/// Heap the kernel maps for the object-service build of the storage service: 8 MiB.
pub const STORAGE_SERVICE_HEAP_BYTES: u64 = 8 * 1024 * 1024;
/// Live payload bytes the object service accepts: a third of its heap, since a commit
/// holds a second copy of every payload while it writes them, and the heap fragments.
/// A write past it fails with `OBJECT_STATUS_NO_SPACE` instead of exhausting the heap.
pub const STORAGE_SERVICE_LIVE_BYTES_BUDGET: u64 = STORAGE_SERVICE_HEAP_BYTES / 3;

pub const STORAGE_SERVICE_MODE_INTEGRATION_INITIAL: u64 = 1;
pub const STORAGE_SERVICE_MODE_UNAUTHORIZED_PROBE: u64 = 2;
pub const STORAGE_SERVICE_MODE_INTEGRATION_RESTART: u64 = 3;
pub const STORAGE_SERVICE_MODE_PERSISTENCE: u64 = 4;
pub const STORAGE_SERVICE_MODE_CRASH_ARM_EARLY: u64 = 5;
pub const STORAGE_SERVICE_MODE_CRASH_ARM_LATE: u64 = 6;
pub const STORAGE_SERVICE_MODE_CRASH_RECOVERY: u64 = 7;
pub const STORAGE_SERVICE_MODE_OBJECT_SERVICE: u64 = 8;
/// The object-churn script of `object_churn` (#224 stage F).
pub const STORAGE_SERVICE_MODE_OBJECT_CHURN: u64 = 9;

pub const STORAGE_SERVICE_RESULT_PENDING: u64 = 0;
pub const STORAGE_SERVICE_RESULT_OK: u64 = 1;
pub const STORAGE_SERVICE_RESULT_UNAUTHORIZED_DENIED: u64 = 2;
pub const STORAGE_SERVICE_RESULT_ERROR: u64 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageServiceBootstrap {
    pub mode: u64,
    pub previous_handle: u64,
    pub result_code: u64,
    pub aux_status: u64,
    pub capability_handle: u64,
    pub mounted_generation: u64,
    pub committed_generation: u64,
    pub remounted_generation: u64,
    pub alpha_len: u64,
    pub alpha_checksum: u64,
    pub beta_len: u64,
    pub beta_checksum: u64,
    pub object_role_handle: u64,
    /// The object write the service is committing, set before its first block write so a
    /// crash injected mid-commit can report what was in flight.
    pub pending_object_id: u64,
    pub pending_len: u64,
    pub pending_checksum: u64,
    /// 1 when this run formatted the store instead of mounting an existing one.
    pub formatted: u64,
    /// Objects as read right after mounting, before this run wrote anything.
    pub mounted_alpha_len: u64,
    pub mounted_alpha_checksum: u64,
    pub mounted_beta_len: u64,
    pub mounted_beta_checksum: u64,
    /// Store error code returned when mounting the deliberately corrupted media; 0 if not tried.
    pub malformed_mount_error: u64,
    /// [`DiskRefusal::encode`] when the service refused the data disk; 0 otherwise.
    pub refusal: u64,
    /// The heap the kernel mapped for the service at spawn: 8 MiB for the object service,
    /// 128 KiB for a fixture mode (#660; until then those modes used a heap in the image).
    pub heap_address: u64,
    pub heap_bytes: u64,
    /// #709: [`STORAGE_SERVICE_BOOTSTRAP_LAYOUT`] from a kernel that writes the words after
    /// this one; 0 (the page is zeroed) from a kernel before them.
    pub layout: u64,
    /// #709: the SlateFS boot epoch the storage service reported in this kernel boot
    /// (`clean_slate_native_abi::storage_session::OBJECT_SUBOP_REPORT_BOOT_EPOCH`), or 0 when
    /// none was (0 is never reported). Written by the kernel at every storage-service start;
    /// read it through [`StorageServiceBootstrap::boot_epoch`]. A service before #709 ignores
    /// it.
    pub reported_boot_epoch: u64,
}

/// #709: [`StorageServiceBootstrap::layout`] of the 27-word layout. The 25-word layout before it
/// had no layout word.
pub const STORAGE_SERVICE_BOOTSTRAP_LAYOUT: u64 = 2;

/// Why the store refuses a data disk it can neither mount nor safely format. A disk whose
/// superblock slots are not entirely zero is never formatted, and the object service formats one
/// only if the rest of its first 1 MiB is zero too (#550): data found there is not erased.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskRefusal {
    /// Neither superblock slot holds the store magic, and the start of the disk is not blank:
    /// the slots are not all zero, or the object service found data behind them (#550).
    NotAStore,
    /// A superblock slot with the store magic and a checksum valid under its own version's rules
    /// records a format version this build does not read. A slot whose checksum fails is
    /// corruption, whatever its version field says.
    UnsupportedVersion(u16),
    /// The store magic is present, but neither superblock slot is valid.
    SuperblocksInvalid,
    /// A superblock is valid, but no committed generation's payload passes its checksum.
    PayloadInvalid,
    /// Each superblock slot is blank or a zero-filled byte prefix of the superblock a fresh
    /// format writes, and they are not both blank: what a write torn inside a sector leaves of
    /// an interrupted first format. Damage to a real store can leave the same bytes, so this is
    /// refused, not formatted.
    InterruptedFormat,
}

const REFUSAL_NOT_A_STORE: u64 = 1;
const REFUSAL_UNSUPPORTED_VERSION: u64 = 2;
const REFUSAL_SUPERBLOCKS_INVALID: u64 = 3;
const REFUSAL_PAYLOAD_INVALID: u64 = 4;
const REFUSAL_INTERRUPTED_FORMAT: u64 = 5;
const REFUSAL_KIND_MASK: u64 = 0xff;
const REFUSAL_VERSION_SHIFT: u32 = 8;

impl DiskRefusal {
    /// Non-zero, so 0 can mean "no refusal" in [`StorageServiceBootstrap::refusal`].
    pub const fn encode(self) -> u64 {
        match self {
            Self::NotAStore => REFUSAL_NOT_A_STORE,
            Self::UnsupportedVersion(version) => {
                REFUSAL_UNSUPPORTED_VERSION | ((version as u64) << REFUSAL_VERSION_SHIFT)
            }
            Self::SuperblocksInvalid => REFUSAL_SUPERBLOCKS_INVALID,
            Self::PayloadInvalid => REFUSAL_PAYLOAD_INVALID,
            Self::InterruptedFormat => REFUSAL_INTERRUPTED_FORMAT,
        }
    }

    pub const fn decode(word: u64) -> Option<Self> {
        let detail = word >> REFUSAL_VERSION_SHIFT;
        match word & REFUSAL_KIND_MASK {
            REFUSAL_NOT_A_STORE if detail == 0 => Some(Self::NotAStore),
            REFUSAL_UNSUPPORTED_VERSION if detail <= u16::MAX as u64 => {
                Some(Self::UnsupportedVersion(detail as u16))
            }
            REFUSAL_SUPERBLOCKS_INVALID if detail == 0 => Some(Self::SuperblocksInvalid),
            REFUSAL_PAYLOAD_INVALID if detail == 0 => Some(Self::PayloadInvalid),
            REFUSAL_INTERRUPTED_FORMAT if detail == 0 => Some(Self::InterruptedFormat),
            _ => None,
        }
    }
}

impl core::fmt::Display for DiskRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAStore => f.write_str(
                "not a store (no superblock magic, and the start of the disk is not blank)",
            ),
            Self::UnsupportedVersion(version) => write!(f, "incompatible format v{version}"),
            Self::SuperblocksInvalid => f.write_str("corrupt (both superblock slots invalid)"),
            Self::PayloadInvalid => {
                f.write_str("corrupt (no committed generation passes its payload checksum)")
            }
            Self::InterruptedFormat => f.write_str(
                "interrupted first format, or corrupt (the superblock slots hold only part of a \
                 fresh format); the disk image can be deleted to start fresh",
            ),
        }
    }
}

impl StorageServiceBootstrap {
    pub const fn new(mode: u64, previous_handle: u64) -> Self {
        Self {
            mode,
            previous_handle,
            result_code: STORAGE_SERVICE_RESULT_PENDING,
            aux_status: 0,
            capability_handle: 0,
            mounted_generation: 0,
            committed_generation: 0,
            remounted_generation: 0,
            alpha_len: 0,
            alpha_checksum: 0,
            beta_len: 0,
            beta_checksum: 0,
            object_role_handle: 0,
            pending_object_id: 0,
            pending_len: 0,
            pending_checksum: 0,
            formatted: 0,
            mounted_alpha_len: 0,
            mounted_alpha_checksum: 0,
            mounted_beta_len: 0,
            mounted_beta_checksum: 0,
            malformed_mount_error: 0,
            refusal: 0,
            heap_address: 0,
            heap_bytes: 0,
            layout: STORAGE_SERVICE_BOOTSTRAP_LAYOUT,
            reported_boot_epoch: 0,
        }
    }

    /// #709: the boot epoch the kernel handed this instance: `Some` when a storage-service
    /// instance of this kernel boot reported one (this instance resumes it), `None` when none
    /// did (this instance is the boot's first to start the coordinator) or the kernel predates
    /// the word.
    pub const fn boot_epoch(&self) -> Option<u64> {
        if self.layout == STORAGE_SERVICE_BOOTSTRAP_LAYOUT && self.reported_boot_epoch != 0 {
            Some(self.reported_boot_epoch)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_round_trip_and_zero_is_none() {
        for refusal in [
            DiskRefusal::NotAStore,
            DiskRefusal::UnsupportedVersion(1),
            DiskRefusal::UnsupportedVersion(u16::MAX),
            DiskRefusal::SuperblocksInvalid,
            DiskRefusal::PayloadInvalid,
            DiskRefusal::InterruptedFormat,
        ] {
            assert_ne!(refusal.encode(), 0);
            assert_eq!(DiskRefusal::decode(refusal.encode()), Some(refusal));
        }
        assert_eq!(DiskRefusal::decode(0), None);
        assert_eq!(DiskRefusal::decode(6), None);
        assert_eq!(
            DiskRefusal::decode(REFUSAL_INTERRUPTED_FORMAT | 1 << 8),
            None
        );
        assert_eq!(DiskRefusal::decode(REFUSAL_NOT_A_STORE | 1 << 8), None);
    }

    /// #709: the two words are appended, so every word a service before them reads stays where
    /// it was, and a page from a kernel without them (zero there) hands no epoch.
    #[test]
    fn the_boot_epoch_words_are_appended_and_absent_unless_reported() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<StorageServiceBootstrap>(), 27 * 8);
        assert_eq!(
            offset_of!(StorageServiceBootstrap, object_role_handle),
            12 * 8
        );
        assert_eq!(offset_of!(StorageServiceBootstrap, refusal), 22 * 8);
        assert_eq!(offset_of!(StorageServiceBootstrap, heap_bytes), 24 * 8);
        assert_eq!(offset_of!(StorageServiceBootstrap, layout), 25 * 8);
        assert_eq!(
            offset_of!(StorageServiceBootstrap, reported_boot_epoch),
            26 * 8
        );

        let mut bootstrap = StorageServiceBootstrap::new(STORAGE_SERVICE_MODE_OBJECT_SERVICE, 0);
        assert_eq!(bootstrap.layout, STORAGE_SERVICE_BOOTSTRAP_LAYOUT);
        assert_eq!(bootstrap.boot_epoch(), None);
        bootstrap.reported_boot_epoch = 7;
        assert_eq!(bootstrap.boot_epoch(), Some(7));
        bootstrap.layout = 0;
        assert_eq!(bootstrap.boot_epoch(), None);
    }

    #[test]
    fn refusals_read_as_one_clear_reason() {
        assert_eq!(
            std::format!("{}", DiskRefusal::SuperblocksInvalid),
            "corrupt (both superblock slots invalid)"
        );
        assert_eq!(
            std::format!("{}", DiskRefusal::UnsupportedVersion(1)),
            "incompatible format v1"
        );
        let interrupted = std::format!("{}", DiskRefusal::InterruptedFormat);
        assert!(interrupted.starts_with("interrupted first format, or corrupt"));
        assert!(interrupted.ends_with("the disk image can be deleted to start fresh"));
    }
}
