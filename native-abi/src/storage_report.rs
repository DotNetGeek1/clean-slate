//! What the storage service tells the person while it runs (#550). The service holds no console
//! capability, so it reports a code and up to two values through syscall 8
//! (`SYSCALL_NR_CAP_OBJECT`), under the object service role; the kernel prints the line, owns its
//! text and limits its rate (`kernel/src/capability/object_report.rs`).
//!
//! **What a value may be:** a count, a size, a page or block number, a version, an epoch, feature
//! bits, a flag or another code of this module. Never a name, bytes of a file, a record's
//! contents or key material. The kernel cannot check that; the service's one mapping
//! (`clean_slate_store::slatefs_service::Notice::report`) keeps to it.

/// The storage service reports something the person must be told. `rsi` = service role handle,
/// `rdx` = the code ([`StorageReportCode`]), `r10` and `r8` = its two values (0 where a code has
/// none). The kernel prints one `[STOR] service report` line and returns 0; a code it does not
/// know is printed too, with its number. The codes that say why nothing is served and the heap's
/// figures pass the rate limit the first time an instance sends each. `EAGAIN` when the line was
/// over the limit: it is not printed but counted, and the kernel prints the count, so the service
/// does not send it again. `EACCES` (or another capability status) without the role. The role check
/// is audited as every role use is; the report itself goes to the console only.
pub const OBJECT_SUBOP_SERVICE_REPORT: u64 = 19;

/// Bit 0 of the feature bits of [`StorageReportCode::UnservableFeatures`]: encrypted extents.
pub const STORAGE_FEATURE_ENCRYPTED: u64 = 1;

/// The second value of [`StorageReportCode::CleanupFailedClosed`] when the alias records, not the
/// orphan state, closed the volume (#706).
pub const STORAGE_CLOSED_BY_ALIASES: u64 = 1;

/// An enum of numbered codes with its decoder. A number used twice does not compile.
macro_rules! codes {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident = $number:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u64)]
        pub enum $name { $($(#[$doc])* $variant = $number,)* }

        impl $name {
            /// Every code, in the order declared.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            pub const fn as_u64(self) -> u64 {
                self as u64
            }

            /// `None` for a number that is no code of this build.
            pub const fn from_u64(number: u64) -> Option<Self> {
                match number {
                    $($number => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    /// What a report says. The numbers are the ABI: one is never given another meaning. 0 is no
    /// code.
    StorageReportCode {
        /// Normal mount refused the volume; nothing is served. Values: a [`StorageErrorCode`] and
        /// its detail.
        MountRefused = 1,
        /// The boot epochs do not fit; nothing is served. Values: the epoch the kernel handed over
        /// (0, which no boot makes, is refused as such) and the volume's.
        BootRefused = 2,
        /// The volume lacks features the service needs; nothing is served. Value: their bits.
        MissingFeatures = 3,
        /// The volume has features the service cannot serve; nothing is served. Value: their
        /// bits.
        UnservableFeatures = 4,
        /// The volume mounted but did not open for writing; nothing is served. Value: a
        /// [`StorageErrorCode`].
        OpenFailed = 5,
        /// Outcome records of earlier boots wait for retirement. Value: how many.
        OutcomeBacklog = 6,
        /// Less space than session ends need. Values: pages available and pages required.
        BelowSessionEndReserve = 7,
        /// The volume is smaller than the session-end guarantee is proved for. Value: its pages.
        SmallVolume = 8,
        /// Serving. Values: the boot epoch, and 1 for an instance that resumed it.
        Serving = 9,
        /// The selector copies were degraded. Value: 1 when the mount restored them.
        DegradedRedundancy = 10,
        /// The volume failed closed while it was served; every request is refused. Values: a
        /// [`StorageErrorCode`], and [`STORAGE_CLOSED_BY_ALIASES`] when the records of the folders
        /// that fixed IDs name are damaged or could not be read (0: orphan cleanup found an
        /// inconsistent state).
        CleanupFailedClosed = 11,
        /// Housekeeping is suspended after repeated failures. Value: a [`StorageErrorCode`].
        HousekeepingSuspended = 12,
        /// A commit's outcome was unknown and the volume was reopened.
        Reopened = 13,
        /// The service dropped repeats before it could send them. Values: the code repeated and
        /// how many.
        NoticesDropped = 14,

        // The heap's figures, sent once after the final flush of a clean stop. The kernel prints
        // the first of each from an instance whatever the rate limit says.
        /// Value: allocations made in the instance's life.
        HeapAllocations = 0x101,
        /// Value: bytes in use.
        HeapInUse = 0x102,
        /// Value: the most bytes in use at once.
        HeapPeak = 0x103,
        /// Value: the furthest byte of the heap ever used.
        HeapHighWater = 0x104,

        // 0x105 stays no code: `every_code_round_trips_and_zero_is_none` pins it as unknown.
        /// Value: bytes the page cache holds. Sent after the heap's figures at a clean stop, but
        /// an ordinary report: the rate limit counts it.
        PageCacheHeld = 0x106,
    }
}

codes! {
    /// The error a report carries: the engine's, flattened, so that a code alone says which
    /// check refused. Grouped by the high byte. Its detail, where it has one, is said here.
    StorageErrorCode {
        // The volume or the engine.
        /// Detail: the unknown feature bits.
        UnknownIncompatibleFeatures = 0x01,
        /// Detail: the feature bits.
        UnsupportedFeatures = 0x02,
        /// Detail: the length.
        InvalidKey = 0x03,
        /// Detail: the length.
        InvalidValue = 0x04,
        HeightLimit = 0x05,
        /// Detail: the length.
        InvalidBuffer = 0x06,
        /// Detail: the page.
        InvalidAllocation = 0x07,
        NoSpace = 0x08,
        TransactionTooLarge = 0x09,
        /// Detail: the page.
        InvalidRetirement = 0x0a,
        InternalInvariant = 0x0b,
        NodeOverflow = 0x0c,
        ReadOnly = 0x0d,
        Poisoned = 0x0e,
        NotBlank = 0x0f,
        LatestStateNotEstablished = 0x10,
        PublicationIncomplete = 0x11,
        TransactionFailed = 0x12,
        HighWaterRewound = 0x13,
        KeyEpochChange = 0x14,

        // The disk.
        ZeroBlocks = 0x101,
        /// Detail: the blocks requested.
        TransferTooLarge = 0x102,
        /// Detail: the buffer's length.
        BufferLengthNotAligned = 0x103,
        /// Detail: the buffer's length.
        BufferLengthMismatch = 0x104,
        /// Detail: the first block.
        RangeOutOfBounds = 0x105,
        BufferLengthOverflow = 0x106,
        WriteProtected = 0x107,
        FlushUnsupported = 0x108,
        DeviceFault = 0x109,
        DeviceTimeout = 0x10a,
        DeviceResetRequired = 0x10b,

        // The volume's geometry.
        /// Detail: the sector size.
        UnsupportedSectorSize = 0x201,
        /// Detail: the pages.
        TooFewPages = 0x202,
        VolumeExceedsDevice = 0x203,
        AddressOverflow = 0x204,
        /// Detail: the page.
        PageOutsideVolume = 0x205,
        /// Detail: the page.
        SelectorPage = 0x206,
        /// Detail: the slot.
        InvalidSlot = 0x207,
        /// Detail: the copy.
        InvalidCopy = 0x208,
        TargetMismatch = 0x209,

        // The on-disk check that failed.
        Truncated = 0x301,
        BadMagic = 0x302,
        /// Detail: the version.
        UnsupportedVersion = 0x303,
        BadHeaderLength = 0x304,
        SectorSizeMismatch = 0x305,
        PageCountMismatch = 0x306,
        SelectorChecksum = 0x307,
        SlotMismatch = 0x308,
        CopyMismatch = 0x309,
        ParentGeneration = 0x30a,
        NonzeroReserved = 0x30b,
        NullPageRef = 0x30c,
        PageRefToSelector = 0x30d,
        PageRefOutsideVolume = 0x30e,
        PageChecksum = 0x30f,
        ChildChecksum = 0x310,
        ChildGeneration = 0x311,
        WrongPageNumber = 0x312,
        UnknownNodeType = 0x313,
        WrongNodeType = 0x314,
        UnknownTree = 0x315,
        WrongTree = 0x316,
        WrongOwner = 0x317,
        WrongLevel = 0x318,
        LevelTooHigh = 0x319,
        BadSlotArrayEnd = 0x31a,
        BadRecordStart = 0x31b,
        BadSlotOffset = 0x31c,
        BadRecordLength = 0x31d,
        BadKeyLength = 0x31e,
        BadValueLength = 0x31f,
        KeysNotIncreasing = 0x320,
        EmptyNode = 0x321,
        SingletonRoot = 0x322,
        ContextViolation = 0x323,
        BadFreeRange = 0x324,
        OverlappingFreeRanges = 0x325,
        DuplicatePage = 0x326,
        BadFreeRecord = 0x327,
        UnmergedFreeRanges = 0x328,
        DeferredFreeCycle = 0x329,
        StaleDeferredList = 0x32a,
        BadRecord = 0x32b,
        SpaceAccounting = 0x32c,
        NoValidSelector = 0x32d,
        EqualGenerations = 0x32e,
        VolumeMismatch = 0x32f,
        MirrorMismatch = 0x330,
        MissingVolumeRecord = 0x331,
        /// The engine was asked to write bytes its own decoder would refuse. Detail: the code of
        /// the check they fail.
        InvalidEncoding = 0x3ff,

        // Extent encryption.
        EntropyUnavailable = 0x401,
        /// Detail: the key epoch.
        UnknownKeyEpoch = 0x402,
        /// Detail: the key epoch.
        KeyEpochDestroyed = 0x403,
        /// Detail: the key epoch.
        KeyEpochExists = 0x404,
        KeyProviderUnavailable = 0x405,
        AuthenticationFailed = 0x406,
        EncryptionFailed = 0x407,
        KeyDerivation = 0x408,
        /// Detail: the length.
        KeyRecordLength = 0x409,
        UnsupportedKeyRecordVersion = 0x40a,
        UnsupportedAlgorithm = 0x40b,

        // What the coordinator answers.
        ObjectNotFound = 0x501,
        ObjectDenied = 0x502,
        ObjectStale = 0x503,
        ObjectConflict = 0x504,
        ObjectInvalidName = 0x505,
        ObjectNoSpace = 0x506,
        ObjectTooLarge = 0x507,
        ObjectCorrupt = 0x508,
        ObjectUnsupported = 0x509,
        ObjectUnknownOutcome = 0x50a,
        ObjectNotEmpty = 0x50b,
        ObjectStaleCursor = 0x50c,
    }
}

/// One report: a code and its two values, 0 where the code has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageReport {
    pub code: StorageReportCode,
    pub first: u64,
    pub second: u64,
}

impl StorageReport {
    pub const fn new(code: StorageReportCode, first: u64, second: u64) -> Self {
        Self {
            code,
            first,
            second,
        }
    }

    /// The syscall's arguments (`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`) under the service role
    /// handle `role`.
    pub const fn syscall_args(self, role: u64) -> [u64; 6] {
        [
            OBJECT_SUBOP_SERVICE_REPORT,
            role,
            self.code.as_u64(),
            self.first,
            self.second,
            0,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_subop_takes_no_number_in_use() {
        use crate::object::*;
        use crate::storage_session::{
            OBJECT_SUBOP_REPORT_BOOT_EPOCH, OBJECT_SUBOP_SESSION_END_DONE,
        };
        assert_eq!(OBJECT_SUBOP_SERVICE_REPORT, 19);
        assert!(![
            OBJECT_SUBOP_SUBMIT,
            OBJECT_SUBOP_POLL,
            OBJECT_SUBOP_SERVICE_NEXT,
            OBJECT_SUBOP_SERVICE_COMPLETE,
            OBJECT_SUBOP_CLAIM_BOOTSTRAP_GRANT,
            OBJECT_SUBOP_SUBMIT_AT,
            OBJECT_SUBOP_RECORD_ACCESS,
            crate::picker::OBJECT_SUBOP_PICK,
            crate::apps::OBJECT_SUBOP_RECORD_APP,
            crate::handover::OBJECT_SUBOP_HAND_OVER,
            OBJECT_SUBOP_REPORT_REPEATS_LOST,
            crate::storage_v2::OBJECT_SUBOP_SUBMIT_V2,
            OBJECT_SUBOP_REPORT_BOOT_EPOCH,
            OBJECT_SUBOP_SESSION_END_DONE,
        ]
        .contains(&OBJECT_SUBOP_SERVICE_REPORT));
    }

    #[test]
    fn every_code_round_trips_and_zero_is_none() {
        for code in StorageReportCode::ALL {
            assert_eq!(StorageReportCode::from_u64(code.as_u64()), Some(*code));
        }
        for code in StorageErrorCode::ALL {
            assert_eq!(StorageErrorCode::from_u64(code.as_u64()), Some(*code));
        }
        for number in [0, 15, 0x100, 0x105, u64::MAX] {
            assert_eq!(StorageReportCode::from_u64(number), None);
        }
        assert_eq!(StorageErrorCode::from_u64(0), None);
    }

    /// The numbers are the ABI. The first and last of each group pin it.
    #[test]
    fn the_numbers_are_fixed() {
        use StorageErrorCode as E;
        use StorageReportCode as R;
        assert_eq!(R::MountRefused.as_u64(), 1);
        assert_eq!(R::NoticesDropped.as_u64(), 14);
        assert_eq!(R::HeapAllocations.as_u64(), 0x101);
        assert_eq!(R::HeapHighWater.as_u64(), 0x104);
        for (code, number) in [
            (E::UnknownIncompatibleFeatures, 0x01),
            (E::LatestStateNotEstablished, 0x10),
            (E::KeyEpochChange, 0x14),
            (E::ZeroBlocks, 0x101),
            (E::DeviceResetRequired, 0x10b),
            (E::UnsupportedSectorSize, 0x201),
            (E::TargetMismatch, 0x209),
            (E::Truncated, 0x301),
            (E::MissingVolumeRecord, 0x331),
            (E::EntropyUnavailable, 0x401),
            (E::UnsupportedAlgorithm, 0x40b),
            (E::ObjectNotFound, 0x501),
            (E::ObjectStaleCursor, 0x50c),
        ] {
            assert_eq!(code.as_u64(), number, "{code:?}");
        }
    }

    /// #550: the page cache's figure has its own number, past the one pinned as unknown.
    #[test]
    fn the_page_cache_figure_is_0x106() {
        assert_eq!(StorageReportCode::PageCacheHeld.as_u64(), 0x106);
        assert_eq!(
            StorageReportCode::from_u64(0x106),
            Some(StorageReportCode::PageCacheHeld)
        );
        assert_eq!(StorageReportCode::from_u64(0x105), None);
    }

    #[test]
    fn a_report_is_six_arguments() {
        let report = StorageReport::new(StorageReportCode::BootRefused, 5, 7);
        assert_eq!(
            report.syscall_args(0x99),
            [OBJECT_SUBOP_SERVICE_REPORT, 0x99, 2, 5, 7, 0]
        );
    }
}
