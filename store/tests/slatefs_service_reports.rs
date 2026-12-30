//! What the storage service tells the kernel for the person (#550): every notice's code and
//! values, every error's code, the reasons a volume is refused at start sent through the
//! wrapper, and the heap's figures.

mod slatefs_testkit;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_block::{
    BlockDevice, BlockIoError, BlockRequestError, BlockTransportError, BlockUnsupportedError,
};
use clean_slate_native_abi::object::SYSCALL_NR_CAP_OBJECT;
use clean_slate_native_abi::status::STATUS_EAGAIN;
use clean_slate_native_abi::storage_report::{
    StorageErrorCode, StorageReport, StorageReportCode, OBJECT_SUBOP_SERVICE_REPORT,
    STORAGE_CLOSED_BY_ALIASES,
};
use clean_slate_store::slatefs::crypto::CryptoError;
use clean_slate_store::slatefs::{
    format, Corruption, Features, GeometryError, ObjectError, SessionEndSpace, SlateError,
    INCOMPAT_ENCRYPTED_EXTENTS, INCOMPAT_OUTCOME_RECORDS,
};
use clean_slate_store::slatefs_service::{
    object_error_code, send_reports, service_format_request, slate_error_code, BootRefusal,
    HeapFigures, NoAliases, Notice, SlateService, SERVICE_INCOMPATIBLE,
};
use slatefs_testkit::{Disk, UUID};

const DISK: Disk = Disk::new(512, 512, 2048);
const ROLE: u64 = 0x77;

/// One of every notice (both boot refusals), with the report it must make.
fn notices() -> Vec<(Notice, StorageReportCode, u64, u64)> {
    use StorageReportCode as Code;
    vec![
        (
            Notice::MountRefused(SlateError::Corrupt(Corruption::UnsupportedVersion(9))),
            Code::MountRefused,
            StorageErrorCode::UnsupportedVersion.as_u64(),
            9,
        ),
        (
            Notice::BootRefused(BootRefusal::ZeroEpoch),
            Code::BootRefused,
            0,
            0,
        ),
        (
            Notice::BootRefused(BootRefusal::EpochMismatch {
                handed_over: 5,
                volume: 7,
            }),
            Code::BootRefused,
            5,
            7,
        ),
        (
            Notice::MissingFeatures { missing: 4 },
            Code::MissingFeatures,
            4,
            0,
        ),
        (
            Notice::UnservableFeatures { present: 1 },
            Code::UnservableFeatures,
            1,
            0,
        ),
        (
            Notice::OpenFailed(ObjectError::Corrupt),
            Code::OpenFailed,
            StorageErrorCode::ObjectCorrupt.as_u64(),
            0,
        ),
        (
            Notice::OutcomeBacklog { records: 3000 },
            Code::OutcomeBacklog,
            3000,
            0,
        ),
        (
            Notice::BelowSessionEndReserve(SessionEndSpace {
                available: 10,
                required: 90,
            }),
            Code::BelowSessionEndReserve,
            10,
            90,
        ),
        (
            Notice::SmallVolume { pages: 512 },
            Code::SmallVolume,
            512,
            0,
        ),
        (
            Notice::Serving {
                boot_epoch: 6,
                resumed: true,
            },
            Code::Serving,
            6,
            1,
        ),
        (
            Notice::DegradedRedundancy { restored: true },
            Code::DegradedRedundancy,
            1,
            0,
        ),
        (
            Notice::CleanupFailedClosed(ObjectError::NotFound),
            Code::CleanupFailedClosed,
            StorageErrorCode::ObjectNotFound.as_u64(),
            0,
        ),
        (
            Notice::HousekeepingSuspended(ObjectError::NoSpace),
            Code::HousekeepingSuspended,
            StorageErrorCode::ObjectNoSpace.as_u64(),
            0,
        ),
        (Notice::Reopened, Code::Reopened, 0, 0),
        (
            Notice::Dropped {
                kind: "reopened",
                count: 2,
            },
            Code::NoticesDropped,
            Code::Reopened.as_u64(),
            2,
        ),
    ]
}

#[test]
fn every_notice_has_its_code_and_values() {
    for (notice, code, first, second) in notices() {
        assert_eq!(
            notice.report(),
            StorageReport::new(code, first, second),
            "{notice:?}"
        );
    }
}

/// A volume closed over its alias records (#706) has the code of one closed by cleanup, which the
/// kernel never lets the rate limit drop, and a second value that says which it was; its text is
/// its own.
#[test]
fn a_volume_closed_by_its_alias_records_is_told_from_one_closed_by_cleanup() {
    let corrupt = StorageErrorCode::ObjectCorrupt.as_u64();
    let code = StorageReportCode::CleanupFailedClosed;
    let aliases = Notice::AliasesDamaged(ObjectError::Corrupt);
    let cleanup = Notice::CleanupFailedClosed(ObjectError::Corrupt);
    assert_eq!(STORAGE_CLOSED_BY_ALIASES, 1);
    assert_eq!(aliases.report(), StorageReport::new(code, corrupt, 1));
    assert_eq!(cleanup.report(), StorageReport::new(code, corrupt, 0));
    assert_eq!(aliases.kind(), cleanup.kind());
    let text = aliases.to_string();
    assert!(
        text.contains("which folder a program's permission names"),
        "{text}"
    );
    assert!(text.contains("No repair tool exists"), "{text}");
    assert!(!text.contains("cleanup"), "{text}");
}

/// A count of dropped repeats names the code of the notice repeated, for every kind.
#[test]
fn a_dropped_count_names_the_code_it_counts() {
    for (notice, code, _, _) in notices() {
        let dropped = Notice::Dropped {
            kind: notice.kind(),
            count: 3,
        };
        assert_eq!(
            dropped.report(),
            StorageReport::new(StorageReportCode::NoticesDropped, code.as_u64(), 3)
        );
    }
}

/// Every engine error, with the detail its report must carry. The fields that are not passed on
/// (bytes of a record, a header length) hold marked values.
fn slate_errors() -> Vec<(SlateError, u64)> {
    let mut errors = vec![
        (
            SlateError::UnknownIncompatibleFeatures {
                generation: 3,
                unknown: 0x80,
            },
            0x80,
        ),
        (SlateError::UnsupportedFeatures(0x40), 0x40),
        (SlateError::InvalidKey { len: 300 }, 300),
        (SlateError::InvalidValue { len: 4000 }, 4000),
        (SlateError::HeightLimit, 0),
        (SlateError::InvalidBuffer { len: 100 }, 100),
        (
            SlateError::InvalidEncoding(Corruption::BadKeyLength),
            StorageErrorCode::BadKeyLength.as_u64(),
        ),
        (SlateError::InvalidAllocation { page: 2 }, 2),
        (SlateError::NoSpace, 0),
        (SlateError::TransactionTooLarge, 0),
        (SlateError::InvalidRetirement { page: 3 }, 3),
        (SlateError::InternalInvariant, 0),
        (SlateError::NodeOverflow, 0),
        (SlateError::Unsupported, 0),
        (SlateError::Poisoned, 0),
        (SlateError::NotBlank, 0),
        (SlateError::LatestStateNotEstablished, 0),
        (SlateError::PublicationIncomplete, 0),
        (SlateError::TransactionFailed, 0),
        (SlateError::HighWaterRewound, 0),
        (SlateError::KeyEpochChange, 0),
    ];
    for (error, detail) in [
        (BlockRequestError::ZeroBlocks, 0),
        (
            BlockRequestError::TransferTooLarge {
                requested_blocks: 9,
                max_blocks: 8,
            },
            9,
        ),
        (
            BlockRequestError::BufferLengthNotAligned {
                buffer_len: 5,
                block_size: 512,
            },
            5,
        ),
        (
            BlockRequestError::BufferLengthMismatch {
                buffer_len: 6,
                expected_len: 512,
            },
            6,
        ),
        (
            BlockRequestError::RangeOutOfBounds {
                lba: 77,
                blocks: 1,
                block_count: 10,
            },
            77,
        ),
        (BlockRequestError::BufferLengthOverflow, 0),
    ] {
        errors.push((SlateError::Io(BlockIoError::InvalidRequest(error)), detail));
    }
    for error in [
        BlockIoError::Unsupported(BlockUnsupportedError::WriteProtected),
        BlockIoError::Unsupported(BlockUnsupportedError::FlushUnsupported),
        BlockIoError::Transport(BlockTransportError::DeviceFault),
        BlockIoError::Transport(BlockTransportError::Timeout),
        BlockIoError::Transport(BlockTransportError::ResetRequired),
    ] {
        errors.push((SlateError::Io(error), 0));
    }
    for (error, detail) in [
        (GeometryError::UnsupportedSectorSize(1024), 1024),
        (GeometryError::TooFewPages(3), 3),
        (GeometryError::VolumeExceedsDevice, 0),
        (GeometryError::AddressOverflow, 0),
        (GeometryError::PageOutsideVolume(99), 99),
        (GeometryError::SelectorPage(2), 2),
        (GeometryError::InvalidSlot(4), 4),
        (GeometryError::InvalidCopy(5), 5),
        (GeometryError::TargetMismatch, 0),
    ] {
        errors.push((SlateError::Geometry(error), detail));
    }
    errors.push((
        SlateError::Corrupt(Corruption::UnsupportedVersion(0x5a5a)),
        0x5a5a,
    ));
    for error in [
        Corruption::Truncated,
        Corruption::BadMagic,
        Corruption::BadHeaderLength(0x5a5a),
        Corruption::SectorSizeMismatch,
        Corruption::PageCountMismatch,
        Corruption::SelectorChecksum,
        Corruption::SlotMismatch,
        Corruption::CopyMismatch,
        Corruption::ParentGeneration,
        Corruption::NonzeroReserved,
        Corruption::NullPageRef,
        Corruption::PageRefToSelector,
        Corruption::PageRefOutsideVolume,
        Corruption::PageChecksum,
        Corruption::ChildChecksum,
        Corruption::ChildGeneration,
        Corruption::WrongPageNumber,
        Corruption::UnknownNodeType(0x5a),
        Corruption::WrongNodeType,
        Corruption::UnknownTree(0x5a5a_5a5a),
        Corruption::WrongTree,
        Corruption::WrongOwner,
        Corruption::WrongLevel,
        Corruption::LevelTooHigh,
        Corruption::BadSlotArrayEnd,
        Corruption::BadRecordStart,
        Corruption::BadSlotOffset,
        Corruption::BadRecordLength,
        Corruption::BadKeyLength,
        Corruption::BadValueLength,
        Corruption::KeysNotIncreasing,
        Corruption::EmptyNode,
        Corruption::SingletonRoot,
        Corruption::ContextViolation,
        Corruption::BadFreeRange,
        Corruption::OverlappingFreeRanges,
        Corruption::DuplicatePage,
        Corruption::BadFreeRecord,
        Corruption::UnmergedFreeRanges,
        Corruption::DeferredFreeCycle,
        Corruption::StaleDeferredList,
        Corruption::BadRecord,
        Corruption::SpaceAccounting,
        Corruption::NoValidSelector,
        Corruption::EqualGenerations,
        Corruption::VolumeMismatch,
        Corruption::MirrorMismatch,
        Corruption::MissingVolumeRecord,
    ] {
        errors.push((SlateError::Corrupt(error), 0));
    }
    for (error, detail) in [
        (CryptoError::EntropyUnavailable, 0),
        (CryptoError::UnknownEpoch(4), 4),
        (CryptoError::EpochDestroyed(5), 5),
        (CryptoError::EpochExists(6), 6),
        (CryptoError::ProviderUnavailable, 0),
        (CryptoError::AuthenticationFailed, 0),
        (CryptoError::EncryptionFailed, 0),
        (CryptoError::KeyDerivation, 0),
        (CryptoError::RecordLength(12), 12),
        (CryptoError::UnsupportedRecordVersion(0x5a), 0),
        (CryptoError::UnsupportedAlgorithm(0x5a), 0),
    ] {
        errors.push((SlateError::Crypto(error), detail));
    }
    errors
}

const OBJECT_ERRORS: [ObjectError; 12] = [
    ObjectError::NotFound,
    ObjectError::Denied,
    ObjectError::Stale,
    ObjectError::Conflict,
    ObjectError::InvalidName,
    ObjectError::NoSpace,
    ObjectError::TooLarge,
    ObjectError::Corrupt,
    ObjectError::Unsupported,
    ObjectError::UnknownOutcome,
    ObjectError::NotEmpty,
    ObjectError::StaleCursor,
];

/// Every error has a code of its own and every code an error; the details are as documented,
/// and a byte read from a record is not passed on.
#[test]
fn every_error_has_its_own_code_and_its_documented_detail() {
    let mut seen = Vec::new();
    for (error, detail) in slate_errors() {
        let (code, sent) = slate_error_code(error);
        assert_eq!(sent, detail, "{error:?}");
        seen.push(code.as_u64());
    }
    seen.extend(OBJECT_ERRORS.map(|error| object_error_code(error).as_u64()));
    let mut all: Vec<u64> = StorageErrorCode::ALL.iter().map(|c| c.as_u64()).collect();
    seen.sort_unstable();
    all.sort_unstable();
    assert_eq!(seen, all);
}

/// The names the kernel prints for the on-disk checks are the engine's.
#[test]
fn an_on_disk_checks_code_has_the_checks_name() {
    for (error, _) in slate_errors() {
        if let SlateError::Corrupt(check) = error {
            let name = format!("{check:?}");
            let name = name.split('(').next().unwrap();
            assert_eq!(format!("{:?}", slate_error_code(error).0), name);
        }
    }
}

/// Records the calls a kernel would get, answering each with `status`.
fn calls(status: u64, send: impl FnOnce(&mut dyn FnMut(u64, [u64; 6]) -> u64)) -> Vec<[u64; 6]> {
    let mut calls = Vec::new();
    send(&mut |number, args| {
        assert_eq!(number, SYSCALL_NR_CAP_OBJECT);
        calls.push(args);
        status
    });
    calls
}

fn formatted(incompatible: u64) -> FaultDevice {
    let mut device = DISK.device(FaultConfig::default());
    let mut request = service_format_request(512, DISK.pages, UUID);
    request.features = Features {
        incompatible,
        ..Features::default()
    };
    format(&mut device, &request).unwrap();
    device
}

/// Every reason a volume is refused at start reaches the kernel: one call, under the role, with
/// the reason; nothing is written, and nothing is sent twice.
#[test]
fn a_volume_refused_at_start_says_why_in_one_report() {
    let good = formatted(SERVICE_INCOMPATIBLE);
    let destroyed = formatted(SERVICE_INCOMPATIBLE);
    let mut raw = destroyed.clone();
    for copy in 0..2 {
        raw.write_blocks(DISK.selector_lba(1, copy), 1, &[0u8; 512])
            .unwrap();
        raw.write_blocks(DISK.selector_lba(0, copy), 1, &[0u8; 512])
            .unwrap();
    }
    raw.flush().unwrap();
    let cases = [
        (
            formatted(SERVICE_INCOMPATIBLE | INCOMPAT_ENCRYPTED_EXTENTS),
            None,
            StorageReportCode::UnservableFeatures,
            INCOMPAT_ENCRYPTED_EXTENTS,
        ),
        (
            formatted(INCOMPAT_OUTCOME_RECORDS),
            None,
            StorageReportCode::MissingFeatures,
            SERVICE_INCOMPATIBLE & !INCOMPAT_OUTCOME_RECORDS,
        ),
        (good.clone(), Some(0), StorageReportCode::BootRefused, 0),
        (good, Some(9), StorageReportCode::BootRefused, 9),
        (
            destroyed,
            None,
            StorageReportCode::MountRefused,
            StorageErrorCode::NoValidSelector.as_u64(),
        ),
    ];
    for (device, handed_over, code, first) in cases {
        let writes = device.write_count();
        let mut service = SlateService::start(device.clone(), handed_over, NoAliases);
        assert!(!service.is_serving(), "{code:?}");
        let sent = calls(0, |syscall| service.report_notices(ROLE, syscall));
        assert_eq!(
            sent,
            [[
                OBJECT_SUBOP_SERVICE_REPORT,
                ROLE,
                code.as_u64(),
                first,
                0,
                0
            ]],
            "{code:?}"
        );
        let again = calls(0, |syscall| service.report_notices(ROLE, syscall));
        assert!(again.is_empty());
        assert_eq!(device.write_count(), writes, "nothing written");
    }
}

/// The wrapper sends each report once and in order, whatever the kernel answers.
#[test]
fn a_dropped_report_is_not_sent_again() {
    let mut service = SlateService::start(formatted(SERVICE_INCOMPATIBLE), None, NoAliases);
    assert!(service.is_serving());
    let sent = calls(STATUS_EAGAIN, |syscall| {
        service.report_notices(ROLE, syscall)
    });
    let codes: Vec<u64> = sent.iter().map(|args| args[2]).collect();
    assert_eq!(
        codes,
        [
            StorageReportCode::Serving.as_u64(),
            StorageReportCode::SmallVolume.as_u64()
        ]
    );
}

#[test]
fn the_heap_figures_are_four_reports() {
    let figures = HeapFigures {
        allocations: 1,
        in_use: 2,
        peak: 3,
        high_water: 4,
    };
    let sent = calls(0, |syscall| send_reports(ROLE, figures.reports(), syscall));
    let expected = [
        (StorageReportCode::HeapAllocations, 1),
        (StorageReportCode::HeapInUse, 2),
        (StorageReportCode::HeapPeak, 3),
        (StorageReportCode::HeapHighWater, 4),
    ];
    assert_eq!(
        sent,
        expected.map(|(code, value)| {
            [
                OBJECT_SUBOP_SERVICE_REPORT,
                ROLE,
                code.as_u64(),
                value,
                0,
                0,
            ]
        })
    );
}
