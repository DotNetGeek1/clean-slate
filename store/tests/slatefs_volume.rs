//! SlateFS FS1c (#541): format, the three-flush commit with mirrored selectors, mount,
//! read-only mounts and the poisoned writer, case by case (`slatefs_selectors.rs` covers the
//! four-copy mount table). `docs/SLATEFS-CORE.md` sections 3 and 6 are the
//! contract; `slatefs_crash_matrix.rs` crashes the same code at every boundary.

mod slatefs_testkit;

use clean_slate_block::fault_device::{
    CrashStep, FailedFlush, FailedWrite, FaultConfig, FaultDevice, OpKind,
};
use clean_slate_block::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};
use clean_slate_store::slatefs::{
    crc32c, decode_node, format, read_free_tree, scrub, BTree, Committed, CopyFinding, Corruption,
    Features, GeometryError, MountMode, MountOptions, NodeBody, NodeExpectation, Overwrite,
    PageRef, PlannerFault, Selector, SlateError, TreeId, Volume, VolumeFaults, VolumeRecord,
    VolumeRoots, GENESIS_DIRECTORY_ROOT_PAGE, GENESIS_SECURITY_ROOT_PAGE,
    INCOMPAT_ENCRYPTED_EXTENTS, PAGE_SIZE, SELECTOR_CRC_OFFSET, VOLUME_RECORD_BYTES,
    VOLUME_RECORD_KEY,
};
use slatefs_testkit::{
    apply, check_scrub, format_device, read_model, run_step, Disk, Model, Op, Step,
};

const DISK_512: Disk = Disk::new(512, 512, 256);
const DISK_4K: Disk = Disk::new(4096, 4096, 256);

fn device_error() -> BlockIoError {
    BlockIoError::Transport(BlockTransportError::DeviceFault)
}

fn writes(device: &FaultDevice) -> Vec<u64> {
    device
        .log()
        .iter()
        .filter_map(|op| match op.kind {
            OpKind::Write { lba, .. } => Some(lba),
            OpKind::Flush => None,
        })
        .collect()
}

/// The device's operations: `W(lba)` or `F`.
fn ops(device: &FaultDevice) -> Vec<Option<u64>> {
    device
        .log()
        .iter()
        .map(|op| match op.kind {
            OpKind::Write { lba, .. } => Some(lba),
            OpKind::Flush => None,
        })
        .collect()
}

fn read_page(device: &mut FaultDevice, disk: &Disk, page: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; PAGE_SIZE];
    let per_page = 4096 / disk.sector;
    device
        .read_blocks(page * u64::from(per_page), per_page, &mut bytes)
        .unwrap();
    bytes
}

fn read_sector(device: &mut FaultDevice, lba: u64, disk: &Disk) -> Vec<u8> {
    let mut bytes = vec![0u8; disk.sector as usize];
    device.read_blocks(lba, 1, &mut bytes).unwrap();
    bytes
}

fn write_sector(device: &mut FaultDevice, lba: u64, bytes: &[u8]) {
    device.write_blocks(lba, 1, bytes).unwrap();
    device.flush().unwrap();
}

/// Recomputes a selector sector's CRC after a test edited it.
fn reseal(sector: &mut [u8]) {
    sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].fill(0);
    let crc = crc32c(sector);
    sector[SELECTOR_CRC_OFFSET..SELECTOR_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
}

fn formatted(disk: &Disk) -> FaultDevice {
    let mut device = disk.device(FaultConfig::default());
    format_device(&mut device, disk).unwrap();
    device
}

fn mount(device: &FaultDevice) -> Result<Volume<FaultDevice>, SlateError> {
    Volume::mount(device.clone(), MountOptions::default()).map_err(|failure| failure.error)
}

/// A volume with three commits of mixed records after format: generation 4 is newest (in
/// slot 0, pages 0 and 2), generation 3 before it (slot 1, pages 1 and 3).
fn worked(disk: &Disk) -> (FaultDevice, Model) {
    let device = formatted(disk);
    let mut volume = mount(&device).unwrap();
    let mut model = Model::genesis();
    let steps = [
        vec![
            Op::WriteExtent {
                dataset: 1,
                object: 1,
                index: 0,
            },
            Op::PutObject {
                dataset: 2,
                object: 5,
                len: 40,
            },
            Op::Secure { key: 9, len: 100 },
        ],
        vec![Op::WriteExtent {
            dataset: 1,
            object: 1,
            index: 1,
        }],
        vec![Op::DeleteExtent {
            dataset: 1,
            object: 1,
            index: 0,
        }],
    ];
    for ops in steps {
        run_step(&mut volume, &Step::Commit(ops), &mut model).unwrap();
        check_scrub(&mut volume).unwrap();
    }
    assert_eq!(volume.generation(), 4);
    (device, model)
}

/// The first LBA of copy `copy` of selector slot `slot` on `disk`.
fn copy_lba(disk: &Disk, slot: u64, copy: u64) -> u64 {
    disk.selector_lba(slot, copy)
}

/// Writes `sector` to both copies of slot `slot`, each with its own copy number and CRC.
fn write_both_copies(device: &mut FaultDevice, disk: &Disk, slot: u64, sector: &[u8]) {
    for copy in 0..2u64 {
        let mut bytes = sector.to_vec();
        bytes[49] = copy as u8;
        reseal(&mut bytes);
        write_sector(device, copy_lba(disk, slot, copy), &bytes);
    }
}

// ---------------------------------------------------------------------------------------
// Format.
// ---------------------------------------------------------------------------------------

#[test]
fn genesis_is_exactly_the_layout_section_3_gives() {
    for disk in [DISK_512, DISK_4K] {
        let mut device = formatted(&disk);
        // Zero the four selector pages, flush, three roots, flush, both copies of
        // generation 0 (slot 0) and of generation 1 (slot 1), flush; nothing else.
        let per_page = u64::from(4096 / disk.sector);
        // (One request per page on these disks.)
        let mut expected: Vec<Option<u64>> = (0..4).map(|page| Some(page * per_page)).collect();
        expected.push(None);
        expected.extend([4, 5, 6].map(|page| Some(page * per_page)));
        expected.push(None);
        expected.extend([0, 2, 1, 3].map(|page| Some(page * per_page)));
        expected.push(None);
        assert_eq!(ops(&device), expected, "{disk:?}");
        assert!(writes(&device).iter().all(|lba| *lba < 7 * per_page));

        let sector = read_sector(&mut device, 0, &disk);
        let selector = Selector::decode_header(&sector, 0).unwrap();
        assert_eq!(selector.generation, 0);
        assert_eq!(selector.parent_generation, 0);
        // Each copy names its copy number; otherwise the copies of a slot are identical,
        // and generation 1 differs from generation 0 only in its generation and parent.
        for (slot, generation) in [(0u64, 0u64), (1, 1)] {
            for copy in 0..2u64 {
                let bytes = read_sector(&mut device, copy_lba(&disk, slot, copy), &disk);
                assert_eq!(bytes[49], copy as u8);
                let found = Selector::decode_copy(&bytes, slot as u8, copy as u8).unwrap();
                assert_eq!(
                    found,
                    Selector {
                        generation,
                        parent_generation: generation.saturating_sub(1),
                        ..selector
                    }
                );
            }
        }
        assert_eq!(selector.page_count, disk.pages);
        assert_eq!(selector.sector_size, disk.sector);
        assert_eq!(
            selector.dataset_directory_root.page,
            GENESIS_DIRECTORY_ROOT_PAGE
        );
        assert_eq!(selector.security_root.page, GENESIS_SECURITY_ROOT_PAGE);
        assert_eq!(selector.free_root.page, 6);
        assert!(selector.deferred_free_head.is_null());
        for root in [
            selector.dataset_directory_root,
            selector.security_root,
            selector.free_root,
        ] {
            assert_eq!(root.generation, 0);
        }
        // The rest of each selector page stays zero.
        for page in 0..4 {
            let bytes = read_page(&mut device, &disk, page);
            assert!(bytes[disk.sector as usize..].iter().all(|byte| *byte == 0));
        }

        // The directory root is an empty leaf; the security root holds only the volume
        // record, with zero high-waters and the names crate's Unicode version.
        let directory = decode_node(
            &read_page(&mut device, &disk, 4),
            selector.dataset_directory_root,
            &NodeExpectation {
                tree: TreeId::DatasetDirectory,
                owner: 0,
                level: Some(0),
            },
        )
        .unwrap();
        assert_eq!(directory.body, NodeBody::Leaf(Vec::new()));
        let security = decode_node(
            &read_page(&mut device, &disk, 5),
            selector.security_root,
            &NodeExpectation {
                tree: TreeId::Security,
                owner: 0,
                level: Some(0),
            },
        )
        .unwrap();
        let NodeBody::Leaf(records) = security.body else {
            panic!("security root is not a leaf");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key, VOLUME_RECORD_KEY);
        assert_eq!(records[0].value.len(), VOLUME_RECORD_BYTES);
        let record = VolumeRecord::decode(&records[0].value).unwrap();
        assert_eq!(
            record,
            VolumeRecord::genesis(clean_slate_names::UNICODE_VERSION)
        );
        assert_eq!(record.grant_id_high_water, 0);
        assert_eq!(record.object_epoch_high_water, 0);
        assert_eq!(record.extent_id_high_water, 0);
        assert_eq!(record.key_epoch, 0);
        assert_eq!(record.unicode_version, clean_slate_names::UNICODE_VERSION);
        // The free root holds [7, page_count).
        let free = read_free_tree(
            &mut volume_pages(&device, &disk),
            selector.free_root,
            disk.pages,
        )
        .unwrap();
        assert_eq!(free.ranges.ranges().collect::<Vec<_>>().len(), 1);
        let range = free.ranges.ranges().next().unwrap();
        assert_eq!((range.start, range.count), (7, disk.pages - 7));

        // It mounts as generation 1, fully redundant, every page accounted for.
        let mut volume = mount(&device).unwrap();
        assert_eq!(volume.generation(), 1);
        assert!(volume.mount_report().is_fully_redundant());
        assert_eq!(
            volume.volume_record(),
            VolumeRecord::genesis(clean_slate_names::UNICODE_VERSION)
        );
        let counters = volume.allocator().counters();
        assert_eq!(
            (counters.free, counters.retired, counters.used),
            (disk.pages - 7, 0, 3)
        );
        check_scrub(&mut volume).unwrap();
        assert_eq!(read_model(&mut volume).unwrap(), Model::genesis());
    }
}

/// Page I/O over a clone of `device`, for the codec-level readers.
fn volume_pages(
    device: &FaultDevice,
    disk: &Disk,
) -> clean_slate_store::slatefs::PageIo<FaultDevice> {
    clean_slate_store::slatefs::PageIo::new(device.clone(), disk.pages).unwrap()
}

#[test]
fn format_refuses_a_nonblank_target_unless_authorised() {
    let disk = DISK_512;
    for page in 0..7u64 {
        let mut device = disk.device(FaultConfig::default());
        device.write_blocks(page * 8 + 3, 1, &[0xA5; 512]).unwrap();
        device.flush().unwrap();
        let before = device.log().len();
        assert_eq!(format_device(&mut device, &disk), Err(SlateError::NotBlank));
        assert!(
            device.log()[before..]
                .iter()
                .all(|op| !matches!(op.kind, OpKind::Write { .. } | OpKind::Flush)),
            "a refused format wrote"
        );
        let mut request = disk.format_request();
        request.overwrite = Overwrite::Authorised;
        format(&mut device, &request).unwrap();
        assert_eq!(mount(&device).unwrap().generation(), 1);
    }
    // An existing volume is not blank either; an authorised format starts it over, and
    // the old generations' selectors are gone.
    let (mut device, _) = worked(&disk);
    assert_eq!(format_device(&mut device, &disk), Err(SlateError::NotBlank));
    let mut request = disk.format_request();
    request.overwrite = Overwrite::Authorised;
    format(&mut device, &request).unwrap();
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.generation(), 1);
    assert!(volume.mount_report().is_fully_redundant());
    assert_eq!(read_model(&mut volume).unwrap(), Model::genesis());
    let sector = read_sector(&mut device, copy_lba(&disk, 0, 1), &disk);
    assert_eq!(Selector::decode_copy(&sector, 0, 1).unwrap().generation, 0);
}

#[test]
fn format_checks_the_authorised_target_before_writing() {
    let disk = DISK_512;
    let refuse = |request: clean_slate_store::slatefs::FormatRequest, expected: SlateError| {
        let mut device = disk.device(FaultConfig::default());
        assert_eq!(format(&mut device, &request), Err(expected));
        assert!(writes(&device).is_empty() && device.flush_count() == 0);
    };
    let base = disk.format_request();
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            sector_size: 4096,
            ..base
        },
        SlateError::Geometry(GeometryError::TargetMismatch),
    );
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            page_count: 255,
            ..base
        },
        SlateError::Geometry(GeometryError::TooFewPages(255)),
    );
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            page_count: disk.pages + 1,
            ..base
        },
        SlateError::Geometry(GeometryError::VolumeExceedsDevice),
    );
    // An incompatible bit this engine does not know (encrypted extents, bit 0, formats since
    // #546: `slatefs_encryption.rs`).
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            features: Features {
                incompatible: 1 << 9,
                ..Features::default()
            },
            ..base
        },
        SlateError::UnsupportedFeatures(1 << 9),
    );
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            features: Features {
                read_only_compatible: 1 << 5,
                ..Features::default()
            },
            ..base
        },
        SlateError::UnsupportedFeatures(1 << 5),
    );
    refuse(
        clean_slate_store::slatefs::FormatRequest {
            unicode_version: 0,
            ..base
        },
        SlateError::InvalidEncoding(Corruption::BadRecord),
    );
}

#[test]
fn a_torn_first_format_is_refused_and_never_reinitialised_by_mount() {
    for disk in [DISK_512, DISK_4K] {
        let clean = formatted(&disk);
        let operations = clean.log().len();
        let mut refused = 0;
        for op in 0..operations {
            let mut device = disk.device(FaultConfig::power_loss_at_op(op));
            assert!(format_device(&mut device, &disk).is_err());
            // Nothing pending persisted, everything persisted, and the selector torn.
            let count = device.pending().len();
            let mut plans = vec![Vec::new(), (0..count).map(CrashStep::Persist).collect()];
            if count > 0 {
                plans.push(vec![CrashStep::Tear {
                    patch: count - 1,
                    bytes: 100,
                }]);
            }
            for plan in plans {
                let rebooted = device.rebooted(&plan);
                match mount(&rebooted) {
                    Ok(mut volume) => {
                        // Established at 1 (a read-write mount may then restore
                        // redundancy with empty generations).
                        assert_eq!(volume.mount_report().generation, 1);
                        check_scrub(&mut volume).unwrap();
                    }
                    Err(error) => {
                        // No selector at all, or one slot without a valid copy.
                        assert!(
                            matches!(
                                error,
                                SlateError::Corrupt(Corruption::NoValidSelector)
                                    | SlateError::LatestStateNotEstablished
                            ),
                            "{error:?}"
                        );
                        refused += 1;
                        // Mount wrote nothing; a blank-only format refuses a disk the torn
                        // format touched, and only an authorised one starts again.
                        assert!(writes(&rebooted).is_empty() && rebooted.flush_count() == 0);
                        let mut again = rebooted.clone();
                        if format_device(&mut again, &disk) == Err(SlateError::NotBlank) {
                            let mut request = disk.format_request();
                            request.overwrite = Overwrite::Authorised;
                            format(&mut again, &request).unwrap();
                        }
                        assert_eq!(mount(&again).unwrap().generation(), 1);
                    }
                }
            }
        }
        assert!(refused > 0);
    }
}

// ---------------------------------------------------------------------------------------
// Commit.
// ---------------------------------------------------------------------------------------

#[test]
fn commit_writes_pages_then_flushes_then_each_selector_copy_then_flushes() {
    for disk in [DISK_512, DISK_4K] {
        let (mut device, mut model) = worked(&disk);
        let mut volume = mount(&device).unwrap();
        let per_page = u64::from(4096 / disk.sector);
        // Every page either the current selector (4) or the one before (3) reaches.
        let mut reachable = volume.scrub().unwrap().reachable;
        let older = {
            let sector = read_sector(&mut device, copy_lba(&disk, 1, 0), &disk);
            let previous = Selector::decode_copy(&sector, 1, 0).unwrap();
            assert_eq!(previous.generation, 3);
            let roots = VolumeRoots {
                page_count: disk.pages,
                generation: 3,
                directory: previous.dataset_directory_root,
                security: previous.security_root,
                free: previous.free_root,
                deferred: previous.deferred_free_head,
            };
            scrub(&mut volume_pages(&device, &disk), &roots)
                .unwrap()
                .reachable
        };
        for range in older.ranges() {
            reachable.union(range.start, range.count).unwrap();
        }
        let before = device.log().len();
        let committed = run_step(
            &mut volume,
            &Step::Commit(vec![
                Op::WriteExtent {
                    dataset: 2,
                    object: 3,
                    index: 0,
                },
                Op::Unsecure { key: 9 },
            ]),
            &mut model,
        )
        .unwrap();
        let Committed::Published { generation, .. } = committed else {
            panic!("nothing published");
        };
        assert_eq!(generation, 5);
        let log: Vec<Option<u64>> = ops(&device)[before..].to_vec();
        // Page writes, flush, copy 0 of generation 5 (slot 1, page 1), flush, copy 1 (page
        // 3), flush.
        let n = log.len();
        assert_eq!(
            log[n - 4..],
            [Some(per_page), None, Some(3 * per_page), None][..],
            "{log:?}"
        );
        assert_eq!(log[n - 5], None);
        for lba in log[..n - 5].iter() {
            let lba = lba.expect("one flush before the selector");
            let page = lba / per_page;
            assert!(
                page >= 4 && !reachable.contains(page),
                "page {page} overwritten"
            );
        }
        assert_eq!(volume.selector().parent_generation, 4);
        assert!(volume.selector_report().is_fully_redundant());
        check_scrub(&mut volume).unwrap();
        let mut again = mount(&device).unwrap();
        assert_eq!(again.generation(), 5);
        assert_eq!(read_model(&mut again).unwrap(), model);
    }
}

#[test]
fn a_commit_with_no_pending_work_publishes_nothing_and_reclaim_publishes() {
    let (device, model) = worked(&DISK_512);
    let mut volume = mount(&device).unwrap();
    let before = device.log().len();
    assert_eq!(
        volume.commit(|_| Ok(())),
        Ok(Committed::Unchanged { generation: 4 })
    );
    // Reads only, and an empty batch of ops.
    let mut same = model.clone();
    assert_eq!(
        volume.commit(|tx| {
            let parts = tx.parts();
            parts.security.get(parts.store, &VOLUME_RECORD_KEY)?;
            apply(tx, &[], &mut same)
        }),
        Ok(Committed::Unchanged { generation: 4 })
    );
    assert_eq!(
        device.log().len(),
        before,
        "an empty commit reached the device"
    );
    let retired = volume.allocator().counters().retired;
    assert!(retired > 0);
    let Committed::Published {
        generation,
        summary,
    } = volume.reclaim().unwrap()
    else {
        panic!("reclaim published nothing");
    };
    assert_eq!(generation, 5);
    assert_eq!(summary.released.pages(), retired);
    let mut again = mount(&device).unwrap();
    assert_eq!(read_model(&mut again).unwrap(), model);
    check_scrub(&mut again).unwrap();
}

#[test]
fn the_generation_increment_is_checked() {
    let disk = DISK_512;
    let mut device = formatted(&disk);
    let sector = read_sector(&mut device, 0, &disk);
    let genesis = Selector::decode_header(&sector, 0).unwrap();
    // The last generation there can be (odd: slot 1), over genesis's roots; slot 0 keeps
    // generation 0.
    let last = Selector {
        generation: u64::MAX,
        parent_generation: u64::MAX - 1,
        ..genesis
    };
    write_both_copies(&mut device, &disk, 1, &last.encode().unwrap());
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.generation(), u64::MAX);
    // The mount could not restore redundancy (slot 0 holds generation 0, not MAX - 1): the
    // empty generation it would publish is refused by the same checked increment, before
    // any write, so it is mounted degraded and says why.
    assert_eq!(
        volume.redundancy_restore_error(),
        Some(SlateError::Geometry(GeometryError::AddressOverflow))
    );
    let before = device.log().len();
    let mut model = Model::genesis();
    let result = run_step(
        &mut volume,
        &Step::Commit(vec![Op::Secure { key: 1, len: 8 }]),
        &mut model,
    );
    assert_eq!(
        result,
        Err(SlateError::Geometry(GeometryError::AddressOverflow))
    );
    assert_eq!(device.log().len(), before);
    assert!(!volume.is_poisoned());
}

#[test]
fn a_transaction_that_would_not_mount_is_refused_before_writing() {
    let (device, _) = worked(&DISK_512);
    let mut volume = mount(&device).unwrap();
    let before = device.log().len();
    let result = volume.commit(|tx| {
        let parts = tx.parts();
        parts.security.remove(
            parts.store,
            parts.space,
            parts.generation,
            &VOLUME_RECORD_KEY,
        )?;
        Ok(())
    });
    assert_eq!(
        result,
        Err(SlateError::InvalidEncoding(Corruption::MissingVolumeRecord))
    );
    assert_eq!(device.log().len(), before);
    assert!(!volume.is_poisoned());
    // A directory handle of the wrong tree is refused too.
    let result = volume.commit(|tx| {
        let security = tx.security();
        *tx.parts().directory = security;
        Ok(())
    });
    assert_eq!(
        result,
        Err(SlateError::InvalidEncoding(Corruption::WrongTree))
    );
    assert_eq!(volume.generation(), 4);
}

// ---------------------------------------------------------------------------------------
// Poisoning.
// ---------------------------------------------------------------------------------------

#[test]
fn an_io_error_after_writes_start_poisons_until_reopen_finds_the_outcome() {
    let disk = DISK_512;
    // A failed first page write and a failed first flush leave generation 4. The last
    // selector write failing but landing leaves 5 (the reopen's flush makes it durable).
    // The last selector write failing without landing leaves 5 in one copy and 3 in the
    // other: an interrupted publication, which the reopen (a read-write mount) completes.
    for (fault, landed_generation) in [
        ("page", 4),
        ("flush", 4),
        ("selector", 5),
        ("selector lost", 5),
    ] {
        let (device, model) = worked(&disk);
        let mut volume = mount(&device).unwrap();
        let writes_so_far = device.write_count();
        let flushes_so_far = device.flush_count();
        let step = Step::Commit(vec![Op::Secure { key: 77, len: 30 }]);
        // Count this commit's writes on a copy first.
        let probe = FaultDevice::from_image(disk.geometry(), &device.durable_image());
        let mut probe_volume = mount(&probe).unwrap();
        run_step(&mut probe_volume, &step, &mut model.clone()).unwrap();
        let commit_writes = probe.write_count();
        device.configure(|config| match fault {
            "page" => config.failed_writes.push(FailedWrite {
                write: writes_so_far,
                landed: false,
                error: device_error(),
            }),
            "flush" => config.failed_flushes.push(FailedFlush {
                flush: flushes_so_far,
                error: device_error(),
            }),
            _ => config.failed_writes.push(FailedWrite {
                write: writes_so_far + commit_writes - 1,
                landed: fault == "selector",
                error: device_error(),
            }),
        });
        let mut next = model.clone();
        let error = run_step(&mut volume, &step, &mut next).unwrap_err();
        assert!(matches!(error, SlateError::Io(_)), "{fault}: {error:?}");
        assert!(volume.is_poisoned());
        assert_eq!(volume.commit(|_| Ok(())), Err(SlateError::Poisoned));
        assert_eq!(volume.reclaim().map(|_| ()), Err(SlateError::Poisoned));
        assert!(matches!(volume.reader(), Err(SlateError::Poisoned)));
        let mut reopened = volume.reopen().unwrap();
        assert!(!reopened.is_poisoned());
        assert_eq!(reopened.generation(), landed_generation, "{fault}");
        assert_eq!(
            reopened.mount_report().interrupted_publication(),
            fault == "selector lost",
            "{fault}"
        );
        assert!(reopened.selector_report().is_fully_redundant(), "{fault}");
        let read = read_model(&mut reopened).unwrap();
        if landed_generation == 4 {
            assert_eq!(read, model);
        } else {
            assert_ne!(read, model);
        }
        check_scrub(&mut reopened).unwrap();
        // The reopened writer goes on.
        run_step(
            &mut reopened,
            &Step::Commit(vec![Op::Secure { key: 78, len: 30 }]),
            &mut read.clone(),
        )
        .unwrap();
    }
}

#[test]
fn a_failed_planner_self_check_poisons_without_writing() {
    let (device, model) = worked(&DISK_512);
    let mut volume = Volume::mount_with_faults(
        device.clone(),
        MountOptions::default(),
        VolumeFaults {
            planner: Some(PlannerFault::DropFreeRange),
            ..VolumeFaults::default()
        },
    )
    .unwrap();
    let before = device.log().len();
    let result = run_step(
        &mut volume,
        &Step::Commit(vec![Op::Secure { key: 5, len: 5 }]),
        &mut model.clone(),
    );
    assert_eq!(result, Err(SlateError::InternalInvariant));
    assert!(volume.is_poisoned());
    assert_eq!(device.log().len(), before, "a failed plan wrote");
    assert_eq!(volume.commit(|_| Ok(())), Err(SlateError::Poisoned));
    // The durable state is untouched.
    let mut again = mount(&device).unwrap();
    assert_eq!(again.generation(), 4);
    assert_eq!(read_model(&mut again).unwrap(), model);
}

// ---------------------------------------------------------------------------------------
// Mount.
// ---------------------------------------------------------------------------------------

/// Rewrites copy `copy` of selector slot `slot` with `patch` at `offset` and a resealed
/// CRC-32C.
fn malform(
    device: &mut FaultDevice,
    disk: &Disk,
    slot: u64,
    copy: u64,
    offset: usize,
    patch: &[u8],
) {
    let lba = copy_lba(disk, slot, copy);
    let mut sector = read_sector(device, lba, disk);
    sector[offset..offset + patch.len()].copy_from_slice(patch);
    reseal(&mut sector);
    write_sector(device, lba, &sector);
}

#[test]
fn a_damaged_older_selector_is_reported_and_loses_nothing() {
    // Generation 4 (slot 0) intact, one copy of generation 3 (slot 1) torn: the newest
    // mounts, and the report says which copy is degraded.
    let disk = DISK_512;
    let (mut device, model) = worked(&disk);
    let lba = copy_lba(&disk, 1, 0);
    let mut older = read_sector(&mut device, lba, &disk);
    older[300] ^= 4;
    write_sector(&mut device, lba, &older);
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.mount_report().generation, 4);
    let report = *volume.mount_report();
    assert!(!report.is_fully_redundant());
    assert_eq!(report.degraded_copies().collect::<Vec<_>>(), [(1, 0)]);
    assert_eq!(read_model(&mut volume).unwrap(), model);
}

#[test]
fn a_malformed_older_selector_does_not_stop_the_newest() {
    // A nonzero reserved byte, CRC resealed, in copy 0 of slot 1 (generation 3) under a
    // valid generation 4 in slot 0: ignored, and reported.
    let disk = DISK_512;
    let (mut device, model) = worked(&disk);
    malform(&mut device, &disk, 1, 0, 52, &[7]);
    let mut volume = mount(&device).unwrap();
    assert_eq!(volume.mount_report().generation, 4);
    assert_eq!(
        volume.mount_report().copies[1][0],
        CopyFinding::Ignored { generation: 3 }
    );
    assert_eq!(read_model(&mut volume).unwrap(), model);
}

#[test]
fn an_intact_but_malformed_newest_selector_refuses_the_mount() {
    let disk = DISK_512;
    let (base, _) = worked(&disk);
    // Generation 4 is newest, in slot 0. Each case breaks one rule in one copy and reseals
    // the CRC, as no torn write could; the mount must refuse with that rule's error, not
    // fall back to generation 3 or to the mirror.
    let parent = {
        let mut device = FaultDevice::from_image(disk.geometry(), &base.durable_image());
        let sector = read_sector(&mut device, 0, &disk);
        u64::from_le_bytes(sector[176..184].try_into().unwrap())
    };
    let cases: Vec<(usize, Vec<u8>, SlateError)> = vec![
        (
            8,
            2u16.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::UnsupportedVersion(2)),
        ),
        (
            10,
            200u16.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::BadHeaderLength(200)),
        ),
        (48, vec![1], SlateError::Corrupt(Corruption::SlotMismatch)),
        (49, vec![2], SlateError::Corrupt(Corruption::CopyMismatch)),
        (
            12,
            4096u32.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::SectorSizeMismatch),
        ),
        (
            52,
            vec![7],
            SlateError::Corrupt(Corruption::NonzeroReserved),
        ),
        (
            128,
            (disk.pages + 1).to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::PageRefOutsideVolume),
        ),
        (
            128 + 20,
            1u32.to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::NonzeroReserved),
        ),
        (
            176,
            (parent + 1).to_le_bytes().to_vec(),
            SlateError::Corrupt(Corruption::ParentGeneration),
        ),
    ];
    for (offset, patch, expected) in cases {
        for copy in 0..2 {
            let mut device = FaultDevice::from_image(disk.geometry(), &base.durable_image());
            malform(&mut device, &disk, 0, copy, offset, &patch);
            assert_eq!(
                mount(&device).map(|_| ()),
                Err(expected),
                "offset {offset}, copy {copy}"
            );
        }
        // The same damage on a copy of the older selector (generation 3, slot 1) does not
        // stop the newest from mounting, except an unknown format version, which refuses
        // outright.
        let mut device = FaultDevice::from_image(disk.geometry(), &base.durable_image());
        malform(&mut device, &disk, 1, 0, offset, &patch);
        match expected {
            SlateError::Corrupt(Corruption::UnsupportedVersion(_)) => {
                assert_eq!(mount(&device).map(|_| ()), Err(expected));
            }
            _ => assert_eq!(
                mount(&device).unwrap().mount_report().generation,
                4,
                "offset {offset}"
            ),
        }
    }
}

#[test]
fn a_failed_mount_or_reopen_hands_the_device_back() {
    let disk = DISK_512;
    // A blank device: nothing to mount. The device comes back and can be formatted.
    let blank = disk.device(FaultConfig::default());
    let failure = Volume::mount(blank, MountOptions::default()).unwrap_err();
    assert_eq!(
        failure.error,
        SlateError::Corrupt(Corruption::NoValidSelector)
    );
    let mut device = failure.device;
    format_device(&mut device, &disk).unwrap();
    let volume = Volume::mount(device, MountOptions::default()).unwrap();
    assert_eq!(volume.generation(), 1);
    // A reopen that finds both copies of a slot destroyed meanwhile hands the device back
    // too.
    let mut raw = volume.device().clone();
    write_sector(&mut raw, copy_lba(&disk, 0, 0), &vec![0xEE; 512]);
    write_sector(&mut raw, copy_lba(&disk, 0, 1), &vec![0xEE; 512]);
    let failure = volume.reopen().unwrap_err();
    assert_eq!(failure.error, SlateError::LatestStateNotEstablished);
    assert_eq!(failure.device.write_count(), raw.write_count());
}

#[test]
fn a_read_write_mount_flushes_before_it_reads_the_selectors() {
    let disk = DISK_512;
    let (device, model) = worked(&disk);
    let mut volume = mount(&device).unwrap();
    // The commit's third flush fails: generation 5's second selector copy sits in the
    // device's cache, not durable, and the writer is poisoned.
    let second_flush = device.flush_count() + 2;
    device.configure(|config| {
        config.failed_flushes.push(FailedFlush {
            flush: second_flush,
            error: device_error(),
        })
    });
    let step = Step::Commit(vec![Op::Secure { key: 50, len: 10 }]);
    assert!(matches!(
        run_step(&mut volume, &step, &mut model.clone()),
        Err(SlateError::Io(_))
    ));
    assert!(volume.is_poisoned());
    let taken = volume.into_device();
    assert!(!taken.pending().is_empty());
    // A read-only mount neither flushes nor makes anything durable: it may see the cached
    // generation, which a crash could still lose.
    let flushes = taken.flush_count();
    let read_only = Volume::mount(taken.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(taken.flush_count(), flushes);
    assert_eq!(read_only.generation(), 5);
    assert!(!taken.pending().is_empty());
    drop(read_only);
    // A plain read-write mount flushes first, so the generation it reports is durable.
    let volume = mount(&taken).unwrap();
    assert_eq!(volume.generation(), 5);
    assert!(taken.pending().is_empty());
    let durable = FaultDevice::from_image(disk.geometry(), &taken.durable_image());
    let durable = mount(&durable).unwrap();
    assert_eq!(durable.generation(), 5);
    assert!(durable.mount_report().is_fully_redundant());
}

#[test]
fn a_commit_refuses_roots_it_did_not_write_or_has_retired() {
    let (device, model) = worked(&DISK_512);
    let mut volume = mount(&device).unwrap();
    let before = device.log().len();
    // Edit the security tree, then put the old root handle back: the old root is retired
    // by the edit, so publishing it would free pages the selector still names.
    let old = volume.security().unwrap();
    let result = volume.commit(|tx| {
        let parts = tx.parts();
        parts
            .security
            .insert(parts.store, parts.space, parts.generation, &[0x07, 1], &[1])?;
        *tx.parts().security = old;
        Ok(())
    });
    assert_eq!(
        result,
        Err(SlateError::InvalidRetirement {
            page: old.root().page
        })
    );
    // A changed root the transaction never wrote.
    let result = volume.commit(|tx| {
        let parts = tx.parts();
        parts
            .security
            .insert(parts.store, parts.space, parts.generation, &[0x07, 2], &[2])?;
        let generation = parts.generation;
        *tx.parts().directory = BTree::open(
            slatefs_testkit::directory_identity(),
            PageRef {
                page: 200,
                generation,
                checksum: 1,
            },
        )?;
        Ok(())
    });
    assert_eq!(result, Err(SlateError::InvalidAllocation { page: 200 }));
    assert_eq!(device.log().len(), before, "a refused commit wrote");
    assert!(!volume.is_poisoned());
    assert_eq!(read_model(&mut volume).unwrap(), model);
}

#[test]
fn mount_refuses_a_newest_selector_with_a_bad_root_instead_of_falling_back() {
    let disk = DISK_512;
    let (device, _) = worked(&disk);
    let volume = mount(&device).unwrap();
    let roots = volume.roots();
    let directory = volume.directory().unwrap();
    let mut pages = volume_pages(&device, &disk);
    let data_root = {
        let value = directory
            .get(&mut pages, &[0x01, 0, 0, 0, 0, 0, 0, 0, 1])
            .unwrap()
            .unwrap();
        PageRef::decode(&value[1..25]).unwrap().page
    };
    let list_head = roots.deferred.page;
    for page in [
        roots.directory.page,
        roots.security.page,
        roots.free.page,
        list_head,
        data_root,
    ] {
        let mut damaged = FaultDevice::from_image(disk.geometry(), &device.durable_image());
        let mut bytes = read_page(&mut damaged, &disk, page);
        bytes[200] ^= 0x10;
        damaged.write_blocks(page * 8, 8, &bytes).unwrap();
        let error = mount(&damaged).map(|_| ()).unwrap_err();
        assert!(
            matches!(error, SlateError::Corrupt(_)),
            "page {page}: {error:?}"
        );
    }
    // A root born after the generation that names it (in both copies).
    let mut damaged = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let sector = read_sector(&mut damaged, 0, &disk);
    let mut selector = Selector::decode_header(&sector, 0).unwrap();
    selector.security_root.generation = 5;
    write_both_copies(&mut damaged, &disk, 0, &selector.encode().unwrap());
    assert_eq!(
        mount(&damaged).map(|_| ()),
        Err(SlateError::Corrupt(Corruption::ChildGeneration))
    );
}

#[test]
fn mount_refuses_unknown_incompatible_features_only_on_the_newest_selector() {
    let disk = DISK_512;
    let (mut device, _) = worked(&disk);
    let unknown = 1u64 << 9;
    let flag = |sector: &mut Vec<u8>| {
        let word = u64::from_le_bytes(sector[72..80].try_into().unwrap()) | unknown;
        sector[72..80].copy_from_slice(&word.to_le_bytes());
        reseal(sector);
    };
    // On one copy of the older selector (generation 3, slot 1): ignored, its mirror keeps
    // the slot established. On both, the slot has no copy this reader can use, and the
    // mount fails closed rather than trust a slot it cannot read.
    let lba = copy_lba(&disk, 1, 0);
    let mut older = read_sector(&mut device, lba, &disk);
    flag(&mut older);
    write_sector(&mut device, lba, &older);
    // Read-only: a read-write mount would restore redundancy and rewrite that copy.
    let viewed = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(viewed.generation(), 4);
    drop(viewed);
    let mut both = FaultDevice::from_image(disk.geometry(), &device.durable_image());
    let lba = copy_lba(&disk, 1, 1);
    let mut older = read_sector(&mut both, lba, &disk);
    flag(&mut older);
    write_sector(&mut both, lba, &older);
    assert_eq!(
        mount(&both).map(|_| ()),
        Err(SlateError::LatestStateNotEstablished)
    );
    // On one copy of the newest: refused, never the mirror or the older.
    let mut newest = read_sector(&mut device, 0, &disk);
    flag(&mut newest);
    write_sector(&mut device, 0, &newest);
    assert_eq!(
        mount(&device).map(|_| ()),
        Err(SlateError::UnknownIncompatibleFeatures {
            generation: 4,
            unknown
        })
    );
    // A known incompatible feature (encrypted extents, which this engine mounts since #546),
    // on both copies of the newest: the mount takes it as the volume's feature words. No
    // known incompatible feature is unmountable any more, so there is no refusal to show.
    let (mut device, _) = worked(&disk);
    let mut newest = read_sector(&mut device, 0, &disk);
    let word = u64::from_le_bytes(newest[72..80].try_into().unwrap()) | INCOMPAT_ENCRYPTED_EXTENTS;
    newest[72..80].copy_from_slice(&word.to_le_bytes());
    write_both_copies(&mut device, &disk, 0, &newest);
    assert_eq!(
        mount(&device).map(|volume| volume.selector().features.encrypted_extents()),
        Ok(true)
    );
}

#[test]
fn mount_refuses_two_selectors_of_different_volumes() {
    let disk = DISK_512;
    let (mut device, _) = worked(&disk);
    let lba = copy_lba(&disk, 1, 0);
    let sector = read_sector(&mut device, lba, &disk);
    let mut older = Selector::decode_copy(&sector, 1, 0).unwrap();
    older.volume_uuid[0] ^= 1;
    write_sector(&mut device, lba, &older.encode_copy(0).unwrap());
    assert_eq!(
        mount(&device).map(|_| ()),
        Err(SlateError::Corrupt(Corruption::VolumeMismatch))
    );
}

/// Fails every read of one LBA; everything else passes through.
struct FailingReads {
    inner: FaultDevice,
    lba: u64,
}

impl BlockDevice for FailingReads {
    fn geometry(&self) -> BlockGeometry {
        self.inner.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        if (lba..lba + u64::from(blocks)).contains(&self.lba) {
            return Err(device_error());
        }
        self.inner.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(lba, blocks, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

#[test]
fn a_read_error_fails_the_mount_closed() {
    let disk = DISK_512;
    let (device, _) = worked(&disk);
    let roots = mount(&device).unwrap().roots();
    // Every selector copy, then each of the newest's roots: the other copies are intact,
    // but the mount must not decide without one it could not read.
    for lba in [
        0,
        8,
        16,
        24,
        roots.security.page * 8,
        roots.free.page * 8,
        roots.directory.page * 8,
    ] {
        let failing = FailingReads {
            inner: device.clone(),
            lba,
        };
        assert_eq!(
            Volume::mount(failing, MountOptions::default())
                .map(|_| ())
                .map_err(|failure| failure.error),
            Err(SlateError::Io(device_error())),
            "lba {lba}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Read-only mounts.
// ---------------------------------------------------------------------------------------

#[test]
fn read_only_mounts_never_write() {
    let disk = DISK_512;
    let (mut base, model) = worked(&disk);
    // An unknown read-only-compatible feature on the newest selector (both copies).
    let mut sector = read_sector(&mut base, 0, &disk);
    let word = u64::from_le_bytes(sector[64..72].try_into().unwrap()) | (1 << 3);
    sector[64..72].copy_from_slice(&word.to_le_bytes());
    let mut flagged = FaultDevice::from_image(disk.geometry(), &base.durable_image());
    write_both_copies(&mut flagged, &disk, 0, &sector);
    let flagged = FaultDevice::from_image(disk.geometry(), &flagged.durable_image());

    let plain = FaultDevice::from_image(disk.geometry(), &base.durable_image());
    let read_only_device = FaultDevice::from_image(
        BlockGeometry::new(
            disk.geometry().device_id(),
            disk.sector,
            disk.geometry().block_count(),
            disk.geometry().max_transfer_blocks(),
            true,
        )
        .unwrap(),
        &base.durable_image(),
    );
    for (device, options) in [
        (flagged, MountOptions::default()),
        (plain, MountOptions { read_only: true }),
        (read_only_device, MountOptions::default()),
    ] {
        let mut volume = Volume::mount(device.clone(), options).unwrap();
        assert_eq!(volume.mode(), MountMode::ReadOnly);
        assert_eq!(read_model(&mut volume).unwrap(), model);
        check_scrub(&mut volume).unwrap();
        let mut attempt = model.clone();
        assert_eq!(
            run_step(
                &mut volume,
                &Step::Commit(vec![Op::Secure { key: 1, len: 1 }]),
                &mut attempt
            ),
            Err(SlateError::Unsupported)
        );
        assert_eq!(volume.commit(|_| Ok(())), Err(SlateError::Unsupported));
        assert_eq!(volume.reclaim().map(|_| ()), Err(SlateError::Unsupported));
        let mut reader = volume.reader().unwrap();
        use clean_slate_store::slatefs::PageStore;
        assert_eq!(
            reader.write_page(10, &vec![0; PAGE_SIZE]),
            Err(SlateError::Unsupported)
        );
        let mut volume = volume.reopen().unwrap();
        assert_eq!(volume.mode(), MountMode::ReadOnly);
        assert!(!volume.is_poisoned());
        assert_eq!(read_model(&mut volume).unwrap(), model);
        // No write and no flush reached the device at all.
        assert!(writes(&device).is_empty(), "a read-only mount wrote");
        assert_eq!(device.flush_count(), 0, "a read-only mount flushed");
    }
    // A read-write mount writes nothing until it commits; it only flushes, once.
    let plain = FaultDevice::from_image(disk.geometry(), &base.durable_image());
    let volume = mount(&plain).unwrap();
    assert_eq!(volume.mode(), MountMode::ReadWrite);
    assert!(writes(&plain).is_empty());
    assert_eq!(plain.flush_count(), 1);
}

// ---------------------------------------------------------------------------------------
// The volume record and the security root.
// ---------------------------------------------------------------------------------------

#[test]
fn the_volume_record_round_trips_and_refuses_other_layouts() {
    let record = VolumeRecord {
        object_epoch_high_water: 1,
        extent_id_high_water: 2,
        grant_id_high_water: 3,
        boot_epoch: 4,
        change_feed_oldest_generation: 5,
        change_feed_oldest_ordinal: 6,
        key_epoch: 7,
        unicode_version: 8,
    };
    let bytes = record.encode();
    assert_eq!(bytes.len(), 53);
    assert_eq!(bytes[0], 1);
    assert_eq!(VolumeRecord::decode(&bytes), Ok(record));
    assert!(VolumeRecord::decode(&bytes[..52]).is_err());
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(VolumeRecord::decode(&longer).is_err());
    let mut version = bytes;
    version[0] = 2;
    assert_eq!(
        VolumeRecord::decode(&version),
        Err(SlateError::Corrupt(Corruption::BadRecord))
    );
    // Field order (section 4): object epoch, extent ID, grant ID, boot epoch, change-feed
    // generation and ordinal, key epoch, Unicode version.
    assert_eq!(u64::from_le_bytes(bytes[17..25].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(bytes[49..53].try_into().unwrap()), 8);
}

#[test]
fn every_commit_publishes_the_security_root_with_the_data_root() {
    // Section 6: no separate security publication. A commit that changes only the
    // security tree and one that changes only a dataset both carry all four roots.
    let (device, mut model) = worked(&DISK_512);
    let mut volume = mount(&device).unwrap();
    let before = *volume.selector();
    run_step(
        &mut volume,
        &Step::Commit(vec![Op::Secure { key: 40, len: 4 }]),
        &mut model,
    )
    .unwrap();
    let after = *volume.selector();
    assert_ne!(after.security_root, before.security_root);
    assert_eq!(after.dataset_directory_root, before.dataset_directory_root);
    assert_ne!(after.free_root, before.free_root);
    let directory = BTree::open(
        slatefs_testkit::directory_identity(),
        after.dataset_directory_root,
    )
    .unwrap();
    assert!(directory
        .verify(&mut volume_pages(&device, &DISK_512))
        .is_ok());
    assert_eq!(volume.volume_record(), model.record);
}
