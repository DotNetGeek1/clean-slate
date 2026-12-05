use super::*;
use clean_slate_native_abi::directory::entry_object_id;
use clean_slate_native_abi::status::STATUS_ENOSPC;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Object;
use clean_slate_service_fixtures::storage_probe::STORAGE_PROBE_DIRECTORY_ID;

const HANDLE: u64 = 0x71;
const DIRECTORY: Directory = Directory::new(HANDLE, STORAGE_PROBE_DIRECTORY_ID);

fn kernel() -> FakeKernel {
    let mut sys = FakeKernel::new();
    sys.grant_directory(HANDLE, STORAGE_PROBE_DIRECTORY_ID);
    sys
}

/// One boot: the storage service starts from what was committed, then the probe runs.
fn boot(sys: &mut FakeKernel) -> (Result<ProbeStage, ProbeFailure>, Vec<ProbeStep>) {
    sys.restart_storage();
    let mut steps = Vec::new();
    let result = run(sys, DIRECTORY, |_, step| steps.push(step));
    (result, steps)
}

fn entry_bytes(sys: &FakeKernel) -> Option<&[u8]> {
    sys.object_committed(entry_object_id(STORAGE_PROBE_DIRECTORY_ID, 0))
}

#[test]
fn three_boots_write_truncate_and_remove_the_file() {
    let mut sys = kernel();

    let (result, steps) = boot(&mut sys);
    assert_eq!(result, Ok(ProbeStage::Wrote));
    assert!(steps.contains(&ProbeStep::WriteBuffer));
    let bytes = entry_bytes(&sys).unwrap();
    assert_eq!(bytes.len(), FILE_BYTES);
    assert!(bytes
        .iter()
        .enumerate()
        .all(|(offset, byte)| *byte == probe_byte(offset as u64)));
    assert_eq!(sys.live_buffers(), 0, "the buffer is released");

    let (result, steps) = boot(&mut sys);
    assert_eq!(result, Ok(ProbeStage::Truncated));
    assert!(steps.contains(&ProbeStep::ReadBuffer));
    assert_eq!(entry_bytes(&sys).unwrap().len(), TRUNCATED_BYTES);

    assert_eq!(boot(&mut sys).0, Ok(ProbeStage::Removed));
    assert_eq!(entry_bytes(&sys).unwrap().len(), 0);
    assert_eq!(
        DIRECTORY.open(&mut sys, STORAGE_PROBE_FILE_NAME),
        Err(Error::Failed(STATUS_ENOENT))
    );

    // The cycle starts over on the next boot.
    assert_eq!(boot(&mut sys).0, Ok(ProbeStage::Wrote));
}

#[test]
fn a_write_the_store_has_no_room_for_fails_and_the_next_boot_fills_the_empty_entry() {
    let mut sys = kernel();
    sys.set_object_budget(FILE_BYTES / 2);
    let (result, _) = boot(&mut sys);
    let failure = result.unwrap_err();
    assert_eq!(failure.step, ProbeStep::WriteBuffer);
    assert_eq!(failure.detail, STATUS_ENOSPC);
    // The name was committed when it was created; none of the bytes were.
    assert_eq!(
        DIRECTORY
            .open(&mut sys, STORAGE_PROBE_FILE_NAME)
            .unwrap()
            .len,
        0
    );
    assert_eq!(sys.live_buffers(), 0);

    sys.set_object_budget(4 * FILE_BYTES);
    assert_eq!(boot(&mut sys).0, Ok(ProbeStage::Wrote));
}

#[test]
fn a_changed_byte_fails_the_read_back_at_its_offset() {
    let mut sys = kernel();
    assert_eq!(boot(&mut sys).0, Ok(ProbeStage::Wrote));
    let entry = Object::new(HANDLE, entry_object_id(STORAGE_PROBE_DIRECTORY_ID, 0));
    let wrong = !probe_byte(300_000);
    entry.write_at(&mut sys, 300_000, &[wrong]).unwrap();
    entry.commit(&mut sys).unwrap();
    let failure = boot(&mut sys).0.unwrap_err();
    assert_eq!(
        failure,
        ProbeFailure {
            step: ProbeStep::CheckBytes,
            detail: 300_000
        }
    );
    // Nothing was truncated.
    assert_eq!(entry_bytes(&sys).unwrap().len(), FILE_BYTES);
}

#[test]
fn an_entry_of_another_length_is_refused() {
    let mut sys = kernel();
    let entry = DIRECTORY.create(&mut sys, STORAGE_PROBE_FILE_NAME).unwrap();
    entry.object.write_at(&mut sys, 0, &[1, 2, 3]).unwrap();
    DIRECTORY.set_len(&mut sys, entry.slot, 3).unwrap();
    assert_eq!(
        boot(&mut sys).0,
        Err(ProbeFailure {
            step: ProbeStep::UnexpectedLength,
            detail: 3
        })
    );
}

const FOLDER: Folder = Folder::new(
    0x72,
    clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID,
);

/// #509: the folder check passes on a blank disk and on every boot after, reading back the
/// note the first boot wrote, through a handle that reaches nothing outside `a`.
#[test]
fn the_folder_check_passes_on_every_boot_and_keeps_its_note() {
    let mut sys = kernel();
    sys.grant_directory(FOLDER.handle(), FOLDER.id());
    for _ in 0..3 {
        sys.restart_storage();
        let mut steps = Vec::new();
        assert_eq!(
            check_folders(&mut sys, FOLDER, |_, step| steps.push(step)),
            Ok(())
        );
        assert_eq!(
            steps,
            [
                ProbeStep::FolderSetup,
                ProbeStep::FolderOpen,
                ProbeStep::FolderIsolation
            ]
        );
    }
    let a = FOLDER.lookup(&mut sys, b"a").unwrap();
    let names: Vec<_> = sys
        .folder_children(a.id)
        .iter()
        .map(|record| record.name().to_vec())
        .collect();
    assert_eq!(names, [b"note".to_vec()]);
}

/// The fake with the probe's two capabilities, as the kernel grants them.
fn v2_kernel() -> FakeKernel {
    let mut sys = kernel();
    sys.grant_directory(FOLDER.handle(), FOLDER.id());
    sys
}

fn check_v2_steps(sys: &mut FakeKernel) -> (Result<(), ProbeFailure>, Vec<ProbeStep>) {
    let mut steps = Vec::new();
    let result = check_v2(sys, FOLDER, DIRECTORY, |_, step| steps.push(step));
    (result, steps)
}

/// #656: today's storage service answers the lookup `Unsupported` for its sequence with no
/// output, and the kernel refuses the table directory's request, so the check passes; the
/// only request the service saw is the lookup, and the buffer is released.
#[test]
fn the_v2_check_passes_against_todays_service() {
    let mut sys = v2_kernel();
    let (result, steps) = check_v2_steps(&mut sys);
    assert_eq!(result, Ok(()));
    assert_eq!(
        steps,
        [
            ProbeStep::V2Lookup,
            ProbeStep::V2Unsupported,
            ProbeStep::V2TableDirectory,
            ProbeStep::V2Refused
        ]
    );
    let [(header, input)] = sys.v2_requests() else {
        panic!("one v2 request: {:?}", sys.v2_requests());
    };
    assert_eq!(header.op, clean_slate_native_abi::storage_v2::V2Op::Lookup);
    assert_eq!(header.object_id, FOLDER.id());
    assert_eq!(header.sequence, 1);
    assert_eq!(header.buffer_offset, 0);
    assert_eq!(input, b"a");
    assert_eq!(sys.live_buffers(), 0, "the buffer is released");
}

/// The probe runs the v2 check every boot, between the folder check and its stage.
#[test]
fn the_v2_check_runs_beside_the_folder_check_and_the_stages() {
    let mut sys = v2_kernel();
    for stage in [
        ProbeStage::Wrote,
        ProbeStage::Truncated,
        ProbeStage::Removed,
    ] {
        sys.restart_storage();
        check_folders(&mut sys, FOLDER, |_, _| {}).unwrap();
        check_v2_steps(&mut sys).0.unwrap();
        assert_eq!(run(&mut sys, DIRECTORY, |_, _| {}), Ok(stage));
    }
}

/// A service that answers anything but `Unsupported` fails the lookup with the status it
/// answered, and the refusal is never tried.
#[test]
fn another_answer_fails_the_v2_lookup_with_its_status() {
    use clean_slate_native_abi::storage_v2::{V2Completion, V2Status};
    let mut sys = v2_kernel();
    sys.v2_answer(|header, _| {
        V2Completion {
            status: V2Status::NotFound,
            sequence: header.sequence,
            generation: 0,
            returned: 0,
        }
        .encode()
        .to_vec()
    });
    let (result, steps) = check_v2_steps(&mut sys);
    assert_eq!(
        result,
        Err(ProbeFailure {
            step: ProbeStep::V2Lookup,
            detail: u64::from(V2Status::NotFound.as_u16())
        })
    );
    assert_eq!(steps, [ProbeStep::V2Lookup]);
    assert_eq!(sys.live_buffers(), 0);
}

/// An `Unsupported` answer that returns bytes fails the lookup with their count.
#[test]
fn output_fails_the_v2_lookup() {
    use clean_slate_native_abi::storage_v2::{V2Completion, V2Status};
    let mut sys = v2_kernel();
    sys.v2_answer(|header, _| {
        let mut reply = V2Completion {
            status: V2Status::Unsupported,
            sequence: header.sequence,
            generation: 0,
            returned: 3,
        }
        .encode()
        .to_vec();
        reply.extend_from_slice(b"abc");
        reply
    });
    assert_eq!(
        check_v2_steps(&mut sys).0,
        Err(ProbeFailure {
            step: ProbeStep::V2Lookup,
            detail: V2_OUTPUT_DETAIL + 3
        })
    );
}

/// A completion for another sequence never reaches the probe: the kernel fails the request
/// `EIO`, and so does the lookup.
#[test]
fn a_completion_for_another_request_fails_the_v2_lookup() {
    let mut sys = v2_kernel();
    sys.v2_answer(|header, input| {
        let mut reply = clean_slate_runtime::fake::v2_unsupported(header, input);
        reply[8..16].copy_from_slice(&(header.sequence + 1).to_le_bytes());
        reply
    });
    assert_eq!(
        check_v2_steps(&mut sys).0,
        Err(ProbeFailure {
            step: ProbeStep::V2Lookup,
            detail: clean_slate_native_abi::status::STATUS_EIO
        })
    );
}

/// A v2 request the kernel took through the "table directory" fails the negative with
/// detail 0 (here the probe is handed its folder directory in its place).
#[test]
fn a_v2_request_the_boundary_does_not_refuse_fails_the_negative() {
    let mut sys = v2_kernel();
    let mut steps = Vec::new();
    let in_its_place = Directory::new(FOLDER.handle(), FOLDER.id());
    let result = check_v2(&mut sys, FOLDER, in_its_place, |_, step| steps.push(step));
    assert_eq!(
        result,
        Err(ProbeFailure {
            step: ProbeStep::V2TableDirectory,
            detail: 0
        })
    );
    assert_eq!(steps.last(), Some(&ProbeStep::V2TableDirectory));
    assert_eq!(sys.live_buffers(), 0);
}

/// A note with other bytes fails the check, with the length read as its detail.
#[test]
fn a_changed_note_fails_the_folder_check() {
    let mut sys = kernel();
    sys.grant_directory(FOLDER.handle(), FOLDER.id());
    check_folders(&mut sys, FOLDER, |_, _| {}).unwrap();
    let a = FOLDER.lookup(&mut sys, b"a").unwrap();
    let in_a = FOLDER.folder(&a).unwrap();
    let note = in_a.lookup(&mut sys, b"note").unwrap();
    in_a.file(&note).truncate(&mut sys, 4).unwrap();
    let failure = check_folders(&mut sys, FOLDER, |_, _| {}).unwrap_err();
    assert_eq!(
        failure,
        ProbeFailure {
            step: ProbeStep::FolderIsolation,
            detail: 4
        }
    );
}
