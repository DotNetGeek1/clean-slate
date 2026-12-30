//! The host-made disk the storage service's memory gate starts from (#550, #719):
//! `slatefs_probe_disk::load_probe_disk` on the lane's 64 MiB. Every figure is read back from the
//! disk or from the service serving it, not taken from what the builder says it made.

mod slatefs_testkit;

use clean_slate_block::fault_device::{FaultConfig, FaultDevice};
use clean_slate_native_abi::directory::{HOME_DIRECTORY_ID, STORAGE_PROBE_FOLDER_ID};
use clean_slate_native_abi::storage_v2::{
    V2Completion, V2Header, V2Op, V2Record, V2Status, V2_COMPLETION_BYTES, V2_MAX_SLICE_BYTES,
};
use clean_slate_store::slatefs::{
    check_volume_namespace, inspect_outcome_records, EpochCount, MountOptions, Volume,
    MAX_GROUP_OPERATIONS, MAX_SESSIONS, PAGE_SIZE,
};
use clean_slate_store::slatefs_probe_disk::{
    format_probe_disk, load_name, load_probe_disk, ProbeDisk, ProbeDiskError, ProbeLoad,
    GROUP_FILES_MIN, OTHER_FILE_BYTES, OTHER_FILE_NAME,
};
use clean_slate_store::slatefs_service::{
    AliasScopes, Attested, Notice, SlateService, V2Request, SERVICE_CACHE_BYTES,
};
use slatefs_testkit::{check_scrub, Disk, UUID};

/// 64 MiB, as the lane's disks.
const DISK: Disk = Disk::new(512, 512, 16_384);
const PROBE: u64 = STORAGE_PROBE_FOLDER_ID;

type Service = SlateService<FaultDevice, AliasScopes>;

fn probe_disk(disk: Disk) -> (FaultDevice, ProbeDisk) {
    let blank = disk.device(FaultConfig::default());
    format_probe_disk(blank, 512, disk.pages, UUID).unwrap()
}

/// `session`'s request through a capability on the fixed ID `capability`.
fn send(
    service: &mut Service,
    capability: u64,
    session: u64,
    mut header: V2Header,
    input: &[u8],
) -> (V2Status, Vec<u8>) {
    if header.op != V2Op::ReadAt {
        header.input_len = input.len() as u64;
    }
    let attested = Attested {
        holder: 40 + session,
        session,
        capability,
        rights: 0,
        capacity: V2_MAX_SLICE_BYTES as u64,
        epoch: 0,
    };
    let mut out = vec![0u8; V2_MAX_SLICE_BYTES];
    let written = service.serve(&V2Request { header, attested }, input, &mut out);
    let status = V2Completion::decode(&out).unwrap().status;
    (status, out[V2_COMPLETION_BYTES..written].to_vec())
}

/// Every name in the folder `capability` names, in order.
fn list(service: &mut Service, capability: u64, session: u64) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    loop {
        let header = V2Header {
            object_id: capability,
            arg: 64,
            ..V2Header::new(V2Op::List)
        };
        let after = names.last().cloned().unwrap_or_default();
        let (status, bytes) = send(service, capability, session, header, &after);
        assert_eq!(status, V2Status::Ok);
        if bytes.is_empty() {
            return names;
        }
        let mut at = 0;
        while at < bytes.len() {
            let (record, len) = V2Record::decode(&bytes[at..]).unwrap();
            names.push(record.name.to_vec());
            at += len;
        }
    }
}

/// `session`'s first request: a file created in the probe's folder.
fn create(service: &mut Service, session: u64) {
    let header = V2Header {
        sequence: 1,
        object_id: PROBE,
        ..V2Header::new(V2Op::CreateFile)
    };
    let name = format!("this-boot-{session:06}");
    assert_eq!(
        send(service, PROBE, session, header, name.as_bytes()).0,
        V2Status::Ok
    );
}

/// The records on the disk, by boot.
fn records(device: &FaultDevice) -> Vec<(u64, u64)> {
    let mut volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    let report = inspect_outcome_records(&mut volume).unwrap();
    assert_eq!(report.first_problem, None);
    assert_eq!((report.unkeyed, report.older_records), (0, 0));
    let count = |count: &EpochCount| (count.epoch, count.records);
    report.listed().iter().map(count).collect()
}

/// Mounts read-only: the scrub, the namespace, the boot epoch. Returns used and free pages.
fn sound(device: &FaultDevice, boot_epoch: u64) -> (u64, u64) {
    let mut volume = Volume::mount(device.clone(), MountOptions { read_only: true }).unwrap();
    assert_eq!(volume.volume_record().boot_epoch, boot_epoch);
    check_scrub(&mut volume).unwrap();
    let namespace = check_volume_namespace(&mut volume).unwrap();
    assert_eq!(namespace.findings, vec![]);
    let space = volume.allocator().counters();
    (space.used, space.free)
}

/// The memory gate's disk, with files in the other dataset too: what it holds, and what the
/// service makes of the earlier boots' 2,048 records. It clears the older 1,024 while it works,
/// so what waits once this boot's sessions have ended is 1,024, not 2,048.
#[test]
fn the_memory_gate_disk_holds_two_boots_of_records_and_the_service_clears_the_older() {
    let load = ProbeLoad {
        other_files: 1_000,
        ..ProbeLoad::MEMORY
    };
    let (device, made) = probe_disk(DISK);
    let (device, loaded) = load_probe_disk(device, &made, &load).unwrap();
    let sessions = MAX_SESSIONS as u64;
    assert_eq!(loaded.records, 2 * MAX_SESSIONS);
    assert_eq!(records(&device), [(1, sessions), (2, sessions)]);
    let (used, free) = sound(&device, 2);

    let mut service = Service::start(device, None, AliasScopes);
    assert!(service.is_serving());
    assert_eq!(service.boot_epoch(), 3);
    // Nothing to report but that it serves: the backlog is at its notice's line, not above it.
    assert_eq!(
        service.take_notices(),
        [Notice::Serving {
            boot_epoch: 3,
            resumed: false
        }]
    );
    assert_eq!(service.coordinator().unwrap().retiring(), MAX_SESSIONS);

    // The folders, through the permissions a program would hold.
    let mut expected: Vec<Vec<u8>> = (0..load.probe_files)
        .map(|index| load_name(index).into_bytes())
        .collect();
    for boot in 1..=2 {
        expected.extend((0..MAX_SESSIONS).map(|n| format!("boot-{boot}-{n:06}").into_bytes()));
    }
    let listed = list(&mut service, PROBE, 1);
    assert_eq!(listed, expected);
    let cache = service.coordinator().unwrap().volume().cache_stats();
    assert_eq!(cache.resident_bytes, SERVICE_CACHE_BYTES, "{cache:?}");
    assert!(cache.evictions > 0);
    let mut expected: Vec<Vec<u8>> = (0..load.other_files)
        .map(|index| load_name(index).into_bytes())
        .collect();
    expected.push(OTHER_FILE_NAME.to_vec());
    assert_eq!(list(&mut service, HOME_DIRECTORY_ID, 2), expected);
    // The files the groups write hold a page; their neighbours, and the other folder's, nothing.
    for member in [0, 1, MAX_GROUP_OPERATIONS - 1] {
        let index = loaded.probe.group_file(member);
        for (index, length) in [(index, PAGE_SIZE), (index + 1, 0)] {
            let (id, epoch) = loaded.probe.file(index);
            let read = V2Header {
                object_id: id,
                epoch,
                input_len: PAGE_SIZE as u64,
                ..V2Header::new(V2Op::ReadAt)
            };
            let (status, bytes) = send(&mut service, PROBE, 1, read, &[]);
            assert_eq!((status, bytes), (V2Status::Ok, vec![0x5A; length]));
        }
    }
    // The other dataset's file is where `format_probe_disk` put it, out of the probe's reach.
    let read = V2Header {
        object_id: made.other_file.id,
        epoch: made.other_file.epoch,
        input_len: 100,
        ..V2Header::new(V2Op::ReadAt)
    };
    let (status, bytes) = send(&mut service, HOME_DIRECTORY_ID, 2, read, &[]);
    assert_eq!((status, &bytes[..]), (V2Status::Ok, OTHER_FILE_BYTES));
    assert_eq!(
        send(&mut service, PROBE, 1, read, &[]),
        (V2Status::NotFound, vec![])
    );

    // The older boot's records go while the service works: one batch of 64 every 16 requests.
    let retiring = |service: &Service| service.coordinator().unwrap().retiring();
    let mut requests = 0;
    while retiring(&service) > 0 {
        create(&mut service, 100 + requests);
        service.after_completion();
        requests += 1;
        assert!(requests <= sessions, "{} still wait", retiring(&service));
    }
    for n in requests..sessions {
        create(&mut service, 100 + n);
        service.after_completion();
    }
    // This boot's sessions end with no idle step between: these alone wait.
    for n in 0..sessions {
        service.session_ended(140 + n, 100 + n);
    }
    assert_eq!(service.ended_sessions(), (MAX_SESSIONS, 0));
    assert_eq!(retiring(&service), MAX_SESSIONS);
    while service.idle() {}
    assert_eq!(retiring(&service), 0);
    assert_eq!(service.take_acknowledgeable().len(), MAX_SESSIONS);
    let device = service.into_device().unwrap();
    // The newer earlier boot's records are kept for this boot.
    assert_eq!(records(&device), [(2, sessions)]);
    let after = sound(&device, 3);
    println!(
        "{load:?}: {used} pages used, {free} free; {requests} requests until the older boot's \
         records were gone; {after:?} pages used and free at the end"
    );
}

/// No load, and a small one: any mix is a sound disk the service serves.
#[test]
fn a_small_load_is_a_sound_disk_and_no_load_changes_nothing() {
    let disk = Disk::new(512, 512, 2048);
    let (device, made) = probe_disk(disk);
    let writes = device.write_count();
    let (device, loaded) = load_probe_disk(device, &made, &ProbeLoad::default()).unwrap();
    assert_eq!((loaded.records, loaded.probe.count), (0, 0));
    assert_eq!(device.write_count(), writes);

    let load = ProbeLoad {
        probe_files: 251,
        other_files: 1,
        ..ProbeLoad::default()
    };
    let (device, loaded) = load_probe_disk(device, &made, &load).unwrap();
    assert_eq!(records(&device), []);
    sound(&device, 0);
    let mut service = Service::start(device, None, AliasScopes);
    let names = list(&mut service, PROBE, 1);
    assert_eq!(names.len(), 251);
    assert_eq!(list(&mut service, HOME_DIRECTORY_ID, 2).len(), 2);
    // The last file is where the first one's ID says.
    let coordinator = service.coordinator_mut().unwrap();
    let last = coordinator
        .read(|reader| reader.lookup(&loaded.probe.scope(), loaded.probe.folder, &names[250]))
        .unwrap();
    assert_eq!((last.id, last.epoch), loaded.probe.file(250));
}

#[test]
fn a_load_the_groups_could_not_use_is_refused_with_nothing_written() {
    let (device, made) = probe_disk(Disk::new(512, 512, 2048));
    let writes = device.write_count();
    let load = ProbeLoad {
        probe_files: GROUP_FILES_MIN - 1,
        group_files: true,
        ..ProbeLoad::default()
    };
    assert_eq!(
        load_probe_disk(device.clone(), &made, &load).err(),
        Some(ProbeDiskError::TooFewFiles)
    );
    assert_eq!(device.write_count(), writes);
}
