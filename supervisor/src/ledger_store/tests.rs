use super::*;
use crate::audit_store::AuditStore;
use crate::ledger::tests::{file, net_refusal, tcp, HOME_FILE, MONITOR, SHELL};
use clean_slate_native_abi::object::FileAccess;
use clean_slate_runtime::fake::FakeKernel;
use std::vec::Vec;

const HANDLE: u64 = 0x4f;
const STORE: u64 = 0x004F_0000;
const DIRECTORY: Directory = Directory::new(HANDLE, STORE);

fn store_kernel() -> FakeKernel {
    let mut sys = FakeKernel::new();
    sys.grant_directory(HANDLE, STORE);
    sys
}

/// The audit service at one boot: its chain, its index, and the index's entry.
struct Service {
    chain: AuditStore,
    index: LedgerIndex,
    ledger: LedgerStore,
    source: LedgerSource,
    next_since: u64,
}

impl Service {
    fn boot(sys: &mut FakeKernel) -> Self {
        let (mut chain, _) = AuditStore::open(sys, DIRECTORY).expect("chain");
        chain.begin_boot(sys).expect("boot");
        let mut index = LedgerIndex::new();
        let (ledger, source) =
            LedgerStore::open(sys, DIRECTORY, chain.header(), &mut index).expect("ledger");
        Self {
            chain,
            index,
            ledger,
            source,
            next_since: 1,
        }
    }

    /// One drain: the chain keeps `records` and the index adds them; the index is written
    /// when `write`.
    fn drain(&mut self, sys: &mut FakeKernel, records: &[[u8; 64]], write: bool) {
        self.next_since += records.len() as u64;
        let epoch = Some(1_000_000);
        self.chain
            .append(sys, records, |_| true, epoch, self.next_since)
            .expect("append");
        let boot = self.chain.header().boot;
        self.index.apply_kept(records, |_| true, epoch, boot);
        self.ledger
            .after_drain(sys, &mut self.index, self.chain.header(), write)
            .expect("index write");
    }
}

fn boot_one_records() -> Vec<[u8; 64]> {
    vec![
        file(SHELL, HOME_FILE, FileAccess::Create, 1, 10),
        file(SHELL, HOME_FILE, FileAccess::Write, 1, 11),
        net_refusal(SHELL, tcp(9, 4001), 12),
        file(MONITOR, HOME_FILE + 1, FileAccess::Read, 1, 13),
    ]
}

#[test]
fn summaries_merge_across_reboots_and_the_index_is_used_as_written() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    assert_eq!(boot1.source, LedgerSource::Rebuilt(0));
    boot1.drain(&mut sys, &boot_one_records(), true);

    let mut boot2 = Service::boot(&mut sys);
    // `begin_boot` moved nothing in the chain but its header; the index is at its head.
    assert_eq!(boot2.source, LedgerSource::Index);
    boot2.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE, FileAccess::Read, 3, 5)],
        true,
    );
    // The entry holds the header and a block per app, not a full ledger.
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    assert_eq!(entry.len, ledger_index_bytes(2) as u64);
    let shell = boot2.index.app(SHELL).expect("shell");
    let [entry] = shell.files() else { panic!() };
    assert_eq!(entry.count, 5);
    assert_eq!(entry.modes, 0b111);
    assert_eq!((entry.first.boot, entry.last.boot), (1, 2));
    assert_eq!(entry.first.wall_ns, 1_000_010);
    assert_eq!(shell.refusals().len(), 1);
    assert!(boot2.index.app(MONITOR).is_some());
}

#[test]
fn a_rebuild_from_the_chain_gives_the_same_summaries() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &boot_one_records(), true);
    let mut boot2 = Service::boot(&mut sys);
    boot2.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE + 2, FileAccess::Delete, 1, 5)],
        true,
    );
    let kept: Vec<_> = boot2.index.apps().to_vec();

    DIRECTORY
        .unlink(&mut sys, LEDGER_INDEX_NAME)
        .expect("unlink");
    let (chain, _) = AuditStore::open(&mut sys, DIRECTORY).expect("chain");
    let mut index = LedgerIndex::new();
    let (_, source) = LedgerStore::open(&mut sys, DIRECTORY, chain.header(), &mut index).unwrap();
    assert_eq!(source, LedgerSource::Rebuilt(5));
    assert_eq!(index.apps(), &kept[..]);

    // And the rebuilt index was written: the next open uses it.
    let mut again = LedgerIndex::new();
    let (_, source) = LedgerStore::open(&mut sys, DIRECTORY, chain.header(), &mut again).unwrap();
    assert_eq!(source, LedgerSource::Index);
    assert_eq!(again.apps(), &kept[..]);
}

#[test]
fn an_index_behind_the_chain_is_caught_up() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &boot_one_records(), true);
    // Two drains whose index write never happened (a crash before it was due).
    boot1.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE, FileAccess::Read, 1, 20)],
        false,
    );
    boot1.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE + 3, FileAccess::Read, 1, 21)],
        false,
    );
    let kept: Vec<_> = boot1.index.apps().to_vec();

    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::CaughtUp(2));
    assert_eq!(boot2.index.apps(), &kept[..]);
}

#[test]
fn a_damaged_or_foreign_index_is_rebuilt() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &boot_one_records(), true);
    let kept: Vec<_> = boot1.index.apps().to_vec();
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    // An index of another chain: same position, another head.
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(&mut sys, 0, &mut header).unwrap();
    header[64] ^= 1;
    entry.object.write_at(&mut sys, 0, &header).unwrap();
    entry.object.commit(&mut sys).unwrap();
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Rebuilt(4));
    assert_eq!(boot2.index.apps(), &kept[..]);
}

#[test]
fn the_index_is_written_every_few_drains_while_records_come() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    let mut writes = 0;
    for drain in 0..(2 * LEDGER_WRITE_PERIOD_DRAINS as u64) {
        let record = [file(SHELL, HOME_FILE, FileAccess::Read, 1, drain)];
        boot1.next_since += 1;
        boot1
            .chain
            .append(&mut sys, &record, |_| true, None, boot1.next_since)
            .unwrap();
        boot1.index.apply_kept(&record, |_| true, None, 1);
        if boot1
            .ledger
            .after_drain(&mut sys, &mut boot1.index, boot1.chain.header(), false)
            .unwrap()
        {
            writes += 1;
        }
    }
    assert_eq!(writes, 2);
    // A drain that kept nothing leaves an index at the head alone.
    assert!(!boot1
        .ledger
        .after_drain(&mut sys, &mut boot1.index, boot1.chain.header(), true)
        .unwrap());
}

/// #478 M4: an audit service restarted mid-boot still files a running program's refusals:
/// the map of running programs is rebuilt from the boot's launch records in the chain, and the
/// count of unfiled refusals is kept with the index.
#[test]
fn a_restarted_service_still_files_a_running_programs_refusals() {
    use crate::ledger::tests::{denied_use, launch};
    use clean_slate_capability::{CapabilityError, ResourceClass};
    let hostile = clean_slate_native_abi::spawn::app_with_program(SHELL, 2);
    let mut sys = store_kernel();
    let mut first = Service::boot(&mut sys);
    let unfiled = denied_use(8, 1, ResourceClass::Console, CapabilityError::InvalidHandle);
    first.drain(&mut sys, &[launch(9, hostile), unfiled], true);
    assert_eq!(first.index.unfiled, 1);
    // The service restarts within the boot: no `begin_boot`, the index at the chain's head.
    let (chain, _) = AuditStore::open(&mut sys, DIRECTORY).expect("chain");
    let mut index = LedgerIndex::new();
    let (_, source) = LedgerStore::open(&mut sys, DIRECTORY, chain.header(), &mut index).unwrap();
    assert_eq!(source, LedgerSource::Index);
    assert_eq!(index.unfiled, 1, "the count is kept with the index");
    index.apply(
        &denied_use(9, 2, ResourceClass::Console, CapabilityError::InvalidHandle),
        0,
        chain.header().boot,
    );
    assert_eq!(index.app(hostile).unwrap().refusals()[0].count, 1);
    assert_eq!(index.unfiled, 1);
}

/// #478: a store written before program identity (a version 1 index, records with zero bytes
/// where the program number now is), as the audit service of that time left it after one drain
/// of [`boot_one_records`]. Both files are that service's bytes, kept in `fixtures/`.
const PRE_IDENTITY_LOG: &[u8] = include_bytes!("fixtures/pre-identity-audit.log");
const PRE_IDENTITY_INDEX: &[u8] = include_bytes!("fixtures/pre-identity-ledger.idx");

#[test]
fn a_store_from_before_program_identity_opens_as_it_is_and_takes_programs() {
    let mut sys = store_kernel();
    for (name, bytes) in [
        (AUDIT_LOG_NAME, PRE_IDENTITY_LOG),
        (LEDGER_INDEX_NAME, PRE_IDENTITY_INDEX),
    ] {
        let entry = DIRECTORY.create(&mut sys, name).unwrap();
        entry.object.write_at(&mut sys, 0, bytes).unwrap();
        DIRECTORY
            .set_len(&mut sys, entry.slot, bytes.len() as u64)
            .unwrap();
        entry.object.commit(&mut sys).unwrap();
    }
    assert_eq!(
        u64::from_le_bytes(PRE_IDENTITY_INDEX[8..16].try_into().unwrap()),
        1
    );
    let (chain, report) = AuditStore::open(&mut sys, DIRECTORY).expect("chain");
    assert_eq!((report.verified, report.log_damage), (4, None));
    let mut index = LedgerIndex::new();
    let (_, source) = LedgerStore::open(&mut sys, DIRECTORY, chain.header(), &mut index).unwrap();
    assert_eq!(
        source,
        LedgerSource::Index,
        "the old index is used, not rebuilt"
    );
    let mut expected = LedgerIndex::new();
    expected.apply_kept(&boot_one_records(), |_| true, Some(1_000_000), 1);
    assert_eq!(index.apps(), expected.apps());
    assert!(index.apps().iter().all(|app| app.program_name().is_empty()));

    // The next boot appends a program's records to the old chain and index.
    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let hostile = clean_slate_native_abi::spawn::app_with_program(SHELL, 2);
    boot2.drain(&mut sys, &[net_refusal(hostile, tcp(9, 1), 5)], true);
    let mut again = LedgerIndex::new();
    let (chain, _) = AuditStore::open(&mut sys, DIRECTORY).expect("chain");
    let (_, source) = LedgerStore::open(&mut sys, DIRECTORY, chain.header(), &mut again).unwrap();
    assert_eq!(source, LedgerSource::Index);
    assert_eq!(again.app(hostile).unwrap().program_name(), b"hostile");
    assert_eq!(again.app(SHELL), expected.app(SHELL));
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(&mut sys, 0, &mut header).unwrap();
    assert_eq!(
        u64::from_le_bytes(header[8..16].try_into().unwrap()),
        crate::ledger::LEDGER_INDEX_VERSION,
        "written back as the current version"
    );
}
