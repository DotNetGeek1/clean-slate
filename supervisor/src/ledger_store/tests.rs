use super::*;
use crate::audit_store::AuditStore;
use crate::ledger::tests::{file, net_refusal, tcp, HOME_FILE, MONITOR, SHELL};
use crate::ledger::{LEDGER_INDEX_VERSION_1, LEDGER_INDEX_VERSION_2, LEDGER_SLOT_BYTES};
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

/// #828: a file removed through home is known gone, in the index that was written and read back and
/// in one rebuilt from the chain alike.
#[test]
fn a_file_removed_through_home_is_gone_in_a_rebuilt_index_too() {
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    let mut records = boot_one_records();
    records.push(file(SHELL, HOME_FILE, FileAccess::Delete, 1, 14));
    boot1.drain(&mut sys, &records, true);
    let gone = |index: &LedgerIndex| index.app(SHELL).unwrap().files()[0].known.gone;
    let boot2 = Service::boot(&mut sys);
    assert_eq!(
        (boot2.source, gone(&boot2.index)),
        (LedgerSource::Index, true)
    );
    DIRECTORY
        .unlink(&mut sys, LEDGER_INDEX_NAME)
        .expect("unlink");
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Rebuilt(5));
    assert_eq!(boot3.index.apps(), boot2.index.apps());
    assert!(gone(&boot3.index));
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

/// Rewrites the index on disk in an earlier layout, as a build of that time left it: the same
/// header but `version` and no unfiled count (#478), the app blocks without program names
/// (bytes 88..128 of the head), and for version 1 (#410) the app blocks alone, with no paste
/// blocks (#507).
fn downgrade(sys: &mut FakeKernel, version: u64) {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(sys, 0, &mut header).unwrap();
    let apps = LedgerHeader::decode(&header).unwrap().app_count as usize;
    let mut slots = Vec::new();
    for slot in 0..apps {
        let mut bytes = vec![0u8; LEDGER_SLOT_BYTES];
        entry
            .object
            .read_at(sys, block_offset(slot, LEDGER_INDEX_VERSION), &mut bytes)
            .unwrap();
        bytes[88..128].fill(0);
        bytes.truncate(ledger_slot_bytes(version));
        slots.push(bytes);
    }
    header[8..16].copy_from_slice(&version.to_le_bytes());
    header[48..56].fill(0);
    entry.object.write_at(sys, 0, &header).unwrap();
    for (slot, bytes) in slots.iter().enumerate() {
        entry
            .object
            .write_at(sys, block_offset(slot, version), bytes)
            .unwrap();
    }
    let len = block_offset(apps, version);
    entry.object.truncate(sys, len).unwrap();
    DIRECTORY.set_len(sys, entry.slot, len).unwrap();
}

fn index_version(sys: &mut FakeKernel) -> u64 {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(sys, 0, &mut header).unwrap();
    u64::from_le_bytes(header[8..16].try_into().unwrap())
}

#[test]
fn pastes_survive_a_reboot_and_a_version_1_index_still_opens() {
    use crate::ledger::tests::{paste, DOCUMENTS, TERMINAL};
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &boot_one_records(), true);
    boot1.drain(&mut sys, &[paste(DOCUMENTS, TERMINAL, 12, 20)], true);

    // Across a reboot the paste is read back from the index.
    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let terminal = boot2.index.app(TERMINAL).expect("the paste's app");
    assert_eq!(terminal.pastes()[0].source, DOCUMENTS);
    assert_eq!(terminal.pastes()[0].bytes, 12);
    boot2.drain(&mut sys, &[paste(DOCUMENTS, TERMINAL, 5, 21)], true);

    // A version 1 index at the chain's head opens as it is, without pastes, and is written
    // whole in the current layout at once.
    downgrade(&mut sys, LEDGER_INDEX_VERSION_1);
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    assert_eq!(boot3.index.apps().len(), 3);
    assert_eq!(boot3.index.app(SHELL).unwrap().files().len(), 1);
    assert!(boot3.index.app(TERMINAL).unwrap().pastes().is_empty());
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    assert_eq!(entry.len, ledger_index_bytes(3) as u64);
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);
    let mut boot4 = Service::boot(&mut sys);
    assert_eq!(boot4.source, LedgerSource::Index);
    assert_eq!(boot4.index.apps(), boot3.index.apps());

    // A version 1 index behind the chain is caught up from it, pastes included.
    boot4.drain(&mut sys, &[paste(SHELL, TERMINAL, 3, 22)], true);
    boot4.drain(&mut sys, &[paste(SHELL, TERMINAL, 4, 23)], false);
    downgrade(&mut sys, LEDGER_INDEX_VERSION_1);
    let boot5 = Service::boot(&mut sys);
    assert_eq!(boot5.source, LedgerSource::CaughtUp(1));
    let from_shell = boot5.index.app(TERMINAL).unwrap().pastes()[0];
    assert_eq!((from_shell.source, from_shell.bytes), (SHELL, 4));
}

/// #478: an index of version 2 (#507: paste blocks, no program names, header bytes 48..64
/// zero) at the chain's head opens as it is, pastes included, and is rewritten whole in the
/// current version, which carries program names and the unfiled count.
#[test]
fn a_version_2_index_opens_with_its_pastes_and_is_rewritten_in_the_current_version() {
    use crate::ledger::tests::{denied_use, paste, DOCUMENTS, TERMINAL};
    use clean_slate_capability::{CapabilityError, ResourceClass};
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &boot_one_records(), true);
    boot1.drain(&mut sys, &[paste(DOCUMENTS, TERMINAL, 12, 20)], true);
    downgrade(&mut sys, LEDGER_INDEX_VERSION_2);
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION_2);

    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let pasted = boot2.index.app(TERMINAL).unwrap().pastes()[0];
    assert_eq!((pasted.source, pasted.bytes), (DOCUMENTS, 12));
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);

    // A paste from a spawned program, and a refusal no launch record files.
    let hostile = clean_slate_native_abi::spawn::app_with_program(SHELL, 2);
    let unfiled = denied_use(8, 1, ResourceClass::Console, CapabilityError::InvalidHandle);
    boot2.drain(
        &mut sys,
        &[
            net_refusal(hostile, tcp(9, 1), 30),
            paste(hostile, TERMINAL, 7, 31),
            unfiled,
        ],
        true,
    );
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    assert_eq!(boot3.index.unfiled, 1);
    assert_eq!(boot3.index.app(hostile).unwrap().program_name(), b"hostile");
    let pastes = boot3.index.app(TERMINAL).unwrap().pastes();
    assert!(pastes.iter().any(|p| (p.source, p.bytes) == (hostile, 7)));
}

/// Sets the version in the index's header on disk, leaving the rest as it is.
fn set_version(sys: &mut FakeKernel, version: u64) {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    entry
        .object
        .write_at(sys, 8, &version.to_le_bytes())
        .unwrap();
    relayout(sys, version);
}

/// Moves the slots of an index written in the current layout to where `version` keeps them:
/// before version 5 (#561) there is no installed names' block after the header, and before
/// version 6 (#573) no file names block after each slot's pastes.
fn relayout(sys: &mut FakeKernel, version: u64) {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(sys, 0, &mut header).unwrap();
    let apps = LedgerHeader::decode(&header).unwrap().app_count as usize;
    let mut slots = Vec::new();
    for slot in 0..apps {
        let mut bytes = vec![0u8; LEDGER_SLOT_BYTES];
        entry
            .object
            .read_at(sys, block_offset(slot, LEDGER_INDEX_VERSION), &mut bytes)
            .unwrap();
        bytes.truncate(ledger_slot_bytes(version));
        slots.push(bytes);
    }
    for (slot, bytes) in slots.iter().enumerate() {
        entry
            .object
            .write_at(sys, block_offset(slot, version), bytes)
            .unwrap();
    }
    let len = block_offset(apps, version);
    entry.object.truncate(sys, len).unwrap();
    DIRECTORY.set_len(sys, entry.slot, len).unwrap();
}

/// Names slot `slot`'s program `name` on disk, as an earlier image's index would.
fn rename_on_disk(sys: &mut FakeKernel, slot: usize, name: &[u8]) {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    let mut head = [0u8; 40];
    head[0] = name.len() as u8;
    head[8..8 + name.len()].copy_from_slice(name);
    let at = block_offset(slot, index_version(sys)) + 88;
    entry.object.write_at(sys, at, &head).unwrap();
}

/// #525: a version 3 index (program names, no closed summaries) opens as it is and is
/// rewritten as version 4. A program number an earlier image named otherwise has its summary
/// closed, and the closed summary is kept across a reboot beside the live one. A version 3
/// index holding a closed summary is not one that version wrote: it is rebuilt from the chain,
/// which files the number's activity under the name the table gives it now.
#[test]
fn a_version_3_index_opens_and_a_closed_summary_survives_a_reboot() {
    use clean_slate_native_abi::spawn::app_with_program;
    let hostile = app_with_program(SHELL, 2);
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &[net_refusal(hostile, tcp(9, 1), 5)], true);
    set_version(&mut sys, crate::ledger::LEDGER_INDEX_VERSION_3);
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert_eq!(boot2.index.app(hostile).unwrap().program_name(), b"hostile");
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);

    // The index as an image whose table named program 2 `a` left it: at open, the summary is
    // closed, as the table names the number `hostile` now.
    rename_on_disk(&mut sys, 0, b"a");
    let mut boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    assert!(boot3.index.app(hostile).is_none(), "no live summary yet");
    let [closed] = boot3.index.apps() else {
        panic!("{:?}", boot3.index.apps())
    };
    assert!(closed.is_closed());
    assert_eq!(closed.program_name(), b"a");
    boot3.drain(&mut sys, &[net_refusal(hostile, tcp(9, 2), 6)], true);
    let boot4 = Service::boot(&mut sys);
    assert_eq!(boot4.source, LedgerSource::Index);
    let live = boot4.index.app(hostile).unwrap();
    assert_eq!(live.program_name(), b"hostile");
    assert_eq!(live.refusals()[0].target, tcp(9, 2).encode());
    let closed = boot4.index.apps().iter().find(|s| s.is_closed()).unwrap();
    assert_eq!((closed.app, closed.program_name()), (hostile, &b"a"[..]));
    assert_eq!(closed.refusals()[0].target, tcp(9, 1).encode());

    set_version(&mut sys, crate::ledger::LEDGER_INDEX_VERSION_3);
    let boot5 = Service::boot(&mut sys);
    assert!(
        matches!(boot5.source, LedgerSource::Rebuilt(_)),
        "{:?}",
        boot5.source
    );
    assert!(boot5.index.apps().iter().all(|s| !s.is_closed()));
    assert_eq!(boot5.index.app(hostile).unwrap().refusals().len(), 2);
}

/// #525 review M-1, end to end through the index on disk: in an earlier image program N was
/// `a` and pasted into the terminal; in this one N is `hostile`. The terminal's paste entry
/// from `a` stays apart, named `a` and closed; `hostile`'s pastes start an entry of their own.
#[test]
fn pastes_from_a_renamed_program_stay_under_the_name_that_made_them() {
    use crate::ledger::name_tag;
    use crate::ledger::tests::{paste, TERMINAL};
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(
        &mut sys,
        &[
            net_refusal(program, tcp(9, 1), 5),
            paste(program, TERMINAL, 10, 6),
        ],
        true,
    );
    let slot_of = |index: &LedgerIndex, app: u64| {
        index
            .apps()
            .iter()
            .position(|summary| summary.app == app)
            .unwrap()
    };
    let (source_slot, terminal_slot) = (
        slot_of(&boot1.index, program),
        slot_of(&boot1.index, TERMINAL),
    );
    // As the earlier image wrote it: N's summary named `a`, the paste entry's source `a`.
    rename_on_disk(&mut sys, source_slot, b"a");
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let at = block_offset(terminal_slot, LEDGER_INDEX_VERSION)
        + (LEDGER_APP_BLOCK_BYTES + 32 + 24) as u64;
    entry
        .object
        .write_at(&mut sys, at, &name_tag(b"a").to_le_bytes())
        .unwrap();

    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    boot2.drain(&mut sys, &[paste(program, TERMINAL, 3, 7)], true);
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    let pastes = boot3.index.app(TERMINAL).unwrap().pastes();
    let [old, new] = pastes else {
        panic!("{pastes:?}")
    };
    assert_eq!(
        (old.source, old.bytes, old.is_closed()),
        (program, 10, true)
    );
    assert_eq!(
        (new.source, new.bytes, new.is_closed()),
        (program, 3, false)
    );
    assert!(old.row().closed && !new.row().closed);
    let closed = boot3.index.apps().iter().find(|s| s.is_closed()).unwrap();
    assert_eq!((closed.app, closed.program_name()), (program, &b"a"[..]));
}

/// #525: a version 3 index's paste entries kept no source name; they take the name the table
/// gives their source at open, so a program's later pastes add to them.
#[test]
fn a_version_3_indexs_pastes_take_the_tables_names() {
    use crate::ledger::tests::{paste, TERMINAL};
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &[paste(program, TERMINAL, 10, 6)], true);
    let [terminal] = boot1.index.apps() else {
        panic!("{:?}", boot1.index.apps())
    };
    assert_eq!(terminal.app, TERMINAL);
    set_version(&mut sys, crate::ledger::LEDGER_INDEX_VERSION_3);
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let at = block_offset(0, index_version(&mut sys)) + (LEDGER_APP_BLOCK_BYTES + 32 + 24) as u64;
    entry.object.write_at(&mut sys, at, &[0u8; 8]).unwrap();
    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert!(!boot2.index.app(TERMINAL).unwrap().pastes()[0].is_closed());
    boot2.drain(&mut sys, &[paste(program, TERMINAL, 3, 7)], true);
    let [pasted] = boot2.index.app(TERMINAL).unwrap().pastes() else {
        panic!()
    };
    assert_eq!((pasted.count, pasted.bytes), (2, 13));
}

/// #525 review NIT-1: a version 3 index whose summary of a paste's source keeps a name the
/// program table no longer gives names that source's old paste entries with the stored name,
/// not the table's: the pastes stay `a`'s, closed.
#[test]
fn a_version_3_indexs_pastes_take_their_sources_stored_name() {
    use crate::ledger::name_tag;
    use crate::ledger::tests::{paste, TERMINAL};
    use clean_slate_native_abi::spawn::app_with_program;
    let program = app_with_program(SHELL, 2);
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(
        &mut sys,
        &[
            net_refusal(program, tcp(9, 1), 5),
            paste(program, TERMINAL, 10, 6),
        ],
        true,
    );
    let slot_of = |app: u64| {
        boot1
            .index
            .apps()
            .iter()
            .position(|summary| summary.app == app)
            .unwrap()
    };
    let (source_slot, terminal_slot) = (slot_of(program), slot_of(TERMINAL));
    set_version(&mut sys, crate::ledger::LEDGER_INDEX_VERSION_3);
    rename_on_disk(&mut sys, source_slot, b"a");
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let at = block_offset(terminal_slot, index_version(&mut sys))
        + (LEDGER_APP_BLOCK_BYTES + 32 + 24) as u64;
    entry.object.write_at(&mut sys, at, &[0u8; 8]).unwrap();
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let [pasted] = boot2.index.app(TERMINAL).unwrap().pastes() else {
        panic!()
    };
    assert_eq!(pasted.source_name, name_tag(b"a"));
    assert!(pasted.is_closed());
    let closed = boot2.index.apps().iter().find(|s| s.is_closed()).unwrap();
    assert_eq!((closed.app, closed.program_name()), (program, &b"a"[..]));
}

/// #561: an installed program's name, learned in one boot, names it in the next: it is kept
/// in the index (version 5) though the install record is not read again. A version 4 index
/// opens as it is, with no installed names, and is rewritten as version 5; a damaged names
/// block is not one the index wrote, so the index is rebuilt from the chain.
#[test]
fn installed_names_survive_a_reboot_and_a_version_4_index_still_opens() {
    use crate::ledger::tests::app_records;
    use clean_slate_native_abi::spawn::app_with_program;
    let greeter = app_with_program(SHELL, 0x8000);
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(
        &mut sys,
        &app_records(12, SHELL, b"greeter", 0x8000, false),
        true,
    );
    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert_eq!(
        boot2.index.installed_names().name_of(0x8000),
        Some(&b"greeter"[..])
    );
    boot2.drain(&mut sys, &[net_refusal(greeter, tcp(9, 1), 5)], true);
    assert_eq!(boot2.index.app(greeter).unwrap().program_name(), b"greeter");
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    assert_eq!(entry.len, ledger_index_bytes(1) as u64);

    // A version 4 index: the same slots, no names block.
    set_version(&mut sys, crate::ledger::LEDGER_INDEX_VERSION_4);
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    assert_eq!(boot3.index.app(greeter).unwrap().program_name(), b"greeter");
    assert_eq!(boot3.index.installed_names().name_of(0x8000), None);
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    assert_eq!(entry.len, ledger_index_bytes(1) as u64);

    // A names block with a reserved name: rebuilt from the chain, which still holds the
    // install records, so the name comes back.
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let mut forged = [0u8; 32];
    forged[..2].copy_from_slice(&0x8001u16.to_le_bytes());
    forged[2] = 5;
    forged[4..9].copy_from_slice(b"hello");
    entry
        .object
        .write_at(&mut sys, LEDGER_HEADER_BYTES as u64, &forged)
        .unwrap();
    let boot4 = Service::boot(&mut sys);
    assert!(
        matches!(boot4.source, LedgerSource::Rebuilt(_)),
        "{:?}",
        boot4.source
    );
    assert_eq!(
        boot4.index.installed_names().name_of(0x8000),
        Some(&b"greeter"[..])
    );
    assert_eq!(boot4.index.installed_names().name_of(0x8001), None);
}

/// A Documents folder holding the file `object`, named `name.txt`.
struct OneFile {
    object: u64,
}

impl crate::ledger_query::FileNames for OneFile {
    fn name_of(&mut self, _: u64) -> crate::ledger_query::FileName {
        crate::ledger_query::FileName::Unread
    }

    fn walk(
        &mut self,
        root: u64,
        visit: &mut dyn FnMut(&clean_slate_native_abi::object::FolderRecord),
    ) -> bool {
        use clean_slate_native_abi::object::{FolderEntryKind, FolderRecord};
        if root == clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID {
            visit(&FolderRecord::new(
                self.object,
                1,
                1,
                FolderEntryKind::File,
                b"name.txt",
            ));
        }
        true
    }
}

/// #573: the names the index learned are kept on disk (version 6) and read back after a
/// reboot; a version 5 index (no file names block) still opens as it is, with no names, is
/// rewritten as version 6, and every slot's names are looked up again after the open.
#[test]
fn known_file_names_survive_a_reboot_and_a_version_5_index_still_opens() {
    use crate::ledger::{KnownFolder, LEDGER_INDEX_VERSION_5};
    use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
    const OBJECT: u64 = (1 << 63) + 40;
    let mut event = AccessRecord::new(
        HolderId(12),
        SHELL,
        ResourceClass::PersistentObject,
        OBJECT,
        Rights::READ,
        FileAccess::Create.as_u8(),
    )
    .with_detail(clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID)
    .into_event();
    event.timestamp_ns = 10;
    let records = vec![crate::ledger::tests::bytes_of(&event)];
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    boot1.drain(&mut sys, &records, false);
    assert_eq!(boot1.index.learn_names(&mut OneFile { object: OBJECT }), 1);
    boot1
        .ledger
        .after_drain(&mut sys, &mut boot1.index, boot1.chain.header(), true)
        .unwrap();
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let known = boot2.index.app(SHELL).unwrap().files()[0].known;
    assert_eq!(
        (known.name(), known.folder),
        (&b"name.txt"[..], KnownFolder::Documents)
    );
    assert!(boot2.index.wants_names(), "looked up again after the open");
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);

    set_version(&mut sys, LEDGER_INDEX_VERSION_5);
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index);
    assert!(boot3.index.app(SHELL).unwrap().files()[0].known.is_none());
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION, "rewritten");
}

/// The whole index file as it is on disk.
fn index_bytes(sys: &mut FakeKernel) -> Vec<u8> {
    let entry = DIRECTORY.open(sys, LEDGER_INDEX_NAME).unwrap();
    let mut bytes = vec![0u8; entry.len as usize];
    assert_eq!(
        entry.object.read_at(sys, 0, &mut bytes).unwrap(),
        bytes.len()
    );
    bytes
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// #624: the Documents files the shell made (`KEPT` then `LIVE`).
const KEPT: u64 = (1 << 63) + 40;
const LIVE: u64 = (1 << 63) + 41;

/// A Documents folder holding `files`, counting its walks.
struct Folder {
    files: Vec<(u64, &'static [u8])>,
    walks: usize,
}

impl Folder {
    fn new(files: &[(u64, &'static [u8])]) -> Self {
        Self {
            files: files.to_vec(),
            walks: 0,
        }
    }
}

impl crate::ledger_query::FileNames for Folder {
    fn name_of(&mut self, _: u64) -> crate::ledger_query::FileName {
        crate::ledger_query::FileName::Unread
    }

    fn walk(
        &mut self,
        root: u64,
        visit: &mut dyn FnMut(&clean_slate_native_abi::object::FolderRecord),
    ) -> bool {
        use clean_slate_native_abi::object::{FolderEntryKind, FolderRecord};
        if root == clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID {
            self.walks += 1;
            for (object, name) in &self.files {
                visit(&FolderRecord::new(
                    *object,
                    1,
                    1,
                    FolderEntryKind::File,
                    name,
                ));
            }
        }
        true
    }
}

/// #624: a booted service whose index keeps `diary.txt` for the gone file `KEPT` (written to
/// disk), beside the live `LIVE`.
fn kept_on_disk(sys: &mut FakeKernel) -> Service {
    use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
    let made = |object: u64, t: u64| {
        let mut event = AccessRecord::new(
            HolderId(12),
            SHELL,
            ResourceClass::PersistentObject,
            object,
            Rights::READ,
            FileAccess::Create.as_u8(),
        )
        .with_detail(clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID)
        .into_event();
        event.timestamp_ns = t;
        crate::ledger::tests::bytes_of(&event)
    };
    let mut boot = Service::boot(sys);
    boot.drain(sys, &[made(KEPT, 10), made(LIVE, 11)], false);
    let mut both = Folder::new(&[(KEPT, b"diary.txt"), (LIVE, b"live.txt")]);
    assert_eq!(boot.index.learn_names(&mut both), 2);
    // `KEPT` is then deleted: a walk lists Documents without it.
    boot.index.want_all_names();
    boot.index
        .learn_names(&mut Folder::new(&[(LIVE, b"live.txt")]));
    let known = boot.index.app(SHELL).unwrap().files()[0].known;
    assert!(known.gone && known.name() == b"diary.txt", "{known:?}");
    boot.ledger
        .after_drain(sys, &mut boot.index, boot.chain.header(), true)
        .unwrap();
    assert!(contains(&index_bytes(sys), b"diary.txt"), "kept");
    boot
}

/// The kept name of `KEPT` in `index`.
fn kept(index: &LedgerIndex) -> crate::ledger::KnownName {
    index
        .app(SHELL)
        .unwrap()
        .files()
        .iter()
        .find(|file| file.object == KEPT)
        .unwrap()
        .known
}

/// #624: a kept name the person cleared is gone from `ledger.idx` as soon as the clear is
/// written, stays gone across a reboot while the file stays gone (the walk after the open
/// runs, for the live file, and does not bring it back), and a rebuild from the chain cannot
/// bring it back (the chain holds no names).
#[test]
fn a_cleared_name_leaves_the_index_at_once_and_does_not_come_back() {
    let mut sys = store_kernel();
    let mut boot1 = kept_on_disk(&mut sys);
    assert_eq!(boot1.index.clear_kept_names(Some(SHELL), Some(KEPT)), 1);
    boot1
        .ledger
        .write_now(&mut sys, &mut boot1.index, boot1.chain.header())
        .unwrap();
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"), "cleared");
    assert!(
        contains(&index_bytes(&mut sys), b"live.txt"),
        "the live name stays"
    );

    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    let known = kept(&boot2.index);
    assert!(known.is_none() && known.gone, "{known:?}");
    assert!(boot2.index.wants_names());
    let mut documents = Folder::new(&[(LIVE, b"live.txt")]);
    boot2.index.learn_names(&mut documents);
    assert_eq!(documents.walks, 1, "the walk after the open ran");
    assert!(
        kept(&boot2.index).is_none(),
        "and did not bring the name back"
    );

    // A rebuild from the chain: the index names another chain's head, so it is rebuilt.
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    entry.object.read_at(&mut sys, 0, &mut header).unwrap();
    header[64] ^= 1;
    entry.object.write_at(&mut sys, 0, &header).unwrap();
    entry.object.commit(&mut sys).unwrap();
    let boot3 = Service::boot(&mut sys);
    assert!(
        matches!(boot3.source, LedgerSource::Rebuilt(_)),
        "{:?}",
        boot3.source
    );
    assert!(kept(&boot3.index).is_none());
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"));
}

/// `clear` of `KEPT` as the shell sends it, served on `boot`: (status, names matched, whether
/// the write failed).
fn serve(
    sys: &mut FakeKernel,
    boot: &mut Service,
) -> (clean_slate_native_abi::ledger::LedgerStatus, u32, bool) {
    use clean_slate_native_abi::ledger::{ClearNamesRequest, ClearScope, LedgerRow};
    let frame = ClearNamesRequest {
        scope: ClearScope::File,
        app: SHELL,
        object: KEPT,
    }
    .encode();
    let rights = clean_slate_capability::Rights::LEDGER_READ
        .union(clean_slate_capability::Rights::LEDGER_CLEAR)
        .bits();
    let served = serve_clear(
        sys,
        Some(&mut boot.ledger),
        &mut boot.index,
        boot.chain.header(),
        &frame,
        rights,
    )
    .expect("a clear");
    let Some(LedgerRow::End(end)) = LedgerRow::decode(&served.answer) else {
        panic!("an end")
    };
    assert_eq!(
        served.cleared.is_some(),
        end.status != LedgerStatus::Refused
    );
    (end.status, end.matching, served.write_failed.is_some())
}

/// #624 review M1: a clear whose write fails is answered `Unavailable` and keeps the cleared
/// slot unwritten, not lost: the same clear again (which matches nothing now) still writes it
/// and only then answers `Ok`. A periodic write and a reboot later the name is nowhere.
#[test]
fn a_failed_clear_write_is_retried_and_never_answered_ok_before_it_is_written() {
    use clean_slate_native_abi::ledger::LedgerStatus;
    let mut sys = store_kernel();
    let mut boot1 = kept_on_disk(&mut sys);
    sys.fail_object_writes(1);
    assert_eq!(
        serve(&mut sys, &mut boot1),
        (LedgerStatus::Unavailable, 0, true)
    );
    assert!(kept(&boot1.index).is_none(), "cleared in the index");
    assert!(boot1.index.is_dirty(), "and still to be written");
    assert!(
        contains(&index_bytes(&mut sys), b"diary.txt"),
        "not yet on disk"
    );

    assert_eq!(serve(&mut sys, &mut boot1), (LedgerStatus::Ok, 0, false));
    assert!(!boot1.index.is_dirty());
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"));

    boot1.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE, FileAccess::Read, 1, 30)],
        true,
    );
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert!(kept(&boot2.index).is_none());
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"));
}

/// #624 review M1: when the retry's write fails too it is `Unavailable` again, never `Ok`; the
/// cleared slot is still carried, by the next periodic write, and is gone after a reboot.
#[test]
fn a_clear_whose_retry_fails_too_is_written_by_the_next_periodic_write() {
    use clean_slate_native_abi::ledger::LedgerStatus;
    let mut sys = store_kernel();
    let mut boot1 = kept_on_disk(&mut sys);
    sys.fail_object_writes(1);
    assert_eq!(
        serve(&mut sys, &mut boot1),
        (LedgerStatus::Unavailable, 0, true)
    );
    sys.fail_object_writes(1);
    assert_eq!(
        serve(&mut sys, &mut boot1),
        (LedgerStatus::Unavailable, 0, true)
    );
    assert!(boot1.index.is_dirty());
    assert!(contains(&index_bytes(&mut sys), b"diary.txt"));

    boot1.drain(
        &mut sys,
        &[file(SHELL, HOME_FILE, FileAccess::Read, 1, 30)],
        true,
    );
    assert!(!boot1.index.is_dirty());
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"));
    let boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert!(kept(&boot2.index).is_none());
    assert!(!contains(&index_bytes(&mut sys), b"diary.txt"));
}

/// #623: the count of repeats lost is kept in the index's header (version 7) across a reboot;
/// a version 6 index, which has none, still opens as it is, with none, and is rewritten as
/// version 7.
#[test]
fn repeats_lost_survive_a_reboot_and_a_version_6_index_still_opens() {
    use crate::ledger::tests::repeats_lost;
    use crate::ledger::LEDGER_INDEX_VERSION_6;
    let mut sys = store_kernel();
    let mut boot1 = Service::boot(&mut sys);
    let mut records = boot_one_records();
    records.push(repeats_lost(2, 5, 20));
    boot1.drain(&mut sys, &records, true);
    assert_eq!(boot1.index.repeats_lost, 5);
    let mut boot2 = Service::boot(&mut sys);
    assert_eq!(boot2.source, LedgerSource::Index);
    assert_eq!(boot2.index.repeats_lost, 5, "kept with the index");
    boot2.drain(&mut sys, &[repeats_lost(2, 2, 30)], true);
    assert_eq!(boot2.index.repeats_lost, 7);
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION);

    // As a version 6 image left it: no count in the header.
    let entry = DIRECTORY.open(&mut sys, LEDGER_INDEX_NAME).unwrap();
    entry.object.write_at(&mut sys, 56, &[0u8; 8]).unwrap();
    set_version(&mut sys, LEDGER_INDEX_VERSION_6);
    let boot3 = Service::boot(&mut sys);
    assert_eq!(boot3.source, LedgerSource::Index, "opened as it is");
    assert_eq!(boot3.index.repeats_lost, 0);
    assert_eq!(boot3.index.apps().len(), 2, "every summary kept");
    assert_eq!(index_version(&mut sys), LEDGER_INDEX_VERSION, "rewritten");
}
