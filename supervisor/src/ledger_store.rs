//! #410: keeps the ledger index ([`crate::ledger`]) on disk, in step with the hash chain.
//!
//! The index lives in the audit store's entry [`LEDGER_INDEX_NAME`]. Its header names the chain
//! position it summarises: a segment, how many of that segment's records it has read, and the
//! chain hash of the last of them. At open:
//!
//! - an index whose position is the chain's head is used as it is;
//! - one whose position is a record the store still keeps (in `audit.old` or `audit.log`) is
//!   caught up by reading the records after it, as after a crash between a drain and the
//!   index write that would have followed it;
//! - anything else (no index, one that does not decode, one behind both kept segments or not
//!   on the chain at all) is rebuilt from every record the store keeps.
//!
//! The service then adds each drain's kept records as it persists them, and writes the slots
//! that changed, with the header, at most once per [`LEDGER_WRITE_PERIOD_DRAINS`] drains and
//! when it stops. A crash in between costs nothing but the catch-up at the next open.
//!
//! An index rebuilt from the chain holds only what the chain still keeps: the store keeps the
//! newest two segments (4094 records), and the index keeps what it summarised before that.
//!
//! An index of an earlier version (1, before the paste blocks of #507; 2, before the program
//! names and unfiled count of #478; 3, before closed summaries of #525; 4, before the
//! installed programs' names of #561; 5, before the names of files that are gone of #573; 6,
//! before the count of repeats lost of #623) is loaded as it is, version 1 with no pastes, every
//! block of version 1 or 2 a row's, none of an earlier version than 4 closed, no installed
//! names before 5, no known file names before 6 and no repeats lost before 7,
//! and written whole in the current version at once, so the slots are never a mix of two
//! layouts. However it was loaded, every slot's file names are looked up again after the open
//! (#573: `LedgerIndex::want_all_names`).

use clean_slate_native_abi::ledger::{LedgerRow, LedgerStatus, PageEnd};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_runtime::storage::{Directory, Entry, Object};
use clean_slate_runtime::{Error, Syscalls};

use crate::audit_store::{
    ChainHash, SegmentHeader, AUDIT_LOG_NAME, AUDIT_OLD_NAME, AUDIT_STORE_BLOCK_BYTES,
};
use crate::ledger::{
    ledger_index_bytes, ledger_names_bytes, ledger_slot_bytes, LedgerHeader, LedgerIndex,
    LEDGER_APP_BLOCK_BYTES, LEDGER_FILE_NAMES_BLOCK_BYTES, LEDGER_HEADER_BYTES, LEDGER_INDEX_BYTES,
    LEDGER_INDEX_NAME, LEDGER_INDEX_VERSION, LEDGER_INDEX_VERSION_1, LEDGER_INDEX_VERSION_3,
    LEDGER_INDEX_VERSION_4, LEDGER_INDEX_VERSION_6, LEDGER_MAX_APPS, LEDGER_NAMES_BLOCK_BYTES,
    LEDGER_PASTE_BLOCK_BYTES,
};
use crate::ledger_query::{answer_clear, Cleared};

/// Drains between index writes while records keep coming (the drain period is one second).
pub const LEDGER_WRITE_PERIOD_DRAINS: u32 = 10;

/// Blocks read per storage request while replaying the chain.
const REPLAY_BLOCKS: usize = 4;

/// How [`LedgerStore::open`] got its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerSource {
    /// The index on disk was at the chain's head.
    Index,
    /// The index on disk was behind; this many records were added to it.
    CaughtUp(u64),
    /// The index was missing or did not match the chain; it was rebuilt from this many records.
    Rebuilt(u64),
}

/// Where in the chain the index has read through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainPosition {
    pub segment: u64,
    pub records: u64,
    pub head: ChainHash,
}

impl ChainPosition {
    pub const fn of(header: &SegmentHeader) -> Self {
        Self {
            segment: header.segment,
            records: header.records,
            head: header.head,
        }
    }
}

/// The index's entry, open for writing.
#[derive(Debug)]
pub struct LedgerStore {
    directory: Directory,
    slot: usize,
    object: Object,
    written: Option<ChainPosition>,
    drains: u32,
}

impl LedgerStore {
    /// Opens the index in `directory`, loading it into `index` and bringing it to the chain's
    /// head `chain` (the current segment's header, as `AuditStore::open` left it), then writes
    /// it if anything changed. Fails only when storage does.
    pub fn open<S: Syscalls>(
        sys: &mut S,
        directory: Directory,
        chain: &SegmentHeader,
        index: &mut LedgerIndex,
    ) -> Result<(Self, LedgerSource), Error> {
        let entry = directory.create(sys, LEDGER_INDEX_NAME)?;
        let mut store = Self {
            directory,
            slot: entry.slot,
            object: entry.object,
            written: None,
            drains: 0,
        };
        let (loaded, version) = match load(sys, &entry, index)? {
            Some((position, version)) => (Some(position), version),
            None => (None, LEDGER_INDEX_VERSION),
        };
        // #573: names may have changed while the service was not running.
        index.want_all_names();
        let head = ChainPosition::of(chain);
        let segments = kept_segments(sys, directory)?;
        if loaded == Some(head) {
            if version != LEDGER_INDEX_VERSION {
                // An earlier layout: written whole now (`written` is still `None`).
                store.write(sys, index, head)?;
            }
            store.written = loaded;
            rebuild_programs(sys, &segments, chain, index)?;
            return Ok((store, LedgerSource::Index));
        }
        let start = loaded.and_then(|position| find(sys, &segments, position).transpose());
        let source = match start {
            Some(Ok(start)) => LedgerSource::CaughtUp(replay(sys, &segments, start, index)?),
            Some(Err(error)) => return Err(error),
            None => {
                index.clear();
                LedgerSource::Rebuilt(replay(sys, &segments, (0, 0), index)?)
            }
        };
        index.finish();
        rebuild_programs(sys, &segments, chain, index)?;
        store.write(sys, index, head)?;
        Ok((store, source))
    }

    /// After a drain persisted records up to `chain`: writes the index when
    /// [`LEDGER_WRITE_PERIOD_DRAINS`] drains have passed since it last changed on disk, or at
    /// once when `now`.
    pub fn after_drain<S: Syscalls>(
        &mut self,
        sys: &mut S,
        index: &mut LedgerIndex,
        chain: &SegmentHeader,
        now: bool,
    ) -> Result<bool, Error> {
        let head = ChainPosition::of(chain);
        if self.written == Some(head) {
            self.drains = 0;
            return Ok(false);
        }
        self.drains += 1;
        if !now && self.drains < LEDGER_WRITE_PERIOD_DRAINS {
            return Ok(false);
        }
        self.write(sys, index, head)?;
        Ok(true)
    }

    /// #624: writes the changed slots at once, naming the chain's head `chain` as before (the
    /// index has applied every record kept through it): a clear of kept names reaches the disk
    /// now, not at the next periodic write.
    pub fn write_now<S: Syscalls>(
        &mut self,
        sys: &mut S,
        index: &mut LedgerIndex,
        chain: &SegmentHeader,
    ) -> Result<(), Error> {
        self.write(sys, index, ChainPosition::of(chain))
    }

    /// Writes every changed slot and the header naming `head`, and commits them together.
    /// #624: a write that fails marks everything it took as changed again, so the next write
    /// carries it (a cleared name is not left on disk because one write failed).
    fn write<S: Syscalls>(
        &mut self,
        sys: &mut S,
        index: &mut LedgerIndex,
        head: ChainPosition,
    ) -> Result<(), Error> {
        let slots = index.take_dirty();
        let names = index.take_names_dirty();
        let written = self.write_taken(sys, index, head, slots, names);
        if written.is_err() {
            index.restore_dirty(slots, names);
        }
        written
    }

    /// [`Self::write`] of the changed `slots` and, when `names`, the installed programs' names.
    fn write_taken<S: Syscalls>(
        &mut self,
        sys: &mut S,
        index: &mut LedgerIndex,
        head: ChainPosition,
        slots: u32,
        names: bool,
    ) -> Result<(), Error> {
        // A first write fills every slot, so the entry has its whole length.
        let dirty = if self.written.is_none() {
            u32::MAX
        } else {
            slots
        };
        let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
        // #561: the installed programs' names, when they changed (or on a first write), through
        // the block's buffer: the audit service's stack has no room for another.
        if names || self.written.is_none() {
            let names = &mut block[..LEDGER_NAMES_BLOCK_BYTES];
            index.installed_names().encode(names);
            self.object
                .write_at(sys, LEDGER_HEADER_BYTES as u64, names)?;
        }
        // Only the slots that hold apps are on disk; the entry's length says how many.
        let apps = index.apps().len();
        let mut pastes = [0u8; LEDGER_PASTE_BLOCK_BYTES];
        for slot in 0..apps {
            if dirty & (1 << slot) == 0 {
                continue;
            }
            let summary = index.slot(slot);
            summary.encode(&mut block);
            let at = block_offset(slot, LEDGER_INDEX_VERSION);
            self.object.write_at(sys, at, &block)?;
            summary.encode_pastes(&mut pastes);
            self.object
                .write_at(sys, at + LEDGER_APP_BLOCK_BYTES as u64, &pastes)?;
            // #573: the file names, through the block's buffer.
            let names = &mut block[..LEDGER_FILE_NAMES_BLOCK_BYTES];
            let names: &mut [u8; LEDGER_FILE_NAMES_BLOCK_BYTES] =
                names.try_into().expect("a block holds the names");
            summary.encode_file_names(names);
            let at = at + (LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES) as u64;
            self.object.write_at(sys, at, names)?;
        }
        let header = LedgerHeader {
            segment: head.segment,
            records: head.records,
            apps_rolled: index.apps_rolled,
            app_count: index.apps().len() as u64,
            unfiled: index.unfiled,
            repeats_lost: index.repeats_lost,
            head: head.head,
        };
        self.object.write_at(sys, 0, &header.encode())?;
        // A rebuild can leave fewer apps than were written: drop the blocks past them.
        self.object.truncate(sys, ledger_index_bytes(apps) as u64)?;
        self.directory
            .set_len(sys, self.slot, ledger_index_bytes(apps) as u64)?;
        self.written = Some(head);
        self.drains = 0;
        Ok(())
    }
}

/// #624: what [`serve_clear`] did with a clear of kept names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearServed {
    /// The page end to post to the client.
    pub answer: [u8; PORT_FRAME_BYTES],
    /// The clear carried out on the index, when it was.
    pub cleared: Option<Cleared>,
    /// The index write that failed, when one did; the answer then says `Unavailable`.
    pub write_failed: Option<Error>,
}

/// #624: answers `frame` when it is a clear of kept names (`None` for any other request), from
/// a connection whose capability holds `rights`, on `index` and its entry `ledger` (`None`
/// when the index could not be opened), the chain's head being `chain`. A clear carried out
/// is written before the answer whenever the index has anything unwritten, whether or not
/// this clear matched a name, so `Ok` is never answered while an earlier clear's names are
/// still on disk; a failed write keeps everything unwritten for the next write and is
/// answered `Unavailable`.
pub fn serve_clear<S: Syscalls>(
    sys: &mut S,
    ledger: Option<&mut LedgerStore>,
    index: &mut LedgerIndex,
    chain: &SegmentHeader,
    frame: &[u8; PORT_FRAME_BYTES],
    rights: u32,
) -> Option<ClearServed> {
    let loaded = ledger.is_some();
    let (mut answer, cleared) = answer_clear(loaded.then_some(&mut *index), frame, rights)?;
    let mut write_failed = None;
    if let (Some(_), Some(ledger)) = (cleared, ledger) {
        if index.is_dirty() {
            if let Err(error) = ledger.write_now(sys, index, chain) {
                write_failed = Some(error);
                answer = LedgerRow::End(PageEnd {
                    status: LedgerStatus::Unavailable,
                    ..PageEnd::default()
                })
                .encode();
            }
        }
    }
    Some(ClearServed {
        answer,
        cleared,
        write_failed,
    })
}

/// Where slot `slot` starts in an index of `version`: after the header and (version 5, #561)
/// the installed programs' names.
const fn block_offset(slot: usize, version: u64) -> u64 {
    (LEDGER_HEADER_BYTES + ledger_names_bytes(version) + slot * ledger_slot_bytes(version)) as u64
}

/// Loads the index in `entry` into `index` and returns the position it names and its
/// version, or `None` (and an empty `index`) when there is no whole index that decodes.
///
/// Never inlined (#561): its block buffers and decoded summaries are released before the
/// index is written, so the audit service's 32 KiB stack never holds both at once.
#[inline(never)]
fn load<S: Syscalls>(
    sys: &mut S,
    entry: &Entry,
    index: &mut LedgerIndex,
) -> Result<Option<(ChainPosition, u64)>, Error> {
    index.clear();
    if entry.len < LEDGER_HEADER_BYTES as u64 || entry.len > LEDGER_INDEX_BYTES as u64 {
        return Ok(None);
    }
    let mut header = [0u8; LEDGER_HEADER_BYTES];
    if entry.object.read_at(sys, 0, &mut header)? != LEDGER_HEADER_BYTES {
        return Ok(None);
    }
    let (Some(version), Some(header)) = (
        LedgerHeader::version(&header),
        LedgerHeader::decode(&header),
    ) else {
        return Ok(None);
    };
    let apps = header.app_count as usize;
    let expected =
        LEDGER_HEADER_BYTES + ledger_names_bytes(version) + apps * ledger_slot_bytes(version);
    if apps > LEDGER_MAX_APPS || entry.len != expected as u64 {
        return Ok(None);
    }
    let mut block = [0u8; LEDGER_APP_BLOCK_BYTES];
    // #561: the installed programs' names, from version 5; none before. Read through the
    // block's buffer, and loaded in place.
    if ledger_names_bytes(version) != 0 {
        let names = &mut block[..LEDGER_NAMES_BLOCK_BYTES];
        let read = entry
            .object
            .read_at(sys, LEDGER_HEADER_BYTES as u64, names)?;
        if read != LEDGER_NAMES_BLOCK_BYTES || !index.load_installed_names(names) {
            index.clear();
            return Ok(None);
        }
    }
    let mut pastes = [0u8; LEDGER_PASTE_BLOCK_BYTES];
    for slot in 0..apps {
        let at = block_offset(slot, version);
        if entry.object.read_at(sys, at, &mut block)? != LEDGER_APP_BLOCK_BYTES {
            index.clear();
            return Ok(None);
        }
        // Decoded in place: the audit service's stack has no room for summary copies.
        let summary = index.slot_mut(slot);
        let decoded = summary.decode_from(&block)
            // Program names came with version 3: an earlier block names none.
            && (version >= LEDGER_INDEX_VERSION_3 || summary.program_name().is_empty())
            // Closed summaries came with version 4 (#525).
            && (version >= LEDGER_INDEX_VERSION_4 || !summary.is_closed());
        if !decoded {
            index.clear();
            return Ok(None);
        }
        if version != LEDGER_INDEX_VERSION_1 {
            let at = at + LEDGER_APP_BLOCK_BYTES as u64;
            if entry.object.read_at(sys, at, &mut pastes)? != LEDGER_PASTE_BLOCK_BYTES
                || !index.slot_mut(slot).decode_pastes(&pastes)
            {
                index.clear();
                return Ok(None);
            }
        }
        // #573: the known file names, from version 6, through the block's buffer.
        if version >= LEDGER_INDEX_VERSION_6 {
            let at = at + (LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES) as u64;
            let names = &mut block[..LEDGER_FILE_NAMES_BLOCK_BYTES];
            let names: &mut [u8; LEDGER_FILE_NAMES_BLOCK_BYTES] =
                names.try_into().expect("a block holds the names");
            if entry.object.read_at(sys, at, names)? != LEDGER_FILE_NAMES_BLOCK_BYTES
                || !index.slot_mut(slot).decode_file_names(names)
            {
                index.clear();
                return Ok(None);
            }
        }
        index.loaded_slot(slot);
    }
    if !index.is_compact() || index.apps().len() as u64 != header.app_count {
        index.clear();
        return Ok(None);
    }
    if version < LEDGER_INDEX_VERSION_4 {
        // Paste entries kept no source name before version 4 (#525).
        index.name_old_pastes();
    }
    index.apps_rolled = header.apps_rolled;
    index.unfiled = header.unfiled;
    index.repeats_lost = header.repeats_lost;
    // Loading marked nothing to write.
    index.take_dirty();
    // #525: a summary whose program the table names differently now is closed at once, and
    // that is written with the next write.
    index.close_all_renamed();
    Ok(Some((
        ChainPosition {
            segment: header.segment,
            records: header.records,
            head: header.head,
        },
        version,
    )))
}

/// A kept segment: its entry and header.
#[derive(Clone, Copy, Debug)]
struct Segment {
    entry: Entry,
    header: SegmentHeader,
}

/// `audit.old` (when there is one) and `audit.log`, oldest first. `AuditStore::open` has
/// verified both, and set aside any that did not verify.
fn kept_segments<S: Syscalls>(
    sys: &mut S,
    directory: Directory,
) -> Result<[Option<Segment>; 2], Error> {
    let mut out = [None, None];
    for (slot, name) in [AUDIT_OLD_NAME, AUDIT_LOG_NAME].into_iter().enumerate() {
        let entry = match directory.open(sys, name) {
            Ok(entry) if entry.len >= AUDIT_STORE_BLOCK_BYTES as u64 => entry,
            Ok(_) | Err(Error::Failed(STATUS_ENOENT)) => continue,
            Err(error) => return Err(error),
        };
        let mut bytes = [0u8; AUDIT_STORE_BLOCK_BYTES];
        if entry.object.read_at(sys, 0, &mut bytes)? != AUDIT_STORE_BLOCK_BYTES {
            continue;
        }
        if let Some(header) = SegmentHeader::decode(&bytes) {
            out[slot] = Some(Segment { entry, header });
        }
    }
    // An old segment the log does not follow on from is not part of this chain.
    if let [Some(old), Some(log)] = &out {
        if old.header.head != log.header.anchor || old.header.segment + 1 != log.header.segment {
            out[0] = None;
        }
    }
    Ok(out)
}

/// Where to start replaying for an index at `position`: (segment slot, record), or `None`
/// when `position` is not a record the kept segments hold.
fn find<S: Syscalls>(
    sys: &mut S,
    segments: &[Option<Segment>; 2],
    position: ChainPosition,
) -> Result<Option<(usize, u64)>, Error> {
    for (slot, segment) in segments.iter().enumerate() {
        let Some(segment) = segment else { continue };
        if segment.header.segment != position.segment || position.records > segment.header.records {
            continue;
        }
        let hash = if position.records == 0 {
            segment.header.anchor
        } else {
            let mut block = [0u8; AUDIT_STORE_BLOCK_BYTES];
            let offset = position.records * AUDIT_STORE_BLOCK_BYTES as u64;
            if segment.entry.object.read_at(sys, offset, &mut block)? != AUDIT_STORE_BLOCK_BYTES {
                return Ok(None);
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&block[96..]);
            hash
        };
        return Ok((hash == position.head).then_some((slot, position.records)));
    }
    Ok(None)
}

/// Adds every record from `start` (segment slot, record) on to `index`; returns how many.
#[inline(never)]
fn replay<S: Syscalls>(
    sys: &mut S,
    segments: &[Option<Segment>; 2],
    start: (usize, u64),
    index: &mut LedgerIndex,
) -> Result<u64, Error> {
    let mut added = 0;
    let mut blocks = [0u8; REPLAY_BLOCKS * AUDIT_STORE_BLOCK_BYTES];
    for (slot, segment) in segments.iter().enumerate().skip(start.0) {
        let Some(segment) = segment else { continue };
        let mut record = if slot == start.0 { start.1 } else { 0 };
        while record < segment.header.records {
            let count = (segment.header.records - record).min(REPLAY_BLOCKS as u64) as usize;
            let want = count * AUDIT_STORE_BLOCK_BYTES;
            let offset = (record + 1) * AUDIT_STORE_BLOCK_BYTES as u64;
            if segment
                .entry
                .object
                .read_at(sys, offset, &mut blocks[..want])?
                != want
            {
                return Ok(added);
            }
            for block in blocks[..want].chunks_exact(AUDIT_STORE_BLOCK_BYTES) {
                apply_block(index, block);
                added += 1;
            }
            record += count as u64;
        }
    }
    Ok(added)
}

/// Rebuilds the index's map of running programs (#478) from the kernel's launch and end
/// records of the chain's current boot `chain.boot`, which a restarted audit service needs for
/// the programs still running; the map lives only in memory. A boot whose records the store
/// has not started on (`next_since` 1, the cursor `begin_boot` sets) has none, and costs no read.
#[inline(never)]
fn rebuild_programs<S: Syscalls>(
    sys: &mut S,
    segments: &[Option<Segment>; 2],
    chain: &SegmentHeader,
    index: &mut LedgerIndex,
) -> Result<(), Error> {
    index.forget_programs();
    if chain.next_since <= 1 {
        return Ok(());
    }
    let mut blocks = [0u8; REPLAY_BLOCKS * AUDIT_STORE_BLOCK_BYTES];
    for segment in segments.iter().flatten() {
        let mut record = 0;
        while record < segment.header.records {
            let count = (segment.header.records - record).min(REPLAY_BLOCKS as u64) as usize;
            let want = count * AUDIT_STORE_BLOCK_BYTES;
            let offset = (record + 1) * AUDIT_STORE_BLOCK_BYTES as u64;
            if segment
                .entry
                .object
                .read_at(sys, offset, &mut blocks[..want])?
                != want
            {
                return Ok(());
            }
            for block in blocks[..want].chunks_exact(AUDIT_STORE_BLOCK_BYTES) {
                let mut boot = [0u8; 8];
                boot.copy_from_slice(&block[72..80]);
                if u64::from_le_bytes(boot) == chain.boot {
                    let mut event = [0u8; 64];
                    event.copy_from_slice(&block[..64]);
                    index.note_program(&event, chain.boot);
                }
            }
            record += count as u64;
        }
    }
    Ok(())
}

/// Adds one stored record block (the 64-byte event, its wall time, its boot) to `index`.
pub fn apply_block(index: &mut LedgerIndex, block: &[u8]) {
    let mut event = [0u8; 64];
    event.copy_from_slice(&block[..64]);
    let mut wall = [0u8; 8];
    wall.copy_from_slice(&block[64..72]);
    let mut boot = [0u8; 8];
    boot.copy_from_slice(&block[72..80]);
    index.apply(&event, u64::from_le_bytes(wall), u64::from_le_bytes(boot));
}

#[cfg(test)]
mod tests;
