//! Orphan records, large unlinks, temporaries and their cleanup (FS2, #545):
//! `docs/SLATEFS-CORE.md` section 4 (security tag 0x08 and the two paragraphs on orphans and
//! `create-temporary`) and the `create_temporary` and `link` calls of section 7.
//!
//! **Records.** An orphan record names an object that has an object record but no child entry.
//! Its value is version u8 (1), epoch u64, kind u8, owning session 16 bytes and cleanup cursor
//! u64 (34 bytes). The key puts each kind in its own sub-range so that cleanup reads only work
//! it can do: kind 1 ([`OrphanKind::Unlinked`], a file removed or replaced while too large to
//! free in one transaction) is keyed `0x08, 0x01, dataset, object` (18 bytes); kind 2
//! ([`OrphanKind::Temporary`], a file made by `create_temporary` and not yet linked) is keyed
//! `0x08, 0x02, session, dataset, object` (34 bytes), so one session's temporaries and every
//! temporary of an earlier boot are each one contiguous range (the session ID starts with its
//! boot epoch). The kind and the session in the value must agree with the key. Kind 1 has a zero
//! session and its cursor is the logical page index cleanup resumes at; kind 2 has cursor 0.
//! Another version or kind is incompatible ([`ObjectError::Unsupported`]); anything else out of
//! shape is [`ObjectError::Corrupt`]. Orphan records are a security-tree tag, so they need the
//! incompatible feature [`INCOMPAT_ORPHAN_RECORDS`](super::INCOMPAT_ORPHAN_RECORDS): without it
//! nothing here writes, `Volume::commit` refuses a transaction that would publish one, and a
//! record found anyway is refused as incompatible.
//!
//! **Monotonic, every field classified** ([`Orphan::rewinds`]). The dataset, object and epoch
//! are fixed; the kind goes from 2 to 1 (an abandoned temporary is fenced) and never back; a
//! temporary's session is fixed and an unlinked file's is zero; the cursor never goes down.
//! A write that breaks this is refused before anything is written. A record is removed only
//! by `link` (kind 2), by abandonment (kind 2, replaced by kind 1 in the same commit) or by the
//! final cleanup batch together with its hidden object (kind 1).
//!
//! **Reaching a file.** On a volume with the orphan feature a file is reached only through its
//! own child entry (its record's parent and name naming its ID and epoch), or, without one, by
//! the session a kind 2 record under that session's key names. Every other file without an
//! entry, a hidden unlinked object included, is [`ObjectError::NotFound`]: a kind 1 record
//! never makes anything reachable, and a kind 2 record only for its one session, through the
//! scope, fence and epoch checks of any file. Every reader knows the volume's feature words by
//! construction (`ObjectReader::new` is crate-private).
//!
//! **Large unlink.** Removing a file, or replacing one by a rename or a link, normally frees its
//! extents in the same transaction (#543). A file with more extents than any one transaction
//! can free ([`MAX_PAYLOAD_PAGES`]) is unlinked instead: in one commit its child entry is
//! removed, its incarnation fenced (the #542 tombstone) and a kind 1 record written; its object
//! record and extents stay, hidden. Cleanup then frees its extents in batches from the cursor,
//! each batch one ordinary transaction that frees the extents and advances the cursor together;
//! the final batch removes the object record and the orphan record. Cleanup never removes a
//! tombstone.
//!
//! **Temporaries.** `create_temporary(folder)` makes an empty file in `folder` with no child
//! entry and a kind 2 record bound to the caller's session, at most the writer's limit of live
//! temporaries per session (counted from the records, [`MAX_TEMPORARIES`] by default); `link`
//! publishes it under a name in one commit. A temporary whose session ended
//! ([`ObjectWriter::abandon_session`]), or whose session belongs to an earlier boot (cleanup),
//! is abandoned: fenced with a tombstone whose last parent is 0 (no caller can place it, so
//! every open answers `NotFound`) and made kind 1 in one commit, then reclaimed by later
//! batches, so no extent is freed from an incarnation whose fence is not already durable.
//!
//! **Cleanup fails closed.** Before a batch writes anything it checks every record it took: the
//! object record exists with the record's epoch and is a file, no child entry names it, and a
//! kind 1 record's incarnation is fenced. Anything else is [`ObjectError::Corrupt`] and nothing
//! is written; the final batch of a file also re-checks that no extent is left below the
//! cursor.

use alloc::vec::Vec;
use core::ops::Bound;

use clean_slate_block::BlockDevice;

use super::codec::{read_array, read_u64, read_u8, INCOMPAT_ORPHAN_RECORDS};
use super::coordinator::{SessionId, SESSION_ID_BYTES};
use super::extents::{decode_extent, extent_key, extents_in, Extent};
use super::geometry::PageStore;
use super::keys::key_record_key;
use super::objects::{
    check_name, child_key, commit_objects, decode_child, decode_object, encode_child, object_key,
    read_objects, tombstone_key, NameCheck, ObjectError, ObjectInfo, ObjectKind, ObjectReader,
    ObjectWriter, Renamed, Scope, MAX_FOLDER_DEPTH,
};
use super::planner::MAX_PAYLOAD_PAGES;
use super::scrub::{DATA_EXTENT_TAG, RECORD_VERSION};
use super::SlateError;

use super::tree::BTree;
use super::volume::{Committed, Volume};

/// Security-tree tag of an orphan record.
pub const SECURITY_ORPHAN_TAG: u8 = 0x08;
/// Bytes in a kind 1 key: tag, kind, dataset ID, object ID.
pub const UNLINKED_KEY_BYTES: usize = 1 + 1 + 8 + 8;
/// Bytes in a kind 2 key: tag, kind, session, dataset ID, object ID.
pub const TEMPORARY_KEY_BYTES: usize = 1 + 1 + SESSION_ID_BYTES + 8 + 8;
/// Bytes in an orphan value: version, epoch, kind u8, session, cursor.
pub const ORPHAN_VALUE_BYTES: usize = 1 + 8 + 1 + SESSION_ID_BYTES + 8;
/// Kind code of an unlinked file awaiting cleanup.
pub const ORPHAN_UNLINKED: u8 = 1;
/// Kind code of a temporary awaiting `link`.
pub const ORPHAN_TEMPORARY: u8 = 2;
/// The most orphans one cleanup batch handles.
pub const ORPHAN_BATCH: usize = 16;
/// The default (and the coordinator's default) limit of live temporaries per session.
pub const MAX_TEMPORARIES: usize = 16;
/// The name a temporary's object record carries until `link` names it. No entry names it.
pub const TEMPORARY_NAME: &[u8] = b"temporary";

/// Which of the two orphan kinds a record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrphanKind {
    /// Kind 1: unlinked, fenced, awaiting cleanup.
    Unlinked,
    /// Kind 2: a temporary awaiting `link`, bound to its session.
    Temporary,
}

impl OrphanKind {
    pub const fn code(self) -> u8 {
        match self {
            Self::Unlinked => ORPHAN_UNLINKED,
            Self::Temporary => ORPHAN_TEMPORARY,
        }
    }
}

/// One orphan record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Orphan {
    pub dataset: u64,
    pub object: u64,
    pub epoch: u64,
    pub kind: OrphanKind,
    /// The owning session of a temporary; all zero for an unlinked file.
    pub session: SessionId,
    /// The logical page index cleanup resumes at (0 for a temporary).
    pub cursor: u64,
}

const NO_SESSION: SessionId = SessionId::from_bytes([0; SESSION_ID_BYTES]);

/// The key of a kind 1 record.
pub fn unlinked_key(dataset: u64, object: u64) -> [u8; UNLINKED_KEY_BYTES] {
    let mut key = [0u8; UNLINKED_KEY_BYTES];
    key[0] = SECURITY_ORPHAN_TAG;
    key[1] = ORPHAN_UNLINKED;
    key[2..10].copy_from_slice(&dataset.to_be_bytes());
    key[10..].copy_from_slice(&object.to_be_bytes());
    key
}

/// The key of a kind 2 record.
pub fn temporary_key(session: &SessionId, dataset: u64, object: u64) -> [u8; TEMPORARY_KEY_BYTES] {
    let mut key = [0u8; TEMPORARY_KEY_BYTES];
    key[0] = SECURITY_ORPHAN_TAG;
    key[1] = ORPHAN_TEMPORARY;
    key[2..18].copy_from_slice(&session.bytes());
    key[18..26].copy_from_slice(&dataset.to_be_bytes());
    key[26..].copy_from_slice(&object.to_be_bytes());
    key
}

/// The key prefix of every temporary of `session`.
fn session_prefix(session: &SessionId) -> [u8; 2 + SESSION_ID_BYTES] {
    let mut key = [0u8; 2 + SESSION_ID_BYTES];
    key[0] = SECURITY_ORPHAN_TAG;
    key[1] = ORPHAN_TEMPORARY;
    key[2..].copy_from_slice(&session.bytes());
    key
}

/// The exclusive end of the keys of every temporary whose session's boot epoch is below
/// `boot_epoch` (the session ID starts with its boot epoch, big-endian).
fn boot_bound(boot_epoch: u64) -> [u8; 10] {
    let mut key = [0u8; 10];
    key[0] = SECURITY_ORPHAN_TAG;
    key[1] = ORPHAN_TEMPORARY;
    key[2..].copy_from_slice(&boot_epoch.to_be_bytes());
    key
}

/// The exclusive end of a key prefix of fixed length (the prefix plus one, carried).
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    for byte in end.iter_mut().rev() {
        if *byte == u8::MAX {
            *byte = 0;
        } else {
            *byte += 1;
            return end;
        }
    }
    // An all-0xFF prefix: everything after it (never a real key here).
    let mut end = prefix.to_vec();
    end.push(u8::MAX);
    end
}

impl Orphan {
    /// The record's key: its kind's sub-range.
    pub fn key(&self) -> Vec<u8> {
        match self.kind {
            OrphanKind::Unlinked => unlinked_key(self.dataset, self.object).to_vec(),
            OrphanKind::Temporary => {
                temporary_key(&self.session, self.dataset, self.object).to_vec()
            }
        }
    }

    /// The record value, field by field (integers little-endian).
    pub fn encode(&self) -> [u8; ORPHAN_VALUE_BYTES] {
        let mut value = [0u8; ORPHAN_VALUE_BYTES];
        value[0] = RECORD_VERSION;
        value[1..9].copy_from_slice(&self.epoch.to_le_bytes());
        value[9] = self.kind.code();
        value[10..26].copy_from_slice(&self.session.bytes());
        value[26..34].copy_from_slice(&self.cursor.to_le_bytes());
        value
    }

    /// Whether `self` may not replace `earlier` (see the module notes): every field is
    /// classified, none is free.
    pub fn rewinds(&self, earlier: &Orphan) -> bool {
        self.dataset != earlier.dataset
            || self.object != earlier.object
            || self.epoch != earlier.epoch
            || (earlier.kind == OrphanKind::Unlinked && self.kind == OrphanKind::Temporary)
            || (self.kind == OrphanKind::Temporary && self.session != earlier.session)
            || self.cursor < earlier.cursor
    }

    /// The shape rules every record keeps.
    fn well_formed(&self) -> bool {
        self.epoch != 0
            && match self.kind {
                OrphanKind::Unlinked => self.session == NO_SESSION,
                OrphanKind::Temporary => self.session != NO_SESSION && self.cursor == 0,
            }
    }
}

/// Decodes an orphan record from its key and value; the key's kind and session must agree with
/// the value's.
pub fn decode_orphan_record(key: &[u8], value: &[u8]) -> Result<Orphan, ObjectError> {
    if key.first() != Some(&SECURITY_ORPHAN_TAG) {
        return Err(ObjectError::Corrupt);
    }
    let key_kind = match key.get(1) {
        Some(&ORPHAN_UNLINKED) => OrphanKind::Unlinked,
        Some(&ORPHAN_TEMPORARY) => OrphanKind::Temporary,
        Some(_) => return Err(ObjectError::Unsupported),
        None => return Err(ObjectError::Corrupt),
    };
    match value.first() {
        Some(&RECORD_VERSION) => {}
        Some(_) => return Err(ObjectError::Unsupported),
        None => return Err(ObjectError::Corrupt),
    }
    if value.len() != ORPHAN_VALUE_BYTES {
        return Err(ObjectError::Corrupt);
    }
    let kind = match read_u8(value, 9)? {
        ORPHAN_UNLINKED => OrphanKind::Unlinked,
        ORPHAN_TEMPORARY => OrphanKind::Temporary,
        _ => return Err(ObjectError::Unsupported),
    };
    let session = SessionId::from_bytes(read_array(value, 10)?);
    let (dataset_at, key_len) = match key_kind {
        OrphanKind::Unlinked => (2, UNLINKED_KEY_BYTES),
        OrphanKind::Temporary => (18, TEMPORARY_KEY_BYTES),
    };
    if key.len() != key_len
        || kind != key_kind
        || (kind == OrphanKind::Temporary && key.get(2..18) != Some(&session.bytes()[..]))
    {
        return Err(ObjectError::Corrupt);
    }
    let orphan = Orphan {
        dataset: u64::from_be_bytes(read_array(key, dataset_at)?),
        object: u64::from_be_bytes(read_array(key, dataset_at + 8)?),
        epoch: read_u64(value, 1)?,
        kind,
        session,
        cursor: read_u64(value, 26)?,
    };
    if !orphan.well_formed() {
        return Err(ObjectError::Corrupt);
    }
    Ok(orphan)
}

/// Up to `limit` decoded orphan records with keys in `start..end`. A record on a volume without
/// the orphan feature is refused as incompatible. A refusal of the records themselves (not of
/// the device) also sets `bad`, so a caller can tell inconsistency from an I/O error.
fn orphans_in(
    store: &mut dyn PageStore,
    security: &BTree,
    featured: bool,
    start: &[u8],
    end: &[u8],
    limit: usize,
    bad: &mut bool,
) -> Result<Vec<Orphan>, ObjectError> {
    let mut cursor = security.range(store, Bound::Included(start), Bound::Excluded(end))?;
    let mut found = Vec::new();
    while found.len() < limit {
        let Some(record) = cursor.next(store)? else {
            break;
        };
        let decoded = if featured {
            decode_orphan_record(&record.key, &record.value)
        } else {
            Err(ObjectError::Unsupported)
        };
        match decoded {
            Ok(orphan) => found.push(orphan),
            Err(error) => {
                *bad = true;
                return Err(error);
            }
        }
    }
    Ok(found)
}

/// How a removed or replaced object's records go (decided before the first write).
#[derive(Clone, Debug)]
pub(super) enum Unlink {
    /// Freed in this transaction: these extents (none for a folder).
    Now(Vec<Extent>),
    /// Too large for any one transaction: hidden behind a kind 1 orphan record.
    Orphan,
}

/// What one cleanup batch did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanBatch {
    /// Abandoned temporaries fenced and made kind 1.
    pub abandoned: u64,
    /// Payload pages freed.
    pub freed_pages: u64,
    /// Orphans whose hidden object and record the batch removed.
    pub finished: u64,
    /// Whether eligible orphans remain after this batch.
    pub more: bool,
}

impl ObjectReader<'_> {
    /// The temporary `object` of `dataset` if `session` owns it. Refused as incompatible on a
    /// volume without the orphan feature.
    pub(super) fn temporary_of(
        &mut self,
        session: &SessionId,
        dataset: u64,
        object: u64,
    ) -> Result<Option<Orphan>, ObjectError> {
        let key = temporary_key(session, dataset, object);
        let Some(value) = self.security.get(self.store, &key)? else {
            return Ok(None);
        };
        if !self.orphan_records {
            return Err(ObjectError::Unsupported);
        }
        decode_orphan_record(&key, &value).map(Some)
    }

    /// Whether `object` of `dataset` is a temporary of the session these reads are for
    /// (`Coordinator::read_as`). `false` says nothing of why not: it is an object with a name,
    /// another session's temporary, or nothing at all.
    pub fn is_own_temporary(&mut self, dataset: u64, object: u64) -> Result<bool, ObjectError> {
        let Some(session) = self.session else {
            return Ok(false);
        };
        Ok(self.temporary_of(&session, dataset, object)?.is_some())
    }

    /// Whether the child entry `info`'s record points at (its parent and name) names `info`.
    pub(super) fn is_named(
        &mut self,
        data: &BTree,
        info: &ObjectInfo,
    ) -> Result<bool, ObjectError> {
        if info.parent == 0 {
            return Ok(true);
        }
        Ok(
            match data.get(self.store, &child_key(info.parent, &info.name))? {
                Some(value) => super::objects::decode_child(&value)? == (info.id, info.epoch),
                None => false,
            },
        )
    }

    /// The checks a cleanup batch runs on `orphan` before it writes anything (fail closed): the
    /// object record exists with the record's epoch and is a file, no child entry names it, and
    /// a kind 1 record's incarnation is fenced. Returns the object.
    ///
    /// `Ok(None)` is an inconsistent orphan state (the record disagrees with the namespace or
    /// a record cannot be decoded); an `Err` is the device's (or the volume's) and may pass.
    fn check_orphan(
        &mut self,
        orphan: &Orphan,
    ) -> Result<Option<(BTree, ObjectInfo)>, ObjectError> {
        let data = match self.data(orphan.dataset) {
            Ok((_, data)) => data,
            Err(ObjectError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(Some(value)) = sorted(data.get(self.store, &object_key(orphan.object)))? else {
            return Ok(None);
        };
        let Ok(info) = decode_object(orphan.dataset, orphan.object, &value, self.newest) else {
            return Ok(None);
        };
        if info.epoch != orphan.epoch || info.kind != ObjectKind::File {
            return Ok(None);
        }
        let Some(entry) = sorted(data.get(self.store, &child_key(info.parent, &info.name)))? else {
            return Ok(None);
        };
        let named = match entry {
            Some(value) => match decode_child(&value) {
                Ok(entry) => entry == (info.id, info.epoch),
                Err(_) => return Ok(None),
            },
            None => false,
        };
        if named {
            return Ok(None);
        }
        if orphan.kind == OrphanKind::Unlinked {
            let key = tombstone_key(orphan.dataset, orphan.object, orphan.epoch);
            if !matches!(sorted(self.security.get(self.store, &key))?, Some(Some(_))) {
                return Ok(None);
            }
        }
        Ok(Some((data, info)))
    }
}

/// Whether an engine error is the volume's own inconsistency (a node that fails its checks, a
/// page release the allocator refuses) rather than transport or budget: the orphan code treats
/// the first as an inconsistent orphan state, which fails the coordinator closed at once.
fn is_corruption(error: &SlateError) -> bool {
    matches!(
        error,
        SlateError::Corrupt(_) | SlateError::InvalidRetirement { .. }
    )
}

/// An engine result sorted for the fail-closed checks: `Ok(Some(value))`; `Ok(None)` for the
/// volume's own inconsistency; `Err` for anything else (the device, the budget).
fn sorted<T>(result: Result<T, SlateError>) -> Result<Option<T>, ObjectError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_corruption(&error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl ObjectWriter<'_> {
    /// An engine error met by cleanup: the volume's own inconsistency marks the orphan state
    /// inconsistent; anything else passes as the engine maps it.
    fn engine(&mut self, error: SlateError) -> ObjectError {
        if is_corruption(&error) {
            self.inconsistent()
        } else {
            error.into()
        }
    }

    /// Up to `limit` extents of the hidden object `object` from logical page `from`, in index
    /// order. A record that does not decode, or a tree node that fails its checks, is the
    /// orphan state's inconsistency (fail closed); a device error passes.
    fn orphan_extents(
        &mut self,
        data: &BTree,
        object: u64,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Extent>, ObjectError> {
        let start = extent_key(object, from);
        let next = object.checked_add(1).ok_or(ObjectError::Corrupt)?;
        let mut end = [0u8; 9];
        end[0] = DATA_EXTENT_TAG;
        end[1..].copy_from_slice(&next.to_be_bytes());
        let mut cursor = match data.range(
            &mut *self.store,
            Bound::Included(&start[..]),
            Bound::Excluded(&end[..]),
        ) {
            Ok(cursor) => cursor,
            Err(error) => return Err(self.engine(error)),
        };
        let mut found = Vec::new();
        while found.len() < limit {
            match cursor.next(&mut *self.store) {
                Ok(Some(record)) => match decode_extent(&record.key, &record.value) {
                    Ok((owner, extent)) if owner == object => found.push(extent),
                    _ => return Err(self.inconsistent()),
                },
                Ok(None) => break,
                Err(error) => return Err(self.engine(error)),
            }
        }
        Ok(found)
    }

    /// Deletes `extents` of the hidden object `object` and releases their pages; a release the
    /// allocator refuses (a page free already, or freed twice: an extent naming a page another
    /// holds) is the orphan state's inconsistency. On an encrypted volume each extent's key
    /// record goes in the same transaction (#546). Cleanup reaches it only for an orphan whose
    /// record is already in the base generation's security tree (`reclaim_inner` checks), so its
    /// fence, written in the same commit as the record, is durable: keys go only after the fence
    /// (section 5), whatever a caller groups in one transaction. A missing key record is the orphan
    /// state's inconsistency too.
    fn drop_orphan_extents(
        &mut self,
        data: &mut BTree,
        object: u64,
        extents: &[Extent],
    ) -> Result<(), ObjectError> {
        let dataset = data.identity().owner();
        for extent in extents {
            self.delete(data, &extent_key(object, extent.index))?;
            if self.encrypted {
                let key = key_record_key(dataset, extent.id);
                if !matches!(sorted(self.security.get(self.store, &key))?, Some(Some(_))) {
                    return Err(self.inconsistent());
                }
                self.delete_security(&key)?;
            }
            if let Err(error) = self.space.free_payload_page(extent.page) {
                return Err(self.engine(error));
            }
        }
        Ok(())
    }

    /// Writes `next` as its object's orphan record, refused (before writing) on a volume
    /// without the orphan feature and when it would rewind the record there.
    ///
    /// A temporary is also refused when its object already has an unlinked record (#545
    /// review, defence in depth). The reverse, an unlinked record written while another
    /// session's temporary names the same object, cannot be checked without a scan of every
    /// session's prefix; such a pair can serve nothing (the unlinked object is fenced, and
    /// `open` refuses a fenced incarnation before any session check), and the scrub reports it
    /// (`OrphanMismatch`).
    fn put_orphan(&mut self, next: &Orphan) -> Result<(), ObjectError> {
        if !self.orphan_records || !next.well_formed() {
            return Err(ObjectError::Unsupported);
        }
        let key = next.key();
        if let Some(value) = self.security.get(self.store, &key)? {
            match decode_orphan_record(&key, &value) {
                Ok(earlier) if !next.rewinds(&earlier) => {}
                _ => return Err(self.inconsistent()),
            }
        }
        if next.kind == OrphanKind::Temporary
            && self
                .security
                .get(self.store, &unlinked_key(next.dataset, next.object))?
                .is_some()
        {
            return Err(self.inconsistent());
        }
        let mut security = *self.security;
        self.put(&mut security, &key, &next.encode())?;
        *self.security = security;
        Ok(())
    }

    /// Marks the orphan state inconsistent (the coordinator fails closed on it) and returns
    /// the error to report, [`ObjectError::Corrupt`].
    fn inconsistent(&mut self) -> ObjectError {
        self.inconsistent = true;
        ObjectError::Corrupt
    }

    /// Whether an operation of this writer found the orphan state inconsistent (as opposed to
    /// failing on the device or the budget), or the alias state damaged (#706).
    pub const fn is_inconsistent(&self) -> bool {
        self.inconsistent
    }

    fn delete_security(&mut self, key: &[u8]) -> Result<(), ObjectError> {
        let mut security = *self.security;
        self.delete(&mut security, key)?;
        *self.security = security;
        Ok(())
    }

    /// Sets the most live temporaries one session may hold (at least 1; default
    /// [`MAX_TEMPORARIES`]).
    pub fn set_temporary_limit(&mut self, limit: usize) {
        self.temporary_limit = limit.max(1);
    }

    /// Kind 1 records this writer has written (large unlinks and abandonments).
    pub const fn orphans_written(&self) -> u64 {
        self.orphans_written
    }

    /// Decides, before any write, how the removed or replaced `info` goes: a folder or a file
    /// that fits is freed now (refused with `TooLarge` when it does not fit the transaction's
    /// remaining budget, as #543 decided); a file with more extents than any one transaction
    /// can free is unlinked behind an orphan record on a volume with the orphan feature, and
    /// refused with `TooLarge` on one without. An alias's target (#706) is refused with
    /// `Conflict`: remove, rename and link all come through here.
    pub(super) fn plan_unlink(
        &mut self,
        data: &BTree,
        info: &ObjectInfo,
    ) -> Result<Unlink, ObjectError> {
        self.refuse_alias_target(info)?;
        if info.kind == ObjectKind::Folder {
            return Ok(Unlink::Now(Vec::new()));
        }
        let probe = MAX_PAYLOAD_PAGES as usize + 1;
        let count = extents_in(&mut *self.store, data, info.id, 0, None, probe)?.len();
        if count > MAX_PAYLOAD_PAGES as usize && self.orphan_records {
            return Ok(Unlink::Orphan);
        }
        Ok(Unlink::Now(self.removable_extents(data, info.id)?))
    }

    /// Removes `info`'s records as `unlink` decided (its child entry is the caller's): freed
    /// now, or fenced and hidden behind a kind 1 orphan record with cursor 0.
    pub(super) fn apply_unlink(
        &mut self,
        data: &mut BTree,
        info: &ObjectInfo,
        unlink: Unlink,
    ) -> Result<(), ObjectError> {
        match unlink {
            Unlink::Now(extents) => {
                self.delete(data, &object_key(info.id))?;
                self.drop_extents(data, info.id, &extents)?;
                self.fence(info)?;
            }
            Unlink::Orphan => {
                self.fence(info)?;
                if !self.faults.orphan_record_skipped() {
                    self.put_orphan(&Orphan {
                        dataset: info.dataset,
                        object: info.id,
                        epoch: info.epoch,
                        kind: OrphanKind::Unlinked,
                        session: NO_SESSION,
                        cursor: 0,
                    })?;
                    self.orphans_written += 1;
                }
            }
        }
        Ok(())
    }

    /// The temporaries `session` holds, at most `limit` (key order).
    fn temporaries(
        &mut self,
        session: &SessionId,
        limit: usize,
    ) -> Result<Vec<Orphan>, ObjectError> {
        let start = session_prefix(session);
        let end = prefix_end(&start);
        let mut bad = false;
        let found = orphans_in(
            &mut *self.store,
            self.security,
            self.orphan_records,
            &start,
            &end,
            limit,
            &mut bad,
        );
        if bad {
            self.inconsistent = true;
        }
        found
    }

    /// The engine API's `create_temporary(parent)`: an empty file in `folder` with no child
    /// entry, bound to the writer's session (#545). Refused: without a session
    /// ([`ObjectError::InvalidName`], v2 InvalidRequest), on a volume without the orphan
    /// feature ([`ObjectError::Unsupported`]), when the session already holds its limit of
    /// temporaries ([`ObjectError::NoSpace`]), and as `create` refuses its folder (scope,
    /// fence, not a folder, depth).
    pub fn create_temporary(
        &mut self,
        scope: &Scope,
        folder: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| w.create_temporary_inner(scope, folder))
    }

    fn create_temporary_inner(
        &mut self,
        scope: &Scope,
        folder: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        if !self.orphan_records {
            return Err(ObjectError::Unsupported);
        }
        let session = self.session.ok_or(ObjectError::InvalidName)?;
        let (dataset, mut data, parent, chain) = self.reader().reach(scope, folder)?;
        if parent.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        if chain.len() > MAX_FOLDER_DEPTH {
            return Err(ObjectError::TooLarge);
        }
        let limit = self.temporary_limit;
        if self.temporaries(&session, limit)?.len() >= limit {
            return Err(ObjectError::NoSpace);
        }
        let (id, epoch) = self.allocate_id(Some(&data))?;
        let info = ObjectInfo {
            dataset: dataset.dataset,
            id,
            epoch,
            parent: parent.id,
            revision: self.generation(),
            length: 0,
            kind: ObjectKind::File,
            name: TEMPORARY_NAME.to_vec(),
        };
        self.put_object(&mut data, &info)?;
        self.put_orphan(&Orphan {
            dataset: dataset.dataset,
            object: id,
            epoch,
            kind: OrphanKind::Temporary,
            session,
            cursor: 0,
        })?;
        self.store_data(&dataset, &data)?;
        Ok(info)
    }

    /// The engine API's `link(temp, parent, name, expected_replaced)`: publishes the writer's
    /// session's temporary `(file, epoch)` as `name` in `folder`, in this transaction. With
    /// `expected_replaced` the name must hold exactly that incarnation of a file, which is
    /// replaced and fenced (freed now, or unlinked behind an orphan record when too large);
    /// without it the name must be free. Anything else at the name is
    /// [`ObjectError::Conflict`]. The temporary must be reachable as `write_at` reaches it
    /// (scope, fence, epoch, session); the folder is checked as `create` checks it.
    pub fn link(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        folder: u64,
        name: &[u8],
        expected_replaced: Option<(u64, u64)>,
    ) -> Result<Renamed, ObjectError> {
        self.guarded(|w| w.link_inner(scope, file, epoch, folder, name, expected_replaced))
    }

    fn link_inner(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        folder: u64,
        name: &[u8],
        expected_replaced: Option<(u64, u64)>,
    ) -> Result<Renamed, ObjectError> {
        if !self.orphan_records {
            return Err(ObjectError::Unsupported);
        }
        let faults = self.faults;
        check_name(self.names, faults, name)?;
        let session = self.session.ok_or(ObjectError::NotFound)?;
        let mut reader = self.reader();
        // The handle is checked as `open` checks it: fence, scope, epoch, then the session.
        let temporary = reader.open(scope, file, epoch)?;
        let orphan = reader
            .temporary_of(&session, scope.dataset, file)?
            .ok_or(ObjectError::NotFound)?;
        if temporary.kind != ObjectKind::File || orphan.epoch != epoch {
            return Err(ObjectError::Corrupt);
        }
        let (dataset, mut data, target, chain) = reader.reach(scope, folder)?;
        if target.kind != ObjectKind::Folder {
            return Err(ObjectError::InvalidName);
        }
        if chain.len() > MAX_FOLDER_DEPTH {
            return Err(ObjectError::TooLarge);
        }
        let existing = reader.child(&data, &target, name)?;
        let existing = match (existing, expected_replaced) {
            (None, None) => None,
            (Some(found), Some((id, at)))
                if found.id == id && found.epoch == at && found.kind == ObjectKind::File =>
            {
                Some(found)
            }
            _ => return Err(ObjectError::Conflict),
        };
        let unlink = match &existing {
            Some(existing) => Some(self.plan_unlink(&data, existing)?),
            None => None,
        };
        // The writes start.
        let replaced = match (existing, unlink) {
            (Some(existing), Some(unlink)) => {
                self.apply_unlink(&mut data, &existing, unlink)?;
                Some((existing.id, existing.epoch))
            }
            _ => None,
        };
        self.delete_security(&orphan.key())?;
        self.put(
            &mut data,
            &child_key(target.id, name),
            &encode_child(file, epoch),
        )?;
        let linked = ObjectInfo {
            parent: target.id,
            name: name.to_vec(),
            revision: self.generation(),
            ..temporary
        };
        self.put_object(&mut data, &linked)?;
        self.touch(&mut data, target.id)?;
        self.store_data(&dataset, &data)?;
        Ok(Renamed {
            object: linked,
            replaced,
        })
    }

    /// Fences the temporaries in `orphans` and turns them into kind 1 records (cursor 0), after
    /// checking every one of them (fail closed, nothing written on a failure). The tombstone's
    /// last parent is 0: no caller can place a temporary that was never visible.
    fn abandon(&mut self, orphans: &[Orphan]) -> Result<(), ObjectError> {
        let mut checked = Vec::with_capacity(orphans.len());
        for orphan in orphans {
            match self.reader().check_orphan(orphan)? {
                Some((_, info)) => checked.push(info),
                None => return Err(self.inconsistent()),
            }
        }
        for (orphan, info) in orphans.iter().zip(checked) {
            self.fence_unplaceable(&info)?;
            self.delete_security(&orphan.key())?;
            self.put_orphan(&Orphan {
                kind: OrphanKind::Unlinked,
                session: NO_SESSION,
                cursor: 0,
                ..*orphan
            })?;
            self.orphans_written += 1;
        }
        Ok(())
    }

    /// Abandons up to [`ORPHAN_BATCH`] temporaries of `session` in this transaction (session
    /// end, #545): each is fenced and made kind 1 for cleanup, so nothing can reach or link it
    /// again whatever is presented later. Returns how many it abandoned and whether more are
    /// left; the caller commits and calls again until none is (any number is work, never
    /// corruption, whatever the current cap). None writes nothing.
    pub fn abandon_session(&mut self, session: &SessionId) -> Result<(u64, bool), ObjectError> {
        self.guarded(|w| {
            if !w.orphan_records {
                return Ok((0, false));
            }
            let mut found = w.temporaries(session, ORPHAN_BATCH + 1)?;
            let more = found.len() > ORPHAN_BATCH;
            found.truncate(ORPHAN_BATCH);
            w.abandon(&found)?;
            Ok((found.len() as u64, more))
        })
    }

    /// One cleanup batch (#545), in this transaction: at most `max_orphans` orphans and
    /// `max_pages` freed payload pages (and never past the transaction's payload budget).
    /// Temporaries of sessions whose boot epoch is below `abandon_before` are abandoned (fenced
    /// and made kind 1, nothing freed); kind 1 records of earlier commits, in key order, have
    /// extents freed from their cursors and the cursors advanced, or, once none is left (and a
    /// probe from page 0 finds none either), the hidden object record and the orphan record
    /// removed, never the tombstone. While each has more than half of `max_orphans` waiting each
    /// gets half (a batch of one takes a kind 1 record), so abandoning, which takes space, is
    /// paid for by freeing beside it, and neither holds the other back (#747). With nothing
    /// fenced a batch only abandons, and needs the space for it. A temporary waiting to be
    /// abandoned is reachable by no one: only its own session reaches it, and a session of an
    /// earlier boot is never admitted. Every record taken is checked first (fail closed:
    /// [`ObjectError::Corrupt`], nothing written), so one that cannot be read holds back the
    /// abandoning beside it too. Writes nothing when no orphan is eligible.
    pub fn reclaim_orphans(
        &mut self,
        abandon_before: u64,
        max_orphans: usize,
        max_pages: u64,
    ) -> Result<OrphanBatch, ObjectError> {
        self.guarded(|w| w.reclaim_inner(abandon_before, max_orphans, max_pages))
    }

    fn reclaim_inner(
        &mut self,
        abandon_before: u64,
        max_orphans: usize,
        max_pages: u64,
    ) -> Result<OrphanBatch, ObjectError> {
        let mut batch = OrphanBatch::default();
        let probe = max_orphans.saturating_add(1);
        let featured = self.orphan_records;
        let mut bad = false;
        let scanned = orphans_in(
            &mut *self.store,
            self.security,
            featured,
            &[SECURITY_ORPHAN_TAG, ORPHAN_TEMPORARY],
            &boot_bound(abandon_before),
            probe,
            &mut bad,
        )
        .and_then(|temporaries| {
            orphans_in(
                &mut *self.store,
                self.security,
                featured,
                &[SECURITY_ORPHAN_TAG, ORPHAN_UNLINKED],
                &[SECURITY_ORPHAN_TAG, ORPHAN_TEMPORARY],
                probe,
                &mut bad,
            )
            .map(|unlinked| (temporaries, unlinked))
        });
        if bad {
            self.inconsistent = true;
        }
        let (temporaries, unlinked) = scanned?;
        let mut abandoned: Vec<Orphan> = temporaries;
        let mut work: Vec<Orphan> = unlinked;
        if abandoned.len() + work.len() > max_orphans {
            batch.more = true;
            // Half each, the odd one (a batch of one) for what is fenced already, and each
            // takes what the other leaves (#747).
            let half = if self.faults.abandons_first() {
                0
            } else {
                max_orphans.div_ceil(2)
            };
            work.truncate(half.max(max_orphans.saturating_sub(abandoned.len())));
            abandoned.truncate(max_orphans - work.len());
        }
        // Fail closed: every record taken is checked before anything is written.
        for orphan in &work {
            if self.reader().check_orphan(orphan)?.is_none() {
                return Err(self.inconsistent());
            }
        }
        self.abandon(&abandoned)?;
        batch.abandoned = abandoned.len() as u64;
        if !abandoned.is_empty() {
            batch.more = true;
            if self.faults.frees_with_abandonment() {
                // Negative control: the abandoned temporaries' pages go in the same commit.
                work.extend(abandoned.iter().map(|orphan| Orphan {
                    kind: OrphanKind::Unlinked,
                    session: NO_SESSION,
                    ..*orphan
                }));
            }
        }
        let freed = self.space.counters()?.freed_payload;
        let mut budget = MAX_PAYLOAD_PAGES.saturating_sub(freed).min(max_pages);
        for orphan in &work {
            // Only an orphan whose record is already in S(N) is freed (#546): its fence was
            // written in the same commit as the record, so it is durable. A record this
            // transaction wrote (an unlink or an abandonment grouped with cleanup by any caller)
            // waits for a later batch, so keys and pages never go in the commit that fences.
            if !self.faults.frees_with_abandonment() {
                let base = self.base_security;
                match sorted(base.get(&mut *self.store, &orphan.key()))? {
                    Some(Some(_)) => {}
                    Some(None) => {
                        batch.more = true;
                        continue;
                    }
                    None => return Err(self.inconsistent()),
                }
            }
            let (dataset, mut data) = self.reader().data(orphan.dataset)?;
            let room = usize::try_from(budget).map_err(|_| ObjectError::TooLarge)?;
            let extents =
                self.orphan_extents(&data, orphan.object, orphan.cursor, room.saturating_add(1))?;
            if room == 0 && !extents.is_empty() {
                batch.more = true;
                break;
            }
            let take = extents.len().min(room);
            self.drop_orphan_extents(&mut data, orphan.object, &extents[..take])?;
            budget -= take as u64;
            batch.freed_pages += take as u64;
            if let Some(next) = extents.get(take) {
                let mut cursor = next.index;
                if self.faults.cursor_skips_ahead() {
                    cursor = cursor.saturating_add(1);
                }
                if self.faults.cursor_rewound() {
                    cursor = 0;
                }
                self.put_orphan(&Orphan { cursor, ..*orphan })?;
                batch.more = true;
            } else {
                // The final batch: nothing may be left anywhere, below the cursor included.
                if !self.orphan_extents(&data, orphan.object, 0, 1)?.is_empty() {
                    return Err(self.inconsistent());
                }
                self.delete(&mut data, &object_key(orphan.object))?;
                self.delete_security(&orphan.key())?;
                if self.faults.drops_tombstone() {
                    self.delete_security(&tombstone_key(
                        orphan.dataset,
                        orphan.object,
                        orphan.epoch,
                    ))?;
                }
                batch.finished += 1;
            }
            self.store_data(&dataset, &data)?;
        }
        Ok(batch)
    }
}

/// Runs one cleanup batch of `volume` in a transaction of its own (at most [`ORPHAN_BATCH`]
/// orphans and [`MAX_PAYLOAD_PAGES`] freed pages) and commits it; temporaries of sessions whose
/// boot epoch is below `abandon_before` are abandoned. Mount-time cleanup without a coordinator
/// passes `u64::MAX` (no session survives a remount) and calls it until `more` is false. A batch
/// with nothing eligible publishes nothing.
pub fn reclaim_orphans<D: BlockDevice>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
    abandon_before: u64,
) -> Result<(OrphanBatch, Committed), ObjectError> {
    commit_objects(volume, names, |w| {
        w.reclaim_orphans(abandon_before, ORPHAN_BATCH, MAX_PAYLOAD_PAGES)
    })
}

/// Whether `volume` holds orphan work cleanup would act on now: a kind 1 record, or a temporary
/// of a session whose boot epoch is below `abandon_before`. Reads at most three records. A
/// volume with any orphan record but not the orphan feature is refused as incompatible.
pub(super) fn has_eligible_orphans<D: BlockDevice>(
    volume: &mut Volume<D>,
    abandon_before: u64,
) -> Result<bool, ObjectError> {
    let featured = volume.selector().features.incompatible & INCOMPAT_ORPHAN_RECORDS != 0;
    let security = volume.security()?;
    let mut pages = volume.reader()?;
    let tag = [SECURITY_ORPHAN_TAG];
    let next = [SECURITY_ORPHAN_TAG + 1];
    let mut bad = false;
    if !featured {
        orphans_in(&mut pages, &security, false, &tag, &next, 1, &mut bad)?;
        return Ok(false);
    }
    let unlinked = [SECURITY_ORPHAN_TAG, ORPHAN_UNLINKED];
    let temporary = [SECURITY_ORPHAN_TAG, ORPHAN_TEMPORARY];
    Ok(!orphans_in(
        &mut pages, &security, true, &unlinked, &temporary, 1, &mut bad,
    )?
    .is_empty()
        || !orphans_in(
            &mut pages,
            &security,
            true,
            &temporary,
            &boot_bound(abandon_before),
            1,
            &mut bad,
        )?
        .is_empty())
}

/// Every orphan record of the current generation, decoded (host and administrative, beside
/// `check_volume_namespace`, which checks them against the namespace): a 0x08 record on a
/// volume without the orphan feature is [`ObjectError::Unsupported`]; a record that does not
/// decode is refused as the decoder refuses it. Reads every orphan record.
pub fn check_orphan_records<D: BlockDevice>(
    volume: &mut Volume<D>,
) -> Result<Vec<Orphan>, ObjectError> {
    let featured = volume.selector().features.incompatible & INCOMPAT_ORPHAN_RECORDS != 0;
    let security = volume.security()?;
    let mut pages = volume.reader()?;
    orphans_in(
        &mut pages,
        &security,
        featured,
        &[SECURITY_ORPHAN_TAG],
        &[SECURITY_ORPHAN_TAG + 1],
        usize::MAX,
        &mut false,
    )
}

/// The open-time consistency pass (#550, owner ruling 2026-12-08): every orphan record of the
/// current generation checked as cleanup would check it before writing, so a coordinator can
/// fail closed before it admits anyone instead of when housekeeping first trips over the record.
/// Each record must decode; [`ObjectReader::check_orphan`]'s namespace cross-checks must hold
/// (its object record exists with its epoch and is a file, no child entry names it, a kind 1
/// incarnation is fenced); a temporary's object must have no unlinked record as well (the pair
/// `put_orphan` refuses); and a kind 1 record must have no extent left below its cursor (the
/// check cleanup's final batch makes). `Ok(Some(Corrupt))` is the orphan state's inconsistency;
/// an `Err` is the device's (or the volume's) and is not turned into one, as cleanup classifies
/// it. A volume without the orphan feature is not looked at (`has_eligible_orphans` refuses a
/// record there).
///
/// Cost: every orphan record is read once, with three to four tree lookups each (object record,
/// child entry, tombstone or unlinked key, an extent probe), through the page cache. Records
/// are streamed, never collected. With none it is one empty range probe of the security tree.
pub(super) fn check_orphan_state<D: BlockDevice>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
) -> Result<Option<ObjectError>, ObjectError> {
    if volume.selector().features.incompatible & INCOMPAT_ORPHAN_RECORDS == 0 {
        return Ok(None);
    }
    read_objects(volume, names, |reader| {
        let security = reader.security;
        let start = [SECURITY_ORPHAN_TAG];
        let end = [SECURITY_ORPHAN_TAG + 1];
        let Some(mut cursor) = sorted(security.range(
            &mut *reader.store,
            Bound::Included(&start[..]),
            Bound::Excluded(&end[..]),
        ))?
        else {
            return Ok(Some(ObjectError::Corrupt));
        };
        loop {
            let record = match sorted(cursor.next(&mut *reader.store))? {
                Some(Some(record)) => record,
                Some(None) => break,
                None => return Ok(Some(ObjectError::Corrupt)),
            };
            let Ok(orphan) = decode_orphan_record(&record.key, &record.value) else {
                return Ok(Some(ObjectError::Corrupt));
            };
            let Some((data, _)) = reader.check_orphan(&orphan)? else {
                return Ok(Some(ObjectError::Corrupt));
            };
            let consistent = match orphan.kind {
                OrphanKind::Temporary => {
                    let key = unlinked_key(orphan.dataset, orphan.object);
                    matches!(sorted(security.get(&mut *reader.store, &key))?, Some(None))
                }
                OrphanKind::Unlinked if orphan.cursor > 0 => {
                    let low = extent_key(orphan.object, 0);
                    let high = extent_key(orphan.object, orphan.cursor);
                    match sorted(data.range(
                        &mut *reader.store,
                        Bound::Included(&low[..]),
                        Bound::Excluded(&high[..]),
                    ))? {
                        Some(mut below) => {
                            matches!(sorted(below.next(&mut *reader.store))?, Some(None))
                        }
                        None => false,
                    }
                }
                OrphanKind::Unlinked => true,
            };
            if !consistent {
                return Ok(Some(ObjectError::Corrupt));
            }
        }
        Ok(None)
    })
}

/// Whether `extent` of an unlinked file lies below its orphan record's cursor: cleanup freed
/// every such extent, so the scrub reports one it finds.
pub(super) fn below_cursor(orphan: &Orphan, extent: &Extent) -> bool {
    orphan.kind == OrphanKind::Unlinked && extent.index < orphan.cursor
}

const _: () = assert!(ORPHAN_VALUE_BYTES == 34);
const _: () = assert!(UNLINKED_KEY_BYTES == 18 && TEMPORARY_KEY_BYTES == 34);
