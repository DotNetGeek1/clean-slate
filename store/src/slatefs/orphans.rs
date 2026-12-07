//! Orphan records, large unlinks, temporaries and their cleanup (FS2, #545):
//! `docs/SLATEFS-CORE.md` section 4 (security tag 0x08 and the two paragraphs on orphans and
//! `create-temporary`) and the `create_temporary` and `link` calls of section 7.
//!
//! **Records.** An orphan record (security tag 0x08, key the tag, the dataset and the object
//! ID, big-endian) names an object that has an object record but no child entry: version u8
//! (1), epoch u64, kind u8, owning session 16 bytes, cleanup cursor u64 (34 bytes). Kind 1
//! ([`OrphanKind::Unlinked`]) is a file removed or replaced while too large to free in one
//! transaction: its incarnation is fenced by a tombstone in the same commit, its session is
//! zero, and its cursor is the logical page index cleanup resumes at. Kind 2
//! ([`OrphanKind::Temporary`]) is a file made by `create_temporary` and not yet linked: bound
//! to the session that made it, cursor 0. Another version or kind is incompatible
//! ([`ObjectError::Unsupported`]); anything else out of shape is [`ObjectError::Corrupt`].
//! Orphan records are a security-tree tag, so they need the incompatible feature
//! [`INCOMPAT_ORPHAN_RECORDS`](super::INCOMPAT_ORPHAN_RECORDS): without it nothing here writes,
//! and a record found anyway is refused as incompatible.
//!
//! **Monotonic, every field classified** ([`Orphan::rewinds`]). The dataset, object and epoch
//! are fixed; the kind goes from 2 to 1 (an abandoned temporary is fenced) and never back; a
//! temporary's session is fixed and an unlinked file's is zero; the cursor never goes down.
//! A write that breaks this is refused before anything is written. A record is removed only
//! by `link` (kind 2) or by the final cleanup batch together with its hidden object (kind 1).
//!
//! **Large unlink.** Removing a file, or replacing one by a rename or a link, normally frees its
//! extents in the same transaction (#543). A file with more extents than any one transaction
//! can free ([`MAX_PAYLOAD_PAGES`]) is unlinked instead: in one commit its child entry is
//! removed, its incarnation fenced (the #542 tombstone) and a kind 1 record written; its object
//! record and extents stay, hidden. The tombstone stops every open and read through the old
//! (ID, epoch); the hidden record is reachable by no namespace call ([`ObjectError::NotFound`],
//! as before orphans existed) and keeps the ID out of reuse. Cleanup then frees its extents in
//! batches from the cursor, each batch one ordinary transaction that frees the extents and
//! advances the cursor together, so a crash resumes from the last durable batch; the final
//! batch removes the object record and the orphan record. Cleanup never removes a tombstone.
//!
//! **Temporaries.** `create_temporary(folder)` makes an empty file in `folder` with no child
//! entry and a kind 2 record bound to the caller's session; only that session reaches it
//! (another gets [`ObjectError::NotFound`]), through the same scope, fence, epoch and revision
//! checks as any file. `link` publishes it under a name in one commit (removing the record,
//! adding the entry, optionally replacing and fencing the current file there). A temporary
//! whose session ended, or whose service restarted on a new boot, is abandoned: cleanup fences
//! it and makes it kind 1 in one commit, then reclaims it as an unlinked file in later ones,
//! so no extent is freed from an incarnation whose fence is not already durable.

use alloc::vec::Vec;
use core::ops::Bound;

use clean_slate_block::BlockDevice;

use super::codec::{read_array, read_u64, read_u8, INCOMPAT_ORPHAN_RECORDS};
use super::coordinator::{SessionId, SESSION_ID_BYTES};
use super::extents::{extents_in, Extent};
use super::objects::{
    check_name, child_key, commit_objects, encode_child, object_key, tombstone_key, NameCheck,
    ObjectError, ObjectInfo, ObjectKind, ObjectReader, ObjectWriter, Renamed, Scope,
    MAX_FOLDER_DEPTH,
};
use super::planner::MAX_PAYLOAD_PAGES;
use super::scrub::RECORD_VERSION;
use super::tree::BTree;
use super::volume::{Committed, Volume};

/// Security-tree tag of an orphan record.
pub const SECURITY_ORPHAN_TAG: u8 = 0x08;
/// Bytes in an orphan key: tag, dataset ID, object ID.
pub const ORPHAN_KEY_BYTES: usize = 1 + 8 + 8;
/// Bytes in an orphan value: version, epoch, kind u8, session, cursor.
pub const ORPHAN_VALUE_BYTES: usize = 1 + 8 + 1 + SESSION_ID_BYTES + 8;
/// Kind code of an unlinked file awaiting cleanup.
pub const ORPHAN_UNLINKED: u8 = 1;
/// Kind code of a temporary awaiting `link`.
pub const ORPHAN_TEMPORARY: u8 = 2;
/// The most orphans one cleanup batch handles.
pub const ORPHAN_BATCH: usize = 16;
/// The name a temporary's object record carries until `link` names it. It is in no folder,
/// so no lookup ever matches it.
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

/// The orphan key of `object` in `dataset`.
pub fn orphan_key(dataset: u64, object: u64) -> [u8; ORPHAN_KEY_BYTES] {
    let mut key = [0u8; ORPHAN_KEY_BYTES];
    key[0] = SECURITY_ORPHAN_TAG;
    key[1..9].copy_from_slice(&dataset.to_be_bytes());
    key[9..].copy_from_slice(&object.to_be_bytes());
    key
}

const NO_SESSION: SessionId = SessionId::from_bytes([0; SESSION_ID_BYTES]);

impl Orphan {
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

/// Decodes an orphan record from its key and value.
pub fn decode_orphan_record(key: &[u8], value: &[u8]) -> Result<Orphan, ObjectError> {
    if key.len() != ORPHAN_KEY_BYTES || key.first() != Some(&SECURITY_ORPHAN_TAG) {
        return Err(ObjectError::Corrupt);
    }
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
    let orphan = Orphan {
        dataset: u64::from_be_bytes(read_array(key, 1)?),
        object: u64::from_be_bytes(read_array(key, 9)?),
        epoch: read_u64(value, 1)?,
        kind,
        session: SessionId::from_bytes(read_array(value, 10)?),
        cursor: read_u64(value, 26)?,
    };
    if !orphan.well_formed() {
        return Err(ObjectError::Corrupt);
    }
    Ok(orphan)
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
    /// The orphan record of `object` in `dataset`, if there is one. Refused as incompatible
    /// on a volume without the orphan feature.
    pub(super) fn orphan(
        &mut self,
        dataset: u64,
        object: u64,
    ) -> Result<Option<Orphan>, ObjectError> {
        let Some(value) = self
            .security
            .get(self.store, &orphan_key(dataset, object))?
        else {
            return Ok(None);
        };
        if !self.orphan_records {
            return Err(ObjectError::Unsupported);
        }
        let orphan = decode_orphan_record(&orphan_key(dataset, object), &value)?;
        Ok(Some(orphan))
    }
}

impl ObjectWriter<'_> {
    /// Writes `next` as its object's orphan record, refused (before writing) on a volume
    /// without the orphan feature and when it would rewind the record there.
    fn put_orphan(&mut self, next: &Orphan) -> Result<(), ObjectError> {
        if !self.orphan_records || !next.well_formed() {
            return Err(ObjectError::Unsupported);
        }
        if let Some(earlier) = self.reader().orphan(next.dataset, next.object)? {
            if next.rewinds(&earlier) {
                return Err(ObjectError::Corrupt);
            }
        }
        let mut security = *self.security;
        self.put(
            &mut security,
            &orphan_key(next.dataset, next.object),
            &next.encode(),
        )?;
        *self.security = security;
        Ok(())
    }

    fn delete_security(&mut self, key: &[u8]) -> Result<(), ObjectError> {
        let mut security = *self.security;
        self.delete(&mut security, key)?;
        *self.security = security;
        Ok(())
    }

    /// Decides, before any write, how the removed or replaced `info` goes: a folder or a file
    /// that fits is freed now (refused with `TooLarge` when it does not fit the transaction's
    /// remaining budget, as #543 decided); a file with more extents than any one transaction
    /// can free is unlinked behind an orphan record on a volume with the orphan feature, and
    /// refused with `TooLarge` on one without.
    pub(super) fn plan_unlink(
        &mut self,
        data: &BTree,
        info: &ObjectInfo,
    ) -> Result<Unlink, ObjectError> {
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
                }
            }
        }
        Ok(())
    }

    /// The engine API's `create_temporary(parent)`: an empty file in `folder` with no child
    /// entry, bound to the writer's session (#545). Refused: without a session
    /// ([`ObjectError::InvalidName`], v2 InvalidRequest), on a volume without the orphan
    /// feature ([`ObjectError::Unsupported`]), and as `create` refuses its folder (scope,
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
            .orphan(scope.dataset, file)?
            .filter(|o| o.kind == OrphanKind::Temporary && o.session == session)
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
        self.delete_security(&orphan_key(scope.dataset, file))?;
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

    /// One cleanup batch (#545), in this transaction: at most `max_orphans` orphans and
    /// `max_pages` freed payload pages (and never past the transaction's payload budget). In
    /// key order, every kind 1 record has extents freed from its cursor and the cursor
    /// advanced, or, once none is left, its hidden object record and the orphan record
    /// removed (never its tombstone); every kind 2 record whose session `abandoned` names is
    /// fenced with a tombstone and made kind 1, to be reclaimed by a later batch, so no
    /// extent is freed before its incarnation's fence is durable. Writes nothing when no
    /// orphan is eligible.
    pub fn reclaim_orphans(
        &mut self,
        abandoned: &dyn Fn(&SessionId) -> bool,
        max_orphans: usize,
        max_pages: u64,
    ) -> Result<OrphanBatch, ObjectError> {
        self.guarded(|w| w.reclaim_inner(abandoned, max_orphans, max_pages))
    }

    fn reclaim_inner(
        &mut self,
        abandoned: &dyn Fn(&SessionId) -> bool,
        max_orphans: usize,
        max_pages: u64,
    ) -> Result<OrphanBatch, ObjectError> {
        let mut batch = OrphanBatch::default();
        let freed = self.space.counters()?.freed_payload;
        let mut budget = MAX_PAYLOAD_PAGES.saturating_sub(freed).min(max_pages);
        let eligible = eligible_orphans(
            &mut *self.store,
            *self.security,
            self.orphan_records,
            abandoned,
            max_orphans.saturating_add(1),
        )?;
        for (index, orphan) in eligible.iter().enumerate() {
            if index >= max_orphans {
                batch.more = true;
                break;
            }
            let (dataset, mut data) = self.reader().data(orphan.dataset)?;
            let info = self
                .reader()
                .record(&data, orphan.object)?
                .filter(|info| info.epoch == orphan.epoch && info.kind == ObjectKind::File)
                .ok_or(ObjectError::Corrupt)?;
            if orphan.kind == OrphanKind::Temporary {
                self.fence(&info)?;
                self.put_orphan(&Orphan {
                    kind: OrphanKind::Unlinked,
                    session: NO_SESSION,
                    ..*orphan
                })?;
                batch.abandoned += 1;
                batch.more = true;
                continue;
            }
            let probe = usize::try_from(budget)
                .map_err(|_| ObjectError::TooLarge)?
                .saturating_add(1);
            let extents = extents_in(
                &mut *self.store,
                &data,
                orphan.object,
                orphan.cursor,
                None,
                probe,
            )?;
            if budget == 0 && !extents.is_empty() {
                batch.more = true;
                break;
            }
            let take = extents.len().min(probe - 1);
            self.drop_extents(&mut data, orphan.object, &extents[..take])?;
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
                self.delete(&mut data, &object_key(orphan.object))?;
                self.delete_security(&orphan_key(orphan.dataset, orphan.object))?;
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

/// The eligible orphan records in key order, at most `limit`: every kind 1 record and every
/// kind 2 record whose session `abandoned` names. A record on a volume without the orphan
/// feature is refused as incompatible.
fn eligible_orphans(
    store: &mut dyn super::geometry::PageStore,
    security: BTree,
    featured: bool,
    abandoned: &dyn Fn(&SessionId) -> bool,
    limit: usize,
) -> Result<Vec<Orphan>, ObjectError> {
    let start = [SECURITY_ORPHAN_TAG];
    let end = [SECURITY_ORPHAN_TAG + 1];
    let mut cursor = security.range(
        store,
        Bound::Included(&start[..]),
        Bound::Excluded(&end[..]),
    )?;
    let mut found = Vec::new();
    while found.len() < limit {
        let Some(record) = cursor.next(store)? else {
            break;
        };
        if !featured {
            return Err(ObjectError::Unsupported);
        }
        let orphan = decode_orphan_record(&record.key, &record.value)?;
        if orphan.kind == OrphanKind::Unlinked || abandoned(&orphan.session) {
            found.push(orphan);
        }
    }
    Ok(found)
}

/// Runs one cleanup batch of `volume` in a transaction of its own (at most [`ORPHAN_BATCH`]
/// orphans and [`MAX_PAYLOAD_PAGES`] freed pages) and commits it. Mount-time cleanup without
/// a coordinator calls it with every session abandoned (`&|_| true`: no session survives a
/// remount) until `more` is false. A batch with nothing eligible publishes nothing.
pub fn reclaim_orphans<D: BlockDevice>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
    abandoned: &dyn Fn(&SessionId) -> bool,
) -> Result<(OrphanBatch, Committed), ObjectError> {
    commit_objects(volume, names, |w| {
        w.reclaim_orphans(abandoned, ORPHAN_BATCH, MAX_PAYLOAD_PAGES)
    })
}

/// Whether `volume` holds an orphan record cleanup would act on now (with `abandoned` naming
/// the sessions whose temporaries are abandoned). Refused as incompatible when the volume has
/// an orphan record but not the orphan feature.
pub(super) fn has_eligible_orphans<D: BlockDevice>(
    volume: &mut Volume<D>,
    abandoned: &dyn Fn(&SessionId) -> bool,
) -> Result<bool, ObjectError> {
    let featured = volume.selector().features.incompatible & INCOMPAT_ORPHAN_RECORDS != 0;
    let security = volume.security()?;
    let mut pages = volume.reader()?;
    Ok(!eligible_orphans(&mut pages, security, featured, abandoned, 1)?.is_empty())
}

/// Every orphan record of the current generation, decoded (host and administrative, beside
/// `check_namespace`, which does not see the selector's feature words): a 0x08 record on a
/// volume without the orphan feature is [`ObjectError::Unsupported`]; a record that does not
/// decode is refused as the decoder refuses it.
pub fn check_orphan_records<D: BlockDevice>(
    volume: &mut Volume<D>,
) -> Result<Vec<Orphan>, ObjectError> {
    let featured = volume.selector().features.incompatible & INCOMPAT_ORPHAN_RECORDS != 0;
    let security = volume.security()?;
    let mut pages = volume.reader()?;
    eligible_orphans(&mut pages, security, featured, &|_| true, usize::MAX)
}

/// Whether `extent` of an unlinked file lies below its orphan record's cursor: cleanup freed
/// every such extent, so the scrub reports one it finds.
pub(super) fn below_cursor(orphan: &Orphan, extent: &Extent) -> bool {
    orphan.kind == OrphanKind::Unlinked && extent.index < orphan.cursor
}

const _: () = assert!(ORPHAN_VALUE_BYTES == 34);
