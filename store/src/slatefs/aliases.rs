//! Fixed-ID alias records (security tag 0x06, #706): `docs/SLATEFS-CORE.md`, the #706 proposal's
//! design A as the entry that adopts it corrects it.
//!
//! **Records.** An alias binds a fixed ID (opaque here, 1 to [`OBJECT_ID_BASE`] - 1, so never an
//! object ID) to one incarnation: dataset, object ID and epoch. It is two records, told apart by
//! a kind byte after the tag. The forward record is keyed `0x06, 0x01, fixed` (10 bytes) and
//! holds version u8 (1), dataset, object ID and epoch u64, object kind u8, flags u8 (0) and the
//! creating generation u64 (35 bytes). The reverse record is keyed `0x06, 0x02, dataset, object,
//! epoch` (26 bytes) and holds version u8 (1) and the fixed ID u64 (9 bytes). Both exist or
//! neither, and they agree. Another version, record kind, object kind or flag is incompatible
//! ([`ObjectError::Unsupported`]); anything else out of shape is [`ObjectError::Corrupt`].
//!
//! **Written once.** [`ObjectWriter::create_alias`] writes the pair; nothing changes or removes
//! it, and `Volume::commit` refuses a transaction that does, however it was written
//! ([`check_alias_commit`]). So no forward record always means never created. The target is
//! pinned: removing or replacing it is [`ObjectError::Conflict`], before any write; renaming and
//! moving it are allowed, since the alias names the identity.
//!
//! **Not an authority.** An alias carries no rights. It says which object a kernel-attested fixed
//! ID means; the caller builds an ordinary `Scope` from it, whose anchor and fences every
//! operation checks again.
//!
//! **Damage closes the volume (owner decision, #706).** [`ObjectReader::resolve_alias`] answers
//! found, absent or damaged. Damaged is everything that is not one of the other two: a record
//! that does not decode or disagrees with its pair, a target that is gone, of another epoch or
//! kind, fenced or not reached from its dataset's root, a record newer than the volume, and any
//! read that fails, the device's included. It is never answered as absent. The coordinator fails
//! closed on it, whether its opening pass ([`check_alias_state`]) or a later lookup finds it.
//!
//! Anything else that meets corruption (a fence, a commit's check, cleanup, retirement, a read of
//! other records) closes the volume too when the alias records cannot be read back whole
//! ([`alias_records_damaged`]). There a device error is not damage: it may pass, and is retried.
//!
//! **Feature bit.** Alias records need [`INCOMPAT_FIXED_ALIASES`], set only at format. Without it
//! nothing here writes or reads one, and commit and mount refuse a record found anyway.
//!
//! **Known gap.** Tree metadata is checksummed, not authenticated: whoever can write the raw disk
//! can forge a consistent pair that names another live object, and nothing here can tell.

use core::ops::Bound;

use clean_slate_block::BlockDevice;

use super::codec::{read_array, read_u64, read_u8, INCOMPAT_FIXED_ALIASES};
use super::geometry::PageStore;
use super::objects::{
    read_objects, NameCheck, ObjectError, ObjectInfo, ObjectKind, ObjectReader, ObjectWriter,
    MAX_FOLDER_DEPTH, OBJECT_ID_BASE,
};
use super::scrub::RECORD_VERSION;
use super::tree::BTree;
use super::volume::Volume;
use super::SlateError;

/// Security-tree tag of an alias record.
pub const SECURITY_ALIAS_TAG: u8 = 0x06;
/// Record kind of a forward record (fixed ID to target), the key's second byte.
pub const ALIAS_FORWARD: u8 = 1;
/// Record kind of a reverse record (target to fixed ID).
pub const ALIAS_REVERSE: u8 = 2;
/// Bytes in a forward key: tag, record kind, fixed ID.
pub const ALIAS_FORWARD_KEY_BYTES: usize = 1 + 1 + 8;
/// Bytes in a reverse key: tag, record kind, dataset, object ID, epoch.
pub const ALIAS_REVERSE_KEY_BYTES: usize = 1 + 1 + 8 * 3;
/// Bytes in a forward value: version, dataset, object ID, epoch, object kind, flags, generation.
pub const ALIAS_FORWARD_VALUE_BYTES: usize = 1 + 8 * 3 + 1 + 1 + 8;
/// Bytes in a reverse value: version, fixed ID.
pub const ALIAS_REVERSE_VALUE_BYTES: usize = 1 + 8;

/// One alias, as its forward record holds it. Every field is fixed for the volume's life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    pub fixed: u64,
    pub dataset: u64,
    pub object: u64,
    pub epoch: u64,
    pub kind: ObjectKind,
    /// The generation that created it.
    pub created: u64,
}

/// What a fixed ID resolves to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasLookup {
    Found(Alias),
    /// No alias was ever created for it, and every record read to say so was sound.
    Absent,
    /// The alias state could not be established: the volume must fail closed.
    Damaged,
}

/// A decoded alias record of either kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasRecord {
    Forward(Alias),
    Reverse {
        dataset: u64,
        object: u64,
        epoch: u64,
        fixed: u64,
    },
}

/// The key of `fixed`'s forward record.
pub fn alias_forward_key(fixed: u64) -> [u8; ALIAS_FORWARD_KEY_BYTES] {
    let mut key = [0u8; ALIAS_FORWARD_KEY_BYTES];
    key[0] = SECURITY_ALIAS_TAG;
    key[1] = ALIAS_FORWARD;
    key[2..].copy_from_slice(&fixed.to_be_bytes());
    key
}

/// The key of the reverse record of the incarnation `(object, epoch)` of `dataset`.
pub fn alias_reverse_key(dataset: u64, object: u64, epoch: u64) -> [u8; ALIAS_REVERSE_KEY_BYTES] {
    let mut key = [0u8; ALIAS_REVERSE_KEY_BYTES];
    key[0] = SECURITY_ALIAS_TAG;
    key[1] = ALIAS_REVERSE;
    key[2..10].copy_from_slice(&dataset.to_be_bytes());
    key[10..18].copy_from_slice(&object.to_be_bytes());
    key[18..].copy_from_slice(&epoch.to_be_bytes());
    key
}

/// Whether `fixed` can be an alias key: not 0 and below every object ID.
const fn is_fixed_id(fixed: u64) -> bool {
    fixed != 0 && fixed < OBJECT_ID_BASE
}

impl Alias {
    /// The key of this alias's reverse record.
    pub fn reverse_key(&self) -> [u8; ALIAS_REVERSE_KEY_BYTES] {
        alias_reverse_key(self.dataset, self.object, self.epoch)
    }

    /// The forward record's value (integers little-endian).
    pub fn encode_forward(&self) -> [u8; ALIAS_FORWARD_VALUE_BYTES] {
        let mut value = [0u8; ALIAS_FORWARD_VALUE_BYTES];
        value[0] = RECORD_VERSION;
        value[1..9].copy_from_slice(&self.dataset.to_le_bytes());
        value[9..17].copy_from_slice(&self.object.to_le_bytes());
        value[17..25].copy_from_slice(&self.epoch.to_le_bytes());
        value[25] = self.kind.code();
        // Byte 26, the flags, stays 0: none is defined.
        value[27..].copy_from_slice(&self.created.to_le_bytes());
        value
    }

    /// The reverse record's value.
    pub fn encode_reverse(&self) -> [u8; ALIAS_REVERSE_VALUE_BYTES] {
        let mut value = [0u8; ALIAS_REVERSE_VALUE_BYTES];
        value[0] = RECORD_VERSION;
        value[1..].copy_from_slice(&self.fixed.to_le_bytes());
        value
    }

    /// Whether this alias's target is the incarnation `(object, epoch)` of `dataset`.
    const fn names(&self, dataset: u64, object: u64, epoch: u64) -> bool {
        self.dataset == dataset && self.object == object && self.epoch == epoch
    }
}

/// Decodes an alias record of either kind. Whether its creating generation is above the one read
/// is the caller's check.
pub fn decode_alias_record(key: &[u8], value: &[u8]) -> Result<AliasRecord, ObjectError> {
    if key.first() != Some(&SECURITY_ALIAS_TAG) {
        return Err(ObjectError::Corrupt);
    }
    let (key_len, value_len) = match key.get(1) {
        Some(&ALIAS_FORWARD) => (ALIAS_FORWARD_KEY_BYTES, ALIAS_FORWARD_VALUE_BYTES),
        Some(&ALIAS_REVERSE) => (ALIAS_REVERSE_KEY_BYTES, ALIAS_REVERSE_VALUE_BYTES),
        Some(_) => return Err(ObjectError::Unsupported),
        None => return Err(ObjectError::Corrupt),
    };
    match value.first() {
        Some(&RECORD_VERSION) => {}
        Some(_) => return Err(ObjectError::Unsupported),
        None => return Err(ObjectError::Corrupt),
    }
    if key.len() != key_len || value.len() != value_len {
        return Err(ObjectError::Corrupt);
    }
    let first = u64::from_be_bytes(read_array(key, 2)?);
    let record = if key_len == ALIAS_FORWARD_KEY_BYTES {
        let kind = ObjectKind::decode(read_u8(value, 25)?)?;
        if read_u8(value, 26)? != 0 {
            return Err(ObjectError::Unsupported);
        }
        AliasRecord::Forward(Alias {
            fixed: first,
            dataset: read_u64(value, 1)?,
            object: read_u64(value, 9)?,
            epoch: read_u64(value, 17)?,
            kind,
            created: read_u64(value, 27)?,
        })
    } else {
        AliasRecord::Reverse {
            dataset: first,
            object: u64::from_be_bytes(read_array(key, 10)?),
            epoch: u64::from_be_bytes(read_array(key, 18)?),
            fixed: read_u64(value, 1)?,
        }
    };
    let sound = match record {
        AliasRecord::Forward(alias) => {
            is_fixed_id(alias.fixed) && alias.epoch != 0 && alias.created != 0
        }
        AliasRecord::Reverse { epoch, fixed, .. } => is_fixed_id(fixed) && epoch != 0,
    };
    if sound {
        Ok(record)
    } else {
        Err(ObjectError::Corrupt)
    }
}

/// The forward record of `fixed` in `security`, decoded.
fn forward(
    store: &mut dyn PageStore,
    security: &BTree,
    fixed: u64,
) -> Result<Option<Alias>, ObjectError> {
    let key = alias_forward_key(fixed);
    match security.get(store, &key)? {
        Some(value) => match decode_alias_record(&key, &value)? {
            AliasRecord::Forward(alias) => Ok(Some(alias)),
            AliasRecord::Reverse { .. } => Err(ObjectError::Corrupt),
        },
        None => Ok(None),
    }
}

/// `Volume::commit`'s rule on a volume with the bit, however the security tree was written: the
/// alias records of `next` are those of `base`, unchanged, plus whole pairs created in
/// `generation`. Anything else is [`SlateError::HighWaterRewound`]. Only leaves the two trees do
/// not share are read, beside the internal nodes above the range.
pub(super) fn check_alias_commit(
    store: &mut dyn PageStore,
    base: &BTree,
    next: &BTree,
    generation: u64,
) -> Result<(), SlateError> {
    if base.root() == next.root() {
        return Ok(());
    }
    let (kept, found) = base.unshared_records(
        next,
        store,
        &[SECURITY_ALIAS_TAG],
        &[SECURITY_ALIAS_TAG + 1],
    )?;
    let mut kept = kept.iter().peekable();
    for record in &found {
        if kept.peek() == Some(&record) {
            kept.next();
            continue;
        }
        let paired = match decode_alias_record(&record.key, &record.value) {
            Ok(AliasRecord::Forward(alias)) => {
                alias.created == generation
                    && next.get(store, &alias.reverse_key())?.as_deref()
                        == Some(&alias.encode_reverse()[..])
            }
            Ok(AliasRecord::Reverse {
                dataset,
                object,
                epoch,
                fixed,
            }) => match next.get(store, &alias_forward_key(fixed))? {
                Some(value) => matches!(
                    decode_alias_record(&alias_forward_key(fixed), &value),
                    Ok(AliasRecord::Forward(alias))
                        if alias.names(dataset, object, epoch) && alias.created == generation
                ),
                None => false,
            },
            Err(_) => false,
        };
        if !paired {
            return Err(SlateError::HighWaterRewound);
        }
    }
    // A record of the base generation that is gone or was changed.
    if kept.next().is_some() {
        return Err(SlateError::HighWaterRewound);
    }
    Ok(())
}

/// Whether a failed read of the alias records is damage where a device error is retried: every
/// error but the device's own, which may pass.
const fn is_damage(error: &SlateError) -> bool {
    !matches!(error, SlateError::Io(_))
}

/// Whether an alias record of `security`, or a node on the way to one, is damaged: for a caller
/// that met corruption and cannot tell whose. Every alias record is read and decoded, one at a
/// time; pairs and targets are not compared. A device error is not damage.
pub(super) fn alias_records_damaged(store: &mut dyn PageStore, security: &BTree) -> bool {
    let mut cursor = match security.range(
        store,
        Bound::Included(&[SECURITY_ALIAS_TAG]),
        Bound::Excluded(&[SECURITY_ALIAS_TAG + 1]),
    ) {
        Ok(cursor) => cursor,
        Err(error) => return is_damage(&error),
    };
    loop {
        match cursor.next(store) {
            Ok(Some(record)) if decode_alias_record(&record.key, &record.value).is_ok() => {}
            Ok(Some(_)) => return true,
            Ok(None) => return false,
            Err(error) => return is_damage(&error),
        }
    }
}

impl ObjectReader<'_> {
    /// What the fixed ID `fixed` resolves to in this generation (see the module notes). An ID
    /// that can be no alias key, and any ID on a volume without the feature bit, is absent.
    ///
    /// Cost: found, one lookup each of the two records, then the walk from the target to its
    /// dataset's root, at most [`MAX_FOLDER_DEPTH`] steps. Absent, every reverse record of the
    /// volume, a record at a time: a reverse record that still names `fixed` is damage, not
    /// absence.
    pub fn resolve_alias(&mut self, fixed: u64) -> AliasLookup {
        match self.find_alias(fixed) {
            Ok(Some(alias)) => AliasLookup::Found(alias),
            Ok(None) => AliasLookup::Absent,
            Err(_) => {
                self.alias_damaged = true;
                AliasLookup::Damaged
            }
        }
    }

    /// [`ObjectReader::resolve_alias`]; any error is damage.
    fn find_alias(&mut self, fixed: u64) -> Result<Option<Alias>, ObjectError> {
        if !self.fixed_aliases || !is_fixed_id(fixed) {
            return Ok(None);
        }
        if let Some(alias) = forward(self.store, &self.security, fixed)? {
            self.check_alias(&alias)?;
            return Ok(Some(alias));
        }
        let mut cursor = self.security.range(
            self.store,
            Bound::Included(&[SECURITY_ALIAS_TAG, ALIAS_REVERSE]),
            Bound::Excluded(&[SECURITY_ALIAS_TAG + 1]),
        )?;
        while let Some(record) = cursor.next(self.store)? {
            match decode_alias_record(&record.key, &record.value)? {
                AliasRecord::Reverse { fixed: named, .. } if named != fixed => {}
                _ => return Err(ObjectError::Corrupt),
            }
        }
        Ok(None)
    }

    /// The alias whose target is the incarnation `(object, epoch)` of `dataset`, by its reverse
    /// record; any error, a forward record missing or disagreeing included, is damage. Without a
    /// reverse record the answer is `None` even if a forward record names the target: finding that
    /// would take a scan of every forward record on each removal. A lost reverse record is found by
    /// the next lookup of its fixed ID, the next open or the scrub. Commit refuses to lose one, so
    /// it takes a raw write of the disk or an engine bug.
    fn alias_of(
        &mut self,
        dataset: u64,
        object: u64,
        epoch: u64,
    ) -> Result<Option<Alias>, ObjectError> {
        let key = alias_reverse_key(dataset, object, epoch);
        let Some(value) = self.security.get(self.store, &key)? else {
            return Ok(None);
        };
        let AliasRecord::Reverse { fixed, .. } = decode_alias_record(&key, &value)? else {
            return Err(ObjectError::Corrupt);
        };
        forward(self.store, &self.security, fixed)?
            .filter(|alias| alias.names(dataset, object, epoch))
            .map(Some)
            .ok_or(ObjectError::Corrupt)
    }

    /// Checks everything a decoded forward record must agree with: its age, its reverse record
    /// and its target.
    fn check_alias(&mut self, alias: &Alias) -> Result<(), ObjectError> {
        if alias.created > self.newest {
            return Err(ObjectError::Corrupt);
        }
        let reverse = self.security.get(self.store, &alias.reverse_key())?;
        if reverse.as_deref() != Some(&alias.encode_reverse()[..]) {
            return Err(ObjectError::Corrupt);
        }
        let target = self.alias_target(alias.dataset, alias.object, alias.epoch)?;
        if target.kind != alias.kind {
            return Err(ObjectError::Corrupt);
        }
        Ok(())
    }

    /// The object `(object, epoch)` of `dataset` if it may be an alias target: live, unfenced
    /// like every folder above it, and reached from the dataset's root folder through child
    /// entries (so neither a temporary nor an unlinked file). A missing or hidden object is
    /// [`ObjectError::NotFound`]; another epoch, or a fence, [`ObjectError::Stale`]. The walk
    /// does not depend on the reader's session.
    fn alias_target(
        &mut self,
        dataset: u64,
        object: u64,
        epoch: u64,
    ) -> Result<ObjectInfo, ObjectError> {
        let (info, data) = self.data(dataset)?;
        let target = self.record(&data, object)?.ok_or(ObjectError::NotFound)?;
        if target.epoch != epoch {
            return Err(ObjectError::Stale);
        }
        let mut at = target.clone();
        for _ in 0..=MAX_FOLDER_DEPTH {
            if self.fence(dataset, at.id, at.epoch)?.is_some() {
                return Err(ObjectError::Stale);
            }
            if at.parent == 0 {
                return if at.id == info.root_object {
                    Ok(target)
                } else {
                    Err(ObjectError::Corrupt)
                };
            }
            if !self.is_named(&data, &at)? {
                return Err(ObjectError::NotFound);
            }
            at = self
                .record(&data, at.parent)?
                .filter(|up| up.kind == ObjectKind::Folder)
                .ok_or(ObjectError::Corrupt)?;
        }
        Err(ObjectError::Corrupt)
    }

    /// Checks every alias record of this generation: each forward record as a lookup checks it,
    /// each reverse record against its forward record. Records are streamed, never collected.
    fn check_every_alias(&mut self) -> Result<(), ObjectError> {
        let mut cursor = self.security.range(
            self.store,
            Bound::Included(&[SECURITY_ALIAS_TAG]),
            Bound::Excluded(&[SECURITY_ALIAS_TAG + 1]),
        )?;
        while let Some(record) = cursor.next(self.store)? {
            match decode_alias_record(&record.key, &record.value)? {
                AliasRecord::Forward(alias) => self.check_alias(&alias)?,
                AliasRecord::Reverse {
                    dataset,
                    object,
                    epoch,
                    fixed,
                } => {
                    forward(self.store, &self.security, fixed)?
                        .filter(|alias| alias.names(dataset, object, epoch))
                        .ok_or(ObjectError::Corrupt)?;
                }
            }
        }
        Ok(())
    }
}

impl ObjectWriter<'_> {
    /// Binds the fixed ID `fixed` to the incarnation `(object, epoch)` of `dataset`, for the
    /// volume's life, in this transaction. The engine does not decide who may: it is a library
    /// call that no client request reaches.
    ///
    /// Refused, before anything is written: on a volume without the feature bit
    /// ([`ObjectError::Unsupported`]); a fixed ID of 0 or in the object ID range
    /// ([`ObjectError::InvalidName`]); a fixed ID that has an alias, or a target that has one
    /// ([`ObjectError::Conflict`]); a target that is missing, a temporary or an unlinked file
    /// ([`ObjectError::NotFound`]), of another epoch, or fenced or below a fenced folder
    /// ([`ObjectError::Stale`]). Damaged alias state is [`ObjectError::Corrupt`], and
    /// [`ObjectWriter::is_inconsistent`] says so.
    pub fn create_alias(
        &mut self,
        fixed: u64,
        dataset: u64,
        object: u64,
        epoch: u64,
    ) -> Result<Alias, ObjectError> {
        self.guarded(|w| w.create_alias_inner(fixed, dataset, object, epoch))
    }

    fn create_alias_inner(
        &mut self,
        fixed: u64,
        dataset: u64,
        object: u64,
        epoch: u64,
    ) -> Result<Alias, ObjectError> {
        if !self.fixed_aliases {
            return Err(ObjectError::Unsupported);
        }
        if !is_fixed_id(fixed) {
            return Err(ObjectError::InvalidName);
        }
        match self.reader().find_alias(fixed) {
            Ok(None) => {}
            Ok(Some(_)) => return Err(ObjectError::Conflict),
            Err(_) => return Err(self.alias_damage()),
        }
        let target = self.reader().alias_target(dataset, object, epoch)?;
        self.refuse_alias_target(&target)?;
        let alias = Alias {
            fixed,
            dataset,
            object,
            epoch,
            kind: target.kind,
            created: self.generation(),
        };
        let mut security = *self.security;
        self.put(
            &mut security,
            &alias_forward_key(fixed),
            &alias.encode_forward(),
        )?;
        self.put(&mut security, &alias.reverse_key(), &alias.encode_reverse())?;
        *self.security = security;
        Ok(alias)
    }

    /// Refuses ([`ObjectError::Conflict`]) if a reverse record names `info` as an alias's target; a
    /// pair that cannot be read or does not agree is damage. One lookup when none does
    /// ([`ObjectReader::alias_of`] says what that misses). Nothing is read on a volume
    /// without the feature bit.
    pub(super) fn refuse_alias_target(&mut self, info: &ObjectInfo) -> Result<(), ObjectError> {
        if !self.fixed_aliases || self.faults.targets_unpinned() {
            return Ok(());
        }
        match self.reader().alias_of(info.dataset, info.id, info.epoch) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(ObjectError::Conflict),
            Err(_) => Err(self.alias_damage()),
        }
    }

    /// Defence in depth where a fence is written: a removal or replacement of an alias's target was
    /// refused before it wrote, and a temporary is never a target, so any reverse record here is
    /// damage, and so is a node that fails its checks. Only a device error is an ordinary error: the
    /// fence is not written, and a session end or cleanup tries again.
    pub(super) fn fence_no_alias_target(&mut self, info: &ObjectInfo) -> Result<(), ObjectError> {
        if !self.fixed_aliases || self.faults.targets_unpinned() {
            return Ok(());
        }
        let key = alias_reverse_key(info.dataset, info.id, info.epoch);
        match self.security.get(self.store, &key) {
            Ok(None) => Ok(()),
            Err(error) if !is_damage(&error) => Err(error.into()),
            Ok(Some(_)) | Err(_) => Err(self.alias_damage()),
        }
    }

    /// Marks the alias state damaged if `error` is corruption that reaches the alias records.
    pub(super) fn note_alias_damage(&mut self, error: ObjectError) {
        if error == ObjectError::Corrupt
            && self.fixed_aliases
            && !self.alias_damaged
            && alias_records_damaged(self.store, self.security)
        {
            self.alias_damage();
        }
    }

    /// Marks the alias state damaged (the coordinator fails closed on it) and returns the error
    /// to report.
    fn alias_damage(&mut self) -> ObjectError {
        self.alias_damaged = true;
        self.inconsistent = true;
        ObjectError::Corrupt
    }
}

/// The open-time pass over the alias records, after `orphans.rs`'s over the orphan records and
/// before anyone is admitted: `Some(Corrupt)` when the alias state is damaged, a failed read
/// included, and the coordinator then opens failed closed. A volume without the feature bit is
/// not looked at. Cost: every alias record is read once, with two lookups and a walk for each
/// alias, through the page cache; memory does not grow with their number.
pub(super) fn check_alias_state<D: BlockDevice>(
    volume: &mut Volume<D>,
    names: &dyn NameCheck,
) -> Option<ObjectError> {
    if volume.selector().features.incompatible & INCOMPAT_FIXED_ALIASES == 0 {
        return None;
    }
    read_objects(volume, names, |reader| reader.check_every_alias())
        .err()
        .map(|_| ObjectError::Corrupt)
}

const _: () = assert!(ALIAS_FORWARD_KEY_BYTES == 10 && ALIAS_FORWARD_VALUE_BYTES == 35);
const _: () = assert!(ALIAS_REVERSE_KEY_BYTES == 26 && ALIAS_REVERSE_VALUE_BYTES == 9);
