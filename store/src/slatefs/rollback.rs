//! Rollback tests' engine calls (FS2, #546; `test-hooks` only, compiled out otherwise):
//! synthetic grant records (security tag 0x09, reserved for #487) and the test-only import of
//! an older data state. `docs/SLATEFS-CORE.md` section 4 ("Reserve the grant record tag and
//! exercise synthetic revocation records in rollback tests, without adding a production
//! persistent-grant API") and section 6 ("FS2 test-only older data-state import after ID
//! allocation, revocation or deletion proves the security high-water/fence doesn't rewind").
//!
//! **Grant records.** Key: the tag and the grant ID, big-endian (9 bytes). Value, field by
//! field in section 4's order: version u8 (1), dataset u64, object ID u64, epoch u64, grantee
//! identity u64, rights bitmask u64, revoked flag u8 (0 or 1); 42 bytes. Section 4 gives the
//! grantee identity no width, so it takes the default u64. Grant IDs come from the volume
//! record's grant-ID high-water, which is monotonic (#542 item 17), so an ID is never issued
//! twice. Every field is classified ([`SyntheticGrant::rewinds`]): the grant ID (the key),
//! dataset, object, epoch, grantee and rights are fixed once written; the revoked flag only
//! goes from 0 to 1. Because the record has no feature bit, no build but the store's own tests
//! may write one: `Volume::commit` of a build without `test-hooks` refuses a transaction whose
//! security tree holds any record tagged 0x09.
//!
//! **Import of an older data state.** [`ObjectWriter::import_older_state`] copies the records
//! of an older root of one dataset's data tree (all of them, or one key) over the current data
//! tree, in this transaction, and touches nothing else: no security record, no high-water, no
//! allocator state beyond the copy-on-write of the data tree. It is deliberately unvalidated
//! beyond the source check, so a test can bring back exactly the records an import must never
//! make usable again (an old incarnation, an extent whose key was removed) and show that the
//! current security state still refuses them. The source is checked in one place,
//! [`ObjectWriter::check_import_source`], by the source root's birth generation alone.

use alloc::vec::Vec;
use core::ops::Bound;

use super::codec::{read_u64, read_u8, PageRef};
use super::objects::{data_identity, ObjectError, ObjectReader, ObjectWriter};
use super::scrub::RECORD_VERSION;
use super::tree::BTree;

/// Security-tree tag of a grant record (section 4, reserved for #487).
pub const SECURITY_GRANT_TAG: u8 = 0x09;
/// Bytes in a grant record's key: the tag and the grant ID.
pub const GRANT_KEY_BYTES: usize = 1 + 8;
/// Bytes in a grant record's value.
pub const GRANT_VALUE_BYTES: usize = 1 + 8 * 5 + 1;
/// The most records one import copies.
const MAX_IMPORT_RECORDS: usize = 4096;

/// The key of grant `grant`.
pub fn grant_key(grant: u64) -> [u8; GRANT_KEY_BYTES] {
    let mut key = [0u8; GRANT_KEY_BYTES];
    key[0] = SECURITY_GRANT_TAG;
    key[1..].copy_from_slice(&grant.to_be_bytes());
    key
}

/// A synthetic grant record (tests only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticGrant {
    pub grant: u64,
    pub dataset: u64,
    pub object: u64,
    pub epoch: u64,
    pub grantee: u64,
    pub rights: u64,
    pub revoked: bool,
}

impl SyntheticGrant {
    pub fn encode(&self) -> [u8; GRANT_VALUE_BYTES] {
        let mut value = [0u8; GRANT_VALUE_BYTES];
        value[0] = RECORD_VERSION;
        value[1..9].copy_from_slice(&self.dataset.to_le_bytes());
        value[9..17].copy_from_slice(&self.object.to_le_bytes());
        value[17..25].copy_from_slice(&self.epoch.to_le_bytes());
        value[25..33].copy_from_slice(&self.grantee.to_le_bytes());
        value[33..41].copy_from_slice(&self.rights.to_le_bytes());
        value[41] = u8::from(self.revoked);
        value
    }

    /// Decodes the record of `grant`: another version is incompatible, anything else out of
    /// shape (a length, a revoked flag other than 0 or 1) corrupt.
    pub fn decode(grant: u64, value: &[u8]) -> Result<Self, ObjectError> {
        match value.first() {
            Some(&RECORD_VERSION) => {}
            Some(_) => return Err(ObjectError::Unsupported),
            None => return Err(ObjectError::Corrupt),
        }
        if value.len() != GRANT_VALUE_BYTES {
            return Err(ObjectError::Corrupt);
        }
        let revoked = match read_u8(value, 41)? {
            0 => false,
            1 => true,
            _ => return Err(ObjectError::Corrupt),
        };
        Ok(Self {
            grant,
            dataset: read_u64(value, 1)?,
            object: read_u64(value, 9)?,
            epoch: read_u64(value, 17)?,
            grantee: read_u64(value, 25)?,
            rights: read_u64(value, 33)?,
            revoked,
        })
    }

    /// Whether `self` may not replace `earlier` at the same key: every field but the revoked
    /// flag is fixed, and a revocation is never undone.
    pub const fn rewinds(&self, earlier: &SyntheticGrant) -> bool {
        self.grant != earlier.grant
            || self.dataset != earlier.dataset
            || self.object != earlier.object
            || self.epoch != earlier.epoch
            || self.grantee != earlier.grantee
            || self.rights != earlier.rights
            || (earlier.revoked && !self.revoked)
    }
}

impl ObjectReader<'_> {
    /// The synthetic grant `grant`, if there is one (tests only).
    pub fn grant_for_test(&mut self, grant: u64) -> Result<Option<SyntheticGrant>, ObjectError> {
        match self.security.get(self.store, &grant_key(grant))? {
            Some(value) => Ok(Some(SyntheticGrant::decode(grant, &value)?)),
            None => Ok(None),
        }
    }
}

impl ObjectWriter<'_> {
    /// Writes a new synthetic grant (tests only), its ID taken above the volume record's
    /// grant-ID high-water, which it raises in this transaction.
    pub fn grant_for_test(
        &mut self,
        dataset: u64,
        object: u64,
        epoch: u64,
        grantee: u64,
        rights: u64,
    ) -> Result<SyntheticGrant, ObjectError> {
        self.guarded(|w| {
            let mut record = *w.record;
            let id = record
                .grant_id_high_water
                .checked_add(1)
                .filter(|id| *id < u64::MAX)
                .ok_or(ObjectError::NoSpace)?;
            record.grant_id_high_water = id;
            w.set_record(record)?;
            let grant = SyntheticGrant {
                grant: id,
                dataset,
                object,
                epoch,
                grantee,
                rights,
                revoked: false,
            };
            w.put_grant(&grant)?;
            Ok(grant)
        })
    }

    /// Revokes the synthetic grant `grant` (tests only); [`ObjectError::NotFound`] if there is
    /// none.
    pub fn revoke_grant_for_test(&mut self, grant: u64) -> Result<SyntheticGrant, ObjectError> {
        self.guarded(|w| {
            let current = w
                .reader()
                .grant_for_test(grant)?
                .ok_or(ObjectError::NotFound)?;
            let revoked = SyntheticGrant {
                revoked: true,
                ..current
            };
            w.put_grant(&revoked)?;
            Ok(revoked)
        })
    }

    /// Writes `grant` as it stands (tests only), through the same rewind check as every grant
    /// write: refused ([`ObjectError::Corrupt`], nothing written) if it would change a fixed
    /// field or undo a revocation, or names a grant ID above the high-water.
    pub fn put_grant_for_test(&mut self, grant: &SyntheticGrant) -> Result<(), ObjectError> {
        self.guarded(|w| w.put_grant(grant))
    }

    fn put_grant(&mut self, grant: &SyntheticGrant) -> Result<(), ObjectError> {
        if grant.grant == 0 || grant.grant > self.record.grant_id_high_water {
            return Err(ObjectError::Corrupt);
        }
        if let Some(earlier) = self.reader().grant_for_test(grant.grant)? {
            if grant.rewinds(&earlier) {
                return Err(ObjectError::Corrupt);
            }
        }
        let mut security = *self.security;
        self.put(&mut security, &grant_key(grant.grant), &grant.encode())?;
        *self.security = security;
        Ok(())
    }

    /// Test-only import of an older data state (#546): copies the records of `source`, an
    /// older root of `dataset`'s data tree, over its current data tree in this transaction:
    /// every record, or only the record at `only`. Records of the current tree the source
    /// does not hold stay. Nothing else is written: no security record (high-waters,
    /// tombstones, key records, grants and the key epoch stay as they are), so whatever the
    /// import brings back is judged by the current security state. Returns the number of
    /// records copied.
    ///
    /// The source is checked once, by [`ObjectWriter::check_import_source`], before anything
    /// is read from it; then every record is read before the first write, so a source whose
    /// pages were reused since (a node that fails its checks) is refused with nothing
    /// written. More than 4,096 records is [`ObjectError::TooLarge`]; a missing `only` key is
    /// [`ObjectError::NotFound`].
    pub fn import_older_state(
        &mut self,
        dataset: u64,
        source: PageRef,
        only: Option<&[u8]>,
    ) -> Result<u64, ObjectError> {
        self.guarded(|w| {
            w.check_import_source(&source)?;
            let older = BTree::open(data_identity(dataset)?, source)?;
            let (info, mut data) = w.reader().data(dataset)?;
            let mut records = Vec::new();
            match only {
                Some(key) => {
                    let value = older
                        .get(&mut *w.store, key)?
                        .ok_or(ObjectError::NotFound)?;
                    records.push((key.to_vec(), value));
                }
                None => {
                    let mut cursor =
                        older.range(&mut *w.store, Bound::Unbounded, Bound::Unbounded)?;
                    while let Some(record) = cursor.next(&mut *w.store)? {
                        if records.len() == MAX_IMPORT_RECORDS {
                            return Err(ObjectError::TooLarge);
                        }
                        records.push((record.key, record.value));
                    }
                }
            }
            for (key, value) in &records {
                w.put(&mut data, key, value)?;
            }
            w.store_data(&info, &data)?;
            Ok(records.len() as u64)
        })
    }

    /// The one check an import makes of its source: the birth generation of the source root,
    /// which must be a generation this volume already published (1 to the base generation);
    /// anything else is [`ObjectError::InvalidName`] (v2 InvalidRequest), before anything is
    /// read. Copy-on-write gives a data tree's root a new birth on every change, so the birth
    /// generation names the committed state the source is. A rule that refuses sources by age
    /// (the #683 proposal's fence floor, not adopted) would be one more comparison here, and
    /// every import goes through this function.
    pub fn check_import_source(&self, source: &PageRef) -> Result<(), ObjectError> {
        if source.generation == 0 || source.generation >= self.generation() {
            return Err(ObjectError::InvalidName);
        }
        Ok(())
    }
}

const _: () = assert!(GRANT_VALUE_BYTES == 42);
