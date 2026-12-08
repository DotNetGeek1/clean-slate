//! Encrypted extents on a volume with incompatible feature bit 0 (FS2, #546):
//! `docs/SLATEFS-CORE.md` sections 4 (security tag 0x03) and 5, and the #546 entry of its
//! amendment log.
//!
//! **What is sealed.** On a volume whose selector carries
//! [`INCOMPAT_ENCRYPTED_EXTENTS`](super::INCOMPAT_ENCRYPTED_EXTENTS) every extent's payload page
//! holds the XChaCha20-Poly1305 ciphertext of its 4 KiB, sealed by [`seal_extent`] (#536) under
//! a fresh random key for that extent alone; the extent's key record (security tag 0x03, key
//! the tag, the dataset ID and the extent ID, both big-endian, 17 bytes; value the #536
//! [`KeyRecord`], 118 bytes) holds the key wrapped under the dataset wrapping key of the
//! volume record's current key epoch, with both nonces and both tags. A key record is written
//! in the same transaction as its extent and removed in the same transaction as its extent
//! (a replaced page, a truncate, a remove, an orphan cleanup batch). No plaintext key is in
//! any node: the data tree holds extent records only, the security tree wrapped keys only.
//!
//! **What binds a ciphertext to its place.** The extent record's CRC-32C covers the stored
//! ciphertext and is checked first. Then the key record is looked up by (dataset, extent ID)
//! from the extent record, and [`open_extent`] authenticates the page with the data AAD built
//! from the volume UUID (the selector's), the dataset (the data tree's owner), the extent ID
//! (the extent record's), the object ID and the logical page index (both from the extent
//! record's *key*, so where the record sits, not what it says), the record version and the
//! algorithm; the wrapped key is authenticated with the wrap AAD (key epoch, volume UUID,
//! dataset, extent ID) under the wrapping key derived for (epoch, volume, dataset). A
//! ciphertext moved to another page index, object, dataset or volume, or a key record moved
//! to another extent ID, fails authentication; any failure is [`ObjectError::Corrupt`] and
//! no byte is returned, never zeroes.
//!
//! **What it does not bind.** The birth generation and the physical page are not in either
//! AAD (the #536 layouts are fixed). Someone who can write the raw disk can put back an older
//! extent of the same object and page together with its older key record, until that
//! record's epoch is destroyed (#536 item 8); within the core fault model the copy-on-write
//! tree's checked references prevent splicing one record in without rewriting the whole path.
//!
//! **Key epochs.** [`rotate_key_epoch`] re-wraps every key record under the next epoch in
//! bounded batches, each an ordinary transaction, then publishes the new epoch in the volume
//! record (refused unless every key record is already under it), then asks the key provider
//! to destroy the old epoch. Only the test provider's destruction is exercised: verified
//! destruction of an epoch secret is a later hardware and key-provider gate (section 5).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use clean_slate_block::BlockDevice;
use zeroize::Zeroizing;

use super::crypto::{
    open_extent, rewrap_key_record, seal_extent, CryptoError, EntropySource, ExtentIdentity,
    ExtentPlace, KeyProvider, KeyRecord, EXTENT_BYTES, KEY_BYTES,
};
use super::extents::Extent;
use super::geometry::{PageStore, PAGE_SIZE};
use super::objects::ObjectError;
use super::tree::BTree;
use super::volume::{write_volume_record, Volume};
use super::SlateError;

/// Security-tree tag of an extent key record (section 4).
pub const SECURITY_KEY_TAG: u8 = 0x03;
/// Bytes in a key record's key: the tag, the dataset ID and the extent ID.
pub const KEY_RECORD_KEY_BYTES: usize = 1 + 8 + 8;
/// The most key records one rotation batch re-wraps: 64 leaf paths of the security tree,
/// inside the transaction's metadata budget (the same bound as a 64-extent delete).
pub const MAX_ROTATION_BATCH: usize = 64;

/// The key record key of extent `extent` of `dataset`.
pub fn key_record_key(dataset: u64, extent: u64) -> [u8; KEY_RECORD_KEY_BYTES] {
    let mut key = [0u8; KEY_RECORD_KEY_BYTES];
    key[0] = SECURITY_KEY_TAG;
    key[1..9].copy_from_slice(&dataset.to_be_bytes());
    key[9..].copy_from_slice(&extent.to_be_bytes());
    key
}

/// The (dataset, extent ID) a key record key names, or `None` if it is not one.
pub(super) fn decode_key_record_key(key: &[u8]) -> Option<(u64, u64)> {
    if key.len() != KEY_RECORD_KEY_BYTES || key.first() != Some(&SECURITY_KEY_TAG) {
        return None;
    }
    let dataset = u64::from_be_bytes(key.get(1..9)?.try_into().ok()?);
    let extent = u64::from_be_bytes(key.get(9..)?.try_into().ok()?);
    Some((dataset, extent))
}

/// Decodes a key record value. Another version or algorithm is incompatible
/// ([`ObjectError::Unsupported`], as #542 item 2 treats unknown versions); any other failure
/// is [`ObjectError::Corrupt`].
pub(super) fn decode_key_record(value: &[u8]) -> Result<KeyRecord, ObjectError> {
    KeyRecord::decode(value).map_err(|error| match error {
        CryptoError::UnsupportedRecordVersion(_) | CryptoError::UnsupportedAlgorithm(_) => {
            ObjectError::Unsupported
        }
        _ => ObjectError::Corrupt,
    })
}

/// The key provider and entropy source of an encrypted volume, attached with
/// [`Volume::attach_keys`]. The engine asks the provider for an epoch's secret each time it
/// needs it and never stores it; neither the provider nor the source is shown by `Debug`.
pub struct ExtentKeys {
    provider: Box<dyn KeyProvider>,
    entropy: Box<dyn EntropySource>,
}

impl ExtentKeys {
    pub fn new(provider: Box<dyn KeyProvider>, entropy: Box<dyn EntropySource>) -> Self {
        Self { provider, entropy }
    }

    pub(super) fn provider(&self) -> &dyn KeyProvider {
        &*self.provider
    }

    /// Whether the provider hands out `epoch`'s secret now. The secret is copied into a
    /// buffer that is wiped when this returns.
    pub(super) fn has_epoch(&self, epoch: u32) -> Result<(), CryptoError> {
        let mut secret = Zeroizing::new([0u8; KEY_BYTES]);
        self.provider.volume_secret(epoch, &mut secret)
    }

    /// Seals `plaintext` (one page) as extent `extent` of `place` under `epoch`, returning the
    /// ciphertext page and the key record.
    pub(super) fn seal(
        &mut self,
        epoch: u32,
        identity: &ExtentIdentity,
        place: ExtentPlace,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, KeyRecord), ObjectError> {
        let plaintext: &[u8; EXTENT_BYTES] =
            plaintext.try_into().map_err(|_| ObjectError::Corrupt)?;
        let mut ciphertext = vec![0u8; EXTENT_BYTES];
        let sealed: &mut [u8; EXTENT_BYTES] = ciphertext
            .as_mut_slice()
            .try_into()
            .map_err(|_| ObjectError::Corrupt)?;
        let record = seal_extent(
            &*self.provider,
            epoch,
            &mut *self.entropy,
            identity,
            place,
            plaintext,
            sealed,
        )?;
        Ok((ciphertext, record))
    }

    fn rewrap(
        &mut self,
        epoch: u32,
        identity: &ExtentIdentity,
        record: &KeyRecord,
    ) -> Result<KeyRecord, CryptoError> {
        rewrap_key_record(&*self.provider, epoch, &mut *self.entropy, identity, record)
    }

    pub(super) fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError> {
        self.provider.destroy_epoch(epoch)
    }
}

impl fmt::Debug for ExtentKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtentKeys(<redacted>)")
    }
}

impl From<CryptoError> for ObjectError {
    /// Every crypto failure refuses the operation as corrupt: an authentication failure, a
    /// destroyed or unknown epoch, an unavailable provider or entropy source. The current
    /// security state cannot be established, so nothing is returned or written.
    fn from(_: CryptoError) -> Self {
        Self::Corrupt
    }
}

/// What a reader needs to open the extents of one volume.
#[derive(Clone, Copy)]
pub(super) struct Sealing<'k> {
    /// The volume carries feature bit 0: every extent is ciphertext with a key record.
    pub encrypted: bool,
    pub volume_uuid: [u8; 16],
    /// The attached provider, if any. Without one an encrypted extent is not opened
    /// ([`ObjectError::Unsupported`]).
    pub provider: Option<&'k dyn KeyProvider>,
}

impl Sealing<'_> {
    pub(super) const PLAIN: Sealing<'static> = Sealing {
        encrypted: false,
        volume_uuid: [0; 16],
        provider: None,
    };
}

/// The identity both AADs bind for extent `extent` of `dataset`.
pub(super) fn identity(volume_uuid: [u8; 16], dataset: u64, extent: u64) -> ExtentIdentity {
    ExtentIdentity {
        volume_uuid,
        dataset,
        extent,
    }
}

/// Turns the checked payload page `page` of `extent` (logical page `extent.index` of
/// `object` in `dataset`) into plaintext in place. A plain volume's page is plaintext already.
/// On an encrypted volume the key record is read from `security` and the page opened; a
/// missing or undecodable key record and any authentication failure are refused
/// ([`ObjectError::Corrupt`], [`ObjectError::Unsupported`] for another record version or
/// algorithm, or without a provider), and `page` is zeroed so no ciphertext or partial
/// plaintext is left for a caller that ignores the error.
pub(super) fn open_page(
    sealing: &Sealing<'_>,
    store: &mut dyn PageStore,
    security: &BTree,
    dataset: u64,
    object: u64,
    extent: &Extent,
    page: &mut [u8],
) -> Result<(), ObjectError> {
    if !sealing.encrypted {
        return Ok(());
    }
    let result = open_inner(sealing, store, security, dataset, object, extent, page);
    if result.is_err() {
        page.fill(0);
    }
    result
}

fn open_inner(
    sealing: &Sealing<'_>,
    store: &mut dyn PageStore,
    security: &BTree,
    dataset: u64,
    object: u64,
    extent: &Extent,
    page: &mut [u8],
) -> Result<(), ObjectError> {
    let provider = sealing.provider.ok_or(ObjectError::Unsupported)?;
    let value = security
        .get(store, &key_record_key(dataset, extent.id))?
        .ok_or(ObjectError::Corrupt)?;
    let record = decode_key_record(&value)?;
    let mut ciphertext = vec![0u8; PAGE_SIZE];
    ciphertext.copy_from_slice(page);
    let ciphertext: &[u8; EXTENT_BYTES] = ciphertext
        .as_slice()
        .try_into()
        .map_err(|_| ObjectError::Corrupt)?;
    let plaintext: &mut [u8; EXTENT_BYTES] = page.try_into().map_err(|_| ObjectError::Corrupt)?;
    open_extent(
        provider,
        &identity(sealing.volume_uuid, dataset, extent.id),
        ExtentPlace {
            object,
            page_index: extent.index,
        },
        &record,
        ciphertext,
        plaintext,
    )?;
    Ok(())
}

/// What [`rotate_key_epoch`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    /// The epoch the volume record named before.
    pub from: u32,
    /// The epoch it names now: `from + 1`.
    pub to: u32,
    /// Re-wrap transactions published (the publication of the new epoch not counted).
    pub batches: u64,
    /// Key records re-wrapped.
    pub rewrapped: u64,
    /// Key records found already under `to` (left by an interrupted rotation).
    pub already: u64,
}

/// Rotates the key epoch of `volume` from its current epoch e to e + 1 (section 5):
///
/// 1. refused before anything is written unless the volume is encrypted, writable, has keys
///    attached, and the provider already hands out e + 1;
/// 2. re-wraps every key record not yet under e + 1, at most `batch` (1 to
///    [`MAX_ROTATION_BATCH`]) per transaction, each an ordinary commit; the scan position is
///    kept in memory only, so after a crash a new call starts the scan again and skips the
///    records already under e + 1 (no new durable field, nothing to rewind);
/// 3. publishes e + 1 as the volume record's key epoch in a transaction of its own, which
///    first reads every key record again and refuses ([`SlateError::Corrupt`], nothing
///    written) if any is not under e + 1;
/// 4. only once that generation is durable, asks the provider to destroy e.
///
/// Key records wrapped under e that survive in retired pages and in the other selector's
/// trees can no longer be unwrapped once the provider destroyed e. With the test provider that
/// destruction only wipes an in-memory copy: verified destruction of an epoch secret is a
/// later hardware and key-provider gate.
pub fn rotate_key_epoch<D: BlockDevice>(
    volume: &mut Volume<D>,
    batch: usize,
) -> Result<Rotation, SlateError> {
    if !volume.selector().features.encrypted_extents() {
        return Err(SlateError::Unsupported);
    }
    let batch = batch.clamp(1, MAX_ROTATION_BATCH);
    let from = volume.volume_record().key_epoch;
    let to = from
        .checked_add(1)
        .ok_or(SlateError::Crypto(CryptoError::UnknownEpoch(u32::MAX)))?;
    volume
        .keys()
        .ok_or(SlateError::Unsupported)?
        .has_epoch(to)
        .map_err(SlateError::Crypto)?;
    let mut rotation = Rotation {
        from,
        to,
        ..Rotation::default()
    };
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let mut scanned = None;
        let mut done = false;
        let mut counts = (0u64, 0u64);
        volume.commit(|tx| {
            let mut parts = tx.parts();
            let uuid = parts.volume_uuid;
            let keys = parts.keys.as_deref_mut().ok_or(SlateError::Unsupported)?;
            let start = match &cursor {
                Some(last) => Bound::Excluded(last.as_slice()),
                None => Bound::Included(&[SECURITY_KEY_TAG][..]),
            };
            let end = [SECURITY_KEY_TAG + 1];
            let mut found = Vec::new();
            let mut range = parts
                .security
                .range(parts.store, start, Bound::Excluded(&end[..]))?;
            loop {
                let Some(record) = range.next(parts.store)? else {
                    done = true;
                    break;
                };
                let (dataset, extent) = decode_key_record_key(&record.key)
                    .ok_or(SlateError::Corrupt(super::Corruption::BadRecord))?;
                let key_record = KeyRecord::decode(&record.value).map_err(SlateError::Crypto)?;
                scanned = Some(record.key.clone());
                if key_record.wrapped.epoch == to {
                    counts.1 += 1;
                    continue;
                }
                found.push((dataset, extent, record.key, key_record));
                if found.len() == batch {
                    break;
                }
            }
            for (dataset, extent, key, record) in &found {
                let next = keys
                    .rewrap(to, &identity(uuid, *dataset, *extent), record)
                    .map_err(SlateError::Crypto)?;
                parts.security.insert(
                    parts.store,
                    parts.space,
                    parts.generation,
                    key,
                    &next.encode(),
                )?;
            }
            counts.0 = found.len() as u64;
            Ok(())
        })?;
        rotation.rewrapped += counts.0;
        rotation.already += counts.1;
        if counts.0 > 0 {
            rotation.batches += 1;
        }
        if scanned.is_some() {
            cursor = scanned;
        }
        if done {
            break;
        }
    }
    // Publish e + 1, refused unless every key record is under it.
    volume.commit(|tx| {
        let parts = tx.parts();
        let end = [SECURITY_KEY_TAG + 1];
        let mut range = parts.security.range(
            parts.store,
            Bound::Included(&[SECURITY_KEY_TAG][..]),
            Bound::Excluded(&end[..]),
        )?;
        while let Some(record) = range.next(parts.store)? {
            let key_record = KeyRecord::decode(&record.value).map_err(SlateError::Crypto)?;
            if key_record.wrapped.epoch != to {
                return Err(SlateError::Corrupt(super::Corruption::BadRecord));
            }
        }
        let next = super::VolumeRecord {
            key_epoch: to,
            ..*parts.record
        };
        write_volume_record(
            parts.store,
            parts.space,
            parts.security,
            parts.generation,
            parts.record,
            next,
        )
    })?;
    // The new epoch is durable: only now may e go.
    volume
        .keys_mut()
        .ok_or(SlateError::Unsupported)?
        .destroy_epoch(from)
        .map_err(SlateError::Crypto)?;
    Ok(rotation)
}

/// A deterministic entropy source for test fixtures only (feature `test-fixtures`): host
/// tests and the fixture keys of QEMU test disks. It is NOT a cryptographic generator: its
/// output is a fixed function of `seed` (SplitMix64), so two sources with one seed repeat each
/// other's nonces. Give every mount its own seed.
#[cfg(any(test, feature = "test-fixtures"))]
pub struct FixtureEntropy(u64);

#[cfg(any(test, feature = "test-fixtures"))]
impl FixtureEntropy {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl EntropySource for FixtureEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, super::crypto::EntropyError> {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            chunk.copy_from_slice(bytes.get(..chunk.len()).unwrap_or_default());
        }
        Ok(out.len())
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl fmt::Debug for FixtureEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureEntropy(<redacted>)")
    }
}

/// The fixture secret of key epoch `epoch` on test volumes (feature `test-fixtures`): a fixed,
/// public value, distinct per epoch. Host fixtures and QEMU test disks (#555) inject it
/// through [`super::crypto::FixtureKeyProvider`]; a volume keyed by it is not private
/// storage (section 5).
#[cfg(any(test, feature = "test-fixtures"))]
pub fn fixture_secret(epoch: u32) -> [u8; KEY_BYTES] {
    let mut secret = [0u8; KEY_BYTES];
    let tag = b"SlateFS fixture epoch secret ";
    secret[..tag.len()].copy_from_slice(tag);
    secret[KEY_BYTES - 4..].copy_from_slice(&epoch.to_le_bytes());
    secret
}

/// Fixture keys for a test volume (feature `test-fixtures`): a
/// [`super::crypto::FixtureKeyProvider`] holding [`fixture_secret`] for each of `epochs`, and a
/// [`FixtureEntropy`] seeded with `seed`.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn fixture_keys(epochs: &[u32], seed: u64) -> ExtentKeys {
    let mut provider = super::crypto::FixtureKeyProvider::new();
    for epoch in epochs {
        // A repeated epoch in the list is the caller's mistake; the first secret stands.
        let _ = provider.add_epoch(*epoch, &fixture_secret(*epoch));
    }
    ExtentKeys::new(Box::new(provider), Box::new(FixtureEntropy::new(seed)))
}
