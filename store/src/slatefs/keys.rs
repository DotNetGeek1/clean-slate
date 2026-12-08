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
//! **Key epochs.** The volume record names the current epoch e; only a rotation's publication
//! moves it, by one (`Volume::commit` refuses any other change, however written). A rotation
//! (`rotate_key_epoch_step`, tests only until a platform key provider exists and rotation runs
//! as the coordinator's housekeeping) seals every new extent under e + 1 from its first step,
//! re-wraps the key records under e in bounded steps, publishes e + 1, then asks the provider to
//! destroy e. Every epoch below the current one is asked for again at every attach and by
//! `Volume::finish_epoch_retirement`, so a destruction a crash or a provider failure interrupted
//! is not forgotten. Only the test provider's destruction is exercised: verified destruction of
//! an epoch secret is a later hardware and key-provider gate (section 5).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
#[cfg(feature = "test-hooks")]
use core::ops::Bound;

#[cfg(feature = "test-hooks")]
use clean_slate_block::BlockDevice;
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "test-hooks")]
use super::crypto::rewrap_key_record;
use super::crypto::{
    open_extent, seal_extent, CryptoError, EntropySource, ExtentIdentity, ExtentPlace, KeyProvider,
    KeyRecord, EXTENT_BYTES, KEY_BYTES,
};
use super::extents::Extent;
use super::geometry::{PageStore, PAGE_SIZE};
use super::objects::ObjectError;
use super::tree::BTree;
#[cfg(feature = "test-hooks")]
use super::volume::{step_key_epoch, Volume};
use super::SlateError;

/// Security-tree tag of an extent key record (section 4).
pub const SECURITY_KEY_TAG: u8 = 0x03;
/// Bytes in a key record's key: the tag, the dataset ID and the extent ID.
pub const KEY_RECORD_KEY_BYTES: usize = 1 + 8 + 8;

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

    #[cfg(feature = "test-hooks")]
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

/// One page of plaintext, wiped when dropped (#546 review: no plaintext left in freed memory
/// by the engine's own scratch buffers). The `zeroize` crate here has no `alloc` support, so
/// the page is a `Vec` wiped through `Zeroize` for `[u8]` in `Drop`.
pub(super) struct PlainPage(Vec<u8>);

impl PlainPage {
    pub(super) fn new() -> Self {
        Self(vec![0u8; PAGE_SIZE])
    }
}

impl core::ops::Deref for PlainPage {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::DerefMut for PlainPage {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for PlainPage {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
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

/// Key records the retirement probe reads at each end of the key-record range (#546
/// re-review).
pub(super) const RETIREMENT_PROBE: usize = 32;

/// A bounded sanity check before any epoch below `current` is destroyed (destruction cannot be
/// undone): the first and the last [`RETIREMENT_PROBE`] key records are read, and one wrapped
/// under an epoch below `current` refuses (`Corrupt`, nothing retired). Why the ends: a rotation
/// sweeps in key order from the start, so an interrupted one leaves its not yet re-wrapped
/// records (the oldest epoch) as a suffix of the range, whose last records this reads; the
/// start catches a range that was never swept at all. It is a sanity check, not proof: a
/// record under an older epoch between the two windows (for example behind more than
/// [`RETIREMENT_PROBE`] keys sealed under the new epoch at the end of the range during the
/// rotation) is not seen. The full check is the scrub's `KeyEpochOutOfRange`. The volume
/// record's key epoch moves only through a rotation's publication (`Volume::commit`), so this
/// guards against a record changed outside the engine, such as a raw write to the disk.
pub(super) fn probe_before_retirement(
    store: &mut dyn PageStore,
    security: &BTree,
    current: u32,
) -> Result<(), SlateError> {
    let below = |value: &[u8]| -> Result<bool, SlateError> {
        let record = KeyRecord::decode(value).map_err(SlateError::Crypto)?;
        Ok(record.wrapped.epoch < current)
    };
    let refused = SlateError::Corrupt(super::Corruption::BadRecord);
    let start = [SECURITY_KEY_TAG];
    let end = [SECURITY_KEY_TAG + 1];
    let mut cursor = security.range(
        store,
        core::ops::Bound::Included(&start[..]),
        core::ops::Bound::Excluded(&end[..]),
    )?;
    for _ in 0..RETIREMENT_PROBE {
        let Some(record) = cursor.next(store)? else {
            return Ok(());
        };
        if below(&record.value)? {
            return Err(refused);
        }
    }
    // Backwards from the last key record: every key record key is 17 bytes.
    let mut key = [0xffu8; KEY_RECORD_KEY_BYTES];
    key[0] = SECURITY_KEY_TAG;
    for _ in 0..RETIREMENT_PROBE {
        let Some(record) = security.floor(store, &key)? else {
            return Ok(());
        };
        if record.key.first() != Some(&SECURITY_KEY_TAG) {
            return Ok(());
        }
        if below(&record.value)? {
            return Err(refused);
        }
        let Some(previous) = decode_key_record_key(&record.key).and_then(|(dataset, extent)| {
            let at = (u128::from(dataset) << 64 | u128::from(extent)).checked_sub(1)?;
            Some(key_record_key((at >> 64) as u64, at as u64))
        }) else {
            return Ok(());
        };
        key = previous;
    }
    Ok(())
}
/// The epochs below `current` the provider is asked to destroy (#546): every one of them, one
/// call each. Destruction is idempotent; an epoch already destroyed, or one the provider never
/// held ([`CryptoError::UnknownEpoch`]), counts as retired. Any other answer is returned.
pub(super) fn retire_epochs_below(keys: &mut ExtentKeys, current: u32) -> Result<(), CryptoError> {
    for epoch in 0..current {
        match keys.destroy_epoch(epoch) {
            Ok(()) | Err(CryptoError::UnknownEpoch(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A key rotation under way on one mount (#546; in memory only). From the step that starts it,
/// every extent the volume seals is sealed under `to`, and the sweep re-wraps every key record
/// under `from` it passes; see [`rotate_key_epoch_step`] for why that leaves none behind.
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
#[derive(Clone, Debug)]
pub(super) struct RotationState {
    pub(super) from: u32,
    pub(super) to: u32,
    /// The last key the sweep passed; `None` before the first step.
    cursor: Option<Vec<u8>>,
    /// The sweep reached the end of the key records: the next step publishes.
    swept: bool,
    batches: u64,
    rewrapped: u64,
    already: u64,
}

/// The most key records one rotation step reads (#546): a step is one transaction and its
/// reads are bounded too, also when most records it meets are already under the new epoch.
#[cfg(feature = "test-hooks")]
pub const ROTATION_SCAN_LIMIT: usize = 256;

/// The most key records one rotation step re-wraps: 64 leaf paths of the security tree,
/// inside the transaction's metadata budget (the same bound as a 64-extent delete).
#[cfg(feature = "test-hooks")]
pub const MAX_ROTATION_BATCH: usize = 64;

/// What a whole rotation did.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    /// The epoch the volume record named before.
    pub from: u32,
    /// The epoch it names now: `from + 1`.
    pub to: u32,
    /// Sweep transactions that re-wrapped at least one record.
    pub batches: u64,
    /// Key records re-wrapped.
    pub rewrapped: u64,
    /// Key records the sweep found already under `to` (sealed during the rotation, or left
    /// re-wrapped by an interrupted one).
    pub already: u64,
}

/// What one [`rotate_key_epoch_step`] did.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStep {
    /// One sweep transaction: key records read (at most [`ROTATION_SCAN_LIMIT`]) and
    /// re-wrapped (at most the batch).
    Swept { scanned: u64, rewrapped: u64 },
    /// The sweep was complete: the new epoch was published and the old one destroyed.
    Published(Rotation),
}

/// One bounded step of a key rotation from the volume record's epoch e to e + 1 (section 5;
/// **tests only**, `test-hooks`: until a platform key provider exists and rotation runs as the
/// coordinator's housekeeping, no other build can rotate). Call it until it returns
/// [`RotationStep::Published`]. Each call is at most one ordinary transaction:
///
/// 1. The first call checks the volume is encrypted and writable with keys attached, that the
///    provider hands out e + 1, and asks the provider to destroy every epoch below e (a
///    retirement a crash or a provider failure interrupted); then it records the rotation in
///    memory. From that moment every extent this volume seals is sealed under e + 1.
/// 2. Sweep steps read at most [`ROTATION_SCAN_LIMIT`] key records in key order from the
///    in-memory cursor and re-wrap those under e (at most `batch`, 1 to
///    [`MAX_ROTATION_BATCH`]); a record under another epoch than e or e + 1 is refused
///    (`Corrupt`, nothing written). The cursor advances only with a step that succeeded.
/// 3. Once a step reached the end, the next one publishes e + 1 (the engine-private key-epoch
///    step: the public setter and raw writes cannot move the key epoch) and then asks the
///    provider to destroy e. A refusal there is returned with e + 1 published;
///    [`super::Volume::finish_epoch_retirement`] or the next attach asks again.
///
/// **Why no key under e is left at the publication.** From step 1 on, nothing on this mount
/// writes a key record under e: seals use e + 1 and re-wraps write e + 1. Key records never
/// move (their key is the dataset and the extent ID). So every key under e at the publication
/// already existed when step 1 ran, and the sweep, which visits every key in key order from the
/// start to the end, re-wrote it when it passed it (a key deleted meanwhile is simply gone). No
/// full scan is needed in the publishing transaction. The argument needs every write of the
/// rotation's life to go through this mount: a new mount, a reopen and a poisoned writer all
/// drop the in-memory rotation, and the next call starts the sweep again from the beginning.
#[cfg(feature = "test-hooks")]
pub fn rotate_key_epoch_step<D: BlockDevice>(
    volume: &mut Volume<D>,
    batch: usize,
) -> Result<RotationStep, SlateError> {
    if !volume.selector().features.encrypted_extents() {
        return Err(SlateError::Unsupported);
    }
    let batch = batch.clamp(1, MAX_ROTATION_BATCH);
    if volume.rotation.is_none() {
        let from = volume.volume_record().key_epoch;
        let to = from.checked_add(1).ok_or(SlateError::KeyEpochChange)?;
        let security = volume.security()?;
        probe_before_retirement(&mut volume.reader()?, &security, from)?;
        let keys = volume.keys_mut().ok_or(SlateError::Unsupported)?;
        keys.has_epoch(to).map_err(SlateError::Crypto)?;
        retire_epochs_below(keys, from).map_err(SlateError::Crypto)?;
        volume.rotation = Some(RotationState {
            from,
            to,
            cursor: None,
            swept: false,
            batches: 0,
            rewrapped: 0,
            already: 0,
        });
    }
    let state = volume
        .rotation
        .clone()
        .ok_or(SlateError::InternalInvariant)?;
    let result = if state.swept {
        publish(volume, &state)
    } else {
        sweep(volume, state, batch)
    };
    if volume.is_poisoned() {
        volume.rotation = None;
    }
    result
}

#[cfg(feature = "test-hooks")]
fn sweep<D: BlockDevice>(
    volume: &mut Volume<D>,
    mut state: RotationState,
    batch: usize,
) -> Result<RotationStep, SlateError> {
    let mut scanned = 0u64;
    let mut done = false;
    let mut last = None;
    let mut rewrapped = 0u64;
    let mut already = 0u64;
    volume.commit(|tx| {
        let mut parts = tx.parts();
        let uuid = parts.volume_uuid;
        let keys = parts.keys.as_deref_mut().ok_or(SlateError::Unsupported)?;
        let start = match &state.cursor {
            Some(key) => Bound::Excluded(key.as_slice()),
            None => Bound::Included(&[SECURITY_KEY_TAG][..]),
        };
        let end = [SECURITY_KEY_TAG + 1];
        let mut found = Vec::new();
        let mut range = parts
            .security
            .range(parts.store, start, Bound::Excluded(&end[..]))?;
        while (scanned as usize) < ROTATION_SCAN_LIMIT && found.len() < batch {
            let Some(record) = range.next(parts.store)? else {
                done = true;
                break;
            };
            scanned += 1;
            let (dataset, extent) = decode_key_record_key(&record.key)
                .ok_or(SlateError::Corrupt(super::Corruption::BadRecord))?;
            let key_record = KeyRecord::decode(&record.value).map_err(SlateError::Crypto)?;
            last = Some(record.key.clone());
            if key_record.wrapped.epoch == state.to {
                already += 1;
            } else if key_record.wrapped.epoch == state.from {
                found.push((dataset, extent, record.key, key_record));
            } else {
                return Err(SlateError::Corrupt(super::Corruption::BadRecord));
            }
        }
        for (dataset, extent, key, record) in &found {
            let next = keys
                .rewrap(state.to, &identity(uuid, *dataset, *extent), record)
                .map_err(SlateError::Crypto)?;
            parts.security.insert(
                parts.store,
                parts.space,
                parts.generation,
                key,
                &next.encode(),
            )?;
        }
        rewrapped = found.len() as u64;
        Ok(())
    })?;
    if last.is_some() {
        state.cursor = last;
    }
    state.swept = done;
    state.rewrapped += rewrapped;
    state.already += already;
    if rewrapped > 0 {
        state.batches += 1;
    }
    volume.rotation = Some(state);
    Ok(RotationStep::Swept { scanned, rewrapped })
}

#[cfg(feature = "test-hooks")]
fn publish<D: BlockDevice>(
    volume: &mut Volume<D>,
    state: &RotationState,
) -> Result<RotationStep, SlateError> {
    volume.commit(|tx| {
        let to = step_key_epoch(tx.parts())?;
        if to != state.to {
            return Err(SlateError::InternalInvariant);
        }
        Ok(())
    })?;
    volume.rotation = None;
    // The new epoch is durable: only now may e go.
    let security = volume.security()?;
    probe_before_retirement(&mut volume.reader()?, &security, state.to)?;
    let keys = volume.keys_mut().ok_or(SlateError::Unsupported)?;
    retire_epochs_below(keys, state.to).map_err(SlateError::Crypto)?;
    Ok(RotationStep::Published(Rotation {
        from: state.from,
        to: state.to,
        batches: state.batches,
        rewrapped: state.rewrapped,
        already: state.already,
    }))
}

/// A whole rotation (tests only): [`rotate_key_epoch_step`] until it publishes.
#[cfg(feature = "test-hooks")]
pub fn rotate_key_epoch<D: BlockDevice>(
    volume: &mut Volume<D>,
    batch: usize,
) -> Result<Rotation, SlateError> {
    loop {
        if let RotationStep::Published(rotation) = rotate_key_epoch_step(volume, batch)? {
            return Ok(rotation);
        }
    }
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
