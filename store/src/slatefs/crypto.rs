//! Extent encryption, key epochs and the key provider interface (FS2, #536).
//!
//! The contract is `docs/SLATEFS-CORE.md` section 5 and the security-tree key record
//! (tag 0x03) of section 4. This module is self-contained: it knows nothing of trees,
//! pages on disk or the commit protocol, and nothing calls it yet (encrypted volumes are
//! still refused at mount until #546).
//!
//! Every 4 KiB extent has its own random 256-bit key. The page is sealed with
//! XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`): the ciphertext stays exactly
//! [`EXTENT_BYTES`] long and the random 24-byte nonce and 16-byte tag go to the caller,
//! for the key record. The extent key is wrapped, with its own random nonce and tag, by a
//! per-dataset wrapping key derived with HKDF-SHA256 (RustCrypto `hkdf`, `sha2`) from the
//! volume secret for a numbered key epoch. The secret comes from a [`KeyProvider`]; it is
//! never derived or stored here.
//!
//! # Byte layouts (format decisions pinned by golden vectors)
//!
//! Integers are little-endian. Each label is written as a u8 length then its ASCII bytes,
//! and every other field has a fixed width, so no two distinct inputs encode alike.
//!
//! - Data AAD (69 bytes): `20, "SlateFS1 extent data"`, volume UUID (16), dataset ID
//!   u64, extent ID u64, logical object ID u64, logical page index u64.
//! - Wrap AAD (57 bytes): `24, "SlateFS1 extent key wrap"`, volume UUID (16), dataset ID
//!   u64, extent ID u64.
//! - Wrapping key: HKDF-SHA256 with no salt (RFC 5869: a string of 32 zero bytes),
//!   input keying material the 32-byte volume secret for the epoch, 32 bytes of output,
//!   and info (54 bytes) `29, "SlateFS1 dataset wrapping key"`, volume UUID (16),
//!   dataset ID u64. The dataset identity is the volume UUID with the dataset ID.
//! - Key record value ([`KEY_RECORD_BYTES`] = 118): schema version u8 (1), algorithm u8
//!   ([`ALGORITHM_XCHACHA20_POLY1305`] = 1), key epoch u32, wrap nonce (24), wrapped
//!   extent key (32) then its tag (16), data nonce (24), data tag (16).
//!
//! Randomness is drawn from an [`EntropySource`] in this order by [`seal_extent`]:
//! extent key (32 bytes), data nonce (24), wrap nonce (24). A source that fails, returns
//! fewer bytes than asked, or returns all zeroes is an error; nothing falls back to a
//! fixed nonce or key.
//!
//! # Key material
//!
//! Extent keys, volume secrets and derived wrapping keys live in `Zeroizing` buffers and
//! are wiped when dropped; the AEAD wipes its key copy and its Poly1305 state on drop.
//! None of them implements a `Debug` that shows bytes, and no error carries key bytes.
//! The HMAC state inside `hkdf` 0.12 (which holds the pseudorandom key) has no zeroize
//! support and is not wiped.
//!
//! Decryption checks the tag before releasing any plaintext. On any failure the output
//! buffer is overwritten with zeroes and the call returns an error: the zeroes are never
//! handed out as data.

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Bytes in one extent: plaintext and ciphertext are both exactly this long.
pub const EXTENT_BYTES: usize = 4096;
/// Bytes in an extent key, a wrapping key and a volume secret.
pub const KEY_BYTES: usize = 32;
/// Bytes in an XChaCha20-Poly1305 nonce.
pub const NONCE_BYTES: usize = 24;
/// Bytes in a Poly1305 tag.
pub const TAG_BYTES: usize = 16;
/// Bytes in a wrapped extent key: the encrypted key followed by its tag.
pub const WRAPPED_KEY_BYTES: usize = KEY_BYTES + TAG_BYTES;
/// The key record's schema version (section 4: every security leaf value starts with it).
pub const KEY_RECORD_VERSION: u8 = 1;
/// Algorithm byte of a key record: XChaCha20-Poly1305 data and wrap, HKDF-SHA256 wrapping
/// key. The only algorithm in format v1.
pub const ALGORITHM_XCHACHA20_POLY1305: u8 = 1;
/// Bytes in an encoded key record value.
pub const KEY_RECORD_BYTES: usize =
    1 + 1 + 4 + NONCE_BYTES + WRAPPED_KEY_BYTES + NONCE_BYTES + TAG_BYTES;

/// Purpose label at the start of the data AAD.
pub const DATA_AAD_LABEL: &[u8] = b"SlateFS1 extent data";
/// Purpose label at the start of the wrap AAD.
pub const WRAP_AAD_LABEL: &[u8] = b"SlateFS1 extent key wrap";
/// Domain label at the start of the HKDF info for a dataset wrapping key.
pub const WRAPPING_KEY_LABEL: &[u8] = b"SlateFS1 dataset wrapping key";

/// Bytes in the data AAD.
pub const DATA_AAD_BYTES: usize = 1 + DATA_AAD_LABEL.len() + 16 + 8 * 4;
/// Bytes in the wrap AAD.
pub const WRAP_AAD_BYTES: usize = 1 + WRAP_AAD_LABEL.len() + 16 + 8 * 2;
/// Bytes in the HKDF info for a dataset wrapping key.
pub const WRAPPING_KEY_INFO_BYTES: usize = 1 + WRAPPING_KEY_LABEL.len() + 16 + 8;

// The length prefixes are single bytes.
const _: () = assert!(DATA_AAD_LABEL.len() < 256);
const _: () = assert!(WRAP_AAD_LABEL.len() < 256);
const _: () = assert!(WRAPPING_KEY_LABEL.len() < 256);

/// Everything an extent encryption, key wrap or key record decode can fail with. No
/// variant carries key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The entropy source failed, returned fewer bytes than asked, or returned all zeroes.
    EntropyUnavailable,
    /// The key provider has no secret for this epoch.
    UnknownEpoch(u32),
    /// The epoch's secret was destroyed; nothing wrapped under it can be unwrapped.
    EpochDestroyed(u32),
    /// The key provider already holds (or held) a secret for this epoch.
    EpochExists(u32),
    /// The key provider could not answer (for example, the device holding it failed).
    ProviderUnavailable,
    /// A tag did not authenticate the ciphertext, nonce and AAD. No plaintext is released.
    AuthenticationFailed,
    /// The AEAD refused to encrypt. Unreachable for 4 KiB and 32-byte inputs; reported
    /// rather than assumed.
    EncryptionFailed,
    /// HKDF refused the output length. Unreachable for 32 bytes; reported rather than
    /// assumed.
    KeyDerivation,
    /// A key record value is not exactly [`KEY_RECORD_BYTES`] long.
    RecordLength(usize),
    /// A key record's schema version is not [`KEY_RECORD_VERSION`].
    UnsupportedRecordVersion(u8),
    /// A key record names an algorithm other than [`ALGORITHM_XCHACHA20_POLY1305`].
    UnsupportedAlgorithm(u8),
}

/// The entropy source failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyError;

/// A source of cryptographically secure random bytes (a platform RNG in production, a
/// scripted source in tests).
pub trait EntropySource {
    /// Fills the start of `out` with random bytes and returns how many it wrote. Writing
    /// fewer than `out.len()` is allowed; the caller treats it as a failure.
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError>;
}

/// Fills all of `out` from `entropy`, or fails. An all-zero result is refused: it is what
/// a stub or an unseeded source returns, and the chance of a real 24- or 32-byte draw
/// being zero is negligible.
fn draw<E: EntropySource + ?Sized>(entropy: &mut E, out: &mut [u8]) -> Result<(), CryptoError> {
    let filled = entropy
        .fill(out)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    if filled != out.len() || out.iter().all(|byte| *byte == 0) {
        return Err(CryptoError::EntropyUnavailable);
    }
    Ok(())
}

fn random_nonce<E: EntropySource + ?Sized>(
    entropy: &mut E,
) -> Result<[u8; NONCE_BYTES], CryptoError> {
    let mut nonce = [0u8; NONCE_BYTES];
    draw(entropy, &mut nonce)?;
    Ok(nonce)
}

/// The externally supplied secret for one key epoch. Wiped on drop; its `Debug` shows no
/// bytes.
pub struct VolumeSecret(Zeroizing<[u8; KEY_BYTES]>);

impl VolumeSecret {
    /// Takes ownership of `bytes`. The caller's copy of the array is its own to wipe.
    pub fn new(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn try_clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl fmt::Debug for VolumeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeSecret(<redacted>)")
    }
}

/// Hands out the volume secret for a key epoch, and destroys an epoch on request.
///
/// This is the only way a secret reaches the engine: the engine never derives a secret
/// from another, never stores one, and asks for it again each time it needs it.
pub trait KeyProvider {
    /// The secret for `epoch`, or [`CryptoError::UnknownEpoch`] /
    /// [`CryptoError::EpochDestroyed`].
    fn volume_secret(&self, epoch: u32) -> Result<VolumeSecret, CryptoError>;

    /// Destroys `epoch`'s secret: from now on [`KeyProvider::volume_secret`] refuses it.
    /// Destroying an already destroyed epoch succeeds.
    fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError>;
}

/// A key provider holding fixture secrets in memory, for host tests and test disks only.
///
/// It is not a secure provider: its secrets are whatever the test supplies, and
/// "destroying" an epoch only drops (and wipes) the in-memory copy. A volume keyed by it
/// is not private storage (section 5).
#[derive(Default)]
pub struct FixtureKeyProvider {
    secrets: BTreeMap<u32, VolumeSecret>,
    destroyed: BTreeSet<u32>,
}

impl FixtureKeyProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the fixture secret for `epoch`. Refuses an epoch that is already present or
    /// was destroyed: a destroyed epoch never comes back.
    pub fn add_epoch(&mut self, epoch: u32, secret: [u8; KEY_BYTES]) -> Result<(), CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Err(CryptoError::EpochDestroyed(epoch));
        }
        if self.secrets.contains_key(&epoch) {
            return Err(CryptoError::EpochExists(epoch));
        }
        self.secrets.insert(epoch, VolumeSecret::new(secret));
        Ok(())
    }
}

impl fmt::Debug for FixtureKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixtureKeyProvider")
            .field("epochs", &self.secrets.keys())
            .field("destroyed", &self.destroyed)
            .finish()
    }
}

impl KeyProvider for FixtureKeyProvider {
    fn volume_secret(&self, epoch: u32) -> Result<VolumeSecret, CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Err(CryptoError::EpochDestroyed(epoch));
        }
        self.secrets
            .get(&epoch)
            .map(VolumeSecret::try_clone)
            .ok_or(CryptoError::UnknownEpoch(epoch))
    }

    fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Ok(());
        }
        // Dropping the secret wipes it.
        self.secrets
            .remove(&epoch)
            .ok_or(CryptoError::UnknownEpoch(epoch))?;
        self.destroyed.insert(epoch);
        Ok(())
    }
}

/// One extent's random 256-bit data key. Wiped on drop; its `Debug` shows no bytes.
pub struct ExtentKey(Zeroizing<[u8; KEY_BYTES]>);

impl ExtentKey {
    /// A fresh key from `entropy`.
    pub fn generate<E: EntropySource + ?Sized>(entropy: &mut E) -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; KEY_BYTES]);
        draw(entropy, &mut key[..])?;
        Ok(Self(key))
    }

    /// A key with known bytes, for known-answer tests. The caller's copy of the array is
    /// its own to wipe.
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(Key::from_slice(&self.0[..]))
    }
}

impl fmt::Debug for ExtentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtentKey(<redacted>)")
    }
}

/// Where an extent lives: the fields both AADs bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentIdentity {
    pub volume_uuid: [u8; 16],
    pub dataset: u64,
    pub extent: u64,
}

/// Which logical page of which object an extent holds: bound by the data AAD only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentPlace {
    pub object: u64,
    pub page_index: u64,
}

/// The nonce and tag of one sealed extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSeal {
    pub nonce: [u8; NONCE_BYTES],
    pub tag: [u8; TAG_BYTES],
}

/// An extent key wrapped under the dataset wrapping key of `epoch`. Holds no plaintext key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    pub epoch: u32,
    pub nonce: [u8; NONCE_BYTES],
    /// The encrypted extent key followed by its tag.
    pub ciphertext: [u8; WRAPPED_KEY_BYTES],
}

/// The value of a security-tree key record (tag 0x03): everything needed to open one
/// extent given the key provider. The algorithm is always
/// [`ALGORITHM_XCHACHA20_POLY1305`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub wrapped: WrappedKey,
    pub data: DataSeal,
}

/// Writes `parts` back to back into `out`. The callers' part lengths sum to `out.len()` by
/// construction of the `*_BYTES` constants.
fn concat_into(out: &mut [u8], parts: &[&[u8]]) {
    let mut rest = out;
    for part in parts {
        let (head, tail) = rest.split_at_mut(part.len());
        head.copy_from_slice(part);
        rest = tail;
    }
}

fn data_aad(identity: &ExtentIdentity, place: ExtentPlace) -> [u8; DATA_AAD_BYTES] {
    let mut aad = [0u8; DATA_AAD_BYTES];
    concat_into(
        &mut aad,
        &[
            &[DATA_AAD_LABEL.len() as u8],
            DATA_AAD_LABEL,
            &identity.volume_uuid,
            &identity.dataset.to_le_bytes(),
            &identity.extent.to_le_bytes(),
            &place.object.to_le_bytes(),
            &place.page_index.to_le_bytes(),
        ],
    );
    aad
}

fn wrap_aad(identity: &ExtentIdentity) -> [u8; WRAP_AAD_BYTES] {
    let mut aad = [0u8; WRAP_AAD_BYTES];
    concat_into(
        &mut aad,
        &[
            &[WRAP_AAD_LABEL.len() as u8],
            WRAP_AAD_LABEL,
            &identity.volume_uuid,
            &identity.dataset.to_le_bytes(),
            &identity.extent.to_le_bytes(),
        ],
    );
    aad
}

fn wrapping_key_info(volume_uuid: &[u8; 16], dataset: u64) -> [u8; WRAPPING_KEY_INFO_BYTES] {
    let mut info = [0u8; WRAPPING_KEY_INFO_BYTES];
    concat_into(
        &mut info,
        &[
            &[WRAPPING_KEY_LABEL.len() as u8],
            WRAPPING_KEY_LABEL,
            volume_uuid,
            &dataset.to_le_bytes(),
        ],
    );
    info
}

/// The dataset wrapping key: HKDF-SHA256(secret for the epoch, no salt, dataset info).
fn wrapping_key(
    secret: &VolumeSecret,
    volume_uuid: &[u8; 16],
    dataset: u64,
) -> Result<Zeroizing<[u8; KEY_BYTES]>, CryptoError> {
    let mut okm = Zeroizing::new([0u8; KEY_BYTES]);
    Hkdf::<Sha256>::new(None, &secret.0[..])
        .expand(&wrapping_key_info(volume_uuid, dataset), &mut okm[..])
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(okm)
}

fn wrapping_cipher<P: KeyProvider + ?Sized>(
    provider: &P,
    epoch: u32,
    identity: &ExtentIdentity,
) -> Result<XChaCha20Poly1305, CryptoError> {
    let secret = provider.volume_secret(epoch)?;
    let key = wrapping_key(&secret, &identity.volume_uuid, identity.dataset)?;
    Ok(XChaCha20Poly1305::new(Key::from_slice(&key[..])))
}

/// Encrypts one extent under `key` with a fresh random nonce. `ciphertext` receives
/// exactly [`EXTENT_BYTES`]; the nonce and tag are returned for the key record.
pub fn encrypt_extent<E: EntropySource + ?Sized>(
    key: &ExtentKey,
    entropy: &mut E,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<DataSeal, CryptoError> {
    let nonce = random_nonce(entropy)?;
    ciphertext.copy_from_slice(plaintext);
    match key.cipher().encrypt_in_place_detached(
        XNonce::from_slice(&nonce),
        &data_aad(identity, place),
        ciphertext,
    ) {
        Ok(tag) => Ok(DataSeal {
            nonce,
            tag: tag.into(),
        }),
        Err(_) => {
            ciphertext.fill(0);
            Err(CryptoError::EncryptionFailed)
        }
    }
}

/// Decrypts one extent. The tag is checked over the ciphertext, nonce and AAD before any
/// plaintext is produced; on failure `plaintext` is overwritten with zeroes and the call
/// returns [`CryptoError::AuthenticationFailed`].
pub fn decrypt_extent(
    key: &ExtentKey,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    seal: &DataSeal,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    plaintext.copy_from_slice(ciphertext);
    key.cipher()
        .decrypt_in_place_detached(
            XNonce::from_slice(&seal.nonce),
            &data_aad(identity, place),
            plaintext,
            Tag::from_slice(&seal.tag),
        )
        .map_err(|_| {
            plaintext.fill(0);
            CryptoError::AuthenticationFailed
        })
}

/// Wraps `key` under the wrapping key of `epoch` for the extent's dataset, with a fresh
/// random nonce.
pub fn wrap_extent_key<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    key: &ExtentKey,
) -> Result<WrappedKey, CryptoError> {
    let cipher = wrapping_cipher(provider, epoch, identity)?;
    let nonce = random_nonce(entropy)?;
    let mut buffer = Zeroizing::new(*key.0);
    let tag = cipher
        .encrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &wrap_aad(identity),
            &mut buffer[..],
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut ciphertext = [0u8; WRAPPED_KEY_BYTES];
    concat_into(&mut ciphertext, &[&buffer[..], &tag]);
    Ok(WrappedKey {
        epoch,
        nonce,
        ciphertext,
    })
}

/// Unwraps an extent key with the wrapping key of `wrapped.epoch`. Fails if the provider
/// refuses that epoch or the tag does not authenticate.
pub fn unwrap_extent_key<P: KeyProvider + ?Sized>(
    provider: &P,
    identity: &ExtentIdentity,
    wrapped: &WrappedKey,
) -> Result<ExtentKey, CryptoError> {
    let cipher = wrapping_cipher(provider, wrapped.epoch, identity)?;
    let (encrypted, tag) = wrapped.ciphertext.split_at(KEY_BYTES);
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    key.copy_from_slice(encrypted);
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&wrapped.nonce),
            &wrap_aad(identity),
            &mut key[..],
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(ExtentKey(key))
}

/// Seals a new extent: generates its key, encrypts `plaintext` into `ciphertext` and wraps
/// the key under `epoch`. Returns the key record value to store. On failure `ciphertext`
/// is zeroed.
pub fn seal_extent<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<KeyRecord, CryptoError> {
    let result = ExtentKey::generate(entropy).and_then(|key| {
        let data = encrypt_extent(&key, entropy, identity, place, plaintext, ciphertext)?;
        let wrapped = wrap_extent_key(provider, epoch, entropy, identity, &key)?;
        Ok(KeyRecord { wrapped, data })
    });
    if result.is_err() {
        ciphertext.fill(0);
    }
    result
}

/// Opens an extent from its key record: unwraps the key, then decrypts. On any failure
/// `plaintext` is overwritten with zeroes and an error is returned.
pub fn open_extent<P: KeyProvider + ?Sized>(
    provider: &P,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    record: &KeyRecord,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    match unwrap_extent_key(provider, identity, &record.wrapped) {
        Ok(key) => decrypt_extent(&key, identity, place, &record.data, ciphertext, plaintext),
        Err(error) => {
            plaintext.fill(0);
            Err(error)
        }
    }
}

impl KeyRecord {
    /// The record value: see the module documentation for the layout.
    pub fn encode(&self) -> [u8; KEY_RECORD_BYTES] {
        let mut out = [0u8; KEY_RECORD_BYTES];
        concat_into(
            &mut out,
            &[
                &[KEY_RECORD_VERSION, ALGORITHM_XCHACHA20_POLY1305],
                &self.wrapped.epoch.to_le_bytes(),
                &self.wrapped.nonce,
                &self.wrapped.ciphertext,
                &self.data.nonce,
                &self.data.tag,
            ],
        );
        out
    }

    /// Decodes a record value strictly: exact length, known version and algorithm. Never
    /// panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_RECORD_BYTES {
            return Err(CryptoError::RecordLength(bytes.len()));
        }
        let mut fields = Fields(bytes);
        let [version] = fields.take()?;
        if version != KEY_RECORD_VERSION {
            return Err(CryptoError::UnsupportedRecordVersion(version));
        }
        let [algorithm] = fields.take()?;
        if algorithm != ALGORITHM_XCHACHA20_POLY1305 {
            return Err(CryptoError::UnsupportedAlgorithm(algorithm));
        }
        let epoch = u32::from_le_bytes(fields.take()?);
        let wrap_nonce = fields.take()?;
        let wrapped = fields.take()?;
        let data_nonce = fields.take()?;
        let data_tag = fields.take()?;
        Ok(Self {
            wrapped: WrappedKey {
                epoch,
                nonce: wrap_nonce,
                ciphertext: wrapped,
            },
            data: DataSeal {
                nonce: data_nonce,
                tag: data_tag,
            },
        })
    }
}

/// Reads fixed-width fields off the front of a byte slice.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let (field, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(CryptoError::RecordLength(KEY_RECORD_BYTES))?;
        self.0 = rest;
        Ok(*field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> alloc::vec::Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn range<const N: usize>(start: u8) -> [u8; N] {
        core::array::from_fn(|i| start + i as u8)
    }

    // RFC 5869 appendix A.1: shows the `hkdf` call shape used here is plain HKDF-SHA256.
    #[test]
    fn hkdf_sha256_matches_rfc5869_case_1() {
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&range::<13>(0)), &[0x0b; 22])
            .expand(&range::<10>(0xf0), &mut okm)
            .unwrap();
        assert_eq!(
            okm[..],
            unhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )[..]
        );
    }

    // The dataset wrapping key for the fixture used by `store/tests/slatefs_crypto.rs`,
    // computed independently (Python hmac/hashlib HKDF).
    #[test]
    fn wrapping_key_known_answer() {
        let info = wrapping_key_info(&range(0x10), 0x0102_0304_0506_0708);
        assert_eq!(
            info[..],
            unhex(
                "1d536c6174654653312064617461736574207772617070696e67206b6579\
                 101112131415161718191a1b1c1d1e1f0807060504030201"
            )[..]
        );
        let key = wrapping_key(
            &VolumeSecret::new(range(0xa0)),
            &range(0x10),
            0x0102_0304_0506_0708,
        )
        .unwrap();
        assert_eq!(
            key[..],
            unhex("d42511de1ab1b0f356e3060bc9d8be5346dc20e0c0686cddc509539de1c0f3a4")[..]
        );
    }

    #[test]
    fn aad_layouts_are_pinned() {
        let identity = ExtentIdentity {
            volume_uuid: range(0x10),
            dataset: 0x0102_0304_0506_0708,
            extent: 0x1112_1314_1516_1718,
        };
        let place = ExtentPlace {
            object: 0x2122_2324_2526_2728,
            page_index: 5,
        };
        assert_eq!(
            data_aad(&identity, place)[..],
            unhex(
                "14536c61746546533120657874656e742064617461\
                 101112131415161718191a1b1c1d1e1f0807060504030201\
                 181716151413121128272625242322210500000000000000"
            )[..]
        );
        assert_eq!(
            wrap_aad(&identity)[..],
            unhex(
                "18536c61746546533120657874656e74206b65792077726170\
                 101112131415161718191a1b1c1d1e1f0807060504030201\
                 1817161514131211"
            )[..]
        );
    }
}
