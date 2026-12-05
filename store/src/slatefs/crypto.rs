//! Extent encryption, key epochs and the key provider interface (FS2, #536).
//!
//! The contract is `docs/SLATEFS-CORE.md` section 5, the security-tree key record (tag
//! 0x03) of section 4, and the "FS2 extent encryption" entry of its amendment log. This
//! module is self-contained: it knows nothing of trees, pages on disk or the commit
//! protocol, and nothing calls it yet (encrypted volumes are still refused at mount until
//! #546).
//!
//! Every 4 KiB extent has its own random 256-bit key. The page is sealed with
//! XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`): the ciphertext stays exactly
//! [`EXTENT_BYTES`] long and the random 24-byte nonce and 16-byte tag go into the key
//! record. The extent key is wrapped, with its own random nonce and tag, by a per-dataset
//! wrapping key derived with HKDF-SHA256 (RustCrypto `hkdf`, `sha2`) from the volume secret
//! for a numbered key epoch. The secret comes from a [`KeyProvider`]; it is never derived
//! or stored here.
//!
//! The production surface is [`seal_extent`], [`open_extent`], [`rewrap_key_record`], the
//! [`KeyProvider`] and [`EntropySource`] traits and the [`KeyRecord`] codec. The
//! `test-fixtures` feature (the store's own tests only) adds [`FixtureKeyProvider`],
//! [`ExtentKey`] and the single-step encrypt, decrypt, wrap and unwrap calls.
//!
//! # Byte layouts (format v1, pinned by golden vectors)
//!
//! Integers are little-endian. Each label is written as a u8 length then its ASCII bytes;
//! every other field has a fixed width, so no two distinct inputs encode alike. "Version"
//! and "algorithm" are the key record's [`KEY_RECORD_VERSION`] and
//! [`ALGORITHM_XCHACHA20_POLY1305`], so a record relabelled to another version or
//! algorithm fails authentication, not only decoding.
//!
//! - Data AAD (71 bytes): `20, "SlateFS1 extent data"`, version u8, algorithm u8, volume
//!   UUID (16), dataset ID u64, extent ID u64, logical object ID u64, logical page index
//!   u64.
//! - Wrap AAD (63 bytes): `24, "SlateFS1 extent key wrap"`, version u8, algorithm u8, key
//!   epoch u32, volume UUID (16), dataset ID u64, extent ID u64.
//! - Wrapping key: HKDF-SHA256 with no salt (RFC 5869: 32 zero bytes), the 32-byte volume
//!   secret for the epoch as input keying material, 32 bytes of output, and info
//!   (58 bytes) `29, "SlateFS1 dataset wrapping key"`, key epoch u32, volume UUID (16),
//!   dataset ID u64. The dataset identity is the volume UUID with the dataset ID.
//! - Key record value ([`KEY_RECORD_BYTES`] = 118): version u8 (1), algorithm u8 (1), key
//!   epoch u32, wrap nonce (24), wrapped extent key (32) then its tag (16), data nonce (24),
//!   data tag (16).
//!
//! Algorithm 1 means XChaCha20-Poly1305 for data and wrap with an HKDF-SHA256 wrapping key.
//! A future algorithm must use new labels as well as a new algorithm byte.
//!
//! # What the encryption does and does not promise
//!
//! The AEAD gives confidentiality and per-extent authenticity: an extent opens only under
//! the volume, dataset, extent, object and page it was sealed for. It does not give
//! file-level integrity or freshness. Someone who can write the raw disk can put back an
//! older extent of the same object and page together with its older key record, and it
//! will open, until the epoch that wrapped it is destroyed. Freshness is the engine's job
//! (checked tree references), not this module's. The caller must allocate
//! `identity.extent` freshly, above the durable extent-ID high-water, for every seal.
//!
//! # Randomness
//!
//! [`seal_extent`] draws, in order, the extent key (32 bytes), the data nonce (24) and the
//! wrap nonce (24); [`rewrap_key_record`] draws one wrap nonce. A source that fails, returns
//! fewer bytes than asked or returns all zeroes is an error, and so is a draw that repeats
//! another draw of the same seal (a stuck source). Nothing falls back to a fixed nonce or
//! key. These checks only catch gross failures: the platform [`EntropySource`] must run its
//! own health tests.
//!
//! # Key material
//!
//! Extent keys, volume secrets and derived wrapping keys are written into `Zeroizing`
//! buffers created in place and wiped when dropped; the AEAD wipes its key copy and its
//! Poly1305 state on drop. Nothing that holds key bytes has a `Debug` that shows them, and
//! no error carries key bytes.
//!
//! One copy is not wiped: `hkdf` 0.12 keeps the HKDF pseudorandom key in an HMAC-SHA256
//! state that has no zeroize support, and it is left in freed stack memory after each
//! derivation. That value is as good as the epoch secret for unwrapping every key of the
//! dataset under that epoch, so verified destruction of an epoch (a later gate, section 5)
//! must also deal with it, for example with a zeroizing HKDF release. HKDF is not
//! reimplemented here.
//!
//! Decryption checks the tag before releasing any plaintext. On any failure the output
//! buffer is overwritten with zeroes and the call returns an error: the zeroes are never
//! handed out as data.

// The SIMD backends of `chacha20` and `poly1305` must not be built for the bare-metal
// targets: debug codegen for them crashes LLVM there, and the kernel does not save its own
// XMM state. The repository passes these cfgs in `.cargo/config.toml` (and `RUSTFLAGS` in
// CI and xtask). `store/build.rs` stops a build that lost them before those crates compile;
// this is the second check.
#[cfg(all(
    any(target_os = "none", target_os = "uefi"),
    not(all(chacha20_force_soft, poly1305_force_soft))
))]
compile_error!(
    "SlateFS crypto on a bare-metal target needs `--cfg chacha20_force_soft --cfg \
     poly1305_force_soft` (set in .cargo/config.toml; add them to RUSTFLAGS if you set it)"
);

#[cfg(any(test, feature = "test-fixtures"))]
use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "test-fixtures"))]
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
pub const DATA_AAD_BYTES: usize = 1 + DATA_AAD_LABEL.len() + 2 + 16 + 8 * 4;
/// Bytes in the wrap AAD.
pub const WRAP_AAD_BYTES: usize = 1 + WRAP_AAD_LABEL.len() + 2 + 4 + 16 + 8 * 2;
/// Bytes in the HKDF info for a dataset wrapping key.
pub const WRAPPING_KEY_INFO_BYTES: usize = 1 + WRAPPING_KEY_LABEL.len() + 4 + 16 + 8;

/// Longest AAD label [`Aad`] has room for.
const MAX_LABEL_BYTES: usize = 32;
/// Room for the longer of the two AADs with a label of [`MAX_LABEL_BYTES`].
const AAD_CAPACITY: usize = 1 + MAX_LABEL_BYTES + 2 + 4 + 16 + 8 * 4;

const _: () = assert!(DATA_AAD_LABEL.len() <= MAX_LABEL_BYTES);
const _: () = assert!(WRAP_AAD_LABEL.len() <= MAX_LABEL_BYTES);
const _: () = assert!(WRAPPING_KEY_LABEL.len() < 256);

/// Everything an extent seal, open or key record decode can fail with. No variant carries
/// key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The entropy source failed, returned fewer bytes than asked, returned all zeroes, or
    /// repeated an earlier draw of the same operation.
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

/// A source of cryptographically secure random bytes: a platform RNG in production, a
/// scripted source in tests. The platform source must run its own health tests; this
/// module only refuses failed, short, all-zero and repeated draws.
pub trait EntropySource {
    /// Fills the start of `out` with random bytes and returns how many it wrote. Writing
    /// fewer than `out.len()` is allowed; the caller treats it as a failure.
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError>;
}

/// Hands out the volume secret for a key epoch, and destroys an epoch on request.
///
/// This is the only way a secret reaches the engine: the engine never derives a secret
/// from another, never stores one, and asks for it again each time it needs it.
pub trait KeyProvider {
    /// Writes the secret for `epoch` into `secret` (a buffer the caller wipes), or fails
    /// with [`CryptoError::UnknownEpoch`] / [`CryptoError::EpochDestroyed`].
    ///
    /// The secret must be a uniformly random 256-bit value, independent for every epoch:
    /// that is what lets the wrapping-key HKDF run without a salt. A provider built on a
    /// password or other low-entropy input must stretch it itself before handing it out.
    fn volume_secret(&self, epoch: u32, secret: &mut [u8; KEY_BYTES]) -> Result<(), CryptoError>;

    /// Destroys `epoch`'s secret: from now on [`KeyProvider::volume_secret`] refuses it.
    /// Destroying an already destroyed epoch succeeds.
    fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError>;
}

/// Where an extent lives: the fields both AADs bind. `extent` must be freshly allocated
/// above the durable extent-ID high-water for every seal.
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
/// extent given the key provider. The version is always [`KEY_RECORD_VERSION`] and the
/// algorithm always [`ALGORITHM_XCHACHA20_POLY1305`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub wrapped: WrappedKey,
    pub data: DataSeal,
}

/// A key-sized buffer, zeroed when created and wiped on drop. Key bytes are only ever
/// copied into one of these, never moved around by value.
type KeyBuffer = Zeroizing<[u8; KEY_BYTES]>;

fn key_buffer() -> KeyBuffer {
    Zeroizing::new([0u8; KEY_BYTES])
}

/// The labels, version and algorithm the AADs bind. Only [`Suite::V1`] is used outside the
/// unit tests, which vary one field at a time to show it is bound.
struct Suite {
    version: u8,
    algorithm: u8,
    data_label: &'static [u8],
    wrap_label: &'static [u8],
}

impl Suite {
    const V1: Self = Self {
        version: KEY_RECORD_VERSION,
        algorithm: ALGORITHM_XCHACHA20_POLY1305,
        data_label: DATA_AAD_LABEL,
        wrap_label: WRAP_AAD_LABEL,
    };
}

/// Writes `parts` back to back into `out`, which is exactly as long as they are together.
fn concat_into(out: &mut [u8], parts: &[&[u8]]) {
    let mut rest = out;
    for part in parts {
        let (head, tail) = rest.split_at_mut(part.len());
        head.copy_from_slice(part);
        rest = tail;
    }
}

/// An AAD built on the stack.
struct Aad {
    bytes: [u8; AAD_CAPACITY],
    len: usize,
}

impl Aad {
    /// The concatenation of `parts`, or `None` if it does not fit (a label longer than
    /// [`MAX_LABEL_BYTES`]; the format's labels all fit).
    fn new(parts: &[&[u8]]) -> Option<Self> {
        let len = parts.iter().map(|part| part.len()).sum();
        let mut bytes = [0u8; AAD_CAPACITY];
        concat_into(bytes.get_mut(..len)?, parts);
        Some(Self { bytes, len })
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

fn data_aad(suite: &Suite, identity: &ExtentIdentity, place: ExtentPlace) -> Option<Aad> {
    let label_len = u8::try_from(suite.data_label.len()).ok()?;
    Aad::new(&[
        &[label_len],
        suite.data_label,
        &[suite.version, suite.algorithm],
        &identity.volume_uuid,
        &identity.dataset.to_le_bytes(),
        &identity.extent.to_le_bytes(),
        &place.object.to_le_bytes(),
        &place.page_index.to_le_bytes(),
    ])
}

fn wrap_aad(suite: &Suite, epoch: u32, identity: &ExtentIdentity) -> Option<Aad> {
    let label_len = u8::try_from(suite.wrap_label.len()).ok()?;
    Aad::new(&[
        &[label_len],
        suite.wrap_label,
        &[suite.version, suite.algorithm],
        &epoch.to_le_bytes(),
        &identity.volume_uuid,
        &identity.dataset.to_le_bytes(),
        &identity.extent.to_le_bytes(),
    ])
}

fn wrapping_key_info(
    epoch: u32,
    volume_uuid: &[u8; 16],
    dataset: u64,
) -> [u8; WRAPPING_KEY_INFO_BYTES] {
    let mut info = [0u8; WRAPPING_KEY_INFO_BYTES];
    concat_into(
        &mut info,
        &[
            &[WRAPPING_KEY_LABEL.len() as u8],
            WRAPPING_KEY_LABEL,
            &epoch.to_le_bytes(),
            volume_uuid,
            &dataset.to_le_bytes(),
        ],
    );
    info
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

/// True when `a` and `b` are equal over the first `a.len()` bytes of `b`. Touches every
/// byte either way, so comparing a nonce with key bytes does not stop early.
fn same_prefix(a: &[u8], b: &[u8]) -> bool {
    a.len() <= b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Refuses `nonce` if it repeats any of `earlier`: a stuck source.
fn check_fresh(nonce: &[u8; NONCE_BYTES], earlier: &[&[u8]]) -> Result<(), CryptoError> {
    if earlier.iter().any(|other| same_prefix(nonce, other)) {
        return Err(CryptoError::EntropyUnavailable);
    }
    Ok(())
}

/// Writes the dataset wrapping key for `epoch` into `out`:
/// HKDF-SHA256(secret for the epoch, no salt, info).
fn derive_wrapping_key<P: KeyProvider + ?Sized>(
    provider: &P,
    epoch: u32,
    identity: &ExtentIdentity,
    out: &mut [u8; KEY_BYTES],
) -> Result<(), CryptoError> {
    let mut secret = key_buffer();
    provider.volume_secret(epoch, &mut secret)?;
    Hkdf::<Sha256>::new(None, &secret[..])
        .expand(
            &wrapping_key_info(epoch, &identity.volume_uuid, identity.dataset),
            &mut out[..],
        )
        .map_err(|_| CryptoError::KeyDerivation)
}

fn wrapping_cipher<P: KeyProvider + ?Sized>(
    provider: &P,
    epoch: u32,
    identity: &ExtentIdentity,
) -> Result<XChaCha20Poly1305, CryptoError> {
    let mut key = key_buffer();
    derive_wrapping_key(provider, epoch, identity, &mut key)?;
    Ok(XChaCha20Poly1305::new(Key::from_slice(&key[..])))
}

fn cipher(key: &[u8; KEY_BYTES]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

/// Encrypts `plaintext` into `ciphertext` under `key` and `nonce`. On failure `ciphertext`
/// is zeroed.
fn encrypt_data(
    suite: &Suite,
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<DataSeal, CryptoError> {
    let aad = data_aad(suite, identity, place).ok_or(CryptoError::EncryptionFailed)?;
    ciphertext.copy_from_slice(plaintext);
    match cipher(key).encrypt_in_place_detached(
        XNonce::from_slice(nonce),
        aad.as_bytes(),
        ciphertext,
    ) {
        Ok(tag) => Ok(DataSeal {
            nonce: *nonce,
            tag: tag.into(),
        }),
        Err(_) => {
            ciphertext.fill(0);
            Err(CryptoError::EncryptionFailed)
        }
    }
}

/// Decrypts after checking the tag. On failure `plaintext` is zeroed.
fn decrypt_data(
    suite: &Suite,
    key: &[u8; KEY_BYTES],
    identity: &ExtentIdentity,
    place: ExtentPlace,
    seal: &DataSeal,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    plaintext.copy_from_slice(ciphertext);
    let result = match data_aad(suite, identity, place) {
        Some(aad) => cipher(key)
            .decrypt_in_place_detached(
                XNonce::from_slice(&seal.nonce),
                aad.as_bytes(),
                plaintext,
                Tag::from_slice(&seal.tag),
            )
            .map_err(|_| CryptoError::AuthenticationFailed),
        None => Err(CryptoError::AuthenticationFailed),
    };
    if result.is_err() {
        plaintext.fill(0);
    }
    result
}

fn wrap_key<P: KeyProvider + ?Sized>(
    suite: &Suite,
    provider: &P,
    epoch: u32,
    nonce: &[u8; NONCE_BYTES],
    identity: &ExtentIdentity,
    key: &[u8; KEY_BYTES],
) -> Result<WrappedKey, CryptoError> {
    let aad = wrap_aad(suite, epoch, identity).ok_or(CryptoError::EncryptionFailed)?;
    let cipher = wrapping_cipher(provider, epoch, identity)?;
    let mut buffer = key_buffer();
    buffer.copy_from_slice(key);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad.as_bytes(), &mut buffer[..])
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut ciphertext = [0u8; WRAPPED_KEY_BYTES];
    concat_into(&mut ciphertext, &[&buffer[..], &tag]);
    Ok(WrappedKey {
        epoch,
        nonce: *nonce,
        ciphertext,
    })
}

/// Unwraps into `key`. On failure `key` holds no key bytes (the caller's buffer may hold
/// ciphertext, which is wiped with it).
fn unwrap_key<P: KeyProvider + ?Sized>(
    suite: &Suite,
    provider: &P,
    identity: &ExtentIdentity,
    wrapped: &WrappedKey,
    key: &mut [u8; KEY_BYTES],
) -> Result<(), CryptoError> {
    let aad = wrap_aad(suite, wrapped.epoch, identity).ok_or(CryptoError::AuthenticationFailed)?;
    let cipher = wrapping_cipher(provider, wrapped.epoch, identity)?;
    let (encrypted, tag) = wrapped.ciphertext.split_at(KEY_BYTES);
    key.copy_from_slice(encrypted);
    let result = cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&wrapped.nonce),
            aad.as_bytes(),
            &mut key[..],
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed);
    if result.is_err() {
        key.fill(0);
    }
    result
}

/// Seals a new extent: draws its key and both nonces, encrypts `plaintext` into
/// `ciphertext` and wraps the key under `epoch`. Returns the key record value to store
/// with the ciphertext. On failure `ciphertext` is zeroed.
///
/// The result is confidential and authenticated for exactly this volume, dataset,
/// extent, object and page. It is not file-level integrity or freshness: whoever can write
/// the raw disk can roll this page back to an older extent sealed for the same object and
/// page, with its older key record, until the older record's epoch is destroyed.
/// `identity.extent` must be freshly allocated above the durable extent-ID high-water.
pub fn seal_extent<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<KeyRecord, CryptoError> {
    let result = seal_with(
        &Suite::V1,
        provider,
        epoch,
        entropy,
        identity,
        place,
        plaintext,
        ciphertext,
    );
    if result.is_err() {
        ciphertext.fill(0);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn seal_with<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    suite: &Suite,
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<KeyRecord, CryptoError> {
    let mut key = key_buffer();
    draw(entropy, &mut key[..])?;
    let data_nonce = random_nonce(entropy)?;
    check_fresh(&data_nonce, &[&key[..]])?;
    let wrap_nonce = random_nonce(entropy)?;
    check_fresh(&wrap_nonce, &[&key[..], &data_nonce])?;
    let data = encrypt_data(
        suite,
        &key,
        &data_nonce,
        identity,
        place,
        plaintext,
        ciphertext,
    )?;
    let wrapped = wrap_key(suite, provider, epoch, &wrap_nonce, identity, &key)?;
    Ok(KeyRecord { wrapped, data })
}

/// Opens an extent from its key record: unwraps the key under the record's epoch, then
/// checks and decrypts the page. On any failure `plaintext` is overwritten with zeroes and
/// an error is returned.
pub fn open_extent<P: KeyProvider + ?Sized>(
    provider: &P,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    record: &KeyRecord,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    open_with(
        &Suite::V1,
        provider,
        identity,
        place,
        record,
        ciphertext,
        plaintext,
    )
}

fn open_with<P: KeyProvider + ?Sized>(
    suite: &Suite,
    provider: &P,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    record: &KeyRecord,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    let mut key = key_buffer();
    if let Err(error) = unwrap_key(suite, provider, identity, &record.wrapped, &mut key) {
        plaintext.fill(0);
        return Err(error);
    }
    decrypt_data(
        suite,
        &key,
        identity,
        place,
        &record.data,
        ciphertext,
        plaintext,
    )
}

/// Re-wraps a record's extent key under `epoch` with a fresh wrap nonce, for key rotation
/// (section 5): unwrap under the record's own epoch, wrap under the new one. The extent's
/// ciphertext, data nonce and data tag do not change.
pub fn rewrap_key_record<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    record: &KeyRecord,
) -> Result<KeyRecord, CryptoError> {
    let suite = &Suite::V1;
    let mut key = key_buffer();
    unwrap_key(suite, provider, identity, &record.wrapped, &mut key)?;
    let nonce = random_nonce(entropy)?;
    check_fresh(
        &nonce,
        &[&key[..], &record.data.nonce, &record.wrapped.nonce],
    )?;
    let wrapped = wrap_key(suite, provider, epoch, &nonce, identity, &key)?;
    Ok(KeyRecord {
        wrapped,
        data: record.data,
    })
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

/// A key provider holding fixture secrets in memory, for host tests and test disks only
/// (feature `test-fixtures`).
///
/// It is not a secure provider: its secrets are whatever the test supplies, and
/// "destroying" an epoch only wipes the in-memory copy. A volume keyed by it is not
/// private storage (section 5).
#[cfg(any(test, feature = "test-fixtures"))]
#[derive(Default)]
pub struct FixtureKeyProvider {
    secrets: BTreeMap<u32, KeyBuffer>,
    destroyed: BTreeSet<u32>,
}

#[cfg(any(test, feature = "test-fixtures"))]
impl FixtureKeyProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the fixture secret for `epoch`. Refuses an epoch that is already present or
    /// was destroyed: a destroyed epoch never comes back.
    pub fn add_epoch(&mut self, epoch: u32, secret: &[u8; KEY_BYTES]) -> Result<(), CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Err(CryptoError::EpochDestroyed(epoch));
        }
        if self.secrets.contains_key(&epoch) {
            return Err(CryptoError::EpochExists(epoch));
        }
        self.secrets
            .entry(epoch)
            .or_insert_with(key_buffer)
            .copy_from_slice(secret);
        Ok(())
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl fmt::Debug for FixtureKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixtureKeyProvider")
            .field("epochs", &self.secrets.keys())
            .field("destroyed", &self.destroyed)
            .finish()
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl KeyProvider for FixtureKeyProvider {
    fn volume_secret(&self, epoch: u32, secret: &mut [u8; KEY_BYTES]) -> Result<(), CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Err(CryptoError::EpochDestroyed(epoch));
        }
        let stored = self
            .secrets
            .get(&epoch)
            .ok_or(CryptoError::UnknownEpoch(epoch))?;
        secret.copy_from_slice(&stored[..]);
        Ok(())
    }

    fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CryptoError> {
        if self.destroyed.contains(&epoch) {
            return Ok(());
        }
        // Dropping the buffer wipes it.
        self.secrets
            .remove(&epoch)
            .ok_or(CryptoError::UnknownEpoch(epoch))?;
        self.destroyed.insert(epoch);
        Ok(())
    }
}

/// One extent's 256-bit data key, for the single-step test calls (feature
/// `test-fixtures`). Wiped on drop; its `Debug` shows no bytes.
#[cfg(any(test, feature = "test-fixtures"))]
pub struct ExtentKey(KeyBuffer);

#[cfg(any(test, feature = "test-fixtures"))]
impl ExtentKey {
    /// A fresh key from `entropy`.
    pub fn generate<E: EntropySource + ?Sized>(entropy: &mut E) -> Result<Self, CryptoError> {
        let mut key = key_buffer();
        draw(entropy, &mut key[..])?;
        Ok(Self(key))
    }

    /// A key with known bytes, for known-answer tests.
    pub fn from_bytes(bytes: &[u8; KEY_BYTES]) -> Self {
        let mut key = key_buffer();
        key.copy_from_slice(bytes);
        Self(key)
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl fmt::Debug for ExtentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtentKey(<redacted>)")
    }
}

/// Encrypts one extent under `key` with a fresh random nonce (feature `test-fixtures`).
#[cfg(any(test, feature = "test-fixtures"))]
pub fn encrypt_extent<E: EntropySource + ?Sized>(
    key: &ExtentKey,
    entropy: &mut E,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    plaintext: &[u8; EXTENT_BYTES],
    ciphertext: &mut [u8; EXTENT_BYTES],
) -> Result<DataSeal, CryptoError> {
    let nonce = random_nonce(entropy)?;
    encrypt_data(
        &Suite::V1,
        &key.0,
        &nonce,
        identity,
        place,
        plaintext,
        ciphertext,
    )
}

/// Decrypts one extent (feature `test-fixtures`). On failure `plaintext` is zeroed.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn decrypt_extent(
    key: &ExtentKey,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    seal: &DataSeal,
    ciphertext: &[u8; EXTENT_BYTES],
    plaintext: &mut [u8; EXTENT_BYTES],
) -> Result<(), CryptoError> {
    decrypt_data(
        &Suite::V1,
        &key.0,
        identity,
        place,
        seal,
        ciphertext,
        plaintext,
    )
}

/// Wraps `key` under `epoch` with a fresh random nonce (feature `test-fixtures`).
#[cfg(any(test, feature = "test-fixtures"))]
pub fn wrap_extent_key<P: KeyProvider + ?Sized, E: EntropySource + ?Sized>(
    provider: &P,
    epoch: u32,
    entropy: &mut E,
    identity: &ExtentIdentity,
    key: &ExtentKey,
) -> Result<WrappedKey, CryptoError> {
    let nonce = random_nonce(entropy)?;
    wrap_key(&Suite::V1, provider, epoch, &nonce, identity, &key.0)
}

/// Unwraps an extent key under `wrapped.epoch` (feature `test-fixtures`).
#[cfg(any(test, feature = "test-fixtures"))]
pub fn unwrap_extent_key<P: KeyProvider + ?Sized>(
    provider: &P,
    identity: &ExtentIdentity,
    wrapped: &WrappedKey,
) -> Result<ExtentKey, CryptoError> {
    let mut key = key_buffer();
    unwrap_key(&Suite::V1, provider, identity, wrapped, &mut key)?;
    Ok(ExtentKey(key))
}

#[cfg(test)]
mod tests {
    //! Known answers here come from `store/tests/fixtures/slatefs/make_crypto_golden.py`.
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

    const EPOCH: u32 = 7;

    fn identity() -> ExtentIdentity {
        ExtentIdentity {
            volume_uuid: range(0x10),
            dataset: 0x0102_0304_0506_0708,
            extent: 0x1112_1314_1516_1718,
        }
    }

    fn place() -> ExtentPlace {
        ExtentPlace {
            object: 0x2122_2324_2526_2728,
            page_index: 5,
        }
    }

    fn provider() -> FixtureKeyProvider {
        let mut provider = FixtureKeyProvider::new();
        provider.add_epoch(EPOCH, &range(0xa0)).unwrap();
        provider
    }

    /// Distinct nonzero bytes on every draw.
    struct Counter(u8);

    impl EntropySource for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
            for byte in out.iter_mut() {
                self.0 = self.0.wrapping_add(1).max(1);
                *byte = self.0;
            }
            Ok(out.len())
        }
    }

    fn plaintext() -> [u8; EXTENT_BYTES] {
        core::array::from_fn(|i| ((i * 7 + 3) & 0xff) as u8)
    }

    fn seal(suite: &Suite) -> (KeyRecord, [u8; EXTENT_BYTES]) {
        let mut ciphertext = [0u8; EXTENT_BYTES];
        let record = seal_with(
            suite,
            &provider(),
            EPOCH,
            &mut Counter(0),
            &identity(),
            place(),
            &plaintext(),
            &mut ciphertext,
        )
        .unwrap();
        (record, ciphertext)
    }

    fn open(
        suite: &Suite,
        record: &KeyRecord,
        ciphertext: &[u8; EXTENT_BYTES],
    ) -> Result<(), CryptoError> {
        let mut out = [0u8; EXTENT_BYTES];
        let result = open_with(
            suite,
            &provider(),
            &identity(),
            place(),
            record,
            ciphertext,
            &mut out,
        );
        if result.is_ok() {
            assert_eq!(out, plaintext());
        } else {
            assert_eq!(out, [0u8; EXTENT_BYTES]);
        }
        result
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

    #[test]
    fn wrapping_key_known_answer() {
        let info = wrapping_key_info(EPOCH, &range(0x10), 0x0102_0304_0506_0708);
        assert_eq!(info.len(), WRAPPING_KEY_INFO_BYTES);
        assert_eq!(
            info[..],
            unhex(
                "1d536c6174654653312064617461736574207772617070696e67206b6579\
                 07000000101112131415161718191a1b1c1d1e1f0807060504030201"
            )[..]
        );
        let mut key = key_buffer();
        derive_wrapping_key(&provider(), EPOCH, &identity(), &mut key).unwrap();
        assert_eq!(
            key[..],
            unhex("8c5dd79d24b606b799fc5b5be05f4e0cd4bb626d5400bad6c16d23f419c9fbc8")[..]
        );
    }

    #[test]
    fn aad_layouts_are_pinned() {
        let data = data_aad(&Suite::V1, &identity(), place()).unwrap();
        assert_eq!(data.as_bytes().len(), DATA_AAD_BYTES);
        assert_eq!(DATA_AAD_BYTES, 71);
        assert_eq!(
            data.as_bytes(),
            unhex(
                "14536c61746546533120657874656e742064617461\
                 0101\
                 101112131415161718191a1b1c1d1e1f0807060504030201\
                 181716151413121128272625242322210500000000000000"
            )
        );
        // This golden value is the only test that pins the wrap AAD's volume UUID and
        // dataset ID: changing either also changes the HKDF info, so the tamper tests fail
        // whether or not the wrap AAD binds them.
        let wrap = wrap_aad(&Suite::V1, EPOCH, &identity()).unwrap();
        assert_eq!(wrap.as_bytes().len(), WRAP_AAD_BYTES);
        assert_eq!(WRAP_AAD_BYTES, 63);
        assert_eq!(
            wrap.as_bytes(),
            unhex(
                "18536c61746546533120657874656e74206b65792077726170\
                 0101\
                 07000000\
                 101112131415161718191a1b1c1d1e1f0807060504030201\
                 1817161514131211"
            )
        );
        assert_eq!(WRAPPING_KEY_INFO_BYTES, 58);
    }

    #[test]
    fn the_data_and_wrap_purposes_do_not_mix() {
        // Opening with the other purpose's label in place of each label fails. If the two
        // labels were the same, the swapped suite would be `Suite::V1` and this would open.
        let (record, ciphertext) = seal(&Suite::V1);
        assert_eq!(open(&Suite::V1, &record, &ciphertext), Ok(()));
        let data_as_wrap = Suite {
            data_label: WRAP_AAD_LABEL,
            ..Suite::V1
        };
        assert_eq!(
            open(&data_as_wrap, &record, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
        let wrap_as_data = Suite {
            wrap_label: DATA_AAD_LABEL,
            ..Suite::V1
        };
        assert_eq!(
            open(&wrap_as_data, &record, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn a_changed_version_or_algorithm_fails_authentication() {
        // Both AADs bind the record's version and algorithm, so a record relabelled to
        // another one does not open even if a decoder accepted it.
        let (record, ciphertext) = seal(&Suite::V1);
        for (version, algorithm) in [(2, 1), (0, 1), (1, 2), (1, 0), (2, 2)] {
            let suite = Suite {
                version,
                algorithm,
                ..Suite::V1
            };
            assert_eq!(
                open(&suite, &record, &ciphertext),
                Err(CryptoError::AuthenticationFailed),
                "version {version} algorithm {algorithm}"
            );
            // And the data AAD alone binds them: with the right key, the page still fails.
            let mut key = key_buffer();
            unwrap_key(
                &Suite::V1,
                &provider(),
                &identity(),
                &record.wrapped,
                &mut key,
            )
            .unwrap();
            let mut out = plaintext();
            assert_eq!(
                decrypt_data(
                    &suite,
                    &key,
                    &identity(),
                    place(),
                    &record.data,
                    &ciphertext,
                    &mut out
                ),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(out, [0u8; EXTENT_BYTES]);
        }
    }

    #[test]
    fn an_oversized_label_is_refused_not_a_panic() {
        let suite = Suite {
            data_label: &[b'x'; AAD_CAPACITY],
            ..Suite::V1
        };
        assert!(data_aad(&suite, &identity(), place()).is_none());
        let (record, ciphertext) = seal(&Suite::V1);
        assert_eq!(
            open(&suite, &record, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
