//! SlateFS extent encryption, key epochs and the key provider interface (#536,
//! `docs/SLATEFS-CORE.md` section 5).
//!
//! The known-answer values were computed outside this crate: HChaCha20 written out in
//! Python and checked against draft-irtf-cfrg-xchacha-03 section 2.2.1, ChaCha20-Poly1305
//! from Python `cryptography`, and HKDF-SHA256 from Python `hmac`/`hashlib` checked
//! against RFC 5869 A.1.

use std::collections::VecDeque;

use clean_slate_store::slatefs::crypto::{
    decrypt_extent, encrypt_extent, open_extent, seal_extent, unwrap_extent_key, wrap_extent_key,
    CryptoError, DataSeal, EntropyError, EntropySource, ExtentIdentity, ExtentKey, ExtentPlace,
    FixtureKeyProvider, KeyProvider, KeyRecord, VolumeSecret, ALGORITHM_XCHACHA20_POLY1305,
    EXTENT_BYTES, KEY_RECORD_BYTES, KEY_RECORD_VERSION,
};
use sha2::{Digest, Sha256};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn range<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start + i as u8)
}

/// Hands out scripted chunks in order; fails when it runs out.
#[derive(Default)]
struct ScriptedEntropy(VecDeque<Vec<u8>>);

impl ScriptedEntropy {
    fn new(chunks: &[&[u8]]) -> Self {
        Self(chunks.iter().map(|chunk| chunk.to_vec()).collect())
    }
}

impl EntropySource for ScriptedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        let chunk = self.0.pop_front().ok_or(EntropyError)?;
        let n = chunk.len().min(out.len());
        out[..n].copy_from_slice(&chunk[..n]);
        Ok(n)
    }
}

/// A deterministic stand-in for a platform RNG: distinct nonzero output on every draw.
struct CounterEntropy(u64);

impl EntropySource for CounterEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        for byte in out.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (self.0 >> 33) as u8;
        }
        Ok(out.len())
    }
}

/// Always fails.
struct FailingEntropy;

impl EntropySource for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<usize, EntropyError> {
        Err(EntropyError)
    }
}

/// Claims success but fills one byte fewer than asked.
struct ShortEntropy;

impl EntropySource for ShortEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        let n = out.len().saturating_sub(1);
        out[..n].fill(0xaa);
        Ok(n)
    }
}

/// Claims success and leaves the buffer zero (an unseeded or stub source).
struct ZeroEntropy;

impl EntropySource for ZeroEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        out.fill(0);
        Ok(out.len())
    }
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

fn plaintext() -> [u8; EXTENT_BYTES] {
    std::array::from_fn(|i| ((i * 7 + 3) & 0xff) as u8)
}

fn provider() -> FixtureKeyProvider {
    let mut provider = FixtureKeyProvider::new();
    provider.add_epoch(EPOCH, range(0xa0)).unwrap();
    provider.add_epoch(EPOCH + 1, range(0xc0)).unwrap();
    provider
}

/// The fixed-input seal: extent key 0x40.., data nonce 0x60.., wrap nonce 0x80...
fn known_seal() -> (KeyRecord, [u8; EXTENT_BYTES]) {
    let mut entropy =
        ScriptedEntropy::new(&[&range::<32>(0x40), &range::<24>(0x60), &range::<24>(0x80)]);
    let mut ciphertext = [0u8; EXTENT_BYTES];
    let record = seal_extent(
        &provider(),
        EPOCH,
        &mut entropy,
        &identity(),
        place(),
        &plaintext(),
        &mut ciphertext,
    )
    .unwrap();
    (record, ciphertext)
}

fn sealed() -> (KeyRecord, [u8; EXTENT_BYTES]) {
    let mut ciphertext = [0u8; EXTENT_BYTES];
    let record = seal_extent(
        &provider(),
        EPOCH,
        &mut CounterEntropy(1),
        &identity(),
        place(),
        &plaintext(),
        &mut ciphertext,
    )
    .unwrap();
    (record, ciphertext)
}

/// Opens with the given inputs and checks that a failure leaves no plaintext behind.
fn open(
    provider: &FixtureKeyProvider,
    identity: &ExtentIdentity,
    place: ExtentPlace,
    record: &KeyRecord,
    ciphertext: &[u8; EXTENT_BYTES],
) -> Result<[u8; EXTENT_BYTES], CryptoError> {
    // Start from the plaintext itself so a failure that left the buffer alone would show.
    let mut out = plaintext();
    let result = open_extent(provider, identity, place, record, ciphertext, &mut out);
    match result {
        Ok(()) => Ok(out),
        Err(error) => {
            assert_eq!(
                out, [0u8; EXTENT_BYTES],
                "failure left bytes behind: {error:?}"
            );
            Err(error)
        }
    }
}

// Known-answer vectors.

/// draft-irtf-cfrg-xchacha-03 A.3.1, through the same crate and call the module uses.
#[test]
fn xchacha20_poly1305_matches_the_draft_vector() {
    use chacha20poly1305::aead::AeadInPlace;
    use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
    let key = range::<32>(0x80);
    let nonce = range::<24>(0x40);
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let mut buffer = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
    let tag = XChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, &mut buffer)
        .unwrap();
    assert_eq!(
        buffer,
        unhex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e"
        )
    );
    assert_eq!(tag[..], unhex("c0875924c1c7987947deafd8780acf49")[..]);
}

/// The whole SlateFS use: data AAD, HKDF wrapping key, wrap AAD and record layout.
#[test]
fn sealing_a_fixed_extent_matches_the_golden_vector() {
    let (record, ciphertext) = known_seal();
    assert_eq!(ciphertext.len(), EXTENT_BYTES);
    assert_eq!(
        ciphertext[..32],
        unhex("9674e27d6c34ce1fc6f17e2a0d9cb8878f5d283e72f77be34add420a509e8ade")[..]
    );
    assert_eq!(
        Sha256::digest(ciphertext)[..],
        unhex("a538f9ba54242ee418cdda8624e6f9b7ff05d4dac4f8b88a9342670bda2ebb20")[..]
    );
    assert_eq!(record.data.nonce, range(0x60));
    assert_eq!(
        record.data.tag[..],
        unhex("75955d0c509ed86d8192db14fc100435")[..]
    );
    assert_eq!(record.wrapped.epoch, EPOCH);
    assert_eq!(record.wrapped.nonce, range(0x80));
    assert_eq!(
        record.wrapped.ciphertext[..],
        unhex(
            "f5b11976ac00d5bc23d42b98840c77908491a2f09f03012fd7adc4ae957f8943\
             bcef4edd5c8196ad6b4f1c5d68bde024"
        )[..]
    );
    let encoded = record.encode();
    assert_eq!(
        encoded[..],
        unhex(
            "010107000000808182838485868788898a8b8c8d8e8f9091929394959697\
             f5b11976ac00d5bc23d42b98840c77908491a2f09f03012fd7adc4ae957f8943\
             bcef4edd5c8196ad6b4f1c5d68bde024\
             606162636465666768696a6b6c6d6e6f7071727374757677\
             75955d0c509ed86d8192db14fc100435"
        )[..]
    );
    assert_eq!(KeyRecord::decode(&encoded), Ok(record));
    assert_eq!(
        open(&provider(), &identity(), place(), &record, &ciphertext),
        Ok(plaintext())
    );
}

// Round trips.

#[test]
fn a_sealed_extent_opens_to_its_plaintext() {
    let (record, ciphertext) = sealed();
    assert_ne!(ciphertext, plaintext());
    assert_eq!(
        open(&provider(), &identity(), place(), &record, &ciphertext),
        Ok(plaintext())
    );
    let decoded = KeyRecord::decode(&record.encode()).unwrap();
    assert_eq!(
        open(&provider(), &identity(), place(), &decoded, &ciphertext),
        Ok(plaintext())
    );
}

#[test]
fn the_low_level_calls_round_trip() {
    let mut entropy = CounterEntropy(9);
    let key = ExtentKey::generate(&mut entropy).unwrap();
    let mut ciphertext = [0u8; EXTENT_BYTES];
    let seal = encrypt_extent(
        &key,
        &mut entropy,
        &identity(),
        place(),
        &plaintext(),
        &mut ciphertext,
    )
    .unwrap();
    let wrapped = wrap_extent_key(&provider(), EPOCH, &mut entropy, &identity(), &key).unwrap();
    let unwrapped = unwrap_extent_key(&provider(), &identity(), &wrapped).unwrap();
    let mut out = [0u8; EXTENT_BYTES];
    decrypt_extent(
        &unwrapped,
        &identity(),
        place(),
        &seal,
        &ciphertext,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, plaintext());
}

#[test]
fn every_seal_draws_fresh_keys_and_nonces() {
    let mut entropy = CounterEntropy(3);
    let mut first = [0u8; EXTENT_BYTES];
    let mut second = [0u8; EXTENT_BYTES];
    let a = seal_extent(
        &provider(),
        EPOCH,
        &mut entropy,
        &identity(),
        place(),
        &plaintext(),
        &mut first,
    )
    .unwrap();
    let b = seal_extent(
        &provider(),
        EPOCH,
        &mut entropy,
        &identity(),
        place(),
        &plaintext(),
        &mut second,
    )
    .unwrap();
    assert_ne!(a.data.nonce, b.data.nonce);
    assert_ne!(a.wrapped.nonce, b.wrapped.nonce);
    assert_ne!(a.data.nonce, a.wrapped.nonce);
    assert_ne!(first, second);
}

// Tampering: every changed input fails, and leaves no plaintext.

#[test]
fn any_changed_ciphertext_byte_fails() {
    let (record, ciphertext) = sealed();
    for index in [0, 1, 63, 64, 2047, 4094, 4095] {
        for bit in [0x01, 0x80] {
            let mut changed = ciphertext;
            changed[index] ^= bit;
            assert_eq!(
                open(&provider(), &identity(), place(), &record, &changed),
                Err(CryptoError::AuthenticationFailed),
                "byte {index} bit {bit:#x}"
            );
        }
    }
}

#[test]
fn any_changed_data_tag_or_nonce_fails() {
    let (record, ciphertext) = sealed();
    for index in 0..16 {
        let mut changed = record;
        changed.data.tag[index] ^= 1;
        assert_eq!(
            open(&provider(), &identity(), place(), &changed, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }
    for index in 0..24 {
        let mut changed = record;
        changed.data.nonce[index] ^= 1;
        assert_eq!(
            open(&provider(), &identity(), place(), &changed, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn any_changed_wrapped_key_tag_or_wrap_nonce_fails() {
    let (record, ciphertext) = sealed();
    for index in 0..48 {
        let mut changed = record;
        changed.wrapped.ciphertext[index] ^= 1;
        assert_eq!(
            open(&provider(), &identity(), place(), &changed, &ciphertext),
            Err(CryptoError::AuthenticationFailed),
            "wrapped byte {index}"
        );
    }
    for index in 0..24 {
        let mut changed = record;
        changed.wrapped.nonce[index] ^= 1;
        assert_eq!(
            open(&provider(), &identity(), place(), &changed, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn any_changed_aad_field_fails() {
    let (record, ciphertext) = sealed();
    let mut identities = Vec::new();
    for index in 0..16 {
        let mut changed = identity();
        changed.volume_uuid[index] ^= 1;
        identities.push(changed);
    }
    identities.push(ExtentIdentity {
        dataset: identity().dataset ^ 1,
        ..identity()
    });
    identities.push(ExtentIdentity {
        dataset: identity().dataset ^ (1 << 63),
        ..identity()
    });
    identities.push(ExtentIdentity {
        extent: identity().extent ^ 1,
        ..identity()
    });
    identities.push(ExtentIdentity {
        extent: identity().extent + 1,
        ..identity()
    });
    for changed in &identities {
        assert_eq!(
            open(&provider(), changed, place(), &record, &ciphertext),
            Err(CryptoError::AuthenticationFailed),
            "{changed:?}"
        );
    }
    // Object ID and page index are bound by the data AAD: the key still unwraps, the
    // data does not open.
    for changed in [
        ExtentPlace {
            object: place().object ^ 1,
            ..place()
        },
        ExtentPlace {
            object: place().object + 1,
            ..place()
        },
        ExtentPlace {
            page_index: place().page_index + 1,
            ..place()
        },
        ExtentPlace {
            page_index: place().page_index - 1,
            ..place()
        },
        ExtentPlace {
            page_index: place().page_index | (1 << 40),
            ..place()
        },
    ] {
        assert_eq!(
            open(&provider(), &identity(), changed, &record, &ciphertext),
            Err(CryptoError::AuthenticationFailed),
            "{changed:?}"
        );
    }
}

#[test]
fn the_data_and_wrap_purposes_do_not_mix() {
    // The data key and nonce cannot open the wrapped key, and the wrap nonce/tag cannot
    // open the data, even though both use the same AEAD.
    let (record, ciphertext) = sealed();
    let swapped = KeyRecord {
        data: DataSeal {
            nonce: record.wrapped.nonce,
            tag: record.data.tag,
        },
        ..record
    };
    assert_eq!(
        open(&provider(), &identity(), place(), &swapped, &ciphertext),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn a_failed_decrypt_leaves_no_plaintext_in_the_output() {
    let mut entropy = CounterEntropy(5);
    let key = ExtentKey::generate(&mut entropy).unwrap();
    let mut ciphertext = [0u8; EXTENT_BYTES];
    let mut seal = encrypt_extent(
        &key,
        &mut entropy,
        &identity(),
        place(),
        &plaintext(),
        &mut ciphertext,
    )
    .unwrap();
    seal.tag[0] ^= 1;
    let mut out = plaintext();
    assert_eq!(
        decrypt_extent(&key, &identity(), place(), &seal, &ciphertext, &mut out),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(out, [0u8; EXTENT_BYTES]);
    // A wrong key, likewise.
    let other = ExtentKey::generate(&mut entropy).unwrap();
    seal.tag[0] ^= 1;
    let mut out = plaintext();
    assert_eq!(
        decrypt_extent(&other, &identity(), place(), &seal, &ciphertext, &mut out),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(out, [0u8; EXTENT_BYTES]);
}

// Key epochs and the provider.

#[test]
fn a_key_wrapped_under_epoch_e_does_not_unwrap_under_e_plus_1() {
    let (record, ciphertext) = sealed();
    let mut next = record;
    next.wrapped.epoch = EPOCH + 1;
    assert_eq!(
        unwrap_extent_key(&provider(), &identity(), &next.wrapped).map(|_| ()),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        open(&provider(), &identity(), place(), &next, &ciphertext),
        Err(CryptoError::AuthenticationFailed)
    );
    // Rotation: unwrap under e, re-wrap under e+1, and the record opens under e+1.
    let key = unwrap_extent_key(&provider(), &identity(), &record.wrapped).unwrap();
    let rewrapped = wrap_extent_key(
        &provider(),
        EPOCH + 1,
        &mut CounterEntropy(77),
        &identity(),
        &key,
    )
    .unwrap();
    assert_eq!(rewrapped.epoch, EPOCH + 1);
    let rotated = KeyRecord {
        wrapped: rewrapped,
        ..record
    };
    assert_eq!(
        open(&provider(), &identity(), place(), &rotated, &ciphertext),
        Ok(plaintext())
    );
}

#[test]
fn a_destroyed_epoch_is_refused() {
    let (record, ciphertext) = sealed();
    let mut provider = provider();
    provider.destroy_epoch(EPOCH).unwrap();
    assert_eq!(
        provider.volume_secret(EPOCH).map(|_| ()),
        Err(CryptoError::EpochDestroyed(EPOCH))
    );
    assert_eq!(
        open(&provider, &identity(), place(), &record, &ciphertext),
        Err(CryptoError::EpochDestroyed(EPOCH))
    );
    assert_eq!(
        wrap_extent_key(
            &provider,
            EPOCH,
            &mut CounterEntropy(1),
            &identity(),
            &ExtentKey::from_bytes(range(0x40))
        ),
        Err(CryptoError::EpochDestroyed(EPOCH))
    );
    let mut out = [0u8; EXTENT_BYTES];
    assert_eq!(
        seal_extent(
            &provider,
            EPOCH,
            &mut CounterEntropy(1),
            &identity(),
            place(),
            &plaintext(),
            &mut out
        ),
        Err(CryptoError::EpochDestroyed(EPOCH))
    );
    assert_eq!(out, [0u8; EXTENT_BYTES]);
    // Destroying again succeeds; a destroyed epoch cannot be provisioned again; the other
    // epoch is untouched.
    assert_eq!(provider.destroy_epoch(EPOCH), Ok(()));
    assert_eq!(
        provider.add_epoch(EPOCH, range(0xa0)),
        Err(CryptoError::EpochDestroyed(EPOCH))
    );
    assert!(provider.volume_secret(EPOCH + 1).is_ok());
}

#[test]
fn the_fixture_provider_refuses_unknown_and_duplicate_epochs() {
    let mut provider = provider();
    assert_eq!(
        provider.volume_secret(99).map(|_| ()),
        Err(CryptoError::UnknownEpoch(99))
    );
    assert_eq!(
        provider.destroy_epoch(99),
        Err(CryptoError::UnknownEpoch(99))
    );
    assert_eq!(
        provider.add_epoch(EPOCH, range(0)),
        Err(CryptoError::EpochExists(EPOCH))
    );
    let (record, ciphertext) = sealed();
    let mut unknown = record;
    unknown.wrapped.epoch = 99;
    assert_eq!(
        open(&provider, &identity(), place(), &unknown, &ciphertext),
        Err(CryptoError::UnknownEpoch(99))
    );
}

// Entropy.

#[test]
fn a_failing_short_or_zero_entropy_source_is_an_error_never_a_zero_nonce() {
    let key = ExtentKey::from_bytes(range(0x40));
    let sources: [&mut dyn EntropySource; 3] =
        [&mut FailingEntropy, &mut ShortEntropy, &mut ZeroEntropy];
    for entropy in sources {
        let entropy = &mut *entropy;
        let mut ciphertext = [0x55u8; EXTENT_BYTES];
        assert_eq!(
            encrypt_extent(
                &key,
                entropy,
                &identity(),
                place(),
                &plaintext(),
                &mut ciphertext
            ),
            Err(CryptoError::EntropyUnavailable)
        );
        assert_eq!(
            ExtentKey::generate(entropy).map(|_| ()),
            Err(CryptoError::EntropyUnavailable)
        );
        assert_eq!(
            wrap_extent_key(&provider(), EPOCH, entropy, &identity(), &key),
            Err(CryptoError::EntropyUnavailable)
        );
        assert_eq!(
            seal_extent(
                &provider(),
                EPOCH,
                entropy,
                &identity(),
                place(),
                &plaintext(),
                &mut ciphertext
            ),
            Err(CryptoError::EntropyUnavailable)
        );
        assert_eq!(ciphertext, [0u8; EXTENT_BYTES]);
    }
}

#[test]
fn entropy_running_out_part_way_through_a_seal_is_an_error() {
    // Key and data nonce succeed, the wrap nonce is short: the half-built ciphertext is
    // wiped rather than returned.
    let mut entropy =
        ScriptedEntropy::new(&[&range::<32>(0x40), &range::<24>(0x60), &range::<23>(0x80)]);
    let mut ciphertext = [0u8; EXTENT_BYTES];
    assert_eq!(
        seal_extent(
            &provider(),
            EPOCH,
            &mut entropy,
            &identity(),
            place(),
            &plaintext(),
            &mut ciphertext
        ),
        Err(CryptoError::EntropyUnavailable)
    );
    assert_eq!(ciphertext, [0u8; EXTENT_BYTES]);
    let mut entropy = ScriptedEntropy::new(&[&range::<32>(0x40)]);
    assert_eq!(
        seal_extent(
            &provider(),
            EPOCH,
            &mut entropy,
            &identity(),
            place(),
            &plaintext(),
            &mut ciphertext
        ),
        Err(CryptoError::EntropyUnavailable)
    );
    assert_eq!(ciphertext, [0u8; EXTENT_BYTES]);
}

// Key record codec.

#[test]
fn the_key_record_decoder_is_strict() {
    let (record, _) = known_seal();
    let encoded = record.encode();
    assert_eq!(encoded.len(), KEY_RECORD_BYTES);
    assert_eq!(encoded[0], KEY_RECORD_VERSION);
    assert_eq!(encoded[1], ALGORITHM_XCHACHA20_POLY1305);
    assert_eq!(
        KeyRecord::decode(&encoded[..117]),
        Err(CryptoError::RecordLength(117))
    );
    let mut longer = encoded.to_vec();
    longer.push(0);
    assert_eq!(
        KeyRecord::decode(&longer),
        Err(CryptoError::RecordLength(119))
    );
    assert_eq!(KeyRecord::decode(&[]), Err(CryptoError::RecordLength(0)));
    for version in [0, 2, 0xff] {
        let mut changed = encoded;
        changed[0] = version;
        assert_eq!(
            KeyRecord::decode(&changed),
            Err(CryptoError::UnsupportedRecordVersion(version))
        );
    }
    for algorithm in [0, 2, 0xff] {
        let mut changed = encoded;
        changed[1] = algorithm;
        assert_eq!(
            KeyRecord::decode(&changed),
            Err(CryptoError::UnsupportedAlgorithm(algorithm))
        );
    }
    // Every field decodes from its own offset.
    let mut changed = encoded;
    changed[2..6].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    assert_eq!(
        KeyRecord::decode(&changed).unwrap().wrapped.epoch,
        0xdead_beef
    );
}

#[test]
fn the_key_record_decoder_never_panics_on_arbitrary_bytes() {
    let mut entropy = CounterEntropy(11);
    for len in 0..=2 * KEY_RECORD_BYTES {
        for round in 0..8 {
            let mut bytes = vec![0u8; len];
            entropy.fill(&mut bytes).unwrap();
            let well_formed_prefix = len >= 2 && round % 2 == 0;
            if well_formed_prefix {
                bytes[0] = KEY_RECORD_VERSION;
                bytes[1] = ALGORITHM_XCHACHA20_POLY1305;
            }
            let decoded = KeyRecord::decode(&bytes);
            if len != KEY_RECORD_BYTES {
                assert_eq!(decoded, Err(CryptoError::RecordLength(len)));
            } else if well_formed_prefix {
                assert_eq!(decoded.unwrap().encode()[..], bytes[..]);
            }
        }
    }
}

// Key material hygiene.

#[test]
fn debug_output_shows_no_key_bytes() {
    let key = ExtentKey::from_bytes([0xab; 32]);
    let secret = VolumeSecret::new([0xcd; 32]);
    let mut provider = FixtureKeyProvider::new();
    provider.add_epoch(3, [0xef; 32]).unwrap();
    for text in [
        format!("{key:?}"),
        format!("{secret:?}"),
        format!("{provider:?}"),
    ] {
        for needle in ["171", "205", "239", "ab", "cd", "ef", "AB", "CD", "EF"] {
            assert!(!text.contains(needle), "{text} contains {needle}");
        }
    }
}
