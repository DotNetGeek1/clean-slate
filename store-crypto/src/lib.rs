//! The SlateFS extent crypto primitives (#536), behind non-generic calls (#660).
//!
//! `clean-slate-store` builds at `opt-level = "s"` to keep the storage service image small.
//! Generic code is compiled at the level of the crate that instantiates it, so the RustCrypto
//! AEAD and HKDF code, all generic, would follow the store to `"s"`, and extent sealing and
//! opening were measured 20 to 30% slower there (`docs/SLATEFS-CORE.md`, amendment log). This
//! crate instantiates them itself and builds at the default level; the store calls only the
//! three functions below. They are `#[inline(never)]` so link-time optimisation does not copy
//! their bodies back into the store's `"s"` code. That recovers part of the loss, not all of
//! it: on the host, sealing and opening are still about 15% and 10% slower than with the store
//! at the default level. The cause is not established (two hypotheses in the amendment log).
//! A fourth call, [`sha256`], is the digest of the offline v4 migration's manifest (#548); it
//! uses the `sha2` crate already here and is not on any extent path.
//!
//! Each function is the RustCrypto call `store/src/slatefs/crypto.rs` made before, unchanged:
//! the same crates, versions and features, so the same bytes and the same failures. Key
//! material: the AEAD wipes its copy of the key and its Poly1305 state when it is dropped at
//! the end of each call; the caller owns and wipes its own key buffers. `hkdf` 0.12 leaves its
//! pseudorandom key in freed stack memory, as `store/src/slatefs/crypto.rs` documents.

#![no_std]

// The SIMD backends of `chacha20` and `poly1305` must not be built for the bare-metal
// targets: debug codegen for them crashes LLVM there, and the kernel does not save its own
// XMM state. `build.rs` stops a build that lost the cfgs before those crates compile; this is
// the second check.
#[cfg(all(
    any(target_os = "none", target_os = "uefi"),
    not(all(chacha20_force_soft, poly1305_force_soft))
))]
compile_error!(
    "SlateFS crypto on a bare-metal target needs `--cfg chacha20_force_soft --cfg \
     poly1305_force_soft` (set in .cargo/config.toml; add them to RUSTFLAGS if you set it)"
);

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// Bytes in an XChaCha20-Poly1305 key and in a SlateFS wrapping key.
pub const KEY_BYTES: usize = 32;
/// Bytes in an XChaCha20-Poly1305 nonce.
pub const NONCE_BYTES: usize = 24;
/// Bytes in a Poly1305 tag.
pub const TAG_BYTES: usize = 16;

/// The primitive refused: the AEAD would not encrypt, a tag did not authenticate, or HKDF
/// would not produce the length asked for. Carries nothing; the caller names the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Encrypts `buffer` in place with XChaCha20-Poly1305 under `key` and `nonce`, binding `aad`,
/// and returns the detached tag. On failure `buffer` may hold partial output: the caller
/// wipes it.
#[inline(never)]
pub fn xchacha20poly1305_seal(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_BYTES], Refused> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer)
        .map(Into::into)
        .map_err(|_| Refused)
}

/// Checks `tag` over `buffer`, `nonce` and `aad`, then decrypts `buffer` in place. No
/// plaintext is produced unless the tag authenticates; on failure the caller wipes `buffer`.
#[inline(never)]
pub fn xchacha20poly1305_open(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_BYTES],
) -> Result<(), Refused> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer, Tag::from_slice(tag))
        .map_err(|_| Refused)
}

/// HKDF-SHA256 with no salt (RFC 5869: a string of zero bytes as long as the hash): extracts
/// from `ikm`, then expands `info` into all of `okm`.
#[inline(never)]
pub fn hkdf_sha256(ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Refused> {
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, okm)
        .map_err(|_| Refused)
}

/// SHA-256 of `data` (FIPS 180-4). Not a key derivation and not secret-dependent: the
/// migration manifest's per-object digest (#548).
#[inline(never)]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    // RFC 5869 appendix A.3: zero-length salt and info, the no-salt shape used here.
    #[test]
    fn hkdf_sha256_matches_rfc5869_case_3() {
        let mut okm = [0u8; 42];
        hkdf_sha256(&[0x0b; 22], &[], &mut okm).unwrap();
        assert_eq!(
            okm,
            unhex::<42>(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8"
            )
        );
    }

    // FIPS 180-4 example: `abc`, and the empty message.
    #[test]
    fn sha256_matches_the_fips_180_examples() {
        assert_eq!(
            sha256(b"abc"),
            unhex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha256(b""),
            unhex::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn hkdf_refuses_an_overlong_output() {
        let mut okm = [0u8; 255 * 32 + 1];
        assert_eq!(hkdf_sha256(&[1; 32], b"info", &mut okm), Err(Refused));
    }

    #[test]
    fn seal_then_open_round_trips_and_binds_every_input() {
        let key = [0x42; KEY_BYTES];
        let nonce = [0x24; NONCE_BYTES];
        let plaintext = *b"sixteen byte msg and some more";
        let mut buffer = plaintext;
        let tag = xchacha20poly1305_seal(&key, &nonce, b"aad", &mut buffer).unwrap();
        assert_ne!(buffer, plaintext);
        let sealed = buffer;

        let mut opened = sealed;
        xchacha20poly1305_open(&key, &nonce, b"aad", &mut opened, &tag).unwrap();
        assert_eq!(opened, plaintext);

        let mut other_key = [0x42; KEY_BYTES];
        other_key[0] ^= 1;
        let mut other_nonce = nonce;
        other_nonce[23] ^= 1;
        let mut other_tag = tag;
        other_tag[0] ^= 1;
        let mut flipped = sealed;
        flipped[0] ^= 1;
        type Case<'a> = (
            &'a [u8; KEY_BYTES],
            &'a [u8; NONCE_BYTES],
            &'a [u8],
            [u8; 30],
            &'a [u8; TAG_BYTES],
        );
        let cases: [Case; 5] = [
            (&other_key, &nonce, b"aad", sealed, &tag),
            (&key, &other_nonce, b"aad", sealed, &tag),
            (&key, &nonce, b"aae", sealed, &tag),
            (&key, &nonce, b"aad", flipped, &tag),
            (&key, &nonce, b"aad", sealed, &other_tag),
        ];
        for (key, nonce, aad, mut buffer, tag) in cases {
            assert_eq!(
                xchacha20poly1305_open(key, nonce, aad, &mut buffer, tag),
                Err(Refused)
            );
        }
    }
}
