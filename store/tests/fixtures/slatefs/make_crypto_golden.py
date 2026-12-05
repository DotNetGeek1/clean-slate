"""Prints the SlateFS extent-encryption known-answer values used by store/tests/slatefs_crypto.rs
and the unit tests in store/src/slatefs/crypto.rs (#536).

This is an independent implementation written from docs/SLATEFS-CORE.md section 5 and its
amendment log, not from the Rust code. HChaCha20 is written out here and checked against
draft-irtf-cfrg-xchacha-03 section 2.2.1; ChaCha20-Poly1305 (IETF) comes from the Python
`cryptography` package; HKDF-SHA256 is built from `hmac`/`hashlib` and checked against
RFC 5869 A.1. The XChaCha20-Poly1305 construction is checked against the draft's A.3.1.

Run from anywhere: python make_crypto_golden.py (needs `pip install cryptography`). It
prints the values; the tests embed them as hex.
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        quarter_round(s, 0, 4, 8, 12)
        quarter_round(s, 1, 5, 9, 13)
        quarter_round(s, 2, 6, 10, 14)
        quarter_round(s, 3, 7, 11, 15)
        quarter_round(s, 0, 5, 10, 15)
        quarter_round(s, 1, 6, 11, 12)
        quarter_round(s, 2, 7, 8, 13)
        quarter_round(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha_seal(key, nonce24, plaintext, aad):
    subkey = hchacha20(key, nonce24[:16])
    out = ChaCha20Poly1305(subkey).encrypt(b"\0" * 4 + nonce24[16:], plaintext, aad)
    return out[:-16], out[-16:]


def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt if salt else b"\0" * 32, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def run(start, n):
    return bytes(range(start, start + n))


def labelled(label):
    return bytes([len(label)]) + label


hexs = bytes.hex
u32 = lambda v: struct.pack("<I", v)
u64 = lambda v: struct.pack("<Q", v)

# Self-checks against published vectors.
assert hexs(hchacha20(run(0, 32), bytes.fromhex("000000090000004a0000000031415927"))) == (
    "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
)
assert hexs(hkdf_sha256(bytes([0x0B] * 22), run(0, 13), run(0xF0, 10), 42)) == (
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)
draft_ct, draft_tag = xchacha_seal(
    run(0x80, 32),
    run(0x40, 24),
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
    b"future, sunscreen would be it.",
    bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
)
assert hexs(draft_tag) == "c0875924c1c7987947deafd8780acf49"
print("draft A.3.1 ciphertext", hexs(draft_ct))

# Format v1 constants (SLATEFS-CORE amendment log, FS2 extent encryption).
VERSION = 1
ALGORITHM = 1
DATA_LABEL = b"SlateFS1 extent data"
WRAP_LABEL = b"SlateFS1 extent key wrap"
KDF_LABEL = b"SlateFS1 dataset wrapping key"


def data_aad(uuid, dataset, extent, obj, page):
    return labelled(DATA_LABEL) + bytes([VERSION, ALGORITHM]) + uuid + u64(dataset) + u64(
        extent
    ) + u64(obj) + u64(page)


def wrap_aad(epoch, uuid, dataset, extent):
    return labelled(WRAP_LABEL) + bytes([VERSION, ALGORITHM]) + u32(epoch) + uuid + u64(
        dataset
    ) + u64(extent)


def kdf_info(epoch, uuid, dataset):
    return labelled(KDF_LABEL) + u32(epoch) + uuid + u64(dataset)


def record(epoch, wrap_nonce, wrapped, data_nonce, data_tag):
    return bytes([VERSION, ALGORITHM]) + u32(epoch) + wrap_nonce + wrapped + data_nonce + data_tag


# The fixture.
EPOCH = 7
secrets = {7: run(0xA0, 32), 8: run(0xC0, 32)}
uuid = run(0x10, 16)
dataset = 0x0102030405060708
extent = 0x1112131415161718
obj = 0x2122232425262728
page = 5
extent_key = run(0x40, 32)
data_nonce = run(0x60, 24)
wrap_nonce = run(0x80, 24)
rewrap_nonce = run(0xE0, 24)
plaintext = bytes(((i * 7 + 3) & 0xFF) for i in range(4096))

d_aad = data_aad(uuid, dataset, extent, obj, page)
w_aad = wrap_aad(EPOCH, uuid, dataset, extent)
info = kdf_info(EPOCH, uuid, dataset)
print("data aad", len(d_aad), hexs(d_aad))
print("wrap aad", len(w_aad), hexs(w_aad))
print("kdf info", len(info), hexs(info))

wrapping_key = hkdf_sha256(secrets[EPOCH], b"", info, 32)
print("wrapping key epoch 7", hexs(wrapping_key))

data_ct, data_tag = xchacha_seal(extent_key, data_nonce, plaintext, d_aad)
print("data ciphertext first 32", hexs(data_ct[:32]))
print("data ciphertext sha256", hashlib.sha256(data_ct).hexdigest())
print("data tag", hexs(data_tag))

wrapped_ct, wrapped_tag = xchacha_seal(wrapping_key, wrap_nonce, extent_key, w_aad)
print("wrapped key + tag", hexs(wrapped_ct + wrapped_tag))
rec = record(EPOCH, wrap_nonce, wrapped_ct + wrapped_tag, data_nonce, data_tag)
print("record", len(rec), hexs(rec))

# Rotation: the same extent key re-wrapped under epoch 8 with nonce 0xe0...
info8 = kdf_info(8, uuid, dataset)
wrapping_key8 = hkdf_sha256(secrets[8], b"", info8, 32)
re_ct, re_tag = xchacha_seal(wrapping_key8, rewrap_nonce, extent_key, wrap_aad(8, uuid, dataset, extent))
rec8 = record(8, rewrap_nonce, re_ct + re_tag, data_nonce, data_tag)
print("rewrapped record epoch 8", len(rec8), hexs(rec8))
