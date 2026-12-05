"""Writes the SlateFS v1 golden fixtures used by store/tests/slatefs_tree.rs.

This is an independent encoder written from docs/SLATEFS-CORE.md section 3, not from the
Rust code, so the fixtures pin the format rather than echo the encoder. Run from this
directory: python make_golden.py
"""

import struct


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def page_ref(page: int, generation: int, checksum: int) -> bytes:
    return struct.pack("<QQII", page, generation, checksum, 0)


def selector() -> bytes:
    sector = bytearray(512)
    generation = 5
    struct.pack_into("<8sHHIQ", sector, 0, b"SLATEFS1", 1, 192, 512, 256)
    sector[24:40] = bytes(range(0x10, 0x20))
    struct.pack_into("<QB", sector, 40, generation, generation % 2)
    struct.pack_into("<QQQ", sector, 56, 0, 0, 1)
    sector[80:104] = page_ref(2, 5, 0x11223344)
    sector[104:128] = page_ref(3, 4, 0x55667788)
    sector[128:152] = page_ref(4, 5, 0x99AABBCC)
    sector[152:176] = page_ref(9, 5, 0x0D0E0F10)
    struct.pack_into("<Q", sector, 176, generation - 1)
    struct.pack_into("<I", sector, 184, crc32c(bytes(sector)))
    return bytes(sector)


def node(node_type, level, tree, owner, generation, page, records) -> bytes:
    data = bytearray(4096)
    payload = b"".join(struct.pack("<HH", len(k), len(v)) + k + v for k, v in records)
    slot_end = 64 + 2 * len(records)
    record_start = 4096 - len(payload)
    struct.pack_into("<4sBBHII", data, 0, b"SLN1", node_type, level, len(records), tree, 0)
    struct.pack_into("<QQQ", data, 16, owner, generation, page)
    struct.pack_into("<HH", data, 44, slot_end, record_start)
    offset = record_start
    for index, (key, value) in enumerate(records):
        struct.pack_into("<H", data, 64 + 2 * index, offset)
        offset += 4 + len(key) + len(value)
    data[record_start:] = payload
    struct.pack_into("<I", data, 40, crc32c(bytes(data)))
    return bytes(data)


def main() -> None:
    assert crc32c(b"123456789") == 0xE3069283
    leaf = node(1, 0, 1, 7, 3, 10, [(b"alpha", b"1"), (b"beta", b""), (b"gamma", b"\x00\x01\x02")])
    leaf_crc = struct.unpack_from("<I", leaf, 40)[0]
    internal = node(
        2, 1, 2, 0, 3, 11,
        [(b"alpha", page_ref(10, 3, leaf_crc)), (b"m", page_ref(12, 2, 0xDEADBEEF))],
    )
    for name, data in [("selector_512.bin", selector()), ("leaf.bin", leaf), ("internal.bin", internal)]:
        with open(name, "wb") as out:
            out.write(data)


if __name__ == "__main__":
    main()
