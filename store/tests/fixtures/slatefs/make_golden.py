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


def selector(sector_size: int, page_count: int, generation: int, deferred: bytes) -> bytes:
    sector = bytearray(sector_size)
    struct.pack_into("<8sHHIQ", sector, 0, b"SLATEFS1", 1, 192, sector_size, page_count)
    sector[24:40] = bytes(range(0x10, 0x20))
    # Generation, slot (generation mod 2) and copy number (0: these are first copies).
    struct.pack_into("<QBB", sector, 40, generation, generation % 2, 0)
    struct.pack_into("<QQQ", sector, 56, 0, 0, 1)
    sector[80:104] = page_ref(4, 5, 0x11223344)
    sector[104:128] = page_ref(5, 4, 0x55667788)
    sector[128:152] = page_ref(6, 5, 0x99AABBCC)
    sector[152:176] = deferred
    struct.pack_into("<Q", sector, 176, max(generation - 1, 0))
    struct.pack_into("<I", sector, 184, crc32c(bytes(sector)))
    return bytes(sector)


def node(node_type, level, tree, owner, generation, page, records, next_ref=None) -> bytes:
    """Records ascend in key order at ascending addresses and end at the record area's end:
    the page end, or 4072 in a deferred-free list node, whose last 24 bytes hold `next`."""
    data = bytearray(4096)
    record_end = 4096 if next_ref is None else 4096 - 24
    payload = b"".join(struct.pack("<HH", len(k), len(v)) + k + v for k, v in records)
    slot_end = 64 + 2 * len(records)
    record_start = record_end - len(payload)
    struct.pack_into("<4sBBHII", data, 0, b"SLN1", node_type, level, len(records), tree, 0)
    struct.pack_into("<QQQ", data, 16, owner, generation, page)
    struct.pack_into("<HH", data, 44, slot_end, record_start)
    offset = record_start
    for index, (key, value) in enumerate(records):
        struct.pack_into("<H", data, 64 + 2 * index, offset)
        offset += 4 + len(key) + len(value)
    data[record_start:record_end] = payload
    if next_ref is not None:
        data[record_end:] = next_ref
    struct.pack_into("<I", data, 40, crc32c(bytes(data)))
    return bytes(data)


def free_range(start: int, count: int):
    return (struct.pack(">Q", start), struct.pack("<Q", count))


def main() -> None:
    assert crc32c(b"123456789") == 0xE3069283
    leaf = node(1, 0, 1, 7, 3, 10, [(b"alpha", b"1"), (b"beta", b""), (b"gamma", b"\x00\x01\x02")])
    leaf_crc = struct.unpack_from("<I", leaf, 40)[0]
    internal = node(
        2, 1, 2, 0, 3, 11,
        [(b"alpha", page_ref(10, 3, leaf_crc)), (b"m", page_ref(12, 2, 0xDEADBEEF))],
    )
    empty_root = node(1, 0, 5, 0, 0, 4, [])
    deferred = node(
        3, 0, 4, 0, 6, 20,
        [free_range(5, 3), free_range(300, 1)],
        next_ref=page_ref(40, 6, 0xABCD),
    )
    fixtures = [
        ("selector_512.bin", selector(512, 256, 5, page_ref(9, 5, 0x0D0E0F10))),
        ("selector_4096.bin", selector(4096, 300, 0, bytes(24))),
        ("leaf.bin", leaf),
        ("internal.bin", internal),
        ("empty_root.bin", empty_root),
        ("deferred_free.bin", deferred),
    ]
    for name, data in fixtures:
        with open(name, "wb") as out:
            out.write(data)


if __name__ == "__main__":
    main()
