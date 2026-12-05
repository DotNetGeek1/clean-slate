#!/usr/bin/env python3
"""Generate the SlateFS name tables (#535) from the Unicode Character Database.

Usage:
    python names/tools/gen_tables.py UCD_DIR          # write the generated files
    python names/tools/gen_tables.py UCD_DIR --check  # fail if the checked-in files differ

UCD_DIR holds these files of the pinned version, downloaded from
https://www.unicode.org/Public/18.0.0/ucd/ :
UnicodeData.txt, DerivedNormalizationProps.txt, NormalizationTest.txt.
Each is checked against the SHA-256 below before anything is read, so the output depends only on
the pinned version.

Writes:
- names/src/tables.rs: the property, composition and decomposition tables.
- names/tests/data/NormalizationTest-18.0.0-subset.txt: the official test file's data lines
  (comments dropped), with the Part 1 Hangul syllable lines sampled (see `keep_hangul`).
"""

import hashlib
import sys
from pathlib import Path

VERSION = (18, 0, 0)
VERSION_TEXT = "%d.%d.%d" % VERSION
SHA256 = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "DerivedNormalizationProps.txt": "98ac7f67d985fe781e317f6182e885e94cabb0c314769e6dd73e48b226931ccd",
    "NormalizationTest.txt": "25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3",
}

ROOT = Path(__file__).resolve().parents[1]
TABLES = ROOT / "src" / "tables.rs"
VECTORS = ROOT / "tests" / "data" / ("NormalizationTest-%s-subset.txt" % VERSION_TEXT)

S_BASE, S_COUNT = 0xAC00, 11172
T_COUNT = 28

# Property entry: start << 10 | quick-check << 8 | combining class.
QC_YES, QC_MAYBE, QC_NO = 0, 1, 2
MASK21 = (1 << 21) - 1


def read(ucd: Path, name: str) -> str:
    data = (ucd / name).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[name]:
        sys.exit(f"{name}: SHA-256 {digest} is not the pinned Unicode {VERSION_TEXT} file")
    return data.decode("utf-8")


def parse_unicode_data(text: str):
    ccc = {}
    canonical = {}
    for line in text.splitlines():
        fields = line.split(";")
        cp = int(fields[0], 16)
        if int(fields[3]):
            ccc[cp] = int(fields[3])
        decomposition = fields[5]
        if decomposition and not decomposition.startswith("<"):
            canonical[cp] = [int(part, 16) for part in decomposition.split()]
    return ccc, canonical


def parse_ranges(text: str, prop: str):
    """Code points and values of `prop` in a DerivedNormalizationProps-style file."""
    found = {}
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        fields = [field.strip() for field in line.split(";")]
        if fields[1] != prop:
            continue
        value = fields[2] if len(fields) > 2 else "Y"
        if ".." in fields[0]:
            low, high = (int(part, 16) for part in fields[0].split(".."))
        else:
            low = high = int(fields[0], 16)
        for cp in range(low, high + 1):
            found[cp] = value
    return found


def full_decomposition(cp, canonical):
    if S_BASE <= cp < S_BASE + S_COUNT:
        index = cp - S_BASE
        out = [0x1100 + index // (21 * T_COUNT), 0x1161 + (index % (21 * T_COUNT)) // T_COUNT]
        if index % T_COUNT:
            out.append(0x11A7 + index % T_COUNT)
        return out
    if cp not in canonical:
        return [cp]
    out = []
    for part in canonical[cp]:
        out.extend(full_decomposition(part, canonical))
    return out


def hex_rows(values, width, per_line):
    lines = []
    for start in range(0, len(values), per_line):
        chunk = values[start : start + per_line]
        lines.append("    " + " ".join("0x%0*x," % (width, value) for value in chunk))
    return "\n".join(lines)


def generate_tables(ucd: Path) -> str:
    ccc, canonical = parse_unicode_data(read(ucd, "UnicodeData.txt"))
    derived = read(ucd, "DerivedNormalizationProps.txt")
    nfc_qc = parse_ranges(derived, "NFC_QC")
    exclusion = set(parse_ranges(derived, "Full_Composition_Exclusion"))

    # What the algorithm in src/lib.rs relies on; a new version that breaks one of these needs
    # the algorithm reviewed, not the tables regenerated.
    qc_no = {cp for cp, value in nfc_qc.items() if value == "N"}
    assert qc_no == exclusion, "NFC_QC=No is exactly Full_Composition_Exclusion"
    assert exclusion <= set(canonical), "every excluded character has a canonical decomposition"
    primary = {cp: parts for cp, parts in canonical.items() if cp not in exclusion}
    assert all(len(parts) == 2 for parts in primary.values()), "primary composites have pairs"
    for parts in primary.values():
        for part in parts:
            # The service check decomposes only characters that pass the quick check, with the
            # primary composites alone: their decompositions must stay inside that set.
            assert part not in exclusion, "a primary composite decomposes to an excluded character"
    for cp in range(S_BASE, S_BASE + S_COUNT):
        assert cp not in canonical and cp not in nfc_qc and cp not in ccc
    assert all(0 < value < 256 for value in ccc.values())
    # The reserved forms (`.`, `..`, NUL, `/`) give the same answer before and after NFC only if
    # no canonical decomposition contains one of those characters (src/lib.rs `reserved`).
    for parts in canonical.values():
        assert not {0x00, 0x2E, 0x2F} & set(parts), "a canonical decomposition holds NUL, . or /"
    max_decomposition = max(
        len(full_decomposition(cp, canonical))
        for cp in list(canonical) + [S_BASE, S_BASE + 1]
    )

    # Runs of (quick check, combining class) over every code point.
    props = []
    previous = None
    for cp in range(0x110000):
        value = nfc_qc.get(cp, "Y")
        qc = {"Y": QC_YES, "M": QC_MAYBE, "N": QC_NO}[value]
        current = (qc, ccc.get(cp, 0))
        if current != previous:
            props.append(cp << 10 | qc << 8 | current[1])
            previous = current

    composition = sorted(
        (parts[0] << 21 | parts[1], cp) for cp, parts in primary.items()
    )
    composition_entries = [cp << 42 | pair for pair, cp in composition]
    keys = [entry & ((1 << 42) - 1) for entry in composition_entries]
    assert len(set(keys)) == len(keys), "one composite per pair"
    by_composite = sorted(range(len(composition_entries)), key=lambda i: composition_entries[i] >> 42)
    assert len(by_composite) < 1 << 16

    excluded = []
    for cp in sorted(exclusion):
        parts = canonical[cp]
        assert 1 <= len(parts) <= 2 and all(part != 0 for part in parts)
        second = parts[1] if len(parts) == 2 else 0
        excluded.append(cp << 42 | parts[0] << 21 | second)

    for value in [cp for cp in canonical] + [p for parts in canonical.values() for p in parts]:
        assert value <= MASK21

    return f"""// Generated by names/tools/gen_tables.py from the Unicode {VERSION_TEXT} Character Database.
// Do not edit: change the script and run it again (see src/lib.rs).
// UnicodeData.txt SHA-256 {SHA256["UnicodeData.txt"]}
// DerivedNormalizationProps.txt SHA-256 {SHA256["DerivedNormalizationProps.txt"]}

/// The Unicode version these tables come from, as the volume record stores it:
/// `major << 16 | minor << 8 | update`.
pub const UNICODE_VERSION: u32 = 0x{VERSION[0] << 16 | VERSION[1] << 8 | VERSION[2]:08x}; // {VERSION_TEXT}

/// The longest full canonical decomposition of one character, in code points.
pub const MAX_DECOMPOSITION_LEN: usize = {max_decomposition};

/// NFC quick check and canonical combining class, as runs over all code points: each entry is
/// `start << 10 | quick_check << 8 | combining_class` (quick check 0 Yes, 1 Maybe, 2 No) and holds
/// until the next entry's start.
#[rustfmt::skip]
pub static PROPS: [u32; {len(props)}] = [
{hex_rows(props, 8, 8)}
];

/// Primary composites: `composite << 42 | first << 21 | second`, sorted by `first << 21 | second`.
/// Read both ways: composing a pair, and decomposing a composite through `BY_COMPOSITE`.
#[rustfmt::skip]
pub static COMPOSITION: [u64; {len(composition_entries)}] = [
{hex_rows(composition_entries, 16, 4)}
];

/// Indexes into `COMPOSITION`, sorted by composite.
#[rustfmt::skip]
pub static BY_COMPOSITE: [u16; {len(by_composite)}] = [
{hex_rows(by_composite, 4, 12)}
];

/// Canonical decompositions of the characters excluded from composition (NFC quick check No):
/// `character << 42 | first << 21 | second`, `second` 0 for a singleton, sorted by character.
/// Only the normaliser needs these; the service check refuses such characters outright.
#[cfg(feature = "normalize")]
#[rustfmt::skip]
pub static EXCLUDED: [u64; {len(excluded)}] = [
{hex_rows(excluded, 16, 4)}
];
"""


def keep_hangul(cp: int) -> bool:
    """The Part 1 Hangul syllable lines kept: an LV, the next LVT and the last LVT of every
    seventh leading consonant and vowel pair, and the last syllable."""
    index = cp - S_BASE
    return ((index // T_COUNT) % 7 == 0 and index % T_COUNT in (0, 1, T_COUNT - 1)) or (
        index == S_COUNT - 1
    )


def generate_vectors(ucd: Path) -> str:
    out = [
        f"# Data lines of NormalizationTest-{VERSION_TEXT}.txt (https://www.unicode.org/Public/{VERSION_TEXT}/ucd/),",
        f"# SHA-256 {SHA256['NormalizationTest.txt']}, comments removed.",
        "# Every line of every part is kept except the Part 1 Hangul syllable lines, of which",
        "# names/tools/gen_tables.py keep_hangul keeps a sample. Generated: do not edit.",
        "# Unicode data: Copyright (c) Unicode, Inc. Unicode License v3 (THIRD-PARTY-NOTICES.md).",
    ]
    part = None
    for line in read(ucd, "NormalizationTest.txt").splitlines():
        if line.startswith("@Part"):
            part = line.split()[0]
            out.append(part)
            continue
        data = line.split("#")[0].strip()
        if not data:
            continue
        columns = data.split(";")
        source = columns[0].split()
        if part == "@Part1" and len(source) == 1:
            cp = int(source[0], 16)
            if S_BASE <= cp < S_BASE + S_COUNT and not keep_hangul(cp):
                continue
        out.append(";".join(columns[:5]))
    return "\n".join(out) + "\n"


def main() -> int:
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--check"):
        sys.exit(__doc__)
    ucd = Path(sys.argv[1])
    outputs = {TABLES: generate_tables(ucd), VECTORS: generate_vectors(ucd)}
    if len(sys.argv) == 3:
        # A Windows checkout may have CRLF line endings; the content is what must match.
        stale = [
            path
            for path, text in outputs.items()
            if path.read_bytes().replace(b"\r\n", b"\n") != text.encode()
        ]
        for path in stale:
            print(f"{path} differs from the generator's output", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
