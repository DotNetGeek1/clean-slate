use alloc::vec;
use alloc::vec::Vec;

use super::*;

const LOAD_BASE: u64 = 0x0000_4000_0000_0000;

const TEXT: Segment = Segment {
    offset_from_base: 0,
    file_offset: 0,
    filesz: 0x100,
    memsz: 0x100,
    flags: SEGMENT_R | SEGMENT_X,
};
const DATA: Segment = Segment {
    offset_from_base: 0x1000,
    file_offset: 0x1000,
    filesz: 0x10,
    memsz: 0x2000,
    flags: SEGMENT_R | SEGMENT_W,
};
const SEGMENTS: [Segment; 2] = [TEXT, DATA];

fn image() -> Vec<u8> {
    (0..0x1010u32).map(|index| index as u8).collect()
}

fn manifest(grants: &[GrantId]) -> ManifestSpec<'_> {
    ManifestSpec {
        name: "hello",
        version: Version {
            major: 1,
            minor: 2,
            patch: 3,
        },
        has_window: false,
        heap_pages: 16,
        grants,
    }
}

fn load(segments: &[Segment]) -> LoadSpec<'_> {
    LoadSpec {
        load_base: LOAD_BASE,
        entry_offset: 0x10,
        stack_pages: 4,
        segments,
    }
}

fn sample() -> Vec<u8> {
    encode(
        &manifest(&[GrantId::Console, GrantId::Spawn]),
        &load(&SEGMENTS),
        &image(),
    )
    .expect("sample package")
}

/// Recomputes the hash after a test edits the bytes, so the edit reaches the section checks.
fn reseal(bytes: &mut [u8]) {
    let hash = compute_hash(bytes, bytes.len());
    bytes[HASH_OFFSET..HEADER_SIZE].copy_from_slice(&hash);
}

fn header_u32(bytes: &[u8], at: usize) -> usize {
    read_u32(bytes, at).unwrap() as usize
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn load_offset(bytes: &[u8]) -> usize {
    header_u32(bytes, 24)
}

/// Offset of segment record `index`'s field at `field`.
fn segment_field(bytes: &[u8], index: usize, field: usize) -> usize {
    load_offset(bytes) + LOAD_FIXED_SIZE + index * SEGMENT_RECORD_SIZE + field
}

fn edited(edit: impl FnOnce(&mut Vec<u8>)) -> Result<(), PackageError> {
    let mut bytes = sample();
    edit(&mut bytes);
    reseal(&mut bytes);
    Package::parse(&bytes).map(|_| ())
}

#[test]
fn round_trip() {
    let bytes = sample();
    let package = Package::parse(&bytes).unwrap();
    assert_eq!(package.name(), "hello");
    assert_eq!(
        package.version(),
        Version {
            major: 1,
            minor: 2,
            patch: 3
        }
    );
    assert!(!package.has_window());
    assert_eq!(package.heap_pages(), 16);
    assert_eq!(
        package.grants().collect::<Vec<_>>(),
        vec![GrantId::Console, GrantId::Spawn]
    );
    assert_eq!(package.grant_count(), 2);
    assert_eq!(package.load_base(), LOAD_BASE);
    assert_eq!(package.entry_offset(), 0x10);
    assert_eq!(package.stack_pages(), 4);
    assert_eq!(package.segment_count(), 2);
    assert_eq!(package.segments().collect::<Vec<_>>(), SEGMENTS.to_vec());
    assert_eq!(package.image(), image().as_slice());
    assert_eq!(package.sha256(), &bytes[HASH_OFFSET..HEADER_SIZE]);
}

#[test]
fn window_flag_round_trips() {
    let mut spec = manifest(&[GrantId::GraphicsAppRole]);
    spec.has_window = true;
    let bytes = encode(&spec, &load(&SEGMENTS), &image()).unwrap();
    assert!(Package::parse(&bytes).unwrap().has_window());
}

#[test]
fn encoder_sorts_and_drops_repeated_grants() {
    let bytes = encode(
        &manifest(&[GrantId::Spawn, GrantId::Console, GrantId::Spawn]),
        &load(&SEGMENTS),
        &image(),
    )
    .unwrap();
    assert_eq!(bytes, sample());
}

#[test]
fn every_grant_fits() {
    let bytes = encode(&manifest(&GrantId::ALL), &load(&SEGMENTS), &image()).unwrap();
    let package = Package::parse(&bytes).unwrap();
    assert_eq!(package.grants().collect::<Vec<_>>(), GrantId::ALL.to_vec());
}

#[test]
fn grant_ids_are_stable() {
    for (index, grant) in GrantId::ALL.iter().enumerate() {
        assert_eq!(usize::from(grant.id()), index + 1);
        assert_eq!(GrantId::from_id(grant.id()), Some(*grant));
    }
    assert_eq!(GrantId::from_id(0), None);
    assert_eq!(GrantId::from_id(GrantId::ALL.len() as u8 + 1), None);
}

#[test]
fn every_truncation_is_refused() {
    let bytes = sample();
    for len in 0..bytes.len() {
        assert_eq!(
            Package::parse(&bytes[..len]).err(),
            Some(PackageError::Truncated),
            "truncated to {len} bytes"
        );
    }
}

#[test]
fn every_flipped_byte_is_refused() {
    let bytes = sample();
    for index in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[index] ^= 0x01;
        assert!(Package::parse(&flipped).is_err(), "byte {index} flipped");
    }
}

#[test]
fn trailing_bytes_are_refused() {
    let mut bytes = sample();
    bytes.push(0);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::TrailingBytes)
    );
}

#[test]
fn hash_mismatch() {
    let mut bytes = sample();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::HashMismatch)
    );
    let mut bytes = sample();
    bytes[HASH_OFFSET] ^= 0xff;
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::HashMismatch)
    );
}

#[test]
fn bad_magic() {
    let mut bytes = sample();
    bytes[0] = b'X';
    assert_eq!(Package::parse(&bytes).err(), Some(PackageError::BadMagic));
}

#[test]
fn unknown_format_version() {
    let mut bytes = sample();
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::UnsupportedVersion(2))
    );
    bytes[8..10].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::UnsupportedVersion(0))
    );
}

#[test]
fn header_size_and_reserved_fields() {
    assert_eq!(
        edited(|bytes| bytes[10] = 81),
        Err(PackageError::BadHeaderSize)
    );
    assert_eq!(
        edited(|bytes| bytes[40] = 1),
        Err(PackageError::ReservedNotZero)
    );
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 13] = 1),
        Err(PackageError::ReservedNotZero)
    );
    assert_eq!(
        edited(|bytes| {
            let at = load_offset(bytes) + 22;
            bytes[at] = 1;
        }),
        Err(PackageError::ReservedNotZero)
    );
    assert_eq!(
        edited(|bytes| {
            let at = segment_field(bytes, 0, 31);
            bytes[at] = 1;
        }),
        Err(PackageError::ReservedNotZero)
    );
}

#[test]
fn unknown_grant() {
    let grants_at = HEADER_SIZE + MANIFEST_FIXED_SIZE + "hello".len();
    assert_eq!(
        edited(|bytes| bytes[grants_at + 1] = 200),
        Err(PackageError::UnknownGrant(200))
    );
    assert_eq!(
        edited(|bytes| bytes[grants_at] = 0),
        Err(PackageError::UnknownGrant(0))
    );
}

#[test]
fn unsorted_or_repeated_grants() {
    let grants_at = HEADER_SIZE + MANIFEST_FIXED_SIZE + "hello".len();
    assert_eq!(
        edited(|bytes| bytes.swap(grants_at, grants_at + 1)),
        Err(PackageError::GrantsNotCanonical)
    );
    assert_eq!(
        edited(|bytes| bytes[grants_at + 1] = bytes[grants_at]),
        Err(PackageError::GrantsNotCanonical)
    );
}

#[test]
fn oversize_name() {
    let long = "a".repeat(MAX_NAME_BYTES + 1);
    let mut spec = manifest(&[]);
    spec.name = &long;
    assert_eq!(
        encode(&spec, &load(&SEGMENTS), &image()).err(),
        Some(PackageError::NameLength)
    );
    // A name length byte over the limit is refused before the lengths are compared.
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 7] = (MAX_NAME_BYTES + 1) as u8),
        Err(PackageError::NameLength)
    );
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 7] = 0),
        Err(PackageError::NameLength)
    );
    let longest = "a".repeat(MAX_NAME_BYTES);
    spec.name = &longest;
    let bytes = encode(&spec, &load(&SEGMENTS), &image()).unwrap();
    assert_eq!(Package::parse(&bytes).unwrap().name(), longest);
}

#[test]
fn bad_name() {
    let mut spec = manifest(&[]);
    spec.name = "two words";
    assert_eq!(
        encode(&spec, &load(&SEGMENTS), &image()).err(),
        Some(PackageError::BadName)
    );
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + MANIFEST_FIXED_SIZE] = 0xc3),
        Err(PackageError::BadName)
    );
}

#[test]
fn manifest_length_must_match() {
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 7] = 4),
        Err(PackageError::ManifestLength)
    );
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 12] = 1),
        Err(PackageError::ManifestLength)
    );
}

#[test]
fn oversize_grant_count() {
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 12] = (MAX_GRANTS + 1) as u8),
        Err(PackageError::TooManyGrants)
    );
}

#[test]
fn unknown_manifest_flags() {
    assert_eq!(
        edited(|bytes| bytes[HEADER_SIZE + 6] = 0x02),
        Err(PackageError::UnknownFlags)
    );
}

#[test]
fn oversize_heap() {
    let mut spec = manifest(&[]);
    spec.heap_pages = MAX_HEAP_PAGES as u32;
    assert!(encode(&spec, &load(&SEGMENTS), &image()).is_ok());
    spec.heap_pages = MAX_HEAP_PAGES as u32 + 1;
    assert_eq!(
        encode(&spec, &load(&SEGMENTS), &image()).err(),
        Some(PackageError::HeapTooLarge)
    );
}

#[test]
fn stack_pages_bounds() {
    for pages in [0, MAX_STACK_PAGES + 1] {
        let mut spec = load(&SEGMENTS);
        spec.stack_pages = pages;
        assert_eq!(
            encode(&manifest(&[]), &spec, &image()).err(),
            Some(PackageError::StackPages)
        );
    }
}

#[test]
fn oversize_image() {
    let big = vec![0u8; MAX_IMAGE_BYTES + 1];
    assert_eq!(
        encode(&manifest(&[]), &load(&SEGMENTS), &big).err(),
        Some(PackageError::ImageTooLarge)
    );
}

#[test]
fn oversize_total_length() {
    let mut bytes = sample();
    put_u32(&mut bytes, 12, (MAX_PACKAGE_BYTES + 1) as u32);
    assert_eq!(Package::parse(&bytes).err(), Some(PackageError::TooLarge));
    put_u32(&mut bytes, 12, u32::MAX);
    assert_eq!(Package::parse(&bytes).err(), Some(PackageError::TooLarge));
}

#[test]
fn segment_count_bounds() {
    assert_eq!(
        encode(&manifest(&[]), &load(&[]), &image()).err(),
        Some(PackageError::SegmentCount)
    );
    let many = [TEXT; MAX_SEGMENTS + 1];
    assert_eq!(
        encode(&manifest(&[]), &load(&many), &image()).err(),
        Some(PackageError::SegmentCount)
    );
    assert_eq!(
        edited(|bytes| {
            let at = load_offset(bytes) + 20;
            bytes[at..at + 2].copy_from_slice(&(MAX_SEGMENTS as u16 + 1).to_le_bytes());
        }),
        Err(PackageError::SegmentCount)
    );
    assert_eq!(
        edited(|bytes| {
            let at = load_offset(bytes) + 20;
            bytes[at..at + 2].copy_from_slice(&1u16.to_le_bytes());
        }),
        Err(PackageError::LoadLength)
    );
}

#[test]
fn overlapping_sections() {
    // The load table starts one byte inside the manifest.
    let mut bytes = sample();
    let load_at = load_offset(&bytes);
    put_u32(&mut bytes, 24, (load_at - 1) as u32);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionOverlap)
    );
    // The manifest starts inside the header.
    let mut bytes = sample();
    put_u32(&mut bytes, 16, (HEADER_SIZE - 1) as u32);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionOverlap)
    );
}

#[test]
fn gaps_between_sections() {
    let mut bytes = sample();
    put_u32(&mut bytes, 16, (HEADER_SIZE + 1) as u32);
    let manifest_len = header_u32(&bytes, 20);
    put_u32(&mut bytes, 20, (manifest_len - 1) as u32);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionLayout)
    );
    // The image stops short of the end of the file.
    let mut bytes = sample();
    let image_len = header_u32(&bytes, 36);
    put_u32(&mut bytes, 36, (image_len - 1) as u32);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionLayout)
    );
}

#[test]
fn out_of_range_sections() {
    let mut bytes = sample();
    let image_len = header_u32(&bytes, 36);
    put_u32(&mut bytes, 36, (image_len + 1) as u32);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionOutOfBounds)
    );
    let mut bytes = sample();
    put_u32(&mut bytes, 32, u32::MAX);
    put_u32(&mut bytes, 36, u32::MAX);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionOutOfBounds)
    );
    let mut bytes = sample();
    put_u32(&mut bytes, 16, u32::MAX);
    assert_eq!(
        Package::parse(&bytes).err(),
        Some(PackageError::SectionOutOfBounds)
    );
}

#[test]
fn bad_segment_flags() {
    for flags in [0, SEGMENT_W | SEGMENT_X, 0x08 | SEGMENT_R] {
        let segments = [TEXT, Segment { flags, ..DATA }];
        assert_eq!(
            encode(&manifest(&[]), &load(&segments), &image()).err(),
            Some(PackageError::BadSegmentFlags),
            "flags {flags:#x}"
        );
    }
}

#[test]
fn segment_sizes() {
    let segments = [
        TEXT,
        Segment {
            filesz: 0x20,
            memsz: 0x10,
            ..DATA
        },
    ];
    assert_eq!(
        encode(&manifest(&[]), &load(&segments), &image()).err(),
        Some(PackageError::SegmentSize)
    );
    let segments = [
        TEXT,
        Segment {
            filesz: 0,
            memsz: 0,
            ..DATA
        },
    ];
    assert_eq!(
        encode(&manifest(&[]), &load(&segments), &image()).err(),
        Some(PackageError::SegmentSize)
    );
}

#[test]
fn segment_outside_image() {
    let segments = [
        TEXT,
        Segment {
            filesz: 0x11,
            ..DATA
        },
    ];
    assert_eq!(
        encode(&manifest(&[]), &load(&segments), &image()).err(),
        Some(PackageError::SegmentOutOfImage)
    );
    assert_eq!(
        edited(|bytes| {
            let at = segment_field(bytes, 1, 8);
            bytes[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        }),
        Err(PackageError::SegmentOutOfImage)
    );
}

#[test]
fn segment_span_limit() {
    let segments = [
        TEXT,
        Segment {
            offset_from_base: MAX_IMAGE_SPAN - 0x1000,
            memsz: 0x2000,
            ..DATA
        },
    ];
    assert_eq!(
        encode(&manifest(&[]), &load(&segments), &image()).err(),
        Some(PackageError::SegmentSpan)
    );
    assert_eq!(
        edited(|bytes| {
            let at = segment_field(bytes, 1, 0);
            bytes[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        }),
        Err(PackageError::SegmentSpan)
    );
}

#[test]
fn overlapping_or_unordered_segments() {
    let segments = [
        TEXT,
        Segment {
            offset_from_base: 0x80,
            ..DATA
        },
    ];
    assert_eq!(
        encode(&manifest(&[]), &load(&segments), &image()).err(),
        Some(PackageError::SegmentOverlap)
    );
    assert_eq!(
        encode(&manifest(&[]), &load(&[DATA, TEXT]), &image()).err(),
        Some(PackageError::SegmentOverlap)
    );
}

#[test]
fn entry_must_be_in_code() {
    for entry_offset in [0x1000, 0x100, u64::MAX] {
        let mut spec = load(&SEGMENTS);
        spec.entry_offset = entry_offset;
        assert_eq!(
            encode(&manifest(&[]), &spec, &image()).err(),
            Some(PackageError::EntryOutsideCode),
            "entry {entry_offset:#x}"
        );
    }
}

#[test]
fn load_base_bounds() {
    for load_base in [
        0,
        LOAD_BASE + 1,
        USER_VA_END,
        USER_VA_END - PAGE_SIZE,
        u64::MAX,
    ] {
        let mut spec = load(&SEGMENTS);
        spec.load_base = load_base;
        assert_eq!(
            encode(&manifest(&[]), &spec, &image()).err(),
            Some(PackageError::BadLoadBase),
            "load base {load_base:#x}"
        );
    }
}
