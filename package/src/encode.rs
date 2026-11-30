//! The encoder: writes a package from its parts, then parses the result, so it never returns
//! bytes [`Package::parse`] would refuse.

use alloc::vec::Vec;

use crate::{
    compute_hash, GrantId, Package, PackageError, Segment, Version, FORMAT_VERSION, HASH_OFFSET,
    HEADER_SIZE, LOAD_FIXED_SIZE, MAGIC, MANIFEST_FIXED_SIZE, MANIFEST_FLAG_WINDOW,
    MAX_IMAGE_BYTES, MAX_NAME_BYTES, MAX_SEGMENTS, SEGMENT_RECORD_SIZE,
};

/// The manifest of a package being written.
#[derive(Clone, Copy, Debug)]
pub struct ManifestSpec<'a> {
    pub name: &'a str,
    pub version: Version,
    pub has_window: bool,
    pub heap_pages: u32,
    /// In any order; the encoder sorts them and drops repeats.
    pub grants: &'a [GrantId],
}

/// The load table of a package being written.
#[derive(Clone, Copy, Debug)]
pub struct LoadSpec<'a> {
    pub load_base: u64,
    pub entry_offset: u64,
    pub stack_pages: u32,
    /// In address order.
    pub segments: &'a [Segment],
}

/// The package of `manifest`, `load` and `image`.
pub fn encode(
    manifest: &ManifestSpec<'_>,
    load: &LoadSpec<'_>,
    image: &[u8],
) -> Result<Vec<u8>, PackageError> {
    let name = manifest.name.as_bytes();
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(PackageError::NameLength);
    }
    if load.segments.is_empty() || load.segments.len() > MAX_SEGMENTS {
        return Err(PackageError::SegmentCount);
    }
    if image.len() > MAX_IMAGE_BYTES {
        return Err(PackageError::ImageTooLarge);
    }
    let mut grants: Vec<u8> = manifest.grants.iter().map(|grant| grant.id()).collect();
    grants.sort_unstable();
    grants.dedup();

    // The limits above keep every length below u32::MAX (`MAX_PACKAGE_BYTES`).
    let manifest_len = MANIFEST_FIXED_SIZE + name.len() + grants.len();
    let load_len = LOAD_FIXED_SIZE + load.segments.len() * SEGMENT_RECORD_SIZE;
    let manifest_offset = HEADER_SIZE;
    let load_offset = manifest_offset + manifest_len;
    let image_offset = load_offset + load_len;
    let total = image_offset + image.len();

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    for value in [
        total,
        manifest_offset,
        manifest_len,
        load_offset,
        load_len,
        image_offset,
        image.len(),
    ] {
        out.extend_from_slice(&(value as u32).to_le_bytes());
    }
    out.resize(HEADER_SIZE, 0);

    out.extend_from_slice(&manifest.version.major.to_le_bytes());
    out.extend_from_slice(&manifest.version.minor.to_le_bytes());
    out.extend_from_slice(&manifest.version.patch.to_le_bytes());
    out.push(if manifest.has_window {
        MANIFEST_FLAG_WINDOW
    } else {
        0
    });
    out.push(name.len() as u8);
    out.extend_from_slice(&manifest.heap_pages.to_le_bytes());
    out.push(grants.len() as u8);
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(name);
    out.extend_from_slice(&grants);

    out.extend_from_slice(&load.load_base.to_le_bytes());
    out.extend_from_slice(&load.entry_offset.to_le_bytes());
    out.extend_from_slice(&load.stack_pages.to_le_bytes());
    out.extend_from_slice(&(load.segments.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    for segment in load.segments {
        out.extend_from_slice(&segment.offset_from_base.to_le_bytes());
        out.extend_from_slice(&segment.file_offset.to_le_bytes());
        out.extend_from_slice(&segment.filesz.to_le_bytes());
        out.extend_from_slice(&segment.memsz.to_le_bytes());
        out.push(segment.flags);
        out.extend_from_slice(&[0; 7]);
    }

    out.extend_from_slice(image);
    debug_assert_eq!(out.len(), total);

    let hash = compute_hash(&out, total);
    out[HASH_OFFSET..HEADER_SIZE].copy_from_slice(&hash);
    Package::parse(&out)?;
    Ok(out)
}
