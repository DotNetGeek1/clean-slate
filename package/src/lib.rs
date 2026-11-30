//! #445 the on-disk form of a native app: one file, a `.csapp` package.
//!
//! A package holds three sections behind a fixed header:
//!
//! - the **manifest**: the app's name, its version, the grants it asks for, its heap pages
//!   and whether it has a window;
//! - the **load table**: what the kernel needs to map the image, which is what
//!   `kernel/build.rs` generates for an embedded row today (`*_ENTRY_OFFSET`,
//!   `*_RELOCATED_BASE`, `*_SEGMENTS`), plus the stack pages a native program row names;
//! - the **image**: the file-backed bytes of every `PT_LOAD` segment from the image base,
//!   already relocated to the load base, with no zero fill: the same bytes the kernel embeds
//!   as `*_userspace.bin`.
//!
//! [`Package::parse`] is total: every length and offset is checked with checked arithmetic
//! against an explicit maximum, the SHA-256 over the file must match, and a bad package is a
//! [`PackageError`], never a panic. The parsed [`Package`] borrows the input; it copies
//! nothing. The encoder, [`encode`], is behind the `alloc` feature for host tools.
//!
//! The grant ids ([`GrantId`]) are this format's own, stable numbers. They name the
//! app-relevant grants of the system manifest's `Grant` (`service-fixtures`); turning a
//! [`GrantId`] into a `Grant` belongs to the launch path (#446), which also decides whether
//! the installer allows it. This crate does not depend on `service-fixtures`.
//!
//! The layout and its limits are written in `docs/SDK-APPLICATIONS.md` ("Application
//! packages"). All integers are little-endian.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

#[cfg(any(feature = "alloc", test))]
mod encode;
#[cfg(any(feature = "alloc", test))]
pub use encode::{encode, LoadSpec, ManifestSpec};

use clean_slate_native_abi::memory::NATIVE_MEMORY_MAX_BUDGET_PAGES;
use clean_slate_native_abi::spawn::{valid_program_name, PROGRAM_NAME_MAX};
use sha2::{Digest, Sha256};

/// The first eight bytes of every package.
pub const MAGIC: [u8; 8] = *b"CSAPPKG\0";
/// The only format version this crate reads and writes.
pub const FORMAT_VERSION: u16 = 1;
/// Bytes of the fixed header.
pub const HEADER_SIZE: usize = 80;
/// Where the SHA-256 sits in the header. It covers every other byte of the file: the header
/// before it and everything after the header.
pub const HASH_OFFSET: usize = 48;
/// Bytes of the SHA-256.
pub const HASH_LEN: usize = 32;

/// Fixed part of the manifest section; the name and the grant ids follow it.
pub const MANIFEST_FIXED_SIZE: usize = 16;
/// Fixed part of the load table; the segment records follow it.
pub const LOAD_FIXED_SIZE: usize = 24;
/// Bytes of one segment record.
pub const SEGMENT_RECORD_SIZE: usize = 32;

/// Longest app name: the program name limit of syscall 30, which starts native programs by
/// name.
pub const MAX_NAME_BYTES: usize = PROGRAM_NAME_MAX;
/// Most grants one package asks for: each defined grant at most once.
pub const MAX_GRANTS: usize = GrantId::ALL.len();
/// Most heap pages: the native memory limit (64 MiB).
pub const MAX_HEAP_PAGES: u64 = NATIVE_MEMORY_MAX_BUDGET_PAGES;
/// Most user stack pages.
pub const MAX_STACK_PAGES: u32 = 64;
/// Most `PT_LOAD` segments: `clean_slate_elf::MAX_LOAD_SEGMENTS`, which every native image
/// already meets.
pub const MAX_SEGMENTS: usize = 16;
/// Largest image section (16 MiB).
pub const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Largest virtual span of the image, zero fill included (64 MiB), measured from the load
/// base.
pub const MAX_IMAGE_SPAN: u64 = 64 * 1024 * 1024;
/// Largest manifest section.
pub const MAX_MANIFEST_BYTES: usize = MANIFEST_FIXED_SIZE + MAX_NAME_BYTES + MAX_GRANTS;
/// Largest load table.
pub const MAX_LOAD_BYTES: usize = LOAD_FIXED_SIZE + MAX_SEGMENTS * SEGMENT_RECORD_SIZE;
/// Largest package.
pub const MAX_PACKAGE_BYTES: usize =
    HEADER_SIZE + MAX_MANIFEST_BYTES + MAX_LOAD_BYTES + MAX_IMAGE_BYTES;

/// Page size of the load base and of the kernel's mappings.
pub const PAGE_SIZE: u64 = 4096;
/// End (exclusive) of the canonical user half; the whole image span must sit below it.
pub const USER_VA_END: u64 = 1 << 47;

/// Manifest flag: the app opens a window (it is a graphics client of the compositor).
pub const MANIFEST_FLAG_WINDOW: u8 = 1 << 0;

/// Segment flag bits, the ELF `p_flags` low bits the kernel's `EmbeddedSegment` carries.
pub const SEGMENT_X: u8 = 1;
pub const SEGMENT_W: u8 = 2;
pub const SEGMENT_R: u8 = 4;

const _: () = assert!(MAX_PACKAGE_BYTES <= u32::MAX as usize);
// The name length and the grant count are one byte each.
const _: () = assert!(MAX_NAME_BYTES <= u8::MAX as usize);
const _: () = assert!(MAX_GRANTS <= u8::MAX as usize);
const _: () = assert!(HASH_OFFSET + HASH_LEN == HEADER_SIZE);

/// Why a package was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageError {
    /// Fewer bytes than the header, or than the header's total length.
    Truncated,
    /// Bytes after the header's total length.
    TrailingBytes,
    /// The header's total length is over [`MAX_PACKAGE_BYTES`].
    TooLarge,
    BadMagic,
    /// A format version this crate does not read.
    UnsupportedVersion(u16),
    /// The header names a header size other than [`HEADER_SIZE`].
    BadHeaderSize,
    /// A reserved field or reserved bits are not zero.
    ReservedNotZero,
    /// A section ends past the package.
    SectionOutOfBounds,
    /// A section starts before the previous one ends.
    SectionOverlap,
    /// The sections are not manifest, load table, image, back to back from the header to
    /// the end of the file.
    SectionLayout,
    /// The SHA-256 does not match the bytes.
    HashMismatch,
    /// The manifest section is shorter than its fixed part or is not exactly its fixed part,
    /// name and grants.
    ManifestLength,
    /// The name is empty or longer than [`MAX_NAME_BYTES`].
    NameLength,
    /// The name is not printable ASCII without spaces.
    BadName,
    /// Manifest flags this format does not define.
    UnknownFlags,
    /// More heap pages than [`MAX_HEAP_PAGES`].
    HeapTooLarge,
    /// More grants than [`MAX_GRANTS`].
    TooManyGrants,
    /// A grant id this format does not define.
    UnknownGrant(u8),
    /// Grant ids are not strictly ascending (unsorted or repeated).
    GrantsNotCanonical,
    /// The load table is shorter than its fixed part or is not exactly its fixed part and
    /// its segment records.
    LoadLength,
    /// The load base is zero, not page aligned, or puts the image outside the user half.
    BadLoadBase,
    /// No stack, or more than [`MAX_STACK_PAGES`].
    StackPages,
    /// No segments, or more than [`MAX_SEGMENTS`].
    SegmentCount,
    /// Segment flags outside `R|W|X`, none at all, or both `W` and `X`.
    BadSegmentFlags,
    /// A segment with no memory, or with more file bytes than memory.
    SegmentSize,
    /// A segment's file bytes are not inside the image section.
    SegmentOutOfImage,
    /// A segment ends past [`MAX_IMAGE_SPAN`].
    SegmentSpan,
    /// Segments are not in address order, or overlap.
    SegmentOverlap,
    /// The entry point is not in the file bytes of an executable segment.
    EntryOutsideCode,
    /// The image section is larger than [`MAX_IMAGE_BYTES`].
    ImageTooLarge,
}

/// A grant a package may ask for. The numbers are the on-disk ids and never change; a new
/// grant takes the next number. Each names the system manifest `Grant` of the same name
/// (`service-fixtures`), which says what it gives. The mapping to `Grant` is the launch
/// path's (#446).
///
/// Left out on purpose are the grants that belong to one system service or to a Linux row:
/// `BlockDevice`, `ObjectServiceRole`, `NetworkService`, `ConsoleInput`, `TmpObjects`,
/// `NetworkClient` (Linux sockets), `GraphicsPort`, `DisplayPresenter`, `InputSeat`,
/// `GraphicsShellRole`, `AuditReader`, `AuditStore`, `ConsoleService`, `ConsoleFrontEnd`,
/// `LauncherClient`, `LauncherPower` and `LedgerService`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum GrantId {
    /// `Grant::Console`: a console capability in the launch page.
    Console = 1,
    /// `Grant::ConsoleClient`: one console stream per connection to the console service.
    ConsoleClient = 2,
    /// `Grant::ConsoleSession`: console streams that belong to the console session.
    ConsoleSession = 3,
    /// `Grant::NativeNetworkClient`: the network client authority of a native image.
    NetworkClient = 4,
    /// `Grant::NetworkStats`: read the network service's per-app counters.
    NetworkStats = 5,
    /// `Grant::GraphicsAppRole`: connect to the compositor as an app with a window.
    GraphicsAppRole = 6,
    /// `Grant::HomeDirectory`: the home directory.
    HomeDirectory = 7,
    /// `Grant::DocumentsDirectory`: the home directory's `Documents/` folder alone.
    DocumentsDirectory = 8,
    /// `Grant::NativeSpawn`: start native programs (syscall 30).
    Spawn = 9,
    /// `Grant::SystemObserver`: read every process's resource row.
    SystemObserver = 10,
    /// `Grant::LedgerReader`: per-app summaries from the privacy ledger.
    LedgerReader = 11,
}

impl GrantId {
    /// Every grant id, in id order.
    pub const ALL: [GrantId; 11] = [
        GrantId::Console,
        GrantId::ConsoleClient,
        GrantId::ConsoleSession,
        GrantId::NetworkClient,
        GrantId::NetworkStats,
        GrantId::GraphicsAppRole,
        GrantId::HomeDirectory,
        GrantId::DocumentsDirectory,
        GrantId::Spawn,
        GrantId::SystemObserver,
        GrantId::LedgerReader,
    ];

    /// The grant with on-disk id `id`.
    pub const fn from_id(id: u8) -> Option<Self> {
        let mut index = 0;
        while index < Self::ALL.len() {
            if Self::ALL[index] as u8 == id {
                return Some(Self::ALL[index]);
            }
            index += 1;
        }
        None
    }

    /// The on-disk id.
    pub const fn id(self) -> u8 {
        self as u8
    }
}

/// The app's version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// One `PT_LOAD` segment, as the kernel's `EmbeddedSegment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Virtual address offset from the load base.
    pub offset_from_base: u64,
    /// Offset of the segment's file bytes in the image section.
    pub file_offset: u64,
    /// File-backed bytes.
    pub filesz: u32,
    /// Bytes in memory; past `filesz` is zero fill.
    pub memsz: u32,
    /// [`SEGMENT_R`], [`SEGMENT_W`], [`SEGMENT_X`].
    pub flags: u8,
}

impl Segment {
    fn decode(record: &[u8]) -> Result<Self, PackageError> {
        if record.len() != SEGMENT_RECORD_SIZE {
            return Err(PackageError::LoadLength);
        }
        if record[25..32].iter().any(|byte| *byte != 0) {
            return Err(PackageError::ReservedNotZero);
        }
        Ok(Self {
            offset_from_base: read_u64(record, 0).ok_or(PackageError::LoadLength)?,
            file_offset: read_u64(record, 8).ok_or(PackageError::LoadLength)?,
            filesz: read_u32(record, 16).ok_or(PackageError::LoadLength)?,
            memsz: read_u32(record, 20).ok_or(PackageError::LoadLength)?,
            flags: record[24],
        })
    }
}

/// A checked package, borrowing the bytes it was parsed from.
#[derive(Clone, Copy, Debug)]
pub struct Package<'a> {
    name: &'a str,
    version: Version,
    flags: u8,
    heap_pages: u32,
    grants: &'a [u8],
    load_base: u64,
    entry_offset: u64,
    stack_pages: u32,
    segments: &'a [u8],
    image: &'a [u8],
    hash: &'a [u8],
}

impl<'a> Package<'a> {
    /// Checks `bytes` as a whole package and returns a view of it.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PackageError> {
        let layout = Header::parse(bytes)?;
        if compute_hash(bytes, layout.total) != bytes[HASH_OFFSET..HEADER_SIZE] {
            return Err(PackageError::HashMismatch);
        }
        let manifest = &bytes[layout.manifest.0..layout.manifest.1];
        let load = &bytes[layout.load.0..layout.load.1];
        let image = &bytes[layout.image.0..layout.image.1];
        if image.len() > MAX_IMAGE_BYTES {
            return Err(PackageError::ImageTooLarge);
        }
        let mut package = Self::parse_manifest(manifest)?;
        package.parse_load(load, image)?;
        package.image = image;
        package.hash = &bytes[HASH_OFFSET..HEADER_SIZE];
        Ok(package)
    }

    fn parse_manifest(manifest: &'a [u8]) -> Result<Self, PackageError> {
        if manifest.len() < MANIFEST_FIXED_SIZE {
            return Err(PackageError::ManifestLength);
        }
        let short = PackageError::ManifestLength;
        let version = Version {
            major: read_u16(manifest, 0).ok_or(short)?,
            minor: read_u16(manifest, 2).ok_or(short)?,
            patch: read_u16(manifest, 4).ok_or(short)?,
        };
        let flags = manifest[6];
        if flags & !MANIFEST_FLAG_WINDOW != 0 {
            return Err(PackageError::UnknownFlags);
        }
        let name_len = usize::from(manifest[7]);
        if name_len == 0 || name_len > MAX_NAME_BYTES {
            return Err(PackageError::NameLength);
        }
        let heap_pages = read_u32(manifest, 8).ok_or(short)?;
        if u64::from(heap_pages) > MAX_HEAP_PAGES {
            return Err(PackageError::HeapTooLarge);
        }
        let grant_count = usize::from(manifest[12]);
        if grant_count > MAX_GRANTS {
            return Err(PackageError::TooManyGrants);
        }
        if manifest[13..MANIFEST_FIXED_SIZE]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(PackageError::ReservedNotZero);
        }
        let name_end = MANIFEST_FIXED_SIZE.checked_add(name_len).ok_or(short)?;
        let grants_end = name_end.checked_add(grant_count).ok_or(short)?;
        if grants_end != manifest.len() {
            return Err(PackageError::ManifestLength);
        }
        let name = &manifest[MANIFEST_FIXED_SIZE..name_end];
        if !valid_program_name(name) {
            return Err(PackageError::BadName);
        }
        let name = core::str::from_utf8(name).map_err(|_| PackageError::BadName)?;
        let grants = &manifest[name_end..grants_end];
        let mut previous = 0u8;
        for &id in grants {
            if GrantId::from_id(id).is_none() {
                return Err(PackageError::UnknownGrant(id));
            }
            if id <= previous {
                return Err(PackageError::GrantsNotCanonical);
            }
            previous = id;
        }
        Ok(Self {
            name,
            version,
            flags,
            heap_pages,
            grants,
            load_base: 0,
            entry_offset: 0,
            stack_pages: 0,
            segments: &[],
            image: &[],
            hash: &[],
        })
    }

    fn parse_load(&mut self, load: &'a [u8], image: &[u8]) -> Result<(), PackageError> {
        if load.len() < LOAD_FIXED_SIZE {
            return Err(PackageError::LoadLength);
        }
        let short = PackageError::LoadLength;
        let load_base = read_u64(load, 0).ok_or(short)?;
        let entry_offset = read_u64(load, 8).ok_or(short)?;
        let stack_pages = read_u32(load, 16).ok_or(short)?;
        let segment_count = usize::from(read_u16(load, 20).ok_or(short)?);
        if load[22..LOAD_FIXED_SIZE].iter().any(|byte| *byte != 0) {
            return Err(PackageError::ReservedNotZero);
        }
        if load_base == 0 || load_base % PAGE_SIZE != 0 || load_base >= USER_VA_END {
            return Err(PackageError::BadLoadBase);
        }
        if stack_pages == 0 || stack_pages > MAX_STACK_PAGES {
            return Err(PackageError::StackPages);
        }
        if segment_count == 0 || segment_count > MAX_SEGMENTS {
            return Err(PackageError::SegmentCount);
        }
        let records_len = segment_count
            .checked_mul(SEGMENT_RECORD_SIZE)
            .ok_or(short)?;
        if LOAD_FIXED_SIZE.checked_add(records_len) != Some(load.len()) {
            return Err(PackageError::LoadLength);
        }
        let segments = &load[LOAD_FIXED_SIZE..];
        let image_len = image.len() as u64;
        let mut previous_end = 0u64;
        let mut entry_in_code = false;
        for record in segments.chunks_exact(SEGMENT_RECORD_SIZE) {
            let segment = Segment::decode(record)?;
            let flags = segment.flags;
            if flags == 0
                || flags & !(SEGMENT_R | SEGMENT_W | SEGMENT_X) != 0
                || (flags & SEGMENT_W != 0 && flags & SEGMENT_X != 0)
            {
                return Err(PackageError::BadSegmentFlags);
            }
            if segment.memsz == 0 || segment.filesz > segment.memsz {
                return Err(PackageError::SegmentSize);
            }
            let file_end = segment
                .file_offset
                .checked_add(u64::from(segment.filesz))
                .ok_or(PackageError::SegmentOutOfImage)?;
            if file_end > image_len {
                return Err(PackageError::SegmentOutOfImage);
            }
            let end = segment
                .offset_from_base
                .checked_add(u64::from(segment.memsz))
                .ok_or(PackageError::SegmentSpan)?;
            if end > MAX_IMAGE_SPAN {
                return Err(PackageError::SegmentSpan);
            }
            if segment.offset_from_base < previous_end {
                return Err(PackageError::SegmentOverlap);
            }
            previous_end = end;
            let file_backed_end = segment.offset_from_base + u64::from(segment.filesz);
            if flags & SEGMENT_X != 0
                && entry_offset >= segment.offset_from_base
                && entry_offset < file_backed_end
            {
                entry_in_code = true;
            }
        }
        // `previous_end` is the image span; MAX_IMAGE_SPAN keeps this sum from overflowing.
        if load_base
            .checked_add(previous_end)
            .is_none_or(|end| end > USER_VA_END)
        {
            return Err(PackageError::BadLoadBase);
        }
        if !entry_in_code {
            return Err(PackageError::EntryOutsideCode);
        }
        self.load_base = load_base;
        self.entry_offset = entry_offset;
        self.stack_pages = stack_pages;
        self.segments = segments;
        Ok(())
    }

    /// The app's name: what starts it, printable ASCII without spaces.
    pub fn name(&self) -> &'a str {
        self.name
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// Whether the app opens a window.
    pub fn has_window(&self) -> bool {
        self.flags & MANIFEST_FLAG_WINDOW != 0
    }

    /// Native memory budget (syscall 23) in pages; 0 for none.
    pub fn heap_pages(&self) -> u32 {
        self.heap_pages
    }

    /// The grants the package asks for, in id order, each once.
    pub fn grants(&self) -> impl Iterator<Item = GrantId> + 'a {
        self.grants.iter().filter_map(|id| GrantId::from_id(*id))
    }

    /// How many grants the package asks for.
    pub fn grant_count(&self) -> usize {
        self.grants.len()
    }

    /// Address the image's relocations were applied for, so the address the kernel must map
    /// it at.
    pub fn load_base(&self) -> u64 {
        self.load_base
    }

    /// Entry point, as an offset from the load base.
    pub fn entry_offset(&self) -> u64 {
        self.entry_offset
    }

    /// User stack pages.
    pub fn stack_pages(&self) -> u32 {
        self.stack_pages
    }

    /// The segments, in address order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + 'a {
        self.segments
            .chunks_exact(SEGMENT_RECORD_SIZE)
            .filter_map(|record| Segment::decode(record).ok())
    }

    pub fn segment_count(&self) -> usize {
        self.segments.len() / SEGMENT_RECORD_SIZE
    }

    /// The relocated file-backed image bytes.
    pub fn image(&self) -> &'a [u8] {
        self.image
    }

    /// The package's SHA-256, as stored in (and checked against) its header.
    pub fn sha256(&self) -> &'a [u8] {
        self.hash
    }
}

/// Section ranges `(start, end)` of a header that passed its own checks.
struct Header {
    total: usize,
    manifest: (usize, usize),
    load: (usize, usize),
    image: (usize, usize),
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, PackageError> {
        if bytes.len() < HEADER_SIZE {
            return Err(PackageError::Truncated);
        }
        if bytes[0..8] != MAGIC {
            return Err(PackageError::BadMagic);
        }
        let truncated = PackageError::Truncated;
        let version = read_u16(bytes, 8).ok_or(truncated)?;
        if version != FORMAT_VERSION {
            return Err(PackageError::UnsupportedVersion(version));
        }
        if usize::from(read_u16(bytes, 10).ok_or(truncated)?) != HEADER_SIZE {
            return Err(PackageError::BadHeaderSize);
        }
        if bytes[40..HASH_OFFSET].iter().any(|byte| *byte != 0) {
            return Err(PackageError::ReservedNotZero);
        }
        let total = read_len(bytes, 12)?;
        if total > MAX_PACKAGE_BYTES {
            return Err(PackageError::TooLarge);
        }
        if bytes.len() < total {
            return Err(PackageError::Truncated);
        }
        if bytes.len() > total {
            return Err(PackageError::TrailingBytes);
        }
        let manifest = section(bytes, 16, total)?;
        let load = section(bytes, 24, total)?;
        let image = section(bytes, 32, total)?;
        let mut expected_start = HEADER_SIZE;
        for (start, end) in [manifest, load, image] {
            if start < expected_start {
                return Err(PackageError::SectionOverlap);
            }
            if start > expected_start {
                return Err(PackageError::SectionLayout);
            }
            expected_start = end;
        }
        if expected_start != total {
            return Err(PackageError::SectionLayout);
        }
        Ok(Self {
            total,
            manifest,
            load,
            image,
        })
    }
}

/// The `(offset, length)` pair at `at`, as a range inside `total`.
fn section(bytes: &[u8], at: usize, total: usize) -> Result<(usize, usize), PackageError> {
    let start = read_len(bytes, at)?;
    let len = read_len(bytes, at + 4)?;
    let end = start
        .checked_add(len)
        .ok_or(PackageError::SectionOutOfBounds)?;
    if start > total || end > total {
        return Err(PackageError::SectionOutOfBounds);
    }
    Ok((start, end))
}

/// SHA-256 over `bytes[..total]` without the hash field.
fn compute_hash(bytes: &[u8], total: usize) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(&bytes[..HASH_OFFSET]);
    hasher.update(&bytes[HEADER_SIZE..total]);
    hasher.finalize().into()
}

fn read_len(bytes: &[u8], at: usize) -> Result<usize, PackageError> {
    let value = read_u32(bytes, at).ok_or(PackageError::Truncated)?;
    usize::try_from(value).map_err(|_| PackageError::TooLarge)
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let field = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(field.try_into().ok()?))
}

#[cfg(test)]
mod tests;
