//! Extents, sparse files, range reads and writes and truncate (FS2, #543):
//! `docs/SLATEFS-CORE.md` section 4 (the extent paragraph and data tag 0x04) and the
//! `read_at`, `write_at` and `truncate` calls of section 7.
//!
//! **Records.** A file's logical page `i` (bytes `i * 4096` to `i * 4096 + 4095`) is either
//! missing, and reads as zeroes, or held by one extent record (data tag 0x04, key tag, object
//! ID and page index, both big-endian): schema version 1, extent ID u64, physical page u64,
//! page count u32, birth generation u64 and the payload's CRC-32C u32 (33 bytes). In v1 every
//! extent is one immutable 4 KiB page: a page count other than 1 is refused as incompatible
//! ([`ObjectError::Unsupported`]). On a volume with feature bit 0 the payload page holds the
//! extent's ciphertext and the record's CRC-32C covers it; the extent's key record (security
//! tag 0x03) is written and removed in the same transaction as the extent (#546, `keys.rs`).
//!
//! **Identity.** Extent IDs come from the volume record's extent-ID high-water, never from
//! data: an operation that writes `n` pages raises the high-water by exactly `n` in S(N + 1)
//! before it writes any record, and the extents take the IDs above the old high-water. ID 0
//! and `u64::MAX` are never issued; past [`MAX_EXTENT_ID`] the write is refused with
//! [`ObjectError::NoSpace`] before anything is written. A replaced or removed extent's ID is
//! never issued again, and [`commit_objects`](super::commit_objects) hands nothing back before
//! the transaction holding the record and its high-water is durable.
//!
//! **Writes.** A write replaces every page it touches with a new page (copy-on-write); a page
//! it covers only in part is read first, checked against its record (page, birth generation,
//! CRC-32C) and refused as [`ObjectError::Corrupt`] if it does not match, never replaced by
//! zeroes. Bytes of the old page past the file's length are cleared before the new bytes go
//! in. The replaced page goes to the deferred-free path: retired into R(N + 1), or free again
//! at once if this same transaction wrote it. A write of up to [`MAX_IO_BYTES`] bytes touches
//! at most 17 pages; its end is checked (`offset + len` overflowing u64 is
//! [`ObjectError::TooLarge`]).
//!
//! **Truncate.** Shrinking deletes the extents wholly past the new length through one range
//! scan that starts at the first such page (pages below it are not visited), and rewrites the
//! new last page with its tail cleared, so a later extend reads zeroes there. Before it writes
//! anything it counts what it would free; if that does not fit the transaction's payload
//! budget ([`MAX_PAYLOAD_PAGES`](super::MAX_PAYLOAD_PAGES) freed pages) it is refused with
//! [`ObjectError::TooLarge`]: never a partial truncate. Extending only records the length.
//! Removing or replacing a file deletes its extents the same way, in the same transaction, and
//! is refused with `TooLarge` when they do not fit (orphan cleanup of large files is #545).
//!
//! **Revisions.** A write or truncate that changes anything sets the file's revision to the
//! transaction's generation (section 4: a file's bytes or length).

use alloc::collections::btree_map::Entry;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Bound;

use super::codec::{read_array, read_u32, read_u64};
use super::crypto::{ExtentPlace, KeyRecord};
use super::geometry::{PageStore, FIRST_TREE_PAGE, PAGE_SIZE};
use super::keys::{identity, key_record_key, open_page, ExtentKeys, PlainPage, Sealing};
use super::objects::{
    NamespaceFinding, NotChecked, ObjectError, ObjectInfo, ObjectKind, ObjectReader, ObjectWriter,
    Scope,
};
use super::planner::MAX_PAYLOAD_PAGES;
use super::scrub::{DATA_EXTENT_TAG, EXTENT_KEY_BYTES, EXTENT_VALUE_BYTES, RECORD_VERSION};
use super::tree::BTree;

/// The most bytes one `read_at` or `write_at` moves (section 7).
pub const MAX_IO_BYTES: usize = 64 * 1024;
/// The page count of every v1 extent.
pub const EXTENT_PAGE_COUNT: u32 = 1;
/// The highest extent ID ever issued; `u64::MAX` is reserved and 0 is never issued.
pub const MAX_EXTENT_ID: u64 = u64::MAX - 1;
/// The most extents one `ObjectReader::extent_map` call (tests only) returns.
pub const MAX_EXTENT_MAP_ENTRIES: usize = 64;

const PAGE: u64 = PAGE_SIZE as u64;

/// One extent record: logical page `index` of a file is held by physical page `page`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// The logical page index within the file.
    pub index: u64,
    /// The extent ID, from the volume record's extent-ID high-water.
    pub id: u64,
    /// The physical payload page.
    pub page: u64,
    /// The generation that wrote the payload page.
    pub birth: u64,
    /// CRC-32C of the payload page.
    pub crc: u32,
}

/// The key of logical page `index` of `object`.
pub fn extent_key(object: u64, index: u64) -> [u8; EXTENT_KEY_BYTES] {
    let mut key = [0u8; EXTENT_KEY_BYTES];
    key[0] = DATA_EXTENT_TAG;
    key[1..9].copy_from_slice(&object.to_be_bytes());
    key[9..].copy_from_slice(&index.to_be_bytes());
    key
}

/// The exclusive end of `object`'s extent keys.
fn extent_end(object: u64) -> Result<[u8; 9], ObjectError> {
    let next = object.checked_add(1).ok_or(ObjectError::Corrupt)?;
    let mut key = [0u8; 9];
    key[0] = DATA_EXTENT_TAG;
    key[1..].copy_from_slice(&next.to_be_bytes());
    Ok(key)
}

/// Encodes an extent record's value.
pub fn encode_extent(extent: &Extent) -> [u8; EXTENT_VALUE_BYTES] {
    let mut value = [0u8; EXTENT_VALUE_BYTES];
    value[0] = RECORD_VERSION;
    value[1..9].copy_from_slice(&extent.id.to_le_bytes());
    value[9..17].copy_from_slice(&extent.page.to_le_bytes());
    value[17..21].copy_from_slice(&EXTENT_PAGE_COUNT.to_le_bytes());
    value[21..29].copy_from_slice(&extent.birth.to_le_bytes());
    value[29..33].copy_from_slice(&extent.crc.to_le_bytes());
    value
}

/// Decodes an extent record: its key's object ID and the extent. Another schema version or a
/// page count other than 1 is incompatible; anything else out of shape (lengths, extent ID 0)
/// is corrupt.
pub(super) fn decode_extent(key: &[u8], value: &[u8]) -> Result<(u64, Extent), ObjectError> {
    if key.len() != EXTENT_KEY_BYTES || key.first() != Some(&DATA_EXTENT_TAG) {
        return Err(ObjectError::Corrupt);
    }
    match value.first() {
        Some(&RECORD_VERSION) => {}
        Some(_) => return Err(ObjectError::Unsupported),
        None => return Err(ObjectError::Corrupt),
    }
    if value.len() != EXTENT_VALUE_BYTES {
        return Err(ObjectError::Corrupt);
    }
    if read_u32(value, 17)? != EXTENT_PAGE_COUNT {
        return Err(ObjectError::Unsupported);
    }
    let extent = Extent {
        index: u64::from_be_bytes(read_array(key, 9)?),
        id: read_u64(value, 1)?,
        page: read_u64(value, 9)?,
        birth: read_u64(value, 21)?,
        crc: read_u32(value, 29)?,
    };
    // Refused here, so no consumer (a read, or a remove or truncate that frees the page without
    // reading it) ever acts on an extent naming a selector page or born in no generation.
    if extent.id == 0
        || extent.id > MAX_EXTENT_ID
        || extent.birth == 0
        || extent.page < FIRST_TREE_PAGE
    {
        return Err(ObjectError::Corrupt);
    }
    Ok((u64::from_be_bytes(read_array(key, 1)?), extent))
}

/// The number of logical pages a file of `length` bytes spans.
pub(super) const fn pages_for(length: u64) -> u64 {
    length / PAGE + (length % PAGE != 0) as u64
}

/// The extents of `file` with index in `first..end`, at most `limit` of them, in index order.
pub(super) fn extents_in(
    store: &mut dyn PageStore,
    data: &BTree,
    file: u64,
    first: u64,
    end: Option<u64>,
    limit: usize,
) -> Result<Vec<Extent>, ObjectError> {
    let start = extent_key(file, first);
    let stop = match end {
        Some(end) => extent_key(file, end).to_vec(),
        None => extent_end(file)?.to_vec(),
    };
    let mut cursor = data.range(
        store,
        Bound::Included(start.as_slice()),
        Bound::Excluded(stop.as_slice()),
    )?;
    let mut found = Vec::new();
    while found.len() < limit {
        let Some(record) = cursor.next(store)? else {
            break;
        };
        let (object, extent) = decode_extent(&record.key, &record.value)?;
        if object != file {
            return Err(ObjectError::Corrupt);
        }
        found.push(extent);
    }
    Ok(found)
}

/// Reads `extent`'s payload page into `buffer` and checks it against the record: a page past
/// the selectors, born no later than `newest`, with the recorded CRC-32C (over the bytes
/// stored: the ciphertext on an encrypted volume). Never zeroes in place of a page that
/// fails. A device error keeps the engine's own mapping (`From<SlateError>`, #542 item 8: the
/// v2 set has no I/O status, so a read I/O error is `Corrupt`, and a poisoned writer is
/// `UnknownOutcome`): either way nothing is returned.
fn load_page(
    store: &mut dyn PageStore,
    extent: &Extent,
    newest: u64,
    buffer: &mut [u8],
) -> Result<(), ObjectError> {
    if extent.page < FIRST_TREE_PAGE || extent.birth > newest || extent.birth == 0 {
        return Err(ObjectError::Corrupt);
    }
    store.read_page(extent.page, buffer)?;
    if super::crc32c(buffer) != extent.crc {
        return Err(ObjectError::Corrupt);
    }
    Ok(())
}

/// [`load_page`], then the page's plaintext into `buffer` (#546): on an encrypted volume the
/// key record of (`dataset`, `extent.id`) is read from `security` and the page authenticated
/// against its volume, dataset, extent, `object` and page index before any byte is released;
/// every failure is refused and leaves no plaintext in `buffer`.
#[allow(clippy::too_many_arguments)]
fn load_plain(
    store: &mut dyn PageStore,
    sealing: &Sealing<'_>,
    security: &BTree,
    dataset: u64,
    object: u64,
    extent: &Extent,
    newest: u64,
    buffer: &mut [u8],
) -> Result<(), ObjectError> {
    load_page(store, extent, newest, buffer)?;
    open_page(sealing, store, security, dataset, object, extent, buffer)
}

/// The file behind a handle, refused unless it is a file.
fn open_file(
    reader: &mut ObjectReader<'_>,
    scope: &Scope,
    file: u64,
    epoch: u64,
) -> Result<ObjectInfo, ObjectError> {
    let info = reader.open(scope, file, epoch)?;
    if info.kind != ObjectKind::File {
        return Err(ObjectError::InvalidName);
    }
    Ok(info)
}

impl ObjectReader<'_> {
    /// Reads up to `out.len()` (at most [`MAX_IO_BYTES`]) bytes of the file `(file, epoch)`
    /// from `offset` and returns how many it read: fewer at the end of the file, 0 at or past
    /// it. Missing pages read as zeroes; every present page is checked against its record
    /// before any byte of it is returned. On any error the whole of `out` is zeroed (#546): a
    /// read that fails on a later page leaves no plaintext of the earlier ones behind.
    pub fn read_at(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ObjectError> {
        let result = self.read_at_inner(scope, file, epoch, offset, out);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    fn read_at_inner(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ObjectError> {
        if out.len() > MAX_IO_BYTES {
            return Err(ObjectError::TooLarge);
        }
        let info = open_file(self, scope, file, epoch)?;
        if offset >= info.length || out.is_empty() {
            return Ok(0);
        }
        let wanted = u64::try_from(out.len()).map_err(|_| ObjectError::TooLarge)?;
        let end = offset + wanted.min(info.length - offset);
        let first = offset / PAGE;
        let last = (end - 1) / PAGE;
        let (_, data) = self.data(scope.dataset)?;
        let newest = self.newest;
        let sealing = self.sealing;
        let security = self.security;
        let extents = extents_in(
            self.store,
            &data,
            file,
            first,
            Some(last + 1),
            MAX_IO_BYTES / PAGE_SIZE + 1,
        )?;
        // Found linearly (#711): `extents_in` returns at most `MAX_IO_BYTES / PAGE_SIZE + 1`
        // (17) extents, one per page index, since the tree's keys strictly increase (a node's
        // keys are checked increasing and within its parent's bounds when it is loaded).
        let present = extents;
        let mut page = PlainPage::new();
        for index in first..=last {
            let page_start = index * PAGE;
            let from = offset.max(page_start);
            // The last logical page ends past u64::MAX; no byte there is ever inside a file.
            let to = end.min(page_start.saturating_add(PAGE));
            let target = out
                .get_mut(span(from - offset, to - offset)?)
                .ok_or(ObjectError::Corrupt)?;
            match present.iter().find(|extent| extent.index == index) {
                Some(extent) => {
                    load_plain(
                        self.store,
                        &sealing,
                        &security,
                        scope.dataset,
                        file,
                        extent,
                        newest,
                        &mut page,
                    )?;
                    let source = page
                        .get(span(from - page_start, to - page_start)?)
                        .ok_or(ObjectError::Corrupt)?;
                    target.copy_from_slice(source);
                }
                None => target.fill(0),
            }
        }
        usize::try_from(end - offset).map_err(|_| ObjectError::Corrupt)
    }

    /// Up to `limit` (1 to [`MAX_EXTENT_MAP_ENTRIES`]) extents of the file `(file, epoch)`
    /// from logical page `first` on, in index order. Tests only (`test-hooks`): it exposes
    /// physical page numbers and payload CRCs, which no client needs.
    #[cfg(feature = "test-hooks")]
    pub fn extent_map(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        first: u64,
        limit: usize,
    ) -> Result<Vec<Extent>, ObjectError> {
        if limit == 0 || limit > MAX_EXTENT_MAP_ENTRIES {
            return Err(ObjectError::InvalidName);
        }
        open_file(self, scope, file, epoch)?;
        let (_, data) = self.data(scope.dataset)?;
        extents_in(self.store, &data, file, first, None, limit)
    }
}

/// The structural scrub's extent checks that need more than one record or a payload read
/// (#543), for one dataset's `extents` (object, extent) against its `objects`:
///
/// - an extent ID already held by another extent anywhere on the volume (`owners`, shared
///   by every dataset's call: extent IDs come from one volume-wide high-water) is
///   [`NamespaceFinding::DuplicateExtentId`];
/// - an extent born after `generation`, the generation scrubbed, is
///   [`NamespaceFinding::ExtentBornLater`];
/// - for a file whose length is not page-aligned and whose last page has an extent, that
///   page is read and checked (page, birth, CRC-32C; a page that fails is the scrub's error,
///   as any unreadable record is), on an encrypted volume opened with its key record (#546),
///   and a non-zero byte past the length is [`NamespaceFinding::ExtentTailNotZero`]. Cost:
///   one payload page read per such file.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_extents(
    store: &mut dyn PageStore,
    sealing: &Sealing<'_>,
    security: &BTree,
    dataset: u64,
    objects: &BTreeMap<u64, ObjectInfo>,
    extents: &[(u64, Extent)],
    generation: u64,
    owners: &mut BTreeMap<u64, (u64, u64, u64)>,
    findings: &mut Vec<NamespaceFinding>,
    not_checked: &mut Vec<NotChecked>,
) -> Result<(), ObjectError> {
    let mut page = PlainPage::new();
    for (object, extent) in extents {
        if let Entry::Vacant(first) = owners.entry(extent.id) {
            first.insert((dataset, *object, extent.index));
        } else {
            findings.push(NamespaceFinding::DuplicateExtentId {
                id: extent.id,
                dataset,
                object: *object,
                index: extent.index,
            });
        }
        if extent.birth > generation {
            findings.push(NamespaceFinding::ExtentBornLater {
                dataset,
                object: *object,
                index: extent.index,
            });
            continue;
        }
        let Some(info) = objects
            .get(object)
            .filter(|info| info.kind == ObjectKind::File)
        else {
            continue;
        };
        let tail = info.length % PAGE;
        if tail != 0 && extent.index == info.length / PAGE {
            // An encrypted extent without its key record cannot be opened: the scrub reports it
            // (`MissingKey`) instead of failing on it.
            if sealing.encrypted
                && security
                    .get(store, &key_record_key(dataset, extent.id))?
                    .is_none()
            {
                continue;
            }
            // Without keys (an administrative inspection) the page cannot be opened: the check is
            // listed as not made, never reported clean and never failing the scrub.
            if sealing.encrypted && sealing.provider.is_none() {
                not_checked.push(NotChecked::TailNeedsKeys {
                    dataset,
                    object: *object,
                    index: extent.index,
                });
                continue;
            }
            load_plain(
                store, sealing, security, dataset, *object, extent, generation, &mut page,
            )?;
            if page
                .get(span(tail, PAGE)?)
                .ok_or(ObjectError::Corrupt)?
                .iter()
                .any(|byte| *byte != 0)
            {
                findings.push(NamespaceFinding::ExtentTailNotZero {
                    dataset,
                    object: *object,
                    index: extent.index,
                });
            }
        }
    }
    Ok(())
}

/// `from..to` as a slice range.
fn span(from: u64, to: u64) -> Result<core::ops::Range<usize>, ObjectError> {
    let from = usize::try_from(from).map_err(|_| ObjectError::Corrupt)?;
    let to = usize::try_from(to).map_err(|_| ObjectError::Corrupt)?;
    Ok(from..to)
}

impl ObjectWriter<'_> {
    /// Writes `data` (at most [`MAX_IO_BYTES`]) into the file `(file, epoch)` at `offset`,
    /// extending its length if the write ends past it; `expected_revision` is the file's. An
    /// empty write changes nothing.
    pub fn write_at(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        offset: u64,
        data: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| w.write_at_inner(scope, file, epoch, offset, data, expected_revision))
    }

    /// Sets the length of the file `(file, epoch)` to `length`; `expected_revision` is the
    /// file's. Refused with [`ObjectError::TooLarge`], before anything is written, when the
    /// pages it would free do not fit the transaction.
    pub fn truncate(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        length: u64,
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        self.guarded(|w| w.truncate_inner(scope, file, epoch, length, expected_revision))
    }

    fn write_at_inner(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        offset: u64,
        bytes: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        if bytes.len() > MAX_IO_BYTES {
            return Err(ObjectError::TooLarge);
        }
        let len = u64::try_from(bytes.len()).map_err(|_| ObjectError::TooLarge)?;
        let end = offset.checked_add(len).ok_or(ObjectError::TooLarge)?;
        let mut reader = self.reader();
        let info = open_file(&mut reader, scope, file, epoch)?;
        reader.check_revision(&info, expected_revision, ObjectError::Conflict)?;
        if bytes.is_empty() {
            return Ok(info);
        }
        let (dataset, mut data) = reader.data(scope.dataset)?;
        let first = offset / PAGE;
        let last = (end - 1) / PAGE;
        let count = last - first + 1;
        let old = extents_in(
            reader.store,
            &data,
            file,
            first,
            Some(last + 1),
            MAX_IO_BYTES / PAGE_SIZE + 1,
        )?;
        self.check_budget(count, count_u64(old.len())?)?;
        // Found linearly (#711): `extents_in` returns at most `MAX_IO_BYTES / PAGE_SIZE + 1`
        // (17) extents, one per page index, since the tree's keys strictly increase (a node's
        // keys are checked increasing and within its parent's bounds when it is loaded).
        let replaced = old;
        // Every new page is built and sealed, and every old page it keeps bytes of is read,
        // checked and opened, before the first write: a damaged old page (or a key provider
        // that fails) refuses the write without poisoning the transaction. At most 17 pages.
        let newest = self.generation();
        let mut pages = Vec::new();
        for index in first..=last {
            let page_start = index * PAGE;
            let from = offset.max(page_start);
            // The last logical page ends past u64::MAX; no byte there is ever inside a file.
            let to = end.min(page_start.saturating_add(PAGE));
            let mut page = PlainPage::new();
            let old = replaced
                .iter()
                .find(|extent| extent.index == index)
                .copied();
            if let Some(extent) = &old {
                if to - from < PAGE {
                    self.load_old(dataset.dataset, file, extent, newest, &mut page)?;
                    // Bytes past the length were cleared by truncate; clear them again so
                    // no stale byte can come back by extending.
                    if info.length < page_start.saturating_add(PAGE) {
                        let keep = info.length.saturating_sub(page_start);
                        page.get_mut(span(keep, PAGE)?)
                            .ok_or(ObjectError::Corrupt)?
                            .fill(0);
                    }
                }
            }
            page.get_mut(span(from - page_start, to - page_start)?)
                .ok_or(ObjectError::Corrupt)?
                .copy_from_slice(
                    bytes
                        .get(span(from - offset, to - offset)?)
                        .ok_or(ObjectError::Corrupt)?,
                );
            pages.push((index, page, old));
        }
        let first = self.next_extent_ids(&data, file, count)?;
        let mut sealed = Vec::with_capacity(pages.len());
        for ((index, page, old), id) in pages.into_iter().zip(first..) {
            let (bytes, key) = self.seal_page(dataset.dataset, file, index, id, &page)?;
            sealed.push((index, id, bytes, key, old));
        }
        // The first write.
        self.take_extent_ids(&data, file, count)?;
        for (index, id, bytes, key, old) in sealed {
            self.replace_page(&mut data, file, index, id, &bytes, key, old)?;
        }
        let next = ObjectInfo {
            length: info.length.max(end),
            revision: self.generation(),
            ..info
        };
        self.put_object(&mut data, &next)?;
        self.store_data(&dataset, &data)?;
        Ok(next)
    }

    fn truncate_inner(
        &mut self,
        scope: &Scope,
        file: u64,
        epoch: u64,
        length: u64,
        expected_revision: Option<u64>,
    ) -> Result<ObjectInfo, ObjectError> {
        let mut reader = self.reader();
        let info = open_file(&mut reader, scope, file, epoch)?;
        reader.check_revision(&info, expected_revision, ObjectError::Conflict)?;
        if length == info.length {
            return Ok(info);
        }
        let (dataset, mut data) = reader.data(scope.dataset)?;
        let mut partial = None;
        let mut doomed = Vec::new();
        if length < info.length {
            let keep = pages_for(length);
            if length % PAGE != 0 {
                let last = keep - 1;
                partial = extents_in(reader.store, &data, file, last, Some(keep), 1)?
                    .first()
                    .copied();
            }
            let budget = MAX_PAYLOAD_PAGES as usize + 1;
            doomed = extents_in(reader.store, &data, file, keep, None, budget)?;
        }
        let rewrites = u64::from(partial.is_some());
        self.check_budget(rewrites, count_u64(doomed.len())? + rewrites)?;
        if let Some(extent) = partial {
            // Read, checked, opened and sealed again before the first write, as in `write_at`.
            let mut page = PlainPage::new();
            let newest = self.generation();
            self.load_old(dataset.dataset, file, &extent, newest, &mut page)?;
            let keep = length - extent.index * PAGE;
            page.get_mut(span(keep, PAGE)?)
                .ok_or(ObjectError::Corrupt)?
                .fill(0);
            let id = self.next_extent_ids(&data, file, 1)?;
            let (bytes, key) = self.seal_page(dataset.dataset, file, extent.index, id, &page)?;
            self.take_extent_ids(&data, file, 1)?;
            self.replace_page(&mut data, file, extent.index, id, &bytes, key, Some(extent))?;
        }
        self.drop_extents(&mut data, file, &doomed)?;
        let next = ObjectInfo {
            length,
            revision: self.generation(),
            ..info
        };
        self.put_object(&mut data, &next)?;
        self.store_data(&dataset, &data)?;
        Ok(next)
    }

    /// Refuses, before anything is written, an operation that would allocate `new` payload
    /// pages and free `freed` more than the transaction's payload budgets allow.
    fn check_budget(&mut self, new: u64, freed: u64) -> Result<(), ObjectError> {
        let counters = self.space.counters()?;
        let allocated = counters.payload.checked_add(new);
        let released = counters.freed_payload.checked_add(freed);
        if allocated.is_none_or(|n| n > MAX_PAYLOAD_PAGES)
            || released.is_none_or(|n| n > MAX_PAYLOAD_PAGES)
        {
            // Within the budget on its own, it is refused only because of what the
            // transaction already did: marked for the budget, so the coordinator (#544) retries
            // it in a later transaction. Past the budget on its own it never fits: permanent.
            if new <= MAX_PAYLOAD_PAGES && freed <= MAX_PAYLOAD_PAGES {
                return Err(self.refuse_for_budget(ObjectError::TooLarge));
            }
            return Err(ObjectError::TooLarge);
        }
        Ok(())
    }

    /// The first of the `count` extent IDs [`ObjectWriter::take_extent_ids`] would take now,
    /// without writing anything: the AADs of the pages sealed before the first write bind it
    /// (#546). Past [`MAX_EXTENT_ID`] it is refused with [`ObjectError::NoSpace`].
    fn next_extent_ids(&mut self, data: &BTree, file: u64, count: u64) -> Result<u64, ObjectError> {
        let mut last = self.record.extent_id_high_water;
        if self.faults.extent_ids_from_history() {
            // Negative control: IDs follow the file's own extent records.
            last = extents_in(&mut *self.store, data, file, 0, None, usize::MAX)?
                .iter()
                .map(|extent| extent.id)
                .max()
                .unwrap_or(0);
        }
        let first = last
            .checked_add(1)
            .filter(|first| *first <= MAX_EXTENT_ID)
            .ok_or(ObjectError::NoSpace)?;
        last.checked_add(count)
            .filter(|top| *top <= MAX_EXTENT_ID)
            .ok_or(ObjectError::NoSpace)?;
        Ok(first)
    }

    /// Takes `count` extent IDs above the volume record's high-water and raises it by exactly
    /// `count` in S(N + 1); returns the first. Past [`MAX_EXTENT_ID`] it is refused with
    /// [`ObjectError::NoSpace`] before anything is written.
    fn take_extent_ids(&mut self, data: &BTree, file: u64, count: u64) -> Result<u64, ObjectError> {
        let first = self.next_extent_ids(data, file, count)?;
        let mut record = *self.record;
        // `first - 1 + count` cannot overflow: `next_extent_ids` checked it (and `first` >= 1).
        let top = (first - 1) + count;
        record.extent_id_high_water = record.extent_id_high_water.max(top);
        self.set_record(record)?;
        Ok(first)
    }

    /// Reads, checks and opens the old extent `extent` of `file` in `dataset` into `page`,
    /// from S(N + 1) as built so far (its key record is still there).
    fn load_old(
        &mut self,
        dataset: u64,
        file: u64,
        extent: &Extent,
        newest: u64,
        page: &mut [u8],
    ) -> Result<(), ObjectError> {
        let sealing = Sealing {
            encrypted: self.encrypted,
            volume_uuid: self.volume_uuid,
            provider: self.keys.as_deref().map(ExtentKeys::provider),
        };
        load_plain(
            &mut *self.store,
            &sealing,
            self.security,
            dataset,
            file,
            extent,
            newest,
            page,
        )
    }

    /// The bytes to store for `page` as extent `id`, logical page `index` of `file` in
    /// `dataset`: the page itself on a plain volume; on an encrypted one (#546) its ciphertext
    /// under a fresh extent key, with the key record wrapping that key under the volume
    /// record's current key epoch. Writes nothing; without keys it is refused
    /// ([`ObjectError::Unsupported`]), and a provider or entropy failure is
    /// [`ObjectError::Corrupt`].
    fn seal_page(
        &mut self,
        dataset: u64,
        file: u64,
        index: u64,
        id: u64,
        page: &[u8],
    ) -> Result<(Vec<u8>, Option<KeyRecord>), ObjectError> {
        if !self.encrypted {
            return Ok((page.to_vec(), None));
        }
        let epoch = self.seal_epoch;
        let keys = self.keys.as_deref_mut().ok_or(ObjectError::Unsupported)?;
        let (bytes, record) = keys.seal(
            epoch,
            &identity(self.volume_uuid, dataset, id),
            ExtentPlace {
                object: file,
                page_index: index,
            },
            page,
        )?;
        Ok((bytes, Some(record)))
    }

    /// Removes extent `id`'s key record in `dataset` on an encrypted volume (#546), in this
    /// transaction; nothing on a plain one. A missing record is [`ObjectError::Corrupt`].
    pub(super) fn drop_key(&mut self, dataset: u64, id: u64) -> Result<(), ObjectError> {
        if !self.encrypted {
            return Ok(());
        }
        let mut security = *self.security;
        self.delete(&mut security, &key_record_key(dataset, id))?;
        *self.security = security;
        Ok(())
    }

    /// Writes `bytes` (sealed by [`ObjectWriter::seal_page`]) to a new payload page as extent
    /// `id` for logical page `index`, with its key record `key` on an encrypted volume, and
    /// sends the page it replaces (if any) to the deferred-free path, removing that extent's
    /// key record in the same transaction (#546).
    #[allow(clippy::too_many_arguments)]
    fn replace_page(
        &mut self,
        data: &mut BTree,
        file: u64,
        index: u64,
        id: u64,
        bytes: &[u8],
        key: Option<KeyRecord>,
        old: Option<Extent>,
    ) -> Result<(), ObjectError> {
        let dataset = data.identity().owner();
        if self.encrypted != key.is_some() {
            return Err(ObjectError::Corrupt);
        }
        // A key record is never overwritten (#546): one already at this extent ID means the ID
        // was issued before, so the state is inconsistent and nothing of it may be replaced.
        if key.is_some()
            && self
                .security
                .get(&mut *self.store, &key_record_key(dataset, id))?
                .is_some()
        {
            return Err(ObjectError::Corrupt);
        }
        // Refused before it takes a page (NoSpace, TooLarge), so a failure here changes nothing.
        let page = self.space.allocate_payload_page()?;
        self.writes += 1;
        self.store.write_page(page, bytes)?;
        let extent = Extent {
            index,
            id,
            page,
            birth: self.generation(),
            crc: super::crc32c(bytes),
        };
        self.put(data, &extent_key(file, index), &encode_extent(&extent))?;
        if let Some(key) = key {
            let mut security = *self.security;
            self.put(&mut security, &key_record_key(dataset, id), &key.encode())?;
            *self.security = security;
        }
        if let Some(old) = old {
            self.drop_key(dataset, old.id)?;
            self.writes += 1;
            self.space.free_payload_page(old.page)?;
        }
        Ok(())
    }

    /// Up to the transaction's remaining payload budget of `file`'s extents (all of them),
    /// for removing or replacing the file; refused with [`ObjectError::TooLarge`] when there
    /// are more. Only reads.
    pub(super) fn removable_extents(
        &mut self,
        data: &BTree,
        file: u64,
    ) -> Result<Vec<Extent>, ObjectError> {
        let budget = MAX_PAYLOAD_PAGES as usize + 1;
        let extents = extents_in(&mut *self.store, data, file, 0, None, budget)?;
        self.check_budget(0, count_u64(extents.len())?)?;
        Ok(extents)
    }

    /// Deletes `extents` of `file`, with their key records on an encrypted volume (#546), and
    /// sends their pages to the deferred-free path.
    pub(super) fn drop_extents(
        &mut self,
        data: &mut BTree,
        file: u64,
        extents: &[Extent],
    ) -> Result<(), ObjectError> {
        let dataset = data.identity().owner();
        for extent in extents {
            self.delete(data, &extent_key(file, extent.index))?;
            self.drop_key(dataset, extent.id)?;
            self.space.free_payload_page(extent.page)?;
        }
        Ok(())
    }
}

fn count_u64(len: usize) -> Result<u64, ObjectError> {
    u64::try_from(len).map_err(|_| ObjectError::TooLarge)
}

const _: () = assert!(EXTENT_KEY_BYTES == 17 && EXTENT_VALUE_BYTES == 33);
const _: () = assert!(MAX_IO_BYTES % PAGE_SIZE == 0);
