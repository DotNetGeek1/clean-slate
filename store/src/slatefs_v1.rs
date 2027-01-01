//! Old-protocol (v1) reads on a SlateFS volume (#550; owner decisions 2027-01-01): `LOOKUP`, `LIST`
//! and `READ_AT` through the folders with fixed IDs. Every other v1 operation is a store error,
//! refused before anything is looked up, until #551 moves today's programs to v2. Nothing here
//! takes a session, writes a block or can change the volume.
//!
//! **Absence.** A program takes `NOT_FOUND` for "there is no such file" and may act on it, so it is
//! given only when the alias, and then the folder, were read and found sound and the engine said
//! that the object or name is not there ([`refusal`]). An absent or damaged alias, a damaged
//! record and a failed read are all `OBJECT_STATUS_STORE_ERROR`.
//!
//! **Epochs.** The kernel sends every v1 request with epoch 0, which the engine would take for a
//! wrong one. So the object is found by its ID, and its own epoch is used within the same read.
//!
//! **Listing.** v1 asks for the entries from number N on, and the engine lists after a name. So the
//! folder is walked from its start to entry N, but for the places kept of the last listings
//! ([`ListPlaces`]), where a page that follows another goes on. A walk holds the service until it is
//! done (#818 is to split it). The order is by name. A name longer than [`FOLDER_NAME_MAX`] does
//! not fit a v1 record and fails the request that meets it: it is neither cut nor left out.

use clean_slate_block::BlockDevice;
use clean_slate_native_abi::directory::{
    folder_directory, is_tree_id, DOCUMENTS_DIRECTORY_ID, DOCUMENTS_FOLDER_NAME,
    DOCUMENTS_SAVE_TEMP_NAME, HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::object::{
    FolderRecord, FOLDER_LIST_RECORDS, FOLDER_NAME_MAX, FOLDER_RECORD_BYTES, OBJECT_EPOCH_UNBOUND,
    OBJECT_OP_LIST, OBJECT_OP_LOOKUP, OBJECT_OP_READ_AT, OBJECT_STATUS_BAD_NAME,
    OBJECT_STATUS_IS_A_FOLDER, OBJECT_STATUS_NAME_TOO_LONG, OBJECT_STATUS_NOT_A_FOLDER,
    OBJECT_STATUS_NOT_FOUND, OBJECT_STATUS_OK, OBJECT_STATUS_REFUSED, OBJECT_STATUS_STALE,
    OBJECT_STATUS_STORE_ERROR, OBJECT_STATUS_TOO_LARGE,
};
use clean_slate_native_abi::storage_v2::V2Status;
use clean_slate_service_fixtures::{ObjectServiceRequest, DOCUMENTS_SERVICE_ID};

use crate::slatefs::{
    AliasLookup, ObjectError, ObjectInfo, ObjectKind, ObjectReader, Scope, MAX_IO_BYTES,
    MAX_LIST_ENTRIES,
};
use crate::slatefs_service::{kind_of, status_of, CapabilityScopes, SlateService};

/// The places kept: as many as the kernel's queue has slots, which bounds nothing, as a client holds
/// no slot between two pages. A listing loses its place once four others were made since its last
/// page, whether they are finished or go on; each new request for a first page counts as one. Its
/// next page then walks.
const LIST_PLACES: usize = 4;

/// The places of the last listings, the one used last first. They hold nothing of who listed.
pub(crate) type ListPlaces = [Option<ListPlace>; LIST_PLACES];

/// How far a listing has come: the entries of one folder, at one revision of it, that are before
/// `next`, and the last of them.
#[derive(Clone, Copy)]
pub(crate) struct ListPlace {
    dataset: u64,
    folder: u64,
    epoch: u64,
    revision: u64,
    next: u64,
    last: Option<FolderRecord>,
}

impl ListPlace {
    fn start(folder: &ObjectInfo) -> Self {
        Self {
            dataset: folder.dataset,
            folder: folder.id,
            epoch: folder.epoch,
            revision: folder.revision,
            next: 0,
            last: None,
        }
    }

    /// Whether a listing of `folder` from entry `start` on can go on from here.
    fn leads_to(&self, folder: &ObjectInfo, start: u64) -> bool {
        (self.dataset, self.folder, self.epoch, self.revision)
            == (folder.dataset, folder.id, folder.epoch, folder.revision)
            && self.next <= start
    }
}

/// What the engine was asked for when it refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The capability's own folder, or what the save file's rule needs.
    Folder,
    /// The object the request names.
    Object,
    Lookup,
    List,
    ReadAt,
}

/// The v1 status of `status` at `step`. Only the named object or name can be absent, and only when
/// the engine says so. `Stale` is no absence: a removed object is `NotFound`, so here it is an
/// entry that leads to a fenced object, which is damage.
const fn refusal(step: Step, status: V2Status) -> u64 {
    match status {
        V2Status::NotFound => match step {
            Step::Object | Step::Lookup => OBJECT_STATUS_NOT_FOUND,
            Step::Folder | Step::List | Step::ReadAt => OBJECT_STATUS_STORE_ERROR,
        },
        // The folder's kind was checked, so only the name is left.
        V2Status::Invalid => match step {
            Step::Lookup => OBJECT_STATUS_BAD_NAME,
            Step::Folder | Step::Object | Step::List | Step::ReadAt => OBJECT_STATUS_STORE_ERROR,
        },
        // `StaleCursor`: a place of another revision is not used, so no list is bound to one.
        // `TooManySessions`: a v1 read binds no session.
        V2Status::Ok
        | V2Status::Stale
        | V2Status::StaleCursor
        | V2Status::UnknownOutcome
        | V2Status::Corrupt
        | V2Status::NoSpace
        | V2Status::SequenceUsed
        | V2Status::TooManySessions
        | V2Status::Conflict
        | V2Status::TooLarge
        | V2Status::Unsupported
        | V2Status::NotEmpty => OBJECT_STATUS_STORE_ERROR,
    }
}

impl<D: BlockDevice, R: CapabilityScopes> SlateService<D, R> {
    /// Serves one v1 request: its status, and the bytes of output written to the start of `out`.
    /// Damage it meets closes the volume and is told as for a v2 request.
    pub fn serve_v1(&mut self, request: &ObjectServiceRequest, out: &mut [u8]) -> (u64, usize) {
        let mut places = core::mem::take(&mut self.list_places);
        let answer = self.answer_v1(request, &mut places, out);
        self.list_places = places;
        self.check_health();
        match answer {
            Ok(len) => (OBJECT_STATUS_OK, len),
            Err(status) => (status, 0),
        }
    }

    fn answer_v1(
        &mut self,
        request: &ObjectServiceRequest,
        places: &mut ListPlaces,
        out: &mut [u8],
    ) -> Result<usize, u64> {
        let op = request.op;
        if !matches!(op, OBJECT_OP_LOOKUP | OBJECT_OP_LIST | OBJECT_OP_READ_AT)
            || !self.is_open()
            || folder_directory(request.directory).is_none()
        {
            return Err(OBJECT_STATUS_STORE_ERROR);
        }
        let most = match op {
            OBJECT_OP_LOOKUP => FOLDER_NAME_MAX,
            OBJECT_OP_LIST => 0,
            _ => out.len(),
        };
        let len = usize::try_from(request.len)
            .ok()
            .filter(|len| *len <= most)
            .ok_or(OBJECT_STATUS_TOO_LARGE)?;
        let scope = self
            .folder_scope(request.directory)
            .ok_or(OBJECT_STATUS_STORE_ERROR)?;
        let (Some((root, _)), Some(coordinator)) = (scope.anchor, self.serving_mut()) else {
            return Err(OBJECT_STATUS_STORE_ERROR);
        };
        let id = match request.object_id {
            id if id == request.directory => root,
            id if is_tree_id(id) => id,
            _ => return Err(OBJECT_STATUS_STORE_ERROR),
        };
        let mut step = Step::Folder;
        // One read, so that nothing changes between the record and what is done with its epoch.
        // The coordinator must see the engine's error, which may be damage that closes the volume.
        coordinator
            .read(|reader| {
                let mut object = reader.inspect(&scope, root)?;
                if id != root {
                    step = Step::Object;
                    object = reader.inspect(&scope, id)?;
                }
                match (op, object.kind) {
                    (OBJECT_OP_READ_AT, ObjectKind::Folder) => {
                        return Ok(Err(OBJECT_STATUS_IS_A_FOLDER))
                    }
                    (OBJECT_OP_READ_AT, ObjectKind::File) => {
                        step = Step::Folder;
                        if is_save_file_of_another(reader, request, &object)? {
                            return Ok(Err(OBJECT_STATUS_REFUSED));
                        }
                    }
                    (_, ObjectKind::File) => return Ok(Err(OBJECT_STATUS_NOT_A_FOLDER)),
                    (_, ObjectKind::Folder) => {}
                }
                if request.epoch != OBJECT_EPOCH_UNBOUND && request.epoch != object.epoch {
                    return Ok(Err(OBJECT_STATUS_STALE));
                }
                match op {
                    OBJECT_OP_LOOKUP => {
                        step = Step::Lookup;
                        let child = reader.lookup(&scope, id, &request.payload[..len])?;
                        Ok(record_of(&child).and_then(|record| put(&record, 0, out)))
                    }
                    OBJECT_OP_LIST => {
                        step = Step::List;
                        list(reader, &scope, &object, request.offset, places, out)
                    }
                    _ => {
                        step = Step::ReadAt;
                        read_at(reader, &scope, &object, request.offset, &mut out[..len]).map(Ok)
                    }
                }
            })
            .unwrap_or_else(|error| Err(refusal(step, status_of(error))))
    }
}

/// `child`'s record, or the refusal of a name that does not fit one.
fn record_of(child: &ObjectInfo) -> Result<FolderRecord, u64> {
    if child.name.len() > FOLDER_NAME_MAX {
        return Err(OBJECT_STATUS_NAME_TOO_LONG);
    }
    let kind = kind_of(child.kind);
    Ok(FolderRecord::new(
        child.id,
        child.epoch,
        child.length,
        kind,
        &child.name,
    ))
}

/// Writes `record` at `at` of `out`, and returns where it ends.
fn put(record: &FolderRecord, at: usize, out: &mut [u8]) -> Result<usize, u64> {
    let end = at + FOLDER_RECORD_BYTES;
    out.get_mut(at..end)
        .ok_or(OBJECT_STATUS_STORE_ERROR)?
        .copy_from_slice(&record.encode());
    Ok(end)
}

/// The records of `folder`'s entries from number `start` on, at most [`FOLDER_LIST_RECORDS`]. It
/// goes on from the nearest place kept. Its own place then takes that one's if it followed it, and
/// else, as another listing's that only leads there is left alone, the one unused longest.
fn list(
    reader: &mut ObjectReader<'_>,
    scope: &Scope,
    folder: &ObjectInfo,
    start: u64,
    places: &mut ListPlaces,
    out: &mut [u8],
) -> Result<Result<usize, u64>, ObjectError> {
    let (mut at, mut given_up) = (ListPlace::start(folder), LIST_PLACES - 1);
    for (index, kept) in places.iter().enumerate() {
        if let Some(kept) = kept.filter(|kept| kept.leads_to(folder, start)) {
            if kept.next >= at.next {
                at = kept;
            }
            if kept.next == start {
                given_up = index;
            }
        }
    }
    loop {
        let before = start - at.next;
        let most = match before {
            0 => FOLDER_LIST_RECORDS,
            _ => before.min(MAX_LIST_ENTRIES as u64) as usize,
        };
        let after = at.last.as_ref().map(FolderRecord::name);
        let entries = reader.list(scope, folder.id, after, most, None)?;
        let mut listed = 0;
        for entry in &entries {
            let record = match record_of(entry) {
                Ok(record) => record,
                Err(status) => return Ok(Err(status)),
            };
            at.last = Some(record);
            if before == 0 {
                listed = match put(&record, listed, out) {
                    Ok(end) => end,
                    Err(status) => return Ok(Err(status)),
                };
            }
        }
        at.next += entries.len() as u64;
        if before == 0 || entries.len() < most {
            places[..=given_up].rotate_right(1);
            places[0] = Some(at);
            return Ok(Ok(listed));
        }
    }
}

/// Reads `file` from `offset` into `out`, in reads of the most the engine takes: fewer bytes only at
/// the file's end.
fn read_at(
    reader: &mut ObjectReader<'_>,
    scope: &Scope,
    file: &ObjectInfo,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, ObjectError> {
    let mut done = 0;
    for part in out.chunks_mut(MAX_IO_BYTES) {
        let at = offset.saturating_add(done as u64);
        let read = reader.read_at(scope, file.id, file.epoch, at, part)?;
        done += read;
        if read < part.len() {
            break;
        }
    }
    Ok(done)
}

/// #573: whether `file` is the Documents app's save file ([`DOCUMENTS_SAVE_TEMP_NAME`] directly in
/// the Documents folder) and the request is not that app's own through that folder. The folder is
/// the one its alias names, and the one of its name in home, where v4 finds it, so that the rule
/// holds on a volume without the alias. An error says that this is not known, never that the file is
/// another.
fn is_save_file_of_another(
    reader: &mut ObjectReader<'_>,
    request: &ObjectServiceRequest,
    file: &ObjectInfo,
) -> Result<bool, ObjectError> {
    let owner = request.app == u64::from(DOCUMENTS_SERVICE_ID.0)
        && request.directory == DOCUMENTS_DIRECTORY_ID;
    if owner || file.name != DOCUMENTS_SAVE_TEMP_NAME {
        return Ok(false);
    }
    let parent = (file.dataset, file.parent);
    if let AliasLookup::Found(alias) = sound_alias(reader, DOCUMENTS_DIRECTORY_ID)? {
        if (alias.dataset, alias.object) == parent {
            return Ok(true);
        }
    }
    let home = match sound_alias(reader, HOME_DIRECTORY_ID)? {
        AliasLookup::Found(home) if home.kind == ObjectKind::Folder => home,
        _ => return Ok(false),
    };
    let scope = Scope::folder(home.dataset, home.object, home.epoch);
    // The alias was checked against its folder, so only the name can be absent here.
    match reader.lookup(&scope, home.object, DOCUMENTS_FOLDER_NAME) {
        Ok(documents) => Ok((documents.dataset, documents.id) == parent),
        Err(ObjectError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The alias of `fixed`, never damaged: damage is an error, and has closed the volume.
fn sound_alias(reader: &mut ObjectReader<'_>, fixed: u64) -> Result<AliasLookup, ObjectError> {
    match reader.resolve_alias(fixed) {
        AliasLookup::Damaged => Err(ObjectError::Corrupt),
        found => Ok(found),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: [Step; 5] = [
        Step::Folder,
        Step::Object,
        Step::Lookup,
        Step::List,
        Step::ReadAt,
    ];

    /// The whole table: absence and a bad name have the places named here and no other.
    #[test]
    fn every_engine_status_is_a_store_error_but_a_named_absence_and_a_bad_name() {
        for step in STEPS {
            for status in V2Status::ALL {
                let expected = match (step, status) {
                    (Step::Object | Step::Lookup, V2Status::NotFound) => OBJECT_STATUS_NOT_FOUND,
                    (Step::Lookup, V2Status::Invalid) => OBJECT_STATUS_BAD_NAME,
                    _ => OBJECT_STATUS_STORE_ERROR,
                };
                assert_eq!(refusal(step, status), expected, "{step:?} {status:?}");
            }
        }
    }
}
