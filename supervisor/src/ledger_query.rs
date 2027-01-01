//! #410: the answers to the ledger port's requests (`clean_slate_native_abi::ledger`).
//!
//! [`answer`] turns one request frame into the page of row frames and the page end that the
//! audit service posts back. File names are looked up at query time ([`FolderNames`]): the
//! storage service records store ids only (#509), which a rename or a move keeps, so a file
//! renamed since shows its current name. One no longer in home has the gone flag, with the
//! name and folder the index last found it under (#573, [`crate::ledger::KnownName`]), or its
//! id when the index never learned one.

use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
use clean_slate_native_abi::directory::{
    is_tree_id, DOCUMENTS_DIRECTORY_ID, DOCUMENTS_FOLDER_NAME, HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::ledger::{
    ClearJudgement, ClearNamesRequest, ClearScope, LedgerQuery, LedgerRequest, LedgerRow,
    LedgerStatus, PageEnd, ProgramRow, Seen, LEDGER_FILE_NAME_BYTES, LEDGER_FLAG_APPS,
    LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE, LEDGER_FLAG_NAME_CUT, LEDGER_FLAG_NAME_UNREAD,
    LEDGER_PAGE_ROWS,
};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::port::PORT_FRAME_BYTES;

use core::mem::offset_of;

use clean_slate_capability::{
    AuditEvent, AuditKind, AuditOutcome, ResourceClass, Rights, AUDIT_EVENT_SIZE_BYTES,
};

use crate::audit_reader::{emit_line, AuditRecord};
use crate::ledger::{is_installed, name_tag, table_name, AppSummary, LedgerIndex, PasteEntry};

type Frame = [u8; PORT_FRAME_BYTES];

/// A file's name as the home folder holds it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileName {
    /// Its current name (cut at a character boundary to [`LEDGER_FILE_NAME_BYTES`], `cut`
    /// then set), and whether it is in the `Documents/` folder.
    Named {
        name: [u8; LEDGER_FILE_NAME_BYTES],
        len: u8,
        documents: bool,
        cut: bool,
    },
    /// Home has no such file now.
    Gone { documents: bool },
    /// Not a file of home, or not found while home or a folder in it could not be listed.
    Unread,
    /// #561: a file of the apps folder, by its current name (empty for the folder itself).
    Apps {
        name: [u8; LEDGER_FILE_NAME_BYTES],
        len: u8,
        cut: bool,
    },
    /// #561: the apps folder has no such file now.
    AppsGone,
}

impl FileName {
    fn named(name: &[u8], documents: bool) -> Self {
        let mut bytes = [0u8; LEDGER_FILE_NAME_BYTES];
        let len = crate::ledger::fitting_len(name);
        bytes[..len].copy_from_slice(&name[..len]);
        Self::Named {
            name: bytes,
            len: len as u8,
            documents,
            cut: len < name.len(),
        }
    }

    fn in_apps(name: &[u8]) -> Self {
        let mut bytes = [0u8; LEDGER_FILE_NAME_BYTES];
        let len = crate::ledger::fitting_len(name);
        bytes[..len].copy_from_slice(&name[..len]);
        Self::Apps {
            name: bytes,
            len: len as u8,
            cut: len < name.len(),
        }
    }
}

/// Looks file names up.
pub trait FileNames {
    fn name_of(&mut self, object: u64) -> FileName;

    /// The name of `object`, reached through folder directory `directory` (the one its first
    /// access went through): in the apps folder for the apps folder's (#561), else as
    /// [`Self::name_of`].
    fn name_in(&mut self, object: u64, directory: u64) -> FileName {
        let _ = directory;
        self.name_of(object)
    }

    /// #573: calls `visit` on every child of folder `root` (a fixed folder's id) and of the
    /// folders in it; false when it could not list them all. By default nothing is walked.
    fn walk(&mut self, root: u64, visit: &mut dyn FnMut(&FolderRecord)) -> bool {
        let _ = (root, visit);
        false
    }
}

/// Folders [`FolderNames`] keeps to visit at once; a tree wider than this may show a file as
/// gone.
const FOLDERS_PENDING: usize = 16;

/// [`FileNames`] from the home folder (#509), walked for each name through `list`:
/// `list(folder, visit)` calls `visit` on each child of `folder` (home's fixed id, or a store
/// id) until it returns false, and returns false when the folder cannot be listed. Documents'
/// fixed id is named `Documents`; any other fixed id is unread.
pub struct FolderNames<L: FnMut(u64, &mut dyn FnMut(&FolderRecord) -> bool) -> bool> {
    list: L,
}

impl<L: FnMut(u64, &mut dyn FnMut(&FolderRecord) -> bool) -> bool> FolderNames<L> {
    pub fn new(list: L) -> Self {
        Self { list }
    }
}

impl<L: FnMut(u64, &mut dyn FnMut(&FolderRecord) -> bool) -> bool> FileNames for FolderNames<L> {
    fn name_of(&mut self, object: u64) -> FileName {
        if object == DOCUMENTS_DIRECTORY_ID {
            return FileName::named(DOCUMENTS_FOLDER_NAME, false);
        }
        if !is_tree_id(object) {
            return FileName::Unread;
        }
        // Depth first from home: (folder, whether it is in Documents).
        let mut pending = [(0u64, false); FOLDERS_PENDING];
        pending[0] = (HOME_DIRECTORY_ID, false);
        let mut count = 1;
        let mut found = None;
        let mut whole = true;
        while count > 0 && found.is_none() {
            count -= 1;
            let (folder, documents) = pending[count];
            let listed = (self.list)(folder, &mut |child: &FolderRecord| {
                if child.id == object {
                    found = Some(FileName::named(child.name(), documents));
                    return false;
                }
                if child.is_folder() && count < FOLDERS_PENDING {
                    let into_documents =
                        folder == HOME_DIRECTORY_ID && child.name() == DOCUMENTS_FOLDER_NAME;
                    pending[count] = (child.id, documents || into_documents);
                    count += 1;
                }
                true
            });
            whole &= listed;
        }
        match found {
            Some(name) => name,
            None if whole => FileName::Gone { documents: false },
            // It may be in a folder that could not be listed.
            None => FileName::Unread,
        }
    }

    /// #573: depth first from `root`, through the same `list`. False when a folder could not
    /// be listed, or the tree is wider than [`FOLDERS_PENDING`] folders waiting at once.
    fn walk(&mut self, root: u64, visit: &mut dyn FnMut(&FolderRecord)) -> bool {
        let mut pending = [0u64; FOLDERS_PENDING];
        pending[0] = root;
        let mut count = 1;
        let mut whole = true;
        while count > 0 {
            count -= 1;
            let folder = pending[count];
            let listed = (self.list)(folder, &mut |child: &FolderRecord| {
                visit(child);
                if child.is_folder() {
                    if count < FOLDERS_PENDING {
                        pending[count] = child.id;
                        count += 1;
                    } else {
                        whole = false;
                    }
                }
                true
            });
            whole &= listed;
        }
        whole
    }

    /// #561: a file of the apps folder is looked up there, by listing it (a flat folder).
    fn name_in(&mut self, object: u64, directory: u64) -> FileName {
        if directory != APPS_DIRECTORY_ID {
            return self.name_of(object);
        }
        if object == APPS_DIRECTORY_ID {
            return FileName::Apps {
                name: [0; LEDGER_FILE_NAME_BYTES],
                len: 0,
                cut: false,
            };
        }
        let mut found = None;
        let listed = (self.list)(APPS_DIRECTORY_ID, &mut |child: &FolderRecord| {
            if child.id != object {
                return true;
            }
            found = Some(FileName::in_apps(child.name()));
            false
        });
        match found {
            Some(name) => name,
            None if listed => FileName::AppsGone,
            None => FileName::Unread,
        }
    }
}

/// #624: a clear the service carried out: what it was asked and how many names it cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cleared {
    pub request: ClearNamesRequest,
    pub names: usize,
}

/// #624: answers `frame` when it is a clear of kept names, from a connection whose capability
/// holds `rights` (the bits on the request's kernel envelope): `None` for any other request
/// (answer it with [`answer`]). Judged as the kernel judged it when the service received it
/// ([`ClearNamesRequest::judge`]), so the record and the answer agree: without
/// `LEDGER_CLEAR` the answer is [`LedgerStatus::Refused`] and nothing changes; a malformed
/// clear is a bad request; one naming an app the ledger has no summary of is
/// [`LedgerStatus::NoSuchApp`]. Otherwise the names are cleared
/// ([`LedgerIndex::clear_kept_names`]) and the page end's `matching` says how many.
pub fn answer_clear(
    index: Option<&mut LedgerIndex>,
    frame: &Frame,
    rights: u32,
) -> Option<(Frame, Option<Cleared>)> {
    let end = |status, matching| {
        LedgerRow::End(PageEnd {
            status,
            next: 0,
            matching,
            rolled: 0,
        })
        .encode()
    };
    let request = match ClearNamesRequest::judge(frame, rights)? {
        ClearJudgement::Refused => return Some((end(LedgerStatus::Refused, 0), None)),
        ClearJudgement::Malformed => return Some((end(LedgerStatus::BadRequest, 0), None)),
        ClearJudgement::Allowed(request) => request,
    };
    let Some(index) = index else {
        return Some((end(LedgerStatus::Unavailable, 0), None));
    };
    let (app, object) = match request.scope {
        ClearScope::All => (None, None),
        ClearScope::App => (Some(request.app), None),
        ClearScope::File => (Some(request.app), Some(request.object)),
    };
    if app.is_some_and(|app| !index.apps().iter().any(|summary| summary.app == app)) {
        return Some((end(LedgerStatus::NoSuchApp, 0), None));
    }
    let names = index.clear_kept_names(app, object);
    let answer = end(LedgerStatus::Ok, u32::try_from(names).unwrap_or(u32::MAX));
    Some((answer, Some(Cleared { request, names })))
}

/// #624: the audit service's line for a clear it carried out: how many names, the scope, and
/// the app (for one app or one file). Never a name or a file id: the console says that the
/// person cleared names, not what they were. Fits one console message at the largest values.
pub fn format_cleared(cleared: &Cleared, emit: &mut impl FnMut(&str)) {
    let scope = match cleared.request.scope {
        ClearScope::All => "all",
        ClearScope::App => "app",
        ClearScope::File => "file",
    };
    if cleared.request.scope == ClearScope::All {
        crate::audit_reader::emit_line(
            emit,
            format_args!("[ADT ] ledger cleared={} scope={scope}", cleared.names),
        );
    } else {
        crate::audit_reader::emit_line(
            emit,
            format_args!(
                "[ADT ] ledger cleared={} scope={scope} app={:#x}",
                cleared.names, cleared.request.app
            ),
        );
    }
}

/// #642: a line for the kernel's record of an allowed clear of kept names (an `Authorize` on
/// the ledger port, allowed, requesting `LEDGER_CLEAR`; `kernel/src/service/ledger_clear.rs`),
/// which the drain prints no line for (it prints refusals and accesses):
/// `[ADT ] #S WHO allowed ledger clear`, with ` n=N` when the ring counted later identical
/// clears into it. Like the drain's own lines, it is printed only once the record is kept.
/// Returns whether `event` was one. Fits one console message while the sequence and the
/// holder are within `RECORD_LINE_MAX_NUMBER`.
pub fn format_clear_recorded(
    event: &[u8; AUDIT_EVENT_SIZE_BYTES],
    emit: &mut impl FnMut(&str),
) -> bool {
    let record = AuditRecord::decode(event);
    let at = offset_of!(AuditEvent, requested);
    let mut requested = [0u8; 4];
    requested.copy_from_slice(&event[at..at + 4]);
    let clear = record.kind == AuditKind::Authorize as u8
        && record.class == ResourceClass::Ledger as u8
        && record.outcome.tag == AuditOutcome::TAG_ALLOWED
        && u32::from_le_bytes(requested) & Rights::LEDGER_CLEAR.bits() != 0;
    if !clear {
        return false;
    }
    if record.count > 1 {
        emit_line(
            emit,
            format_args!(
                "[ADT ] #{} {} allowed ledger clear n={}",
                record.sequence, record.actor, record.count
            ),
        );
    } else {
        emit_line(
            emit,
            format_args!(
                "[ADT ] #{} {} allowed ledger clear",
                record.sequence, record.actor
            ),
        );
    }
    true
}

/// Answers `frame` from `index` (`None` when the ledger could not be loaded): calls `post`
/// with each row frame, then the page end. Stops at the first `post` that returns false
/// (the client's queue is full) and returns false.
pub fn answer(
    index: Option<&LedgerIndex>,
    frame: &Frame,
    names: &mut impl FileNames,
    mut post: impl FnMut(&Frame) -> bool,
) -> bool {
    let end = |status, next, matching, rolled| {
        LedgerRow::End(PageEnd {
            status,
            next,
            matching,
            rolled,
        })
        .encode()
    };
    let Some(request) = LedgerRequest::decode(frame) else {
        return post(&end(LedgerStatus::BadRequest, 0, 0, 0));
    };
    let Some(index) = index else {
        return post(&end(LedgerStatus::Unavailable, 0, 0, 0));
    };
    let since = request.since_unix_ns;
    if request.query == LedgerQuery::Apps {
        let rows = index
            .apps()
            .iter()
            .filter(|app| listed(app.last.seen(), since));
        // #478: a spawned program's row comes after its name. #525: a closed summary's name
        // and row are both flagged, so a reader never takes them for the live summary's.
        let named = |app: &AppSummary| {
            (!app.program_name().is_empty()).then(|| {
                LedgerRow::Program(ProgramRow {
                    closed: app.is_closed(),
                    ..ProgramRow::new(app.app, app.program_name())
                })
            })
        };
        return page_with(
            rows,
            request.cursor,
            index.apps_rolled,
            &mut post,
            named,
            |app| LedgerRow::App(app.row()),
        );
    }
    // #623: the repeats the storage service reported lost, which no app is named for.
    if request.query == LedgerQuery::RepeatsLost {
        return post(&end(LedgerStatus::Ok, 0, 0, index.repeats_lost));
    }
    let Some(app) = index.app(request.app) else {
        return post(&end(LedgerStatus::NoSuchApp, 0, 0, 0));
    };
    match request.query {
        LedgerQuery::Files => {
            let rows = app.files().iter().filter(|e| listed(e.last.seen(), since));
            page(rows, request.cursor, app.files_rolled, &mut post, |entry| {
                let mut row = entry.row();
                match names.name_in(entry.object, entry.directory) {
                    FileName::Named {
                        name,
                        len,
                        documents,
                        cut,
                    } => {
                        row.name = name;
                        row.name_len = len;
                        if documents {
                            row.name_flags |= LEDGER_FLAG_DOCUMENTS;
                        }
                        if cut {
                            row.name_flags |= LEDGER_FLAG_NAME_CUT;
                        }
                    }
                    // #573: a file that is gone is shown by the name and folder the index last
                    // found it under, when it found one.
                    FileName::Gone { documents } => {
                        row.name_flags |= LEDGER_FLAG_GONE;
                        if documents {
                            row.name_flags |= LEDGER_FLAG_DOCUMENTS;
                        }
                        with_known(&mut row, entry);
                    }
                    FileName::Unread => row.name_flags |= LEDGER_FLAG_NAME_UNREAD,
                    FileName::Apps { name, len, cut } => {
                        row.name = name;
                        row.name_len = len;
                        row.name_flags |= LEDGER_FLAG_APPS;
                        if cut {
                            row.name_flags |= LEDGER_FLAG_NAME_CUT;
                        }
                    }
                    FileName::AppsGone => {
                        row.name_flags |= LEDGER_FLAG_APPS | LEDGER_FLAG_GONE;
                        with_known(&mut row, entry);
                    }
                }
                LedgerRow::File(row)
            })
        }
        LedgerQuery::Destinations => {
            let rows = app
                .destinations()
                .iter()
                .filter(|e| listed(e.last.seen(), since));
            page(
                rows,
                request.cursor,
                app.destinations_rolled,
                &mut post,
                |entry| LedgerRow::Destination(entry.row()),
            )
        }
        LedgerQuery::Refusals => {
            let rows = app
                .refusals()
                .iter()
                .filter(|e| listed(e.last.seen(), since));
            page(
                rows,
                request.cursor,
                app.refusals_rolled,
                &mut post,
                |entry| LedgerRow::Refusal(entry.row()),
            )
        }
        LedgerQuery::Pastes => {
            let rows = app.pastes().iter().filter(|e| listed(e.last.seen(), since));
            // #478: a paste from a spawned program comes after the program's name. #525: the
            // name the program had when it made those pastes: the one a summary of the source
            // under that name keeps (live or closed), else the program table's when it still
            // gives the number that name. An entry from a name the table no longer gives is
            // flagged closed, as is its paste row; one whose name the ledger no longer has is
            // sent without a name.
            // #561: an installed program's pastes keep no tag; they take the name the index
            // learned for its number.
            let named = |entry: &PasteEntry| {
                let closed = entry.is_closed();
                let installed = is_installed(entry.source)
                    .then(|| index.current_name(entry.source))
                    .flatten();
                let installed_name = installed.as_ref().map(|(name, len)| &name[..*len]);
                let name = installed_name
                    .or_else(|| {
                        index
                            .apps()
                            .iter()
                            .find(|summary| {
                                summary.app == entry.source
                                    && name_tag(summary.program_name()) == entry.source_name
                            })
                            .map(AppSummary::program_name)
                    })
                    .or_else(|| (!closed).then(|| table_name(entry.source)))
                    .unwrap_or(&[]);
                (!name.is_empty()).then(|| {
                    LedgerRow::Program(ProgramRow {
                        closed,
                        ..ProgramRow::new(entry.source, name)
                    })
                })
            };
            page_with(
                rows,
                request.cursor,
                app.pastes_rolled,
                &mut post,
                named,
                |entry| LedgerRow::Paste(entry.row()),
            )
        }
        LedgerQuery::Apps | LedgerQuery::RepeatsLost => unreachable!("answered above"),
    }
}

/// #573: a gone file's row takes the name the index last found the file under, and that
/// name's folder: `Documents/` only when it was found in Documents, `apps/` only in the apps
/// folder, and only for a file the app reached through that folder's own capability (the index
/// keeps no other name). Any other gone file keeps the row it had: its id.
fn with_known(row: &mut clean_slate_native_abi::ledger::FileRow, entry: &crate::ledger::FileEntry) {
    use crate::ledger::KnownFolder;
    if entry.known.is_none() || !crate::ledger::keeps_its_name(entry.directory) {
        return;
    }
    (row.name, row.name_len) = entry.known.row_name();
    if entry.known.cut {
        row.name_flags |= LEDGER_FLAG_NAME_CUT;
    }
    row.name_flags &= !(LEDGER_FLAG_DOCUMENTS | LEDGER_FLAG_APPS);
    match entry.known.folder {
        KnownFolder::Documents => row.name_flags |= LEDGER_FLAG_DOCUMENTS,
        KnownFolder::Apps => row.name_flags |= LEDGER_FLAG_APPS,
        KnownFolder::Home => {}
    }
}

fn listed(last: Seen, since: u64) -> bool {
    last.listed_since(since)
}

/// Posts the rows of `rows` from `cursor` on, at most a page of them, then the page end.
fn page<'a, T: 'a>(
    rows: impl Iterator<Item = &'a T> + Clone,
    cursor: u32,
    rolled: u64,
    post: &mut impl FnMut(&Frame) -> bool,
    row: impl FnMut(&T) -> LedgerRow,
) -> bool {
    page_with(rows, cursor, rolled, post, |_| None, row)
}

/// [`page`], posting the frame `before` gives (if any) ahead of each row. Those frames do not
/// count towards the page.
fn page_with<'a, T: 'a>(
    rows: impl Iterator<Item = &'a T> + Clone,
    cursor: u32,
    rolled: u64,
    post: &mut impl FnMut(&Frame) -> bool,
    mut before: impl FnMut(&T) -> Option<LedgerRow>,
    mut row: impl FnMut(&T) -> LedgerRow,
) -> bool {
    let matching = rows.clone().count() as u32;
    let start = cursor.min(matching);
    let mut sent = 0;
    for entry in rows.skip(start as usize).take(LEDGER_PAGE_ROWS) {
        if let Some(first) = before(entry) {
            if !post(&first.encode()) {
                return false;
            }
        }
        if !post(&row(entry).encode()) {
            return false;
        }
        sent += 1;
    }
    let after = start + sent;
    let next = if after < matching { after } else { 0 };
    post(
        &LedgerRow::End(PageEnd {
            status: LedgerStatus::Ok,
            next,
            matching,
            rolled,
        })
        .encode(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::tests::{file, net_refusal, tcp, HOME_FILE, SHELL};
    use clean_slate_native_abi::ledger::FileRow;
    use clean_slate_native_abi::object::FileAccess;
    use std::vec::Vec;

    /// #478 with #509: a spawned program's access to a file in a home folder is its own app's,
    /// listed under its name as `row > program`, the file named by the folder walk.
    #[test]
    fn a_spawned_programs_folder_file_is_filed_under_the_program() {
        use crate::ledger::tests::{file, SHELL};
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::{FileAccess, FolderEntryKind};
        use clean_slate_native_abi::spawn::app_with_program;
        const PROJECTS: u64 = FOLDER_ID_BASE + 4;
        const PLAN: u64 = FOLDER_ID_BASE + 21;
        let hostile = app_with_program(SHELL, 2);
        let mut index = LedgerIndex::new();
        index.apply(&file(hostile, PLAN, FileAccess::Write, 1, 10), 0, 1);
        assert!(index.app(SHELL).is_none(), "not the row's own summary");
        let apps = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Apps, 0),
            &mut NoNames,
        );
        let [LedgerRow::Program(name), LedgerRow::App(app), LedgerRow::End(_)] = apps.as_slice()
        else {
            panic!("{apps:?}")
        };
        assert_eq!((name.app, name.name()), (hostile, &b"hostile"[..]));
        assert_eq!((app.app, app.files), (hostile, 1));
        let mut names = FolderNames::new(|id, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            let children = match id {
                HOME_DIRECTORY_ID => vec![FolderRecord::new(
                    PROJECTS,
                    1,
                    0,
                    FolderEntryKind::Folder,
                    b"projects",
                )],
                PROJECTS => vec![FolderRecord::new(
                    PLAN,
                    1,
                    4,
                    FolderEntryKind::File,
                    b"plan.txt",
                )],
                _ => Vec::new(),
            };
            for child in &children {
                if !visit(child) {
                    break;
                }
            }
            true
        });
        let files = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, hostile),
            &mut names,
        );
        let LedgerRow::File(row) = files[0] else {
            panic!("{files:?}")
        };
        assert_eq!(
            (row.object, &row.name[..usize::from(row.name_len)]),
            (PLAN, &b"plan.txt"[..])
        );
    }

    struct NoNames;
    impl FileNames for NoNames {
        fn name_of(&mut self, _: u64) -> FileName {
            FileName::Unread
        }
    }

    fn ask(
        index: Option<&LedgerIndex>,
        request: LedgerRequest,
        names: &mut impl FileNames,
    ) -> Vec<LedgerRow> {
        let mut out = Vec::new();
        assert!(answer(index, &request.encode(), names, |frame| {
            out.push(LedgerRow::decode(frame).expect("row"));
            true
        }));
        out
    }

    fn end_of(rows: &[LedgerRow]) -> PageEnd {
        match rows.last() {
            Some(LedgerRow::End(end)) => *end,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn apps_and_a_long_file_list_come_in_pages() {
        let mut index = LedgerIndex::new();
        for slot in 0..12u64 {
            index.apply(
                &file(SHELL, HOME_FILE + slot, FileAccess::Write, 1, slot),
                0,
                1,
            );
        }
        index.apply(&net_refusal(0x5304, tcp(1, 1), 50), 0, 1);
        let apps = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Apps, 0),
            &mut NoNames,
        );
        assert_eq!(apps.len(), 3);
        assert!(matches!(apps[0], LedgerRow::App(row) if row.app == SHELL && row.files == 12));
        assert_eq!(end_of(&apps).matching, 2);

        let mut request = LedgerRequest::new(LedgerQuery::Files, SHELL);
        let first = ask(Some(&index), request, &mut NoNames);
        assert_eq!(first.len(), LEDGER_PAGE_ROWS + 1);
        let end = end_of(&first);
        assert_eq!((end.next, end.matching), (8, 12));
        request.cursor = end.next;
        let second = ask(Some(&index), request, &mut NoNames);
        assert_eq!(second.len(), 4 + 1);
        assert_eq!(end_of(&second).next, 0);
        let LedgerRow::File(row) = second[0] else {
            panic!()
        };
        assert_eq!(row.object, HOME_FILE + 8);
        assert_eq!(row.name_flags, LEDGER_FLAG_NAME_UNREAD);
    }

    /// #478: a spawned program is listed as its own app, named, under its row.
    #[test]
    fn a_spawned_program_is_listed_after_its_name() {
        use clean_slate_native_abi::spawn::app_with_program;
        let hostile = app_with_program(SHELL, 2);
        let mut index = LedgerIndex::new();
        index.apply(&file(SHELL, HOME_FILE, FileAccess::Write, 1, 1), 0, 1);
        index.apply(&net_refusal(hostile, tcp(1, 1), 2), 0, 1);
        let apps = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Apps, 0),
            &mut NoNames,
        );
        assert_eq!(apps.len(), 4);
        assert!(matches!(apps[0], LedgerRow::App(row) if row.app == SHELL));
        let LedgerRow::Program(program) = apps[1] else {
            panic!("{:?}", apps[1])
        };
        assert_eq!((program.app, program.name()), (hostile, &b"hostile"[..]));
        assert!(matches!(apps[2], LedgerRow::App(row) if row.app == hostile && row.refusals == 1));
        assert_eq!(end_of(&apps).matching, 2, "names do not count as rows");
        let refusals = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Refusals, hostile),
            &mut NoNames,
        );
        assert_eq!(end_of(&refusals).matching, 1);
        let shell = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Refusals, SHELL),
            &mut NoNames,
        );
        assert_eq!(
            end_of(&shell).matching,
            0,
            "the row's own lists stay its own"
        );
    }

    /// #525: a closed summary is listed with its old name, its name and row both flagged
    /// closed; the per-app queries answer for the live summary.
    #[test]
    fn a_closed_summary_is_listed_flagged_beside_the_live_one() {
        use crate::ledger::tests::renamed_index;
        use clean_slate_native_abi::spawn::app_with_program;
        let program = app_with_program(SHELL, 2);
        let index = renamed_index(program, b"a");
        let apps = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Apps, 0),
            &mut NoNames,
        );
        let [LedgerRow::Program(old_name), LedgerRow::App(old), LedgerRow::Program(name), LedgerRow::App(live), LedgerRow::End(end)] =
            apps.as_slice()
        else {
            panic!("{apps:?}")
        };
        assert_eq!((old_name.name(), old_name.closed), (&b"a"[..], true));
        assert_eq!((old.app, old.closed, old.refusals), (program, true, 1));
        assert_eq!((name.name(), name.closed), (&b"hostile"[..], false));
        assert_eq!((live.app, live.closed, live.refusals), (program, false, 1));
        assert_eq!(end.matching, 2);
        let refusals = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Refusals, program),
            &mut NoNames,
        );
        let LedgerRow::Refusal(refusal) = refusals[0] else {
            panic!("{refusals:?}")
        };
        assert_eq!(refusal.target, tcp(1, 2).encode());
    }

    /// #525 review M-1: a pastes answer keeps pastes a program number made under an earlier
    /// name apart, named with that name and flagged closed, from its pastes under the name the
    /// table gives it now.
    #[test]
    fn pastes_from_a_renamed_program_are_answered_under_the_name_that_made_them() {
        use crate::ledger::tests::{paste, renamed_index, TERMINAL};
        use clean_slate_native_abi::spawn::app_with_program;
        let program = app_with_program(SHELL, 2);
        // N was `a` in an earlier image: its summary, and a paste it made then.
        let mut index = renamed_index(program, b"a");
        index.apply(&paste(program, TERMINAL, 3, 3), 0, 2);
        crate::ledger::tests::set_paste_source_name(&mut index, TERMINAL, 0, b"a");
        index.apply(&paste(program, TERMINAL, 5, 4), 0, 2);
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Pastes, TERMINAL),
            &mut NoNames,
        );
        let [LedgerRow::Program(old_name), LedgerRow::Paste(old), LedgerRow::Program(name), LedgerRow::Paste(new), LedgerRow::End(end)] =
            rows.as_slice()
        else {
            panic!("{rows:?}")
        };
        assert_eq!((old_name.name(), old_name.closed), (&b"a"[..], true));
        assert_eq!((old.source, old.bytes, old.closed), (program, 3, true));
        assert_eq!((name.name(), name.closed), (&b"hostile"[..], false));
        assert_eq!((new.source, new.bytes, new.closed), (program, 5, false));
        assert_eq!(end.matching, 2);
    }

    #[test]
    fn since_drops_rows_last_seen_before_it_but_not_rows_without_a_clock() {
        let mut index = LedgerIndex::new();
        index.apply(&file(SHELL, HOME_FILE, FileAccess::Read, 1, 1), 1_000, 1);
        index.apply(
            &file(SHELL, HOME_FILE + 1, FileAccess::Read, 1, 2),
            5_000,
            1,
        );
        index.apply(&file(SHELL, HOME_FILE + 2, FileAccess::Read, 1, 3), 0, 1);
        let mut request = LedgerRequest::new(LedgerQuery::Files, SHELL);
        request.since_unix_ns = 2_000;
        let rows = ask(Some(&index), request, &mut NoNames);
        let objects: Vec<u64> = rows
            .iter()
            .filter_map(|row| match row {
                LedgerRow::File(FileRow { object, .. }) => Some(*object),
                _ => None,
            })
            .collect();
        assert_eq!(objects, [HOME_FILE + 1, HOME_FILE + 2]);
    }

    /// #623: the repeats-lost query is answered with a page end alone holding the count, for
    /// any app word; without an index it is unavailable.
    #[test]
    fn the_repeats_lost_answer_is_a_page_end_with_the_count() {
        use crate::ledger::tests::repeats_lost;
        let mut index = LedgerIndex::new();
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::RepeatsLost, 0),
            &mut NoNames,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(end_of(&rows).rolled, 0);
        index.apply(&repeats_lost(2, 42, 10), 0, 1);
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::RepeatsLost, 0x5400),
            &mut NoNames,
        );
        assert_eq!(
            rows,
            [LedgerRow::End(PageEnd {
                rolled: 42,
                ..PageEnd::default()
            })]
        );
        let rows = ask(
            None,
            LedgerRequest::new(LedgerQuery::RepeatsLost, 0),
            &mut NoNames,
        );
        assert_eq!(end_of(&rows).status, LedgerStatus::Unavailable);
    }

    #[test]
    fn unknown_apps_bad_frames_and_no_index_say_so() {
        let index = LedgerIndex::new();
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Refusals, 9),
            &mut NoNames,
        );
        assert_eq!(end_of(&rows).status, LedgerStatus::NoSuchApp);
        let rows = ask(None, LedgerRequest::new(LedgerQuery::Apps, 0), &mut NoNames);
        assert_eq!(end_of(&rows).status, LedgerStatus::Unavailable);
        let mut out = Vec::new();
        answer(Some(&index), &[0xAA; 64], &mut NoNames, |frame| {
            out.push(LedgerRow::decode(frame).unwrap());
            true
        });
        assert_eq!(end_of(&out).status, LedgerStatus::BadRequest);
    }

    #[test]
    fn a_full_client_queue_stops_the_page() {
        let mut index = LedgerIndex::new();
        for slot in 0..3u64 {
            index.apply(
                &file(SHELL, HOME_FILE + slot, FileAccess::Read, 1, slot),
                0,
                1,
            );
        }
        let mut posted = 0;
        let request = LedgerRequest::new(LedgerQuery::Files, SHELL).encode();
        assert!(!answer(Some(&index), &request, &mut NoNames, |_| {
            posted += 1;
            posted < 2
        }));
        assert_eq!(posted, 2);
    }

    /// #509: names come from walking home's folders now: a renamed or moved file shows its
    /// current name, one in Documents (or a folder in it) is flagged, one gone is gone.
    #[test]
    fn names_come_from_the_home_folder_now_gone_and_renamed_files_included() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const FILE: u64 = FOLDER_ID_BASE + 20;
        const DOCS: u64 = FOLDER_ID_BASE + 2;
        const DRAFTS: u64 = FOLDER_ID_BASE + 3;
        let file = |id, name: &[u8]| FolderRecord::new(id, 1, 4, FolderEntryKind::File, name);
        let folder = |id, name: &[u8]| FolderRecord::new(id, 1, 0, FolderEntryKind::Folder, name);
        let tree = |id: u64| -> Vec<FolderRecord> {
            match id {
                HOME_DIRECTORY_ID => vec![
                    file(FILE, b"notes.txt"),
                    folder(DOCS, b"Documents"),
                    file(FILE + 2, b"renamed.txt"),
                ],
                DOCS => vec![
                    file(FOLDER_ID_BASE + 10, b"letter.md"),
                    folder(DRAFTS, b"drafts"),
                ],
                DRAFTS => vec![file(FOLDER_ID_BASE + 11, b"draft.md")],
                _ => Vec::new(),
            }
        };
        let lists = core::cell::RefCell::new(Vec::new());
        let mut names = FolderNames::new(|id, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            lists.borrow_mut().push(id);
            for child in tree(id) {
                if !visit(&child) {
                    break;
                }
            }
            true
        });
        assert_eq!(names.name_of(FILE), FileName::named(b"notes.txt", false));
        assert_eq!(
            names.name_of(FILE + 2),
            FileName::named(b"renamed.txt", false)
        );
        assert_eq!(
            names.name_of(FOLDER_ID_BASE + 10),
            FileName::named(b"letter.md", true)
        );
        assert_eq!(
            names.name_of(FOLDER_ID_BASE + 11),
            FileName::named(b"draft.md", true)
        );
        assert_eq!(names.name_of(FILE + 1), FileName::Gone { documents: false });
        assert_eq!(
            names.name_of(DOCUMENTS_DIRECTORY_ID),
            FileName::named(b"Documents", false)
        );
        assert_eq!(names.name_of(0x4E0001), FileName::Unread);
        // The first file is found in home's first page; nothing more is listed for it.
        assert_eq!(lists.borrow()[0], HOME_DIRECTORY_ID);
        // A home that cannot be listed names nothing.
        let mut unreadable = FolderNames::new(|_, _: &mut dyn FnMut(&FolderRecord) -> bool| false);
        assert_eq!(unreadable.name_of(FILE), FileName::Unread);
    }

    /// #550: a file not found while a folder could not be listed is unread, not gone: it may be
    /// in that folder. One found in another folder has its name all the same.
    #[test]
    fn a_folder_that_cannot_be_listed_makes_a_file_unread_not_gone() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const FILE: u64 = FOLDER_ID_BASE + 20;
        const DOCS: u64 = FOLDER_ID_BASE + 2;
        const WORK: u64 = FOLDER_ID_BASE + 3;
        const INNER: u64 = FOLDER_ID_BASE + 4;
        let file = |id, name: &[u8]| FolderRecord::new(id, 1, 4, FolderEntryKind::File, name);
        let folder = |id, name: &[u8]| FolderRecord::new(id, 1, 0, FolderEntryKind::Folder, name);
        // `failing` lists its children, if any, and then fails, as a listing whose next page
        // cannot be read does.
        let name = |failing: u64, object: u64| {
            FolderNames::new(|id, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
                let children = match id {
                    HOME_DIRECTORY_ID => vec![folder(DOCS, b"Documents"), folder(WORK, b"work")],
                    DOCS => vec![file(FILE, b"letter.md")],
                    WORK => vec![folder(INNER, b"inner"), file(FILE + 1, b"plan.txt")],
                    _ => Vec::new(),
                };
                for child in children {
                    if !visit(&child) {
                        return true;
                    }
                }
                id != failing
            })
            .name_of(object)
        };
        const MISSING: u64 = FILE + 9;
        for failing in [HOME_DIRECTORY_ID, DOCS, WORK, INNER] {
            assert_eq!(name(failing, MISSING), FileName::Unread, "{failing:#x}");
            // `work` and `inner` are listed before Documents, so they have failed by then.
            assert_eq!(
                name(failing, FILE),
                FileName::named(b"letter.md", true),
                "{failing:#x}"
            );
        }
        // Every folder listed: gone.
        assert_eq!(name(0, MISSING), FileName::Gone { documents: false });
    }

    /// #561: a file first reached through the apps folder's capability is named from the apps
    /// folder, and only there; the folder itself and a file no longer in it are flagged.
    #[test]
    fn files_of_the_apps_folder_are_named_from_it() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const RECORD: u64 = FOLDER_ID_BASE + 30;
        let listed = core::cell::RefCell::new(Vec::new());
        let mut names = FolderNames::new(|id, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            listed.borrow_mut().push(id);
            if id == APPS_DIRECTORY_ID {
                visit(&FolderRecord::new(
                    RECORD,
                    1,
                    128,
                    FolderEntryKind::File,
                    b"greeter.app",
                ));
            }
            true
        });
        let mut expected = [0u8; LEDGER_FILE_NAME_BYTES];
        expected[..11].copy_from_slice(b"greeter.app");
        assert_eq!(
            names.name_in(RECORD, APPS_DIRECTORY_ID),
            FileName::Apps {
                name: expected,
                len: 11,
                cut: false
            }
        );
        assert_eq!(
            names.name_in(RECORD + 1, APPS_DIRECTORY_ID),
            FileName::AppsGone
        );
        assert!(matches!(
            names.name_in(APPS_DIRECTORY_ID, APPS_DIRECTORY_ID),
            FileName::Apps { len: 0, .. }
        ));
        // Through home's capability the same id is looked up in home alone.
        assert_eq!(
            names.name_in(RECORD, HOME_DIRECTORY_ID),
            FileName::Gone { documents: false }
        );
        assert_eq!(
            *listed.borrow(),
            [APPS_DIRECTORY_ID, APPS_DIRECTORY_ID, HOME_DIRECTORY_ID]
        );
        // An apps folder that cannot be listed names nothing.
        let mut unreadable = FolderNames::new(|_, _: &mut dyn FnMut(&FolderRecord) -> bool| false);
        assert_eq!(
            unreadable.name_in(RECORD, APPS_DIRECTORY_ID),
            FileName::Unread
        );
    }

    #[test]
    fn pastes_are_listed_by_source_app() {
        use crate::ledger::tests::{paste, DOCUMENTS, TERMINAL};
        use clean_slate_native_abi::ledger::PasteRow;
        let mut index = LedgerIndex::new();
        index.apply(&paste(DOCUMENTS, TERMINAL, 12, 10), 0, 1);
        index.apply(&paste(DOCUMENTS, TERMINAL, 3, 11), 0, 1);
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Pastes, TERMINAL),
            &mut NoNames,
        );
        assert_eq!(rows.len(), 2);
        assert!(matches!(
            rows[0],
            LedgerRow::Paste(PasteRow {
                source: DOCUMENTS,
                count: 2,
                bytes: 15,
                ..
            })
        ));
        assert_eq!(end_of(&rows).matching, 1);
        // The source received nothing.
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Pastes, DOCUMENTS),
            &mut NoNames,
        );
        assert_eq!(end_of(&rows).status, LedgerStatus::NoSuchApp);
    }

    /// #478: a paste from a spawned program comes after the program's name, which does not
    /// count towards the page; a paste from a row has none.
    #[test]
    fn a_paste_from_a_spawned_program_is_named() {
        use crate::ledger::tests::{paste, DOCUMENTS, SHELL, TERMINAL};
        use clean_slate_native_abi::spawn::app_with_program;
        let hostile = app_with_program(SHELL, 2);
        let mut index = LedgerIndex::new();
        index.apply(&paste(DOCUMENTS, TERMINAL, 12, 10), 0, 1);
        index.apply(&paste(hostile, TERMINAL, 3, 11), 0, 1);
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Pastes, TERMINAL),
            &mut NoNames,
        );
        let [LedgerRow::Paste(from_row), LedgerRow::Program(name), LedgerRow::Paste(from_program), LedgerRow::End(end)] =
            rows.as_slice()
        else {
            panic!("{rows:?}")
        };
        assert_eq!(from_row.source, DOCUMENTS);
        assert_eq!((name.app, name.name()), (hostile, &b"hostile"[..]));
        assert_eq!((from_program.source, from_program.bytes), (hostile, 3));
        assert_eq!(end.matching, 2);
    }
    /// #573: the index learns the names of an app's files in its own folder (reached through
    /// the Documents folder's capability) while they are there, walking that folder from its
    /// fixed id, and shows such a file that is gone by the name it last had: a Documents file a
    /// save replaced reads as Documents'. A file reached through home's capability keeps no
    /// name: gone, it is its id (M3). One made and replaced before a walk is its id too. A file
    /// known gone is not looked for again; a name past 28 bytes is cut at a character boundary
    /// and marked; a control or invisible character prints escaped.
    #[test]
    fn a_gone_file_keeps_the_name_and_folder_it_last_had() {
        use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::ledger::{LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE};
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        const DOCS: u64 = FOLDER_ID_BASE + 2;
        const UNTITLED: u64 = FOLDER_ID_BASE + 11;
        const OUTSIDE: u64 = FOLDER_ID_BASE + 20;
        const NEVER_NAMED: u64 = FOLDER_ID_BASE + 30;
        const SAVED: u64 = FOLDER_ID_BASE + 12;
        const LONG: u64 = FOLDER_ID_BASE + 13;
        const BIDI: u64 = FOLDER_ID_BASE + 14;
        let access = |object: u64, mode: FileAccess, directory: u64, t: u64| {
            let mut event = AccessRecord::new(
                HolderId(12),
                DOCUMENTS_APP,
                ResourceClass::PersistentObject,
                object,
                Rights::READ,
                mode.as_u8(),
            )
            .with_detail(directory)
            .into_event();
            event.timestamp_ns = t;
            crate::ledger::tests::bytes_of(&event)
        };
        let record = |id, kind, name: &[u8]| FolderRecord::new(id, 1, 4, kind, name);
        // 26 bytes of ASCII, then a three-byte character across byte 28.
        let long: Vec<u8> = [&[b'l'; 26][..], "\u{20AC}x".as_bytes()].concat();
        let home = core::cell::RefCell::new(vec![
            record(OUTSIDE, FolderEntryKind::File, b"a-outside.txt"),
            record(DOCS, FolderEntryKind::Folder, b"Documents"),
        ]);
        let documents = core::cell::RefCell::new(vec![
            record(UNTITLED, FolderEntryKind::File, b"Untitled"),
            record(LONG, FolderEntryKind::File, &long),
            record(BIDI, FolderEntryKind::File, "a\u{202E}txt".as_bytes()),
        ]);
        let walked = core::cell::Cell::new(0);
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            let children = match id {
                HOME_DIRECTORY_ID => home.borrow().clone(),
                DOCUMENTS_DIRECTORY_ID | DOCS => {
                    walked.set(walked.get() + 1);
                    documents.borrow().clone()
                }
                _ => Vec::new(),
            };
            for child in &children {
                if !visit(child) {
                    break;
                }
            }
            true
        };
        let mut index = LedgerIndex::new();
        for (object, mode) in [
            (UNTITLED, FileAccess::Create),
            (LONG, FileAccess::Create),
            (BIDI, FileAccess::Create),
        ] {
            index.apply(&access(object, mode, DOCUMENTS_DIRECTORY_ID, 10), 0, 1);
        }
        // A file of home's, reached through home's capability (a pick, say).
        index.apply(
            &access(OUTSIDE, FileAccess::Read, HOME_DIRECTORY_ID, 11),
            0,
            1,
        );
        assert!(index.wants_names());
        assert_eq!(index.learn_names(&mut FolderNames::new(list)), 3);
        assert_eq!(walked.get(), 1, "one walk of Documents, from its fixed id");
        // The save: a new file renamed over Untitled, the old object deleted; the home file
        // is deleted too; and a file made and replaced before any walk.
        documents.borrow_mut()[0] = record(SAVED, FolderEntryKind::File, b"Untitled");
        home.borrow_mut().remove(0);
        for (object, mode) in [
            (UNTITLED, FileAccess::Delete),
            (SAVED, FileAccess::Write),
            (NEVER_NAMED, FileAccess::Create),
        ] {
            index.apply(&access(object, mode, DOCUMENTS_DIRECTORY_ID, 12), 0, 1);
        }
        assert_eq!(
            index.learn_names(&mut FolderNames::new(list)),
            1,
            "Untitled again"
        );
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
            &mut FolderNames::new(list),
        );
        let text = |object| {
            let row = rows
                .iter()
                .find_map(|row| match row {
                    LedgerRow::File(row) if row.object == object => Some(*row),
                    _ => None,
                })
                .expect("a row");
            let mut out = String::new();
            clean_slate_runtime::ledger::write_file_name(&row, &mut out).unwrap();
            (out, row.name_flags)
        };
        assert_eq!(
            text(UNTITLED),
            (
                String::from("Documents/Untitled (gone)"),
                LEDGER_FLAG_GONE | LEDGER_FLAG_DOCUMENTS
            )
        );
        assert_eq!(
            text(OUTSIDE),
            (format!("{OUTSIDE:#x} (gone)"), LEDGER_FLAG_GONE),
            "a home file keeps no name"
        );
        assert_eq!(text(SAVED).0, "Documents/Untitled");
        assert_eq!(
            text(NEVER_NAMED),
            (format!("{NEVER_NAMED:#x} (gone)"), LEDGER_FLAG_GONE)
        );
        assert_eq!(text(LONG).0, format!("Documents/{}...", "l".repeat(26)));
        assert_eq!(text(BIDI).0, "Documents/a\\u{202e}txt");
        // Known gone, with no new activity: not looked for again.
        let before = walked.get();
        index.apply(
            &access(SAVED, FileAccess::Write, DOCUMENTS_DIRECTORY_ID, 13),
            0,
            1,
        );
        index.learn_names(&mut FolderNames::new(list));
        let entry = |object| {
            *index
                .app(DOCUMENTS_APP)
                .unwrap()
                .files()
                .iter()
                .find(|file| file.object == object)
                .unwrap()
        };
        assert!(entry(UNTITLED).known.gone && entry(NEVER_NAMED).known.gone);
        assert!(!entry(SAVED).known.gone);
        assert!(entry(OUTSIDE).known.is_none(), "never written to the index");
        assert_eq!(walked.get(), before + 1);
    }

    const SHELL_GONE: u64 = clean_slate_native_abi::directory::FOLDER_ID_BASE + 14;
    const READ: u32 = clean_slate_capability::Rights::LEDGER_READ.bits();
    const CLEAR: u32 = clean_slate_capability::Rights::LEDGER_READ
        .union(clean_slate_capability::Rights::LEDGER_CLEAR)
        .bits();

    /// #625: the records the kernel writes for a file access by `actor` of app `app` through
    /// `directory`, from `sequence` on: the access record, then the name records of `name`
    /// (none for an empty one).
    fn named_access(
        sequence: u64,
        actor: u64,
        app: u64,
        object: u64,
        mode: FileAccess,
        directory: u64,
        name: &[u8],
    ) -> Vec<[u8; clean_slate_capability::AUDIT_EVENT_SIZE_BYTES]> {
        use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
        use clean_slate_native_abi::object::{file_name_words, FILE_ACCESS_PHASE_NAME};
        let record = |resource: u64, phase: u8, detail: u64, count: u32, at: u64| {
            let mut event = AccessRecord::new(
                HolderId(actor),
                app,
                ResourceClass::PersistentObject,
                resource,
                Rights::WRITE,
                phase,
            )
            .with_detail(detail)
            .with_count(count)
            .into_event();
            event.sequence = at;
            event.timestamp_ns = sequence;
            crate::ledger::tests::bytes_of(&event)
        };
        let mut out = vec![record(object, mode.as_u8(), directory, 1, sequence)];
        let (words, count) = file_name_words(name);
        for (index, (resource, detail, chunk)) in words[..count].iter().enumerate() {
            out.push(record(
                *resource,
                FILE_ACCESS_PHASE_NAME,
                *detail,
                *chunk,
                sequence + 1 + index as u64,
            ));
        }
        out
    }

    /// Lists home (holding only the Documents folder) and Documents (holding `documents`).
    fn documents_list(
        documents: &[FolderRecord],
        id: u64,
        visit: &mut dyn FnMut(&FolderRecord) -> bool,
    ) -> bool {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCS: u64 = FOLDER_ID_BASE + 2;
        let home = [FolderRecord::new(
            DOCS,
            1,
            4,
            FolderEntryKind::Folder,
            b"Documents",
        )];
        let children = match id {
            HOME_DIRECTORY_ID => &home[..],
            DOCUMENTS_DIRECTORY_ID | DOCS => documents,
            _ => &[],
        };
        for child in children {
            if !visit(child) {
                break;
            }
        }
        true
    }

    /// A file row as the shells print it, and its flags.
    fn file_text(rows: &[LedgerRow], object: u64) -> (String, u8) {
        let row = rows
            .iter()
            .find_map(|row| match row {
                LedgerRow::File(row) if row.object == object => Some(*row),
                _ => None,
            })
            .expect("a row");
        let mut out = String::new();
        clean_slate_runtime::ledger::write_file_name(&row, &mut out).unwrap();
        (out, row.name_flags)
    }

    /// #625, the issue's title: Documents makes `Untitled`, then saves at once (a new file
    /// made, renamed over `Untitled`, the old object deleted), all before the audit service's
    /// next drain and so before any walk of Documents. The old file still shows by the name it
    /// had, from the names the kernel wrote with the records; the new one by its current name.
    /// Before #625 the old file was its id. No walk is needed and none has run.
    #[test]
    fn a_file_made_and_replaced_before_any_walk_still_shows_by_name() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::ledger::{LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE};
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        const UNTITLED: u64 = FOLDER_ID_BASE + 11;
        const SAVED: u64 = FOLDER_ID_BASE + 12;
        let docs = DOCUMENTS_DIRECTORY_ID;
        let mut index = LedgerIndex::new();
        let mut sequence = 100;
        for (object, mode, name) in [
            (UNTITLED, FileAccess::Create, &b"Untitled"[..]),
            (SAVED, FileAccess::Create, &b".documents-saving"[..]),
            (SAVED, FileAccess::Write, &[][..]),
            (SAVED, FileAccess::Rename, &b"Untitled"[..]),
            (UNTITLED, FileAccess::Delete, &b"Untitled"[..]),
        ] {
            let records = named_access(sequence, 12, DOCUMENTS_APP, object, mode, docs, name);
            sequence += records.len() as u64;
            for record in &records {
                index.apply(record, 0, 1);
            }
        }
        // The store now: the saved file under `Untitled`; the first file gone.
        let documents = vec![FolderRecord::new(
            SAVED,
            1,
            4,
            FolderEntryKind::File,
            b"Untitled",
        )];
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            documents_list(&documents, id, visit)
        };
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
            &mut FolderNames::new(list),
        );
        assert_eq!(
            file_text(&rows, UNTITLED),
            (
                String::from("Documents/Untitled (gone)"),
                LEDGER_FLAG_GONE | LEDGER_FLAG_DOCUMENTS
            )
        );
        assert_eq!(file_text(&rows, SAVED).0, "Documents/Untitled");
        // The name changed a slot: it goes to `ledger.idx` with the next write.
        assert_ne!(index.take_dirty(), 0);
    }

    /// #625: the race between the event and a walk. Documents makes `draft`; before any walk
    /// the file is deleted and another file made under the same name. The walk that follows
    /// finds only the new file: the old one keeps `draft`, the name it had (its own create's),
    /// and never takes anything from the new one, whose own records and the walk name it. A
    /// walk that runs before the new file's records are read names nothing of it, and a later
    /// record of the old file's name does not move to the new one.
    #[test]
    fn a_replace_between_the_event_and_the_walk_never_lends_a_name() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        const OLD: u64 = FOLDER_ID_BASE + 21;
        const NEW: u64 = FOLDER_ID_BASE + 22;
        let docs = DOCUMENTS_DIRECTORY_ID;
        let mut index = LedgerIndex::new();
        for record in named_access(
            10,
            12,
            DOCUMENTS_APP,
            OLD,
            FileAccess::Create,
            docs,
            b"draft",
        ) {
            index.apply(&record, 0, 1);
        }
        // The store: `draft` is now the new file; the old one was removed.
        let documents = vec![FolderRecord::new(
            NEW,
            1,
            4,
            FolderEntryKind::File,
            b"draft",
        )];
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            documents_list(&documents, id, visit)
        };
        // The walk runs before the removal's and the new file's records are read.
        assert_eq!(index.learn_names(&mut FolderNames::new(list)), 0);
        let entry = |index: &LedgerIndex, object| {
            index
                .app(DOCUMENTS_APP)
                .unwrap()
                .files()
                .iter()
                .find(|file| file.object == object)
                .copied()
        };
        let old = entry(&index, OLD).unwrap();
        assert_eq!(old.known.name(), b"draft");
        assert!(old.known.gone, "the walk listed Documents without it");
        assert_eq!(entry(&index, NEW), None, "no record of it yet");
        for record in [
            named_access(
                12,
                12,
                DOCUMENTS_APP,
                OLD,
                FileAccess::Delete,
                docs,
                b"draft",
            ),
            named_access(
                14,
                12,
                DOCUMENTS_APP,
                NEW,
                FileAccess::Create,
                docs,
                b"draft",
            ),
        ]
        .concat()
        {
            index.apply(&record, 0, 1);
        }
        index.learn_names(&mut FolderNames::new(list));
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
            &mut FolderNames::new(list),
        );
        assert_eq!(file_text(&rows, OLD).0, "Documents/draft (gone)");
        assert_eq!(file_text(&rows, NEW).0, "Documents/draft");
        assert_eq!(entry(&index, NEW).unwrap().known.name(), b"draft");
        assert_eq!(entry(&index, OLD).unwrap().known.name(), b"draft");
    }

    /// #625: a name record is taken only right after its own access record: through an app's
    /// own folder, for a create, rename or delete, from the same client and app, in sequence,
    /// whole. Anything else names nothing, and the file is shown by its id once gone.
    #[test]
    fn a_name_record_out_of_place_names_nothing() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        const DOCUMENTS_APP: u64 = 0x5305;
        let docs = DOCUMENTS_DIRECTORY_ID;
        let gone_name = |records: Vec<[u8; clean_slate_capability::AUDIT_EVENT_SIZE_BYTES]>,
                         object: u64| {
            let mut index = LedgerIndex::new();
            for record in &records {
                index.apply(record, 0, 1);
            }
            let rows = ask(
                Some(&index),
                LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
                &mut FolderNames::new(|_, _: &mut dyn FnMut(&FolderRecord) -> bool| true),
            );
            file_text(&rows, object).0
        };
        let file = FOLDER_ID_BASE + 31;
        let by_id = format!("{file:#x} (gone)");
        let named = |mode, directory, name: &[u8]| {
            named_access(10, 12, DOCUMENTS_APP, file, mode, directory, name)
        };
        // As written: named.
        assert_eq!(
            gone_name(named(FileAccess::Create, docs, b"Untitled"), file),
            "Documents/Untitled (gone)"
        );
        // Through home's capability, or for a read or a write: no name is taken.
        for (mode, directory) in [
            (FileAccess::Create, HOME_DIRECTORY_ID),
            (FileAccess::Read, docs),
            (FileAccess::Write, docs),
        ] {
            assert_eq!(gone_name(named(mode, directory, b"secret"), file), by_id);
        }
        // Another record between (here another app's access), out of sequence, another
        // client, or another app.
        let mut between = named(FileAccess::Create, docs, b"Untitled");
        between.insert(
            1,
            named_access(
                11,
                13,
                0x5400,
                FOLDER_ID_BASE + 40,
                FileAccess::Read,
                docs,
                b"",
            )[0],
        );
        assert_eq!(gone_name(between, file), by_id);
        let mut gap = named(FileAccess::Create, docs, b"Untitled");
        gap[1][..8].copy_from_slice(&12u64.to_le_bytes());
        assert_eq!(gone_name(gap, file), by_id);
        for other in [
            named_access(
                10,
                13,
                DOCUMENTS_APP,
                file,
                FileAccess::Create,
                docs,
                b"Untitled",
            ),
            named_access(10, 12, 0x5400, file, FileAccess::Create, docs, b"Untitled"),
        ] {
            let mut records = named(FileAccess::Create, docs, &[]);
            records.push(other[1]);
            assert_eq!(gone_name(records, file), by_id);
        }
        // A two-record name whose second record never came (the ring lost it), then the next
        // access: nothing, not a part of the name.
        let mut part = named(FileAccess::Create, docs, b".documents-saving");
        part.pop();
        part.extend(named_access(
            13,
            12,
            DOCUMENTS_APP,
            FOLDER_ID_BASE + 41,
            FileAccess::Read,
            docs,
            b"",
        ));
        assert_eq!(gone_name(part, file), by_id);
        // A name record with no access record before it (the ring pushed it out).
        let mut headless = named(FileAccess::Create, docs, b"Untitled");
        headless.remove(0);
        headless.insert(
            0,
            named_access(10, 12, DOCUMENTS_APP, file, FileAccess::Read, docs, b"")[0],
        );
        assert_eq!(gone_name(headless, file), by_id);
    }

    /// #625: a name learned from the records is a kept name like a walk's: the person's clear
    /// takes it away, and the entry stays, by its id.
    #[test]
    fn a_name_from_the_records_is_cleared_as_a_kept_name() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        const DOCUMENTS_APP: u64 = 0x5305;
        let file = FOLDER_ID_BASE + 51;
        let mut index = LedgerIndex::new();
        for record in named_access(
            10,
            12,
            DOCUMENTS_APP,
            file,
            FileAccess::Create,
            DOCUMENTS_DIRECTORY_ID,
            b"Untitled",
        ) {
            index.apply(&record, 0, 1);
        }
        // The walk finds it gone.
        index.learn_names(&mut FolderNames::new(
            |_, _: &mut dyn FnMut(&FolderRecord) -> bool| true,
        ));
        assert_eq!(index.clear_kept_names(Some(DOCUMENTS_APP), None), 1);
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
            &mut FolderNames::new(|_, _: &mut dyn FnMut(&FolderRecord) -> bool| true),
        );
        assert_eq!(file_text(&rows, file).0, format!("{file:#x} (gone)"));
    }

    /// #625 review S2, pinned: a request's payload does not say file or folder, so a folder in
    /// Documents removed through Documents' own capability is named by the removal's record,
    /// though its create carried no name and a walk never names a folder.
    #[test]
    fn a_folder_removed_through_an_own_folder_is_named_by_its_removal() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        let folder = FOLDER_ID_BASE + 61;
        let docs = DOCUMENTS_DIRECTORY_ID;
        let mut index = LedgerIndex::new();
        // `CREATE_FOLDER` carries no name: the kernel writes the access record alone.
        for record in named_access(10, 12, DOCUMENTS_APP, folder, FileAccess::Create, docs, b"") {
            index.apply(&record, 0, 1);
        }
        // A walk while it is there names no folder.
        let documents = vec![FolderRecord::new(
            folder,
            1,
            0,
            FolderEntryKind::Folder,
            b"drafts",
        )];
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            documents_list(&documents, id, visit)
        };
        assert_eq!(index.learn_names(&mut FolderNames::new(list)), 0);
        let entry = |index: &LedgerIndex| index.app(DOCUMENTS_APP).unwrap().files()[0];
        assert!(entry(&index).known.is_none());
        // Its removal names it.
        for record in named_access(
            11,
            12,
            DOCUMENTS_APP,
            folder,
            FileAccess::Delete,
            docs,
            b"drafts",
        ) {
            index.apply(&record, 0, 1);
        }
        assert_eq!(entry(&index).known.name(), b"drafts");
        let rows = ask(
            Some(&index),
            LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP),
            &mut FolderNames::new(|_, _: &mut dyn FnMut(&FolderRecord) -> bool| true),
        );
        assert_eq!(file_text(&rows, folder).0, "Documents/drafts (gone)");
    }

    /// #625 review N1: an install or removal's records (written by another syscall, so never
    /// between an access record and its names) before or after a `.app` file's named access
    /// leave the name whole.
    #[test]
    fn an_install_record_next_to_a_named_access_leaves_the_name() {
        use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
        use clean_slate_native_abi::apps::{app_audit_words, InstallRecord, APPS_DIRECTORY_ID};
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        const INSTALLER: u64 = 0x5401;
        let file = FOLDER_ID_BASE + 71;
        let record = InstallRecord::new(b"greeter", 0x8000, [1, 0, 0], 0b10, 0b10, 9, [0xAB; 32])
            .expect("an installable name");
        let (words, count) = app_audit_words(&record, true);
        let install = |first: u64| {
            words[..count]
                .iter()
                .enumerate()
                .map(|(index, (phase, resource, detail, chunk))| {
                    let mut event = AccessRecord::new(
                        HolderId(12),
                        INSTALLER,
                        ResourceClass::PersistentObject,
                        *resource,
                        Rights::WRITE,
                        *phase,
                    )
                    .with_detail(*detail)
                    .with_count(*chunk)
                    .into_event();
                    event.sequence = first + index as u64;
                    crate::ledger::tests::bytes_of(&event)
                })
                .collect::<Vec<_>>()
        };
        let removal = |first| {
            named_access(
                first,
                12,
                INSTALLER,
                file,
                FileAccess::Delete,
                APPS_DIRECTORY_ID,
                b"greeter.app",
            )
        };
        for records in [
            [removal(10), install(12)].concat(),
            [install(10), removal(13)].concat(),
        ] {
            let mut index = LedgerIndex::new();
            for record in &records {
                index.apply(record, 0, 1);
            }
            let name = index.app(INSTALLER).unwrap().files()[0].known;
            assert_eq!(name.name(), b"greeter.app");
            assert_eq!(name.folder, crate::ledger::KnownFolder::Apps);
        }
    }

    /// #624: Documents' index with two of its files gone, each with its kept name, one live
    /// file, and a gone file of the shell's own: (index, the gone ids, the live id).
    fn kept_names() -> (LedgerIndex, [u64; 2], u64) {
        use clean_slate_capability::{AccessRecord, HolderId, ResourceClass, Rights};
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        let (first, second, live) = (
            FOLDER_ID_BASE + 11,
            FOLDER_ID_BASE + 12,
            FOLDER_ID_BASE + 13,
        );
        let access = |app: u64, object: u64| {
            let mut event = AccessRecord::new(
                HolderId(12),
                app,
                ResourceClass::PersistentObject,
                object,
                Rights::READ,
                FileAccess::Create.as_u8(),
            )
            .with_detail(DOCUMENTS_DIRECTORY_ID)
            .into_event();
            event.timestamp_ns = 10;
            crate::ledger::tests::bytes_of(&event)
        };
        let children = core::cell::RefCell::new(vec![
            FolderRecord::new(first, 1, 4, FolderEntryKind::File, b"Untitled"),
            FolderRecord::new(second, 1, 4, FolderEntryKind::File, b"diary"),
            FolderRecord::new(live, 1, 4, FolderEntryKind::File, b"plan"),
            FolderRecord::new(SHELL_GONE, 1, 4, FolderEntryKind::File, b"shell-note"),
        ]);
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            if id == DOCUMENTS_DIRECTORY_ID {
                for child in children.borrow().iter() {
                    if !visit(child) {
                        break;
                    }
                }
            }
            true
        };
        let mut index = LedgerIndex::new();
        for object in [first, second, live] {
            index.apply(&access(DOCUMENTS_APP, object), 0, 1);
        }
        index.apply(&access(SHELL, SHELL_GONE), 0, 1);
        assert_eq!(index.learn_names(&mut FolderNames::new(list)), 4);
        children.borrow_mut().retain(|child| child.id == live);
        index.want_all_names();
        index.learn_names(&mut FolderNames::new(list));
        (index, [first, second], live)
    }

    /// Home with every file gone: what a query finds for [`kept_names`]' gone files.
    struct AllGone;
    impl FileNames for AllGone {
        fn name_of(&mut self, _: u64) -> FileName {
            FileName::Gone { documents: false }
        }
    }

    fn named_files(index: &LedgerIndex, app: u64) -> Vec<(u64, Vec<u8>, bool)> {
        let rows = ask(
            Some(index),
            LedgerRequest::new(LedgerQuery::Files, app),
            &mut AllGone,
        );
        rows.iter()
            .filter_map(|row| match row {
                LedgerRow::File(file) => Some((
                    file.object,
                    file.name[..usize::from(file.name_len)].to_vec(),
                    file.name_flags & LEDGER_FLAG_GONE != 0,
                )),
                _ => None,
            })
            .collect()
    }

    fn clear(
        index: Option<&mut LedgerIndex>,
        request: ClearNamesRequest,
        rights: u32,
    ) -> (PageEnd, Option<Cleared>) {
        let (frame, cleared) = answer_clear(index, &request.encode(), rights).expect("a clear");
        let Some(LedgerRow::End(end)) = LedgerRow::decode(&frame) else {
            panic!("an end")
        };
        (end, cleared)
    }

    /// #624: a cleared name is gone from the query's answer; the entry stays, gone, by its id.
    /// Without the clear right nothing changes and the answer is `Refused`; the scopes clear
    /// one file, one app, or all; a live file's name is the store's and is not touched.
    #[test]
    fn a_cleared_name_no_longer_answers_and_only_the_clear_right_clears() {
        const DOCUMENTS_APP: u64 = 0x5305;
        let (mut index, [first, second], live) = kept_names();
        index.take_dirty();
        let before = named_files(&index, DOCUMENTS_APP);
        assert!(
            before.contains(&(first, b"Untitled".to_vec(), true)),
            "{before:?}"
        );
        assert!(before.contains(&(second, b"diary".to_vec(), true)));

        let file = ClearNamesRequest {
            scope: ClearScope::File,
            app: DOCUMENTS_APP,
            object: first,
        };
        let (end, cleared) = clear(Some(&mut index), file, READ);
        assert_eq!((end.status, cleared), (LedgerStatus::Refused, None));
        assert_eq!(
            named_files(&index, DOCUMENTS_APP),
            before,
            "nothing changed"
        );
        assert_eq!(index.take_dirty(), 0, "nothing to write");

        let (end, cleared) = clear(Some(&mut index), file, CLEAR);
        assert_eq!((end.status, end.matching), (LedgerStatus::Ok, 1));
        assert_eq!(
            cleared,
            Some(Cleared {
                request: file,
                names: 1
            })
        );
        assert_ne!(index.take_dirty(), 0, "the slot is to be written");
        let after = named_files(&index, DOCUMENTS_APP);
        assert!(
            after.contains(&(first, Vec::new(), true)),
            "by its id: {after:?}"
        );
        assert!(after.contains(&(second, b"diary".to_vec(), true)));
        assert!(!after.iter().any(|(_, name, _)| name == b"Untitled"));
        // Again: nothing left to clear for that file.
        assert_eq!(clear(Some(&mut index), file, CLEAR).0.matching, 0);

        let app = ClearNamesRequest {
            scope: ClearScope::App,
            app: DOCUMENTS_APP,
            object: 0,
        };
        assert_eq!(clear(Some(&mut index), app, CLEAR).0.matching, 1);
        let entry = |index: &LedgerIndex, app, object| {
            index
                .app(app)
                .unwrap()
                .files()
                .iter()
                .find(|file| file.object == object)
                .unwrap()
                .known
        };
        assert!(entry(&index, DOCUMENTS_APP, second).is_none());
        assert_eq!(
            entry(&index, DOCUMENTS_APP, live).name(),
            b"plan",
            "live: kept"
        );
        assert_eq!(
            entry(&index, SHELL, SHELL_GONE).name(),
            b"shell-note",
            "another app's"
        );

        let all = ClearNamesRequest {
            scope: ClearScope::All,
            app: 0,
            object: 0,
        };
        let (end, cleared) = clear(Some(&mut index), all, CLEAR);
        assert_eq!((end.status, end.matching), (LedgerStatus::Ok, 1));
        assert_eq!(cleared.map(|c| c.names), Some(1));
        assert!(entry(&index, SHELL, SHELL_GONE).is_none());
        assert_eq!(entry(&index, DOCUMENTS_APP, live).name(), b"plan");

        // An app the ledger does not have, a malformed clear, no index, and a query.
        let nobody = ClearNamesRequest {
            scope: ClearScope::App,
            app: 0x5999,
            object: 0,
        };
        assert_eq!(
            clear(Some(&mut index), nobody, CLEAR).0.status,
            LedgerStatus::NoSuchApp
        );
        let mut malformed = all.encode();
        malformed[40] = 1;
        let (frame, cleared) = answer_clear(Some(&mut index), &malformed, CLEAR).unwrap();
        assert_eq!(cleared, None);
        assert!(matches!(
            LedgerRow::decode(&frame),
            Some(LedgerRow::End(PageEnd {
                status: LedgerStatus::BadRequest,
                ..
            }))
        ));
        assert_eq!(clear(None, all, CLEAR).0.status, LedgerStatus::Unavailable);
        assert_eq!(clear(None, all, READ).0.status, LedgerStatus::Refused);
        let query = LedgerRequest::new(LedgerQuery::Files, DOCUMENTS_APP).encode();
        assert!(answer_clear(Some(&mut index), &query, CLEAR).is_none());
        // A reader's answer path refuses a clear frame as a bad request.
        let mut rows = Vec::new();
        answer(Some(&index), &all.encode(), &mut NoNames, |frame| {
            rows.push(LedgerRow::decode(frame).unwrap());
            true
        });
        assert_eq!(end_of(&rows).status, LedgerStatus::BadRequest);
    }

    /// #624: the clear's console line fits one message, uncut, at the largest values, and
    /// names no file.
    #[test]
    fn the_cleared_line_fits_one_message() {
        use crate::audit_reader::AUDIT_LINE_MAX_BYTES;
        use std::string::{String, ToString};
        for scope in [ClearScope::All, ClearScope::App, ClearScope::File] {
            let cleared = Cleared {
                request: ClearNamesRequest {
                    scope,
                    app: if scope == ClearScope::All {
                        0
                    } else {
                        u64::MAX
                    },
                    object: if scope == ClearScope::File {
                        u64::MAX
                    } else {
                        0
                    },
                },
                names: crate::ledger::LEDGER_MAX_APPS * crate::ledger::LEDGER_FILES_PER_APP,
            };
            let mut lines = Vec::new();
            format_cleared(&cleared, &mut |line: &str| lines.push(line.to_string()));
            let [line] = lines.as_slice() else {
                panic!("{lines:?}")
            };
            assert!(line.len() < AUDIT_LINE_MAX_BYTES, "{line}");
            assert!(!line.ends_with('~'), "{line}");
            assert!(
                line.starts_with("[ADT ] ledger cleared=256 scope="),
                "{line}"
            );
        }
        let mut line = String::new();
        format_cleared(
            &Cleared {
                request: ClearNamesRequest {
                    scope: ClearScope::File,
                    app: 0x5305,
                    object: 0x8000_0000_0000_000b,
                },
                names: 1,
            },
            &mut |text: &str| line.push_str(text),
        );
        assert_eq!(line, "[ADT ] ledger cleared=1 scope=file app=0x5305");
    }

    fn clear_record(rights: Rights) -> AuditEvent {
        use clean_slate_capability::{HolderId, ResourceRef};
        AuditEvent::new(
            AuditKind::Authorize,
            HolderId(6),
            ResourceRef::ledger_port(),
            rights,
        )
    }

    fn printed(event: &AuditEvent) -> (bool, Vec<std::string::String>) {
        use std::string::ToString;
        let mut lines = Vec::new();
        let bytes = crate::ledger::tests::bytes_of(event);
        let found = format_clear_recorded(&bytes, &mut |line: &str| lines.push(line.to_string()));
        (found, lines)
    }

    /// #642: the kernel's allowed clear record gets a line of its own; a refused one (the
    /// drain prints it) or any other ledger record none here; and the line fits one message
    /// uncut at the largest numbers a record line allows.
    #[test]
    fn an_allowed_clear_record_is_printed_and_fits_one_message() {
        use crate::audit_reader::{AUDIT_LINE_MAX_BYTES, RECORD_LINE_MAX_NUMBER};
        use clean_slate_capability::{CapabilityError, HolderId};
        let mut allowed = clear_record(Rights::LEDGER_CLEAR);
        allowed.sequence = 412;
        assert_eq!(
            printed(&allowed),
            (true, vec!["[ADT ] #412 6 allowed ledger clear".into()])
        );
        for other in [
            clear_record(Rights::LEDGER_CLEAR).with_result(Err(CapabilityError::MissingRight)),
            clear_record(Rights::LEDGER_READ),
            clear_record(Rights::empty()),
        ] {
            assert_eq!(printed(&other), (false, Vec::new()), "{other:?}");
        }
        let mut largest = clear_record(Rights::LEDGER_CLEAR);
        largest.sequence = RECORD_LINE_MAX_NUMBER;
        largest.actor = HolderId(RECORD_LINE_MAX_NUMBER);
        largest.count = u32::MAX;
        let (found, lines) = printed(&largest);
        assert!(found);
        let [line] = lines.as_slice() else {
            panic!("{lines:?}")
        };
        assert!(line.len() < AUDIT_LINE_MAX_BYTES, "{line}");
        assert!(!line.ends_with('~'), "{line}");
        assert!(
            line.ends_with(" allowed ledger clear n=4294967295"),
            "{line}"
        );
    }
}
