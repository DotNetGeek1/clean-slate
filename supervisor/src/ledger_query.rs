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
    LedgerQuery, LedgerRequest, LedgerRow, LedgerStatus, PageEnd, ProgramRow, Seen,
    LEDGER_FILE_NAME_BYTES, LEDGER_FLAG_APPS, LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE,
    LEDGER_FLAG_NAME_UNREAD, LEDGER_PAGE_ROWS,
};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::port::PORT_FRAME_BYTES;

use crate::ledger::{is_installed, name_tag, table_name, AppSummary, LedgerIndex, PasteEntry};

type Frame = [u8; PORT_FRAME_BYTES];

/// A file's name as the home folder holds it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileName {
    /// Its current name (cut to [`LEDGER_FILE_NAME_BYTES`]), and whether it is in the
    /// `Documents/` folder.
    Named {
        name: [u8; LEDGER_FILE_NAME_BYTES],
        len: u8,
        documents: bool,
    },
    /// Home has no such file now.
    Gone { documents: bool },
    /// Not a file of home, or home could not be listed.
    Unread,
    /// #561: a file of the apps folder, by its current name (empty for the folder itself).
    Apps {
        name: [u8; LEDGER_FILE_NAME_BYTES],
        len: u8,
    },
    /// #561: the apps folder has no such file now.
    AppsGone,
}

impl FileName {
    fn named(name: &[u8], documents: bool) -> Self {
        let mut bytes = [0u8; LEDGER_FILE_NAME_BYTES];
        let len = name.len().min(LEDGER_FILE_NAME_BYTES);
        bytes[..len].copy_from_slice(&name[..len]);
        Self::Named {
            name: bytes,
            len: len as u8,
            documents,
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

    /// #573: the names of `objects` (each with the directory its access went through), handed
    /// to `found` with each one's index in `objects`. By default one [`Self::name_in`] each.
    fn names_of(&mut self, objects: &[(u64, u64)], found: &mut dyn FnMut(usize, FileName)) {
        for (index, &(object, directory)) in objects.iter().enumerate() {
            found(index, self.name_in(object, directory));
        }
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
            if !listed && folder == HOME_DIRECTORY_ID {
                return FileName::Unread;
            }
        }
        found.unwrap_or(FileName::Gone { documents: false })
    }

    /// #573: one walk of home for every object of home among `objects`; the apps folder's are
    /// looked up there, one by one.
    fn names_of(&mut self, objects: &[(u64, u64)], found: &mut dyn FnMut(usize, FileName)) {
        let mut done = [false; crate::ledger::LEDGER_FILES_PER_APP];
        let mut home = 0;
        for (index, &(object, directory)) in objects.iter().enumerate() {
            if index >= done.len() {
                break;
            }
            if directory == APPS_DIRECTORY_ID
                || object == DOCUMENTS_DIRECTORY_ID
                || !is_tree_id(object)
            {
                found(index, self.name_in(object, directory));
                done[index] = true;
            } else {
                home += 1;
            }
        }
        if home == 0 {
            return;
        }
        let mut pending = [(0u64, false); FOLDERS_PENDING];
        pending[0] = (HOME_DIRECTORY_ID, false);
        let mut count = 1;
        let mut left = home;
        let mut unread = false;
        while count > 0 && left > 0 {
            count -= 1;
            let (folder, documents) = pending[count];
            let listed = (self.list)(folder, &mut |child: &FolderRecord| {
                for (index, &(object, _)) in objects.iter().enumerate() {
                    if index < done.len() && !done[index] && child.id == object {
                        found(index, FileName::named(child.name(), documents));
                        done[index] = true;
                        left -= 1;
                    }
                }
                if child.is_folder() && count < FOLDERS_PENDING {
                    let into_documents =
                        folder == HOME_DIRECTORY_ID && child.name() == DOCUMENTS_FOLDER_NAME;
                    pending[count] = (child.id, documents || into_documents);
                    count += 1;
                }
                left > 0
            });
            if !listed && folder == HOME_DIRECTORY_ID {
                unread = true;
                break;
            }
        }
        for (index, _) in objects.iter().enumerate() {
            if index < done.len() && !done[index] {
                found(
                    index,
                    if unread {
                        FileName::Unread
                    } else {
                        FileName::Gone { documents: false }
                    },
                );
            }
        }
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
            };
        }
        let mut found = None;
        let listed = (self.list)(APPS_DIRECTORY_ID, &mut |child: &FolderRecord| {
            if child.id != object {
                return true;
            }
            let mut name = [0u8; LEDGER_FILE_NAME_BYTES];
            let len = child.name().len().min(LEDGER_FILE_NAME_BYTES);
            name[..len].copy_from_slice(&child.name()[..len]);
            found = Some(FileName::Apps {
                name,
                len: len as u8,
            });
            false
        });
        match found {
            Some(name) => name,
            None if listed => FileName::AppsGone,
            None => FileName::Unread,
        }
    }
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
                    } => {
                        row.name = name;
                        row.name_len = len;
                        if documents {
                            row.name_flags |= LEDGER_FLAG_DOCUMENTS;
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
                    FileName::Apps { name, len } => {
                        row.name = name;
                        row.name_len = len;
                        row.name_flags |= LEDGER_FLAG_APPS;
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
        LedgerQuery::Apps => unreachable!("answered above"),
    }
}

/// #573: a gone file's row takes the name the index last found the file under, and that
/// name's folder: `Documents/` only when it was found in Documents, `apps/` only in the apps
/// folder. A name found in home outside Documents gets no folder, so a gone home file never
/// reads as one of Documents'.
fn with_known(row: &mut clean_slate_native_abi::ledger::FileRow, entry: &crate::ledger::FileEntry) {
    use crate::ledger::KnownFolder;
    if entry.known.is_none() {
        return;
    }
    (row.name, row.name_len) = entry.known.row_name();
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
                len: 11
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
    /// #573: the index learns a file's name while it is there, through the same folder walk
    /// the query uses, and shows a file that is gone by the name and folder it last had: a
    /// Documents file replaced by a save reads as Documents', a home file deleted since keeps
    /// its home name (no `Documents/`), and one gone before its name was learned is shown by
    /// its id. The batch walk names files as one lookup each does.
    #[test]
    fn a_gone_file_keeps_the_name_and_folder_it_last_had() {
        use clean_slate_native_abi::directory::FOLDER_ID_BASE;
        use clean_slate_native_abi::ledger::{LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE};
        use clean_slate_native_abi::object::FolderEntryKind;
        const DOCUMENTS_APP: u64 = 0x5305;
        const DOCS: u64 = FOLDER_ID_BASE + 2;
        const UNTITLED: u64 = FOLDER_ID_BASE + 11;
        const OUTSIDE: u64 = FOLDER_ID_BASE + 20;
        const NEVER_NAMED: u64 = FOLDER_ID_BASE + 30;
        const SAVED: u64 = FOLDER_ID_BASE + 12;
        let record = |id, kind, name: &[u8]| FolderRecord::new(id, 1, 4, kind, name);
        let home = core::cell::RefCell::new(vec![
            record(OUTSIDE, FolderEntryKind::File, b"a-outside.txt"),
            record(DOCS, FolderEntryKind::Folder, b"Documents"),
        ]);
        let documents =
            core::cell::RefCell::new(vec![record(UNTITLED, FolderEntryKind::File, b"Untitled")]);
        let list = |id: u64, visit: &mut dyn FnMut(&FolderRecord) -> bool| {
            let children = match id {
                HOME_DIRECTORY_ID => home.borrow().clone(),
                DOCS => documents.borrow().clone(),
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
        index.apply(
            &file(DOCUMENTS_APP, UNTITLED, FileAccess::Create, 1, 10),
            0,
            1,
        );
        index.apply(&file(DOCUMENTS_APP, OUTSIDE, FileAccess::Read, 1, 11), 0, 1);
        assert!(index.wants_names());
        index.learn_names(&mut FolderNames::new(list));
        assert!(!index.wants_names(), "looked up once per activity");
        // The save: a new file renamed over Untitled, the old object deleted; the home file
        // is deleted too; and a file made and deleted before any lookup.
        documents.borrow_mut()[0] = record(SAVED, FolderEntryKind::File, b"Untitled");
        home.borrow_mut().remove(0);
        index.apply(
            &file(DOCUMENTS_APP, UNTITLED, FileAccess::Delete, 1, 12),
            0,
            1,
        );
        index.apply(&file(DOCUMENTS_APP, SAVED, FileAccess::Write, 1, 12), 0, 1);
        index.apply(
            &file(DOCUMENTS_APP, NEVER_NAMED, FileAccess::Create, 1, 12),
            0,
            1,
        );
        index.learn_names(&mut FolderNames::new(list));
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
            (String::from("a-outside.txt (gone)"), LEDGER_FLAG_GONE),
            "a home file never reads as Documents'"
        );
        assert_eq!(text(SAVED).0, "Documents/Untitled");
        assert_eq!(
            text(NEVER_NAMED),
            (format!("{NEVER_NAMED:#x} (gone)"), LEDGER_FLAG_GONE)
        );
        // The batch walk agrees with one lookup at a time.
        let objects = [(SAVED, 0), (NEVER_NAMED, 0), (DOCUMENTS_DIRECTORY_ID, 0)];
        let mut batch = Vec::new();
        FolderNames::new(list).names_of(&objects, &mut |index, name| batch.push((index, name)));
        batch.sort_by_key(|(index, _)| *index);
        let mut one = FolderNames::new(list);
        for (index, name) in batch {
            assert_eq!(name, one.name_of(objects[index].0), "{index}");
        }
    }
}
