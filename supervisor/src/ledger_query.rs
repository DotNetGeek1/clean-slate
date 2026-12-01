//! #410: the answers to the ledger port's requests (`clean_slate_native_abi::ledger`).
//!
//! [`answer`] turns one request frame into the page of row frames and the page end that the
//! audit service posts back. File names are looked up at query time ([`TableNames`]): the
//! storage service records object ids only, since an app writes its directory's name table
//! itself, so a name it gives is not evidence. A file whose slot has no name now is shown by
//! its id with the gone flag; one renamed since shows its current name.

use clean_slate_native_abi::directory::{
    is_entry_of, DirectoryTable, DIRECTORY_NAME_MAX, DOCUMENTS_DIRECTORY_ID, DOCUMENTS_FOLDER_NAME,
    HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::ledger::{
    LedgerQuery, LedgerRequest, LedgerRow, LedgerStatus, PageEnd, ProgramRow, Seen,
    LEDGER_FILE_NAME_BYTES, LEDGER_FLAG_DOCUMENTS, LEDGER_FLAG_GONE, LEDGER_FLAG_NAME_UNREAD,
    LEDGER_PAGE_ROWS,
};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;

use crate::ledger::{AppSummary, LedgerIndex, PasteEntry};

type Frame = [u8; PORT_FRAME_BYTES];

const _: () = assert!(DIRECTORY_NAME_MAX <= LEDGER_FILE_NAME_BYTES);

/// A file's name as the directories hold it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileName {
    /// Its slot's current name, and whether it is in the `Documents/` folder.
    Named {
        name: [u8; LEDGER_FILE_NAME_BYTES],
        len: u8,
        documents: bool,
    },
    /// Its slot has no name now.
    Gone { documents: bool },
    /// Not a file of a directory the service can read, or the table could not be read.
    Unread,
}

/// Looks file names up.
pub trait FileNames {
    fn name_of(&mut self, object: u64) -> FileName;
}

/// [`FileNames`] from the home and `Documents/` name tables, each read once per answer through
/// `read` (the table's object id; `None` when it cannot be read).
pub struct TableNames<R: FnMut(u64) -> Option<DirectoryTable>> {
    read: R,
    home: Option<Option<DirectoryTable>>,
    documents: Option<Option<DirectoryTable>>,
}

impl<R: FnMut(u64) -> Option<DirectoryTable>> TableNames<R> {
    pub fn new(read: R) -> Self {
        Self {
            read,
            home: None,
            documents: None,
        }
    }
}

impl<R: FnMut(u64) -> Option<DirectoryTable>> FileNames for TableNames<R> {
    fn name_of(&mut self, object: u64) -> FileName {
        let (table, base, documents) = if object == DOCUMENTS_DIRECTORY_ID {
            let mut name = [0u8; LEDGER_FILE_NAME_BYTES];
            name[..DOCUMENTS_FOLDER_NAME.len()].copy_from_slice(DOCUMENTS_FOLDER_NAME);
            return FileName::Named {
                name,
                len: DOCUMENTS_FOLDER_NAME.len() as u8,
                documents: false,
            };
        } else if is_entry_of(HOME_DIRECTORY_ID, object) {
            let read = &mut self.read;
            let table = self.home.get_or_insert_with(|| read(HOME_DIRECTORY_ID));
            (table, HOME_DIRECTORY_ID, false)
        } else if is_entry_of(DOCUMENTS_DIRECTORY_ID, object) {
            let read = &mut self.read;
            let table = self
                .documents
                .get_or_insert_with(|| read(DOCUMENTS_DIRECTORY_ID));
            (table, DOCUMENTS_DIRECTORY_ID, true)
        } else {
            return FileName::Unread;
        };
        let Some(table) = table else {
            return FileName::Unread;
        };
        let slot = (object - base - 1) as usize;
        match table.entry(slot) {
            Some(entry) => {
                let mut name = [0u8; LEDGER_FILE_NAME_BYTES];
                let len = entry.name().len().min(LEDGER_FILE_NAME_BYTES);
                name[..len].copy_from_slice(&entry.name()[..len]);
                FileName::Named {
                    name,
                    len: len as u8,
                    documents,
                }
            }
            None => FileName::Gone { documents },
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
        // #478: a spawned program's row comes after its name.
        let named = |app: &AppSummary| {
            (!app.program_name().is_empty())
                .then(|| LedgerRow::Program(ProgramRow::new(app.app, app.program_name())))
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
                match names.name_of(entry.object) {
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
                    FileName::Gone { documents } => {
                        row.name_flags |= LEDGER_FLAG_GONE;
                        if documents {
                            row.name_flags |= LEDGER_FLAG_DOCUMENTS;
                        }
                    }
                    FileName::Unread => row.name_flags |= LEDGER_FLAG_NAME_UNREAD,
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
            // #478: a paste from a spawned program comes after the program's name: the one its
            // own summary keeps, else the program table's.
            let named = |entry: &PasteEntry| {
                let program = match index.app(entry.source) {
                    Some(source) => ProgramRow::new(entry.source, source.program_name()),
                    None => ProgramRow::new(
                        entry.source,
                        AppSummary::for_app(entry.source).program_name(),
                    ),
                };
                (!program.name().is_empty()).then_some(LedgerRow::Program(program))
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

    #[test]
    fn names_come_from_the_tables_now_gone_and_renamed_files_included() {
        let mut home = DirectoryTable::empty();
        home.create_at(0, b"notes.txt").unwrap();
        home.create_at(2, b"renamed.txt").unwrap();
        let mut documents = DirectoryTable::empty();
        documents.create_at(0, b"letter.md").unwrap();
        let reads = core::cell::RefCell::new(Vec::new());
        let mut names = TableNames::new(|table| {
            reads.borrow_mut().push(table);
            match table {
                HOME_DIRECTORY_ID => Some(home),
                DOCUMENTS_DIRECTORY_ID => Some(documents),
                _ => None,
            }
        });
        let named = |name: &[u8], documents| {
            let mut bytes = [0u8; LEDGER_FILE_NAME_BYTES];
            bytes[..name.len()].copy_from_slice(name);
            FileName::Named {
                name: bytes,
                len: name.len() as u8,
                documents,
            }
        };
        assert_eq!(names.name_of(HOME_FILE), named(b"notes.txt", false));
        assert_eq!(
            names.name_of(HOME_FILE + 1),
            FileName::Gone { documents: false }
        );
        assert_eq!(names.name_of(HOME_FILE + 2), named(b"renamed.txt", false));
        assert_eq!(names.name_of(0x4D0101), named(b"letter.md", true));
        assert_eq!(names.name_of(0x4D0102), FileName::Gone { documents: true });
        assert_eq!(
            names.name_of(DOCUMENTS_DIRECTORY_ID),
            named(b"Documents", false)
        );
        assert_eq!(names.name_of(0x4E0001), FileName::Unread);
        assert_eq!(
            *reads.borrow(),
            [HOME_DIRECTORY_ID, DOCUMENTS_DIRECTORY_ID],
            "each table read once"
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
}
