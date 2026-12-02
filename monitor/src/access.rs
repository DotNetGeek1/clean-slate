//! The Access view (#411): what the privacy ledger (#410) says one row's app touched, its
//! files, network destinations and refusals, newest first, and the clipboard pastes it
//! received (#507), shown only when there are any.
//!
//! The model is filled from the ledger port's answers ([`Access::begin`], [`Access::push`],
//! [`Access::finish`]) and read by the renderer as a list of [`Line`]s: a heading per section,
//! then its rows. Nothing here does I/O.
//!
//! Programs the row's processes spawned are apps of their own in the ledger (#478). The view
//! lists them after the row's own sections, under a "Spawned programs" heading, one line each
//! (`nsh > hostile`, with its refusals), from the ledger's apps listing
//! ([`Access::push_listed`]); a row whose processes spawned nothing shows no such heading.

use clean_slate_native_abi::ledger::{
    AppRow, DestinationRow, FileRow, LedgerRow, PageEnd, PasteRow, ProgramRow, RefusalRow,
};
use clean_slate_native_abi::resources::ProcessName;
use clean_slate_native_abi::spawn::{app_program, app_row};
use clean_slate_runtime::ledger::newest_first;

/// Rows of each list the view keeps: as many as the ledger holds for one app (#410).
pub const MAX_FILES: usize = 16;
pub const MAX_DESTINATIONS: usize = 16;
pub const MAX_REFUSALS: usize = 8;
/// Spawned programs the view lists under its row (#478).
pub const MAX_PROGRAMS: usize = 4;
pub const MAX_PASTES: usize = 8;

/// Where the view's answer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessState {
    /// Asked for, nothing answered yet.
    Loading,
    /// The lists are the ledger's latest answer.
    Shown,
    /// The ledger has nothing for the app.
    NothingRecorded,
    /// The process is no manifest row's (a spawned program), so the ledger has no app for it.
    NoApp,
    /// The monitor's row may not read the ledger.
    NotPermitted,
    /// The audit service did not answer, or its ledger is not loaded.
    Unavailable,
}

/// A section of the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Files,
    Network,
    Refused,
    /// The clipboard pastes the app received (#507).
    Pastes,
}

impl Section {
    pub const ALL: [Self; 4] = [Self::Files, Self::Network, Self::Refused, Self::Pastes];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Files => "Files",
            Self::Network => "Network",
            Self::Refused => "Refused",
            Self::Pastes => "Pastes",
        }
    }
}

/// One line of the view, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line<'a> {
    Title(Section),
    File(&'a FileRow),
    Destination(&'a DestinationRow),
    Refusal(&'a RefusalRow),
    Paste(&'a PasteRow),
    /// A section with no rows.
    Empty,
    /// The heading over the spawned programs (#478).
    ProgramsTitle,
    /// A program the row's processes spawned: the row's name (the view's process name), the
    /// program's ledger app row, and its name.
    Program(&'a str, &'a AppRow, &'a ProgramRow),
}

/// The process whose app the view shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subject {
    pub pid: u64,
    pub name: ProcessName,
    /// The manifest row id the ledger keys by; 0 for none.
    pub app: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Access {
    subject: Subject,
    state: AccessState,
    files: [FileRow; MAX_FILES],
    file_count: usize,
    destinations: [DestinationRow; MAX_DESTINATIONS],
    destination_count: usize,
    refusals: [RefusalRow; MAX_REFUSALS],
    refusal_count: usize,
    programs: [(AppRow, ProgramRow); MAX_PROGRAMS],
    program_count: usize,
    /// The name the apps listing gave just before the next app row.
    pending_program: Option<ProgramRow>,
    pastes: [PasteRow; MAX_PASTES],
    paste_count: usize,
    /// What each list's last page said: rows matching and rows rolled off.
    ends: [PageEnd; 4],
    /// The wall clock at the last answer, for ages.
    now_unix_ns: Option<u64>,
}

const EMPTY_FILE: FileRow = FileRow {
    object: 0,
    modes: 0,
    count: 0,
    first: SEEN_NONE,
    last: SEEN_NONE,
    name_flags: 0,
    name: [0; clean_slate_native_abi::ledger::LEDGER_FILE_NAME_BYTES],
    name_len: 0,
};
const SEEN_NONE: clean_slate_native_abi::ledger::Seen = clean_slate_native_abi::ledger::Seen {
    boot: 0,
    ns: 0,
    wall: false,
};
const EMPTY_DESTINATION: DestinationRow = DestinationRow {
    destination: 0,
    connections: 0,
    opens: 0,
    bytes_in: 0,
    bytes_out: 0,
    first: SEEN_NONE,
    last: SEEN_NONE,
    name: [0; clean_slate_native_abi::ledger::LEDGER_LOOKUP_NAME_BYTES],
    name_len: 0,
    name_cut: false,
};
const EMPTY_REFUSAL: RefusalRow = RefusalRow {
    class: 0,
    outcome_tag: 0,
    error_code: 0,
    target: 0,
    rights: 0,
    mode: 0,
    count: 0,
    first: SEEN_NONE,
    last: SEEN_NONE,
    capability: false,
};
const EMPTY_APP: AppRow = AppRow {
    app: 0,
    first: SEEN_NONE,
    last: SEEN_NONE,
    files: 0,
    destinations: 0,
    refusals: 0,
    files_rolled: 0,
    destinations_rolled: 0,
    refusals_rolled: 0,
    closed: false,
};
const EMPTY_PROGRAM: (AppRow, ProgramRow) = (
    EMPTY_APP,
    ProgramRow {
        app: 0,
        name: [0; clean_slate_native_abi::spawn::PROGRAM_NAME_MAX],
        name_len: 0,
        closed: false,
    },
);
const EMPTY_PASTE: PasteRow = PasteRow {
    source: 0,
    count: 0,
    bytes: 0,
    first: SEEN_NONE,
    last: SEEN_NONE,
    closed: false,
};
const EMPTY_END: PageEnd = PageEnd {
    status: clean_slate_native_abi::ledger::LedgerStatus::Ok,
    next: 0,
    matching: 0,
    rolled: 0,
};

impl Access {
    pub const fn new(subject: Subject) -> Self {
        Self {
            subject,
            state: if subject.app == 0 {
                AccessState::NoApp
            } else {
                AccessState::Loading
            },
            files: [EMPTY_FILE; MAX_FILES],
            file_count: 0,
            destinations: [EMPTY_DESTINATION; MAX_DESTINATIONS],
            destination_count: 0,
            refusals: [EMPTY_REFUSAL; MAX_REFUSALS],
            refusal_count: 0,
            programs: [EMPTY_PROGRAM; MAX_PROGRAMS],
            program_count: 0,
            pending_program: None,
            pastes: [EMPTY_PASTE; MAX_PASTES],
            paste_count: 0,
            ends: [EMPTY_END; 4],
            now_unix_ns: None,
        }
    }

    /// The spawned programs listed under the row (#478).
    pub fn programs(&self) -> &[(AppRow, ProgramRow)] {
        &self.programs[..self.program_count]
    }

    /// One row of the ledger's apps listing: keeps the programs spawned under the view's row,
    /// each with the name the listing gave right before it; past the view's room they are
    /// dropped. A closed summary (#525) is kept as its own line, labelled closed.
    pub fn push_listed(&mut self, row: LedgerRow) {
        match row {
            LedgerRow::Program(program) => self.pending_program = Some(program),
            LedgerRow::App(app) => {
                let mut name = self
                    .pending_program
                    .take()
                    .filter(|program| program.app == app.app && program.closed == app.closed)
                    .unwrap_or_else(|| ProgramRow::new(app.app, b""));
                name.closed = app.closed;
                let under_row = app_program(app.app) != 0 && app_row(app.app) == self.subject.app;
                if under_row && self.program_count < MAX_PROGRAMS {
                    self.programs[self.program_count] = (app, name);
                    self.program_count += 1;
                }
            }
            _ => self.pending_program = None,
        }
    }

    pub const fn subject(&self) -> Subject {
        self.subject
    }

    pub const fn state(&self) -> AccessState {
        self.state
    }

    pub const fn now_unix_ns(&self) -> Option<u64> {
        self.now_unix_ns
    }

    pub fn files(&self) -> &[FileRow] {
        &self.files[..self.file_count]
    }

    pub fn destinations(&self) -> &[DestinationRow] {
        &self.destinations[..self.destination_count]
    }

    pub fn refusals(&self) -> &[RefusalRow] {
        &self.refusals[..self.refusal_count]
    }

    /// The pastes the app received, by the app they came from (#507).
    pub fn pastes(&self) -> &[PasteRow] {
        &self.pastes[..self.paste_count]
    }

    /// Rows the ledger holds for `section` (more than the view keeps only if it grew between
    /// pages), and rows it rolled off.
    pub fn totals(&self, section: Section) -> (u32, u64) {
        let end = self.ends[section as usize];
        (end.matching, end.rolled)
    }

    /// Starts reading a new answer: the lists empty, the clock `now_unix_ns`.
    pub fn begin(&mut self, now_unix_ns: Option<u64>) {
        self.file_count = 0;
        self.destination_count = 0;
        self.refusal_count = 0;
        self.program_count = 0;
        self.pending_program = None;
        self.paste_count = 0;
        self.ends = [EMPTY_END; 4];
        self.now_unix_ns = now_unix_ns;
    }

    /// One row of the answer; rows past a list's room are dropped.
    pub fn push(&mut self, row: LedgerRow) {
        match row {
            LedgerRow::File(row) if self.file_count < MAX_FILES => {
                self.files[self.file_count] = row;
                self.file_count += 1;
            }
            LedgerRow::Destination(row) if self.destination_count < MAX_DESTINATIONS => {
                self.destinations[self.destination_count] = row;
                self.destination_count += 1;
            }
            LedgerRow::Refusal(row) if self.refusal_count < MAX_REFUSALS => {
                self.refusals[self.refusal_count] = row;
                self.refusal_count += 1;
            }
            LedgerRow::Paste(row) if self.paste_count < MAX_PASTES => {
                self.pastes[self.paste_count] = row;
                self.paste_count += 1;
            }
            _ => {}
        }
    }

    /// The last page's end of `section`'s answer.
    pub fn end(&mut self, section: Section, end: PageEnd) {
        self.ends[section as usize] = end;
    }

    /// The answer is whole: each list newest first.
    pub fn finish(&mut self) {
        newest_first(&mut self.files[..self.file_count], |row| row.last);
        newest_first(&mut self.destinations[..self.destination_count], |row| {
            row.last
        });
        newest_first(&mut self.refusals[..self.refusal_count], |row| row.last);
        newest_first(&mut self.programs[..self.program_count], |(row, _)| {
            row.last
        });
        newest_first(&mut self.pastes[..self.paste_count], |row| row.last);
        self.state = AccessState::Shown;
    }

    /// The answer failed: `state` says why. What was shown before is cleared.
    pub fn fail(&mut self, state: AccessState) {
        self.begin(self.now_unix_ns);
        self.state = state;
    }

    /// The view's lines: each section's title, then its rows or [`Line::Empty`], the pastes
    /// section left out while the app received none; then, when the row's processes spawned
    /// programs, their heading and one line each.
    pub fn lines(&self) -> impl Iterator<Item = Line<'_>> {
        let sections = Section::ALL
            .into_iter()
            .filter(move |&section| section != Section::Pastes || self.paste_count > 0)
            .flat_map(move |section| {
                let count = match section {
                    Section::Files => self.file_count,
                    Section::Network => self.destination_count,
                    Section::Refused => self.refusal_count,
                    Section::Pastes => self.paste_count,
                };
                core::iter::once(Line::Title(section))
                    .chain((count == 0).then_some(Line::Empty))
                    .chain((0..count).map(move |index| match section {
                        Section::Files => Line::File(&self.files[index]),
                        Section::Network => Line::Destination(&self.destinations[index]),
                        Section::Refused => Line::Refusal(&self.refusals[index]),
                        Section::Pastes => Line::Paste(&self.pastes[index]),
                    }))
            });
        let programs = self.programs();
        let row_name = self.subject.name.as_str();
        sections
            .chain((!programs.is_empty()).then_some(Line::ProgramsTitle))
            .chain(
                programs
                    .iter()
                    .map(move |(row, name)| Line::Program(row_name, row, name)),
            )
    }

    /// Counts the console line reports: files, destinations, refusals.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.file_count, self.destination_count, self.refusal_count)
    }
}
