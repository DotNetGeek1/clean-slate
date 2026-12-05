//! The `ledger` command (#411): what the privacy ledger (#410) says each app touched.
//!
//! - `ledger` lists the apps with activity: their files, network destinations and refusals,
//!   and when each was last seen; and (#623) how many repeat file accesses the storage
//!   service lost uncounted when its access ledger was full, which no app is named for.
//! - `ledger APP` shows one app's files, destinations and refusals, newest first, and the
//!   clipboard pastes it received when there are any (#507).
//! - `ledger APP files|net|refused|pastes` shows one of those.
//! - `ledger --forget APP NAME`, `ledger --forget APP` and `ledger --forget --all` (#624) clear
//!   the names the ledger keeps for gone files (an app's own files in Documents or the apps
//!   folder, #573): those of APP shown as `NAME (gone)`, all of APP's, or every app's. The
//!   entries stay, shown by their id. Only a shell may: the clear needs `LEDGER_CLEAR`
//!   (`Grant::LedgerClearer`, the native shell rows), and the kernel records every clear asked
//!   for, allowed or refused, on the audit chain without the name.
//!
//! `APP` is a name or an app id: a manifest row id (`0x5400`), or a row id and program number
//! (`0x5400:2`) for a program a row's process spawned (#478), which the ledger keeps as an app
//! of its own and the listing shows right under its row as `nsh > hostile`. A name is what `ps`
//! shows for a running process, what `apps` lists, or a spawned program's name; the two shell
//! rows run the same image, so `nsh` names the row this shell runs as when both run.
//!
//! The ledger port needs `Grant::LedgerReader`; without it the command is refused cleanly.
//! Output is plain lines, so `>` redirect works.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use clean_slate_native_abi::ledger::PasteRow;
use clean_slate_native_abi::ledger::{
    AppRow, ClearNamesRequest, ClearScope, DestinationRow, FileRow, LedgerQuery, LedgerRow,
    PageEnd, ProgramRow, RefusalRow, Seen, LEDGER_FLAG_GONE,
};
use clean_slate_native_abi::spawn::{app_program, app_row};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_ECONNREFUSED, STATUS_EINVAL, STATUS_EIO, STATUS_ENOENT, STATUS_ENOSPC,
};
use clean_slate_runtime::clock::WallTime;
use clean_slate_runtime::ledger::{
    is_net_refusal, lookup_answer, newest_first, write_app_id, write_destination_row,
    write_file_name, write_modes, write_program_label, write_refusal_target, Ledger,
};
use clean_slate_runtime::port::{self, Deadline};
use clean_slate_runtime::{resources, Error, Syscalls};

use crate::programs::IDLE_BIT;
use crate::shell::{Command, Context, Status, STATUS_USAGE};
use crate::system::{describe, format_civil, format_duration, format_ip, list_apps};

/// How long the audit service may take to answer one query.
pub const LEDGER_TIMEOUT_NS: u64 = 5_000_000_000;

pub static LEDGER: &[Command] = &[Command {
    name: "ledger",
    usage: "[APP [files|net|refused|pastes]] | --forget APP [NAME] | --forget --all",
    summary: "show what apps touched: files, network, refusals, pastes",
    run: ledger,
}];

/// Which of an app's lists to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Files,
    Net,
    Refused,
    /// The clipboard pastes the app received (#507).
    Pastes,
}

impl Section {
    pub const ALL: [Self; 4] = [Self::Files, Self::Net, Self::Refused, Self::Pastes];

    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "files" => Some(Self::Files),
            "net" => Some(Self::Net),
            "refused" => Some(Self::Refused),
            "pastes" => Some(Self::Pastes),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Net => "net",
            Self::Refused => "refused",
            Self::Pastes => "pastes",
        }
    }

    const fn query(self) -> LedgerQuery {
        match self {
            Self::Files => LedgerQuery::Files,
            Self::Net => LedgerQuery::Destinations,
            Self::Refused => LedgerQuery::Refusals,
            Self::Pastes => LedgerQuery::Pastes,
        }
    }
}

/// The names this shell can give apps: running processes' (from the resource snapshot) first,
/// then the launcher's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    entries: Vec<(u64, String)>,
    /// Spawned programs' names, from the ledger's own listing (#478).
    programs: Vec<ProgramRow>,
    /// Closed summaries' rows (#525) and the names they were listed with.
    closed: Vec<(AppRow, ProgramRow)>,
    /// Closed paste rows (#525) and the names they were answered with.
    closed_pastes: Vec<(PasteRow, ProgramRow)>,
    /// The row this shell runs as, when it knows.
    pub own: Option<u64>,
}

impl Names {
    pub fn new(own: Option<u64>) -> Self {
        Self {
            entries: Vec::new(),
            programs: Vec::new(),
            closed: Vec::new(),
            closed_pastes: Vec::new(),
            own,
        }
    }

    /// Adds the name of a spawned program's app, unless it has one. A closed summary's name
    /// (#525) is not the app's: it is kept with its row by [`Self::add_closed`].
    pub fn add_program(&mut self, program: ProgramRow) {
        if app_program(program.app) != 0
            && !program.closed
            && !self.programs.iter().any(|p| p.app == program.app)
        {
            self.programs.push(program);
        }
    }

    /// Keeps a closed summary's row (#525) with the name the listing gave right before it.
    pub fn add_closed(&mut self, row: AppRow, mut program: ProgramRow) {
        program.closed = true;
        self.closed.push((row, program));
    }

    /// Keeps a closed paste row (#525) with the name the answer gave right before it.
    pub fn add_closed_paste(&mut self, row: PasteRow, mut program: ProgramRow) {
        program.closed = true;
        self.closed_pastes.push((row, program));
    }

    /// `nsh > a (closed) (0x5400:2)`: a closed paste row's source under the name it had.
    pub fn closed_paste_label(&self, row: &PasteRow) -> String {
        let program = self
            .closed_pastes
            .iter()
            .find(|(closed, _)| closed == row)
            .map(|(_, program)| *program)
            .unwrap_or(ProgramRow {
                closed: true,
                ..ProgramRow::new(row.source, b"")
            });
        format!(
            "{} ({})",
            self.program_label(row.source, &program),
            app_id(row.source)
        )
    }

    /// What the listing calls `row`: [`Self::display_name`] of its app, or for a closed
    /// summary (#525) its own name, `nsh > a (closed)`.
    pub fn row_name(&self, row: &AppRow) -> Option<String> {
        if !row.closed {
            return self.display_name(row.app);
        }
        let program = self
            .closed
            .iter()
            .find(|(closed, _)| closed == row)
            .map(|(_, program)| *program)
            .unwrap_or(ProgramRow {
                closed: true,
                ..ProgramRow::new(row.app, b"")
            });
        Some(self.program_label(row.app, &program))
    }

    /// What the listing calls `app`: its row's name, or for a spawned program its row's name
    /// (or id) and the program's, `nsh > hostile`.
    pub fn display_name(&self, app: u64) -> Option<String> {
        if app_program(app) == 0 {
            return self.name_of(app).map(String::from);
        }
        let program = self
            .programs
            .iter()
            .find(|program| program.app == app)
            .copied()
            .unwrap_or_else(|| ProgramRow::new(app, b""));
        Some(self.program_label(app, &program))
    }

    /// `nsh > hostile`: `app`'s row by name (or id), and `program`'s name.
    fn program_label(&self, app: u64, program: &ProgramRow) -> String {
        let row = app_row(app);
        let row_name = match self.name_of(row) {
            Some(name) => String::from(name),
            None => format!("{row:#x}"),
        };
        let mut text = String::new();
        let _ = write_program_label(&row_name, program, &mut text);
        text
    }

    /// Adds `name` for `app` unless it has one; app 0 (no manifest row) is skipped.
    pub fn add(&mut self, app: u64, name: &str) {
        if app != 0 && !name.is_empty() && self.name_of(app).is_none() {
            self.entries.push((app, String::from(name)));
        }
    }

    pub fn name_of(&self, app: u64) -> Option<&str> {
        self.entries
            .iter()
            .find(|(id, _)| *id == app)
            .map(|(_, name)| name.as_str())
    }

    /// The apps called `name`, in the order their names were added; then the spawned programs
    /// called `name`.
    pub fn named(&self, name: &str) -> Vec<u64> {
        self.entries
            .iter()
            .filter(|(_, n)| n == name)
            .map(|(id, _)| *id)
            .chain(
                self.programs
                    .iter()
                    .filter(|program| program.name() == name.as_bytes())
                    .map(|program| program.app),
            )
            .collect()
    }

    /// `nsh (0x5400)`, `nsh > hostile (0x5400:2)`, or the id alone without a name.
    pub fn label(&self, app: u64) -> String {
        let id = app_id(app);
        match self.display_name(app) {
            Some(name) => format!("{name} ({id})"),
            None => id,
        }
    }
}

/// `0x5400`, or `0x5400:2` for a spawned program.
pub fn app_id(app: u64) -> String {
    let mut text = String::new();
    let _ = write_app_id(app, &mut text);
    text
}

/// `0x5400`, `21504` or `0x5400:2` as an app id.
pub fn parse_app_id(word: &str) -> Option<u64> {
    clean_slate_runtime::ledger::parse_app_id(word)
}

/// The app `word` names: an id, or a name only one app has (this shell's own row wins when
/// several do). `Err` says why not.
pub fn pick_app(word: &str, names: &Names) -> Result<u64, String> {
    if let Some(app) = parse_app_id(word) {
        return Ok(app);
    }
    let apps = names.named(word);
    match apps.as_slice() {
        [] => Err(format!(
            "no app {word} (give a name ps or apps shows, or an id)"
        )),
        [app] => Ok(*app),
        several => match names.own.filter(|own| several.contains(own)) {
            Some(own) => Ok(own),
            None => {
                let ids: Vec<String> = several.iter().map(|&app| app_id(app)).collect();
                Err(format!("{word} names {}; give the id", ids.join(" ")))
            }
        },
    }
}

/// `2026-11-30 09:41:02 UTC` for a wall-clock stamp, `boot 2 +00:00:12` for one taken before
/// that boot had a clock.
pub fn format_seen(seen: Seen) -> String {
    if seen.wall {
        format_civil(WallTime::from_unix_ns(seen.ns).civil())
    } else {
        format!("boot {} +{}", seen.boot, format_duration(seen.ns))
    }
}

/// `512B`, `12.3K`, `4.5M`, `1.2G`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [(u64, char); 3] = [(1 << 30, 'G'), (1 << 20, 'M'), (1 << 10, 'K')];
    match UNITS.iter().find(|(size, _)| bytes >= *size) {
        Some(&(size, unit)) => {
            let tenths = bytes.saturating_mul(10) / size;
            format!("{}.{}{unit}", tenths / 10, tenths % 10)
        }
        None => format!("{bytes}B"),
    }
}

/// The listing of every app with activity, newest first, each spawned program (#478) right
/// under its row (or in its own place when its row has nothing listed).
pub fn format_apps(rows: &[AppRow], names: &Names) -> String {
    let mut text = format!(
        "{:<8} {:<16} {:>5} {:>5} {:>7}  LAST SEEN\n",
        "APP", "NAME", "FILES", "NET", "REFUSED"
    );
    let mut rows = rows.to_vec();
    newest_first(&mut rows, |row| row.last);
    let listed_row = |app: u64| rows.iter().any(|row| row.app == app_row(app));
    let mut ordered: Vec<&AppRow> = Vec::with_capacity(rows.len());
    for row in &rows {
        if app_program(row.app) != 0 && listed_row(row.app) {
            continue;
        }
        ordered.push(row);
        if app_program(row.app) == 0 {
            ordered.extend(
                rows.iter()
                    .filter(|program| app_program(program.app) != 0)
                    .filter(|program| app_row(program.app) == row.app),
            );
        }
    }
    for row in ordered {
        let _ = writeln!(
            text,
            "{:<8} {:<16} {:>5} {:>5} {:>7}  {}",
            app_id(row.app),
            names.row_name(row).unwrap_or_else(|| String::from("-")),
            row.files,
            row.destinations,
            row.refusals,
            format_seen(row.last)
        );
    }
    text
}

/// A file row's name: `note.txt`, `Documents/plan.txt`, or its id when the ledger has no
/// name for it (`0x4d0003 (gone)`).
pub fn file_name(row: &FileRow) -> String {
    let mut name = String::new();
    let _ = write_file_name(row, &mut name);
    name
}

pub fn format_file(row: &FileRow) -> String {
    let mut modes = String::new();
    let _ = write_modes(row.modes, &mut modes);
    format!(
        "  {:<28} {:<24} {:>6}x  {}\n",
        file_name(row),
        modes,
        row.count,
        format_seen(row.last)
    )
}

pub fn format_destination(row: &DestinationRow) -> String {
    let mut what = String::new();
    let _ = write_destination_row(row, &mut what);
    if row.is_lookup() {
        let answer = lookup_answer(row).map_or_else(|| String::from("-"), format_ip);
        format!(
            "  {:<28} lookup {:>4}x -> {:<15}  {}\n",
            what,
            row.connections,
            answer,
            format_seen(row.last)
        )
    } else {
        let conns = if row.connections == 1 {
            "conn"
        } else {
            "conns"
        };
        format!(
            "  {:<28} {:>4} {conns:<5} in {:>6} out {:>6}  {}\n",
            what,
            row.connections,
            format_bytes(row.bytes_in),
            format_bytes(row.bytes_out),
            format_seen(row.last)
        )
    }
}

pub fn format_refusal(row: &RefusalRow) -> String {
    let mut what = String::new();
    let _ = write_refusal_target(row, &mut what);
    let kind = if row.capability {
        String::from("capability")
    } else if is_net_refusal(row) {
        String::from("net")
    } else {
        let mut mode = String::from("file ");
        let _ = write_modes(1 << row.mode.min(7), &mut mode);
        mode
    };
    format!(
        "  {:<28} {:<12} {:>6}x  {}\n",
        what,
        kind,
        row.count,
        format_seen(row.last)
    )
}

/// One paste row (#507): `  from documents (0x5305)  3 pastes  42B  <last seen>`, the app
/// that set the text named as `ps` or `apps` would.
pub fn format_paste(row: &PasteRow, names: &Names) -> String {
    let from = if row.source == 0 {
        String::from("from (no app)")
    } else if row.closed {
        // #525: made under a name the program table no longer gives the number.
        format!("from {}", names.closed_paste_label(row))
    } else {
        format!("from {}", names.label(row.source))
    };
    let pastes = if row.count == 1 { "paste" } else { "pastes" };
    format!(
        "  {:<28} {:>4} {pastes:<6} {:>7}  {}\n",
        from,
        row.count,
        format_bytes(row.bytes),
        format_seen(row.last)
    )
}

/// The `pastes` section of `ledger APP` (#507): what the app received, by the app it came
/// from, newest first.
pub fn format_pastes(rows: &[LedgerRow], end: &PageEnd, names: &Names) -> String {
    let mut text = format!("{} ({})\n", Section::Pastes.name(), end.matching);
    let mut pastes: Vec<PasteRow> = rows
        .iter()
        .filter_map(|row| match row {
            LedgerRow::Paste(row) => Some(*row),
            _ => None,
        })
        .collect();
    newest_first(&mut pastes, |row| row.last);
    if pastes.is_empty() {
        text.push_str("  (none)\n");
    }
    for row in &pastes {
        text.push_str(&format_paste(row, names));
    }
    if end.rolled > 0 {
        let _ = writeln!(text, "  (+{} older rolled off)", end.rolled);
    }
    text
}

/// One section of `ledger APP`: its heading with the row count, the rows newest first, and a
/// note for rows the ledger rolled off.
pub fn format_section(section: Section, rows: &[LedgerRow], end: &PageEnd) -> String {
    let mut text = format!("{} ({})\n", section.name(), end.matching);
    let mut files: Vec<FileRow> = Vec::new();
    let mut destinations: Vec<DestinationRow> = Vec::new();
    let mut refusals: Vec<RefusalRow> = Vec::new();
    for row in rows {
        match row {
            LedgerRow::File(row) => files.push(*row),
            LedgerRow::Destination(row) => destinations.push(*row),
            LedgerRow::Refusal(row) => refusals.push(*row),
            LedgerRow::App(_) | LedgerRow::Program(_) | LedgerRow::End(_) | LedgerRow::Paste(_) => {
            }
        }
    }
    newest_first(&mut files, |row| row.last);
    newest_first(&mut destinations, |row| row.last);
    newest_first(&mut refusals, |row| row.last);
    let lines: Vec<String> = match section {
        Section::Files => files.iter().map(format_file).collect(),
        Section::Net => destinations.iter().map(format_destination).collect(),
        Section::Refused => refusals.iter().map(format_refusal).collect(),
        Section::Pastes => Vec::new(),
    };
    if lines.is_empty() {
        text.push_str("  (none)\n");
    }
    for line in lines {
        text.push_str(&line);
    }
    if end.rolled > 0 {
        let _ = writeln!(text, "  (+{} older rolled off)", end.rolled);
    }
    text
}

/// Every row `query` lists for `app`, and the last page's end.
pub fn query<S: Syscalls>(
    sys: &mut S,
    ledger: Ledger,
    query: LedgerQuery,
    app: u64,
    deadline: Deadline,
) -> Result<(Vec<LedgerRow>, PageEnd), Error> {
    let mut rows = Vec::new();
    let end = ledger.each(sys, query, app, 0, deadline, |row| rows.push(row))?;
    Ok((rows, end))
}

fn ledger_error(error: Error) -> String {
    match error {
        Error::Failed(STATUS_EACCES) => "not permitted (this shell has no ledger grant)".into(),
        Error::Failed(STATUS_ECONNREFUSED) => "the audit service is not running".into(),
        Error::Failed(STATUS_EIO) => "the ledger is not loaded".into(),
        // #644: the port still holds this shell's last connection (the audit service is busy)
        // or every connection it allows: nothing is out of space.
        Error::Failed(STATUS_ENOSPC) => "the audit service is busy; try again".into(),
        other => describe(other),
    }
}

/// The names of the running processes' apps, and this shell's own; with `launcher`, also the
/// launcher's rows. Each source is best effort: a shell without a grant names fewer apps.
fn gather_names(cx: &mut Context<'_>, launcher: bool) -> Names {
    let own_pid = cx.state.pid;
    let mut sys = cx.sys();
    let own = resources::own_usage(&mut sys)
        .ok()
        .map(|(_, row)| u64::from(row.service_id))
        .filter(|&app| app != 0);
    let mut names = Names::new(own);
    if let Ok(snapshot) = resources::snapshot(&mut sys) {
        // This shell's row first, so a name it shares with another row is its own.
        let mut rows: Vec<_> = snapshot.rows().collect();
        rows.sort_by_key(|row| row.pid != own_pid);
        for row in rows {
            names.add(u64::from(row.service_id), row.name.as_str());
        }
    }
    if launcher {
        if let Ok(client) = clean_slate_runtime::launcher::Launcher::connect(&mut sys) {
            if let Ok(deadline) = port::now(&mut sys)
                .map(|now| Deadline::after(now, crate::system::LAUNCHER_TIMEOUT_NS))
            {
                if let Ok(entries) = list_apps(&mut sys, client, deadline) {
                    for entry in entries {
                        names.add(u64::from(entry.service), entry.name.as_str());
                    }
                }
            }
            let _ = client.connection().close(&mut sys, 0);
        }
    }
    names
}

/// Connects to the ledger port, runs `body` and closes the connection. #644: the port holds
/// this shell's previous connection until the audit service takes its close notice, which it
/// cannot while it writes its store or index; so a busy port is waited for, within the same
/// [`LEDGER_TIMEOUT_NS`] the query has (`Ledger::connect_waiting`), and one still busy then is
/// `ENOSPC`, which [`ledger_error`] says as busy.
fn with_ledger<T>(
    cx: &mut Context<'_>,
    body: impl FnOnce(&mut crate::shell::Sys<'_>, Ledger, Deadline) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut sys = crate::shell::Sys(&mut *cx.sys);
    let programs = &mut *cx.programs;
    let deadline = Deadline::after(port::now(&mut sys)?, LEDGER_TIMEOUT_NS);
    // A row without `Grant::LedgerReader` holds no capability to connect with.
    let ledger = Ledger::connect_waiting(&mut sys, deadline, 1 << IDLE_BIT, || programs.work_set())
        .map_err(|error| match error {
            Error::Failed(STATUS_EINVAL | STATUS_ENOENT) => Error::Failed(STATUS_EACCES),
            other => other,
        })?;
    let result = body(&mut sys, ledger, deadline);
    let _ = ledger.connection().close(&mut sys, 0);
    result
}

fn ledger(cx: &mut Context<'_>, args: &[String]) -> Status {
    match &args[1..] {
        [] => list(cx),
        [flag, all] if flag == FORGET && all == "--all" => forget(cx, None, None),
        [flag, app] if flag == FORGET => forget(cx, Some(app), None),
        [flag, app, name] if flag == FORGET => forget(cx, Some(app), Some(name)),
        [flag, ..] if flag == FORGET => {
            cx.error("ledger", FORGET_USAGE);
            STATUS_USAGE
        }
        [app] => show(cx, app, &Section::ALL),
        [app, section] => match Section::parse(section) {
            Some(section) => show(cx, app, &[section]),
            None => {
                cx.error(
                    "ledger",
                    &format!("not files, net, refused or pastes: {section}"),
                );
                STATUS_USAGE
            }
        },
        _ => {
            cx.error("ledger", "usage: ledger [APP [files|net|refused|pastes]]");
            STATUS_USAGE
        }
    }
}

/// #624: the flag that asks for a clear: no app name starts with `-`.
const FORGET: &str = "--forget";
const FORGET_USAGE: &str = "usage: ledger --forget APP [NAME] | ledger --forget --all";

/// Whether gone file `row` is the one the person named `name`: as the listing shows it,
/// without ` (gone)` (`Documents/Untitled`), or by its kept name alone (`Untitled`). Only a
/// row with a kept name matches; one shown by its id has none to clear.
pub fn names_gone_file(row: &FileRow, name: &str) -> bool {
    if row.name_flags & LEDGER_FLAG_GONE == 0 || row.name().is_empty() {
        return false;
    }
    let shown = file_name(row);
    shown.strip_suffix(" (gone)") == Some(name) || row.name() == name.as_bytes()
}

/// `cleared 2 kept names of documents (0x5305)`, `cleared 1 kept name` for every app.
pub fn format_cleared(cleared: u32, of: Option<&str>) -> String {
    let noun = if cleared == 1 { "name" } else { "names" };
    match of {
        Some(label) => format!(
            "cleared {cleared} kept {noun} of {label}
"
        ),
        None => format!(
            "cleared {cleared} kept {noun}
"
        ),
    }
}

/// `ledger --forget` (#624): clears kept names of gone files, for one file of an app (each
/// gone entry shown by that name), one app, or every app (`app` `None`).
fn forget(cx: &mut Context<'_>, app: Option<&String>, name: Option<&String>) -> Status {
    let Some(word) = app else {
        let request = ClearNamesRequest {
            scope: ClearScope::All,
            app: 0,
            object: 0,
        };
        return match with_ledger(cx, |sys, ledger, deadline| {
            ledger.clear_names(sys, &request, deadline)
        }) {
            Ok(cleared) => {
                cx.out.write_str(&format_cleared(cleared, None));
                0
            }
            Err(error) => {
                cx.error("ledger", &forget_error(error));
                1
            }
        };
    };
    let mut names = gather_names(cx, false);
    if parse_app_id(word).is_none() && names.named(word).is_empty() {
        names = gather_names(cx, true);
    }
    let app = match pick_app(word, &names) {
        Ok(app) => app,
        Err(message) => {
            cx.error("ledger", &message);
            return 1;
        }
    };
    let label = names.label(app);
    let cleared = with_ledger(cx, |sys, ledger, deadline| {
        let Some(name) = name else {
            let request = ClearNamesRequest {
                scope: ClearScope::App,
                app,
                object: 0,
            };
            return ledger.clear_names(sys, &request, deadline).map(Some);
        };
        let (rows, _) = query(sys, ledger, LedgerQuery::Files, app, deadline)?;
        let objects: Vec<u64> = rows
            .iter()
            .filter_map(|row| match row {
                LedgerRow::File(file) if names_gone_file(file, name) => Some(file.object),
                _ => None,
            })
            .collect();
        if objects.is_empty() {
            return Ok(None);
        }
        let mut cleared = 0u32;
        for object in objects {
            let request = ClearNamesRequest {
                scope: ClearScope::File,
                app,
                object,
            };
            cleared = cleared.saturating_add(ledger.clear_names(sys, &request, deadline)?);
        }
        Ok(Some(cleared))
    });
    match cleared {
        Ok(Some(cleared)) => {
            cx.out.write_str(&format_cleared(cleared, Some(&label)));
            0
        }
        Ok(None) => {
            let name = name.map_or("", String::as_str);
            cx.error(
                "ledger",
                &format!("{label} has no gone file {name} with a kept name"),
            );
            1
        }
        Err(Error::Failed(STATUS_ENOENT)) => {
            cx.out.write_str(&format!(
                "{label}: nothing recorded
"
            ));
            0
        }
        Err(error) => {
            cx.error("ledger", &forget_error(error));
            1
        }
    }
}

fn forget_error(error: Error) -> String {
    match error {
        Error::Failed(STATUS_EACCES) => {
            "not permitted (this shell may not clear the ledger)".into()
        }
        // #624: the index is not loaded, or the clear's write failed (it is kept for the next
        // write, and asking again writes it first).
        Error::Failed(STATUS_EIO) => "the ledger could not be written; try again".into(),
        other => ledger_error(other),
    }
}

/// #623: the line under the apps listing for file repeat accesses the storage service lost
/// before counting them, from the ledger's answer: none when there are none, or when the audit
/// service is older than the question (`EINVAL`); the count, naming no app (the kernel could
/// not attest whose they were); or, when the answer could not be had, that it is unknown. At
/// most 61 bytes, within a console message.
pub fn format_repeats_lost(lost: Result<u64, Error>) -> Option<String> {
    match lost {
        Ok(0) | Err(Error::Failed(STATUS_EINVAL)) => None,
        Ok(lost) => Some(format!("(+{lost} file accesses uncounted, app unknown)\n")),
        Err(_) => Some(String::from("(file accesses uncounted: unknown)\n")),
    }
}

fn list(cx: &mut Context<'_>) -> Status {
    let listed = with_ledger(cx, |sys, ledger, deadline| {
        let (listed, _) = query(sys, ledger, LedgerQuery::Apps, 0, deadline)?;
        // #623: the apps are listed whatever this answer is.
        let lost = ledger.repeats_lost(sys, deadline);
        Ok((listed, lost))
    });
    let (listed, lost) = match listed {
        Ok(answer) => answer,
        Err(error) => {
            cx.error("ledger", &ledger_error(error));
            return 1;
        }
    };
    let rows: Vec<AppRow> = listed
        .iter()
        .filter_map(|row| match row {
            LedgerRow::App(app) => Some(*app),
            _ => None,
        })
        .collect();
    let mut names = gather_names(cx, false);
    if rows
        .iter()
        .any(|row| names.name_of(app_row(row.app)).is_none())
    {
        names = gather_names(cx, true);
    }
    add_programs(&mut names, &listed);
    cx.out.write_str(&format_apps(&rows, &names));
    if let Some(line) = format_repeats_lost(lost) {
        cx.out.write_str(&line);
    }
    0
}

/// The spawned programs' names an apps listing, or a pastes answer, carries; and each closed
/// summary's row or closed paste row (#525) with the name right before it.
pub fn add_programs(names: &mut Names, listed: &[LedgerRow]) {
    let mut pending = None;
    for row in listed {
        match row {
            LedgerRow::Program(program) => {
                names.add_program(*program);
                pending = Some(*program);
            }
            LedgerRow::App(app) if app.closed => {
                let program = pending
                    .filter(|program: &ProgramRow| program.app == app.app && program.closed)
                    .unwrap_or_else(|| ProgramRow::new(app.app, b""));
                names.add_closed(*app, program);
                pending = None;
            }
            LedgerRow::Paste(paste) if paste.closed => {
                let program = pending
                    .filter(|program: &ProgramRow| program.app == paste.source && program.closed)
                    .unwrap_or_else(|| ProgramRow::new(paste.source, b""));
                names.add_closed_paste(*paste, program);
                pending = None;
            }
            _ => pending = None,
        }
    }
}

fn show(cx: &mut Context<'_>, word: &str, sections: &[Section]) -> Status {
    let mut names = gather_names(cx, false);
    if parse_app_id(word).is_none() && names.named(word).is_empty() {
        names = gather_names(cx, true);
    }
    // A spawned program's name (#478), for picking it by name or for the heading, is the
    // ledger's own: asked on the same connection, before the sections.
    let picked = pick_app(word, &names);
    // A word that starts with a digit is an id, never a program name.
    let wants_programs = match parse_app_id(word) {
        Some(app) => app_program(app) != 0,
        None => picked.is_err() && !word.starts_with(|c: char| c.is_ascii_digit()),
    };
    let mut app = match picked {
        Ok(app) => app,
        Err(message) if !wants_programs => {
            cx.error("ledger", &message);
            return 1;
        }
        Err(_) => 0,
    };
    let answered = with_ledger(cx, |sys, ledger, deadline| {
        if wants_programs {
            if let Ok((listed, _)) = query(sys, ledger, LedgerQuery::Apps, 0, deadline) {
                add_programs(&mut names, &listed);
            }
            match pick_app(word, &names) {
                Ok(found) => app = found,
                Err(message) => return Ok(Err(message)),
            }
        }
        let mut answers = Vec::new();
        for section in sections {
            answers.push((
                *section,
                query(sys, ledger, section.query(), app, deadline)?,
            ));
        }
        Ok(Ok(answers))
    });
    match answered {
        Ok(Err(message)) => {
            cx.error("ledger", &message);
            1
        }
        Ok(Ok(answers)) => {
            // #478: a pastes answer names each spawned program a paste came from.
            for (_, (rows, _)) in &answers {
                add_programs(&mut names, rows);
            }
            let mut text = format!("{}\n", names.label(app));
            let whole = sections.len() > 1;
            for (section, (rows, end)) in answers {
                match section {
                    // The whole view lists pastes only when the app received some.
                    Section::Pastes if whole && end.matching == 0 => {}
                    Section::Pastes => text.push_str(&format_pastes(&rows, &end, &names)),
                    _ => text.push_str(&format_section(section, &rows, &end)),
                }
            }
            cx.out.write_str(&text);
            0
        }
        Err(Error::Failed(STATUS_ENOENT)) => {
            cx.out
                .write_str(&format!("{}: nothing recorded\n", names.label(app)));
            0
        }
        Err(error) => {
            cx.error("ledger", &ledger_error(error));
            1
        }
    }
}
