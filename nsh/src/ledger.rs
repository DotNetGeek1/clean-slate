//! The `ledger` command (#411): what the privacy ledger (#410) says each app touched.
//!
//! - `ledger` lists the apps with activity: their files, network destinations and refusals,
//!   and when each was last seen.
//! - `ledger APP` shows one app's files, destinations and refusals, newest first, and the
//!   clipboard pastes it received when there are any (#507).
//! - `ledger APP files|net|refused|pastes` shows one of those.
//!
//! `APP` is a name or a manifest row id (`0x5400`). A name is what `ps` shows for a running
//! process, or what `apps` lists; the two shell rows run the same image, so `nsh` names the
//! row this shell runs as when both run.
//!
//! The ledger port needs `Grant::LedgerReader`; without it the command is refused cleanly.
//! Output is plain lines, so `>` redirect works.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use clean_slate_native_abi::ledger::PasteRow;
use clean_slate_native_abi::ledger::{
    AppRow, DestinationRow, FileRow, LedgerQuery, LedgerRow, PageEnd, RefusalRow, Seen,
};
use clean_slate_native_abi::status::{
    STATUS_EACCES, STATUS_ECONNREFUSED, STATUS_EINVAL, STATUS_EIO, STATUS_ENOENT,
};
use clean_slate_runtime::clock::WallTime;
use clean_slate_runtime::ledger::{
    is_net_refusal, lookup_answer, newest_first, write_destination_row, write_file_name,
    write_modes, write_refusal_target, Ledger,
};
use clean_slate_runtime::port::{self, Deadline};
use clean_slate_runtime::{resources, Error, Syscalls};

use crate::shell::{Command, Context, Status, STATUS_USAGE};
use crate::system::{describe, format_civil, format_duration, format_ip, list_apps};

/// How long the audit service may take to answer one query.
pub const LEDGER_TIMEOUT_NS: u64 = 5_000_000_000;

pub static LEDGER: &[Command] = &[Command {
    name: "ledger",
    usage: "[APP [files|net|refused|pastes]]",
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
    /// The row this shell runs as, when it knows.
    pub own: Option<u64>,
}

impl Names {
    pub fn new(own: Option<u64>) -> Self {
        Self {
            entries: Vec::new(),
            own,
        }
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

    /// The apps called `name`, in the order their names were added.
    pub fn named(&self, name: &str) -> Vec<u64> {
        self.entries
            .iter()
            .filter(|(_, n)| n == name)
            .map(|(id, _)| *id)
            .collect()
    }

    /// `nsh (0x5400)`, or `0x5400` without a name.
    pub fn label(&self, app: u64) -> String {
        match self.name_of(app) {
            Some(name) => format!("{name} ({app:#x})"),
            None => format!("{app:#x}"),
        }
    }
}

/// `0x5400` or `21504` as an app id.
pub fn parse_app_id(word: &str) -> Option<u64> {
    match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) => word.parse().ok(),
        None => None,
    }
    .filter(|&app| app != 0)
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
                let ids: Vec<String> = several.iter().map(|app| format!("{app:#x}")).collect();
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

/// The listing of every app with activity.
pub fn format_apps(rows: &[AppRow], names: &Names) -> String {
    let mut text = format!(
        "{:<8} {:<16} {:>5} {:>5} {:>7}  LAST SEEN\n",
        "APP", "NAME", "FILES", "NET", "REFUSED"
    );
    let mut rows = rows.to_vec();
    newest_first(&mut rows, |row| row.last);
    for row in &rows {
        let _ = writeln!(
            text,
            "{:<8} {:<16} {:>5} {:>5} {:>7}  {}",
            format!("{:#x}", row.app),
            names.name_of(row.app).unwrap_or("-"),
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
    let kind = if is_net_refusal(row) {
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
            LedgerRow::App(_) | LedgerRow::End(_) | LedgerRow::Paste(_) => {}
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

/// Connects to the ledger port, runs `body` and closes the connection.
fn with_ledger<T>(
    cx: &mut Context<'_>,
    body: impl FnOnce(&mut crate::shell::Sys<'_>, Ledger, Deadline) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut sys = cx.sys();
    // A row without `Grant::LedgerReader` holds no capability to connect with.
    let ledger = Ledger::connect(&mut sys).map_err(|error| match error {
        Error::Failed(STATUS_EINVAL | STATUS_ENOENT) => Error::Failed(STATUS_EACCES),
        other => other,
    })?;
    let result = port::now(&mut sys)
        .map(|now| Deadline::after(now, LEDGER_TIMEOUT_NS))
        .and_then(|deadline| body(&mut sys, ledger, deadline));
    let _ = ledger.connection().close(&mut sys, 0);
    result
}

fn ledger(cx: &mut Context<'_>, args: &[String]) -> Status {
    match &args[1..] {
        [] => list(cx),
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

fn list(cx: &mut Context<'_>) -> Status {
    let listed = with_ledger(cx, |sys, ledger, deadline| {
        query(sys, ledger, LedgerQuery::Apps, 0, deadline)
    });
    let rows: Vec<AppRow> = match listed {
        Ok((rows, _)) => rows
            .into_iter()
            .filter_map(|row| match row {
                LedgerRow::App(app) => Some(app),
                _ => None,
            })
            .collect(),
        Err(error) => {
            cx.error("ledger", &ledger_error(error));
            return 1;
        }
    };
    let mut names = gather_names(cx, false);
    if rows.iter().any(|row| names.name_of(row.app).is_none()) {
        names = gather_names(cx, true);
    }
    cx.out.write_str(&format_apps(&rows, &names));
    0
}

fn show(cx: &mut Context<'_>, word: &str, sections: &[Section]) -> Status {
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
    let answered = with_ledger(cx, |sys, ledger, deadline| {
        let mut answers = Vec::new();
        for section in sections {
            answers.push((
                *section,
                query(sys, ledger, section.query(), app, deadline)?,
            ));
        }
        Ok(answers)
    });
    match answered {
        Ok(answers) => {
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
