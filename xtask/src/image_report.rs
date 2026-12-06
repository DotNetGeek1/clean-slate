//! `cargo xtask image-report [--base GIT-REF]` (#660): every service image's PT_LOAD pages, and
//! the storage image held to its recorded size.
//!
//! Pages are counted as the kernel counts them: `materialize_elf_image` then
//! `LoadPlan::total_mapped_pages`, the calls `kernel/build.rs` makes for
//! `*_USERSPACE_MAPPED_CODE_PAGES`. It reads the release ELFs a `cargo xtask build` (or CI's
//! build-userspace action) leaves under `target/x86_64-unknown-none/release`.
//!
//! The storage image has four figures, kept apart (docs/SLATEFS-CORE.md section 9):
//!
//! - its measured size, this report's count;
//! - the enforced cap, `STORAGE_SERVICE_MAX_CODE_PAGES`, regression protection now;
//! - the design budget, `STORAGE_SERVICE_DESIGN_BUDGET_PAGES`, the line the complete engine
//!   must stay under;
//! - the architectural ceiling, the 256 pages below the bootstrap page.
//!
//! The report fails unless the newest entry of [`RECORD`] matches the measured size within
//! [`TOLERANCE_PAGES`], carries a change, a reason and a reference, and gives a reason other
//! than the previous entry's; unless the cap is at least the measured size and at most
//! `STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES - TOLERANCE_PAGES` above the record; and unless the
//! cap is within the budget and the budget below the ceiling. With `--base`, the record must
//! also extend the base's record: earlier entries cannot be edited, so a new size means a new
//! entry with its own reason. Whether a reason is a good one is for the reviewer.

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::Command;

use clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE;
use clean_slate_sdk_build::image::materialize_elf_image;
use clean_slate_service_fixtures::STORAGE_SERVICE_BOOTSTRAP_ADDRESS;

use crate::{cargo_target_dir, workspace_root, XtaskError};

/// The storage image's size history, relative to the workspace root.
pub(crate) const RECORD: &str = "kernel/storage-image-record.toml";

/// Where the storage cap, budget and margin are defined, relative to the workspace root.
const SPAWN_RS: &str = "kernel/src/service/spawn.rs";

/// How far the measured storage image may sit from the recorded figure. The image embeds the
/// absolute paths of the toolchain's library sources and of the registry crates (panic
/// locations), so its `.rodata` differs by a few hundred bytes between machines; that can move
/// the last page boundary by one page and no further.
pub(crate) const TOLERANCE_PAGES: u64 = 1;

/// `SERVICE_USER_CODE_ADDRESS` in `kernel/src/service/spawn.rs`: every bootstrap-page service
/// image is mapped here.
const SERVICE_USER_CODE_ADDRESS: u64 = 0x0000_4000_0000_0000;

const STORAGE_BIN: &str = "clean-slate-storage-userspace";

/// Every image the kernel embeds, by binary name, with whether it is a desktop image (linked
/// at `DESKTOP_IMAGE_BASE`).
const IMAGES: &[(&str, bool)] = &[
    (STORAGE_BIN, false),
    ("clean-slate-network-userspace", false),
    ("clean-slate-supervisor-init", false),
    ("clean-slate-supervisor-init-linux", false),
    ("clean-slate-audit-userspace", false),
    ("clean-slate-console-userspace", false),
    ("clean-slate-supervisor-userspace", false),
    ("clean-slate-supervisor-recovery-userspace", false),
    ("clean-slate-m6-fixture-userspace", false),
    ("clean-slate-storage-probe-userspace", false),
    ("clean-slate-net-probe-userspace", false),
    ("clean-slate-hello-userspace", false),
    ("clean-slate-spawn-probe-userspace", false),
    ("clean-slate-hostile-userspace", false),
    ("clean-slate-compositor-userspace", true),
    ("clean-slate-desktop-shell-userspace", true),
    ("clean-slate-playground-userspace", true),
    ("clean-slate-terminal-userspace", true),
    ("clean-slate-monitor-userspace", true),
    ("clean-slate-documents-userspace", true),
    ("clean-slate-settings-userspace", true),
    ("clean-slate-nsh-userspace", true),
    ("clean-slate-file-picker-userspace", true),
    ("clean-slate-hostile-window-userspace", true),
];

const USAGE: &str = "usage: cargo xtask image-report [--base GIT-REF]";

/// One entry of the record: a size the storage image reached, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub pages: u64,
    pub change: String,
    pub reason: String,
    pub reference: String,
}

/// The storage figures from `spawn.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub cap: u64,
    pub budget: u64,
    pub max_margin: u64,
    pub ceiling: u64,
}

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    let base = match args {
        [] => None,
        [flag, git_ref] if flag == "--base" => Some(git_ref.to_string_lossy().into_owned()),
        _ => return Err(XtaskError::InvalidCommand(USAGE.to_owned())),
    };
    let root = workspace_root();
    let release = cargo_target_dir()
        .join("x86_64-unknown-none")
        .join("release");

    println!("[IMG ] image          PT_LOAD pages (as the kernel counts them)");
    let mut storage = None;
    for (bin, desktop) in IMAGES {
        let path = release.join(bin);
        match image_pages(&path, *desktop) {
            Ok(Some(pages)) => {
                println!("[IMG ] {bin:<42} {pages:>4}");
                if *bin == STORAGE_BIN {
                    storage = Some(pages);
                }
            }
            Ok(None) => println!("[IMG ] {bin:<42}    - (not built)"),
            Err(error) => return Err(XtaskError::Validation(error)),
        }
    }
    let measured = storage.ok_or_else(|| {
        XtaskError::Validation(format!(
            "image-report: no storage image at {}; run `cargo xtask build` first",
            release.join(STORAGE_BIN).display()
        ))
    })?;

    let record_text = read_text(&root.join(RECORD))?;
    let spawn_text = read_text(&root.join(SPAWN_RS))?;
    let mut failures = Vec::new();
    let record = parse_record(&record_text).unwrap_or_else(|error| {
        failures.push(format!("{RECORD}: {error}"));
        Vec::new()
    });
    let limits = parse_limits(&spawn_text).map_err(XtaskError::Validation)?;
    let base_record = match &base {
        None => None,
        Some(git_ref) => base_record(root, git_ref)?,
    };

    let recorded = record.last().map(|entry| entry.pages);
    println!("[IMG ] storage: measured {measured} pages (this build)");
    if let Some(recorded) = recorded {
        println!("[IMG ] storage: recorded {recorded} pages ({RECORD}, newest entry)");
    }
    println!(
        "[IMG ] storage: enforced cap {} (STORAGE_SERVICE_MAX_CODE_PAGES, at most {} above the record)",
        limits.cap,
        limits.max_margin - TOLERANCE_PAGES
    );
    println!(
        "[IMG ] storage: design budget {} (STORAGE_SERVICE_DESIGN_BUDGET_PAGES, the complete engine)",
        limits.budget
    );
    println!(
        "[IMG ] storage: architectural ceiling {} (the bootstrap page)",
        limits.ceiling
    );
    match &base_record {
        Some(_) => println!(
            "[IMG ] storage: record checked against {}",
            base.unwrap_or_default()
        ),
        None if base.is_some() => {
            println!("[IMG ] storage: the base has no {RECORD}; history not compared")
        }
        None => println!("[IMG ] storage: no --base; history not compared"),
    }
    if !record.is_empty() {
        failures.extend(check_storage(
            &record,
            base_record.as_deref(),
            measured,
            &limits,
        ));
    }
    if failures.is_empty() {
        println!("[IMG ] image-report: PASS");
        return Ok(());
    }
    for failure in &failures {
        eprintln!("[IMG ] image-report: FAIL {failure}");
    }
    Err(XtaskError::Validation(format!(
        "image-report: {} rule(s) failed (#660)",
        failures.len()
    )))
}

/// The image's PT_LOAD pages, or `None` when it was not built.
fn image_pages(path: &Path, desktop: bool) -> Result<Option<u64>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    let load_base = if desktop {
        DESKTOP_IMAGE_BASE
    } else {
        SERVICE_USER_CODE_ADDRESS
    };
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (_, plan, _) = materialize_elf_image(&bytes, load_base, &name)?;
    plan.total_mapped_pages(4096)
        .map(Some)
        .map_err(|error| format!("{name}: {error:?}"))
}

fn read_text(path: &Path) -> Result<String, XtaskError> {
    fs::read_to_string(path)
        .map_err(|error| XtaskError::Validation(format!("reading {}: {error}", path.display())))
}

/// The record as `git_ref` holds it, or `None` if it has none.
fn base_record(root: &Path, git_ref: &str) -> Result<Option<Vec<Entry>>, XtaskError> {
    let output = Command::new("git")
        .current_dir(root)
        .arg("show")
        .arg(format!("{git_ref}:{RECORD}"))
        .output()
        .map_err(XtaskError::Io)?;
    if !output.status.success() {
        let verify = Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{git_ref}^{{commit}}"))
            .output()
            .map_err(XtaskError::Io)?;
        if verify.status.success() {
            return Ok(None);
        }
        return Err(XtaskError::Validation(format!(
            "image-report: git ref {git_ref} not found (fetch it first)"
        )));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| XtaskError::Validation(format!("{git_ref}:{RECORD} is not UTF-8")))?;
    parse_record(&text)
        .map(Some)
        .map_err(|error| XtaskError::Validation(format!("{git_ref}:{RECORD}: {error}")))
}

/// Every rule but the measurement itself, so tests can drive them.
pub(crate) fn check_storage(
    record: &[Entry],
    base: Option<&[Entry]>,
    measured: u64,
    limits: &Limits,
) -> Vec<String> {
    let mut failures = Vec::new();
    let Some(newest) = record.last() else {
        return vec![format!("{RECORD} has no entry")];
    };
    for (index, entry) in record.iter().enumerate() {
        for (field, value) in [
            ("change", &entry.change),
            ("reason", &entry.reason),
            ("reference", &entry.reference),
        ] {
            if value.trim().is_empty() {
                failures.push(format!("{RECORD} entry {} has an empty {field}", index + 1));
            }
        }
    }
    if let [.., previous, _] = record {
        if previous.reason.trim() == newest.reason.trim() {
            failures.push(format!(
                "the newest entry of {RECORD} repeats the previous entry's reason: say why the size changed this time"
            ));
        }
    }
    if measured.abs_diff(newest.pages) > TOLERANCE_PAGES {
        failures.push(format!(
            "the storage image is {measured} pages but {RECORD} records {} (tolerance {TOLERANCE_PAGES}): add an entry with the measured pages, what changed and why",
            newest.pages
        ));
    }
    if limits.cap < measured {
        failures.push(format!(
            "the storage image ({measured} pages) exceeds STORAGE_SERVICE_MAX_CODE_PAGES ({})",
            limits.cap
        ));
    }
    let highest_cap = newest.pages + limits.max_margin.saturating_sub(TOLERANCE_PAGES);
    if limits.cap > highest_cap {
        failures.push(format!(
            "STORAGE_SERVICE_MAX_CODE_PAGES ({}) is more than {} pages above the recorded {} pages: the cap tracks the measured size, it is not room to grow into",
            limits.cap,
            limits.max_margin.saturating_sub(TOLERANCE_PAGES),
            newest.pages
        ));
    }
    if limits.cap > limits.budget {
        failures.push(format!(
            "STORAGE_SERVICE_MAX_CODE_PAGES ({}) is above the design budget STORAGE_SERVICE_DESIGN_BUDGET_PAGES ({}): the budget is an architecture decision, not a limit to raise",
            limits.cap, limits.budget
        ));
    }
    if limits.budget >= limits.ceiling {
        failures.push(format!(
            "the design budget ({}) leaves no headroom below the {}-page ceiling",
            limits.budget, limits.ceiling
        ));
    }
    if let Some(base) = base {
        if record.len() < base.len() || record[..base.len()] != *base {
            failures.push(format!(
                "{RECORD} must keep the base's entries unchanged and add new ones after them"
            ));
        }
    }
    failures
}

/// Parses the record: `[[entry]]` tables of `pages = N`, `change = "..."`, `reason = "..."` and
/// `reference = "..."`, every field once, in a TOML subset (full-line `#` comments, no escapes).
pub(crate) fn parse_record(text: &str) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    let mut current: Option<[Option<String>; 4]> = None;
    let finish = |fields: [Option<String>; 4], line: usize| -> Result<Entry, String> {
        let [pages, change, reason, reference] = fields;
        let pages = pages
            .ok_or(format!("entry ending at line {line} has no pages"))?
            .parse::<u64>()
            .map_err(|_| format!("entry ending at line {line}: pages is not a number"))?;
        let field = |value: Option<String>, name: &str| {
            value.ok_or(format!("entry ending at line {line} has no {name}"))
        };
        Ok(Entry {
            pages,
            change: field(change, "change")?,
            reason: field(reason, "reason")?,
            reference: field(reference, "reference")?,
        })
    };
    let mut last_line = 0;
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        last_line = number;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[entry]]" {
            if let Some(fields) = current.take() {
                entries.push(finish(fields, number - 1)?);
            }
            current = Some(Default::default());
            continue;
        }
        let fields = current
            .as_mut()
            .ok_or(format!("line {number}: a field before the first [[entry]]"))?;
        let (key, value) = line
            .split_once('=')
            .ok_or(format!("line {number}: expected key = value"))?;
        let (key, value) = (key.trim(), value.trim());
        let slot = match key {
            "pages" => 0,
            "change" => 1,
            "reason" => 2,
            "reference" => 3,
            _ => return Err(format!("line {number}: unknown field {key}")),
        };
        let value = if slot == 0 {
            value.to_owned()
        } else {
            let inner = value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .ok_or(format!("line {number}: {key} must be a quoted string"))?;
            if inner.contains('"') || inner.contains('\\') {
                return Err(format!(
                    "line {number}: {key} may not hold quotes or backslashes"
                ));
            }
            inner.to_owned()
        };
        if fields[slot].replace(value).is_some() {
            return Err(format!("line {number}: {key} given twice"));
        }
    }
    if let Some(fields) = current {
        entries.push(finish(fields, last_line)?);
    }
    if entries.is_empty() {
        return Err("no [[entry]]".to_owned());
    }
    Ok(entries)
}

/// Reads `const NAME: usize = N;` for the cap, the budget and the margin from `spawn.rs`.
pub(crate) fn parse_limits(spawn_rs: &str) -> Result<Limits, String> {
    let constant = |name: &str| -> Result<u64, String> {
        let prefix = format!("const {name}: usize = ");
        spawn_rs
            .lines()
            .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.strip_suffix(';'))
            .and_then(|value| value.trim().replace('_', "").parse().ok())
            .ok_or(format!("{SPAWN_RS}: no `const {name}: usize = <number>;`"))
    };
    Ok(Limits {
        cap: constant("STORAGE_SERVICE_MAX_CODE_PAGES")?,
        budget: constant("STORAGE_SERVICE_DESIGN_BUDGET_PAGES")?,
        max_margin: constant("STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES")?,
        ceiling: (STORAGE_SERVICE_BOOTSTRAP_ADDRESS - SERVICE_USER_CODE_ADDRESS) / 4096,
    })
}

/// The record path, for the tests.
#[cfg(test)]
fn record_path() -> std::path::PathBuf {
    workspace_root().join(RECORD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(pages: u64, reason: &str) -> Entry {
        Entry {
            pages,
            change: "a change".to_owned(),
            reason: reason.to_owned(),
            reference: "#660".to_owned(),
        }
    }

    const LIMITS: Limits = Limits {
        cap: 50,
        budget: 212,
        max_margin: 12,
        ceiling: 256,
    };

    #[test]
    fn the_checked_in_record_and_limits_are_consistent() {
        let record = parse_record(&fs::read_to_string(record_path()).unwrap()).unwrap();
        let limits =
            parse_limits(&fs::read_to_string(workspace_root().join(SPAWN_RS)).unwrap()).unwrap();
        assert_eq!(limits.ceiling, 256);
        let newest = record.last().unwrap().pages;
        // The measurement itself needs a build; every other rule holds on the sources alone.
        assert_eq!(
            check_storage(&record, Some(&record), newest, &limits),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_matching_record_passes() {
        let record = [entry(75, "first"), entry(43, "heap left the image")];
        assert!(check_storage(&record, None, 43, &LIMITS).is_empty());
        assert!(check_storage(&record, None, 44, &LIMITS).is_empty());
        assert!(check_storage(&record, Some(&record[..1]), 42, &LIMITS).is_empty());
    }

    #[test]
    fn growth_without_a_new_entry_fails() {
        let record = [entry(43, "heap left the image")];
        let failures = check_storage(&record, None, 45, &LIMITS);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("records 43"));
        // Shrinking past the tolerance fails too: the record follows the image both ways.
        assert_eq!(check_storage(&record, None, 41, &LIMITS).len(), 1);
    }

    #[test]
    fn a_number_changed_alone_fails() {
        let base = [entry(75, "first"), entry(43, "heap left the image")];
        // The newest entry's figure edited in place: the base's entries changed.
        let edited = [entry(75, "first"), entry(47, "heap left the image")];
        let failures = check_storage(&edited, Some(&base), 47, &LIMITS);
        assert!(failures
            .iter()
            .any(|f| f.contains("keep the base's entries")));
        // A new entry that copies the previous reason.
        let copied = [
            entry(75, "first"),
            entry(43, "heap left the image"),
            entry(47, "heap left the image"),
        ];
        let failures = check_storage(&copied, Some(&base), 47, &LIMITS);
        assert!(failures.iter().any(|f| f.contains("repeats the previous")));
        // A new entry with no reason.
        let empty = [
            entry(75, "first"),
            entry(43, "heap left the image"),
            entry(47, " "),
        ];
        let failures = check_storage(&empty, Some(&base), 47, &LIMITS);
        assert!(failures.iter().any(|f| f.contains("empty reason")));
        // A proper new entry passes.
        let added = [
            entry(75, "first"),
            entry(43, "heap left the image"),
            entry(47, "objects layer"),
        ];
        assert!(check_storage(&added, Some(&base), 47, &LIMITS).is_empty());
    }

    #[test]
    fn the_cap_may_not_drift_above_the_measured_size() {
        let record = [entry(43, "heap left the image")];
        let wide = Limits { cap: 55, ..LIMITS };
        let failures = check_storage(&record, None, 43, &wide);
        assert!(failures.iter().any(|f| f.contains("not room to grow into")));
        let at_edge = Limits { cap: 54, ..LIMITS };
        assert!(check_storage(&record, None, 43, &at_edge).is_empty());
        let under = Limits { cap: 42, ..LIMITS };
        assert!(check_storage(&record, None, 43, &under)
            .iter()
            .any(|f| f.contains("exceeds STORAGE_SERVICE_MAX_CODE_PAGES")));
    }

    #[test]
    fn the_cap_stays_within_the_budget_and_the_budget_below_the_ceiling() {
        let record = [entry(205, "engine")];
        let over = Limits {
            cap: 215,
            budget: 212,
            ..LIMITS
        };
        assert!(check_storage(&record, None, 205, &over)
            .iter()
            .any(|f| f.contains("above the design budget")));
        let no_room = Limits {
            cap: 210,
            budget: 256,
            ..LIMITS
        };
        assert!(check_storage(&record, None, 205, &no_room)
            .iter()
            .any(|f| f.contains("no headroom")));
    }

    #[test]
    fn the_record_parser_refuses_what_it_cannot_read() {
        let good = "# history\n[[entry]]\npages = 75\nchange = \"c\"\nreason = \"r\"\nreference = \"#1\"\n";
        assert_eq!(
            parse_record(good).unwrap(),
            vec![Entry {
                pages: 75,
                change: "c".to_owned(),
                reason: "r".to_owned(),
                reference: "#1".to_owned(),
            }]
        );
        assert!(parse_record("").is_err());
        assert!(parse_record("pages = 1\n").is_err());
        assert!(parse_record(&good.replace("pages = 75", "pages = x")).is_err());
        assert!(parse_record(&good.replace("reason = \"r\"\n", "")).is_err());
        assert!(parse_record(&good.replace("\"r\"", "r")).is_err());
        assert!(parse_record(&good.replace("\"r\"", "\"a\\\"b\"")).is_err());
        assert!(parse_record(&format!("{good}reason = \"again\"\n")).is_err());
        assert!(parse_record(&good.replace("change", "what")).is_err());
    }

    #[test]
    fn limits_come_from_the_constants() {
        let text = "const STORAGE_SERVICE_MAX_CODE_PAGES: usize = 52;\n\
                    const STORAGE_SERVICE_DESIGN_BUDGET_PAGES: usize = 212;\n\
                    const STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES: usize = 12;\n";
        assert_eq!(
            parse_limits(text).unwrap(),
            Limits {
                cap: 52,
                budget: 212,
                max_margin: 12,
                ceiling: 256
            }
        );
        assert!(parse_limits("const STORAGE_SERVICE_MAX_CODE_PAGES: usize = 52;\n").is_err());
    }
}
