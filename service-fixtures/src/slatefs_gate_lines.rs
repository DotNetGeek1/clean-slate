//! The serial lines of the SlateFS memory gate (#550, #719) and the numbers of its script, shared
//! by the test kernel's feeder, which prints them, and by xtask (`slatefs_gate_rules`), which
//! decides on them. The text is defined here once: [`core::fmt::Display`] writes a line without its
//! newline and [`GateLine::parse`] reads it back.
//!
//! A line is [`GATE_TAG`], a word, then `key=value` fields in a fixed order, one space between:
//!
//! ```text
//! [GATE] run program=shipped script=feeder sessions=4096
//! [GATE] listing at=start names=18048
//! [GATE] tables writers=1024 readers=1024 temporaries=1024 refused-writers=1 refused-readers=1 refused-temporaries=1
//! [GATE] moment at=m2 before=request number=1 writers=65 readers=1024 waiting=959 table-writers=unread table-readers=unread retiring=unread queued=unread cache=unread
//! [GATE] call at=m2 number=1 requested=250000 pages=184320 payload=65536 working=110108
//! [GATE] groups run=13 reached=yes joint=102 requested=1488391 pages=1200000 payload=65536 working=163271
//! [GATE] progress sessions=1024 ended=2112 acknowledged=2112
//! [GATE] reading sessions=256 requested=4500000 pages=0 payload=0 working=248904 writers=0 readers=960 queued=0 unacknowledged=0 housekeeping=no quiet=yes
//! [GATE] planted sessions=4096 ... (the fields of a reading)
//! [GATE] operations creates=3072 writes=3072 renames=1024 truncates=1024 links=1024 removes=4096 temporaries=4096 lists=1024 lookups=1024 reads=1024
//! [GATE] programs sessions=71 finished=71 rounds=3 most-live=23 most-tracked=28
//! [GATE] ends handed=6143 acknowledged=6143 twice=0 unknown=0
//! [GATE] heap-scan end=5000016 of=8388608
//! [GATE] PASS
//! ```
//!
//! **The order of the feeder's lines** is the script's: `run`; the listing at `start`; `tables`; the
//! listing at `m1`, then a `moment` before each measured request and, in the labelled build, a
//! `call` after it; the same at `m2`, with no listing before it, but with a `moment` before each
//! group too, and then `groups`; the listing at `after-m2`; `progress` and `reading` through the churn, then `planted`; `operations`; the listings
//! at `after-churn` and `last`; the service's own lines as it stops; `ends` and `heap-scan`; the
//! verdict. With real programs it is `run`, any `listing at=program`, `operations`, `programs`, the
//! service's lines, `ends` and `heap-scan`, the verdict.
//!
//! The verdict is the last line of the run: [`GATE_PASSED`], or [`GATE_FAILED`] and a reason as
//! soon as the guest itself sees a fault. The host decides on the rest.

use core::fmt;

/// What every line of the gate starts with.
pub const GATE_TAG: &str = "[GATE] ";
/// The guest found no fault in what it can see itself: the last line of a whole run.
pub const GATE_PASSED: &str = "[GATE] PASS";
/// The guest found a fault; the reason follows on the line. Every lane takes this for a guest's
/// failure.
pub const GATE_FAILED: &str = "[GATE] FAIL ";

// --- The script's numbers --------------------------------------------------------------------

/// Writers the service admits; one more is refused.
pub const GATE_WRITERS: u64 = 1024;
/// Readers it binds; one more is refused.
pub const GATE_READERS: u64 = 1024;
/// Writers that take all the temporaries one session may have, and how many that is.
pub const TEMPORARY_WRITERS: u64 = 64;
pub const TEMPORARIES_EACH: u64 = 16;
/// The largest single requests one writer makes at each moment.
pub const MEASURED_REQUESTS: u64 = 7;
/// Writers kept through M2: the one that makes the measured requests, and a group's members.
pub const KEPT_WRITERS: u64 = 1 + 64;
/// Writers ended back to back as M2 begins: their records are what waits there.
pub const ENDED_WRITERS: u64 = GATE_WRITERS - KEPT_WRITERS;
/// Readers that stay bound through the churn, after 64 ended with the kept writers.
pub const KEPT_READERS: u64 = GATE_READERS - 64;
/// A batch of the churn: 48 writers, then 16 readers.
pub const BATCH_SESSIONS: u64 = 64;
pub const BATCH_WRITERS: u64 = 48;
pub const BATCH_READERS: u64 = BATCH_SESSIONS - BATCH_WRITERS;
/// The churn of a full run, and of the run its memory in use is compared with.
pub const CHURN_SESSIONS: u64 = 4096;
pub const BASELINE_SESSIONS: u64 = 256;
/// The churn sessions after which the labelled program is read.
pub const READINGS: [u64; 5] = [256, 1024, 2048, 3072, 4096];
/// The block the labelled program leaks after its last reading.
pub const PLANTED_LEAK_BYTES: u64 = 1;

/// The files the host loads into the probe's folder (`ProbeLoad::MEMORY`), and the names in it with
/// those the earlier boots left. Every full listing of the feeder returns as many: it makes no name
/// that it does not remove first.
pub const LOADED_FILES: u64 = 16_000;
pub const LISTED_NAMES: u64 = LOADED_FILES + 2 * GATE_WRITERS;

/// Of the run with real programs, those that list the whole folder and do nothing else: the first
/// and the last.
pub const PROGRAM_LISTINGS: u64 = 2;

/// QEMU's `fw_cfg` file that names the script of the memory gate's kernel, as [`GateScript`]
/// writes it. Without the file that kernel runs the lane's roles.
pub const GATE_SCRIPT_FILE: &str = "opt/clean-slate/slatefs-gate";

/// What gives the storage service its work: `feeder-4096`, by the sessions of its churn, or
/// `programs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateScript {
    Feeder { sessions: u64 },
    Programs,
}

impl fmt::Display for GateScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Feeder { sessions } => write!(f, "feeder-{sessions}"),
            Self::Programs => f.write_str("programs"),
        }
    }
}

impl GateScript {
    /// `None` for anything else, and for a churn that is not a run's.
    pub fn parse(text: &[u8]) -> Option<Self> {
        match core::str::from_utf8(text).ok()? {
            "programs" => Some(Self::Programs),
            text => match u64::read(text.strip_prefix("feeder-")?)? {
                sessions @ (BASELINE_SESSIONS | CHURN_SESSIONS) => Some(Self::Feeder { sessions }),
                _ => None,
            },
        }
    }
}

const _: () = assert!(CHURN_SESSIONS % BATCH_SESSIONS == 0);
const _: () = assert!(BASELINE_SESSIONS % (4 * BATCH_SESSIONS) == 0);
// Each batch divides its writers evenly between a rename, a truncate and a link.
const _: () = assert!(BATCH_WRITERS % 3 == 0);

/// The sessions the feeder has ended once `churned` sessions of the churn have: all of the
/// writers, the readers not kept, and the churn's.
pub const fn ended_by_churn(churned: u64) -> u64 {
    GATE_WRITERS + (GATE_READERS - KEPT_READERS) + churned
}

/// The sessions a whole run ends: the last kept reader makes the last listing and is not ended.
pub const fn ended_in_run(churn: u64) -> u64 {
    ended_by_churn(churn) + KEPT_READERS - 1
}

// --- Fields ----------------------------------------------------------------------------------

/// A field's value as it stands after the `=`.
trait Field: Copy {
    fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn read(text: &str) -> Option<Self>;
}

impl Field for u64 {
    fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }

    /// Digits only: `str::parse` would take a sign.
    fn read(text: &str) -> Option<Self> {
        if text.bytes().all(|byte| byte.is_ascii_digit()) {
            text.parse().ok()
        } else {
            None
        }
    }
}

/// `None` is a figure this build cannot read.
impl Field for Option<u64> {
    fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Some(value) => value.write(f),
            None => f.write_str("unread"),
        }
    }

    fn read(text: &str) -> Option<Self> {
        match text {
            "unread" => Some(None),
            _ => u64::read(text).map(Some),
        }
    }
}

impl Field for bool {
    fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self { "yes" } else { "no" })
    }

    fn read(text: &str) -> Option<Self> {
        match text {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }
}

/// An enum whose values are words of a line.
macro_rules! words {
    ($($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident = $word:literal,)* })*) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$doc])* $variant,)* }

        impl Field for $name {
            fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self { $(Self::$variant => $word,)* })
            }

            fn read(text: &str) -> Option<Self> {
                match text {
                    $($word => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    )*};
}

words! {
    /// The storage program in the kernel.
    Program {
        Shipped = "shipped",
        /// Built with `memory-gate`: it can be asked for its memory by owner.
        Labelled = "labelled",
    }
    /// What gives it work.
    Script {
        Feeder = "feeder",
        /// Real probe programs.
        Programs = "programs",
    }
    /// When the whole folder was listed.
    ListedAt {
        Start = "start",
        M1 = "m1",
        /// Once the measurements of M2 are made.
        AfterM2 = "after-m2",
        AfterChurn = "after-churn",
        /// By the last reader, the feeder's last act.
        Last = "last",
        /// By a real program.
        Program = "program",
    }
    /// The measured moments.
    Moment {
        /// Both session tables full.
        M1 = "m1",
        /// The writer table is as full, but of ended writers whose records wait, and the largest
        /// transactions run.
        M2 = "m2",
    }
    /// What a moment's line comes before.
    Measured {
        Request = "request",
        /// A coordinator group of the labelled program.
        Group = "group",
    }
}

// --- Lines -----------------------------------------------------------------------------------

/// A line a [`GateLine`] can be.
pub trait Line: Copy {
    fn of(line: &GateLine) -> Option<Self>;
}

/// The structs of the lines: the word, and each field with its key.
macro_rules! lines {
    ($($(#[$meta:meta])* $name:ident = $word:literal {
        $($(#[$doc:meta])* $field:ident: $type:ty = $key:literal,)*
    })*) => {
        $(
            $(#[$meta])*
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct $name { $($(#[$doc])* pub $field: $type,)* }

            impl fmt::Display for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!("[GATE] ", $word))?;
                    $(
                        f.write_str(concat!(" ", $key, "="))?;
                        self.$field.write(f)?;
                    )*
                    Ok(())
                }
            }

            impl $name {
                fn read(text: &str) -> Option<Self> {
                    let mut parts = text.split(' ');
                    if parts.next() != Some($word) {
                        return None;
                    }
                    let line = Self {
                        $($field: Field::read(parts.next()?.strip_prefix(concat!($key, "="))?)?,)*
                    };
                    parts.next().is_none().then_some(line)
                }
            }

            impl Line for $name {
                fn of(line: &GateLine) -> Option<Self> {
                    match line {
                        GateLine::$name(line) => Some(*line),
                        _ => None,
                    }
                }
            }
        )*

        /// A line of the gate that says something other than the verdict.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum GateLine { $($name($name),)* }

        $(
            impl From<$name> for GateLine {
                fn from(line: $name) -> Self {
                    Self::$name(line)
                }
            }
        )*

        impl GateLine {
            /// The line `text`, which starts with [`GATE_TAG`] and has no line ending. `None` for
            /// anything that is not exactly what [`core::fmt::Display`] writes.
            pub fn parse(text: &str) -> Option<Self> {
                let text = text.strip_prefix(GATE_TAG)?;
                $(
                    if let Some(line) = $name::read(text) {
                        return Some(Self::$name(line));
                    }
                )*
                None
            }
        }

        impl fmt::Display for GateLine {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(Self::$name(line) => line.fmt(f),)* }
            }
        }
    };
}

lines! {
    /// The first line: which run this is.
    Run = "run" {
        program: Program = "program",
        script: Script = "script",
        /// Churn sessions of the feeder, or sessions of real programs, the run will make.
        sessions: u64 = "sessions",
    }
    /// The probe's folder was listed to its end.
    Listing = "listing" {
        at: ListedAt = "at",
        names: u64 = "names",
    }
    /// The service's tables were filled: how many each took, and how many beyond that it refused
    /// with the right status.
    Tables = "tables" {
        writers: u64 = "writers",
        readers: u64 = "readers",
        temporaries: u64 = "temporaries",
        refused_writers: u64 = "refused-writers",
        refused_readers: u64 = "refused-readers",
        refused_temporaries: u64 = "refused-temporaries",
    }
    /// The state just before a measured request or group.
    MomentState = "moment" {
        at: Moment = "at",
        before: Measured = "before",
        /// From 1, for each moment and kind.
        number: u64 = "number",
        /// Writers and readers not ended.
        writers: u64 = "writers",
        readers: u64 = "readers",
        /// Sessions ended and not yet acknowledged: the record of each still waits.
        waiting: u64 = "waiting",
        /// What the service's own tables hold, `unread` in the shipped build: its writers and
        /// readers, the ended ones whose record waits, and the ends it has not presented yet.
        table_writers: Option<u64> = "table-writers",
        table_readers: Option<u64> = "table-readers",
        retiring: Option<u64> = "retiring",
        queued: Option<u64> = "queued",
        /// Bytes the page cache holds, `unread` in the shipped build.
        cache: Option<u64> = "cache",
    }
    /// The labelled build: the highest each figure was above its start in one measured request
    /// (`HeapOwned`).
    Call = "call" {
        at: Moment = "at",
        number: u64 = "number",
        requested: u64 = "requested",
        pages: u64 = "pages",
        payload: u64 = "payload",
        working: u64 = "working",
    }
    /// The labelled build: the 64-member groups together (`MaximumRun`).
    Groups = "groups" {
        /// Groups run, the search's included.
        run: u64 = "run",
        /// `MaximumRun::reached_the_budgets`.
        reached: bool = "reached",
        /// The extra truncates of the joint group.
        joint: u64 = "joint",
        requested: u64 = "requested",
        pages: u64 = "pages",
        payload: u64 = "payload",
        working: u64 = "working",
    }
    /// After each quarter of the churn, with the batch quiet.
    Progress = "progress" {
        sessions: u64 = "sessions",
        /// Ends handed out in the run so far, and acknowledged.
        ended: u64 = "ended",
        acknowledged: u64 = "acknowledged",
    }
    /// The labelled build: `FreeListHeap::owned` after so many churn sessions, and the state it was
    /// read in.
    Reading = "reading" {
        sessions: u64 = "sessions",
        requested: u64 = "requested",
        pages: u64 = "pages",
        payload: u64 = "payload",
        working: u64 = "working",
        writers: u64 = "writers",
        readers: u64 = "readers",
        /// Ends not handed out yet, and handed out but not acknowledged.
        queued: u64 = "queued",
        unacknowledged: u64 = "unacknowledged",
        /// `Coordinator::housekeeping_pending`.
        housekeeping: bool = "housekeeping",
        /// The service was blocked in `SERVICE_NEXT` without a deadline before it was asked.
        quiet: bool = "quiet",
    }
    /// The same again once the labelled program has leaked [`PLANTED_LEAK_BYTES`].
    Planted = "planted" {
        sessions: u64 = "sessions",
        requested: u64 = "requested",
        pages: u64 = "pages",
        payload: u64 = "payload",
        working: u64 = "working",
        writers: u64 = "writers",
        readers: u64 = "readers",
        queued: u64 = "queued",
        unacknowledged: u64 = "unacknowledged",
        housekeeping: bool = "housekeeping",
        quiet: bool = "quiet",
    }
    /// The requests of the churn, or of the real programs, that the service answered as expected.
    Operations = "operations" {
        creates: u64 = "creates",
        writes: u64 = "writes",
        renames: u64 = "renames",
        truncates: u64 = "truncates",
        links: u64 = "links",
        removes: u64 = "removes",
        temporaries: u64 = "temporaries",
        lists: u64 = "lists",
        lookups: u64 = "lookups",
        reads: u64 = "reads",
    }
    /// The real programs.
    Programs = "programs" {
        sessions: u64 = "sessions",
        /// Of them, those that ended with success.
        finished: u64 = "finished",
        /// Times the process table was filled.
        rounds: u64 = "rounds",
        /// The most programs live at once, and the most sessions in the kernel's table.
        most_live: u64 = "most-live",
        most_tracked: u64 = "most-tracked",
    }
    /// The run's session ends, counted when the service has stopped.
    Ends = "ends" {
        handed: u64 = "handed",
        /// Different ends acknowledged.
        acknowledged: u64 = "acknowledged",
        /// Acknowledgements of an end that had one, and of one never handed out.
        twice: u64 = "twice",
        unknown: u64 = "unknown",
    }
    /// The kernel's look at the service's heap when it exits: where the last non-zero 8-byte word
    /// ends, from the heap's start, and the heap's size.
    HeapScan = "heap-scan" {
        end: u64 = "end",
        of: u64 = "of",
    }
}

impl Operations {
    /// What `sessions` of the feeder's churn come to. Every writer creates its file, writes to it
    /// once, removes it, and leaves one temporary behind. Every third renames the file before it
    /// removes it, the next truncates it, and the next makes one temporary more, links it under a
    /// name of its own and removes that name too. Every reader lists part of the folder once, looks
    /// one file up and reads it once.
    pub const fn of_churn(sessions: u64) -> Self {
        let batches = sessions / BATCH_SESSIONS;
        let writers = batches * BATCH_WRITERS;
        let readers = batches * BATCH_READERS;
        let third = writers / 3;
        Self {
            creates: writers,
            writes: writers,
            renames: third,
            truncates: third,
            links: third,
            removes: writers + third,
            temporaries: writers + third,
            lists: readers,
            lookups: readers,
            reads: readers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of the module's documentation, but for the shortened one.
    fn documented() -> impl Iterator<Item = &'static str> {
        include_str!("slatefs_gate_lines.rs")
            .lines()
            .filter_map(|line| line.trim_end().strip_prefix("//! "))
            .filter(|line| line.starts_with(GATE_TAG) && !line.contains(" ... "))
    }

    #[test]
    fn each_documented_line_reads_back_as_written() {
        let mut words = std::vec::Vec::new();
        for text in documented().filter(|line| *line != GATE_PASSED) {
            let line = GateLine::parse(text).unwrap_or_else(|| panic!("{text}"));
            assert_eq!(std::format!("{line}"), text);
            words.push(text.split(' ').nth(1).unwrap());
        }
        assert_eq!(
            words,
            [
                "run",
                "listing",
                "tables",
                "moment",
                "call",
                "groups",
                "progress",
                "reading",
                "operations",
                "programs",
                "ends",
                "heap-scan"
            ]
        );
        assert!(documented().any(|line| line == GATE_PASSED));
    }

    #[test]
    fn a_planted_line_is_a_reading_with_another_word() {
        let reading = documented().find(|line| line.contains("reading")).unwrap();
        let planted = reading.replace("] reading ", "] planted ");
        let line = GateLine::parse(&planted).unwrap();
        assert!(matches!(line, GateLine::Planted(_)));
        assert_eq!(std::format!("{line}"), planted);
    }

    #[test]
    fn a_line_that_is_not_exactly_one_is_none() {
        let good = "[GATE] heap-scan end=16 of=32";
        assert!(GateLine::parse(good).is_some());
        for bad in [
            "",
            "heap-scan end=16 of=32",
            "[GATE] heap-scan end=16",
            "[GATE] heap-scan end=16 of=",
            "[GATE] heap-scan end=16 of=3x",
            "[GATE] heap-scan end=+16 of=32",
            "[GATE] heap-scan end=-1 of=32",
            "[GATE] heap-scan of=32 end=16",
            "[GATE] heap-scan end=16 of=32 ",
            "[GATE] heap-scan end=16 of=32 more=1",
            "[GATE]  heap-scan end=16 of=32",
            "[GATE] heap-scan end=18446744073709551616 of=32",
            "[GATE] listing at=noon names=1",
            "[GATE] unknown end=16 of=32",
            GATE_PASSED,
        ] {
            assert_eq!(GateLine::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_unread_figure_is_not_zero() {
        let line = |cache: &str| {
            let text = std::format!(
                "[GATE] moment at=m1 before=group number=1 writers=1 readers=2 waiting=3 \
                 table-writers=4 table-readers=2 retiring=3 queued=0 cache={cache}"
            );
            let line = GateLine::parse(&text).unwrap();
            assert_eq!(std::format!("{line}"), text);
            MomentState::of(&line).unwrap().cache
        };
        assert_eq!((line("unread"), line("0")), (None, Some(0)));
    }

    #[test]
    fn a_script_reads_back_and_no_other_does() {
        for script in [
            GateScript::Programs,
            GateScript::Feeder { sessions: 256 },
            GateScript::Feeder { sessions: 4096 },
        ] {
            let text = std::format!("{script}");
            assert_eq!(GateScript::parse(text.as_bytes()), Some(script));
        }
        for bad in [
            "",
            "feeder",
            "feeder-",
            "feeder-128",
            "feeder-+256",
            "programs ",
        ] {
            assert_eq!(GateScript::parse(bad.as_bytes()), None, "{bad:?}");
        }
    }

    /// The design's figures.
    #[test]
    fn the_script_adds_up() {
        assert_eq!(ENDED_WRITERS, 959);
        assert_eq!(KEPT_READERS, 960);
        assert_eq!(ended_in_run(CHURN_SESSIONS), 1024 + 1023 + 4096);
        let full = Operations::of_churn(CHURN_SESSIONS);
        assert_eq!((full.creates, full.lists), (3072, 1024));
        assert_eq!(
            (full.renames, full.truncates, full.links),
            (1024, 1024, 1024)
        );
        // What is made in the folder is removed from it.
        assert_eq!(full.creates + full.links, full.removes);
    }
}
