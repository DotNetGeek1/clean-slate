//! `cs run` (#454): reading the guest's serial output.
//!
//! COM1 carries every line of the guest: the kernel's own records (`[KERN]`, `[SVC ]`,
//! `[SPWN]`, ...), each process's console lines, which the kernel labels with the writer's
//! pid (`[IPC ] console pid=N: text` for a console capability, `[CON ] pid=N: text` for a
//! console stream through the console service), and the kernel's echo of what `cs` types,
//! which continues the shell's prompt line. [`Watch`] takes complete lines one at a time and
//! says what happened:
//!
//! 1. **Boot**: the serial shell's `[NSH ] ready home=on` gives the shell's pid.
//! 2. **Install**: `cs` types [`install_line`]; the shell answers `cs-run-install=<$?>` after
//!    `app install`, and its `nsh: app: ...` lines say why when that is not 0.
//! 3. **Run**: `cs` types [`run_line`]. The kernel's `[SPWN] start package=NAME ... pid=X
//!    parent=<shell>` gives the app's pid; from then on the console lines labelled `pid=X` are
//!    the app's, and only those are printed. `[SPWN] child pid=X ended <status>` is how it
//!    ended; a refused start is the kernel's `[SPWN] package refused parent=<shell>
//!    package=NAME reason=...`. The shell's `cs-run-status=<$?>` ends the run.
//!
//! A kernel record with `[FAIL]` in it, or init's death, is a guest failure at any point. A
//! console line is never read as one: an app may print anything.

use clean_slate_native_abi::console::{CONSOLE_LINE_TAG, IPC_CONSOLE_LINE_PREFIX};
use clean_slate_native_abi::spawn::ChildStatus;

/// What the shell prints after `app install`: `cs-run-install=<$?>`.
pub const INSTALL_MARK: &str = "cs-run-install=";
/// What the shell prints after the app: `cs-run-status=<$?>`.
pub const STATUS_MARK: &str = "cs-run-status=";
/// Console lines from processes not yet known to be the app, kept until the app's start line
/// names its pid (the app may write before the kernel logs its start).
const PENDING_MAX: usize = 256;

/// The line `cs` types to install the package `NAME.csapp` from home, allowing `allow`
/// (`none`, or grant names joined by commas) and pinned to its hash.
pub fn install_line(name: &str, allow: &str, sha256: &str) -> String {
    format!("app install {name}.csapp --allow {allow} --sha256 {sha256}; echo {INSTALL_MARK}$?")
}

/// The line `cs` types to start the installed app.
pub fn run_line(name: &str) -> String {
    format!("{name}; echo {STATUS_MARK}$?")
}

/// The pid and text of a console line, or `None` for any other line.
pub fn console_line(line: &str) -> Option<(u64, &str)> {
    let line = line.trim_end_matches(['\r', '\n']);
    let tagged = format!("{CONSOLE_LINE_TAG}pid=");
    let starts = [IPC_CONSOLE_LINE_PREFIX, tagged.as_str()]
        .into_iter()
        .filter_map(|prefix| line.find(prefix).map(|at| at + prefix.len()))
        .min()?;
    let rest = &line[starts..];
    let (pid, text) = rest.split_once(": ").or_else(|| {
        // A line that is only the label: the text is empty.
        rest.strip_suffix(':').map(|pid| (pid, ""))
    })?;
    Some((pid.parse().ok()?, text))
}

/// The value of ` key=value` in a kernel record.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let want = format!(" {key}=");
    let at = line.find(&want)? + want.len();
    line[at..].split_whitespace().next()
}

/// `Exited(0)`, `Faulted(14)` or `Stopped`, as the kernel prints a child's end.
pub fn parse_ended(text: &str) -> Option<ChildStatus> {
    let text = text.trim();
    if text == "Stopped" {
        return Some(ChildStatus::Stopped);
    }
    let number = |prefix: &str| {
        text.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
    };
    if let Some(code) = number("Exited(") {
        return code.parse().ok().map(ChildStatus::Exited);
    }
    number("Faulted(")
        .and_then(|vector| vector.parse().ok())
        .map(ChildStatus::Faulted)
}

/// `cs run`'s exit code for an app that ended with `status`, as the native shell's `$?`: an
/// exit code's low byte, `128 + vector` (at most 255) for a fault, 143 when it was stopped.
pub fn exit_code(status: ChildStatus) -> u8 {
    match status {
        ChildStatus::Running => 0,
        ChildStatus::Exited(code) => (code & 0xff) as u8,
        ChildStatus::Faulted(vector) => 128u8.saturating_add(vector),
        ChildStatus::Stopped => 143,
    }
}

/// The failure a kernel record reports, if it reports one.
fn guest_failure(line: &str) -> Option<String> {
    let line = line.trim_end_matches(['\r', '\n']);
    if let Some(at) = line.find("[FAIL]") {
        return Some(line[at..].to_owned());
    }
    let died = line.find("[KERN] init pid=")?;
    line[died..]
        .contains(" died")
        .then(|| line[died..].to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Booting,
    Installing,
    Running,
    Done,
}

/// What one line meant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The serial shell is ready with its home directory: install now.
    ShellReady { pid: u64 },
    /// The serial shell came up without a home directory, so it cannot read the package.
    ShellWithoutHome { pid: u64 },
    /// `app install` succeeded: start the app now.
    Installed,
    /// `app install` failed with `status`; `said` is what the shell printed as errors.
    InstallFailed { status: u32, said: Vec<String> },
    /// The kernel started the app as `pid`.
    AppStarted { pid: u64 },
    /// One console line of the app.
    AppLine(String),
    /// The kernel reported how the app ended.
    AppEnded(ChildStatus),
    /// The shell is back after the app: the run is over.
    RunDone { status: u32 },
    /// The guest failed: a `[FAIL]` record or init's death.
    GuestFailed(String),
}

/// How the run ended, once [`Event::RunDone`] has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The app ran and ended with this exit code.
    Ran(u8),
    /// The kernel refused to start the app for a grant (`reason=...` onwards of its record).
    GrantRefused(String),
    /// The kernel refused to start the app for another reason, or its load failed.
    StartRefused(String),
    /// The shell started nothing: what it said, if anything.
    NotStarted(Vec<String>),
}

/// The kernel's refusal reasons that are about grants.
const GRANT_REASONS: [&str; 4] = [
    "grant-not-allowed",
    "parent-lacks-grant",
    "grant-unsupported",
    "console-client-and-session",
];

/// Follows one `cs run` boot through its serial lines.
#[derive(Clone, Debug)]
pub struct Watch {
    name: String,
    phase: Phase,
    shell: Option<u64>,
    app: Option<u64>,
    ended: Option<ChildStatus>,
    refusal: Option<String>,
    said: Vec<String>,
    pending: Vec<(u64, String)>,
}

impl Watch {
    /// A watch for the app whose package name is `name`.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            phase: Phase::Booting,
            shell: None,
            app: None,
            ended: None,
            refusal: None,
            said: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// The serial shell's pid, once it is ready.
    pub fn shell(&self) -> Option<u64> {
        self.shell
    }

    /// Takes one complete line (with or without its line end) and returns what it meant.
    pub fn line(&mut self, line: &str) -> Vec<Event> {
        let Some((pid, text)) = console_line(line) else {
            return self.kernel_record(line);
        };
        match self.phase {
            Phase::Booting => match text.strip_prefix("[NSH ] ready ") {
                Some(rest) if rest.split_whitespace().any(|word| word == "home=on") => {
                    self.shell = Some(pid);
                    self.phase = Phase::Installing;
                    vec![Event::ShellReady { pid }]
                }
                Some(_) => vec![Event::ShellWithoutHome { pid }],
                None => Vec::new(),
            },
            Phase::Installing if Some(pid) == self.shell => {
                match text.strip_prefix(INSTALL_MARK).and_then(|n| n.parse().ok()) {
                    Some(0) => {
                        self.said.clear();
                        self.phase = Phase::Running;
                        vec![Event::Installed]
                    }
                    Some(status) => {
                        self.phase = Phase::Done;
                        vec![Event::InstallFailed {
                            status,
                            said: std::mem::take(&mut self.said),
                        }]
                    }
                    None => {
                        self.note(text);
                        Vec::new()
                    }
                }
            }
            Phase::Running if Some(pid) == self.shell => {
                match text.strip_prefix(STATUS_MARK).and_then(|n| n.parse().ok()) {
                    Some(status) => {
                        self.phase = Phase::Done;
                        vec![Event::RunDone { status }]
                    }
                    None => {
                        self.note(text);
                        Vec::new()
                    }
                }
            }
            Phase::Running if Some(pid) == self.app => vec![Event::AppLine(text.to_owned())],
            Phase::Running if self.app.is_none() => {
                if self.pending.len() < PENDING_MAX {
                    self.pending.push((pid, text.to_owned()));
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Keeps the shell's error lines (`nsh: ...`) for the error message.
    fn note(&mut self, text: &str) {
        if text.starts_with("nsh: ") && self.said.len() < 16 {
            self.said.push(text.to_owned());
        }
    }

    fn kernel_record(&mut self, line: &str) -> Vec<Event> {
        if self.phase == Phase::Done {
            return Vec::new();
        }
        if let Some(failure) = guest_failure(line) {
            self.phase = Phase::Done;
            return vec![Event::GuestFailed(failure)];
        }
        if self.phase != Phase::Running {
            return Vec::new();
        }
        let line = line.trim_end_matches(['\r', '\n']);
        let Some(at) = line.find("[SPWN] ") else {
            return Vec::new();
        };
        let record = &line[at..];
        let shell = self.shell.map(|pid| pid.to_string());
        let ours = field(record, "parent") == shell.as_deref()
            && field(record, "package") == Some(self.name.as_str());
        if ours && record.starts_with("[SPWN] start package=") {
            let Some(pid) = field(record, "pid").and_then(|pid| pid.parse().ok()) else {
                return Vec::new();
            };
            self.app = Some(pid);
            let mut events = vec![Event::AppStarted { pid }];
            events.extend(
                std::mem::take(&mut self.pending)
                    .into_iter()
                    .filter(|(from, _)| *from == pid)
                    .map(|(_, text)| Event::AppLine(text)),
            );
            return events;
        }
        if ours
            && (record.starts_with("[SPWN] package refused ")
                || record.starts_with("[SPWN] package load "))
        {
            let detail = record
                .find(" reason=")
                .map_or(record, |at| &record[at + 1..]);
            self.refusal = Some(detail.to_owned());
            return Vec::new();
        }
        if let (Some(app), Some(rest)) = (self.app, record.strip_prefix("[SPWN] child pid=")) {
            let want = format!("{app} ended ");
            if let Some(status) = rest.strip_prefix(&want).and_then(parse_ended) {
                self.ended = Some(status);
                return vec![Event::AppEnded(status)];
            }
        }
        Vec::new()
    }

    /// How the run ended, given the shell's `$?` after it.
    pub fn outcome(&self, status: u32) -> Outcome {
        if self.app.is_some() {
            return Outcome::Ran(match self.ended {
                Some(ended) => exit_code(ended),
                None => (status & 0xff) as u8,
            });
        }
        match &self.refusal {
            Some(detail)
                if GRANT_REASONS
                    .iter()
                    .any(|reason| field(&format!(" {detail}"), "reason") == Some(*reason)) =>
            {
                Outcome::GrantRefused(detail.clone())
            }
            Some(detail) => Outcome::StartRefused(detail.clone()),
            None => Outcome::NotStarted(self.said.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The fixtures are lines of a real `cs run` of a fresh `cs new demo` on the default image
    // (`<target>/cs-run/demo/serial.log`), cut down to the lines around the ones the watch reads.
    // The serial shell is pid 5 and the app pid 7 there.

    /// The boot as far as the serial shell's prompt.
    const BOOT: &str = "\
[KERN] boot profile=base
[IPC ] console pid=1: [INIT] boot profile=base
[CAP ] object grant holder=6 object=5177344 rights=read|write|directory
[SVC ] launch service=21760 pid=6 gen=1
[SVC ] ready service=21504 pid=5 gen=1 source=live-instance kernel-observed block-write-requests=0 service-reported detail=0x0
[IPC ] console pid=1: [SUP ] service=21760 state=1 pid=6 gen=1
[IPC ] console pid=5: [NSH ] ready home=on
[IPC ] console pid=1: [HLTH] service=21504 healthy gen=1
[IPC ] console pid=1: [INIT] service=21504 ready gen=1
[CON ] pid=5: $
";

    /// `app install`: the kernel's echo of the typed line, cut where other records came in and
    /// without the shell's pid because the prompt line had been ended, then the shell's answer.
    const INSTALL: &str = "\
[BLK ] request op=flush id=42
[CON ] app install demo.csapp --allow Console --sha256 a000a3723f88b4d4d7a1035db4991d7a412518069a2baedad1867b8bbb54fee6; echo cs-run-in
[BLK ] completion id=42 status=ok
[CON ] stall=$?
[CAP ] object allowed holder=5 object=9223372036854775813 op=read-at
[IPC ] console pid=6: [ADT ] #58 5 read file 0x4d0000 app=0x5400
[CON ] pid=5: demo 0.1.0 asks for: Console
[CON ] pid=5: sha256: a000a3723f88b4d4d7a1035db4991d7a412518069a2baedad1867b8bbb54fee6
[CON ] pid=5: memory: heap 0 pages (0 KiB), stack 16 pages (64 KiB)
[CON ] pid=5: allowed: Console
[CON ] pid=5: denied: none
[CON ] pid=5: installed demo as program 0x8000
[CON ] pid=5: cs-run-install=0
";

    fn feed(watch: &mut Watch, text: &str) -> Vec<Event> {
        text.lines().flat_map(|line| watch.line(line)).collect()
    }

    fn installed(watch: &mut Watch) {
        assert_eq!(feed(watch, BOOT), [Event::ShellReady { pid: 5 }]);
        assert_eq!(feed(watch, INSTALL), [Event::Installed]);
    }

    #[test]
    fn console_lines_carry_the_writers_pid() {
        assert_eq!(
            console_line("[IPC ] console pid=7: demo: hello\r\n"),
            Some((7, "demo: hello"))
        );
        assert_eq!(console_line("[CON ] pid=6: $ "), Some((6, "$ ")));
        assert_eq!(console_line("[CON ] pid=6:"), Some((6, "")));
        assert_eq!(console_line("[SPWN] child pid=7 ended Exited(0)"), None);
        assert_eq!(console_line("[CON ] ls"), None);
        assert_eq!(console_line("[IPC ] console pid=x: y"), None);
    }

    #[test]
    fn ends() {
        assert_eq!(parse_ended("Exited(0)"), Some(ChildStatus::Exited(0)));
        assert_eq!(parse_ended("Exited(300)"), Some(ChildStatus::Exited(300)));
        assert_eq!(parse_ended("Faulted(14)"), Some(ChildStatus::Faulted(14)));
        assert_eq!(parse_ended("Stopped"), Some(ChildStatus::Stopped));
        assert_eq!(parse_ended("Running"), None);
        assert_eq!(parse_ended("Exited(x)"), None);
        assert_eq!(exit_code(ChildStatus::Exited(300)), 44);
        assert_eq!(exit_code(ChildStatus::Faulted(14)), 142);
        assert_eq!(exit_code(ChildStatus::Faulted(200)), 255);
        assert_eq!(exit_code(ChildStatus::Stopped), 143);
    }

    #[test]
    fn typed_lines() {
        assert_eq!(
            install_line("demo", "Console", "ab12"),
            "app install demo.csapp --allow Console --sha256 ab12; echo cs-run-install=$?"
        );
        assert_eq!(run_line("demo"), "demo; echo cs-run-status=$?");
    }

    #[test]
    fn a_run_prints_only_the_apps_lines_and_its_exit_code() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        let run = "\
[CON ] pid=5: $ demo; echo cs-run-status=$?
[SPWN] start package=demo program=32768 pid=7 parent=5 grants=0x1 matches-manifest=1
[IPC ] console pid=7: demo: hello
[IPC ] console pid=1: [INIT] usage rows=6 init=1 compositor=0 init-cpu-grew=1
[PROC] exit pid=7
[SPWN] child pid=7 ended Exited(0)
[CAP ] net released holder=7 count=0
[CON ] pid=5: cs-run-status=0
";
        assert_eq!(
            feed(&mut watch, run),
            [
                Event::AppStarted { pid: 7 },
                Event::AppLine("demo: hello".into()),
                Event::AppEnded(ChildStatus::Exited(0)),
                Event::RunDone { status: 0 },
            ]
        );
        assert_eq!(watch.outcome(0), Outcome::Ran(0));
        // Nothing after the run counts, not even a failure.
        assert!(watch.line("[FAIL] late").is_empty());
    }

    #[test]
    fn a_line_written_before_the_start_record_is_kept_for_the_app() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        let run = "\
[CON ] pid=9: someone else
[IPC ] console pid=7: demo: early
[SPWN] start package=demo program=32768 pid=7 parent=5 grants=0x1 matches-manifest=1
[CON ] pid=7: demo: via the console service
";
        assert_eq!(
            feed(&mut watch, run),
            [
                Event::AppStarted { pid: 7 },
                Event::AppLine("demo: early".into()),
                Event::AppLine("demo: via the console service".into()),
            ]
        );
    }

    #[test]
    fn a_start_of_another_package_or_parent_is_not_the_apps() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        let run = "\
[SPWN] start package=demo2 program=32769 pid=8 parent=5 grants=0x1 matches-manifest=1
[SPWN] start package=demo program=32768 pid=9 parent=12 grants=0x1 matches-manifest=1
[IPC ] console pid=8: not ours
";
        assert!(feed(&mut watch, run).is_empty());
    }

    #[test]
    fn a_refused_grant_is_the_kernels_refusal() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        // From a real run with `--allow none`.
        let run = "\
[CON ] pid=5: $ demo; echo cs-run-status=$?
[SPWN] package refused parent=5 package=demo reason=grant-not-allowed detail=GrantNotAllowed { missing: 2, program: 32768 }
[CON ] pid=5: nsh: demo: permission denied
[CON ] pid=5: cs-run-status=126
";
        assert_eq!(feed(&mut watch, run), [Event::RunDone { status: 126 }]);
        assert_eq!(
            watch.outcome(126),
            Outcome::GrantRefused(
                "reason=grant-not-allowed detail=GrantNotAllowed { missing: 2, program: 32768 }"
                    .into()
            )
        );
    }

    #[test]
    fn a_grant_the_shell_cannot_pass_is_a_refused_grant_too() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        watch.line(
            "[SPWN] package refused parent=5 package=demo reason=parent-lacks-grant missing=0x4",
        );
        assert_eq!(
            watch.outcome(126),
            Outcome::GrantRefused("reason=parent-lacks-grant missing=0x4".into())
        );
    }

    #[test]
    fn other_refusals_and_failed_loads() {
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        watch.line("[SPWN] package refused parent=5 package=demo reason=heap-too-large detail=HeapTooLarge");
        assert_eq!(
            watch.outcome(126),
            Outcome::StartRefused("reason=heap-too-large detail=HeapTooLarge".into())
        );
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        watch.line("[SPWN] package load timed out parent=5 package=demo");
        assert_eq!(
            watch.outcome(126),
            Outcome::StartRefused("[SPWN] package load timed out parent=5 package=demo".into())
        );
    }

    #[test]
    fn a_shell_command_of_the_apps_name_starts_nothing() {
        let mut watch = Watch::new("ls");
        installed_as(&mut watch, "ls");
        let run = "\
[CON ] pid=5: $ ls; echo cs-run-status=$?
[CON ] pid=5: 4120  ls.csapp
[CON ] pid=5: cs-run-status=0
";
        assert_eq!(feed(&mut watch, run), [Event::RunDone { status: 0 }]);
        assert_eq!(watch.outcome(0), Outcome::NotStarted(Vec::new()));
    }

    fn installed_as(watch: &mut Watch, name: &str) {
        feed(watch, BOOT);
        let line = format!("[CON ] pid=5: {INSTALL_MARK}0\n");
        assert_eq!(feed(watch, &line), [Event::Installed], "{name}");
    }

    #[test]
    fn a_failed_install_says_why() {
        let mut watch = Watch::new("demo");
        feed(&mut watch, BOOT);
        let install = "\
[CON ] pid=5: $ app install demo.csapp --allow Console --sha256 ab; echo cs-run-install=$?
[CON ] pid=5: nsh: app: demo: the apps folder already holds demo; remove it first (app remove demo)
[CON ] pid=7: nsh: from another shell
[CON ] pid=5: cs-run-install=1
";
        assert_eq!(
            feed(&mut watch, install),
            [Event::InstallFailed {
                status: 1,
                said: vec![
                    "nsh: app: demo: the apps folder already holds demo; remove it first (app remove demo)".into()
                ]
            }]
        );
    }

    #[test]
    fn the_echo_of_the_typed_line_is_not_the_answer() {
        let mut watch = Watch::new("demo");
        feed(&mut watch, BOOT);
        assert!(watch
            .line("[CON ] pid=5: $ app install demo.csapp --allow none --sha256 ab; echo cs-run-install=$?")
            .is_empty());
        assert!(watch.line("[CON ] stall=$?").is_empty());
        assert!(watch.line("[CON ] pid=5: cs-run-install=x").is_empty());
    }

    #[test]
    fn a_shell_without_home_and_guest_failures() {
        let mut watch = Watch::new("demo");
        assert_eq!(
            watch.line("[IPC ] console pid=6: [NSH ] ready home=off"),
            [Event::ShellWithoutHome { pid: 6 }]
        );
        assert_eq!(watch.shell(), None);
        assert_eq!(
            watch.line("[KERN] init pid=1 died: Faulted(14)"),
            [Event::GuestFailed(
                "[KERN] init pid=1 died: Faulted(14)".into()
            )]
        );
        let mut watch = Watch::new("demo");
        assert_eq!(
            watch.line("junk[FAIL] virtio block transport failed\r"),
            [Event::GuestFailed(
                "[FAIL] virtio block transport failed".into()
            )]
        );
        // An app may print anything on its console.
        let mut watch = Watch::new("demo");
        installed(&mut watch);
        watch.line(
            "[SPWN] start package=demo program=32768 pid=7 parent=5 grants=0x1 matches-manifest=1",
        );
        assert_eq!(
            watch.line("[IPC ] console pid=7: [FAIL] my own test"),
            [Event::AppLine("[FAIL] my own test".into())]
        );
    }
}
