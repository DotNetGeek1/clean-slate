//! The shell's state and the runner: expands each parsed command and looks its name up in the
//! command table, then in [`Programs`].

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;

use clean_slate_runtime::port::WorkSet;
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::Syscalls;

use crate::parse::{self, Part, Simple, Word};

/// A command's exit status, as `$?` reads it.
pub type Status = u8;

/// The status of a syntax error or a builtin's usage error.
pub const STATUS_USAGE: Status = 2;
/// The status when no builtin or program has the name.
pub const STATUS_NOT_FOUND: Status = 127;
/// Lines `history` keeps.
pub const HISTORY_LINES: usize = 100;
/// The prompt `PS1` starts as.
pub const DEFAULT_PROMPT: &str = "$ ";

/// Where command output and error messages go: the console session in the shipped shell. There
/// is no separate error stream.
pub trait Output {
    fn write(&mut self, bytes: &[u8]);

    fn write_str(&mut self, text: &str) {
        self.write(text.as_bytes());
    }
}

impl Output for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// What a command runs with: the shell's state, the kernel, its output and where its error
/// messages go. `err` is the console even when `>` sends `out` to a file; without a
/// redirection both are the console, in the order they were written.
pub struct Context<'a> {
    pub state: &'a mut State,
    pub sys: &'a mut dyn Syscalls,
    pub out: &'a mut dyn Output,
    pub err: &'a mut dyn Output,
    /// The shell's programs, for [`Programs::work_set`].
    pub programs: &'a mut dyn Programs,
}

/// A `&mut dyn Syscalls` as a sized [`Syscalls`], for the runtime's generic calls.
pub struct Sys<'a>(pub &'a mut dyn Syscalls);

impl Syscalls for Sys<'_> {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        self.0.syscall(nr, args)
    }
}

impl Context<'_> {
    /// The kernel, for the runtime's calls: `clock::wall(&mut cx.sys())`.
    pub fn sys(&mut self) -> Sys<'_> {
        Sys(&mut *self.sys)
    }

    /// `nsh: <name>: <message>` and a newline, on `err`.
    pub fn error(&mut self, name: &str, message: &str) {
        self.err.write_str(&format!("nsh: {name}: {message}\n"));
    }
}

/// One of two writers sharing one output, so `out` and `err` can both be the console.
struct Shared<'a, 'b>(&'a RefCell<&'b mut dyn Output>);

impl Output for Shared<'_, '_> {
    fn write(&mut self, bytes: &[u8]) {
        self.0.borrow_mut().write(bytes);
    }
}

/// A redirected command's output, kept up to `limit` bytes: past it the redirection fails
/// rather than cut the file short.
struct Capture {
    bytes: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl Output for Capture {
    fn write(&mut self, bytes: &[u8]) {
        if self.overflowed || self.bytes.len() + bytes.len() > self.limit {
            self.overflowed = true;
            return;
        }
        self.bytes.extend_from_slice(bytes);
    }
}

/// One command a table entry runs. `args[0]` is the command's name.
pub type Run = fn(&mut Context<'_>, &[String]) -> Status;

/// One entry of the command table.
#[derive(Clone, Copy)]
pub struct Command {
    pub name: &'static str,
    /// The arguments, for `help` (`"[status]"`); empty when it takes none.
    pub usage: &'static str,
    pub summary: &'static str,
    pub run: Run,
}

/// The commands the shell knows, as groups of static entries. A later issue adds its commands
/// with one [`CommandTable::register`] call; the first group that names a command wins.
#[derive(Clone, Default)]
pub struct CommandTable {
    groups: Vec<&'static [Command]>,
}

impl CommandTable {
    pub const fn new() -> Self {
        Self { groups: Vec::new() }
    }

    pub fn register(&mut self, commands: &'static [Command]) {
        self.groups.push(commands);
    }

    pub fn find(&self, name: &str) -> Option<&'static Command> {
        self.groups
            .iter()
            .flat_map(|group| group.iter())
            .find(|command| command.name == name)
    }

    /// Every command, in registration order, without the shadowed ones.
    pub fn iter(&self) -> impl Iterator<Item = &'static Command> + '_ {
        self.groups
            .iter()
            .flat_map(|group| group.iter())
            .enumerate()
            .filter(move |(index, command)| {
                self.groups
                    .iter()
                    .flat_map(|group| group.iter())
                    .position(|first| first.name == command.name)
                    == Some(*index)
            })
            .map(|(_, command)| command)
    }
}

/// Native programs the shell can start by name (#389). The shell asks for a name no builtin
/// has; `None` means there is no such program.
///
/// `out` is where the program's output goes when the command redirects it (`hello > f`,
/// #401); `None` leaves it on the terminal. `err` takes the shell's own messages about the
/// program, which stay on the terminal.
pub trait Programs {
    fn run(
        &mut self,
        name: &str,
        args: &[String],
        out: Option<&mut dyn Output>,
        err: &mut dyn Output,
    ) -> Option<Status>;

    /// #644: the shell's work set, for a builtin that must sleep before it asks again (the
    /// `ledger` command, while the audit service is busy); `None` when there is none. A sleep
    /// on it names a bit nothing binds, so it takes no event a program wait is owed.
    fn work_set(&mut self) -> Option<WorkSet> {
        None
    }
}

/// No programs: every unknown name is "command not found".
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrograms;

impl Programs for NoPrograms {
    fn run(
        &mut self,
        _: &str,
        _: &[String],
        _: Option<&mut dyn Output>,
        _: &mut dyn Output,
    ) -> Option<Status> {
        None
    }
}

/// Everything a command may read or change.
pub struct State {
    pub vars: BTreeMap<String, String>,
    /// `$?`.
    pub status: Status,
    /// `$$`.
    pub pid: u64,
    pub history: VecDeque<String>,
    /// How many lines were ever added to the history: the number of the newest one.
    pub history_count: usize,
    pub commands: CommandTable,
    /// Set by `exit`: the shell stops after the current command.
    pub exit: Option<Status>,
    /// The home directory the file commands and `>` work in (#390), when the shell's row
    /// holds it.
    pub home: Option<Folder>,
    /// The apps folder `app` installs packages into (#447), when the shell's row holds
    /// `Grant::AppInstaller`.
    pub apps: Option<Folder>,
}

impl State {
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    pub fn set_var(&mut self, name: &str, value: &str) {
        self.vars.insert(name.to_string(), value.to_string());
    }

    fn remember(&mut self, line: &str) {
        if self.history.len() == HISTORY_LINES {
            self.history.pop_front();
        }
        self.history.push_back(line.to_string());
        self.history_count += 1;
    }

    fn expand(&self, word: &Word) -> String {
        let mut text = String::new();
        for part in &word.parts {
            match part {
                Part::Literal(literal) => text.push_str(literal),
                Part::Var(name) => text.push_str(self.var(name).unwrap_or("")),
                Part::Status => text.push_str(&self.status.to_string()),
                Part::Pid => text.push_str(&self.pid.to_string()),
            }
        }
        text
    }
}

pub struct Shell<P: Programs = NoPrograms> {
    pub state: State,
    pub programs: P,
}

impl Shell<NoPrograms> {
    /// A shell with the core builtins and no programs.
    pub fn new(pid: u64) -> Self {
        Self::with_programs(pid, NoPrograms)
    }
}

impl<P: Programs> Shell<P> {
    pub fn with_programs(pid: u64, programs: P) -> Self {
        let mut commands = CommandTable::new();
        commands.register(crate::builtins::CORE);
        commands.register(crate::files::FILES);
        let mut vars = BTreeMap::new();
        vars.insert("PS1".to_string(), DEFAULT_PROMPT.to_string());
        Self {
            state: State {
                vars,
                status: 0,
                pid,
                history: VecDeque::new(),
                history_count: 0,
                commands,
                exit: None,
                home: None,
                apps: None,
            },
            programs,
        }
    }

    /// The prompt: `$PS1`, or nothing when it is unset.
    pub fn prompt(&self) -> &str {
        self.state.var("PS1").unwrap_or("")
    }

    /// The status `exit` asked for, once it has.
    pub fn exit_requested(&self) -> Option<Status> {
        self.state.exit
    }

    /// Runs one input line: adds it to the history, parses it and runs its chains. Returns the
    /// last status, which is also `$?` from now on.
    pub fn run_line(&mut self, line: &str, sys: &mut dyn Syscalls, out: &mut dyn Output) -> Status {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            return self.state.status;
        }
        self.state.remember(line);
        let script = match parse::parse(line) {
            Ok(script) => script,
            Err(error) => {
                out.write_str(&format!("nsh: {error}\n"));
                self.state.status = STATUS_USAGE;
                return STATUS_USAGE;
            }
        };
        for chain in &script.chains {
            for (index, command) in chain.commands.iter().enumerate() {
                if index > 0 && self.state.status != 0 {
                    break;
                }
                let status = self.run_command(command, sys, out);
                self.state.status = status;
                if self.state.exit.is_some() {
                    return status;
                }
            }
        }
        self.state.status
    }

    fn run_command(
        &mut self,
        command: &Simple,
        sys: &mut dyn Syscalls,
        out: &mut dyn Output,
    ) -> Status {
        let words = &command.words;
        // A command made only of `NAME=value` words sets those variables.
        if command.redirect.is_none() && words.iter().all(|word| word.assignment_name().is_some()) {
            for word in words {
                let text = self.state.expand(word);
                if let Some((name, value)) = text.split_once('=') {
                    self.state.set_var(name, value);
                }
            }
            return 0;
        }
        let args: Vec<String> = words
            .iter()
            .filter_map(|word| {
                let text = self.state.expand(word);
                // An unquoted expansion to nothing is no word at all.
                (word.quoted || !text.is_empty()).then_some(text)
            })
            .collect();
        let Some(redirect) = &command.redirect else {
            let console = RefCell::new(out);
            return self.run_args(
                &args,
                sys,
                &mut Shared(&console),
                &mut Shared(&console),
                false,
            );
        };
        let target = self.state.expand(&redirect.target);
        let file = match crate::files::RedirectFile::open(
            self.state.home,
            sys,
            &target,
            redirect.append,
        ) {
            Ok(file) => file,
            Err(message) => {
                out.write_str(&format!("nsh: {target}: {message}\n"));
                return 1;
            }
        };
        let mut capture = Capture {
            bytes: Vec::new(),
            limit: file.room(),
            overflowed: false,
        };
        let status = self.run_args(&args, sys, &mut capture, out, true);
        if capture.overflowed {
            out.write_str(&format!("nsh: {target}: {}\n", crate::files::TOO_LARGE));
            return 1;
        }
        match file.finish(sys, &capture.bytes) {
            Ok(()) => status,
            Err(message) => {
                out.write_str(&format!("nsh: {target}: {message}\n"));
                1
            }
        }
    }

    fn run_args(
        &mut self,
        args: &[String],
        sys: &mut dyn Syscalls,
        out: &mut dyn Output,
        err: &mut dyn Output,
        redirected: bool,
    ) -> Status {
        let Some(name) = args.first() else {
            return 0;
        };
        if let Some(command) = self.state.commands.find(name) {
            let mut context = Context {
                state: &mut self.state,
                sys,
                out,
                err,
                programs: &mut self.programs,
            };
            return (command.run)(&mut context, args);
        }
        // A program writes to the terminal itself unless its output is redirected.
        let program_out = redirected.then_some(out);
        match self.programs.run(name, &args[1..], program_out, err) {
            Some(status) => status,
            None => {
                err.write_str(&format!("nsh: {name}: command not found\n"));
                STATUS_NOT_FOUND
            }
        }
    }
}
