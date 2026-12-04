//! The native command shell (#388, epic #387): a native program that reads command lines from
//! its console session and runs them. Later issues add commands through the [`CommandTable`]
//! without touching the parser.
//!
//! Everything but the syscalls is here and host-testable:
//!
//! - [`parse`]: words, single and double quotes, backslash escapes, `$NAME`, `${NAME}`, `$?`
//!   and `$$`, and the `;` and `&&` separators. A syntax error names its column.
//! - [`shell`]: the shell's state (variables, the last status, history), expansion, and
//!   running a parsed line against the command table.
//! - [`builtins`]: `echo`, `help`, `clear`, `exit`, `set`, `unset`, `history`, `true` and
//!   `false`.
//! - [`files`] (#390): `ls`, `cat`, `touch`, `rm`, `mv`, `cp` and `wc` on the home directory,
//!   and `>` / `>>` from any command into a file there.
//! - [`system`]: `date`, `uptime`, `apps`, `start`, `ps`, `mem`, `resolve`, `fetch` and
//!   `listen` (#391), and `open` (#459), which starts an app with one home file handed to it.
//! - [`ledger`] (#411): `ledger`, what the privacy ledger says each app touched.
//! - [`app`] (#447): `app install`, `app list` and `app remove`, native app packages in the
//!   apps folder.
//! - [`session`]: the console session loop: prompt, read a line, run it, until `exit` or the
//!   end of input.
//!
//! Not a POSIX shell: no pipes, input redirection, job control, globbing or field splitting
//! (#387 non-goals). A name that is no builtin goes to [`Programs`], which starts native programs once
//! #389 lands; until then it is "command not found".

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod builtins;
pub mod files;
pub mod ledger;
pub mod parse;
pub mod programs;
pub mod session;
pub mod shell;
pub mod system;

pub use shell::{Command, CommandTable, Context, NoPrograms, Output, Programs, Shell, Status, Sys};

#[cfg(test)]
mod system_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod app_tests;
#[cfg(test)]
mod files_tests;
#[cfg(test)]
mod ledger_tests;
