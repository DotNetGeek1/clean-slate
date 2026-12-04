//! #389 native programs a process starts with syscall 30 (`clean_slate_native_abi::spawn`).
//!
//! - [`hello`]: the demo program. It writes `hello:` and its arguments to each console it was
//!   given and exits 0, or, by its first argument, exits with a code, faults or never ends.
//! - [`spawn_probe`]: the `m10-spawn` lane's caller. It starts `hello` in each of those ways,
//!   checks what `WAIT` says, is refused a grant its row does not hold and a program that does
//!   not exist, and last exits with a child still running.
//! - [`greeter`] (#449): the sample app `test-system-apps` installs as a package; no program
//!   table has it.
//!
//! They run against the runtime's [`Syscalls`](clean_slate_runtime::Syscalls), so the host
//! tests run them on the fake kernel.

#![cfg_attr(not(test), no_std)]

pub mod greeter;
pub mod hello;
pub mod spawn_probe;

#[cfg(test)]
mod tests;
