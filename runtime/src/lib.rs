//! The native runtime (#307): what every native Clean-Slate program links instead of carrying its
//! own copy of the plumbing, and the application API a native app is written against (#452).
//!
//! # Stability
//!
//! Each module says in its first paragraph whether it is **stable** or **unstable**.
//!
//! - **Stable**: an app may rely on it. A change that breaks a caller is called out in the
//!   change that makes it, and the sample apps in `examples/` (built on every PR with `cs build`)
//!   use only stable items.
//! - **Unstable**: public because first-party programs in this repository use it, with no promise
//!   to anyone else. It may change or move with the system service it talks to.
//!
//! What only first-party services may call is behind the `unstable` Cargo feature, so an app
//! that does not enable it cannot reach it: `sys::raw_syscall`, `port::Server` (the serving end
//! of a port), `console::ConsoleFrontEnd` (the console session's front end), `health` (the
//! service health report), `launcher` (asking init to start a row or stop the system),
//! `handover` (staging a file to hand to an app a person starts, #459) and `object_service` (the
//! storage service's wait for work, #550).
//!
//! | Module | Stability | What |
//! |---|---|---|
//! | [`start`] and [`entry!`] | stable | start-up (#451): `_start` and the panic handler around the app's `main`, which gets its launch page |
//! | [`Error`] ([`error`]) | stable | one error type for every call: a peer or server that has ended is [`Error::Gone`] |
//! | [`Kernel`], [`Syscalls`] ([`sys`]) | stable | the running kernel, and the trait every client calls it through so a host test can pass a fake; the syscall numbers themselves are not a contract |
//! | [`console`] | stable: `Console`, `ConsoleStream` reads and writes; unstable: capture, `LiveConsoleStream`, `ConsoleFrontEnd` | console lines (syscall 3) and the console service's streams |
//! | [`heap`] | stable: `RuntimeHeap`, `exit_out_of_memory`, `usage`; unstable: the allocator's parts | a `GlobalAlloc` over the native memory call (syscall 23, #306) |
//! | [`port`] | stable: `Wait`, `Deadline`, `WorkSet`, `Connection`, `now`; unstable: `Server` | service-port connections (syscall 17) and work sets with deadlines (syscall 20) |
//! | [`compositor`] | stable | a compositor client: connect, register buffers, send requests, read events |
//! | [`clock`] | stable | the monotonic clock and the wall clock, when there is one (syscall 24, #308) |
//! | [`storage`] | stable: `Directory`, `Entry`, `Object`, `app_state`; unstable: shared-buffer transfers | offset reads, writes, truncates and commits on persistent objects (syscall 8, #312) |
//! | [`picker`] | stable: `request`, `outcome`, `verified_file`, `handed_over`; unstable: `grant` | the file picker (#458): one file the person picks, for an app with no storage grant; and the file a person handed the app at its start (#459) |
//! | [`net`] | stable: `resolve`, `TcpStream`, `TcpListener`, `UdpSocket`, `tls_exchange`; unstable: `app_stats` | the network service's client (syscalls 14 and 15, #353) |
//! | [`process`] | stable | exit, abort, the ready report and stop notice, starting native programs and waiting for them (#389) |
//! | [`buffer`] | unstable | shared buffers (syscall 16), allocated and mapped as one step |
//! | [`resources`] | unstable | per-process CPU time and memory, the whole system's with the observer grant (syscall 28, #379) |
//! | [`name`] | unstable | SlateFS names (#535): NFC normalisation before a name is sent, pinned to one Unicode version |
//! | [`ledger`] | unstable | the privacy ledger's reader (#407), for the task monitor and the shell |
//! | `health` (feature `unstable`) | unstable | the service health report (syscall 29, #376) and a heartbeat |
//! | `launcher` (feature `unstable`) | unstable | ask init to start a manifest row by name (#237), with a file attached (#459) |
//! | `handover` (feature `unstable`) | unstable | stage the one file a person hands to an app they start (#459), for the native shell and the file picker |
//! | `object_service` (feature `unstable`) | unstable | the storage service's next request or session end, with a deadline (#550) |
//! | `fake`, `fake_spawn` (feature `fake`) | unstable | a host stand-in for the kernel, for clients' host tests |
//!
//! The wire definitions stay in `clean-slate-native-abi` and `clean-slate-graphics`; this crate is
//! the client side of them.

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

pub mod buffer;
pub mod clock;
pub mod compositor;
pub mod console;
pub mod error;
#[cfg(any(test, feature = "unstable"))]
pub mod handover;
#[cfg(any(test, feature = "unstable"))]
pub mod health;
pub mod heap;
#[cfg(any(test, feature = "unstable"))]
pub mod launcher;
pub mod ledger;
pub mod name;
pub mod net;
#[cfg(any(test, feature = "unstable"))]
pub mod object_service;
pub mod picker;
pub mod port;
pub mod process;
pub mod resources;
pub mod start;
pub mod storage;
pub mod sys;

#[cfg(any(test, feature = "fake"))]
pub mod fake;
#[cfg(any(test, feature = "fake"))]
mod fake_net;
#[cfg(any(test, feature = "fake"))]
pub mod fake_spawn;

pub use error::Error;
pub use sys::{Kernel, Syscalls};
