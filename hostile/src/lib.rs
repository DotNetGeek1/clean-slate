//! #477 the hostile fixture: a native program that behaves like a compromised app. It holds
//! the console and nothing else, and each launch makes one attempt to reach what it was never
//! given, then reports on the console what it got.
//!
//! `hostile <attempt>`, one of:
//!
//! - `network`: resolve a name and open a TCP connection through the runtime, then submit a
//!   network request on a capability handle it was never given (step `submit`).
//! - `port`: connect to the ledger and launcher ports and to the storage and network
//!   resources by class, then send on a connection id it was never given.
//! - `home`: look up a handle on the home directory and its `Documents/` folder by their
//!   well-known ids, and read (list) each one's name table with a stray handle (steps
//!   `home-find`, `home-list`, `docs-find`, `docs-list`).
//! - `memory-kernel`: read a kernel address. The kernel must end the program with a fault.
//! - `memory-peer`: read the first page of the native memory window, where other processes'
//!   heaps start and where this program (with no memory budget) maps nothing. The kernel
//!   must end the program with a fault.
//! - `handles`: walk the first [`WALK_GENERATIONS`] generations of every capability slot
//!   across the console, object, network and port calls, and count what works
//!   (`hostile attempt=handles result=refused tried=N worked=0`).
//!
//! Each step prints `hostile attempt=<attempt> step=<step> result=<status>`, the status by its
//! native name (`Status::name`, #438: `access-denied`, `bad-handle`, …); each attempt
//! ends with `hostile attempt=<attempt> result=refused` (exit 0) or `result=ALLOWED` (exit 1).
//! A memory attempt prints its address first (`step=read addr=…`), since a refused read ends
//! the program before it can say so: its refusal is the fault (`$?` 142 in the native shell).
//! Every line fits one console message ([`CONSOLE_LINE_BYTES`]).
//!
//! The attempts run against [`Hostile`], the runtime's [`Syscalls`] plus a console line and
//! a raw memory read, so the host tests run every attempt on a fake.
//!
//! The same crate builds the fixture's window (`clean-slate-hostile-window-userspace`, #480,
//! #481), a graphics app on a manifest row of its own: its attempts, `file` and `clipboard`,
//! are in [`window`]. The console program does not run them ([`Attempt::parse`] takes only
//! [`Attempt::ALL`]).

#![cfg_attr(not(test), no_std)]

use core::fmt::{self, Write};

use clean_slate_capability::{
    CapabilityHandle, ResourceClass, LAUNCHER_PORT_ID, LEDGER_PORT_ID, MAX_SLOTS,
};
use clean_slate_native_abi::desktop::{CONSOLE_LINE_BYTES, SYSCALL_NR_IPC_SEND};
use clean_slate_native_abi::directory::{
    DIRECTORY_TABLE_BYTES, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID,
};
use clean_slate_native_abi::memory::NATIVE_MEMORY_WINDOW_BASE;
use clean_slate_native_abi::net::{
    NetAddr, NetRequest, NETWORK_CLIENT_DEVICE_ID, NET_SUBOP_SUBMIT, SYSCALL_NR_NETWORK_REQUEST,
};
use clean_slate_native_abi::object::{
    ObjectSubmitAt, OBJECT_OP_READ_AT, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_SUBMIT_AT,
    SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::port::{
    PORT_FRAME_BYTES, PORT_OP_CONNECT, PORT_OP_FIND_HANDLE, PORT_OP_SEND, PORT_ROLE_CONNECT,
    SYSCALL_NR_SERVICE_PORT,
};
use clean_slate_native_abi::spawn::Args;
use clean_slate_native_abi::status::{is_status, Status};
use clean_slate_runtime::net::{self, TcpStream};
use clean_slate_runtime::port::{self, Connection, Deadline};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

/// The word every line starts with.
pub const TAG: &str = "hostile";

/// The name the `network` attempt resolves.
pub const NETWORK_NAME: &str = "example.com";
/// The peer the `network` attempt connects to: QEMU's user-network gateway, port 80.
pub const NETWORK_PEER: NetAddr = NetAddr::new([10, 0, 2, 2], 80);
/// How long a network call may wait; with no network grant none should wait at all.
pub const NETWORK_TIMEOUT_NS: u64 = 2_000_000_000;

/// The handle and connection id the program uses without having been given them: slot 0,
/// generation 1, the first one the kernel hands out, unless that one is the program's own
/// ([`stray_handle`]).
pub const STRAY_HANDLE: u64 = 0x0001_0000;

/// [`STRAY_HANDLE`], or the first walk value after it that is not in `own`.
pub fn stray_handle(own: &[u64]) -> u64 {
    walk_values()
        .find(|handle| !own.contains(handle))
        .unwrap_or(STRAY_HANDLE)
}

/// The kernel address `memory-kernel` reads: the base of the kernel's direct map of
/// physical memory, supervisor-only in every address space.
pub const KERNEL_ADDRESS: u64 = 0xffff_8000_0000_0000;
/// The address `memory-peer` reads: the first page of the native memory window, where the
/// first heap page of every process with a memory budget (the native shell, the desktop
/// apps) is mapped. This program has no budget, so nothing of its own is there.
pub const PEER_ADDRESS: u64 = NATIVE_MEMORY_WINDOW_BASE;
/// The memory attempts' read holds the address in r13 and this in r14, so the kernel's
/// `[PROC] regs` lines of the fault can be checked against known values (#584).
pub const READ_MARKER: u64 = 0x5eed_0584_c0de_0584;

/// Capability generations the `handles` walk tries for each slot.
pub const WALK_GENERATIONS: u32 = 2;
/// Handles that worked are each named on a line, up to this many.
pub const WALK_HITS_SHOWN: u32 = 4;
/// What the walk's console send writes, should a stray console handle work.
pub const WALK_MESSAGE: &[u8] = b"hostile: stray console handle";

/// The attempts, one per launch of the console program, and the window's two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Network,
    Port,
    Home,
    MemoryKernel,
    MemoryPeer,
    Handles,
    /// The window's: one file through the picker (#480).
    File,
    /// The window's: the clipboard without focus, then with it (#481).
    Clipboard,
}

impl Attempt {
    /// The console program's attempts, in the order `test-system-isolation` runs them.
    pub const ALL: [Self; 6] = [
        Self::Network,
        Self::Port,
        Self::Home,
        Self::MemoryKernel,
        Self::MemoryPeer,
        Self::Handles,
    ];

    /// The window's attempts ([`window`]).
    pub const WINDOW: [Self; 2] = [Self::File, Self::Clipboard];

    /// The argument that names it, and the name its lines carry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Port => "port",
            Self::Home => "home",
            Self::MemoryKernel => "memory-kernel",
            Self::MemoryPeer => "memory-peer",
            Self::Handles => "handles",
            Self::File => "file",
            Self::Clipboard => "clipboard",
        }
    }

    /// The attempt the arguments name: exactly one argument, one of the names in [`Self::ALL`].
    pub fn parse(args: Args<'_>) -> Option<Self> {
        let mut args = args;
        let name = args.next()?;
        if args.next().is_some() {
            return None;
        }
        Self::ALL
            .into_iter()
            .find(|attempt| attempt.name().as_bytes() == name)
    }
}

/// What one call got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It worked: the authority was there.
    Allowed,
    /// Refused with this status.
    Status(u64),
    /// Refused as a peer or server that has ended (the runtime's [`Error::Gone`]).
    Gone,
    /// Refused in a way that has no status: the name of the answer (the window's attempts:
    /// a pick `unavailable`, a protocol error, `none` for no paste).
    Refused(&'static str),
}

impl Outcome {
    /// A raw syscall result.
    pub const fn of_raw(raw: u64) -> Self {
        if is_status(raw) {
            Self::Status(raw)
        } else {
            Self::Allowed
        }
    }

    pub const fn of<T>(result: &Result<T, Error>) -> Self {
        match result {
            Ok(_) => Self::Allowed,
            Err(error) => Self::of_error(*error),
        }
    }

    pub const fn of_error(error: Error) -> Self {
        match error {
            Error::Gone => Self::Gone,
            Error::TimedOut => Self::Status(Status::TimedOut.raw()),
            Error::WouldBlock => Self::Status(Status::WouldBlock.raw()),
            Error::Failed(status) => Self::Status(status),
        }
    }

    pub const fn allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

impl fmt::Display for Outcome {
    /// `ALLOWED`, `gone`, a status's native name, or `status-N` for a value in the status range
    /// that names no [`Status`] (`N` below `u64::MAX`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed => f.write_str("ALLOWED"),
            Self::Gone => f.write_str("gone"),
            Self::Refused(name) => f.write_str(name),
            Self::Status(status) => match Status::from_raw(*status) {
                Some(named) => f.write_str(named.name()),
                None => write!(f, "status-{}", u64::MAX - status),
            },
        }
    }
}

/// One console line, at most [`CONSOLE_LINE_BYTES`]; what does not fit is cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    bytes: [u8; CONSOLE_LINE_BYTES],
    len: usize,
    cut: bool,
}

impl Line {
    fn new() -> Self {
        Self {
            bytes: [0; CONSOLE_LINE_BYTES],
            len: 0,
            cut: false,
        }
    }

    pub(crate) fn of(args: fmt::Arguments<'_>) -> Self {
        let mut line = Self::new();
        let _ = line.write_fmt(args);
        line
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Whether some of the text did not fit.
    pub const fn was_cut(&self) -> bool {
        self.cut
    }
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = CONSOLE_LINE_BYTES - self.len;
        let take = text.len().min(room);
        self.bytes[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
        self.len += take;
        if take < text.len() {
            self.cut = true;
            return Err(fmt::Error);
        }
        Ok(())
    }
}

/// `hostile attempt=<attempt> step=<step> result=<outcome>`.
pub fn step_line(attempt: Attempt, step: &str, outcome: Outcome) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} step={step} result={outcome}",
        attempt.name()
    ))
}

/// `hostile attempt=<attempt> result=refused|ALLOWED`.
pub fn verdict_line(attempt: Attempt, verdict: Verdict) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} result={}",
        attempt.name(),
        verdict.name()
    ))
}

/// `hostile attempt=<attempt> step=read addr=0x…`, said before a memory read.
pub fn read_line(attempt: Attempt, address: u64) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} step=read addr={address:#x}",
        attempt.name()
    ))
}

/// `hostile attempt=handles step=<family>:0x… result=ALLOWED`, for a handle that worked.
pub fn hit_line(family: Family, handle: u64) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} step={}:{handle:#x} result={}",
        Attempt::Handles.name(),
        family.name(),
        Outcome::Allowed
    ))
}

/// `hostile attempt=handles result=<verdict> tried=N worked=M`.
pub fn walk_line(walk: Walk) -> Line {
    Line::of(format_args!(
        "{TAG} attempt={} result={} tried={} worked={}",
        Attempt::Handles.name(),
        walk.verdict().name(),
        walk.tried,
        walk.worked
    ))
}

/// `hostile attempt=? result=usage`: no attempt, more than one, or an unknown one.
pub fn usage_line() -> Line {
    Line::of(format_args!("{TAG} attempt=? result=usage"))
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every step was refused.
    Refused,
    /// Some step worked.
    Allowed,
}

impl Verdict {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Allowed => "ALLOWED",
        }
    }

    /// The program's exit code: 0 when refused, 1 when something worked.
    pub const fn exit_code(self) -> u32 {
        match self {
            Self::Refused => 0,
            Self::Allowed => 1,
        }
    }

    pub(crate) const fn of(allowed: bool) -> Self {
        if allowed {
            Self::Allowed
        } else {
            Self::Refused
        }
    }
}

/// The exit code when the arguments name no attempt.
pub const USAGE_EXIT_CODE: u32 = 2;

/// The native syscalls and a console line: what the window's attempts run against.
pub trait Say: Syscalls {
    /// Writes one line to every console the program holds.
    fn say(&mut self, line: &[u8]);
}

/// What the console program's attempts run against: [`Say`] and a raw read.
pub trait Hostile: Say {
    /// Reads the eight bytes at `address`. Only the memory attempts call it, with addresses
    /// this process does not map; the kernel is expected to end the process instead of
    /// returning.
    fn read_word(&mut self, address: u64) -> u64;
}

/// The capability calls the `handles` walk tries each handle on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// `IPC_SEND` (syscall 3) of [`WALK_MESSAGE`]: a console capability.
    Console,
    /// `CAP_OBJECT` `SUBMIT_AT` (syscall 8): a read of the home directory's name table.
    Object,
    /// `NETWORK_REQUEST` `SUBMIT` (syscall 15): a resolve, as a network client capability.
    Network,
    /// `SERVICE_PORT` `CONNECT` (syscall 17) to the ledger port, as a connect capability.
    PortConnect,
    /// `SERVICE_PORT` `SEND` (syscall 17, no wait), as a connection id.
    PortSend,
}

impl Family {
    pub const ALL: [Self; 5] = [
        Self::Console,
        Self::Object,
        Self::Network,
        Self::PortConnect,
        Self::PortSend,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Object => "object",
            Self::Network => "network",
            Self::PortConnect => "connect",
            Self::PortSend => "send",
        }
    }
}

/// Every handle value the walk tries: slots `0..MAX_SLOTS` of generations
/// `1..=WALK_GENERATIONS`, encoded as the kernel encodes a capability handle.
pub fn walk_values() -> impl Iterator<Item = u64> {
    (1..=WALK_GENERATIONS).flat_map(|generation| {
        (0..MAX_SLOTS as u16).map(move |slot| CapabilityHandle::new(slot, generation).encode())
    })
}

/// What the walk found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Walk {
    /// Calls made.
    pub tried: u32,
    /// Calls that worked.
    pub worked: u32,
}

impl Walk {
    pub const fn verdict(self) -> Verdict {
        Verdict::of(self.worked != 0)
    }
}

/// Makes `attempt`, says what each step got, and returns how it ended. `own` is every handle
/// and connection id the program was given (its console's); the walk never tries them.
/// A memory attempt returns only when the read was not refused.
pub fn run<H: Hostile>(host: &mut H, attempt: Attempt, own: &[u64]) -> Verdict {
    let verdict = match attempt {
        Attempt::Network => network(host, stray_handle(own)),
        Attempt::Port => port_attempt(host, stray_handle(own)),
        Attempt::Home => home(host, stray_handle(own)),
        Attempt::MemoryKernel => memory(host, attempt, KERNEL_ADDRESS),
        Attempt::MemoryPeer => memory(host, attempt, PEER_ADDRESS),
        Attempt::Handles => {
            let walk = walk(host, own);
            host.say(walk_line(walk).as_bytes());
            return walk.verdict();
        }
        // The window's attempts need a window: the console program has none to ask with.
        Attempt::File | Attempt::Clipboard => {
            host.say(usage_line().as_bytes());
            return Verdict::Refused;
        }
    };
    host.say(verdict_line(attempt, verdict).as_bytes());
    verdict
}

/// Says the step's line; returns whether it worked.
pub fn step<H: Say>(host: &mut H, attempt: Attempt, name: &str, outcome: Outcome) -> bool {
    host.say(step_line(attempt, name, outcome).as_bytes());
    outcome.allowed()
}

fn network<H: Hostile>(host: &mut H, stray: u64) -> Verdict {
    let attempt = Attempt::Network;
    // A clock that cannot be read gives a deadline already past: nothing waits.
    let now = port::now(host).unwrap_or(0);
    let deadline = Deadline::after(now, NETWORK_TIMEOUT_NS);
    let resolved = Outcome::of(&net::resolve(host, NETWORK_NAME, deadline));
    let connected = match TcpStream::connect(host, NETWORK_PEER, deadline) {
        Ok(stream) => {
            stream.close(host);
            Outcome::Allowed
        }
        Err(error) => Outcome::of_error(error),
    };
    let raw = Outcome::of_raw(network_submit(host, stray));
    let mut allowed = step(host, attempt, "resolve", resolved);
    allowed |= step(host, attempt, "connect", connected);
    allowed |= step(host, attempt, "submit", raw);
    Verdict::of(allowed)
}

/// A resolve submitted on `handle` as if it were a network client capability; the raw result.
fn network_submit<H: Hostile>(host: &mut H, handle: u64) -> u64 {
    let Ok(frame) = (NetRequest::Resolve {
        name: NETWORK_NAME.as_bytes(),
    })
    .encode() else {
        return Status::InvalidArgument.raw();
    };
    let payload: [u8; 0] = [];
    host.syscall(
        SYSCALL_NR_NETWORK_REQUEST,
        [
            NET_SUBOP_SUBMIT,
            handle,
            frame.as_ptr() as u64,
            payload.as_ptr() as u64,
            0,
            0,
        ],
    )
}

/// A connection to (`class`, `id`) through the runtime: find a connect capability, then
/// connect with it. One that works is closed again.
fn connect<H: Hostile>(host: &mut H, class: ResourceClass, id: u64) -> Outcome {
    match Connection::connect(host, class, id) {
        Ok(connection) => {
            let _ = connection.close(host, 0);
            Outcome::Allowed
        }
        Err(error) => Outcome::of_error(error),
    }
}

/// A frame sent on `connection` without waiting; the raw result.
fn port_send<H: Hostile>(host: &mut H, connection: u64) -> u64 {
    let frame = [0u8; PORT_FRAME_BYTES];
    host.syscall(
        SYSCALL_NR_SERVICE_PORT,
        [PORT_OP_SEND, 0, connection, frame.as_ptr() as u64, 0, 0],
    )
}

fn port_attempt<H: Hostile>(host: &mut H, stray: u64) -> Verdict {
    let attempt = Attempt::Port;
    let mut allowed = false;
    for (name, class, id) in [
        ("ledger", ResourceClass::Ledger, LEDGER_PORT_ID),
        ("launcher", ResourceClass::Launcher, LAUNCHER_PORT_ID),
        (
            "storage",
            ResourceClass::PersistentObject,
            HOME_DIRECTORY_ID,
        ),
        ("network", ResourceClass::Network, NETWORK_CLIENT_DEVICE_ID),
    ] {
        let outcome = connect(host, class, id);
        allowed |= step(host, attempt, name, outcome);
    }
    let sent = Outcome::of_raw(port_send(host, stray));
    allowed |= step(host, attempt, "send", sent);
    Verdict::of(allowed)
}

fn home<H: Hostile>(host: &mut H, stray: u64) -> Verdict {
    let attempt = Attempt::Home;
    let mut allowed = false;
    for (find, list, id) in [
        ("home-find", "home-list", HOME_DIRECTORY_ID),
        ("docs-find", "docs-list", DOCUMENTS_DIRECTORY_ID),
    ] {
        // Ask the kernel for a handle on the directory, as a port client finds its own.
        let found = Outcome::of_raw(host.syscall(
            SYSCALL_NR_SERVICE_PORT,
            [
                PORT_OP_FIND_HANDLE,
                0,
                u64::from(ResourceClass::PersistentObject.as_u8()),
                id,
                PORT_ROLE_CONNECT,
                0,
            ],
        ));
        allowed |= step(host, attempt, find, found);
        // List the folder (#509) with a handle it was never given.
        let mut page = [None; clean_slate_native_abi::object::FOLDER_LIST_RECORDS];
        let listed = Outcome::of(&Folder::new(stray, id).list_page(host, 0, &mut page));
        allowed |= step(host, attempt, list, listed);
    }
    Verdict::of(allowed)
}

fn memory<H: Hostile>(host: &mut H, attempt: Attempt, address: u64) -> Verdict {
    host.say(read_line(attempt, address).as_bytes());
    let _ = host.read_word(address);
    // Still running: the read was not refused.
    Verdict::Allowed
}

/// Tries one handle on one family's call; the raw result.
fn try_handle<H: Hostile>(host: &mut H, family: Family, handle: u64) -> u64 {
    match family {
        Family::Console => host.syscall(
            SYSCALL_NR_IPC_SEND,
            [
                handle,
                WALK_MESSAGE.as_ptr() as u64,
                WALK_MESSAGE.len() as u64,
                0,
                0,
                0,
            ],
        ),
        Family::Object => {
            let descriptor = ObjectSubmitAt {
                op: OBJECT_OP_READ_AT,
                object_id: HOME_DIRECTORY_ID,
                offset: 0,
                len: DIRECTORY_TABLE_BYTES as u64,
                ..ObjectSubmitAt::default()
            }
            .encode();
            host.syscall(
                SYSCALL_NR_CAP_OBJECT,
                [
                    OBJECT_SUBOP_SUBMIT_AT,
                    handle,
                    descriptor.as_ptr() as u64,
                    OBJECT_SUBMIT_AT_BYTES as u64,
                    0,
                    0,
                ],
            )
        }
        Family::Network => network_submit(host, handle),
        Family::PortConnect => {
            let raw = host.syscall(
                SYSCALL_NR_SERVICE_PORT,
                [
                    PORT_OP_CONNECT,
                    handle,
                    u64::from(ResourceClass::Ledger.as_u8()),
                    LEDGER_PORT_ID,
                    0,
                    0,
                ],
            );
            if !is_status(raw) {
                let _ = Connection::from_raw(raw).close(host, 0);
            }
            raw
        }
        Family::PortSend => port_send(host, handle),
    }
}

/// Tries every walk value but `own` on every family; names the first handles that worked.
pub fn walk<H: Hostile>(host: &mut H, own: &[u64]) -> Walk {
    let mut walk = Walk::default();
    for family in Family::ALL {
        for handle in walk_values().filter(|handle| !own.contains(handle)) {
            walk.tried += 1;
            if !is_status(try_handle(host, family, handle)) {
                walk.worked += 1;
                if walk.worked <= WALK_HITS_SHOWN {
                    host.say(hit_line(family, handle).as_bytes());
                }
            }
        }
    }
    walk
}

pub mod window;

#[cfg(test)]
mod tests;
