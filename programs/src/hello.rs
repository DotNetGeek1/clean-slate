//! `hello [--exit N | --fault | --hang | --spin MS] [words...]`.

use clean_slate_native_abi::spawn::{Args, SpawnGrants};
use clean_slate_runtime::console::{Console, ConsoleStream};
use clean_slate_runtime::port::Deadline;
use clean_slate_runtime::Syscalls;

/// The longest line `hello` writes; the rest of its arguments are cut.
pub const HELLO_LINE_MAX: usize = 120;

/// What `hello` does after writing, if anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hello {
    /// Exit with this code.
    Exit(u32),
    /// Fault (`ud2`, vector 6).
    Fault,
    /// Never end; only the parent's stop or its exit ends it.
    Hang,
    /// Keep the CPU busy for this many milliseconds, then exit 0 (#392: a busy native
    /// process for the task monitor's lane). The busy loop runs with RFLAGS.DF set (#421), so
    /// the kernel's interrupt entry must clear it.
    Spin(u64),
}

/// What the first argument asks for. `--exit` with a missing or bad number is a plain exit.
pub fn mode(args: Args<'_>) -> Hello {
    let mut args = args;
    match args.next() {
        Some(b"--exit") => Hello::Exit(args.next().and_then(parse_u32).unwrap_or(0)),
        Some(b"--fault") => Hello::Fault,
        Some(b"--hang") => Hello::Hang,
        Some(b"--spin") => Hello::Spin(
            args.next()
                .and_then(parse_u32)
                .map_or(0, |ms| u64::from(ms.min(MAX_SPIN_MS))),
        ),
        _ => Hello::Exit(0),
    }
}

/// The longest `--spin`, so a typo cannot hold a CPU for hours.
pub const MAX_SPIN_MS: u32 = 60_000;

fn parse_u32(text: &[u8]) -> Option<u32> {
    core::str::from_utf8(text).ok()?.parse().ok()
}

/// `hello:` and the arguments, one space apart, into `out`; returns the length.
pub fn line(args: Args<'_>, out: &mut [u8; HELLO_LINE_MAX]) -> usize {
    let mut len = 0;
    let mut push = |bytes: &[u8], len: &mut usize| {
        let room = HELLO_LINE_MAX - *len;
        let take = bytes.len().min(room);
        out[*len..*len + take].copy_from_slice(&bytes[..take]);
        *len += take;
    };
    push(b"hello:", &mut len);
    for arg in args {
        push(b" ", &mut len);
        push(arg, &mut len);
    }
    len
}

/// Writes the line to the kernel console when `console` is given, and to a console stream
/// when `grants` holds a console port grant. Returns what to do next.
pub fn run<S: Syscalls>(
    sys: &mut S,
    args: Args<'_>,
    console: Option<Console>,
    grants: SpawnGrants,
) -> Hello {
    let mut text = [0u8; HELLO_LINE_MAX];
    let len = line(args.clone(), &mut text);
    if let Some(console) = console {
        console.write(sys, &text[..len]);
    }
    if grants.contains(SpawnGrants::CONSOLE_SESSION) || grants.contains(SpawnGrants::CONSOLE_CLIENT)
    {
        if let Ok(stream) = ConsoleStream::connect(sys) {
            let _ = stream.write(sys, &text[..len], Deadline::NEVER);
            let _ = stream.write(sys, b"\n", Deadline::NEVER);
            // Writes are queued on the connection, and an exit tears the connection down with
            // whatever the service has not read yet. The service answers requests in order, so
            // the answer to a non-blocking read means both writes were shown.
            let mut sync = [0u8; 1];
            let _ = stream.try_read(sys, &mut sync);
        }
    }
    mode(args)
}
