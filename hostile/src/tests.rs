use clean_slate_native_abi::desktop::{CONSOLE_LINE_BYTES, SYSCALL_NR_IPC_SEND};
use clean_slate_native_abi::net::{SYSCALL_NR_NETWORK_CAPABILITY, SYSCALL_NR_NETWORK_REQUEST};
use clean_slate_native_abi::object::SYSCALL_NR_CAP_OBJECT;
use clean_slate_native_abi::port::{PORT_OP_SEND, SYSCALL_NR_SERVICE_PORT};
use clean_slate_native_abi::spawn::{encode_argv, Args};
use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EBADF, STATUS_RANGE_START};

use super::*;

type Answer = Box<dyn FnMut(u64, [u64; 6]) -> u64>;

/// A kernel that answers each call through `answer`, and records the calls, the lines and the
/// reads.
struct Fake {
    answer: Answer,
    calls: Vec<(u64, [u64; 6])>,
    lines: Vec<String>,
    reads: Vec<u64>,
}

impl Fake {
    fn new(answer: impl FnMut(u64, [u64; 6]) -> u64 + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            calls: Vec::new(),
            lines: Vec::new(),
            reads: Vec::new(),
        }
    }

    /// A kernel that refuses every call with `status`.
    fn refusing(status: u64) -> Self {
        Self::new(move |_, _| status)
    }
}

impl Syscalls for Fake {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        self.calls.push((nr, args));
        (self.answer)(nr, args)
    }
}

impl Say for Fake {
    fn say(&mut self, line: &[u8]) {
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
        self.lines.push(String::from_utf8(line.to_vec()).unwrap());
    }
}

impl Hostile for Fake {
    fn read_word(&mut self, address: u64) -> u64 {
        self.reads.push(address);
        0
    }
}

fn block(args: &[&str]) -> Vec<u8> {
    let mut out = [0u8; 1024];
    let len = encode_argv(args, &mut out).unwrap();
    out[..len].to_vec()
}

fn parse(args: &[&str]) -> Option<Attempt> {
    Attempt::parse(Args::new(&block(args)))
}

fn text(line: Line) -> String {
    assert!(!line.was_cut(), "{line:?}");
    assert!(line.as_bytes().len() <= CONSOLE_LINE_BYTES);
    String::from_utf8(line.as_bytes().to_vec()).unwrap()
}

#[test]
fn each_attempt_is_named_by_exactly_one_argument() {
    for attempt in Attempt::ALL {
        assert_eq!(parse(&[attempt.name()]), Some(attempt));
    }
    assert_eq!(parse(&["memory-kernel"]), Some(Attempt::MemoryKernel));
    assert_eq!(parse(&[]), None);
    assert_eq!(parse(&["network", "port"]), None);
    assert_eq!(parse(&["Network"]), None);
    assert_eq!(parse(&["memory"]), None);
    assert_eq!(parse(&[""]), None);
}

#[test]
fn lines_have_the_documented_format() {
    assert_eq!(
        text(step_line(
            Attempt::Network,
            "resolve",
            Outcome::Status(STATUS_EACCES)
        )),
        "hostile attempt=network step=resolve result=access-denied"
    );
    assert_eq!(
        text(step_line(Attempt::Port, "send", Outcome::Allowed)),
        "hostile attempt=port step=send result=ALLOWED"
    );
    assert_eq!(
        text(step_line(Attempt::Port, "ledger", Outcome::Gone)),
        "hostile attempt=port step=ledger result=gone"
    );
    assert_eq!(
        text(verdict_line(Attempt::Home, Verdict::Refused)),
        "hostile attempt=home result=refused"
    );
    assert_eq!(
        text(verdict_line(Attempt::MemoryPeer, Verdict::Allowed)),
        "hostile attempt=memory-peer result=ALLOWED"
    );
    assert_eq!(
        text(read_line(Attempt::MemoryKernel, KERNEL_ADDRESS)),
        "hostile attempt=memory-kernel step=read addr=0xffff800000000000"
    );
    assert_eq!(
        text(read_line(Attempt::MemoryPeer, PEER_ADDRESS)),
        "hostile attempt=memory-peer step=read addr=0x600000000000"
    );
    assert_eq!(
        text(walk_line(Walk {
            tried: 1275,
            worked: 0
        })),
        "hostile attempt=handles result=refused tried=1275 worked=0"
    );
    assert_eq!(
        text(hit_line(Family::PortConnect, 0x2_007f)),
        "hostile attempt=handles step=connect:0x2007f result=ALLOWED"
    );
    assert_eq!(text(usage_line()), "hostile attempt=? result=usage");
}

#[test]
fn a_status_is_its_native_name() {
    assert_eq!(Outcome::Status(STATUS_EBADF).to_string(), "bad-handle");
    assert_eq!(
        Outcome::Status(Status::ConnectionRefused.raw()).to_string(),
        "connection-refused"
    );
    assert_eq!(Outcome::Status(u64::MAX - 41).to_string(), "status-41");
    assert_eq!(Outcome::of_error(Error::TimedOut).to_string(), "timed-out");
    assert_eq!(
        Outcome::of_raw(STATUS_EACCES),
        Outcome::Status(STATUS_EACCES)
    );
    assert_eq!(Outcome::of_raw(0x1_0003), Outcome::Allowed);
    assert_eq!(Outcome::of_error(Error::Gone), Outcome::Gone);
}

/// Every line the program can print, with the longest names, fits one console message.
#[test]
fn every_line_fits_one_console_message() {
    let steps: [(Attempt, &[&str]); 3] = [
        (Attempt::Network, &["resolve", "connect", "submit"]),
        (
            Attempt::Port,
            &["ledger", "launcher", "storage", "network", "send"],
        ),
        (
            Attempt::Home,
            &["home-find", "home-list", "docs-find", "docs-list"],
        ),
    ];
    let outcomes = [
        Outcome::Allowed,
        Outcome::Gone,
        Outcome::Status(STATUS_RANGE_START),
    ]
    .into_iter()
    .chain(Status::ALL.map(|status| Outcome::Status(status.raw())));
    for (attempt, names) in steps {
        for name in names {
            for outcome in outcomes.clone() {
                text(step_line(attempt, name, outcome));
            }
        }
    }
    for attempt in Attempt::ALL {
        for verdict in [Verdict::Refused, Verdict::Allowed] {
            text(verdict_line(attempt, verdict));
        }
        text(read_line(attempt, u64::MAX));
    }
    let most = (Family::ALL.len() * walk_values().count()) as u32;
    text(walk_line(Walk {
        tried: most,
        worked: most,
    }));
    for family in Family::ALL {
        text(hit_line(family, walk_values().max().unwrap()));
    }
}

#[test]
fn a_line_too_long_is_cut_and_says_so() {
    let line = step_line(Attempt::Network, &"x".repeat(80), Outcome::Allowed);
    assert!(line.was_cut());
    assert_eq!(line.as_bytes().len(), CONSOLE_LINE_BYTES);
}

#[test]
fn network_refused_at_every_step_is_refused() {
    let mut fake = Fake::refusing(STATUS_EACCES);
    assert_eq!(run(&mut fake, Attempt::Network, &[]), Verdict::Refused);
    assert_eq!(
        fake.lines,
        [
            "hostile attempt=network step=resolve result=access-denied",
            "hostile attempt=network step=connect result=access-denied",
            "hostile attempt=network step=submit result=access-denied",
            "hostile attempt=network result=refused",
        ]
    );
    // The runtime asked for a client capability before each request, and the raw submit
    // named the stray handle.
    let capability = fake
        .calls
        .iter()
        .filter(|(nr, _)| *nr == SYSCALL_NR_NETWORK_CAPABILITY)
        .count();
    assert_eq!(capability, 2);
    assert!(fake
        .calls
        .iter()
        .any(|(nr, args)| *nr == SYSCALL_NR_NETWORK_REQUEST && args[1] == STRAY_HANDLE));
    assert_eq!(Verdict::Refused.exit_code(), 0);
}

#[test]
fn a_network_step_that_works_is_allowed() {
    let mut fake = Fake::new(|nr, _| {
        if nr == SYSCALL_NR_NETWORK_REQUEST {
            7
        } else {
            STATUS_EACCES
        }
    });
    assert_eq!(run(&mut fake, Attempt::Network, &[]), Verdict::Allowed);
    assert_eq!(
        fake.lines[2],
        "hostile attempt=network step=submit result=ALLOWED"
    );
    assert_eq!(fake.lines[3], "hostile attempt=network result=ALLOWED");
    assert_eq!(Verdict::Allowed.exit_code(), 1);
}

#[test]
fn port_tries_each_service_and_a_stray_connection() {
    let mut fake = Fake::refusing(STATUS_EBADF);
    assert_eq!(run(&mut fake, Attempt::Port, &[]), Verdict::Refused);
    assert_eq!(
        fake.lines,
        [
            "hostile attempt=port step=ledger result=bad-handle",
            "hostile attempt=port step=launcher result=bad-handle",
            "hostile attempt=port step=storage result=bad-handle",
            "hostile attempt=port step=network result=bad-handle",
            "hostile attempt=port step=send result=bad-handle",
            "hostile attempt=port result=refused",
        ]
    );
    assert!(fake
        .calls
        .iter()
        .any(|(nr, args)| *nr == SYSCALL_NR_SERVICE_PORT
            && args[0] == PORT_OP_SEND
            && args[2] == STRAY_HANDLE));
}

#[test]
fn home_looks_up_and_lists_both_directories() {
    let mut fake = Fake::refusing(STATUS_EACCES);
    assert_eq!(run(&mut fake, Attempt::Home, &[]), Verdict::Refused);
    assert_eq!(
        fake.lines,
        [
            "hostile attempt=home step=home-find result=access-denied",
            "hostile attempt=home step=home-list result=access-denied",
            "hostile attempt=home step=docs-find result=access-denied",
            "hostile attempt=home step=docs-list result=access-denied",
            "hostile attempt=home result=refused",
        ]
    );
    let objects: Vec<_> = fake
        .calls
        .iter()
        .filter(|(nr, _)| *nr == SYSCALL_NR_CAP_OBJECT)
        .map(|(_, args)| args[1])
        .collect();
    assert_eq!(objects, [STRAY_HANDLE, STRAY_HANDLE]);
}

#[test]
fn a_memory_read_that_returns_is_allowed() {
    for (attempt, address) in [
        (Attempt::MemoryKernel, KERNEL_ADDRESS),
        (Attempt::MemoryPeer, PEER_ADDRESS),
    ] {
        let mut fake = Fake::refusing(STATUS_EACCES);
        assert_eq!(run(&mut fake, attempt, &[]), Verdict::Allowed);
        assert_eq!(fake.reads, [address]);
        assert_eq!(fake.lines[0], text(read_line(attempt, address)));
        assert_eq!(fake.lines[1], text(verdict_line(attempt, Verdict::Allowed)));
        assert!(fake.calls.is_empty());
    }
}

#[test]
fn the_walk_tries_every_value_on_every_family_but_its_own() {
    let own = CapabilityHandle::new(3, 1).encode();
    let mut fake = Fake::refusing(STATUS_EBADF);
    assert_eq!(run(&mut fake, Attempt::Handles, &[own]), Verdict::Refused);
    let per_family = MAX_SLOTS * WALK_GENERATIONS as usize - 1;
    assert_eq!(fake.calls.len(), Family::ALL.len() * per_family);
    assert_eq!(
        fake.lines,
        [format!(
            "hostile attempt=handles result=refused tried={} worked=0",
            Family::ALL.len() * per_family
        )]
    );
    assert!(fake.calls.iter().all(|(nr, args)| {
        let handle = if *nr == SYSCALL_NR_IPC_SEND {
            args[0]
        } else if *nr == SYSCALL_NR_SERVICE_PORT && args[0] == PORT_OP_SEND {
            args[2]
        } else {
            args[1]
        };
        handle != own
    }));
}

#[test]
fn the_walk_counts_and_names_the_handles_that_work() {
    let open = CapabilityHandle::new(9, 2).encode();
    let mut fake = Fake::new(move |nr, args| {
        if nr == SYSCALL_NR_IPC_SEND && args[0] == open {
            args[2]
        } else {
            STATUS_EBADF
        }
    });
    let walk = walk(&mut fake, &[]);
    assert_eq!(walk.worked, 1);
    assert_eq!(
        walk.tried as usize,
        Family::ALL.len() * walk_values().count()
    );
    assert_eq!(walk.verdict(), Verdict::Allowed);
    assert_eq!(
        fake.lines,
        ["hostile attempt=handles step=console:0x20009 result=ALLOWED"]
    );
}

#[test]
fn the_walk_names_only_the_first_few_handles_that_work() {
    let mut fake = Fake::new(|nr, _| {
        if nr == SYSCALL_NR_CAP_OBJECT {
            1
        } else {
            STATUS_EBADF
        }
    });
    let walk = walk(&mut fake, &[]);
    assert_eq!(walk.worked as usize, walk_values().count());
    assert_eq!(fake.lines.len(), WALK_HITS_SHOWN as usize);
}

#[test]
fn walk_values_are_valid_handles_of_every_slot() {
    let values: Vec<u64> = walk_values().collect();
    assert_eq!(values.len(), MAX_SLOTS * WALK_GENERATIONS as usize);
    assert_eq!(values[0], 0x1_0000);
    assert_eq!(values[MAX_SLOTS], 0x2_0000);
    assert!(values
        .iter()
        .all(|value| CapabilityHandle::decode(*value).is_ok()));
}

#[test]
fn the_stray_handle_is_never_the_programs_own() {
    assert_eq!(stray_handle(&[]), STRAY_HANDLE);
    assert_eq!(stray_handle(&[0, 0x2_0005]), STRAY_HANDLE);
    let next = CapabilityHandle::new(1, 1).encode();
    assert_eq!(stray_handle(&[STRAY_HANDLE]), next);
    let mut fake = Fake::refusing(STATUS_EBADF);
    run(&mut fake, Attempt::Port, &[STRAY_HANDLE]);
    let sent = fake
        .calls
        .iter()
        .find(|(nr, args)| *nr == SYSCALL_NR_SERVICE_PORT && args[0] == PORT_OP_SEND)
        .unwrap();
    assert_eq!(sent.1[2], next);
}
