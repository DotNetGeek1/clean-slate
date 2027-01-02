//! `test-system` (#218 S7b): the network service faults under a live shell, and init restarts
//! it.
//!
//! This lane tests the **`system-test-hooks` build**: the default image plus the test hooks in
//! `kernel/src/service/system_test_hooks.rs`. Here Ctrl-\ on COM1 faults the live network
//! service with a real user-mode page fault. Everything from the fault on is the default image's
//! own code: the fault report, the Linux socket loss, the client capability revoke, init's
//! restart policy, the new instance's launch audit and the capability re-issue.
//!
//! Before the shell boots, three short headless boots of the same kernel pass
//! `-fw_cfg name=opt/clean-slate/desktop,string=q1-bare` ([`crate::system_desktop`]): one with a
//! VirtIO-GPU, where init launches the compositor, desktop shell and app rows next to the base
//! rows; one with no display, which boots base; and one with only the `-vga std` framebuffer,
//! which runs the desktop at Q0; their serial shell is the native shell, the default (#392).
//! The shell boots pass no desktop entry and require `profile=base` and no desktop row.
//!
//! Then come two shell boots, each on a fresh lane-owned data disk with the network fixture peer
//! and COM1 on a loopback socket, as `test-system-shell` boots. Each [`Step`] is typed once the
//! step before it is complete.
//!
//! The **native shell boot** ([`NATIVE_BOOT`], #405) runs the default image's serial shell, `nsh`,
//! with no fw_cfg entry:
//!
//! 1. The audit flood (#219, #504): [`AUDIT_FLOOD_DENIALS`] Ctrl-A then Ctrl-B, and the audit
//!    service must print the one record the ring summarised them into, with their exact count,
//!    and no loss ([`check_audit_flood`]).
//! 2. Ctrl-Y faults the audit service, which resumes from its persisted cursor
//!    ([`check_audit_fault`]).
//! 3. `resolve` and `fetch` from the shell reach the fixture through network generation 1.
//! 4. A `fetch` from the fixture's hold port, which accepts and never answers, leaves the shell
//!    blocked in its read.
//! 5. Ctrl-\ faults the network service. The shell's net client capability is revoked and the
//!    kernel fails its outstanding receive; the blocked `fetch` must fail with
//!    [`NATIVE_RESET_ERROR`] and the shell must still prompt;
//!    init restarts the service once; generation 2 passes its launch audit, the shell's client
//!    capability is re-issued for it, and init settles again ([`check_fault`]).
//! 6. `resolve` and `fetch` from the same shell work again, through generation 2.
//! 7. Ctrl-X faults the console service (#310); init restarts it, the shell's console client
//!    capability is re-issued for generation 2's port, and the shell says it reconnected
//!    ([`check_console_fault`]).
//! 8. A typed `echo` reaches the same shell through console generation 2, which says so.
//! 9. Ctrl-N mutes console generation 2's health reports (#376): it keeps running, init ends it
//!    one liveness period after its last report (`[INIT] unhealthy console reason=timeout`),
//!    and restarts it as generation 3 as for a fault ([`check_console_hang`]); a typed `echo`
//!    then reaches the same shell through generation 3.
//! 10. A `fetch` from port 0, which the shell's network policy (#221 stage E) does not cover, is
//!     refused: nothing reaches the fixture, the shell prompts again, and the audit service
//!     prints the refusal with its destination, naming the shell itself, which connects
//!     directly ([`check_refused`]).
//!
//! The **BusyBox boot** ([`BUSYBOX_BOOT`]) keeps what only the Linux personality has under test
//! (#392, #405): it passes `opt/clean-slate/shell=busybox`, and the kernel and init must each say
//! so. A `wget` through generation 1; a `wget` blocked on the hold port; Ctrl-\, after which the
//! kernel must report the Linux socket lost and the blocked read must fail with `ECONNRESET`;
//! a `wget` through generation 2; and the port-0 `wget`, whose refusal the audit must attribute
//! to the `wget` child, a holder other than the shell, through `fork`.
//!
//! Each HTTP step proves a full exchange both ways: the fixture answers port 4001 only after
//! receiving the complete request, and the step requires it to have answered exactly one
//! request while the step ran and to have refused none (#255). The hold port reads the blocked
//! reader's request and reports its arrival, but never answers; the held step requires both
//! the held connection and that request. A connection the fixture refuses for lack of a
//! complete request fails the lane at once.
//!
//! TLS is not exercised here: `fetch` and this BusyBox have none, and TLS stays covered by the
//! M7 lanes.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::m7_fixture::{FixtureCounts, M7FixturePeer};
use crate::marker_spec::first_guest_failure;
use crate::serial_input_lane::{
    accept_serial, after_deadline, receive_until, spawn_serial_reader, tail, Received, SerialRead,
    MAX_RECEIVE_BYTES,
};
use crate::system_boot::{
    ensure_data_disk, field, number, start_shell_fixture_peer, system_vm_config, AUDIT_SERVICE,
    SYSTEM_DATA_DISK_FILENAME,
};
use crate::system_shell::{
    check_busybox_boot, check_lines, check_native_boot, kernel_lines, lines, only_kernel_line,
    prompt_after, whole_lines_at, OutputChecks, Shell, ShellKind, SHELL_SERVICE,
};
use crate::{
    announce_qemu_version, prepare_vm, workspace_root, xtask_artifact_root, ReapOnDrop,
    VmLaunchConfig, XtaskError,
};

/// The kernel feature this lane builds; nothing else enables it. The BusyBox boot adds
/// `linux-personality` ([`BUSYBOX_BOOT`]).
const HOOKS_FEATURE: &str = "system-test-hooks";
const NETWORK_SERVICE: u32 = 0x5200;
const CONSOLE_SERVICE: u32 = 0x5600;
/// The serial shell's manifest row, the app its network use is attributed to (#408).
const SERIAL_SHELL_ROW: u32 = 0x5400;
/// The console row's liveness period (#376), `CONSOLE_LIVENESS_PERIOD_NS`, stated here rather
/// than taken from the code under test.
const CONSOLE_LIVENESS_PERIOD_MS: u64 = 10_000;
/// How late after the period init may notice: one report interval and a wake.
const LIVENESS_SLACK_MS: u64 = 2_000;
/// The console service's line, once per instance, when typed input first answers a read.
const SERIAL_INPUT_SERVED: &str = "[CONS] serial input answered a read";
/// Boot to the first prompt plus every step, the restart's backoff included; the kernel build
/// before it is not counted.
const LANE_TIMEOUT: Duration = Duration::from_secs(300);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the held connection must stay unanswered, with no prompt, before the fault: the
/// reader is then parked in its read, not still on its way to it.
const HOLD_SETTLE: Duration = Duration::from_secs(1);
/// How long the booted system must stay settled before the flood: several of the audit service's
/// one-second polls of an idle log, which must leave the log holding one record of its reads.
const READER_POLLS_SETTLE: Duration = Duration::from_secs(3);
/// BusyBox `wget` when the response read fails with `ECONNRESET`.
const BUSYBOX_RESET_ERROR: &str = "wget: error getting response: Connection reset by peer";
/// The native shell's `fetch` when the network service goes away under its read: the kernel
/// fails the receive and wakes the wait, which then finds its client capability revoked, and
/// the runtime reports that as `Error::Gone` (#405).
const NATIVE_RESET_ERROR: &str = "nsh: fetch: the network service went away";
/// The kernel's report of the native clients' requests it failed with the instance (#405).
const CLIENT_REQUESTS_RESET: &str = "[NET ] client requests reset ";
/// The serial native shell's line when it has reconnected to a restarted console service (#392).
const NSH_RECONNECTED: &str = "[NSH ] console reconnected";
const HOOKS_BANNER: &str =
    "[HOOK] system-test-hooks build: Ctrl-\\ on COM1 faults the network service";
/// Init giving up on a row fails the lane whatever step it comes in.
const GAVE_UP: &str = "[INIT] gave up";
const SETTLED: &str = "[INIT] boot settled running=5 down=0; waiting, no deadline";
/// How many denials the flood step asks for: more than the audit ring's per-holder budget
/// (16) and than it holds in all (#219), which the ring must summarise rather than lose (#504).
const AUDIT_FLOOD_DENIALS: u64 = 100;
/// One Ctrl-A per denial, then Ctrl-B to commit them.
const AUDIT_FLOOD_SEND: [u8; AUDIT_FLOOD_DENIALS as usize + 1] = {
    let mut bytes = [0x01; AUDIT_FLOOD_DENIALS as usize + 1];
    bytes[AUDIT_FLOOD_DENIALS as usize] = 0x02;
    bytes
};
/// What a step must produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// These whole lines, in order and adjacent, then a prompt, with the fixture peer having
    /// sent at least `fixture_a_answers` A records meanwhile, and answered exactly
    /// `http_responses` received HTTP requests and refused none. With `allowed`, the audit
    /// service also printed the privacy-ledger record of a first connection to that
    /// destination, attributed to the serial shell's row (#408).
    Network {
        lines: &'static [&'static str],
        fixture_a_answers: u32,
        http_responses: u32,
        allowed: Option<&'static str>,
    },
    /// The fixture peer holds the reader's connection unanswered, has received its request,
    /// and the shell has printed no prompt.
    Held,
    /// The fault, the woken reader, the restart and generation 2 (see [`check_fault`]).
    Fault,
    /// The flood and the audit service's report of it (see [`check_audit_flood`]).
    AuditFlood,
    /// The audit service's fault, its restart, and the new instance resuming from its
    /// persisted cursor without printing the flood again (see [`check_audit_fault`]).
    AuditFault,
    /// The console service's fault, its restart, and the shell's client capability moved to
    /// the new instance (see [`check_console_fault`]).
    ConsoleFault,
    /// The console service gone silent, init ending it after its liveness period, and the
    /// restart as for a fault (see [`check_console_hang`]).
    ConsoleHang,
    /// The shell's network policy refused this destination: the audit service printed the
    /// refusal, the fixture peer answered nothing, and the shell prompted again.
    Refused { destination: &'static str },
    /// These whole lines and a prompt, the typed line having reached the shell through the
    /// restarted console service, which says so.
    ConsoleInput(&'static [&'static str]),
}

#[derive(Clone, Copy, Debug)]
struct Step {
    name: &'static str,
    send: &'static [u8],
    expect: Expect,
}

const RESOLVE: Step = Step {
    name: "resolve",
    send: b"resolve m7.fixture.test\r",
    expect: Expect::Network {
        lines: &["m7.fixture.test 10.77.0.50"],
        fixture_a_answers: 1,
        http_responses: 0,
        allowed: None,
    },
};
/// `fetch` prints only the body. Its lookup may be answered from the network service's cache,
/// which `resolve` just filled, so it needs no A answer.
const FETCH: Step = Step {
    name: "fetch",
    send: b"fetch http://m7.fixture.test:4001/\r",
    expect: Expect::Network {
        lines: &["M9-FIXTURE-HTTP"],
        fixture_a_answers: 0,
        http_responses: 1,
        allowed: Some(ALLOWED_DESTINATION),
    },
};
/// Where `fetch` and `wget` connect. Each network instance records an app's first connection
/// to a destination, so the fetch after the restart is recorded again (#408).
const ALLOWED_DESTINATION: &str = "10.77.0.50:4001/tcp";
const WGET: Step = Step {
    name: "wget",
    send: b"wget -q -O - http://m7.fixture.test:4001/\r",
    expect: Expect::Network {
        lines: &["M9-FIXTURE-HTTP"],
        fixture_a_answers: 1,
        http_responses: 1,
        allowed: Some(ALLOWED_DESTINATION),
    },
};

/// The shells' TCP rule covers ports 1 to 65535, so a connect to port 0 is refused before it
/// leaves.
const REFUSED_DESTINATION: &str = "10.77.0.50:0/tcp";
const REFUSED_FETCH: Step = Step {
    name: "connect outside the policy",
    send: b"fetch http://10.77.0.50:0/\r",
    expect: Expect::Refused {
        destination: REFUSED_DESTINATION,
    },
};
/// (This BusyBox `nslookup` names a server given on its command line but still asks the one in
/// `/etc/resolv.conf`, so it cannot show the datagram rule.)
const REFUSED_WGET: Step = Step {
    send: b"wget -q -O - http://10.77.0.50:0/\r",
    ..REFUSED_FETCH
};
const FAULT: Step = Step {
    name: "fault",
    send: b"\x1c",
    expect: Expect::Fault,
};

const NATIVE_STEPS: [Step; 13] = [
    Step {
        name: "audit flood",
        send: &AUDIT_FLOOD_SEND,
        expect: Expect::AuditFlood,
    },
    Step {
        name: "audit fault",
        send: b"\x19",
        expect: Expect::AuditFault,
    },
    RESOLVE,
    FETCH,
    Step {
        name: "blocked reader",
        send: b"fetch http://m7.fixture.test:4003/\r",
        expect: Expect::Held,
    },
    FAULT,
    Step {
        name: "resolve after restart",
        ..RESOLVE
    },
    Step {
        name: "fetch after restart",
        ..FETCH
    },
    Step {
        name: "console fault",
        send: b"\x18",
        expect: Expect::ConsoleFault,
    },
    Step {
        name: "echo after console restart",
        send: b"echo hel''lo-again\r",
        expect: Expect::ConsoleInput(&["hello-again"]),
    },
    Step {
        name: "console hang",
        send: b"\x0e",
        expect: Expect::ConsoleHang,
    },
    Step {
        name: "echo after console hang",
        send: b"echo hel''lo-thrice\r",
        expect: Expect::ConsoleInput(&["hello-thrice"]),
    },
    REFUSED_FETCH,
];

/// The Linux personality's share (#405): socket loss under a blocked `wget`, and a refusal
/// attributed to a forked child.
const BUSYBOX_STEPS: [Step; 5] = [
    WGET,
    Step {
        name: "blocked reader",
        send: b"wget -q -O - http://m7.fixture.test:4003/\r",
        expect: Expect::Held,
    },
    FAULT,
    Step {
        name: "wget after restart",
        ..WGET
    },
    REFUSED_WGET,
];

/// One shell boot of the lane.
#[derive(Clone, Copy, Debug)]
struct Boot {
    /// What failures and the PASS line call it.
    name: &'static str,
    kind: ShellKind,
    steps: &'static [Step],
    /// Under `target/xtask-artifacts/system/`.
    transcript: &'static str,
    /// The kernel features of the boot's image: the hooks build, and for BusyBox the Linux
    /// personality as well (#441), which the native boots leave out.
    features: &'static [&'static str],
}

const NATIVE_BOOT: Boot = Boot {
    name: "native shell boot",
    kind: ShellKind::Native,
    steps: &NATIVE_STEPS,
    transcript: "serial.log",
    features: &[HOOKS_FEATURE],
};
const BUSYBOX_BOOT: Boot = Boot {
    name: "BusyBox boot",
    kind: ShellKind::BusyBox,
    steps: &BUSYBOX_STEPS,
    transcript: "serial-busybox.log",
    features: &["system-test-hooks", "linux-personality"],
};

/// The live network service instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    pid: u64,
    generation: u64,
}

/// What the lane knows between steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    /// Which shell the serial row runs in this boot.
    kind: ShellKind,
    init_pid: u64,
    shell: Shell,
    network: Network,
    audit_pid: u64,
    /// The last sequence of the audit flood, once it has run.
    flood_last: u64,
    /// The console service instance the console fault step restarted, once it has.
    console: Option<Network>,
}

/// The kernel's launch audit for a network instance must be exactly the row's grants.
fn expected_network_authority(pid: u64) -> String {
    format!(
        "[SVC ] authority service={NETWORK_SERVICE} pid={pid} lifecycle-control=0 console=0 block-device=0 object-service=0 network=1 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 gfx-settings=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 app-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=1 linux=0 console-input=0 matches-manifest=1"
    )
}

/// One network instance came up in `segment`: launch, launch audit, the kernel's ready report
/// from that pid and generation, and init's announcement. Returns it with the offset just past
/// init's announcement.
fn check_network_instance(
    segment: &str,
    generation: u64,
    init_pid: u64,
) -> Result<(Network, usize), String> {
    let launch_prefix = format!("[SVC ] launch service={NETWORK_SERVICE} ");
    let launch = only_kernel_line(segment, &launch_prefix)
        .map_err(|reason| format!("network generation {generation}: {reason}"))?;
    let pid = number(launch, "pid")?;
    if number(launch, "gen")? != generation {
        return Err(format!("expected network gen={generation}: {launch:?}"));
    }
    let authority = only_kernel_line(
        segment,
        &format!("[SVC ] authority service={NETWORK_SERVICE} "),
    )?;
    if authority != expected_network_authority(pid) {
        return Err(format!(
            "network generation {generation} launch audit {authority:?}"
        ));
    }
    let ready = only_kernel_line(segment, &format!("[SVC ] ready service={NETWORK_SERVICE} "))
        .map_err(|reason| format!("network generation {generation}: {reason}"))?;
    if number(ready, "pid")? != pid
        || number(ready, "gen")? != generation
        || field(ready, "source") != Some("live-instance")
    {
        return Err(format!(
            "network launched as pid={pid} gen={generation} but ready says {ready:?}"
        ));
    }
    let announced = format!(
        "[IPC ] console pid={init_pid}: [INIT] service={NETWORK_SERVICE} ready gen={generation}"
    );
    let announced_at = segment
        .find(&announced)
        .ok_or_else(|| format!("init did not announce {announced:?}"))?;
    Ok((Network { pid, generation }, announced_at + announced.len()))
}

/// The boot: the hooks build's banner, network generation 1, the first shell (of `kind`), the
/// audit service and init settled with all five services running.
fn check_boot_segment(segment: &str, kind: ShellKind) -> Result<State, String> {
    if !lines(segment).any(|line| line.contains(HOOKS_BANNER)) {
        return Err(format!("no {HOOKS_BANNER:?}: this is not the hooks build"));
    }
    let (init_pid, shell) = match kind {
        ShellKind::Native => check_native_boot(segment)?,
        ShellKind::BusyBox => check_busybox_boot(segment)?,
    };
    let (network, _) = check_network_instance(segment, 1, init_pid)?;
    let audit = only_kernel_line(segment, &format!("[SVC ] launch service={AUDIT_SERVICE} "))?;
    if !lines(segment).any(|line| line.contains(SETTLED)) {
        return Err(format!("init has not printed {SETTLED:?}"));
    }
    Ok(State {
        kind,
        init_pid,
        shell,
        network,
        audit_pid: number(audit, "pid")?,
        flood_last: 0,
        console: None,
    })
}

/// The flood, in `segment` (the output since it was typed). The kernel's hook line must show it
/// denied init once (the witness) and then the shell once per Ctrl-A the host typed, the
/// shell's denials all summarised (#504) into the one record after the witness (one sequence),
/// with none allowed. (Its `held` also counts the shell's earlier records the ring still holds,
/// so it is not checked.) Then the audit service, from its own reads, must print the witness, the shell's
/// record and its count of exactly the denials typed, each once and nothing else for those
/// sequences (no lost run), before a summary that reaches the last of them. The count it must
/// match comes from the host: how many bytes it typed.
fn check_audit_flood(segment: &str, state: State) -> Result<State, String> {
    let hook = only_kernel_line(segment, "[HOOK] audit flood ")?;
    let witness = number(hook, "witness-seq")?;
    let first = number(hook, "first-seq")?;
    let next = number(hook, "next-seq")?;
    if number(hook, "witness-holder")? != state.init_pid
        || number(hook, "holder")? != state.shell.pid
        || number(hook, "denials")? != AUDIT_FLOOD_DENIALS
        || first != witness + 1
        || next != first + 1
        || number(hook, "allowed")? != 0
    {
        return Err(format!(
            "expected init pid={} denied once, then the shell pid={} denied {AUDIT_FLOOD_DENIALS} times in one summarised record after it: {hook:?}",
            state.init_pid, state.shell.pid
        ));
    }
    // More than one means polls store records; none, that reads went unrecorded, unless a full
    // log aged the record out before the next poll.
    let reader_reads = number(hook, "reader-reads")?;
    let may_be_aged_out = number(hook, "aged-out")? > 0;
    if number(hook, "reader")? != state.audit_pid
        || !(reader_reads == 1 || (reader_reads == 0 && may_be_aged_out))
    {
        return Err(format!(
            "expected the log to hold exactly one record of the audit service pid={}'s reads (or none, once a full log aged records out): {hook:?}",
            state.audit_pid
        ));
    }
    let after = &segment[line_at(segment, hook)?..];
    let prefix = format!("[IPC ] console pid={}: [ADT ] ", state.audit_pid);
    let reported: Vec<&str> = kernel_lines(after, &prefix)
        .map(|line| &line[prefix.len()..])
        .collect();
    let last = next - 1;
    let summary = reported
        .iter()
        .position(|line| {
            line.starts_with("drained ") && number(line, "through").is_ok_and(|seq| seq >= last)
        })
        .ok_or_else(|| {
            format!(
                "waiting for the audit service pid={} to drain through seq={last}",
                state.audit_pid
            )
        })?;
    let reported = &reported[..summary];

    let want = [
        format!("#{witness} {} noright audit", state.init_pid),
        format!("#{first} {} noright audit", state.shell.pid),
        format!("#{first} n={AUDIT_FLOOD_DENIALS}"),
    ];
    for line in &want {
        let count = reported.iter().filter(|got| *got == line).count();
        if count != 1 {
            return Err(format!(
                "the audit service printed \"[ADT ] {line}\" {count} times, expected once"
            ));
        }
    }
    let flood = witness..next;
    for line in reported {
        let about_flood = if let Some(rest) = line.strip_prefix('#') {
            let seq = rest.split(' ').next().and_then(|seq| seq.parse().ok());
            seq.is_some_and(|seq| flood.contains(&seq))
        } else if line.starts_with("lost ") && line.contains(" missing=") {
            let (start, missing) = (number(line, "first")?, number(line, "missing")?);
            start < flood.end && flood.start < start + missing
        } else {
            false
        };
        if about_flood && !want.iter().any(|wanted| wanted == line) {
            return Err(format!(
                "the audit service printed \"[ADT ] {line}\" for the flood's sequences {}..={last}",
                flood.start
            ));
        }
    }
    Ok(State {
        flood_last: last,
        ..state
    })
}

/// Offset of the first line containing `needle` in `segment`.
fn line_at(segment: &str, needle: &str) -> Result<usize, String> {
    segment
        .find(needle)
        .ok_or_else(|| format!("no line containing {needle:?}"))
}

/// The `[TAG ] ... count=N reason=instance-gone` report, with `N >= 1`.
fn check_loss_report(segment: &str, prefix: &str) -> Result<usize, String> {
    let line = only_kernel_line(segment, prefix)?;
    if number(line, "count")? == 0 || field(line, "reason") != Some("instance-gone") {
        return Err(format!("unexpected {line:?}"));
    }
    line_at(segment, line)
}

/// The shell `shell` neither exited, as a Linux process or as the native shell, nor was
/// replaced.
fn check_same_shell(segment: &str, shell: Shell) -> Result<(), String> {
    let exits = [
        format!("[LNX ] exit pid={} ", shell.pid),
        format!("[IPC ] console pid={}: [NSH ] exit ", shell.pid),
    ];
    if lines(segment).any(|line| exits.iter().any(|exit| line.contains(exit.as_str()))) {
        return Err(format!("the shell pid={} exited", shell.pid));
    }
    if kernel_lines(segment, &format!("[SVC ] launch service={SHELL_SERVICE} ")).count() != 0 {
        return Err("a new shell was launched".to_owned());
    }
    Ok(())
}

/// Everything Ctrl-\ must cause, in `segment` (the output since it was typed), checked in the
/// order it happens so the first missing piece is what a failure names.
fn check_fault(segment: &str, state: State) -> Result<State, String> {
    let State {
        init_pid,
        shell,
        network,
        ..
    } = state;
    let armed = format!(
        "[HOOK] network fault armed pid={} gen={} user_rip=0x0 parked-in=native",
        network.pid, network.generation
    );
    let line = only_kernel_line(segment, "[HOOK] network fault armed ")?;
    // The trailing ` at-ms=` stamp is for the desktop lane's timing report.
    if line.split(" at-ms=").next() != Some(armed.as_str()) {
        return Err(format!("expected {armed:?}"));
    }
    let fault_prefix = format!("[PROC] fault pid={} vector=14 ", network.pid);
    let faulted_at = line_at(segment, &fault_prefix)
        .map_err(|_| format!("the network service did not fault: no {fault_prefix:?}"))?;
    // The kernel revokes every net client capability once the instance is gone; a BusyBox
    // shell's sockets are lost with it, and the native shell has none (#405).
    let revoked_at = check_loss_report(segment, "[CAP ] net client revoked ")?;
    let (lost_at, reset_error) = match state.kind {
        ShellKind::BusyBox => (
            check_loss_report(segment, "[NET ] linux sockets lost ")?,
            BUSYBOX_RESET_ERROR,
        ),
        ShellKind::Native => {
            if let Some(line) = kernel_lines(segment, "[NET ] linux sockets lost ").next() {
                return Err(format!(
                    "the native shell boot lost Linux sockets: {line:?}"
                ));
            }
            (
                check_loss_report(segment, CLIENT_REQUESTS_RESET)?,
                NATIVE_RESET_ERROR,
            )
        }
    };
    if lost_at < faulted_at || revoked_at < faulted_at {
        return Err("net clients were reported lost before the fault".to_owned());
    }

    let reset_end = whole_lines_at(segment, &[reset_error]).ok_or_else(|| {
        format!("the blocked reader was not woken with the reset error {reset_error:?}")
    })?;
    if reset_end < lost_at {
        return Err("the reset error came before the loss was reported".to_owned());
    }
    prompt_after(segment, reset_end)
        .ok_or_else(|| "the shell printed no prompt after the reset error".to_owned())?;
    check_same_shell(segment, shell)?;

    let after_fault = &segment[faulted_at..];
    let restart = format!(
        "[IPC ] console pid={init_pid}: [SUP ] restart service={NETWORK_SERVICE} attempt=1"
    );
    if !lines(after_fault).any(|line| line.contains(&restart)) {
        return Err(format!(
            "waiting for network generation 2: init has not restarted it ({restart:?})"
        ));
    }
    let reaped = format!(
        "[SVC ] reaped service={NETWORK_SERVICE} pid={} ",
        network.pid
    );
    match crate::system_desktop::whole_line(after_fault, &reaped) {
        Some((_, "residue=0")) => {}
        Some((_, residue)) => {
            return Err(format!("network pid={} reaped with {residue}", network.pid));
        }
        None => {
            return Err(format!(
                "the faulted network service was not reaped: no {reaped:?}"
            ))
        }
    }
    let (next, announced_end) =
        check_network_instance(after_fault, network.generation + 1, init_pid)
            .map_err(|reason| format!("waiting for network generation 2: {reason}"))?;
    if next.pid == network.pid {
        return Err(format!("network generation 2 reuses pid={}", network.pid));
    }
    let reissued = format!(
        "[CAP ] net client reissued holder={} generation={}",
        shell.pid, next.generation
    );
    if !lines(after_fault).any(|line| line.contains(&reissued)) {
        return Err(format!("no {reissued:?}"));
    }
    if !lines(&after_fault[announced_end..]).any(|line| line.contains(SETTLED)) {
        return Err(format!(
            "init has not printed {SETTLED:?} since generation 2 became ready"
        ));
    }
    Ok(State {
        network: next,
        ..state
    })
}

/// Everything Ctrl-Y must cause, in `segment` (the output since it was typed): the audit
/// service faults and is reaped, init restarts it once, and generation 2 holds exactly its row,
/// finds its store from this boot (`boot=1`, the lane's disk being fresh) and resumes from the
/// cursor the first instance persisted (`store resumed next=N printed=K`, with `K` at least the
/// flood's last sequence, since the first instance printed the flood, and `N` no further than
/// `K + 1`), prints nothing about a sequence at or below `K`, and reports ready where the
/// kernel's read cursor says its first drain ended, after which init settles.
fn check_audit_fault(segment: &str, state: State) -> Result<State, String> {
    let State {
        init_pid,
        audit_pid: old,
        flood_last,
        ..
    } = state;
    let armed = only_kernel_line(segment, "[HOOK] audit fault armed ")?;
    if number(armed, "pid")? != old
        || number(armed, "gen")? != 1
        || field(armed, "user_rip") != Some("0x0")
    {
        return Err(format!(
            "expected the audit service pid={old} gen=1 armed: {armed:?}"
        ));
    }
    let fault_prefix = format!("[PROC] fault pid={old} vector=14 ");
    let faulted_at = line_at(segment, &fault_prefix)
        .map_err(|_| format!("the audit service did not fault: no {fault_prefix:?}"))?;
    let after_fault = &segment[faulted_at..];
    let restart =
        format!("[IPC ] console pid={init_pid}: [SUP ] restart service={AUDIT_SERVICE} attempt=1");
    if !lines(after_fault).any(|line| line.contains(&restart)) {
        return Err(format!(
            "init has not restarted the audit service ({restart:?})"
        ));
    }
    let reaped = format!("[SVC ] reaped service={AUDIT_SERVICE} pid={old} ");
    match crate::system_desktop::whole_line(after_fault, &reaped) {
        Some((_, "residue=0")) => {}
        Some((_, residue)) => return Err(format!("audit pid={old} reaped with {residue}")),
        None => {
            return Err(format!(
                "the faulted audit service was not reaped: no {reaped:?}"
            ))
        }
    }
    let launch = only_kernel_line(
        after_fault,
        &format!("[SVC ] launch service={AUDIT_SERVICE} "),
    )
    .map_err(|reason| format!("audit generation 2: {reason}"))?;
    let pid = number(launch, "pid")?;
    if number(launch, "gen")? != 2 || pid == old {
        return Err(format!("expected a new audit pid at gen=2: {launch:?}"));
    }
    let authority = only_kernel_line(
        after_fault,
        &format!("[SVC ] authority service={AUDIT_SERVICE} "),
    )?;
    if authority != crate::system_boot::expected_audit_authority(pid) {
        return Err(format!("audit generation 2 authority {authority:?}"));
    }
    let ready = only_kernel_line(
        after_fault,
        &format!("[SVC ] ready service={AUDIT_SERVICE} "),
    )
    .map_err(|reason| format!("audit generation 2: {reason}"))?;
    if number(ready, "pid")? != pid || number(ready, "gen")? != 2 {
        return Err(format!(
            "audit launched as pid={pid} gen=2 but ready says {ready:?}"
        ));
    }

    let prefix = format!("[IPC ] console pid={pid}: [ADT ] ");
    let reported: Vec<&str> = kernel_lines(after_fault, &prefix)
        .map(|line| &line[prefix.len()..])
        .collect();
    if let Some(failure) = reported.iter().find(|line| line.starts_with("FAIL")) {
        return Err(format!("audit generation 2 failed: {failure:?}"));
    }
    let store = reported
        .iter()
        .find(|line| line.starts_with("store boot="))
        .ok_or_else(|| format!("audit generation 2 printed no store line: {reported:?}"))?;
    if number(store, "boot")? != 1 || number(store, "records")? == 0 {
        return Err(format!(
            "audit generation 2 did not find this boot's store: {store:?}"
        ));
    }
    let resumed = reported
        .iter()
        .find(|line| line.starts_with("store resumed "))
        .ok_or_else(|| {
            format!("audit generation 2 did not resume from its persisted cursor: {reported:?}")
        })?;
    let (next, printed) = (number(resumed, "next")?, number(resumed, "printed")?);
    if printed < flood_last || next <= 1 || next > printed + 1 {
        return Err(format!(
            "expected the cursor past sequence 1 and at most one past printed>={flood_last}: {resumed:?}"
        ));
    }
    for line in &reported {
        let reprinted = if let Some(rest) = line.strip_prefix('#') {
            let sequence: u64 = rest
                .split(' ')
                .next()
                .and_then(|sequence| sequence.parse().ok())
                .unwrap_or(0);
            sequence <= printed
        } else if line.starts_with("lost ") && line.contains(" missing=") {
            number(line, "first")? + number(line, "missing")? - 1 <= printed
        } else {
            false
        };
        if reprinted {
            return Err(format!(
                "audit generation 2 printed again what the first instance printed: \"[ADT ] {line}\""
            ));
        }
    }
    let drained = reported
        .iter()
        .find(|line| line.starts_with("drained "))
        .ok_or_else(|| format!("audit generation 2 has not drained: {reported:?}"))?;
    if number(ready, "audit-read-through")? != number(drained, "through")? {
        return Err(format!(
            "audit generation 2's first drain ({drained:?}) is not where the kernel says it read: {ready:?}"
        ));
    }
    let announced =
        format!("[IPC ] console pid={init_pid}: [INIT] service={AUDIT_SERVICE} ready gen=2");
    let announced_at = after_fault
        .find(&announced)
        .ok_or_else(|| format!("init did not announce {announced:?}"))?;
    if !lines(&after_fault[announced_at..]).any(|line| line.contains(SETTLED)) {
        return Err(format!(
            "init has not printed {SETTLED:?} since audit generation 2 became ready"
        ));
    }
    Ok(State {
        audit_pid: pid,
        ..state
    })
}

/// Everything Ctrl-X must cause, in `segment` (the output since it was typed): the console
/// service faults and is reaped, init restarts it once, generation 2 is granted its port and
/// the serial device, the shell's console client capability is re-issued for that port, the
/// new instance reports ready and init settles, all under the same shell.
fn check_console_fault(segment: &str, state: State) -> Result<State, String> {
    let armed = only_kernel_line(segment, "[HOOK] console fault armed ")?;
    let old = number(armed, "pid")?;
    if number(armed, "gen")? != 1 || field(armed, "user_rip") != Some("0x0") {
        return Err(format!("unexpected {armed:?}"));
    }
    let fault_prefix = format!("[PROC] fault pid={old} vector=14 ");
    let faulted_at = line_at(segment, &fault_prefix)
        .map_err(|_| format!("the console service did not fault: no {fault_prefix:?}"))?;
    check_console_restart(segment, &segment[faulted_at..], state, old, 2)
}

/// Everything Ctrl-N must cause (#376), in `segment`: the kernel mutes the reports of console
/// generation 2, which keeps running; one liveness period after its last report init logs it
/// unhealthy and terminates it, without a fault; then the restart as for a fault, as
/// generation 3 under the row's second retry.
fn check_console_hang(segment: &str, state: State) -> Result<State, String> {
    let console = state
        .console
        .ok_or_else(|| "no restarted console service to hang".to_owned())?;
    let muted = only_kernel_line(segment, "[HOOK] console health muted ")?;
    let old = number(muted, "pid")?;
    if old != console.pid || number(muted, "gen")? != console.generation {
        return Err(format!(
            "expected console pid={} gen={} muted: {muted:?}",
            console.pid, console.generation
        ));
    }
    let unhealthy_prefix = format!(
        "[IPC ] console pid={}: [INIT] unhealthy console reason=timeout gen={} ",
        state.init_pid, console.generation
    );
    let unhealthy = only_kernel_line(segment, &unhealthy_prefix)
        .map_err(|reason| format!("init did not end the silent console service: {reason}"))?;
    // Init notices at the period's end, the report before the mute being at most a report
    // interval before the mute itself.
    let quiet_ms = number(unhealthy, "quiet-ms")?;
    if !(CONSOLE_LIVENESS_PERIOD_MS..CONSOLE_LIVENESS_PERIOD_MS + LIVENESS_SLACK_MS)
        .contains(&quiet_ms)
    {
        return Err(format!(
            "expected init to end the console service {CONSOLE_LIVENESS_PERIOD_MS} ms after its last report: {unhealthy:?}"
        ));
    }
    if lines(segment).any(|line| line.contains(&format!("[PROC] fault pid={old} "))) {
        return Err(format!("the muted console pid={old} faulted"));
    }
    let terminate = format!("[SVC ] terminate service={CONSOLE_SERVICE} pid={old}");
    let terminated_at = line_at(segment, &terminate)
        .map_err(|_| format!("init did not terminate the silent console: no {terminate:?}"))?;
    if terminated_at < line_at(segment, unhealthy)? {
        return Err("the console service was terminated before init found it unhealthy".to_owned());
    }
    check_console_restart(
        segment,
        &segment[terminated_at..],
        state,
        old,
        console.generation + 1,
    )
}

/// The console service's instance `old` ended in `after_end` (the output from its end on), and
/// init brought up `generation` in its place under the row's restart policy: reaped clean, the
/// retry, the new instance granted its port and the serial device, the shell's console client
/// re-issued for that port, the new instance's ready and init settled, all under the same shell
/// (`segment` is the whole step).
fn check_console_restart(
    segment: &str,
    after_end: &str,
    state: State,
    old: u64,
    generation: u64,
) -> Result<State, String> {
    let State {
        init_pid, shell, ..
    } = state;
    let attempt = generation - 1;
    let restart = format!(
        "[IPC ] console pid={init_pid}: [SUP ] restart service={CONSOLE_SERVICE} attempt={attempt}"
    );
    if !lines(after_end).any(|line| line.contains(&restart)) {
        return Err(format!(
            "init has not restarted the console service ({restart:?})"
        ));
    }
    let reaped = format!("[SVC ] reaped service={CONSOLE_SERVICE} pid={old} ");
    match crate::system_desktop::whole_line(after_end, &reaped) {
        Some((_, "residue=0")) => {}
        Some((_, residue)) => return Err(format!("console pid={old} reaped with {residue}")),
        None => {
            return Err(format!(
                "the ended console service was not reaped: no {reaped:?}"
            ))
        }
    }
    let launch = only_kernel_line(
        after_end,
        &format!("[SVC ] launch service={CONSOLE_SERVICE} "),
    )
    .map_err(|reason| format!("console generation {generation}: {reason}"))?;
    let pid = number(launch, "pid")?;
    if number(launch, "gen")? != generation || pid == old {
        return Err(format!(
            "expected a new console pid at gen={generation}: {launch:?}"
        ));
    }
    // The port is named by the new process's instance generation, which the grant line gives.
    let granted_prefix = format!("[CONS] authority granted pid={pid} port={CONSOLE_SERVICE}:");
    let granted = only_kernel_line(after_end, &granted_prefix)?;
    let port_generation = granted[granted_prefix.len()..]
        .split(' ')
        .next()
        .unwrap_or_default();
    if granted[granted_prefix.len() + port_generation.len()..]
        != *" rights=serve registered=1 device=read|write"
    {
        return Err(format!("unexpected {granted:?}"));
    }
    let granted_at = line_at(after_end, granted)?;
    let reissued = format!(
        "[CONS] client reissued holder={} port={CONSOLE_SERVICE}:{port_generation}",
        shell.pid
    );
    let reissued_at = line_at(after_end, &reissued).map_err(|_| format!("no {reissued:?}"))?;
    if reissued_at < granted_at {
        return Err("the shell's console client was reissued before the new port".to_owned());
    }
    let ready = only_kernel_line(
        after_end,
        &format!("[SVC ] ready service={CONSOLE_SERVICE} "),
    )
    .map_err(|reason| format!("console generation {generation}: {reason}"))?;
    if number(ready, "pid")? != pid
        || number(ready, "gen")? != generation
        || field(ready, "source") != Some("live-instance")
    {
        return Err(format!(
            "console launched as pid={pid} gen={generation} but ready says {ready:?}"
        ));
    }
    let announced = format!(
        "[IPC ] console pid={init_pid}: [INIT] service={CONSOLE_SERVICE} ready gen={generation}"
    );
    let announced_at = after_end
        .find(&announced)
        .ok_or_else(|| format!("init did not announce {announced:?}"))?;
    if !lines(&after_end[announced_at..]).any(|line| line.contains(SETTLED)) {
        return Err(format!(
            "init has not printed {SETTLED:?} since console generation {generation} became ready"
        ));
    }
    // The native serial shell is a plain console client: it reconnects itself (#392).
    if state.kind == ShellKind::Native {
        let reconnected = format!("[IPC ] console pid={}: {NSH_RECONNECTED}", shell.pid);
        let reconnected_at =
            line_at(after_end, &reconnected).map_err(|_| format!("no {reconnected:?}"))?;
        if reconnected_at < reissued_at {
            return Err("the shell reconnected before its console client was reissued".to_owned());
        }
    }
    check_same_shell(segment, shell)?;
    Ok(State {
        console: Some(Network { pid, generation }),
        ..state
    })
}

/// The typed line's output and a prompt, and the restarted console service's report that typed
/// input answered a read: input reached the shell through the new instance.
fn check_console_input(segment: &str, want: &[&str], state: State) -> Result<State, String> {
    let console = state
        .console
        .ok_or_else(|| "no restarted console service".to_owned())?;
    check_lines(segment, want)?;
    let served = format!("[IPC ] console pid={}: {SERIAL_INPUT_SERVED}", console.pid);
    if !lines(segment).any(|line| line.contains(&served)) {
        return Err(format!("no {served:?}"));
    }
    Ok(state)
}

/// Whether `step` has completed within `segment` (the output since it was typed), the fixture
/// peer having gone from `before` to `now` meanwhile.
fn check_step(
    step: &Step,
    segment: &str,
    before: FixtureCounts,
    now: FixtureCounts,
    state: State,
) -> Result<State, String> {
    match step.expect {
        Expect::Network {
            lines: want,
            fixture_a_answers,
            http_responses,
            allowed,
        } => {
            check_lines(segment, want)?;
            if let Some(destination) = allowed {
                check_allowed(segment, destination, state)?;
            }
            let answers = now
                .fixture_a_answers
                .saturating_sub(before.fixture_a_answers);
            let responses = now.http_responses.saturating_sub(before.http_responses);
            let refused = now.http_refused.saturating_sub(before.http_refused);
            if answers < fixture_a_answers || responses != http_responses || refused != 0 {
                return Err(format!(
                    "the fixture peer sent {answers} A answers, answered {responses} received HTTP requests and refused {refused} while the step ran, not {fixture_a_answers}, {http_responses} and 0"
                ));
            }
            Ok(state)
        }
        Expect::Held => {
            if now.held_connections <= before.held_connections {
                return Err("the fixture peer holds no connection from the reader".to_owned());
            }
            if now.held_requests <= before.held_requests {
                return Err(
                    "the fixture peer has not received the reader's request on the hold port"
                        .to_owned(),
                );
            }
            if prompt_after(segment, 0).is_some() {
                return Err("the shell prompted: the reader is not blocked".to_owned());
            }
            Ok(state)
        }
        Expect::Fault => check_fault(segment, state),
        Expect::AuditFlood => check_audit_flood(segment, state),
        Expect::AuditFault => check_audit_fault(segment, state),
        Expect::ConsoleFault => check_console_fault(segment, state),
        Expect::ConsoleHang => check_console_hang(segment, state),
        Expect::ConsoleInput(want) => check_console_input(segment, want, state),
        Expect::Refused { destination } => check_refused(segment, destination, before, now, state),
    }
}

/// The ledger record of an allowed connection (#408), printed by the audit service: the
/// serial shell's row as the app, and as the client the shell itself (native) or a process
/// other than the shell (BusyBox's `wget` child, of the same app through `fork`).
fn check_allowed(segment: &str, destination: &str, state: State) -> Result<(), String> {
    let prefix = format!("[IPC ] console pid={}: [ADT ] #", state.audit_pid);
    let suffix = format!(" allow net {destination} app={SERIAL_SHELL_ROW:#x}");
    let record = kernel_lines(segment, &prefix)
        .find(|line| line.ends_with(&suffix))
        .ok_or_else(|| format!("waiting for the audit service to print {suffix:?}"))?;
    let holder = record[prefix.len()..]
        .split(' ')
        .nth(1)
        .and_then(|holder| holder.parse::<u64>().ok())
        .ok_or_else(|| format!("no holder in {record:?}"))?;
    match state.kind {
        ShellKind::Native if holder != state.shell.pid => Err(format!(
            "the allowed connection names pid={holder}, not the shell pid={}: {record:?}",
            state.shell.pid
        )),
        ShellKind::BusyBox if holder == state.shell.pid => Err(format!(
            "the allowed connection names the shell itself: {record:?}"
        )),
        _ => Ok(()),
    }
}

/// The refusal record, printed by the audit service: for the native shell, the shell itself,
/// which connects directly; for BusyBox, a holder other than the shell (its `wget` child, which
/// inherited the shell's app through `fork`). Then a prompt, with nothing having reached the
/// fixture.
fn check_refused(
    segment: &str,
    destination: &str,
    before: FixtureCounts,
    now: FixtureCounts,
    state: State,
) -> Result<State, String> {
    let prefix = format!("[IPC ] console pid={}: [ADT ] #", state.audit_pid);
    let suffix = format!(" dest net {destination}");
    let record = kernel_lines(segment, &prefix)
        .find(|line| line.ends_with(&suffix))
        .ok_or_else(|| format!("waiting for the audit service to print {suffix:?}"))?;
    let holder = record[prefix.len()..]
        .split(' ')
        .nth(1)
        .and_then(|holder| holder.parse::<u64>().ok())
        .ok_or_else(|| format!("no holder in {record:?}"))?;
    match state.kind {
        ShellKind::Native if holder != state.shell.pid => {
            return Err(format!(
                "the refusal names pid={holder}, not the shell pid={}: {record:?}",
                state.shell.pid
            ));
        }
        ShellKind::BusyBox if holder == state.shell.pid => {
            return Err(format!("the refusal names the shell itself: {record:?}"));
        }
        _ => {}
    }
    if prompt_after(segment, 0).is_none() {
        return Err("no prompt after the refused connect".to_owned());
    }
    let answers = now
        .fixture_a_answers
        .saturating_sub(before.fixture_a_answers);
    let responses = now.http_responses.saturating_sub(before.http_responses);
    if answers != 0 || responses != 0 {
        return Err(format!(
            "the fixture peer sent {answers} A answers and {responses} HTTP responses during a refused step"
        ));
    }
    Ok(state)
}

/// How many lines each prefix must have over a whole boot of `kind`: one shell launch, two
/// network launches and one armed network fault in both; the native boot also faults and
/// restarts the audit and console services and hangs the console, and has no Linux process at
/// all; the BusyBox boot loses its Linux socket once.
fn whole_run_counts(kind: ShellKind) -> Vec<(String, usize)> {
    let native = kind == ShellKind::Native;
    let both = |native_count: usize, busybox_count: usize| {
        if native {
            native_count
        } else {
            busybox_count
        }
    };
    vec![
        (format!("[SVC ] launch service={SHELL_SERVICE} "), 1),
        (format!("[SVC ] launch service={NETWORK_SERVICE} "), 2),
        (
            format!("[SVC ] launch service={AUDIT_SERVICE} "),
            both(2, 1),
        ),
        (
            format!("[SVC ] launch service={CONSOLE_SERVICE} "),
            both(3, 1),
        ),
        ("[SUP ] restart service=".to_owned(), both(4, 1)),
        ("[PROC] fault pid=".to_owned(), both(3, 1)),
        ("[HOOK] network fault armed ".to_owned(), 1),
        ("[HOOK] console fault armed ".to_owned(), both(1, 0)),
        ("[HOOK] audit fault armed ".to_owned(), both(1, 0)),
        (SERIAL_INPUT_SERVED.to_owned(), both(3, 1)),
        ("[HOOK] console health muted ".to_owned(), both(1, 0)),
        ("[INIT] unhealthy ".to_owned(), both(1, 0)),
        ("[HOOK] audit flood ".to_owned(), both(1, 0)),
        ("[NET ] linux sockets lost ".to_owned(), both(0, 1)),
        (CLIENT_REQUESTS_RESET.to_owned(), both(1, 0)),
        (NSH_RECONNECTED.to_owned(), both(2, 0)),
    ]
}

/// Whole-run checks once every step of a boot of `kind` has passed.
fn check_whole(transcript: &str, kind: ShellKind) -> Result<(), String> {
    if let Some(failure) = first_guest_failure(transcript, true) {
        return Err(format!("guest failure {failure:?}"));
    }
    for forbidden in ["[INIT] gave up", "[INIT] not starting"] {
        if let Some(line) = lines(transcript).find(|line| line.contains(forbidden)) {
            return Err(format!("{forbidden:?} in {line:?}"));
        }
    }
    // #405: the native boot runs nothing on the Linux personality.
    if kind == ShellKind::Native {
        if let Some(line) = lines(transcript).find(|line| line.contains("[LNX ] ")) {
            return Err(format!(
                "a Linux process ran in the native shell boot: {line:?}"
            ));
        }
    }
    for (prefix, want) in whole_run_counts(kind) {
        let got = kernel_lines(transcript, &prefix).count();
        if got != want {
            return Err(format!("{got} lines {prefix:?}, expected {want}"));
        }
    }
    Ok(())
}

fn save_transcript(boot: &Boot, transcript: &[u8]) -> Result<(), XtaskError> {
    let dir = xtask_artifact_root().join("system");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(boot.transcript);
    std::fs::write(&path, transcript)?;
    println!("[STM ] {} serial transcript: {}", boot.name, path.display());
    Ok(())
}

/// The data disk the shell boots use, recreated before each.
fn fresh_disk() -> Result<std::path::PathBuf, XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join("system")
        .join(SYSTEM_DATA_DISK_FILENAME);
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    Ok(disk)
}

/// One shell boot of the hooks build on a fresh lane-owned disk, the host typing `boot`'s steps
/// into the shell over a loopback COM1. Returns the [`State`] after the boot and after each step.
fn run_boot(boot: &Boot) -> Result<Vec<State>, XtaskError> {
    println!("\n[STM ] {}", boot.name);
    let disk = fresh_disk()?;
    let peer = start_shell_fixture_peer()?;
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let extra_args = match boot.kind {
        ShellKind::Native => Vec::new(),
        ShellKind::BusyBox => crate::system_boot::busybox_qemu_args(),
    };
    let config = VmLaunchConfig {
        serial_tcp_port: Some(listener.local_addr()?.port()),
        extra_args,
        ..system_vm_config(disk, Some(peer.port()))
    };
    let result = drive(&listener, config, &peer, boot);
    let counts = peer.shutdown();
    let (transcript, states) = result?;
    check_whole(&String::from_utf8_lossy(&transcript), boot.kind)
        .and_then(|()| check_fixture_totals(counts))
        .map_err(|reason| XtaskError::Validation(format!("system {}: {reason}", boot.name)))?;
    Ok(states)
}

/// `test-system`: the three desktop boots, then the native shell boot and the BusyBox boot.
pub(crate) fn run() -> Result<(), XtaskError> {
    println!(
        "[STM ] test-system boots the {HOOKS_FEATURE} build: the default image plus test hooks (COM1 fault bytes for the network service, compositor, desktop shell, app, console service and audit service; desktop resource, quiet and stale-generation evidence; per-input trace lines)"
    );
    let disk = fresh_disk()?;
    crate::system_desktop::run(&[HOOKS_FEATURE], &disk)?;
    let native = run_boot(&NATIVE_BOOT)?;
    let busybox = run_boot(&BUSYBOX_BOOT)?;
    let (before, after) = (native[0], native[native.len() - 1]);
    let (linux_before, linux_after) = (busybox[0], busybox[busybox.len() - 1]);
    println!(
        "\n[STM ] PASS ({HOOKS_FEATURE} build). Native shell boot: after {AUDIT_FLOOD_DENIALS} audit denials of the shell, the audit service pid={} printed the witness and the one record that counts all {AUDIT_FLOOD_DENIALS} denials, with nothing lost; Ctrl-Y faulted it and init restarted it as pid={}, which resumed from its persisted cursor without printing the flood again; nsh pid={} resolved and fetched through network pid={} gen={}; a fetch held on the fixture's hold port failed with a reset when Ctrl-\\ faulted the network service, init restarted it as pid={} gen={}, the shell's client capability was re-issued for it, and from the same shell resolve and fetch worked again; Ctrl-X faulted the console service and Ctrl-N silenced its successor, init restarted it each time (last as pid={}), the shell reconnected and a typed echo reached it; a fetch to port 0 was refused by its network policy and audited under the shell's own pid. BusyBox boot: a wget blocked in a TCP read through network pid={} woke with ECONNRESET when its Linux socket was lost, wget worked again through pid={}, and the refused wget was audited under its forked child",
        before.audit_pid,
        after.audit_pid,
        before.shell.pid,
        before.network.pid,
        before.network.generation,
        after.network.pid,
        after.network.generation,
        after.console.map_or(0, |console| console.pid),
        linux_before.network.pid,
        linux_after.network.pid,
    );
    Ok(())
}

/// The two network-generation HTTP steps' requests, one per network generation, in each boot.
const SYSTEM_HTTP_REQUESTS: u32 = 2;

/// What the fixture peer served over one boot: each HTTP step's request answered, no
/// connection refused, and the one held connection's request received and never answered.
fn check_fixture_totals(counts: FixtureCounts) -> Result<(), String> {
    counts.require_http_requests("test-system", SYSTEM_HTTP_REQUESTS)?;
    if counts.held_connections != 1 || counts.held_requests != 1 {
        return Err(format!(
            "the fixture's hold port held {} connection(s) and received {} request(s) on them, expected 1 and 1",
            counts.held_connections, counts.held_requests
        ));
    }
    Ok(())
}

/// Boots QEMU and types the script. Returns the transcript and the [`State`] after the boot
/// and after each step.
fn drive(
    listener: &TcpListener,
    config: VmLaunchConfig,
    peer: &M7FixturePeer,
    boot: &Boot,
) -> Result<(Vec<u8>, Vec<State>), XtaskError> {
    let mut vm = prepare_vm(false, false, boot.features, config)?;
    announce_qemu_version(&vm.qemu);
    vm.qemu.stdin(Stdio::null());
    let deadline = Instant::now() + LANE_TIMEOUT;
    let mut child = ReapOnDrop(vm.qemu.spawn()?);
    let stream = accept_serial(listener, &mut child, deadline)?;
    let mut writer = stream.writer()?;
    let (tx, rx) = mpsc::channel();
    let _reader = spawn_serial_reader(stream, tx);
    converse(
        &rx,
        &mut writer,
        &mut child,
        &|| peer.counts(),
        boot,
        STEP_TIMEOUT,
        deadline,
    )
}

/// [`drive`]'s loop, on the booted QEMU `child`: types each step of `boot` to `writer` once the
/// one before it is complete.
///
/// Output read before the step's `step_timeout` or `deadline`, whichever is first, decides the
/// step ([`receive_until`]), however late the loop gets to it. A step that must stay complete for
/// a while, and became so in time, may finish that while past its timeout; output it prints then
/// can only fail it, and is always looked at before the step counts, even when the loop gets to
/// it only after that while. Whatever is taken in behind a step that is complete once its time
/// is up can still fail it too: the step is judged once more with it. Nothing is typed after
/// `deadline`.
fn converse(
    rx: &mpsc::Receiver<SerialRead>,
    writer: &mut impl Write,
    child: &mut ReapOnDrop,
    counts: &dyn Fn() -> FixtureCounts,
    boot: &Boot,
    step_timeout: Duration,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<State>), XtaskError> {
    let steps = boot.steps;
    let mut transcript = Vec::new();
    let mut checks = OutputChecks::new(&[GAVE_UP]);
    let mut states: Vec<State> = Vec::new();
    // Where the step being waited for was typed, and the fixture counts then.
    let mut typed_at = 0usize;
    let mut counts_then = FixtureCounts::default();
    let mut step_started = Instant::now();
    // When the current step's check first passed, for steps that must stay passing.
    let mut passing_since: Option<Instant> = None;
    // Set when the step's time is found to have run out while its check passes: when it has
    // passed long enough.
    let mut settle_until: Option<Instant> = None;
    // How much of the transcript was echoed.
    let mut echoed = 0usize;
    let fail = |transcript: &[u8], message: String| {
        let _ = save_transcript(boot, transcript);
        Err(XtaskError::Validation(format!(
            "system {}: {message}; tail {:?}",
            boot.name,
            tail(transcript)
        )))
    };
    // The check of the current step, or of the boot, on its output so far.
    let judge = |segment: &[u8], states: &[State], counts_then: FixtureCounts| {
        let segment = String::from_utf8_lossy(segment);
        match states.last() {
            None => check_boot_segment(&segment, boot.kind),
            Some(state) => check_step(
                &steps[states.len() - 1],
                &segment,
                counts_then,
                counts(),
                *state,
            ),
        }
    };
    loop {
        let received = receive_until(
            rx,
            settle_until.unwrap_or(deadline.min(step_started + step_timeout)),
            Duration::from_millis(50),
            MAX_RECEIVE_BYTES,
            &mut transcript,
        );
        if transcript.len() > echoed {
            print!("{}", String::from_utf8_lossy(&transcript[echoed..]));
            let _ = std::io::stdout().flush();
        }
        echoed = transcript.len();
        let (expired, late) = match received {
            Received::Deadline(late) => (true, late),
            received => {
                if let Some(gone) = checks.port_gone(received, child, &transcript)? {
                    return fail(&transcript, gone);
                }
                (settle_until.is_some(), None)
            }
        };
        let waiting = match states.len() {
            0 => "boot",
            done => steps[done - 1].name,
        };
        let progress = judge(&transcript[typed_at..], &states, counts_then);
        let refused = counts().http_refused;
        if refused != 0 {
            return fail(
                &transcript,
                format!(
                    "the fixture refused {refused} HTTP connection(s) without a complete request in {waiting:?}"
                ),
            );
        }
        if let Some(bad) = checks.next_in(&transcript) {
            let reason = progress.as_ref().err().cloned().unwrap_or_default();
            return fail(&transcript, format!("{bad} in {waiting:?} ({reason})"));
        }
        let now = Instant::now();
        match progress {
            Ok(mut next) => {
                let settle = match states.len().checked_sub(1) {
                    None => READER_POLLS_SETTLE,
                    Some(index) if steps[index].expect == Expect::Held => HOLD_SETTLE,
                    Some(_) => Duration::ZERO,
                };
                let since = *passing_since.get_or_insert(now);
                // Even if it has passed for long enough by now, what the guest printed in that
                // while after the step's time ran out is still to be checked.
                let unchecked = expired && settle_until.is_none() && !settle.is_zero();
                if now.duration_since(since) < settle || unchecked {
                    if expired {
                        settle_until = Some(since + settle);
                        // The next pass checks it with whatever follows it.
                        transcript.extend(late.into_iter().flat_map(|late| late.bytes));
                    }
                    continue;
                }
                passing_since = None;
                settle_until = None;
                let mut note = "the lane deadline has passed";
                if expired {
                    // The step was complete without it, but it can still break the step or fail
                    // the lane. It is read before the next step is typed, so it belongs before
                    // that one's output.
                    let (received, printed) = after_deadline(rx, late, &mut transcript);
                    if let Some(gone) = checks.port_gone(received, child, &transcript)? {
                        return fail(&transcript, gone);
                    }
                    if let Some(bad) = checks.next_in(&transcript) {
                        return fail(&transcript, format!("{bad} after {waiting:?}"));
                    }
                    next = match judge(&transcript[typed_at..], &states, counts_then) {
                        Ok(next) => next,
                        Err(reason) => {
                            return fail(
                                &transcript,
                                format!("timed out in {waiting:?}: {reason}; {printed}"),
                            )
                        }
                    };
                    echoed = transcript.len();
                    note = printed;
                }
                states.push(next);
                if states.len() == steps.len() + 1 {
                    if let Err(missing) = checks.require_kernel_banner() {
                        return fail(&transcript, missing);
                    }
                    save_transcript(boot, &transcript)?;
                    return Ok((transcript, states));
                }
                let step = &steps[states.len() - 1];
                if now >= deadline {
                    return fail(
                        &transcript,
                        format!(
                            "timed out with {waiting:?} complete and {:?} not typed yet; {note}",
                            step.name
                        ),
                    );
                }
                println!("\n[STM ] step {:?}", step.name);
                typed_at = transcript.len();
                counts_then = counts();
                writer.write_all(step.send)?;
                writer.flush()?;
                step_started = now;
            }
            Err(reason) => {
                passing_since = None;
                if expired {
                    let (_, note) = after_deadline(rx, late, &mut transcript);
                    return fail(
                        &transcript,
                        format!("timed out in {waiting:?}: {reason}; {note}"),
                    );
                }
                if let Some(status) = child.try_wait()? {
                    return fail(
                        &transcript,
                        format!("QEMU exited with {status} in {waiting:?}: {reason}"),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_input_lane::test_support::{read_at, running_child, LATE_FAILURES};
    use crate::serial_input_lane::SerialEvent;
    use crate::serial_port::test_support::reset_port;
    use crate::system_shell::{expected_authority, expected_native_authority, NATIVE_READY_SUFFIX};

    /// [`receive_until`] as the drive loops call it, its deadline far off.
    fn receive_queued(
        rx: &mpsc::Receiver<SerialEvent>,
        wait: Duration,
        transcript: &mut Vec<u8>,
    ) -> Received {
        let deadline = Instant::now() + Duration::from_secs(3600);
        receive_until(rx, deadline, wait, MAX_RECEIVE_BYTES, transcript)
    }

    #[test]
    fn one_receive_takes_every_queued_chunk_so_reading_keeps_up_with_the_guest() {
        let (tx, rx) = mpsc::channel();
        for _ in 0..10_000 {
            tx.send(SerialEvent::Bytes(b"ab".to_vec())).unwrap();
        }
        let mut transcript = Vec::new();
        let received = receive_queued(&rx, Duration::ZERO, &mut transcript);
        assert!(matches!(received, Received::Open), "{received:?}");
        assert_eq!(transcript.len(), 20_000);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_receive_stops_at_its_byte_bound_and_the_next_takes_the_rest() {
        let (tx, rx) = mpsc::channel();
        let chunk = vec![b'x'; 4096];
        let chunks = MAX_RECEIVE_BYTES / chunk.len() + 3;
        for _ in 0..chunks {
            tx.send(SerialEvent::Bytes(chunk.clone())).unwrap();
        }
        let mut transcript = Vec::new();
        receive_queued(&rx, Duration::ZERO, &mut transcript);
        assert_eq!(transcript.len(), MAX_RECEIVE_BYTES);
        receive_queued(&rx, Duration::ZERO, &mut transcript);
        assert_eq!(transcript.len(), chunks * chunk.len());
    }

    #[test]
    fn a_receive_keeps_the_bytes_queued_before_the_port_closed() {
        let (tx, rx) = mpsc::channel();
        tx.send(SerialEvent::Bytes(b"last line\n".to_vec()))
            .unwrap();
        tx.send(SerialEvent::Closed).unwrap();
        let mut transcript = Vec::new();
        let received = receive_queued(&rx, Duration::ZERO, &mut transcript);
        assert!(matches!(received, Received::Closed), "{received:?}");
        assert_eq!(transcript, b"last line\n");
        drop(tx);
        let received = receive_queued(&rx, Duration::ZERO, &mut transcript);
        assert!(matches!(received, Received::ReaderStopped), "{received:?}");
    }

    /// [`converse`] on the native boot with nothing but `reads` from the guest, and what it
    /// typed.
    fn converse_on(reads: Vec<SerialRead>, deadline: Instant) -> (String, Vec<u8>) {
        let (tx, rx) = mpsc::channel();
        for read in reads {
            tx.send(read).unwrap();
        }
        let mut typed = Vec::new();
        let error = converse(
            &rx,
            &mut typed,
            &mut running_child(),
            &FixtureCounts::default,
            &NATIVE_BOOT,
            STEP_TIMEOUT,
            deadline,
        )
        .unwrap_err();
        (error.to_string(), typed)
    }

    /// #733: the loop reached a boot read in time only after the deadline. The boot counts, and
    /// may finish settling, but the next step is not typed.
    #[test]
    fn a_boot_read_before_the_deadline_counts_after_it_and_nothing_is_typed() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let boot = boot();
        let (first, last) = boot.split_at(boot.len() - 10);
        let reads = |last_read| vec![read_at(first, early), read_at(last, last_read)];

        let (error, typed) = converse_on(reads(early), deadline);
        assert!(error.contains("with \"boot\" complete"), "{error}");
        assert_eq!(typed, [0u8; 0]);

        let (error, typed) = converse_on(reads(deadline), deadline);
        assert!(error.contains("timed out in \"boot\""), "{error}");
        assert!(
            error.contains("still printing after the deadline"),
            "{error}"
        );
        assert_eq!(typed, [0u8; 0]);
    }

    /// Output read while a step settles past its deadline can still fail it, whether it is the
    /// read that showed the deadline had passed or a later one.
    #[test]
    fn output_read_while_a_step_settles_past_the_deadline_can_only_fail_it() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        for (bad, reason) in [
            ("[X] FAIL boom\n", "[X] FAIL boom"),
            ("[INIT] gave up service=1\n", "[INIT] gave up service=1"),
            (
                "[KERN] init launched pid=9 slot=0 declared-services=5\n",
                "timed out in \"boot\"",
            ),
        ] {
            for quiet in [vec![], vec![read_at("[KERN] quiet\n", deadline)]] {
                let mut reads = vec![read_at(&boot(), early)];
                reads.extend(quiet);
                reads.push(read_at(bad, deadline));
                let (error, typed) = converse_on(reads, deadline);
                assert!(error.contains(reason), "{bad:?}: {error}");
                assert_eq!(typed, [0u8; 0]);
            }
        }
    }

    /// Prints each answer when a step is typed.
    struct Guest(
        mpsc::Sender<SerialRead>,
        std::collections::VecDeque<Vec<SerialRead>>,
    );

    impl Write for Guest {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            for read in self.1.pop_front().expect("a step to answer") {
                self.0.send(read).expect("receiver");
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    type Conversation = (Vec<u8>, Vec<State>);

    /// [`converse`] on a native boot and a step for each of `answers`, which must print `hi`,
    /// and how many answers were left when it ended.
    fn converse_answered(
        answers: Vec<Vec<SerialRead>>,
    ) -> (Result<Conversation, XtaskError>, usize) {
        const HI: Step = Step {
            name: "hi",
            send: b"echo hi\r",
            expect: Expect::Network {
                lines: &["hi"],
                fixture_a_answers: 0,
                http_responses: 0,
                allowed: None,
            },
        };
        const STEPS: [Step; 2] = [HI, HI];
        let boot_only = Boot {
            steps: &STEPS[..answers.len()],
            transcript: "serial-answered-test.log",
            ..NATIVE_BOOT
        };
        let (tx, rx) = mpsc::channel();
        let kernel_boot = format!("[BOOT] UEFI memory map acquired\n{}", boot());
        tx.send(read_at(&kernel_boot, Instant::now())).unwrap();
        let mut guest = Guest(tx, answers.into());
        let result = converse(
            &rx,
            &mut guest,
            &mut running_child(),
            &FixtureCounts::default,
            &boot_only,
            STEP_TIMEOUT,
            Instant::now() + Duration::from_secs(600),
        );
        (result, guest.1.len())
    }

    /// What answers a step, read now, and then `late`, read after any step's timeout.
    fn answer(late: &[&str]) -> Vec<SerialRead> {
        let now = Instant::now();
        let hi = format!("echo hi\r\n[CON ] pid={SHELL}: hi\n{}", prompt_line());
        let late = late
            .iter()
            .map(|text| read_at(text, now + Duration::from_secs(3600)));
        std::iter::once(read_at(&hi, now)).chain(late).collect()
    }

    /// Ends QEMU right behind its answer, which a reset loses and its log has.
    struct CrashingGuest(mpsc::Sender<SerialRead>, String);

    impl Write for CrashingGuest {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            spawn_serial_reader(reset_port("", Some(&self.1)), self.0.clone());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// (In parallel, as each boot takes three seconds to settle.)
    #[test]
    fn a_last_step_whose_answer_was_recovered_fails_every_time() {
        const STEPS: [Step; 1] = [Step {
            name: "hi",
            send: b"echo hi\r",
            expect: Expect::Network {
                lines: &["hi"],
                fixture_a_answers: 0,
                http_responses: 0,
                allowed: None,
            },
        }];
        std::thread::scope(|scope| {
            for run in 0..40 {
                scope.spawn(move || {
                    let (tx, rx) = mpsc::channel();
                    let kernel_boot = format!("[BOOT] UEFI memory map acquired\n{}", boot());
                    tx.send(read_at(&kernel_boot, Instant::now())).unwrap();
                    let more = "[BOOT] more\n".repeat([0, 700][run % 2]);
                    let hi = format!("echo hi\r\n[CON ] pid={SHELL}: hi\n{}", prompt_line());
                    let error = converse(
                        &rx,
                        &mut CrashingGuest(tx, more + &hi),
                        &mut running_child(),
                        &FixtureCounts::default,
                        &Boot {
                            steps: &STEPS,
                            transcript: "serial-recovered-test.log",
                            ..NATIVE_BOOT
                        },
                        STEP_TIMEOUT,
                        Instant::now() + Duration::from_secs(600),
                    )
                    .expect_err("QEMU is gone")
                    .to_string();
                    assert!(error.contains("connection was reset"), "{error}");
                    assert!(error.contains("QEMU was still running"), "{error}");
                });
            }
        });
    }

    /// #733: a step completes on output read in time, and what was read after its timeout and is
    /// already queued still fails the lane, after the last step too. (Each boot takes its three
    /// seconds to settle, so the cases run at once.)
    #[test]
    fn output_read_after_a_completed_steps_timeout_still_fails_the_lane() {
        std::thread::scope(|scope| {
            for steps in [1, 2] {
                for (texts, reason) in LATE_FAILURES {
                    scope.spawn(move || {
                        let mut answers = vec![answer(texts)];
                        answers.resize_with(steps, || answer(&[]));
                        let (result, left) = converse_answered(answers);
                        let error = result.expect_err(reason).to_string();
                        assert!(error.contains(reason), "{steps} steps: {error}");
                        assert_eq!(left, steps - 1);
                    });
                }
                scope.spawn(move || {
                    let mut answers = vec![answer(&["quiet\n"])];
                    answers[0].push(SerialEvent::Closed.into());
                    answers.resize_with(steps, || answer(&[]));
                    let error = converse_answered(answers).0.unwrap_err().to_string();
                    assert!(error.contains("closed the serial port"), "{error}");
                });
            }
        });
    }

    /// #733: harmless output read after a completed step's timeout belongs before the next step,
    /// all of it that is queued: it cannot complete that one.
    #[test]
    fn output_read_after_a_completed_steps_timeout_comes_before_the_next_step() {
        let hi = format!("[CON ] pid={SHELL}: hi\n{}", prompt_line());
        let late = ["[KERN] a\n", &hi, "[KERN] b\n"];
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (result, _) = converse_answered(vec![answer(&late)]);
                let (transcript, states) = result.expect("a correct guest");
                assert_eq!(states.len(), 2);
                assert!(transcript.ends_with(late.concat().as_bytes()));
            });
            scope.spawn(|| {
                let failure = vec![read_at("[X] FAIL boom\n", Instant::now())];
                let (result, _) = converse_answered(vec![answer(&late), failure]);
                let error = result.unwrap_err().to_string();
                assert!(error.contains("[X] FAIL boom"), "{error}");
                // The reason the second step was not complete.
                assert!(!error.contains("()"), "{error}");
            });
        });
    }

    /// #733: output read after the timeout of a step that needs no settling, and already queued
    /// when the loop gets to it, breaks the step if its check no longer holds with it. It does
    /// not if it is harmless, and it never completes the step.
    #[test]
    fn output_read_after_a_completed_steps_timeout_can_break_that_step_only() {
        const FAULT: [Step; 1] = [NATIVE_STEPS[8]];
        assert_eq!(FAULT[0].expect, Expect::ConsoleFault);
        let fault = console_fault();
        let (most, last) = fault.split_at(fault.len() - 10);
        let relaunched = "[SVC ] launch service=22016 pid=12 gen=3\n";
        std::thread::scope(|scope| {
            for (in_time, late, fails) in [
                (&*fault, vec!["[KERN] quiet\n"], false),
                (&fault, vec![relaunched], true),
                (&fault, vec!["[KERN] quiet\n", relaunched], true),
                (most, vec![last], true),
            ] {
                scope.spawn(move || {
                    let boot_only = Boot {
                        steps: &FAULT,
                        transcript: "serial-broken-test.log",
                        ..NATIVE_BOOT
                    };
                    let (tx, rx) = mpsc::channel();
                    let now = Instant::now();
                    let kernel_boot = format!("[BOOT] UEFI memory map acquired\n{}", boot());
                    tx.send(read_at(&kernel_boot, now)).unwrap();
                    let after_any_timeout = now + Duration::from_secs(3600);
                    let reads = late.iter().map(|text| read_at(text, after_any_timeout));
                    let answer = std::iter::once(read_at(in_time, now)).chain(reads);
                    let result = converse(
                        &rx,
                        &mut Guest(tx, [answer.collect()].into()),
                        &mut running_child(),
                        &FixtureCounts::default,
                        &boot_only,
                        STEP_TIMEOUT,
                        now + Duration::from_secs(600),
                    );
                    match result {
                        Ok((transcript, states)) => {
                            assert!(!fails, "{late:?}");
                            assert_eq!(states.len(), 2);
                            assert!(transcript.ends_with(late.concat().as_bytes()));
                        }
                        Err(error) => {
                            assert!(fails, "{late:?}: {error}");
                            let error = error.to_string();
                            assert!(error.contains("timed out in \"console fault\""), "{error}");
                        }
                    }
                });
            }
        });
    }

    /// Init's give-up line split across two passes of the loop. A read as long as a pass may
    /// take ends the first.
    #[test]
    fn a_give_up_line_split_across_passes_fails_the_lane() {
        let now = Instant::now();
        let first = format!("{}\n[INIT] gave u", "x".repeat(MAX_RECEIVE_BYTES));
        let reads = vec![read_at(&first, now), read_at("p service=1\n", now)];
        let (error, _) = converse_on(reads, now + Duration::from_secs(600));
        // Named as the reason, not only shown in the tail.
        assert!(
            error.contains("[INIT] gave up service=1\" printed"),
            "{error}"
        );
    }

    /// The host's side of the stall tests: what the fixture's counts are, and when asking for
    /// them stalls the loop. A pass of the loop asks once it has taken its output.
    #[derive(Default)]
    struct StallingCounts {
        /// The call that stalls, counted from the next one as 1. None at 0.
        stall_in: std::cell::Cell<u32>,
        held: std::cell::Cell<u32>,
    }

    impl StallingCounts {
        fn get(&self) -> FixtureCounts {
            let left = self.stall_in.get();
            if left == 1 {
                std::thread::sleep(READER_POLLS_SETTLE.max(HOLD_SETTLE));
            }
            self.stall_in.set(left.saturating_sub(1));
            counts(0, 0, self.held.get())
        }
    }

    const SHORT_TIMEOUT: Duration = Duration::from_millis(500);

    /// Answers the step typed with the reader held, read now, and `late`, read once the step's
    /// timeout has passed. The first fills a pass of the loop, so `late` is left for the next.
    struct HeldGuest<'a> {
        tx: mpsc::Sender<SerialRead>,
        late: &'static str,
        fixture: &'a StallingCounts,
    }

    impl Write for HeldGuest<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let now = Instant::now();
            let held = "x".repeat(MAX_RECEIVE_BYTES);
            self.tx.send(read_at(&held, now)).expect("receiver");
            let late = read_at(self.late, now + SHORT_TIMEOUT);
            self.tx.send(late).expect("receiver");
            self.fixture.held.set(1);
            // Two calls a pass, so this is in the second.
            self.fixture.stall_in.set(3);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// [`converse`] on a boot of `steps` that reads `reads`, then a [`HeldGuest`]'s answer.
    fn converse_stalled(
        steps: &'static [Step],
        reads: Vec<SerialRead>,
        late: &'static str,
        fixture: &StallingCounts,
        deadline: Instant,
    ) -> Result<Conversation, XtaskError> {
        let boot = Boot {
            steps,
            transcript: "serial-stalled-test.log",
            ..NATIVE_BOOT
        };
        let (tx, rx) = mpsc::channel();
        for read in reads {
            tx.send(read).unwrap();
        }
        let mut guest = HeldGuest { tx, late, fixture };
        converse(
            &rx,
            &mut guest,
            &mut running_child(),
            &|| fixture.get(),
            &boot,
            SHORT_TIMEOUT,
            deadline,
        )
    }

    /// #733: a step is complete, and must stay so for a while. The host stalls until both the
    /// step's time and that while are over, and the guest broke the step in between: the loop
    /// must still look at that, though it finds the while over. Harmless output does not fail it.
    #[test]
    fn a_boot_broken_while_it_settles_during_a_host_stall_fails() {
        let launch = "[KERN] init launched pid=9 slot=0 declared-services=5\n";
        let quiet = "[KERN] quiet\n";
        // What is read at the deadline, and what is read once the while is over too.
        for (late, last, fails) in [
            (quiet, None, false),
            (launch, None, true),
            (quiet, Some(quiet), false),
            (quiet, Some(launch), true),
        ] {
            let now = Instant::now();
            let deadline = now + SHORT_TIMEOUT;
            // Fills the first pass.
            let filler = "x".repeat(MAX_RECEIVE_BYTES);
            let first = format!("[BOOT] UEFI memory map acquired\n{filler}\n{}", boot());
            let mut reads = vec![read_at(&first, now), read_at(late, deadline)];
            let after_settling = deadline + READER_POLLS_SETTLE * 2;
            reads.extend(last.map(|last| read_at(last, after_settling)));
            let fixture = StallingCounts::default();
            // One call a pass, so this is in the second.
            fixture.stall_in.set(2);
            let result = converse_stalled(&[], reads, "", &fixture, deadline);
            assert_eq!(result.is_err(), fails, "{late:?} {last:?}");
            if let Err(error) = result {
                let error = error.to_string();
                assert!(error.contains("timed out in \"boot\""), "{error}");
            }
        }
    }

    /// A pass that ends at its byte limit reads nothing behind it. Past the deadline the error
    /// still says why the next step was not typed.
    #[test]
    fn a_boot_that_fills_a_pass_past_the_deadline_is_reported_with_a_reason() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let filler = "x".repeat(MAX_RECEIVE_BYTES);
        let reads = vec![
            read_at(&format!("{}\n{filler}\n", boot()), early),
            read_at(&filler, early),
        ];
        let fixture = StallingCounts::default();
        // One call a pass, so the boot has settled by the end of the second, which its read
        // fills.
        fixture.stall_in.set(2);
        let error = converse_stalled(NATIVE_BOOT.steps, reads, "", &fixture, deadline)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not typed yet; the lane deadline has passed; tail"),
            "{error}"
        );
    }

    /// The same for the reader that must stay held.
    #[test]
    fn a_held_reader_released_during_a_host_stall_fails_its_step() {
        const HELD: [Step; 1] = [NATIVE_STEPS[4]];
        assert_eq!(HELD[0].expect, Expect::Held);
        for (late, fails) in [("\n[KERN] quiet\n", false), ("\n[CON ] pid=4: $ \n", true)] {
            let now = Instant::now();
            let first = format!("[BOOT] UEFI memory map acquired\n{}", boot());
            let fixture = StallingCounts::default();
            let far = now + Duration::from_secs(600);
            let result = converse_stalled(&HELD, vec![read_at(&first, now)], late, &fixture, far);
            assert_eq!(result.is_err(), fails, "{late:?}");
            if let Err(error) = result {
                let error = error.to_string();
                assert!(error.contains("the reader is not blocked"), "{error}");
            }
        }
    }

    const INIT: u64 = 1;
    const SHELL: u64 = 4;
    const NET1: u64 = 3;
    const NET2: u64 = 8;
    const AUDIT: u64 = 2;
    const CONS1: u64 = 5;
    const CONS2: u64 = 10;
    const CONS3: u64 = 12;
    const AUDIT2: u64 = 9;

    /// The audit fault after the flood (whose last sequence is 300), with the restarted
    /// instance resuming at 301.
    fn audit_fault() -> String {
        format!(
            "[HOOK] audit fault armed pid={AUDIT} gen=1 user_rip=0x0 parked-in=native at-ms=9\n\
             [PROC] fault pid={AUDIT} vector=14 err=0x14\n\
             [SVC ] reaped service=21760 pid={AUDIT} residue=0\n\
             [IPC ] console pid={INIT}: [SUP ] restart service=21760 attempt=1\n\
             {authority}\n\
             [SVC ] launch service=21760 pid={AUDIT2} gen=2\n\
             [IPC ] console pid={AUDIT2}: [ADT ] wall boot=2026-11-27T10:49:48Z\n\
             [IPC ] console pid={AUDIT2}: [ADT ] store boot=1 segment=0 records=180 verified=180\n\
             [IPC ] console pid={AUDIT2}: [ADT ] store resumed next=311 printed=310\n\
             [IPC ] console pid={AUDIT2}: [ADT ] lost first=311 missing=2\n\
             [IPC ] console pid={AUDIT2}: [ADT ] drained through=330 records=18 lost=2\n\
             [SVC ] ready service=21760 pid={AUDIT2} gen=2 source=live-instance kernel-observed audit-read-through=330 audit-next=331 audit-dropped=106 service-reported first-drain-records=18\n\
             [IPC ] console pid={INIT}: [INIT] service=21760 ready gen=2\n\
             [IPC ] console pid={INIT}: {SETTLED}\n",
            authority = crate::system_boot::expected_audit_authority(AUDIT2),
        )
    }

    fn flooded() -> State {
        State {
            flood_last: 300,
            ..booted()
        }
    }

    #[test]
    fn a_restarted_audit_service_resumes_from_its_cursor_and_prints_nothing_again() {
        let state = check_audit_fault(&audit_fault(), flooded()).expect("audit fault");
        assert_eq!(state.audit_pid, AUDIT2);
        assert_eq!(
            State {
                audit_pid: AUDIT,
                ..state
            },
            flooded()
        );
        for (from, to) in [
            ("store resumed next=311", "store resumed next=1"),
            ("printed=310", "printed=299"),
            ("next=311 printed=310", "next=312 printed=310"),
            ("store boot=1", "store boot=2"),
            ("records=180 verified=180", "records=0 verified=0"),
            ("lost first=311 missing=2", "lost first=300 missing=2"),
            ("lost first=311 missing=2", "#290 4 noright audit"),
            ("audit-read-through=330", "audit-read-through=329"),
            (
                "ready service=21760 pid=9 gen=2",
                "ready service=21760 pid=9 gen=1",
            ),
            (
                "launch service=21760 pid=9 gen=2",
                "launch service=21760 pid=2 gen=2",
            ),
            ("audit-read=1 audit-store=1", "audit-read=1 audit-store=0"),
            ("residue=0", "residue=1"),
            ("attempt=1", "attempt=2"),
            (
                "[HOOK] audit fault armed pid=2",
                "[HOOK] audit fault armed pid=3",
            ),
            (
                "[INIT] service=21760 ready gen=2",
                "[INIT] service=21760 ready gen=3",
            ),
        ] {
            let text = audit_fault().replace(from, to);
            assert_ne!(text, audit_fault(), "{from}");
            assert!(check_audit_fault(&text, flooded()).is_err(), "{to}");
        }
        let resumed =
            format!("[IPC ] console pid={AUDIT2}: [ADT ] store resumed next=311 printed=310\n");
        assert!(
            check_audit_fault(&audit_fault().replace(&resumed, ""), flooded())
                .unwrap_err()
                .contains("did not resume")
        );
        let failed = audit_fault().replace(
            &resumed,
            &format!("{resumed}[IPC ] console pid={AUDIT2}: [ADT ] FAIL store write status=0x5\n"),
        );
        assert!(check_audit_fault(&failed, flooded()).is_err());
        let unsettled =
            audit_fault().replace(&format!("[IPC ] console pid={INIT}: {SETTLED}\n"), "");
        assert!(check_audit_fault(&unsettled, flooded()).is_err());
    }

    fn console_fault() -> String {
        format!(
            "[HOOK] console fault armed pid={CONS1} gen=1 user_rip=0x0 parked-in=native at-ms=9\n\
             [PROC] fault pid={CONS1} vector=14 err=0x14\n\
             [SVC ] reaped service=22016 pid={CONS1} residue=0\n\
             [IPC ] console pid={INIT}: [SUP ] restart service=22016 attempt=1\n\
             [SVC ] launch service=22016 pid={CONS2} gen=2\n\
             [CONS] authority granted pid={CONS2} port=22016:13 rights=serve registered=1 device=read|write\n\
             [CONS] client reissued holder={SHELL} port=22016:13\n\
             [IPC ] console pid={SHELL}: {NSH_RECONNECTED}\n\
             [SVC ] ready service=22016 pid={CONS2} gen=2 source=live-instance kernel-observed ports=1\n\
             [IPC ] console pid={INIT}: [INIT] service=22016 ready gen=2\n\
             [IPC ] console pid={INIT}: {SETTLED}\n"
        )
    }

    fn echo_again() -> String {
        format!(
            "echo hel''lo-again\r\n\
             [IPC ] console pid={CONS2}: {SERIAL_INPUT_SERVED}\n\
             [CON ] pid={SHELL}: hello-again\n\
             [CON ] pid={SHELL}: $ "
        )
    }

    #[test]
    fn a_console_fault_moves_the_shell_to_generation_2_and_input_follows() {
        let state = check_console_fault(&console_fault(), booted()).expect("console fault");
        assert_eq!(
            state.console,
            Some(Network {
                pid: CONS2,
                generation: 2
            })
        );
        check_console_input(&echo_again(), &["hello-again"], state).expect("echo");
        let error = check_console_input(
            &echo_again().replace(SERIAL_INPUT_SERVED, "nothing"),
            &["hello-again"],
            state,
        )
        .unwrap_err();
        assert!(error.contains(SERIAL_INPUT_SERVED), "{error}");
        let stale = echo_again().replace(&format!("pid={CONS2}:"), &format!("pid={CONS1}:"));
        assert!(check_console_input(&stale, &["hello-again"], state).is_err());
    }

    #[test]
    fn a_console_fault_needs_the_reissue_the_restart_the_reconnect_and_the_same_shell() {
        let booted = booted();
        let reconnected = format!("[IPC ] console pid={SHELL}: {NSH_RECONNECTED}\n");
        let reissued = format!("[CONS] client reissued holder={SHELL} port=22016:13\n");
        for (from, to) in [
            (reissued.clone(), String::new()),
            (
                format!("holder={SHELL} port=22016:13"),
                format!("holder={SHELL} port=22016:12"),
            ),
            ("attempt=1".to_owned(), "attempt=2".to_owned()),
            ("residue=0".to_owned(), "residue=1".to_owned()),
            (
                format!("pid={CONS2} gen=2\n"),
                format!("pid={CONS1} gen=2\n"),
            ),
            (
                format!("[IPC ] console pid={INIT}: {SETTLED}\n"),
                String::new(),
            ),
            (reconnected.clone(), String::new()),
            // Reconnected before there was a client capability to reconnect with.
            (
                format!("{reissued}{reconnected}"),
                format!("{reconnected}{reissued}"),
            ),
        ] {
            let segment = console_fault().replace(&from, &to);
            assert_ne!(segment, console_fault(), "{from:?}");
            assert!(check_console_fault(&segment, booted).is_err(), "{from:?}");
        }
        for exit in [
            format!("[IPC ] console pid={SHELL}: [NSH ] exit reason=console-gone status=1\n"),
            format!("[LNX ] exit pid={SHELL} status=0\n"),
            "[SVC ] launch service=21504 pid=11 gen=2\n".to_owned(),
        ] {
            let exited = format!("{}{exit}", console_fault());
            assert!(check_console_fault(&exited, booted).is_err(), "{exit}");
        }
        // A BusyBox shell keeps its console without saying so.
        let busybox = State {
            kind: ShellKind::BusyBox,
            ..booted
        };
        let quiet = console_fault().replace(&reconnected, "");
        assert!(check_console_fault(&quiet, busybox).is_ok());
    }

    fn network_instance(pid: u64, generation: u64) -> String {
        format!(
            "{}\n\
             [SVC ] launch service=20992 pid={pid} gen={generation}\n\
             [SVC ] ready service=20992 pid={pid} gen={generation} source=live-instance kernel-observed raw-backend=virtio service-reported link-up=1\n\
             [IPC ] console pid={INIT}: [INIT] service=20992 ready gen={generation}\n",
            expected_network_authority(pid)
        )
    }

    /// The native shell boot: no fw_cfg entry, `nsh` on the serial row.
    fn boot() -> String {
        format!(
            "{HOOKS_BANNER}\n\
             [KERN] serial console input on vector=0x31\n\
             [KERN] boot profile=base\n\
             [KERN] init launched pid={INIT} slot=0 declared-services=5\n\
             [IPC ] console pid={INIT}: [INIT] boot profile=base\n\
             [SVC ] launch service=21760 pid={AUDIT} gen=1\n\
             [SVC ] launch service=22016 pid={CONS1} gen=1\n\
             {}\
             {}\n\
             [SVC ] launch service=21504 pid={SHELL} gen=1\n\
             [IPC ] console pid={SHELL}: [NSH ] start pid={SHELL}\n\
             [IPC ] console pid={SHELL}: [NSH ] ready home=on\n\
             [SVC ] ready service=21504 pid={SHELL} gen=1 source=live-instance{NATIVE_READY_SUFFIX}\n\
             [IPC ] console pid={INIT}: [INIT] service=21504 ready gen=1\n\
             [CON ] pid={SHELL}: $ \n\
             [IPC ] console pid={INIT}: {SETTLED}\n",
            network_instance(NET1, 1),
            expected_native_authority(SHELL)
        )
    }

    /// The BusyBox boot: `opt/clean-slate/shell=busybox`.
    fn busybox_boot() -> String {
        format!(
            "{HOOKS_BANNER}\n\
             [KERN] serial console input on vector=0x31\n\
             [KERN] boot profile=base\n\
             [KERN] boot option shell=busybox: the shell rows run BusyBox\n\
             [KERN] init launched pid={INIT} slot=0 declared-services=5\n\
             [IPC ] console pid={INIT}: [INIT] boot profile=base\n\
             [IPC ] console pid={INIT}: [INIT] boot shell=busybox\n\
             [SVC ] launch service=21760 pid={AUDIT} gen=1\n\
             [SVC ] launch service=22016 pid={CONS1} gen=1\n\
             {}\
             {}\n\
             [SVC ] shell process pid={SHELL} gen=1 argv=/bin/sh,-i env=PATH=/bin stdin=1 stdout=1 tmp=1 net-client=1\n\
             [SVC ] launch service=21504 pid={SHELL} gen=1\n\
             [CON ] pid={SHELL}: \n\
             [CON ] pid={SHELL}: # BusyBox v1.37.0 built-in shell (ash)\n\
             [CON ] pid={SHELL}: \n\
             [SVC ] ready service=21504 pid={SHELL} gen=1 source=live-instance kernel-observed first-console-input-wait\n\
             [IPC ] console pid={INIT}: [INIT] service=21504 ready gen=1\n\
             [IPC ] console pid={INIT}: {SETTLED}\n",
            network_instance(NET1, 1),
            expected_authority(SHELL)
        )
    }

    /// Ctrl-\ under the native shell's held `fetch`: no Linux socket to lose, and `fetch` itself
    /// reports the reset.
    fn fault() -> String {
        format!(
            "[HOOK] network fault armed pid={NET1} gen=1 user_rip=0x0 parked-in=native\n\
             [PROC] fault pid={NET1} vector=14 err=0x14\n\
             [PROC] fault rip=0x0000000000000000 cr2=0x0000000000000000 instruction_fetch=1\n\
             [NET ] requeued in-service=1 service_pid={NET1}\n\
             [CAP ] net client revoked count=1 reason=instance-gone\n\
             [NET ] client requests reset count=1 reason=instance-gone\n\
             [CON ] pid={SHELL}: {NATIVE_RESET_ERROR}\n\
             [SVC ] reaped service=20992 pid={NET1} residue=0\n\
             [CON ] pid={SHELL}: $ \n\
             [IPC ] console pid={INIT}: [SUP ] restart service=20992 attempt=1\n\
             [CAP ] net client reissued holder={SHELL} generation=2\n\
             {}\
             [IPC ] console pid={INIT}: {SETTLED}\n",
            network_instance(NET2, 2)
        )
    }

    /// Ctrl-\ under BusyBox's held `wget` child (pid 7).
    fn busybox_fault() -> String {
        format!(
            "[HOOK] network fault armed pid={NET1} gen=1 user_rip=0x0 parked-in=native\n\
             [PROC] fault pid={NET1} vector=14 err=0x14\n\
             [PROC] fault rip=0x0000000000000000 cr2=0x0000000000000000 instruction_fetch=1\n\
             [NET ] linux sockets lost count=1 reason=instance-gone\n\
             [CAP ] net client revoked count=2 reason=instance-gone\n\
             [CON ] pid=7: {BUSYBOX_RESET_ERROR}\n\
             [LNX ] exit pid=7 status=1\n\
             [SVC ] reaped service=20992 pid={NET1} residue=0\n\
             [CON ] pid={SHELL}: # \n\
             [IPC ] console pid={INIT}: [SUP ] restart service=20992 attempt=1\n\
             [CAP ] net client reissued holder={SHELL} generation=2\n\
             {}\
             [IPC ] console pid={INIT}: {SETTLED}\n",
            network_instance(NET2, 2)
        )
    }

    /// The native shell's prompt, shown open by the console service and ended by the kernel
    /// line that follows it.
    fn prompt_line() -> String {
        format!("[CON ] pid={SHELL}: $ \n")
    }

    fn booted() -> State {
        check_boot_segment(&boot(), ShellKind::Native).expect("boot")
    }

    fn busybox_booted() -> State {
        check_boot_segment(&busybox_boot(), ShellKind::BusyBox).expect("BusyBox boot")
    }

    /// Counts with every held connection's request received and nothing refused.
    fn counts(dns: u32, http: u32, held: u32) -> FixtureCounts {
        FixtureCounts {
            fixture_a_answers: dns,
            http_responses: http,
            http_refused: 0,
            held_connections: held,
            held_requests: held,
            ..FixtureCounts::ZERO
        }
    }

    fn fault_error(segment: &str) -> String {
        check_fault(segment, booted()).unwrap_err()
    }

    fn busybox_fault_error(segment: &str) -> String {
        check_fault(segment, busybox_booted()).unwrap_err()
    }

    #[test]
    fn a_correct_boot_and_fault_reach_generation_2_under_the_same_shell() {
        for (kind, state, fault) in [
            (ShellKind::Native, booted(), fault()),
            (ShellKind::BusyBox, busybox_booted(), busybox_fault()),
        ] {
            assert_eq!(
                state,
                State {
                    kind,
                    init_pid: INIT,
                    shell: Shell {
                        pid: SHELL,
                        generation: 1
                    },
                    network: Network {
                        pid: NET1,
                        generation: 1
                    },
                    audit_pid: AUDIT,
                    flood_last: 0,
                    console: None,
                }
            );
            let after = check_fault(&fault, state).expect("fault");
            assert_eq!(
                after.network,
                Network {
                    pid: NET2,
                    generation: 2
                }
            );
            assert_eq!(after.shell, state.shell);
        }
    }

    #[test]
    fn each_boot_must_run_its_own_shell() {
        assert!(check_boot_segment(&boot(), ShellKind::BusyBox).is_err());
        assert!(check_boot_segment(&busybox_boot(), ShellKind::Native).is_err());
        let error = check_boot_segment(
            &busybox_boot().replace("[KERN] boot option shell=busybox", "[KERN] boot"),
            ShellKind::BusyBox,
        )
        .unwrap_err();
        assert!(error.contains("shell=busybox"), "{error}");
    }

    #[test]
    fn the_boot_must_be_the_hooks_build_and_settled() {
        let check = |text: String| check_boot_segment(&text, ShellKind::Native);
        let error = check(boot().replace(HOOKS_BANNER, "")).unwrap_err();
        assert!(error.contains("not the hooks build"), "{error}");
        assert!(check(boot().replace("running=5", "running=4")).is_err());
        assert!(check(boot().replace("service=21760", "service=21761")).is_err());
        let wrong_audit = boot().replace("raw-net-link=1", "raw-net-link=0");
        assert!(check(wrong_audit).unwrap_err().contains("launch audit"));
    }

    #[test]
    fn the_blocked_reader_must_wake_with_the_reset_error_and_a_prompt() {
        let error = fault_error(&fault().replace(NATIVE_RESET_ERROR, "nsh: fetch: timed out"));
        assert!(error.contains("blocked reader was not woken"), "{error}");
        let error = fault_error(&fault().replace(&prompt_line(), ""));
        assert!(error.contains("no prompt"), "{error}");
        for exit in [
            format!("[IPC ] console pid={SHELL}: [NSH ] exit reason=exit status=0\n"),
            "[SVC ] launch service=21504 pid=11 gen=2\n".to_owned(),
        ] {
            let error = fault_error(&format!("{}{exit}", fault()));
            assert!(error.contains("shell"), "{error}");
        }
        // BusyBox's wget names the errno.
        let error = busybox_fault_error(&busybox_fault().replace(BUSYBOX_RESET_ERROR, ""));
        assert!(error.contains("blocked reader was not woken"), "{error}");
        let error = busybox_fault_error(&format!(
            "{}[LNX ] exit pid={SHELL} status=0\n",
            busybox_fault()
        ));
        assert!(error.contains("shell"), "{error}");
        // Each shell's error is its own.
        assert!(check_fault(&busybox_fault(), booted()).is_err());
    }

    #[test]
    fn the_fault_must_be_real_and_revoke_the_client() {
        assert!(fault_error(&fault().replace("vector=14", "vector=13")).contains("did not fault"));
        assert!(
            fault_error(&fault().replace("gen=1 user_rip", "gen=2 user_rip")).contains("armed")
        );
        assert!(fault_error(&fault().replace("[CAP ] net client revoked", "")).contains("revoked"));
        assert!(fault_error(&fault().replace(CLIENT_REQUESTS_RESET, "[NET ] ")).contains("reset"));
        let error =
            fault_error(&fault().replace("requests reset count=1", "requests reset count=0"));
        assert!(error.contains("unexpected"), "{error}");
        // The native shell boot has no Linux socket to lose.
        let lost = fault().replace(
            "[CAP ] net client revoked",
            "[NET ] linux sockets lost count=1 reason=instance-gone\n[CAP ] net client revoked",
        );
        assert!(fault_error(&lost).contains("lost Linux sockets"));
    }

    #[test]
    fn the_busybox_fault_must_lose_the_linux_socket() {
        assert!(busybox_fault_error(
            &busybox_fault().replace("[NET ] linux sockets lost count=1", "")
        )
        .contains("sockets lost"));
        assert!(busybox_fault_error(
            &busybox_fault().replace("sockets lost count=1", "sockets lost count=0")
        )
        .contains("unexpected"));
        assert!(
            busybox_fault_error(&busybox_fault().replace("[CAP ] net client revoked", ""))
                .contains("revoked")
        );
    }

    #[test]
    fn the_faulted_instance_is_reaped_with_no_residue() {
        let error = fault_error(&fault().replace("residue=0", "residue=1"));
        assert!(error.contains("reaped with residue=1"), "{error}");
        let error = fault_error(&fault().replace("[SVC ] reaped service=20992", "[SVC ] gone"));
        assert!(error.contains("was not reaped"), "{error}");
    }

    #[test]
    fn generation_2_needs_the_restart_its_audit_the_reissue_and_init_settled() {
        let error = fault_error(&fault().replace("[SUP ] restart service=20992 attempt=1", ""));
        assert!(
            error.contains("waiting for network generation 2"),
            "{error}"
        );
        let error = fault_error(&fault().replace("[SVC ] launch service=20992 pid=8 gen=2", ""));
        assert!(
            error.contains("waiting for network generation 2"),
            "{error}"
        );
        let error = fault_error(&fault().replace(
            &expected_network_authority(NET2),
            &expected_network_authority(NET2).replace("network=1", "network=0"),
        ));
        assert!(error.contains("launch audit"), "{error}");
        let error =
            fault_error(&fault().replace("[CAP ] net client reissued", "[CAP ] net client"));
        assert!(error.contains("reissued"), "{error}");
        let error = fault_error(&fault().replace("holder=4 generation=2", "holder=9 generation=2"));
        assert!(error.contains("reissued"), "{error}");
        let settled_last = format!("[IPC ] console pid={INIT}: {SETTLED}\n");
        let error = fault_error(&fault().replace(&settled_last, ""));
        assert!(error.contains("since generation 2"), "{error}");
    }

    #[test]
    fn steps_need_the_fixture_to_have_served_them() {
        let state = booted();
        let resolve = &format!(
            "resolve m7.fixture.test\r\n[CON ] pid={SHELL}: m7.fixture.test 10.77.0.50\n{}",
            prompt_line()
        );
        assert!(check_step(&RESOLVE, resolve, counts(0, 0, 0), counts(1, 0, 0), state).is_ok());
        assert!(
            check_step(&RESOLVE, resolve, counts(1, 0, 0), counts(1, 0, 0), state)
                .unwrap_err()
                .contains("fixture peer")
        );
        assert!(check_step(&RESOLVE, resolve, counts(0, 0, 0), counts(1, 1, 0), state).is_err());
        let fetch = &format!(
            "fetch http://m7.fixture.test:4001/\r\n[CON ] pid={SHELL}: M9-FIXTURE-HTTP\n{}\
             [IPC ] console pid={AUDIT}: [ADT ] #40 {SHELL} allow net 10.77.0.50:4001/tcp app=0x5400\n",
            prompt_line()
        );
        // The ledger record must be there, under the shell and its row.
        let unrecorded = fetch.replace(" allow net", " close net");
        assert!(
            check_step(&FETCH, &unrecorded, counts(1, 0, 0), counts(1, 1, 0), state)
                .unwrap_err()
                .contains("allow net")
        );
        let elsewhere = fetch.replace(&format!("#40 {SHELL} "), "#40 12 ");
        assert!(
            check_step(&FETCH, &elsewhere, counts(1, 0, 0), counts(1, 1, 0), state)
                .unwrap_err()
                .contains("not the shell")
        );
        // The lookup may come from the network service's cache.
        assert!(check_step(&FETCH, fetch, counts(1, 0, 0), counts(1, 1, 0), state).is_ok());
        assert!(check_step(&FETCH, fetch, counts(1, 0, 0), counts(2, 1, 0), state).is_ok());
        assert!(check_step(&FETCH, fetch, counts(1, 0, 0), counts(1, 0, 0), state).is_err());
        assert!(check_step(&FETCH, fetch, counts(1, 0, 0), counts(1, 2, 0), state).is_err());
        let refused = FixtureCounts {
            http_refused: 1,
            ..counts(1, 1, 0)
        };
        let error = check_step(&FETCH, fetch, counts(1, 0, 0), refused, state).unwrap_err();
        assert!(error.contains("refused 1"), "{error}");

        let state = busybox_booted();
        let wget = &format!(
            "wget -q -O - http://m7.fixture.test:4001/\r\n[CON ] pid=7: M9-FIXTURE-HTTP\n[CON ] pid={SHELL}: # \n\
             [IPC ] console pid={AUDIT}: [ADT ] #41 7 allow net 10.77.0.50:4001/tcp app=0x5400\n"
        );
        let by_shell = wget.replace("#41 7 ", &format!("#41 {SHELL} "));
        assert!(
            check_step(&WGET, &by_shell, counts(1, 0, 0), counts(2, 1, 0), state)
                .unwrap_err()
                .contains("the shell itself")
        );
        assert!(check_step(&WGET, wget, counts(1, 0, 0), counts(2, 1, 0), state).is_ok());
        assert!(check_step(&WGET, wget, counts(1, 0, 0), counts(1, 1, 0), state).is_err());
        assert!(check_step(&WGET, wget, counts(1, 0, 0), counts(2, 0, 0), state).is_err());
        assert!(check_step(&WGET, wget, counts(1, 0, 0), counts(2, 2, 0), state).is_err());
    }

    #[test]
    fn the_run_needs_both_requests_answered_and_the_held_request_received() {
        assert_eq!(check_fixture_totals(counts(4, 2, 1)), Ok(()));
        assert!(check_fixture_totals(counts(4, 1, 1)).is_err());
        assert!(check_fixture_totals(counts(4, 2, 0)).is_err());
        let unheard = FixtureCounts {
            held_requests: 0,
            ..counts(4, 2, 1)
        };
        assert!(check_fixture_totals(unheard)
            .unwrap_err()
            .contains("received 0 request"));
        let refused = FixtureCounts {
            http_refused: 1,
            ..counts(4, 2, 1)
        };
        assert!(check_fixture_totals(refused).is_err());
    }

    #[test]
    fn the_reader_must_be_held_and_unprompted() {
        let held = &NATIVE_STEPS[4];
        assert_eq!(held.expect, Expect::Held);
        let state = booted();
        let typed = "fetch http://m7.fixture.test:4003/\r\n";
        assert!(check_step(held, typed, counts(2, 1, 0), counts(2, 1, 1), state).is_ok());
        assert!(
            check_step(held, typed, counts(2, 1, 0), counts(2, 1, 0), state)
                .unwrap_err()
                .contains("holds no connection")
        );
        let unheard = FixtureCounts {
            held_requests: 0,
            ..counts(2, 1, 1)
        };
        assert!(check_step(held, typed, counts(2, 1, 0), unheard, state)
            .unwrap_err()
            .contains("has not received"));
        let prompted = format!(
            "{typed}[CON ] pid={SHELL}: nsh: fetch: connection refused\n{}",
            prompt_line()
        );
        assert!(
            check_step(held, &prompted, counts(2, 1, 0), counts(2, 1, 1), state)
                .unwrap_err()
                .contains("not blocked")
        );
        assert_eq!(BUSYBOX_STEPS[1].expect, Expect::Held);
    }

    /// Init's denial at seq 299, the shell's 100 summarised into seq 300; the service had lost
    /// 150..=169 before the flood.
    fn flood() -> String {
        format!(
            "[HOOK] audit flood witness-holder={INIT} witness-seq=299 holder={SHELL} denials=100 first-seq=300 next-seq=301 allowed=0 held=1 reader={AUDIT} reader-reads=1 aged-out=0\n\
             [IPC ] console pid={AUDIT}: [ADT ] lost first=150 missing=20\n\
             [IPC ] console pid={AUDIT}: [ADT ] #299 {INIT} noright audit\n\
             [IPC ] console pid={AUDIT}: [ADT ] #300 {SHELL} noright audit\n\
             [IPC ] console pid={AUDIT}: [ADT ] #300 n=100\n\
             {}[IPC ] console pid={AUDIT}: [ADT ] drained through=302 records=4 lost=20\n",
            prompt_line()
        )
    }

    fn flood_error(segment: &str) -> String {
        check_audit_flood(segment, booted()).unwrap_err()
    }

    #[test]
    fn the_audit_service_reports_the_witness_and_the_floods_one_exact_summary() {
        assert_eq!(check_audit_flood(&flood(), booted()), Ok(flooded()));
        let unfinished = flood().replace("through=302", "through=299");
        assert!(flood_error(&unfinished).contains("waiting for the audit service"));
        let elsewhere = flood().replace(
            &format!("console pid={AUDIT}: [ADT ] drained"),
            "console pid=9: [ADT ] drained",
        );
        assert!(flood_error(&elsewhere).contains("waiting for the audit service"));
        for (from, to) in [
            ("#300 n=100", "#300 n=99"),
            ("#300 n=100", "#300 n=101"),
            ("[ADT ] #300 n=100\n", ""),
            ("[ADT ] #299 1 noright audit\n", ""),
            ("[ADT ] #300 4 noright audit", "[ADT ] #300 5 noright audit"),
        ] {
            let error = flood_error(&flood().replace(from, to));
            assert!(error.contains("expected once"), "{to}: {error}");
        }
        let doubled = flood().replace(
            "[ADT ] #300 4 noright audit\n",
            "[ADT ] #300 4 noright audit\n[IPC ] console pid=2: [ADT ] #300 4 noright audit\n",
        );
        assert!(flood_error(&doubled).contains("2 times"));
        for extra in [
            "#300 n=100 folded",
            "lost first=280 missing=20",
            "lost first=300 missing=5",
            "lost first=300 missing=1 who=4",
        ] {
            let text = flood().replace(
                &prompt_line(),
                &format!(
                    "[IPC ] console pid={AUDIT}: [ADT ] {extra}\n{}",
                    prompt_line()
                ),
            );
            assert!(flood_error(&text).contains("flood's sequences"), "{extra}");
        }
        let before_flood = flood().replace(
            "[ADT ] lost first=150 missing=20",
            "[ADT ] lost first=150 missing=150",
        );
        assert!(flood_error(&before_flood).contains("flood's sequences"));
    }

    #[test]
    fn the_flood_hook_must_show_the_typed_denials_summarised_after_the_witness() {
        for (from, to) in [
            ("denials=100", "denials=99"),
            ("first-seq=300", "first-seq=301"),
            ("next-seq=301", "next-seq=302"),
            ("next-seq=301", "next-seq=400"),
            ("allowed=0", "allowed=1"),
            ("witness-holder=1", "witness-holder=3"),
            ("holder=4 denials", "holder=3 denials"),
        ] {
            let error = flood_error(&flood().replace(from, to));
            assert!(error.contains("denied once"), "{to}: {error}");
        }
        assert!(
            flood_error(&flood().replace("[HOOK] audit flood", "[HOOK] flood")).contains("no line")
        );
    }

    #[test]
    fn the_log_holds_exactly_one_record_of_the_audit_services_reads() {
        let aged_out = flood().replace("reader-reads=1 aged-out=0", "reader-reads=0 aged-out=3");
        assert_eq!(check_audit_flood(&aged_out, booted()), Ok(flooded()));
        let one_after_aging = flood().replace("aged-out=0", "aged-out=3");
        assert_eq!(check_audit_flood(&one_after_aging, booted()), Ok(flooded()));
        for (from, to) in [
            ("reader-reads=1", "reader-reads=0"),
            ("reader-reads=1", "reader-reads=2"),
            ("reader-reads=1 aged-out=0", "reader-reads=2 aged-out=3"),
            (&format!("reader={AUDIT} ") as &str, "reader=9 "),
        ] {
            let error = flood_error(&flood().replace(from, to));
            assert!(error.contains("exactly one record"), "{to}: {error}");
        }
    }

    #[test]
    fn the_flood_is_typed_first_as_one_queue_byte_per_denial_then_one_commit() {
        assert_eq!(NATIVE_STEPS[0].expect, Expect::AuditFlood);
        let (commit, queued) = NATIVE_STEPS[0].send.split_last().unwrap();
        assert_eq!(*commit, 0x02);
        assert_eq!(queued.len() as u64, AUDIT_FLOOD_DENIALS);
        assert!(queued.iter().all(|byte| *byte == 0x01));
        for step in NATIVE_STEPS[1..].iter().chain(&BUSYBOX_STEPS) {
            assert!(!step.send.iter().any(|byte| [0x01, 0x02].contains(byte)));
        }
    }

    /// The native shell's refused `fetch`: the shell itself is the holder.
    fn refused() -> String {
        format!(
            "fetch http://10.77.0.50:0/\r\n\
             [CON ] pid={SHELL}: nsh: fetch: not permitted (no network grant, or this shell's policy refuses it)\n\
             [IPC ] console pid={AUDIT2}: [ADT ] #77 {SHELL} dest net 10.77.0.50:0/tcp\n\
             [CON ] pid={SHELL}: $ "
        )
    }

    /// BusyBox's refused `wget`: its child pid 12 is the holder.
    fn busybox_refused() -> String {
        format!(
            "wget -q -O - http://10.77.0.50:0/\r\n\
             [CON ] pid=12: wget: can't connect to remote host (10.77.0.50): Permission denied\n\
             [LNX ] exit pid=12 status=1\n\
             [IPC ] console pid={AUDIT2}: [ADT ] #77 12 dest net 10.77.0.50:0/tcp\n\
             [CON ] pid={SHELL}: # "
        )
    }

    #[test]
    fn a_refused_destination_is_audited_with_nothing_sent_and_the_shell_prompts() {
        let state = State {
            audit_pid: AUDIT2,
            ..booted()
        };
        let quiet = counts(3, 0, 0);
        let check = |segment: &str, now| check_step(&REFUSED_FETCH, segment, quiet, now, state);
        assert!(check(&refused(), quiet).is_ok());
        let answered = counts(4, 0, 0);
        assert!(check(&refused(), answered)
            .unwrap_err()
            .contains("1 A answers"));
        let unaudited = refused().replace("dest net", "noright net");
        assert!(check(&unaudited, quiet).unwrap_err().contains("waiting"));
        let by_another = refused().replace(&format!("#77 {SHELL} "), "#77 12 ");
        assert!(check(&by_another, quiet)
            .unwrap_err()
            .contains("not the shell"));
        let no_prompt = refused().replace(&format!("[CON ] pid={SHELL}: $ "), "");
        assert!(check(&no_prompt, quiet).unwrap_err().contains("no prompt"));
        let old_reader = refused().replace(&format!("pid={AUDIT2}:"), &format!("pid={AUDIT}:"));
        assert!(check(&old_reader, quiet).is_err());
    }

    #[test]
    fn a_refused_wget_is_audited_under_its_forked_child() {
        let state = State {
            audit_pid: AUDIT2,
            ..busybox_booted()
        };
        let quiet = counts(3, 0, 0);
        let check = |segment: &str| check_step(&REFUSED_WGET, segment, quiet, quiet, state);
        assert!(check(&busybox_refused()).is_ok());
        let by_the_shell = busybox_refused().replace("#77 12 ", &format!("#77 {SHELL} "));
        assert!(check(&by_the_shell).unwrap_err().contains("shell itself"));
    }

    fn console_hang() -> String {
        format!(
            "[HOOK] console health muted pid={CONS2} gen=2 at-ms=40000\n\
             [IPC ] console pid={INIT}: [INIT] unhealthy console reason=timeout gen=2 quiet-ms=10412\n\
             [SVC ] terminate service=22016 pid={CONS2}\n\
             [SVC ] reaped service=22016 pid={CONS2} residue=0\n\
             [IPC ] console pid={INIT}: [SUP ] restart service=22016 attempt=2\n\
             [SVC ] launch service=22016 pid={CONS3} gen=3\n\
             [CONS] authority granted pid={CONS3} port=22016:14 rights=serve registered=1 device=read|write\n\
             [CONS] client reissued holder={SHELL} port=22016:14\n\
             [IPC ] console pid={SHELL}: {NSH_RECONNECTED}\n\
             [SVC ] ready service=22016 pid={CONS3} gen=3 source=live-instance kernel-observed ports=1\n\
             [IPC ] console pid={INIT}: [INIT] service=22016 ready gen=3\n\
             [IPC ] console pid={INIT}: {SETTLED}\n"
        )
    }

    fn echo_thrice() -> String {
        format!(
            "echo hel''lo-thrice\r\n\
             [IPC ] console pid={CONS3}: {SERIAL_INPUT_SERVED}\n\
             [CON ] pid={SHELL}: hello-thrice\n\
             [CON ] pid={SHELL}: $ "
        )
    }

    fn after_console_fault() -> State {
        check_console_fault(&console_fault(), booted()).expect("console fault")
    }

    #[test]
    fn a_silent_console_is_ended_after_its_period_and_input_follows_generation_3() {
        let state = check_console_hang(&console_hang(), after_console_fault()).expect("hang");
        assert_eq!(
            state.console,
            Some(Network {
                pid: CONS3,
                generation: 3
            })
        );
        check_console_input(&echo_thrice(), &["hello-thrice"], state).expect("echo");
        let stale = echo_thrice().replace(&format!("pid={CONS3}:"), &format!("pid={CONS2}:"));
        assert!(check_console_input(&stale, &["hello-thrice"], state).is_err());
    }

    #[test]
    fn a_console_hang_needs_the_timeout_the_terminate_and_no_fault() {
        let state = after_console_fault();
        for (from, to) in [
            // Muted the wrong instance.
            (
                format!("muted pid={CONS2} gen=2"),
                format!("muted pid={CONS1} gen=1"),
            ),
            // Noticed too early, or far too late.
            ("quiet-ms=10412".to_owned(), "quiet-ms=9000".to_owned()),
            ("quiet-ms=10412".to_owned(), "quiet-ms=12500".to_owned()),
            (
                "reason=timeout".to_owned(),
                "reason=self_reported".to_owned(),
            ),
            (
                format!("[SVC ] terminate service=22016 pid={CONS2}\n"),
                String::new(),
            ),
            ("attempt=2".to_owned(), "attempt=1".to_owned()),
            (
                format!("[CONS] client reissued holder={SHELL} port=22016:14\n"),
                String::new(),
            ),
            (
                format!("[IPC ] console pid={SHELL}: {NSH_RECONNECTED}\n"),
                String::new(),
            ),
            (
                format!("[IPC ] console pid={INIT}: {SETTLED}\n"),
                String::new(),
            ),
        ] {
            let segment = console_hang().replace(&from, &to);
            assert!(check_console_hang(&segment, state).is_err(), "{from:?}");
        }
        let faulted = console_hang().replace(
            &format!("[SVC ] terminate service=22016 pid={CONS2}\n"),
            &format!(
                "[SVC ] terminate service=22016 pid={CONS2}\n[PROC] fault pid={CONS2} vector=14 err=0x14\n"
            ),
        );
        assert!(check_console_hang(&faulted, state)
            .unwrap_err()
            .contains("faulted"));
        // Without an earlier console restart there is no generation 2 to hang.
        assert!(check_console_hang(&console_hang(), booted()).is_err());
    }

    #[test]
    fn the_native_run_allows_its_faults_and_restarts_and_nothing_of_linux() {
        let whole = format!(
            "{}[IPC ] console pid={CONS1}: {SERIAL_INPUT_SERVED}\n{}{}{}{}{}{}{}",
            boot(),
            flood(),
            audit_fault(),
            fault(),
            console_fault(),
            echo_again(),
            console_hang(),
            echo_thrice()
        );
        assert_eq!(check_whole(&whole, ShellKind::Native), Ok(()));
        for extra in [
            "[FAIL] something\n",
            "[NET ] FAIL something\n",
            "[IPC ] console pid=1: [INIT] gave up service=20992 restarts=3; init carries on\n",
            "[PROC] fault pid=4 vector=14 err=0x4\n",
            "[IPC ] console pid=1: [SUP ] restart service=20992 attempt=2\n",
            "[SVC ] launch service=21504 pid=9 gen=2\n",
            "[NET ] linux sockets lost count=1 reason=instance-gone\n",
            "[LNX ] exit pid=12 status=1\n",
            "[SVC ] launch service=22016 pid=11 gen=4\n",
            "[IPC ] console pid=1: [INIT] unhealthy console reason=timeout gen=3 quiet-ms=10000\n",
            "[SVC ] launch service=21760 pid=11 gen=3\n",
            "[HOOK] audit fault armed pid=9 gen=2 user_rip=0x0 parked-in=native at-ms=9\n",
            "[IPC ] console pid=10: [CONS] serial input answered a read\n",
            "[IPC ] console pid=4: [NSH ] console reconnected\n",
        ] {
            assert!(
                check_whole(&format!("{whole}{extra}"), ShellKind::Native).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn the_busybox_run_loses_one_socket_and_restarts_only_the_network() {
        let whole = format!(
            "{}[IPC ] console pid={CONS1}: {SERIAL_INPUT_SERVED}\n{}",
            busybox_boot(),
            busybox_fault(),
        );
        assert_eq!(check_whole(&whole, ShellKind::BusyBox), Ok(()));
        assert!(check_whole(&whole, ShellKind::Native).is_err());
        for extra in [
            "[FAIL] something\n",
            "[NET ] linux sockets lost count=1 reason=instance-gone\n",
            "[IPC ] console pid=1: [SUP ] restart service=22016 attempt=1\n",
            "[HOOK] console fault armed pid=5 gen=1 user_rip=0x0 parked-in=native at-ms=9\n",
            "[SVC ] launch service=21504 pid=9 gen=2\n",
        ] {
            assert!(
                check_whole(&format!("{whole}{extra}"), ShellKind::BusyBox).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn each_script_faults_the_network_once_and_after_the_reader_is_held() {
        for (steps, after) in [
            (&NATIVE_STEPS[..], [RESOLVE.send, FETCH.send]),
            (&BUSYBOX_STEPS[..], [WGET.send, WGET.send]),
        ] {
            let faults: Vec<usize> = steps
                .iter()
                .enumerate()
                .filter(|(_, step)| step.send.contains(&0x1c))
                .map(|(index, _)| index)
                .collect();
            assert_eq!(faults.len(), 1);
            assert_eq!(steps[faults[0]].expect, Expect::Fault);
            assert_eq!(steps[faults[0] - 1].expect, Expect::Held);
            assert_eq!(steps[faults[0] + 1].send, after[0]);
            if after[0] != after[1] {
                assert_eq!(steps[faults[0] + 2].send, after[1]);
            }
        }
        // The BusyBox boot types only what needs Linux: no audit or console faults.
        for step in &BUSYBOX_STEPS {
            assert!(!step
                .send
                .iter()
                .any(|byte| [0x18, 0x19, 0x0e].contains(byte)));
        }
    }
}
