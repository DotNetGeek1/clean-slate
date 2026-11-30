//! #389 native spawn probe: the manifest row of the `m10-spawn-self-test` kernel, its bootstrap
//! page, and the lane checks the probe (`clean-slate-spawn-probe-userspace`) reports through.
//!
//! The probe is a native row holding `Grant::Console` and `Grant::NativeSpawn`. It starts the
//! `hello` program ([`crate::native_programs::HELLO_PROGRAM`]) several ways and checks what
//! each child's end looks like through `WAIT`: a clean exit with two arguments, an exit code, a
//! fault and a stop. It is refused a child with a grant it does not hold, which the kernel
//! checks is in the audit log, and a program that does not exist. Last it starts a child that
//! never ends and exits with it still running: the kernel must tear the child down with it.

use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_service_lifecycle::ServiceId;

use crate::manifest::{Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start};

pub const SPAWN_PROBE_SERVICE_ID: ServiceId = ServiceId(0x0000_5800);

/// The probe's row: the kernel console and the spawn grant, nothing else.
pub const SPAWN_PROBE_SPEC: ServiceSpec = ServiceSpec {
    id: SPAWN_PROBE_SERVICE_ID,
    image: ServiceImage::SpawnProbe,
    mode: 0,
    grants: &[Grant::Console, Grant::NativeSpawn],
    restart: RestartSpec::Never,
    depends_on: &[],
    slot_allowance: None,
    memory_pages: 0,
    launch_name: None,
    start: Start::AtBoot,
    liveness: Liveness::Off,
};

pub const SPAWN_PROBE_MANIFEST: &[ServiceSpec] = &[SPAWN_PROBE_SPEC];

const _: () = assert!(crate::manifest::validate_manifest(SPAWN_PROBE_MANIFEST).is_ok());

/// The probe's bootstrap page, 1 MiB above the service code address.
pub const SPAWN_PROBE_BOOTSTRAP_ADDRESS: u64 = 0x0000_4000_0010_0000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnProbeBootstrap {
    pub self_pid: u64,
    /// `IPC_SEND` handle on the kernel console, from the row's `Grant::Console`.
    pub console_handle: u64,
}

/// The grants the probe gives its children: the console only.
pub const SPAWN_PROBE_CHILD_GRANTS: SpawnGrants = SpawnGrants::CONSOLE;
/// A grant the probe's row does not hold, which the kernel must refuse.
pub const SPAWN_PROBE_DENIED_GRANTS: SpawnGrants = SpawnGrants::NETWORK_CLIENT;
/// The exit code the probe asks one child for.
pub const SPAWN_PROBE_EXIT_CODE: u32 = 7;
/// What the first child prints on the kernel console.
pub const SPAWN_PROBE_HELLO_LINE: &str = "hello: one two";

/// `SYSCALL_NR_CAP_GRANT` harness sub-operation of the lane checks (`rsi` = check, `rdx` =
/// argument).
pub const SPAWN_PROBE_SUBOP_LANE_CHECK: u64 = 0x104;

/// Lane check: a step passed; the argument is its [`SpawnProbeStep`] code.
pub const SPAWN_PROBE_CHECK_STEP: u64 = 1;
/// Lane check: the start with [`SPAWN_PROBE_DENIED_GRANTS`] was refused; the kernel checks the
/// audit log holds the refusal. The argument is the refused grant bits.
pub const SPAWN_PROBE_CHECK_REFUSED: u64 = 2;
/// Lane check: the probe is about to exit with a child still running; the argument is the
/// child's pid. The kernel passes the lane once that child is gone with the probe.
pub const SPAWN_PROBE_CHECK_ORPHAN: u64 = 3;
/// Lane check: a step failed; the argument is [`SpawnProbeFailure::encode`]. The kernel ends
/// the boot there, with a failure.
pub const SPAWN_PROBE_CHECK_FAILED: u64 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnProbeStep {
    /// `hello one two` exits 0.
    Exit,
    /// `hello --exit 7` exits 7.
    ExitCode,
    /// `hello --fault` ends with vector 6.
    Fault,
    /// `hello --hang` is running until stopped, then reports stopped.
    Stop,
    /// A child with the network grant is refused.
    Refused,
    /// A program that does not exist is not found.
    Unknown,
    /// `hello --hang` is still running when the probe exits.
    Orphan,
}

impl SpawnProbeStep {
    pub const ALL: [Self; 7] = [
        Self::Exit,
        Self::ExitCode,
        Self::Fault,
        Self::Stop,
        Self::Refused,
        Self::Unknown,
        Self::Orphan,
    ];

    pub const fn code(self) -> u64 {
        match self {
            Self::Exit => 1,
            Self::ExitCode => 2,
            Self::Fault => 3,
            Self::Stop => 4,
            Self::Refused => 5,
            Self::Unknown => 6,
            Self::Orphan => 7,
        }
    }

    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Exit),
            2 => Some(Self::ExitCode),
            3 => Some(Self::Fault),
            4 => Some(Self::Stop),
            5 => Some(Self::Refused),
            6 => Some(Self::Unknown),
            7 => Some(Self::Orphan),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Exit => "exit",
            Self::ExitCode => "exit-code",
            Self::Fault => "fault",
            Self::Stop => "stop",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
            Self::Orphan => "orphan",
        }
    }
}

/// A failed step and what it got: a status, or a `ChildStatus` word it did not expect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnProbeFailure {
    pub step: SpawnProbeStep,
    pub got: u64,
}

impl SpawnProbeFailure {
    /// The step code in the top byte, the low 56 bits of `got` below it.
    pub const fn encode(self) -> u64 {
        (self.step.code() << 56) | (self.got & ((1 << 56) - 1))
    }

    pub const fn decode(raw: u64) -> Option<Self> {
        match SpawnProbeStep::from_code(raw >> 56) {
            Some(step) => Some(Self {
                step,
                got: raw & ((1 << 56) - 1),
            }),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{grants_for, ManifestError};

    #[test]
    fn steps_round_trip_through_their_codes() {
        for step in SpawnProbeStep::ALL {
            assert_eq!(SpawnProbeStep::from_code(step.code()), Some(step));
        }
        assert_eq!(SpawnProbeStep::from_code(0), None);
        let failure = SpawnProbeFailure {
            step: SpawnProbeStep::Stop,
            got: 0x1234,
        };
        assert_eq!(SpawnProbeFailure::decode(failure.encode()), Some(failure));
        assert_eq!(SpawnProbeFailure::decode(0), None);
    }

    #[test]
    fn the_probe_row_holds_the_console_and_spawn_and_nothing_else() {
        assert_eq!(
            grants_for(SPAWN_PROBE_MANIFEST, SPAWN_PROBE_SERVICE_ID),
            &[Grant::Console, Grant::NativeSpawn]
        );
        assert!(!SPAWN_PROBE_SPEC.grants(Grant::NativeNetworkClient));
        assert!(!SPAWN_PROBE_DENIED_GRANTS.is_empty());
    }

    #[test]
    fn native_spawn_is_refused_on_linux_rows_and_system_services() {
        use crate::manifest::{validate_manifest, SYSTEM_SHELL_SPEC};
        let linux = [ServiceSpec {
            image: ServiceImage::LinuxShell,
            grants: &[Grant::NativeSpawn],
            depends_on: &[],
            memory_pages: 0,
            ..SYSTEM_SHELL_SPEC
        }];
        assert_eq!(
            validate_manifest(&linux),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 })
        );
        let network = [ServiceSpec {
            image: ServiceImage::Network,
            grants: &[Grant::NativeSpawn],
            ..SPAWN_PROBE_SPEC
        }];
        assert_eq!(
            validate_manifest(&network),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 })
        );
    }
}
