//! #389 native spawn probe: the manifest row of the `m10-spawn-self-test` kernel, its bootstrap
//! page, and the lane checks the probe (`clean-slate-spawn-probe-userspace`) reports through.
//!
//! The probe is a native row holding `Grant::Console` and `Grant::NativeSpawn`. It starts the
//! `hello` program ([`crate::native_programs::HELLO_PROGRAM`]) several ways and checks what
//! each child's end looks like through `WAIT`: a clean exit with two arguments, an exit code, a
//! fault and a stop. It is refused a child with a grant it does not hold, which the kernel
//! checks is in the audit log, and a program that does not exist. Last it starts a child that
//! never ends and exits with it still running: the kernel must tear the child down with it.
//!
//! **Packages (#446).** The `m10-spawn-package-self-test` kernel runs the same probe in
//! [`SPAWN_PROBE_MODE_PACKAGES`], beside the storage service ([`SPAWN_PACKAGE_MANIFEST`]). Its
//! data disk is a store the lane wrote on the host, whose apps folder holds the packages
//! named here; none is in the kernel's program table. The probe starts [`PACKAGE_HELLO`], which
//! prints [`PACKAGE_HELLO_LINE`] and exits 0; it is refused [`PACKAGE_UNDECLARED`], whose
//! manifest asks for a grant its install record does not allow, which the kernel checks is in
//! the audit log; and it is refused [`PACKAGE_CORRUPT`] and [`PACKAGE_TRUNCATED`] with
//! `STATUS_EINVAL`, without a kernel fault.

use clean_slate_native_abi::spawn::{SpawnGrants, PROGRAM_BUILTIN_MAX};
use clean_slate_service_lifecycle::ServiceId;

use crate::manifest::{
    Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start, STORAGE_SERVICE_SPEC,
};
use crate::STORAGE_SERVICE_ID;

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

/// The probe's row mode for the program-table steps.
pub const SPAWN_PROBE_MODE_PROGRAMS: u64 = 0;
/// The probe's row mode for the installed-package steps (#446).
pub const SPAWN_PROBE_MODE_PACKAGES: u64 = 1;

/// The probe's row in the package kernel: the same grants, after the storage service.
pub const SPAWN_PROBE_PACKAGE_SPEC: ServiceSpec = ServiceSpec {
    mode: SPAWN_PROBE_MODE_PACKAGES,
    depends_on: &[STORAGE_SERVICE_ID],
    ..SPAWN_PROBE_SPEC
};

/// #446: the storage service, which serves the apps folder, and the probe.
pub const SPAWN_PACKAGE_MANIFEST: &[ServiceSpec] =
    &[STORAGE_SERVICE_SPEC, SPAWN_PROBE_PACKAGE_SPEC];

const _: () = assert!(crate::manifest::validate_manifest(SPAWN_PACKAGE_MANIFEST).is_ok());

/// An installed `hello` the program table does not have: its install record allows its one
/// grant, the console.
pub const PACKAGE_HELLO: &str = "hellopkg";
/// [`PACKAGE_HELLO`]'s program number.
pub const PACKAGE_HELLO_PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 1;
/// What [`PACKAGE_HELLO`] prints when the probe starts it with the argument `pkg`.
pub const PACKAGE_HELLO_LINE: &str = "hello: pkg";
/// A package whose manifest asks for the console and the network client, installed with only
/// the console allowed.
pub const PACKAGE_UNDECLARED: &str = "grantpkg";
/// [`PACKAGE_UNDECLARED`]'s program number.
pub const PACKAGE_UNDECLARED_PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 2;
/// The grant the kernel refuses [`PACKAGE_UNDECLARED`], as package grant id bits: id 4,
/// `NetworkClient` (`clean_slate_package::GrantId`).
pub const PACKAGE_UNDECLARED_MISSING: u64 = 1 << 4;
/// A package with one image byte changed after it was installed: its hash no longer matches.
pub const PACKAGE_CORRUPT: &str = "badhash";
/// [`PACKAGE_CORRUPT`]'s program number.
pub const PACKAGE_CORRUPT_PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 3;
/// A package cut short, whose install record states the shorter length.
pub const PACKAGE_TRUNCATED: &str = "truncpkg";
/// [`PACKAGE_TRUNCATED`]'s program number.
pub const PACKAGE_TRUNCATED_PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 4;
/// #563: a package whose version 2 install record approved one stack page fewer than its
/// manifest asks for: refused at launch, audited `package_refusal::MEMORY_NOT_APPROVED`.
pub const PACKAGE_MEMORY: &str = "mempkg";
/// [`PACKAGE_MEMORY`]'s program number.
pub const PACKAGE_MEMORY_PROGRAM: u16 = PROGRAM_BUILTIN_MAX + 5;

/// The probe's bootstrap page, 1 MiB above the service code address.
pub const SPAWN_PROBE_BOOTSTRAP_ADDRESS: u64 = 0x0000_4000_0010_0000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnProbeBootstrap {
    pub self_pid: u64,
    /// `IPC_SEND` handle on the kernel console, from the row's `Grant::Console`.
    pub console_handle: u64,
    /// The row's mode: [`SPAWN_PROBE_MODE_PROGRAMS`] or [`SPAWN_PROBE_MODE_PACKAGES`].
    pub mode: u64,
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
/// Lane check (#446): the start of [`PACKAGE_UNDECLARED`] was refused; the kernel checks the
/// audit log holds the refusal. The argument is the refused package grant bits.
pub const SPAWN_PROBE_CHECK_PACKAGE_REFUSED: u64 = 5;
/// Lane check (#446): every package step passed. The kernel ends the boot there.
pub const SPAWN_PROBE_CHECK_PACKAGES_DONE: u64 = 6;
/// Lane check (#446): a damaged package was refused; the kernel checks the audit log holds
/// the refusal, naming the app by the argument, its program number.
pub const SPAWN_PROBE_CHECK_PACKAGE_DAMAGED: u64 = 7;
/// Lane check (#563): [`PACKAGE_MEMORY`] was refused; the kernel checks the audit log holds
/// the refusal with `package_refusal::MEMORY_NOT_APPROVED`, naming the app by the argument,
/// its program number.
pub const SPAWN_PROBE_CHECK_PACKAGE_MEMORY: u64 = 8;

/// Lane check (#578): the probe's queued start was refused as its blocking start of the same
/// app was; the kernel checks the audit log holds exactly two identical refusals of the probe's
/// for it, one for each start. The argument names the case: 0 for a start with a grant the
/// probe does not hold ([`SPAWN_PROBE_DENIED_GRANTS`]), otherwise the refused package's program
/// number.
pub const SPAWN_PROBE_CHECK_QUEUED_SAME: u64 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnProbeStep {
    /// #578: a queued start of [`PACKAGE_HELLO`] `pkg`, and of the program table's `hello`,
    /// each exit 0.
    PackageQueuedStart,
    /// #578: every refused package start, and a start with a grant the probe does not hold,
    /// queued, is refused with the status and audit record of its blocking start.
    PackageQueuedRefused,
    /// #446: [`PACKAGE_HELLO`] `pkg` exits 0.
    PackageStart,
    /// #446: [`PACKAGE_UNDECLARED`] is refused with `STATUS_EACCES`.
    PackageGrant,
    /// #446: [`PACKAGE_CORRUPT`] is refused with `STATUS_EINVAL`.
    PackageCorrupt,
    /// #446: [`PACKAGE_TRUNCATED`] is refused with `STATUS_EINVAL`.
    PackageTruncated,
    /// #563: [`PACKAGE_MEMORY`] is refused with `STATUS_EINVAL`.
    PackageMemory,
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

    /// The steps of [`SPAWN_PROBE_MODE_PACKAGES`] (#446, #578).
    pub const PACKAGE_STEPS: [Self; 7] = [
        Self::PackageStart,
        Self::PackageGrant,
        Self::PackageCorrupt,
        Self::PackageTruncated,
        Self::PackageMemory,
        Self::PackageQueuedStart,
        Self::PackageQueuedRefused,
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
            Self::PackageStart => 8,
            Self::PackageGrant => 9,
            Self::PackageCorrupt => 10,
            Self::PackageTruncated => 11,
            Self::PackageMemory => 12,
            Self::PackageQueuedStart => 13,
            Self::PackageQueuedRefused => 14,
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
            8 => Some(Self::PackageStart),
            9 => Some(Self::PackageGrant),
            10 => Some(Self::PackageCorrupt),
            11 => Some(Self::PackageTruncated),
            12 => Some(Self::PackageMemory),
            13 => Some(Self::PackageQueuedStart),
            14 => Some(Self::PackageQueuedRefused),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PackageStart => "package-start",
            Self::PackageGrant => "package-grant-refused",
            Self::PackageCorrupt => "package-corrupt-refused",
            Self::PackageTruncated => "package-truncated-refused",
            Self::PackageMemory => "package-memory-refused",
            Self::PackageQueuedStart => "package-queued-start",
            Self::PackageQueuedRefused => "package-queued-refused",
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
        for step in SpawnProbeStep::ALL
            .into_iter()
            .chain(SpawnProbeStep::PACKAGE_STEPS)
        {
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
    fn the_package_probe_row_runs_after_storage_with_the_same_grants() {
        use crate::native_programs::find_program;
        use clean_slate_native_abi::apps::{valid_app_name, PROGRAM_INSTALLED_MIN};
        assert_eq!(
            grants_for(SPAWN_PACKAGE_MANIFEST, SPAWN_PROBE_SERVICE_ID),
            &[Grant::Console, Grant::NativeSpawn]
        );
        assert_eq!(SPAWN_PROBE_PACKAGE_SPEC.mode, SPAWN_PROBE_MODE_PACKAGES);
        for name in [
            PACKAGE_HELLO,
            PACKAGE_UNDECLARED,
            PACKAGE_CORRUPT,
            PACKAGE_TRUNCATED,
            PACKAGE_MEMORY,
        ] {
            assert!(valid_app_name(name.as_bytes()), "{name}");
            assert!(find_program(name.as_bytes()).is_none(), "{name}");
        }
        const { assert!(PACKAGE_HELLO_PROGRAM >= PROGRAM_INSTALLED_MIN) };
        const { assert!(PACKAGE_UNDECLARED_PROGRAM > PACKAGE_HELLO_PROGRAM) };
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
