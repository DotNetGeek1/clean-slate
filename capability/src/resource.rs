//! Stable resource identity (separate from capability handles).

/// Kind of protected resource referenced by a capability.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceClass {
    PersistentObject = 1,
    ProcessControl = 2,
    IpcEndpoint = 3,
    BlockDevice = 4,
    LifecycleControl = 5,
    Audit = 6,
    Network = 7,
    SharedBuffer = 8,
    Graphics = 9,
    Display = 10,
    Input = 11,
    /// Console streams (#310): the console service's port and the serial console device.
    Console = 12,
    /// The launcher port init serves (#237): ask init to start a manifest row by name.
    Launcher = 13,
    /// Powering the machine off and resetting it (#372): one resource, held by init alone.
    Power = 14,
    /// Reading every process's CPU time and memory (#379): one resource, granted to init and
    /// to manifest rows with `Grant::SystemObserver`. 14 is taken by #372's power class.
    SystemObserve = 15,
    /// The privacy-ledger port the audit service serves (#410): per-app summaries of file
    /// and network access and of refusals, kept on disk across reboots.
    Ledger = 16,
}

impl ResourceClass {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::PersistentObject),
            2 => Some(Self::ProcessControl),
            3 => Some(Self::IpcEndpoint),
            4 => Some(Self::BlockDevice),
            5 => Some(Self::LifecycleControl),
            6 => Some(Self::Audit),
            7 => Some(Self::Network),
            8 => Some(Self::SharedBuffer),
            9 => Some(Self::Graphics),
            10 => Some(Self::Display),
            11 => Some(Self::Input),
            12 => Some(Self::Console),
            13 => Some(Self::Launcher),
            14 => Some(Self::Power),
            15 => Some(Self::SystemObserve),
            16 => Some(Self::Ledger),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PersistentObject => "persistent-object",
            Self::ProcessControl => "process-control",
            Self::IpcEndpoint => "ipc-endpoint",
            Self::BlockDevice => "block-device",
            Self::LifecycleControl => "lifecycle-control",
            Self::Audit => "audit",
            Self::Network => "network",
            Self::SharedBuffer => "shared-buffer",
            Self::Graphics => "graphics",
            Self::Display => "display",
            Self::Input => "input",
            Self::Console => "console",
            Self::Launcher => "launcher",
            Self::Power => "power",
            Self::SystemObserve => "system-observe",
            Self::Ledger => "ledger",
        }
    }
}

/// `ResourceClass::Console` id of the serial console device. Service ids are never 0, so it
/// cannot name a console port.
pub const SERIAL_CONSOLE_DEVICE_ID: u64 = 0;

/// `ResourceClass::Launcher` id of the one launcher port, served by init (#237).
pub const LAUNCHER_PORT_ID: u64 = 1;

/// `ResourceClass::Ledger` id of the one privacy-ledger port, served by the audit service
/// (#410).
pub const LEDGER_PORT_ID: u64 = 1;

/// `ResourceClass::Power` id of the machine's power control, the only power resource (#372).
pub const SYSTEM_POWER_ID: u64 = 0;
/// `ResourceClass::SystemObserve` id of the system-wide usage view, the only one (#379).
pub const SYSTEM_OBSERVE_ID: u64 = 0;

/// Stable resource key bound by a capability (independent of handle slot/generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResourceRef {
    pub class: ResourceClass,
    pub id: u64,
    /// `0` for classes without instances; process/service generation for `ProcessControl`.
    pub instance_generation: u64,
}

impl ResourceRef {
    pub const fn object(id: u64) -> Self {
        Self {
            class: ResourceClass::PersistentObject,
            id,
            instance_generation: 0,
        }
    }

    pub const fn process(pid: u64, instance_generation: u64) -> Self {
        Self {
            class: ResourceClass::ProcessControl,
            id: pid,
            instance_generation,
        }
    }

    pub const fn network(service_id: u64, instance_generation: u64) -> Self {
        Self {
            class: ResourceClass::Network,
            id: service_id,
            instance_generation,
        }
    }

    /// Per-session network resource: `id` is the session index within `session_generation`.
    pub const fn network_session(session_generation: u64, session_index: u32) -> Self {
        Self {
            class: ResourceClass::Network,
            id: session_index as u64,
            instance_generation: session_generation,
        }
    }

    pub const fn ipc_endpoint(endpoint_slot: u64) -> Self {
        Self {
            class: ResourceClass::IpcEndpoint,
            id: endpoint_slot,
            instance_generation: 0,
        }
    }

    /// `id` is the full [`SharedBufferId`] wire encoding (slot and generation in `id` because
    /// `revoke_resource_id` matches class+id and ignores `instance_generation`).
    pub const fn shared_buffer(shared_buffer_id_raw: u64) -> Self {
        Self {
            class: ResourceClass::SharedBuffer,
            id: shared_buffer_id_raw,
            instance_generation: 0,
        }
    }

    /// Compositor port resource: `id` is the service id; `instance_generation` is the live
    /// compositor instance (stale after restart, mirroring [`Self::network`]).
    pub const fn graphics(service_id: u64, instance_generation: u64) -> Self {
        Self {
            class: ResourceClass::Graphics,
            id: service_id,
            instance_generation,
        }
    }

    /// Display authority for one physical output: `id` is the output index (0..=255 in M10).
    ///
    /// The backend epoch is **not** part of this resource. Each present and status query carries
    /// an `OutputId` on the wire; the kernel compares it to the live output and rejects stale
    /// values with `StaleEpoch`. Because [`revoke_resource_id`](crate::CapabilityTable::revoke_resource_id)
    /// matches class and `id` only, revoking a display capability revokes every holder for that
    /// output index regardless of which epoch they last observed.
    pub const fn display(output_index: u8) -> Self {
        Self {
            class: ResourceClass::Display,
            id: output_index as u64,
            instance_generation: 0,
        }
    }

    /// Input seat resource: `id` is the seat index; `instance_generation` is always `0`.
    pub const fn input(seat: u64) -> Self {
        Self {
            class: ResourceClass::Input,
            id: seat,
            instance_generation: 0,
        }
    }

    /// Console service port (#310): `id` is the service id; `instance_generation` is the live
    /// console service instance (stale after a restart, as [`Self::graphics`]).
    pub const fn console_port(service_id: u64, instance_generation: u64) -> Self {
        Self {
            class: ResourceClass::Console,
            id: service_id,
            instance_generation,
        }
    }

    /// The serial console device (#310), written by the console service only.
    pub const fn serial_console_device() -> Self {
        Self {
            class: ResourceClass::Console,
            id: SERIAL_CONSOLE_DEVICE_ID,
            instance_generation: 0,
        }
    }

    /// The launcher port (#237), served by init: `id` is [`LAUNCHER_PORT_ID`]. Init is not a
    /// service instance and is never restarted (its death is fatal), so the port has no
    /// instance generation.
    pub const fn launcher_port() -> Self {
        Self {
            class: ResourceClass::Launcher,
            id: LAUNCHER_PORT_ID,
            instance_generation: 0,
        }
    }

    /// The privacy-ledger port (#410): `id` is [`LEDGER_PORT_ID`]. Each audit service instance
    /// registers it again, and it has no instance generation, so a reader's capability keeps
    /// working across an audit service restart.
    pub const fn ledger_port() -> Self {
        Self {
            class: ResourceClass::Ledger,
            id: LEDGER_PORT_ID,
            instance_generation: 0,
        }
    }

    /// The machine's power control (#372): powering off and resetting. The kernel grants it
    /// to init alone, and it is never delegated.
    pub const fn system_power() -> Self {
        Self {
            class: ResourceClass::Power,
            id: SYSTEM_POWER_ID,
            instance_generation: 0,
        }
    }

    /// The system-wide usage view (#379): `OBSERVE` on it lets a process read every process's
    /// row of the resource snapshot (syscall 28), not only its own. The kernel grants it at
    /// the root, and it is never delegated.
    pub const fn system_observe() -> Self {
        Self {
            class: ResourceClass::SystemObserve,
            id: SYSTEM_OBSERVE_ID,
            instance_generation: 0,
        }
    }
}
