//! Rights bitset and class-specific valid masks.

use core::fmt;

use crate::resource::ResourceClass;

// Bit 31 is reserved for a future widening of the rights word (#629): no feature spends it.
const _: () = assert!(Rights::ALL_KNOWN & (1 << 31) == 0);

/// Capability rights as a fixed bitset (`Copy`, no heap).
///
/// Bits 0 to 30 are named below. Bit 31 is reserved for a future widening of the rights word
/// (#629) and is not available to features: [`Self::from_bits`] rejects it, no class's
/// [`Self::valid_for`] has it, and a new right reuses a bit per class instead (see
/// [`Self::CLASS_ALIASES`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rights(u32);

impl Rights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const INSPECT: Self = Self(1 << 2);
    pub const DELEGATE: Self = Self(1 << 3);
    pub const REVOKE: Self = Self(1 << 4);
    pub const OBSERVE: Self = Self(1 << 5);
    pub const SIGNAL: Self = Self(1 << 6);
    pub const TERMINATE: Self = Self(1 << 7);
    pub const AUDIT_READ: Self = Self(1 << 8);

    /// Resolve DNS names through the network service.
    pub const NET_RESOLVE: Self = Self(1 << 9);
    /// Open/connect socket sessions (TCP/UDP).
    pub const NET_CONNECT: Self = Self(1 << 10);
    /// Send datagrams or stream bytes on an open session.
    pub const NET_SEND: Self = Self(1 << 11);
    /// Receive datagrams or stream bytes on an open session.
    pub const NET_RECEIVE: Self = Self(1 << 12);
    /// Raw NIC/device authority (driver or network service only).
    pub const NET_RAW_DEVICE: Self = Self(1 << 13);

    /// Open a compositor connection; Toplevel/Popup surface roles.
    pub const GFX_CONNECT: Self = Self(1 << 14);
    /// Background/ShellPanel surface roles (shell holder).
    pub const GFX_SHELL: Self = Self(1 << 15);
    /// SystemOverlay surface role (no holder in M10).
    pub const GFX_OVERLAY: Self = Self(1 << 16);
    /// Serve the compositor port (recv/post/disconnect).
    pub const GFX_SERVE: Self = Self(1 << 17);
    /// Map scanout buffers, present, and query display mode.
    pub const DISPLAY_PRESENT: Self = Self(1 << 18);
    /// Drain the kernel normalised raw input queue.
    pub const INPUT_CONSUME: Self = Self(1 << 19);
    /// Open a console stream on the console service's port (#310).
    pub const CONSOLE_CONNECT: Self = Self(1 << 20);
    /// Serve the console port (recv/post/disconnect).
    pub const CONSOLE_SERVE: Self = Self(1 << 21);
    /// Attach to the console session as its front end: read the session's output and type its
    /// input (the terminal window, #311).
    pub const CONSOLE_ATTACH: Self = Self(1 << 22);
    /// A stream connected with this right belongs to the console session: its output goes to
    /// the attached front end and its input comes only from there (the terminal's shell, #311).
    /// Only a manifest row grants it at the root; forks inherit it.
    pub const CONSOLE_SESSION: Self = Self(1 << 23);
    /// Connect to init's launcher port (#237). Alone it allows only `START_WITH` (#600, the
    /// file picker); with [`Self::LAUNCH_START`] the client may also list the rows and start
    /// one by name (the desktop shell, the native shells).
    pub const LAUNCH_CONNECT: Self = Self(1 << 24);
    /// Serve the launcher port (init only).
    pub const LAUNCH_SERVE: Self = Self(1 << 25);
    /// On a persistent object: the object is a directory's name table, and the capability's
    /// `READ` and `WRITE` reach the directory's entry objects too (#312,
    /// `clean_slate_native_abi::directory`).
    pub const DIRECTORY: Self = Self(1 << 26);
    /// Read the network service's per-app counters (#378): bytes, connections, listeners,
    /// refusals and DNS lookups of every running app. Only a manifest row's
    /// `Grant::NetworkStats` puts it on a network client capability.
    pub const NET_STATS: Self = Self(1 << 27);
    /// On the launcher port, beside `LAUNCH_CONNECT`: ask init to stop the whole system (#373).
    /// Root grants only, never delegated.
    pub const LAUNCH_POWER: Self = Self(1 << 28);
    /// On `ResourceClass::Power`: power the machine off or reset it (#372, syscall 26 `POWER`).
    pub const POWER_CONTROL: Self = Self(1 << 29);
    /// On the privacy-ledger port (`ResourceClass::Ledger`, #410): ask the audit service for
    /// per-app summaries of file and network access and refusals, and nothing else. No raw
    /// audit stream comes with it. Only a manifest row's `Grant::LedgerReader` grants it.
    pub const LEDGER_READ: Self = Self(1 << 30);
    /// On the graphics port, beside `GFX_CONNECT` (#473): change the keyboard layout and the
    /// display mode, and list the display's modes. It is the `WRITE` bit, which means nothing
    /// else on a `Graphics` capability, as `READ` and `WRITE` have their own meaning on the
    /// console; so it costs no new bit. Only a manifest row's `Grant::GraphicsSettings`
    /// grants it; it adds no surface role.
    pub const GFX_SETTINGS: Self = Self::WRITE;
    /// On the launcher port, beside `LAUNCH_CONNECT` (#600): `LIST` the rows and plain-`START`
    /// one, and get the `CHANGED` stream. A connection without it may send only `START_WITH`
    /// (start an app with a file the client staged for it) and `SYSTEM_STOP` (which also needs
    /// `LAUNCH_POWER`). It is the `WRITE` bit, which means nothing else on a `Launcher`
    /// capability, so it costs no new bit; delegation can drop it, never add it.
    pub const LAUNCH_START: Self = Self::WRITE;
    /// On the privacy-ledger port, beside [`Self::LEDGER_READ`] (#624): ask the audit service
    /// to clear the file names the ledger keeps for gone files. It is the `WRITE` bit, which
    /// means nothing else on a `Ledger` capability, so it costs no new bit. Only a manifest
    /// row's `Grant::LedgerClearer` grants it (the native shells); it is root-only, and the
    /// ledger has no `DELEGATE`, so it is never passed on.
    pub const LEDGER_CLEAR: Self = Self::WRITE;

    /// The per-class meanings of reused bits: `(class, bit, the name the bit prints under on a
    /// capability of that class)`. A bit is reused when it is in a class's [`Self::valid_for`]
    /// but does not carry its generic meaning there.
    ///
    /// The rule for a new right (#629): it reuses a bit not in its class's `valid_for` before
    /// it takes a new one. It must not reuse `DELEGATE` or `REVOKE`, which mean the same on
    /// every class. Every reused bit gets a `pub const CLASS_RIGHT = Self::BIT` alias and a row
    /// here, and is tested only by code that has matched the resource class (or a port's
    /// server, whose stamped rights are the port's class). Bit 31 is reserved and is not spent.
    ///
    /// The tests in `capability/src/tests.rs` hold every reuse on `main` to a row here, and
    /// each row's name to what [`Self::write_names_for`] prints, which this table does not yet
    /// drive.
    pub const CLASS_ALIASES: &'static [(ResourceClass, Self, &'static str)] = &[
        (ResourceClass::Launcher, Self::LAUNCH_START, "launch_start"),
        (ResourceClass::Ledger, Self::LEDGER_CLEAR, "ledger_clear"),
        // KNOWN EXCEPTION: `GFX_SETTINGS` has an alias but prints the generic name `write`
        // today; a later PR makes it print `gfx_settings`.
        (ResourceClass::Graphics, Self::GFX_SETTINGS, "write"),
        // Unaliased, prints generic name; owner decision pending (#629 question 2). These
        // reuses predate the rule and have no alias constant: serving the ledger port, the
        // whole-system process view, the serial device, and the display and input queries.
        (ResourceClass::Ledger, Self::AUDIT_READ, "audit_read"),
        (ResourceClass::SystemObserve, Self::OBSERVE, "observe"),
        (ResourceClass::Console, Self::READ, "read"),
        (ResourceClass::Console, Self::WRITE, "write"),
        (ResourceClass::Display, Self::INSPECT, "inspect"),
        (ResourceClass::Input, Self::INSPECT, "inspect"),
    ];

    /// Every named bit, 0 to 30. Bit 31 is reserved (see [`Rights`]) and must stay out.
    const ALL_KNOWN: u32 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12)
        | (1 << 13)
        | (1 << 14)
        | (1 << 15)
        | (1 << 16)
        | (1 << 17)
        | (1 << 18)
        | (1 << 19)
        | (1 << 20)
        | (1 << 21)
        | (1 << 22)
        | (1 << 23)
        | (1 << 24)
        | (1 << 25)
        | (1 << 26)
        | (1 << 27)
        | (1 << 28)
        | (1 << 29)
        | (1 << 30);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL_KNOWN != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn is_subset_of(self, allowed: Self) -> bool {
        (self.0 & allowed.0) == self.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Bitwise AND — delegation and attenuation never add bits.
    pub const fn attenuate(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }

    /// Union of grant sources only — **not** for delegation (which must shrink via `attenuate`).
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Allowed rights mask for a resource class (unknown / future bits rejected elsewhere).
    pub const fn valid_for(class: ResourceClass) -> Self {
        match class {
            ResourceClass::PersistentObject => Self(
                Self::READ.0
                    | Self::WRITE.0
                    | Self::INSPECT.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0
                    | Self::DIRECTORY.0,
            ),
            ResourceClass::ProcessControl => Self(
                Self::OBSERVE.0
                    | Self::SIGNAL.0
                    | Self::TERMINATE.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            ResourceClass::IpcEndpoint => {
                Self(Self::READ.0 | Self::WRITE.0 | Self::DELEGATE.0 | Self::REVOKE.0)
            }
            ResourceClass::BlockDevice => Self(
                Self::READ.0 | Self::WRITE.0 | Self::INSPECT.0 | Self::DELEGATE.0 | Self::REVOKE.0,
            ),
            ResourceClass::LifecycleControl => Self(
                Self::OBSERVE.0
                    | Self::SIGNAL.0
                    | Self::TERMINATE.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            ResourceClass::Audit => Self(Self::AUDIT_READ.0 | Self::DELEGATE.0),
            ResourceClass::Network => Self(
                Self::NET_RESOLVE.0
                    | Self::NET_CONNECT.0
                    | Self::NET_SEND.0
                    | Self::NET_RECEIVE.0
                    | Self::NET_RAW_DEVICE.0
                    | Self::NET_STATS.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            ResourceClass::SharedBuffer => {
                Self(Self::READ.0 | Self::WRITE.0 | Self::DELEGATE.0 | Self::REVOKE.0)
            }
            ResourceClass::Graphics => Self(
                Self::GFX_CONNECT.0
                    | Self::GFX_SHELL.0
                    | Self::GFX_OVERLAY.0
                    | Self::GFX_SERVE.0
                    | Self::GFX_SETTINGS.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            ResourceClass::Display => Self(Self::DISPLAY_PRESENT.0 | Self::INSPECT.0),
            ResourceClass::Input => Self(Self::INPUT_CONSUME.0 | Self::INSPECT.0),
            // `WRITE` is on the serial device only, and `READ` is reserved for its input. As on
            // the graphics port, a client's connect right may be delegated; serving and the
            // device stay root-only.
            ResourceClass::Console => Self(
                Self::CONSOLE_CONNECT.0
                    | Self::CONSOLE_SERVE.0
                    | Self::CONSOLE_ATTACH.0
                    | Self::CONSOLE_SESSION.0
                    | Self::READ.0
                    | Self::WRITE.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            // Connecting may be delegated as on the other ports; serving is init's alone.
            ResourceClass::Launcher => Self(
                Self::LAUNCH_CONNECT.0
                    | Self::LAUNCH_START.0
                    | Self::LAUNCH_SERVE.0
                    | Self::LAUNCH_POWER.0
                    | Self::DELEGATE.0
                    | Self::REVOKE.0,
            ),
            // Power control is never delegated: init holds the kernel's root grant and no one
            // else can hold it.
            ResourceClass::Power => Self::POWER_CONTROL,
            // The existing `OBSERVE` bit, not a new one (#379): the rights word has few bits
            // left. No `DELEGATE`, so a holder cannot pass the view on.
            ResourceClass::SystemObserve => Self::OBSERVE,
            // #410: readers ask with `LEDGER_READ`; the port is served with the existing
            // `AUDIT_READ` bit (the audit service, which holds the raw log, is its only
            // server), so the ledger costs one new bit. No `DELEGATE`: a reader cannot pass
            // the ledger on. #624: `LEDGER_CLEAR` is the `WRITE` bit.
            ResourceClass::Ledger => {
                Self(Self::LEDGER_READ.0 | Self::LEDGER_CLEAR.0 | Self::AUDIT_READ.0)
            }
        }
    }

    /// Rights that may exist only on root kernel grants for `class` and must never appear on a
    /// delegated child (prevents laundering role authority through delegation).
    pub const fn root_only_for(class: ResourceClass) -> Self {
        match class {
            // `GFX_SETTINGS` (#473) comes only from a manifest row, like the shell's right.
            ResourceClass::Graphics => Self(
                Self::GFX_SHELL.0 | Self::GFX_OVERLAY.0 | Self::GFX_SERVE.0 | Self::GFX_SETTINGS.0,
            ),
            // A delegated shared buffer is read-only and cannot be passed on or revoked.
            ResourceClass::SharedBuffer => Self(Self::WRITE.0 | Self::DELEGATE.0 | Self::REVOKE.0),
            // Raw NIC authority is granted by the kernel to the live network service only.
            ResourceClass::Network => Self::NET_RAW_DEVICE,
            // Serving the port and driving the serial device are the console service's alone,
            // and being the session's front end comes only from a manifest row. Session
            // membership is not: the shell's forks inherit it with their console record, and a
            // member can only pass on the membership it has.
            ResourceClass::Console => {
                Self(Self::CONSOLE_SERVE.0 | Self::CONSOLE_ATTACH.0 | Self::READ.0 | Self::WRITE.0)
            }
            // Asking for a system stop comes only from a manifest row, like serving the port.
            ResourceClass::Launcher => Self(Self::LAUNCH_SERVE.0 | Self::LAUNCH_POWER.0),
            ResourceClass::Power => Self::POWER_CONTROL,
            // Only a root grant (init, or a `Grant::SystemObserver` row) sees every process.
            ResourceClass::SystemObserve => Self::OBSERVE,
            // Serving the ledger is the audit service's alone (#410); clearing its kept names
            // comes only from a manifest row (#624).
            ResourceClass::Ledger => Self(Self::AUDIT_READ.0 | Self::LEDGER_CLEAR.0),
            _ => Self::empty(),
        }
    }

    /// Lowercase, pipe-separated names in deterministic bit order.
    pub fn write_names(&self, f: &mut impl fmt::Write) -> fmt::Result {
        self.write_names_as(f, |_, name| name)
    }

    /// [`Self::write_names`] for rights on a capability of `class`, naming a bit by the meaning
    /// that class gives it: on a `Launcher` capability the `WRITE` bit is `launch_start` (#600),
    /// so a refused `LIST` reads `launch_start`, not `write`, and on a `Ledger` capability it is
    /// `ledger_clear` (#624). Every other bit, and every other class, is named as
    /// [`Self::write_names`] names it.
    pub fn write_names_for(&self, class: ResourceClass, f: &mut impl fmt::Write) -> fmt::Result {
        self.write_names_as(f, |bit, name| {
            if matches!(class, ResourceClass::Launcher) && bit == Self::LAUNCH_START.0 {
                "launch_start"
            } else if matches!(class, ResourceClass::Ledger) && bit == Self::LEDGER_CLEAR.0 {
                "ledger_clear"
            } else {
                name
            }
        })
    }

    fn write_names_as(
        &self,
        f: &mut impl fmt::Write,
        rename: impl Fn(u32, &'static str) -> &'static str,
    ) -> fmt::Result {
        const NAMES: [(&str, u32); 31] = [
            ("read", 1 << 0),
            ("write", 1 << 1),
            ("inspect", 1 << 2),
            ("delegate", 1 << 3),
            ("revoke", 1 << 4),
            ("observe", 1 << 5),
            ("signal", 1 << 6),
            ("terminate", 1 << 7),
            ("audit_read", 1 << 8),
            ("net_resolve", 1 << 9),
            ("net_connect", 1 << 10),
            ("net_send", 1 << 11),
            ("net_receive", 1 << 12),
            ("net_raw_device", 1 << 13),
            ("gfx_connect", 1 << 14),
            ("gfx_shell", 1 << 15),
            ("gfx_overlay", 1 << 16),
            ("gfx_serve", 1 << 17),
            ("display_present", 1 << 18),
            ("input_consume", 1 << 19),
            ("console_connect", 1 << 20),
            ("console_serve", 1 << 21),
            ("console_attach", 1 << 22),
            ("console_session", 1 << 23),
            ("launch_connect", 1 << 24),
            ("launch_serve", 1 << 25),
            ("directory", 1 << 26),
            ("net_stats", 1 << 27),
            ("launch_power", 1 << 28),
            ("power_control", 1 << 29),
            ("ledger_read", 1 << 30),
        ];
        let mut first = true;
        for (name, bit) in NAMES {
            if self.0 & bit != 0 {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(rename(bit, name))?;
                first = false;
            }
        }
        Ok(())
    }
}
