//! #507: clipboard pastes reach the privacy ledger.
//!
//! The compositor holds the clipboard (#457) and sees every paste, but holds no capability
//! that reaches the audit ring, and only knows its clients by the pids the kernel stamped on
//! their connections. So it reports each paste here (`PORT_OP_REPORT_PASTE`, syscall 17) with
//! the serve handle of its graphics port, and the kernel decides what the report may say, in
//! this order:
//!
//! 1. **Authorisation**, before any argument is looked at: the reporter is the registered,
//!    live server of a `Graphics` port (only launch policy registers one, for the manifest
//!    row with `Grant::GraphicsPort`: the compositor), checked as for every serve operation,
//!    `GFX_SERVE` right and instance generation included. Anyone else is refused with
//!    `EACCES` and audited the same way whatever the arguments.
//! 2. **Arguments**: two nonzero pids and a byte count a paste can have
//!    (1..=`MAX_CLIPBOARD_BYTES`), `r9` zero; else `EINVAL`.
//! 3. **Clients**: each pid must be one the port still holds a connection from: open, or
//!    closed (by the client or its exit) with the close notice not yet taken by the
//!    compositor. So a client that left between its paste and the compositor's report, as
//!    happens within one compositor iteration, is still named, but a pid that never connected,
//!    or whose close the compositor already took, is not: that is `EPIPE`, not audited, and
//!    writes nothing. The compositor is not the offender there and the kernel charges no
//!    record to a pid it cannot tie to this port.
//!
//! The kernel then attests each pid's app itself ([`net_app::app_of_instance`]: the app of
//! the very instance that connected, as the file ledger attests one, or unattributed once that
//! instance is gone, so a reused pid is never charged) and writes one `AuditKind::Access`
//! record of class `Graphics` ([`AccessRecord::paste`]) charged to the destination, so it
//! counts against the destination's ledger budget (`AUDIT_LEDGER_BUDGET`, #432), as one of
//! its row's records within its instance's or descendant's share (#504), and no ordinary audit
//! traffic can displace it. Each app is the full app word, so a spawned program on either end
//! is named as itself under its row (#478). The text never reaches the kernel.
//!
//! [`net_app::app_of_instance`]: crate::service::net_app::app_of_instance

use clean_slate_capability::{AccessRecord, CapabilityTable, HolderId, ResourceClass, ResourceRef};
use clean_slate_graphics::protocol::clipboard::MAX_CLIPBOARD_BYTES;
use clean_slate_port::{Caller, PortCore, PortError};

use crate::arch::x86_64::interrupt_context::SyscallContext;

/// A paste report whose own fields are well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PasteReport {
    pub source: HolderId,
    pub destination: HolderId,
    pub bytes: u32,
}

impl PasteReport {
    /// The report in registers `rdx` (source pid), `r10` (destination pid), `r8` (bytes) and
    /// `r9` (reserved, 0).
    pub(crate) fn decode(
        source: u64,
        destination: u64,
        bytes: u64,
        reserved: u64,
    ) -> Result<Self, PortError> {
        let bytes = u32::try_from(bytes).map_err(|_| PortError::Invalid)?;
        let pid = |raw: u64| {
            (raw != 0 && u32::try_from(raw).is_ok())
                .then_some(HolderId(raw))
                .ok_or(PortError::Invalid)
        };
        if reserved != 0 || bytes == 0 || bytes as usize > MAX_CLIPBOARD_BYTES {
            return Err(PortError::Invalid);
        }
        Ok(Self {
            source: pid(source)?,
            destination: pid(destination)?,
            bytes,
        })
    }

    /// The ledger record, with the apps the kernel attested for both pids.
    pub(crate) fn record(&self, source_app: u64, destination_app: u64) -> AccessRecord {
        AccessRecord::paste(
            self.destination,
            destination_app,
            self.source.0 as u32,
            source_app,
            self.bytes,
        )
    }
}

/// Step 1: whether `caller`, presenting `serve`, is the registered server of a live
/// `Graphics` port. A refusal is `Denied` (or the serve check's own error).
pub(crate) fn authorize<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
) -> Result<(), PortError> {
    let (resource, []) = core.serves_clients(table, caller, serve, [])?;
    graphics(resource)
}

/// Step 3: the instance generations both pids of `report` connected to the caller's port
/// with. Refused as in [`authorize`]; `PeerClosed` when the port holds no connection from one
/// of them (never connected, or its close notice already taken).
pub(crate) fn clients<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
    report: &PasteReport,
) -> Result<[u64; 2], PortError> {
    let (resource, [source, destination]) =
        core.serves_clients(table, caller, serve, [report.source, report.destination])?;
    graphics(resource)?;
    Ok([
        source.ok_or(PortError::PeerClosed)?,
        destination.ok_or(PortError::PeerClosed)?,
    ])
}

fn graphics(resource: ResourceRef) -> Result<(), PortError> {
    if resource.class != ResourceClass::Graphics {
        return Err(PortError::Denied);
    }
    Ok(())
}

/// `PORT_OP_REPORT_PASTE`: authorises the caller, checks the report, writes its ledger record.
pub(crate) fn report(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    use crate::service::port::serve_check;
    serve_check(holder, frame.rsi, |core, table, caller| {
        authorize(core, table, caller, frame.rsi)
    })?;
    let report = PasteReport::decode(frame.rdx, frame.r10, frame.r8, frame.r9)?;
    let [source_generation, destination_generation] =
        serve_check(holder, frame.rsi, |core, table, caller| {
            clients(core, table, caller, frame.rsi, &report)
        })?;
    crate::arch::x86_64::cpu::without_interrupts(|| {
        use crate::service::net_app::app_of_instance;
        let source_app = app_of_instance(report.source.0, source_generation);
        let destination_app = app_of_instance(report.destination.0, destination_generation);
        crate::capability::audit::record(report.record(source_app, destination_app).into_event());
    });
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{Provenance, Rights};
    use clean_slate_native_abi::ConnectionId;
    use clean_slate_native_abi::PortParams;
    use clean_slate_port::Effects;

    const COMPOSITOR: Caller = caller(1, 11);
    const DOCUMENTS: Caller = caller(2, 22);
    const TERMINAL: Caller = caller(3, 33);
    const OTHER_SERVER: Caller = caller(4, 44);
    const BYSTANDER: Caller = caller(5, 55);
    const GRAPHICS: ResourceRef = ResourceRef::graphics(0x5300, 1);
    const CONSOLE: ResourceRef = ResourceRef::console_port(0x5310, 1);
    const PARAMS: PortParams = PortParams {
        event_depth: 4,
        request_depth: 4,
        max_connections: 4,
        max_outstanding: 2,
        max_connections_per_holder: 1,
    };

    const fn caller(pid: u64, generation: u64) -> Caller {
        Caller {
            holder: HolderId(pid),
            generation,
            domain: pid,
        }
    }

    struct World {
        core: PortCore<2, 8, u32>,
        table: CapabilityTable<32>,
        effects: Effects<u32>,
        serve: u64,
        console_serve: u64,
        documents: Option<ConnectionId>,
    }

    impl World {
        fn new() -> Self {
            let mut core = PortCore::new();
            core.register(GRAPHICS, COMPOSITOR.holder, COMPOSITOR.generation, PARAMS)
                .unwrap();
            core.register(
                CONSOLE,
                OTHER_SERVER.holder,
                OTHER_SERVER.generation,
                PARAMS,
            )
            .unwrap();
            let mut world = Self {
                core,
                table: CapabilityTable::new(),
                effects: Effects::new(),
                serve: 0,
                console_serve: 0,
                documents: None,
            };
            world.serve = world.grant(COMPOSITOR, GRAPHICS, Rights::GFX_SERVE);
            world.console_serve = world.grant(OTHER_SERVER, CONSOLE, Rights::CONSOLE_SERVE);
            world.documents = Some(world.connect(DOCUMENTS, GRAPHICS));
            world.connect(TERMINAL, GRAPHICS);
            // The bystander is a client of the console port only.
            world.connect(BYSTANDER, CONSOLE);
            world
        }

        fn connect(&mut self, who: Caller, port: ResourceRef) -> ConnectionId {
            let rights = if port == GRAPHICS {
                Rights::GFX_CONNECT
            } else {
                Rights::CONSOLE_CONNECT
            };
            let cap = self.grant(who, port, rights);
            self.core
                .connect(&self.table, who, cap, port.class as u64, port.id)
                .unwrap()
        }

        fn grant(&mut self, who: Caller, resource: ResourceRef, rights: Rights) -> u64 {
            self.table
                .grant(who.holder, resource, rights, Provenance::root(who.holder))
                .unwrap()
                .encode()
        }

        /// The syscall's steps, in its order, on raw registers: what the reporter gets back.
        fn report(
            &self,
            who: Caller,
            serve: u64,
            (source, destination, bytes, reserved): (u64, u64, u64, u64),
        ) -> Result<[u64; 2], PortError> {
            authorize(&self.core, &self.table, who, serve)?;
            let report = PasteReport::decode(source, destination, bytes, reserved)?;
            clients(&self.core, &self.table, who, serve, &report)
        }

        fn paste(
            &self,
            who: Caller,
            serve: u64,
            from: Caller,
            to: Caller,
        ) -> Result<[u64; 2], PortError> {
            self.report(who, serve, (from.holder.0, to.holder.0, 12, 0))
        }
    }

    #[test]
    fn the_compositor_reports_a_paste_between_two_of_its_clients() {
        let world = World::new();
        assert_eq!(
            world.paste(COMPOSITOR, world.serve, DOCUMENTS, TERMINAL),
            Ok([DOCUMENTS.generation, TERMINAL.generation])
        );
        // Within one app too.
        assert_eq!(
            world.paste(COMPOSITOR, world.serve, DOCUMENTS, DOCUMENTS),
            Ok([DOCUMENTS.generation; 2])
        );
        let report = PasteReport::decode(2, 3, 12, 0).unwrap();
        let record = report.record(0x5305, 0x5306);
        assert_eq!(record.actor, HolderId(3), "charged to the destination");
        assert_eq!(record.app, 0x5306);
        assert_eq!(
            record.as_paste(),
            Some((
                0x5305,
                clean_slate_capability::PasteDetail {
                    bytes: 12,
                    source_pid: 2
                }
            ))
        );
        assert!(record.into_event().is_ledger_record());
    }

    #[test]
    fn a_process_that_is_not_the_compositor_cannot_report() {
        let mut world = World::new();
        // A client presenting its own connect capability, or a stolen-looking serve grant.
        let connect = world.grant(DOCUMENTS, GRAPHICS, Rights::GFX_CONNECT);
        assert_eq!(
            world.paste(DOCUMENTS, connect, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        let forged = world.grant(TERMINAL, GRAPHICS, Rights::GFX_SERVE);
        assert_eq!(
            world.paste(TERMINAL, forged, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // The compositor's handle in another process's hands is not its.
        assert_eq!(
            world.paste(DOCUMENTS, world.serve, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // A restarted compositor pid is a new instance: the old handle is refused.
        assert_eq!(
            world.paste(caller(1, 12), world.serve, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // The server of another class of port, about its own clients.
        assert_eq!(
            world.paste(OTHER_SERVER, world.console_serve, BYSTANDER, BYSTANDER),
            Err(PortError::Denied)
        );
        assert_eq!(
            world.paste(COMPOSITOR, 0, DOCUMENTS, TERMINAL),
            Err(PortError::Invalid)
        );
    }

    /// Authorisation comes first: an unauthorised caller is refused (and so audited) the same
    /// way whatever its arguments; only the compositor learns that its arguments are bad.
    #[test]
    fn authorisation_is_judged_before_the_arguments() {
        let mut world = World::new();
        let connect = world.grant(DOCUMENTS, GRAPHICS, Rights::GFX_CONNECT);
        for args in [
            (2, 3, 0, 0),
            (2, 3, 12, 1),
            (0, 0, u64::MAX, 7),
            (2, 3, 12, 0),
        ] {
            assert_eq!(
                world.report(DOCUMENTS, connect, args),
                Err(PortError::Denied),
                "{args:?}"
            );
            assert_eq!(
                world.report(OTHER_SERVER, world.console_serve, args),
                Err(PortError::Denied),
                "{args:?}"
            );
        }
        for args in [(2, 3, 0, 0), (2, 3, 12, 1), (0, 3, 12, 0)] {
            assert_eq!(
                world.report(COMPOSITOR, world.serve, args),
                Err(PortError::Invalid),
                "{args:?}"
            );
        }
    }

    /// A pid the port never had a connection from is never named, and is not the compositor
    /// lacking a right: `PeerClosed`, which the port layer does not audit.
    #[test]
    fn pids_that_were_never_the_compositors_clients_are_refused() {
        let world = World::new();
        for (source, destination) in [
            (BYSTANDER, TERMINAL),
            (DOCUMENTS, BYSTANDER),
            (DOCUMENTS, COMPOSITOR),
            (OTHER_SERVER, DOCUMENTS),
        ] {
            assert_eq!(
                world.paste(COMPOSITOR, world.serve, source, destination),
                Err(PortError::PeerClosed),
                "{source:?} -> {destination:?}"
            );
        }
    }

    /// A client that closed between its paste and the report is still named, with the
    /// instance that connected, until the compositor takes its close notice; after that it is
    /// a pid the port no longer holds and the report writes nothing.
    #[test]
    fn a_client_that_left_is_named_until_its_close_is_taken() {
        let mut world = World::new();
        let connection = world.documents.unwrap().encode();
        world
            .core
            .close(
                &mut world.table,
                DOCUMENTS,
                connection,
                0,
                &mut world.effects,
            )
            .unwrap();
        assert_eq!(
            world.paste(COMPOSITOR, world.serve, DOCUMENTS, TERMINAL),
            Ok([DOCUMENTS.generation, TERMINAL.generation])
        );
        world
            .core
            .recv(&world.table, COMPOSITOR, world.serve, &mut world.effects)
            .expect("the close notice");
        assert_eq!(
            world.paste(COMPOSITOR, world.serve, DOCUMENTS, TERMINAL),
            Err(PortError::PeerClosed)
        );
        assert_eq!(
            world.paste(COMPOSITOR, world.serve, TERMINAL, DOCUMENTS),
            Err(PortError::PeerClosed)
        );
    }

    #[test]
    fn malformed_reports_are_invalid() {
        let max = MAX_CLIPBOARD_BYTES as u64;
        assert!(PasteReport::decode(2, 3, max, 0).is_ok());
        for (source, destination, bytes, reserved) in [
            (2, 3, 0, 0),
            (2, 3, max + 1, 0),
            (2, 3, u64::MAX, 0),
            (0, 3, 1, 0),
            (2, 0, 1, 0),
            (1 << 40, 3, 1, 0),
            (2, 3, 1, 1),
        ] {
            assert_eq!(
                PasteReport::decode(source, destination, bytes, reserved),
                Err(PortError::Invalid)
            );
        }
    }
}
