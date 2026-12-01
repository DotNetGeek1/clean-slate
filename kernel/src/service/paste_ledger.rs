//! #507: clipboard pastes reach the privacy ledger.
//!
//! The compositor holds the clipboard (#457) and sees every paste, but holds no capability
//! that reaches the audit ring, and only knows its clients by the pids the kernel stamped on
//! their connections. So it reports each paste here (`PORT_OP_REPORT_PASTE`, syscall 17) with
//! the serve handle of its graphics port, and the kernel decides what the report may say:
//!
//! - the reporter is the registered, live server of a `Graphics` port (only launch policy
//!   registers one, for the manifest row with `Grant::GraphicsPort`: the compositor), checked
//!   as for every serve operation, `GFX_SERVE` right and instance generation included;
//! - both pids hold an open connection to that port: the compositor can name only its own
//!   current clients, never another process;
//! - the byte count is one a paste can have (1..=`MAX_CLIPBOARD_BYTES`).
//!
//! The kernel then attests each pid's app itself ([`net_app::app_of_live`], as for the file
//! ledger) and writes one `AuditKind::Access` record of class `Graphics`
//! ([`AccessRecord::paste`]) charged to the destination, so it counts against the
//! destination's ledger budget (`AUDIT_LEDGER_BUDGET`, #432) and no ordinary audit traffic can
//! displace it. The text never reaches the kernel.
//!
//! [`net_app::app_of_live`]: crate::service::net_app::app_of_live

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

/// Whether `caller`, presenting `serve`, may report `report`: the registered server of a live
/// `Graphics` port, both of whose pids are its open clients. A refusal is `Denied` (or the
/// serve check's own error).
pub(crate) fn check<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
    report: &PasteReport,
) -> Result<(), PortError> {
    let (resource, open) =
        core.serves_clients(table, caller, serve, [report.source, report.destination])?;
    judge(resource, open)
}

fn judge(resource: ResourceRef, open: [bool; 2]) -> Result<(), PortError> {
    if resource.class != ResourceClass::Graphics || open.contains(&false) {
        return Err(PortError::Denied);
    }
    Ok(())
}

/// `PORT_OP_REPORT_PASTE`: checks the report and writes its ledger record.
pub(crate) fn report(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    let report = PasteReport::decode(frame.rdx, frame.r10, frame.r8, frame.r9)?;
    crate::service::port::serve_check(holder, frame.rsi, |core, table, caller| {
        check(core, table, caller, frame.rsi, &report)
    })?;
    // One step, so the apps are attested for the processes the check saw.
    crate::arch::x86_64::cpu::without_interrupts(|| {
        let source_app = crate::service::net_app::app_of_live(report.source.0);
        let destination_app = crate::service::net_app::app_of_live(report.destination.0);
        crate::capability::audit::record(report.record(source_app, destination_app).into_event());
    });
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{Provenance, Rights};
    use clean_slate_native_abi::PortParams;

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
        serve: u64,
        console_serve: u64,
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
                serve: 0,
                console_serve: 0,
            };
            world.serve = world.grant(COMPOSITOR, GRAPHICS, Rights::GFX_SERVE);
            world.console_serve = world.grant(OTHER_SERVER, CONSOLE, Rights::CONSOLE_SERVE);
            for client in [DOCUMENTS, TERMINAL] {
                let cap = world.grant(client, GRAPHICS, Rights::GFX_CONNECT);
                world
                    .core
                    .connect(
                        &world.table,
                        client,
                        cap,
                        ResourceClass::Graphics as u64,
                        GRAPHICS.id,
                    )
                    .unwrap();
            }
            // The bystander is a client of the console port only.
            let cap = world.grant(BYSTANDER, CONSOLE, Rights::CONSOLE_CONNECT);
            world
                .core
                .connect(
                    &world.table,
                    BYSTANDER,
                    cap,
                    ResourceClass::Console as u64,
                    CONSOLE.id,
                )
                .unwrap();
            world
        }

        fn grant(&mut self, who: Caller, resource: ResourceRef, rights: Rights) -> u64 {
            self.table
                .grant(who.holder, resource, rights, Provenance::root(who.holder))
                .unwrap()
                .encode()
        }

        fn check(
            &self,
            who: Caller,
            serve: u64,
            source: Caller,
            destination: Caller,
        ) -> Result<(), PortError> {
            let report = PasteReport {
                source: source.holder,
                destination: destination.holder,
                bytes: 12,
            };
            check(&self.core, &self.table, who, serve, &report)
        }
    }

    #[test]
    fn the_compositor_reports_a_paste_between_two_of_its_clients() {
        let world = World::new();
        assert_eq!(
            world.check(COMPOSITOR, world.serve, DOCUMENTS, TERMINAL),
            Ok(())
        );
        // Within one app too.
        assert_eq!(
            world.check(COMPOSITOR, world.serve, DOCUMENTS, DOCUMENTS),
            Ok(())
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
            world.check(DOCUMENTS, connect, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        let forged = world.grant(TERMINAL, GRAPHICS, Rights::GFX_SERVE);
        assert_eq!(
            world.check(TERMINAL, forged, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // The compositor's handle in another process's hands is not its.
        assert_eq!(
            world.check(DOCUMENTS, world.serve, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // A restarted compositor pid is a new instance: the old handle is refused.
        assert_eq!(
            world.check(caller(1, 12), world.serve, DOCUMENTS, TERMINAL),
            Err(PortError::Denied)
        );
        // The server of another class of port, about its own clients.
        assert_eq!(
            world.check(OTHER_SERVER, world.console_serve, BYSTANDER, BYSTANDER),
            Err(PortError::Denied)
        );
        assert_eq!(
            world.check(COMPOSITOR, 0, DOCUMENTS, TERMINAL),
            Err(PortError::Invalid)
        );
    }

    #[test]
    fn pids_that_are_not_the_compositors_clients_are_refused() {
        let world = World::new();
        for (source, destination) in [
            (BYSTANDER, TERMINAL),
            (DOCUMENTS, BYSTANDER),
            (DOCUMENTS, COMPOSITOR),
            (OTHER_SERVER, DOCUMENTS),
        ] {
            assert_eq!(
                world.check(COMPOSITOR, world.serve, source, destination),
                Err(PortError::Denied),
                "{source:?} -> {destination:?}"
            );
        }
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
