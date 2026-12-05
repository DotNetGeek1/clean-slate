//! #458: file pick sessions, the kernel's half of the file picker
//! (`clean_slate_native_abi::picker`).
//!
//! A session says: the app instance `requester` asked, through the compositor, for one file,
//! and the picker instance `picker` is serving it. Only the compositor opens one
//! (`PORT_OP_PICK_BEGIN`, [`begin`]) and ends one (`PORT_OP_PICK_END`, [`end`]); only that
//! picker instance may submit the pick (`OBJECT_SUBOP_PICK`, in `capability::object`), once,
//! in the session's mode; and the capability is minted only for that requester instance while
//! it is still live. There is one session at a time: the compositor runs one picker window.
//!
//! [`begin`] decides, in this order:
//!
//! 1. **Authorisation**, before any argument: the caller is the registered, live server of a
//!    `Graphics` port (the compositor), as for `PORT_OP_REPORT_PASTE`. Anyone else is refused
//!    with `EACCES`, audited by the port layer, whatever the arguments.
//! 2. **Arguments**: a nonzero 32-bit requester pid, a mode `is_pick_mode` accepts, a nonzero
//!    32-bit pick serial in `r8` (the compositor's session serial, which the picker's submit
//!    must name), and `r9` zero; else `EINVAL`.
//! 3. **Parties**: the picker is the live instance of the manifest row whose image is
//!    `ServiceImage::FilePicker` (the kernel launched it; nothing it says makes it one); the
//!    requester is another process; both have an open connection to the caller's port, made
//!    by the instance that is live now. Otherwise `EPIPE`, which writes nothing.
//!
//! The session it records replaces any open one, and the answer is the picker's pid, so the
//! compositor knows which of its clients to tell.
//!
//! A session belongs to the compositor instance that began it (#632): once that instance has
//! exited, the session takes no pick. The picker's next submit ends it with a `ServerGone`
//! refusal (audited) only while the session has no pick in flight and tries left; otherwise
//! the submit is refused as `NotThePicker` (not audited) and the session stays held, and a pick
//! in flight grants nothing when polled, which ends the session. A restarted compositor
//! begins its own sessions.

use clean_slate_capability::{CapabilityTable, HolderId, ResourceClass};
use clean_slate_native_abi::object::{OBJECT_OP_CREATE_FILE, OBJECT_OP_LOOKUP};
use clean_slate_native_abi::picker::{is_pick_mode, PICK_MODE_OPEN, PICK_MODE_SAVE};
use clean_slate_port::{Caller, PortCore, PortError};

use crate::arch::x86_64::interrupt_context::SyscallContext;
use crate::sync::global_cell::GlobalCell;

/// One open pick session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Session {
    /// Never reused within a boot, so a request of an ended session never matches a new one.
    pub id: u64,
    /// The compositor's serial for this pick (`PORT_OP_PICK_BEGIN`'s `r8`): the picker's
    /// `PickerBegin` quotes it, and only a submit naming it is this session's pick.
    pub serial: u64,
    pub requester: HolderId,
    pub requester_generation: u64,
    pub picker: HolderId,
    pub picker_generation: u64,
    /// #632: the graphics server instance that began the session. The session is that
    /// instance's: once it is gone, the session takes no pick and grants nothing.
    pub server: HolderId,
    pub server_generation: u64,
    pub mode: u64,
    /// The pick request the picker submitted, while it is in the storage service's queue.
    pub submitted: Option<u64>,
    /// Picks submitted in this session so far, at most [`PICK_ATTEMPTS_MAX`].
    pub attempts: u8,
    /// #633: a stale submit of this session has been refused already, so later ones are
    /// refused without an audit record of their own.
    pub stale_reported: bool,
}

/// Picks one session takes (#458): a refused one (a taken name, a vanished file) may be tried
/// again, up to this many in all, so a picker cannot use a session to probe names or create
/// files without end.
pub(crate) const PICK_ATTEMPTS_MAX: u8 = 8;

/// What the picker's submit is allowed to be: the session and its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    pub session: u64,
    pub mode: u64,
}

/// Why a picker's submit was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimRefusal {
    /// No open session, a caller that is not its picker instance, or a pick already submitted.
    NotThePicker,
    /// The picker's instance, but a pick of another session: its serial is not the open
    /// session's (a pick answered for a session that has since ended, or was replaced).
    /// `first` is true for the open session's first such refusal only (#633): that one is
    /// audited, and the rest of the session's are not.
    StaleSession { first: bool },
    /// The picker's instance, but the graphics server instance that began the session has
    /// exited (#632). This refusal ends the session, so a session reports it once.
    ServerGone,
    /// An op the session's mode does not take: `LOOKUP` opens, `CREATE_FILE` saves.
    WrongOp,
}

/// The one open session, if any.
pub(crate) struct Sessions {
    open: Option<Session>,
    next_id: u64,
}

impl Sessions {
    pub(crate) const fn new() -> Self {
        Self {
            open: None,
            next_id: 1,
        }
    }

    /// Opens a session for the pick `serial` of the graphics server instance `server`,
    /// replacing any open one (a restarted server's included); returns its id.
    pub(crate) fn begin(
        &mut self,
        requester: (HolderId, u64),
        picker: (HolderId, u64),
        server: (HolderId, u64),
        mode: u64,
        serial: u64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.open = Some(Session {
            id,
            serial,
            requester: requester.0,
            requester_generation: requester.1,
            picker: picker.0,
            picker_generation: picker.1,
            server: server.0,
            server_generation: server.1,
            mode,
            submitted: None,
            attempts: 0,
            stale_reported: false,
        });
        id
    }

    /// Ends the open session of `requester`; false when it has none.
    pub(crate) fn end(&mut self, requester: HolderId) -> bool {
        if self
            .open
            .is_some_and(|session| session.requester == requester)
        {
            self.open = None;
            return true;
        }
        false
    }

    /// The picker instance `(picker, generation)` submits `op` for pick `serial`: allowed once
    /// per session, from the session's own picker instance, for the session's serial, in the
    /// session's mode. On success the session is marked submitted (with no request yet:
    /// [`Self::attach`] names it). A refused serial uses up no submit or attempt of the open
    /// session: a pick that belongs to an earlier session only marks the open one as having
    /// refused a stale submit (#633). `live` gives a pid's live instance generation: when the
    /// graphics server instance that began the session is no longer live (#632), the session
    /// ends and takes no pick.
    pub(crate) fn claim(
        &mut self,
        picker: HolderId,
        generation: u64,
        op: u64,
        serial: u64,
        live: impl Fn(u64) -> Option<u64>,
    ) -> Result<Claim, ClaimRefusal> {
        let session = self
            .open
            .as_mut()
            .filter(|session| {
                session.picker == picker
                    && session.picker_generation == generation
                    && session.submitted.is_none()
                    && session.attempts < PICK_ATTEMPTS_MAX
            })
            .ok_or(ClaimRefusal::NotThePicker)?;
        if live(session.server.0) != Some(session.server_generation) {
            self.open = None;
            return Err(ClaimRefusal::ServerGone);
        }
        if session.serial != serial {
            let first = !session.stale_reported;
            session.stale_reported = true;
            return Err(ClaimRefusal::StaleSession { first });
        }
        let wanted = match session.mode {
            PICK_MODE_OPEN => OBJECT_OP_LOOKUP,
            PICK_MODE_SAVE => OBJECT_OP_CREATE_FILE,
            _ => return Err(ClaimRefusal::WrongOp),
        };
        if op != wanted {
            return Err(ClaimRefusal::WrongOp);
        }
        session.submitted = Some(0);
        session.attempts += 1;
        Ok(Claim {
            session: session.id,
            mode: session.mode,
        })
    }

    /// Names the request a [`Self::claim`] of `session` became.
    pub(crate) fn attach(&mut self, session: u64, request: u64) {
        if let Some(open) = self.open.as_mut().filter(|open| open.id == session) {
            open.submitted = Some(request);
        }
    }

    /// The claim of `session` did not become a grant (refused at submit, or served with no
    /// file): the picker may submit again in the same session.
    pub(crate) fn release(&mut self, session: u64) {
        if let Some(open) = self.open.as_mut().filter(|open| open.id == session) {
            open.submitted = None;
        }
    }

    /// Ends `session` for the grant of `request`, returning it, when that session is still
    /// open and that request is its pick. Whatever the grant's outcome, the session is over.
    pub(crate) fn take(&mut self, session: u64, request: u64) -> Option<Session> {
        let open = self.open?;
        if open.id != session || open.submitted != Some(request) {
            return None;
        }
        self.open = None;
        Some(open)
    }

    #[cfg(test)]
    pub(crate) fn open(&self) -> Option<Session> {
        self.open
    }
}

static SESSIONS: GlobalCell<Sessions> = GlobalCell::new(Sessions::new());

/// The kernel's sessions. Syscalls run with interrupts masked on one CPU, so no other
/// reference is live while a syscall holds this one.
pub(crate) fn sessions() -> &'static mut Sessions {
    unsafe { &mut *SESSIONS.get() }
}

/// The checked arguments of `PORT_OP_PICK_BEGIN`: `rdx` requester pid, `r10` mode, `r8` the
/// compositor's pick serial, `r9` reserved zero.
pub(crate) fn decode_begin(
    requester: u64,
    mode: u64,
    serial: u64,
    reserved: u64,
) -> Result<(HolderId, u64, u64), PortError> {
    if reserved != 0 || !is_pick_mode(mode) {
        return Err(PortError::Invalid);
    }
    Ok((pid(requester)?, mode, pick_serial(serial)?))
}

/// A pick serial, as the compositor numbers them: nonzero and 32 bits (its counter never
/// yields 0). A submit's `r8` is checked the same way, so a zero there is malformed, not stale.
pub(crate) fn pick_serial(raw: u64) -> Result<u64, PortError> {
    (raw != 0 && u32::try_from(raw).is_ok())
        .then_some(raw)
        .ok_or(PortError::Invalid)
}

/// The checked argument of `PORT_OP_PICK_END`: `rdx` requester pid, `r10`, `r8` and `r9` zero.
pub(crate) fn decode_end(requester: u64, reserved: [u64; 3]) -> Result<HolderId, PortError> {
    if reserved != [0, 0, 0] {
        return Err(PortError::Invalid);
    }
    pid(requester)
}

fn pid(raw: u64) -> Result<HolderId, PortError> {
    (raw != 0 && u32::try_from(raw).is_ok())
        .then_some(HolderId(raw))
        .ok_or(PortError::Invalid)
}

/// Step 1: `caller`, presenting `serve`, is the registered server of a live `Graphics` port.
pub(crate) fn authorize<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
) -> Result<(), PortError> {
    crate::service::paste_ledger::authorize(core, table, caller, serve)
}

/// Step 3: the instance generations the requester and the picker connected to the caller's
/// graphics port with, when both still hold an open connection to it and are two processes.
/// `live` gives a pid's live instance generation: a connection made by an instance that is
/// gone (its close not yet taken) does not count.
pub(crate) fn parties<const P: usize, const C: usize, B: Copy + PartialEq, const N: usize>(
    core: &PortCore<P, C, B>,
    table: &CapabilityTable<N>,
    caller: Caller,
    serve: u64,
    requester: HolderId,
    picker: HolderId,
    live: impl Fn(u64) -> Option<u64>,
) -> Result<[u64; 2], PortError> {
    if requester == picker {
        return Err(PortError::PeerClosed);
    }
    let (resource, [requester_generation, picker_generation]) =
        core.serves_clients(table, caller, serve, [requester, picker])?;
    if resource.class != ResourceClass::Graphics {
        return Err(PortError::Denied);
    }
    let check = |who: HolderId, generation: Option<u64>| {
        generation
            .filter(|generation| live(who.0) == Some(*generation))
            .ok_or(PortError::PeerClosed)
    };
    Ok([
        check(requester, requester_generation)?,
        check(picker, picker_generation)?,
    ])
}

fn live_generation(pid: u64) -> Option<u64> {
    crate::service::instance_generation::live_instance_generation_for_pid(pid)
        .map(|generation| u64::from(generation.0))
}

/// The pid of the live file picker instance: the live instance of the row with the picker's
/// id, when that row's image is the file picker.
fn live_picker() -> Option<HolderId> {
    use clean_slate_service_fixtures::manifest::ServiceImage;
    crate::service::control::with_service_lifecycle_controller(|controller| {
        let pid = controller.live_pid(clean_slate_service_fixtures::FILE_PICKER_SERVICE_ID)?;
        controller
            .live_row_for_pid(pid)
            .is_some_and(|row| row.image == ServiceImage::FilePicker)
            .then_some(HolderId(pid))
    })
}

/// `PORT_OP_PICK_BEGIN`: opens a session; returns the picker's pid.
pub(crate) fn begin(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    begin_with(frame, holder, live_picker)
}

/// [`begin`], with the live picker found by `picker` (the manifest lookup, [`live_picker`],
/// which host tests have no lifecycle controller for). It is asked at the same step.
fn begin_with(
    frame: &SyscallContext,
    holder: HolderId,
    picker: impl FnOnce() -> Option<HolderId>,
) -> Result<u64, PortError> {
    use crate::service::port::serve_check;
    let server_generation = serve_check(holder, frame.rsi, |core, table, caller| {
        authorize(core, table, caller, frame.rsi).map(|()| caller.generation)
    })?;
    let (requester, mode, serial) = decode_begin(frame.rdx, frame.r10, frame.r8, frame.r9)?;
    let picker = picker().ok_or(PortError::PeerClosed)?;
    let [requester_generation, picker_generation] =
        serve_check(holder, frame.rsi, |core, table, caller| {
            parties(
                core,
                table,
                caller,
                frame.rsi,
                requester,
                picker,
                live_generation,
            )
        })?;
    sessions().begin(
        (requester, requester_generation),
        (picker, picker_generation),
        (holder, server_generation),
        mode,
        serial,
    );
    Ok(picker.0)
}

/// `PORT_OP_PICK_END`: ends the requester's session.
pub(crate) fn end(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    use crate::service::port::serve_check;
    serve_check(holder, frame.rsi, |core, table, caller| {
        authorize(core, table, caller, frame.rsi)
    })?;
    let requester = decode_end(frame.rdx, [frame.r10, frame.r8, frame.r9])?;
    if sessions().end(requester) {
        Ok(0)
    } else {
        Err(PortError::PeerClosed)
    }
}

/// The picker submitting: its live instance generation, for [`Sessions::claim`].
pub(crate) fn caller_generation(holder: HolderId) -> Option<u64> {
    live_generation(holder.0)
}

/// Whether the requester of a taken session is still the instance that asked.
pub(crate) fn requester_live(session: &Session) -> bool {
    live_generation(session.requester.0) == Some(session.requester_generation)
}

/// Whether the graphics server instance that began a taken session is still live (#632).
pub(crate) fn server_live(session: &Session) -> bool {
    live_generation(session.server.0) == Some(session.server_generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::{Provenance, ResourceRef, Rights};
    use clean_slate_native_abi::PortParams;

    const COMPOSITOR: Caller = caller(1, 11);
    const APP: Caller = caller(2, 22);
    const PICKER: Caller = caller(3, 33);
    const OTHER_SERVER: Caller = caller(4, 44);
    const STRANGER: Caller = caller(5, 55);
    const GRAPHICS: ResourceRef = ResourceRef::graphics(0x5300, 1);
    const CONSOLE: ResourceRef = ResourceRef::console_port(0x5310, 1);
    /// The compositor's serial for the session the tests open.
    const SERIAL: u64 = 5;
    /// The compositor instance that begins the tests' sessions.
    const SERVER: (HolderId, u64) = (COMPOSITOR.holder, COMPOSITOR.generation);

    /// [`Sessions::claim`] while every party of [`World`] is live.
    trait Pick {
        fn pick(
            &mut self,
            picker: HolderId,
            generation: u64,
            op: u64,
            serial: u64,
        ) -> Result<Claim, ClaimRefusal>;
    }

    impl Pick for Sessions {
        fn pick(
            &mut self,
            picker: HolderId,
            generation: u64,
            op: u64,
            serial: u64,
        ) -> Result<Claim, ClaimRefusal> {
            self.claim(picker, generation, op, serial, World::live)
        }
    }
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
            world.connect(APP, GRAPHICS, Rights::GFX_CONNECT);
            world.connect(PICKER, GRAPHICS, Rights::GFX_CONNECT);
            world.connect(STRANGER, CONSOLE, Rights::CONSOLE_CONNECT);
            world
        }

        fn grant(&mut self, who: Caller, resource: ResourceRef, rights: Rights) -> u64 {
            self.table
                .grant(who.holder, resource, rights, Provenance::root(who.holder))
                .unwrap()
                .encode()
        }

        fn connect(&mut self, who: Caller, port: ResourceRef, rights: Rights) {
            let cap = self.grant(who, port, rights);
            self.core
                .connect(&self.table, who, cap, port.class as u64, port.id)
                .unwrap();
        }

        fn live(pid: u64) -> Option<u64> {
            [APP, PICKER, COMPOSITOR, STRANGER, OTHER_SERVER]
                .iter()
                .find(|c| c.holder.0 == pid)
                .map(|c| c.generation)
        }

        /// The syscall's steps in its order, on raw registers.
        fn begin(
            &self,
            who: Caller,
            serve: u64,
            (requester, mode, r8, r9): (u64, u64, u64, u64),
            picker: Caller,
        ) -> Result<[u64; 2], PortError> {
            authorize(&self.core, &self.table, who, serve)?;
            let (requester, _, _) = decode_begin(requester, mode, r8, r9)?;
            parties(
                &self.core,
                &self.table,
                who,
                serve,
                requester,
                picker.holder,
                Self::live,
            )
        }
    }

    #[test]
    fn the_compositor_opens_a_session_for_a_client_and_the_picker() {
        let world = World::new();
        assert_eq!(
            world.begin(
                COMPOSITOR,
                world.serve,
                (APP.holder.0, PICK_MODE_OPEN, SERIAL, 0),
                PICKER
            ),
            Ok([APP.generation, PICKER.generation])
        );
    }

    #[test]
    fn only_the_compositor_may_open_a_session_whatever_the_arguments() {
        let mut world = World::new();
        let connect = world.grant(APP, GRAPHICS, Rights::GFX_CONNECT);
        let forged = world.grant(PICKER, GRAPHICS, Rights::GFX_SERVE);
        for args in [
            (APP.holder.0, PICK_MODE_OPEN, SERIAL, 0),
            (0, 9, 1, 1),
            (u64::MAX, PICK_MODE_SAVE, SERIAL, 0),
        ] {
            assert_eq!(
                world.begin(APP, connect, args, PICKER),
                Err(PortError::Denied)
            );
            assert_eq!(
                world.begin(PICKER, forged, args, PICKER),
                Err(PortError::Denied)
            );
            assert_eq!(
                world.begin(APP, world.serve, args, PICKER),
                Err(PortError::Denied),
                "the compositor's handle in another process"
            );
            assert_eq!(
                world.begin(OTHER_SERVER, world.console_serve, args, PICKER),
                Err(PortError::Denied),
                "the server of another class of port"
            );
            assert_eq!(
                world.begin(caller(1, 12), world.serve, args, PICKER),
                Err(PortError::Denied),
                "a restarted compositor's old handle"
            );
        }
    }

    #[test]
    fn malformed_begins_and_ends_are_invalid() {
        for (requester, mode, serial, r9) in [
            (2, 0, SERIAL, 0),
            (2, 3, SERIAL, 0),
            (0, PICK_MODE_OPEN, SERIAL, 0),
            (1 << 40, PICK_MODE_OPEN, SERIAL, 0),
            (2, PICK_MODE_OPEN, 0, 0),
            (2, PICK_MODE_OPEN, 1 << 32, 0),
            (2, PICK_MODE_SAVE, SERIAL, 1),
        ] {
            assert_eq!(
                decode_begin(requester, mode, serial, r9),
                Err(PortError::Invalid)
            );
        }
        assert_eq!(
            decode_begin(2, PICK_MODE_SAVE, SERIAL, 0),
            Ok((HolderId(2), PICK_MODE_SAVE, SERIAL))
        );
        assert_eq!(decode_end(2, [0, 0, 0]), Ok(HolderId(2)));
        assert_eq!(decode_end(0, [0, 0, 0]), Err(PortError::Invalid));
        assert_eq!(decode_end(2, [0, 1, 0]), Err(PortError::Invalid));
    }

    #[test]
    fn both_parties_must_be_live_clients_of_the_port_and_two_processes() {
        let world = World::new();
        let open = |requester: Caller, picker: Caller| {
            world.begin(
                COMPOSITOR,
                world.serve,
                (requester.holder.0, PICK_MODE_OPEN, SERIAL, 0),
                picker,
            )
        };
        // The picker cannot be its own requester.
        assert_eq!(open(PICKER, PICKER), Err(PortError::PeerClosed));
        // A process that is not the compositor's client, on either side.
        assert_eq!(open(STRANGER, PICKER), Err(PortError::PeerClosed));
        assert_eq!(open(APP, STRANGER), Err(PortError::PeerClosed));
        assert_eq!(open(caller(9, 1), PICKER), Err(PortError::PeerClosed));
        // A pid whose connection was made by an instance that is no longer live.
        let gone = |pid: u64| World::live(pid).filter(|_| pid != APP.holder.0);
        assert_eq!(
            parties(
                &world.core,
                &world.table,
                COMPOSITOR,
                world.serve,
                APP.holder,
                PICKER.holder,
                gone
            ),
            Err(PortError::PeerClosed)
        );
    }

    #[test]
    fn a_session_takes_one_pick_from_its_picker_in_its_mode() {
        let mut sessions = Sessions::new();
        let app = (APP.holder, APP.generation);
        let picker = (PICKER.holder, PICKER.generation);
        let id = sessions.begin(app, picker, SERVER, PICK_MODE_OPEN, SERIAL);
        // Not the picker, an earlier picker instance, or the requester itself.
        for (who, generation) in [
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation + 1),
            (STRANGER.holder, STRANGER.generation),
        ] {
            assert_eq!(
                sessions.pick(who, generation, OBJECT_OP_LOOKUP, SERIAL),
                Err(ClaimRefusal::NotThePicker)
            );
        }
        // An open session takes a lookup, never a create.
        assert_eq!(
            sessions.pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_CREATE_FILE,
                SERIAL
            ),
            Err(ClaimRefusal::WrongOp)
        );
        let claim = sessions
            .pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL)
            .unwrap();
        assert_eq!(
            claim,
            Claim {
                session: id,
                mode: PICK_MODE_OPEN
            }
        );
        // One pick in flight per session.
        assert_eq!(
            sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
            Err(ClaimRefusal::NotThePicker)
        );
        sessions.attach(id, 40);
        // Only that request ends the session in a grant.
        assert_eq!(sessions.take(id, 41), None);
        assert_eq!(sessions.take(id + 1, 40), None);
        let taken = sessions.take(id, 40).unwrap();
        assert_eq!((taken.requester, taken.picker), (APP.holder, PICKER.holder));
        assert_eq!(sessions.open(), None, "a grant ends the session");
        assert_eq!(sessions.take(id, 40), None, "and there is only one");
    }

    #[test]
    fn a_failed_pick_may_be_tried_again_and_a_cancel_ends_the_session() {
        let mut sessions = Sessions::new();
        let id = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_SAVE,
            SERIAL,
        );
        assert!(sessions
            .pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_CREATE_FILE,
                SERIAL
            )
            .is_ok());
        sessions.attach(id, 7);
        // The name was taken: the storage service refused the create.
        sessions.release(id);
        assert!(sessions
            .pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_CREATE_FILE,
                SERIAL
            )
            .is_ok());
        assert!(!sessions.end(STRANGER.holder));
        assert!(sessions.end(APP.holder));
        assert_eq!(sessions.take(id, 7), None);
        assert_eq!(
            sessions.pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_CREATE_FILE,
                SERIAL
            ),
            Err(ClaimRefusal::NotThePicker),
            "no session, no pick"
        );
    }

    #[test]
    fn a_new_session_replaces_the_old_one_and_its_pick() {
        let mut sessions = Sessions::new();
        let first = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        sessions
            .pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL)
            .unwrap();
        sessions.attach(first, 3);
        let second = sessions.begin(
            (STRANGER.holder, STRANGER.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL + 1,
        );
        assert_ne!(first, second);
        assert_eq!(
            sessions.take(first, 3),
            None,
            "the first session's pick grants nothing"
        );
        assert_eq!(sessions.open().unwrap().requester, STRANGER.holder);
    }

    /// #615: a pick answered for a session that has ended cannot be granted into the next one,
    /// even by the same picker instance, and its refused submits use none of the next
    /// session's tries.
    #[test]
    fn a_pick_for_an_ended_session_grants_nothing_in_the_next_one() {
        let mut sessions = Sessions::new();
        let first = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        assert!(sessions.end(APP.holder));
        let second = sessions.begin(
            (STRANGER.holder, STRANGER.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL + 1,
        );
        assert_ne!(first, second);
        for attempt in 0..(2 * PICK_ATTEMPTS_MAX as usize) {
            assert_eq!(
                sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
                Err(ClaimRefusal::StaleSession {
                    first: attempt == 0
                }),
                "#633: only the session's first stale submit is reported"
            );
        }
        let open = sessions.open().unwrap();
        assert_eq!(
            (open.id, open.serial, open.attempts, open.submitted),
            (second, SERIAL + 1, 0, None),
            "the stale submits changed nothing of the open session"
        );
        // The open session still takes its own pick, once.
        let claim = sessions
            .pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_LOOKUP,
                SERIAL + 1,
            )
            .unwrap();
        assert_eq!(claim.session, second);
        sessions.attach(second, 11);
        assert!(sessions.take(second, 11).is_some());
    }

    /// #458 L-3: a session takes a bounded number of picks, refused ones included.
    #[test]
    fn a_session_takes_a_bounded_number_of_tries() {
        let mut sessions = Sessions::new();
        let id = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_SAVE,
            SERIAL,
        );
        for _ in 0..PICK_ATTEMPTS_MAX {
            assert!(sessions
                .pick(
                    PICKER.holder,
                    PICKER.generation,
                    OBJECT_OP_CREATE_FILE,
                    SERIAL
                )
                .is_ok());
            sessions.release(id);
        }
        assert_eq!(
            sessions.pick(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_CREATE_FILE,
                SERIAL
            ),
            Err(ClaimRefusal::NotThePicker)
        );
    }

    /// #632: a session whose compositor instance has exited (gone, or restarted as another
    /// instance on the same pid) takes no pick, even with its own serial, and the refusal ends
    /// it; the new compositor instance begins its own session, which takes its pick.
    #[test]
    fn a_session_takes_no_pick_once_its_compositor_has_exited() {
        let restarted = caller(COMPOSITOR.holder.0, COMPOSITOR.generation + 1);
        let gone = |pid: u64| World::live(pid).filter(|_| pid != COMPOSITOR.holder.0);
        let replaced = |pid: u64| {
            if pid == COMPOSITOR.holder.0 {
                Some(restarted.generation)
            } else {
                World::live(pid)
            }
        };
        for live in [&gone as &dyn Fn(u64) -> Option<u64>, &replaced] {
            let mut sessions = Sessions::new();
            sessions.begin(
                (APP.holder, APP.generation),
                (PICKER.holder, PICKER.generation),
                SERVER,
                PICK_MODE_OPEN,
                SERIAL,
            );
            assert_eq!(
                sessions.claim(
                    PICKER.holder,
                    PICKER.generation,
                    OBJECT_OP_LOOKUP,
                    SERIAL,
                    live
                ),
                Err(ClaimRefusal::ServerGone)
            );
            assert_eq!(sessions.open(), None, "the refusal ends the session");
            assert_eq!(
                sessions.claim(
                    PICKER.holder,
                    PICKER.generation,
                    OBJECT_OP_LOOKUP,
                    SERIAL,
                    live
                ),
                Err(ClaimRefusal::NotThePicker),
                "and is reported once"
            );
        }
        // The restarted compositor begins a session, and it takes its pick.
        let mut sessions = Sessions::new();
        let id = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            (restarted.holder, restarted.generation),
            PICK_MODE_OPEN,
            SERIAL + 1,
        );
        let claim = sessions
            .claim(
                PICKER.holder,
                PICKER.generation,
                OBJECT_OP_LOOKUP,
                SERIAL + 1,
                replaced,
            )
            .unwrap();
        assert_eq!(claim.session, id);
    }

    /// #632: the server check comes after the picker check, so a caller that is not the
    /// session's picker learns nothing of the server and cannot end the session.
    #[test]
    fn only_the_sessions_picker_finds_its_compositor_gone() {
        let mut sessions = Sessions::new();
        sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        let gone = |pid: u64| World::live(pid).filter(|_| pid != COMPOSITOR.holder.0);
        assert_eq!(
            sessions.claim(APP.holder, APP.generation, OBJECT_OP_LOOKUP, SERIAL, gone),
            Err(ClaimRefusal::NotThePicker)
        );
        assert!(sessions.open().is_some());
    }

    /// #632: `PORT_OP_PICK_BEGIN` itself, on this test thread's process registry, port core
    /// and capability space, records the beginning server's holder and live instance
    /// generation in the session: the caller's, not the requester's or the picker's.
    #[test]
    fn pick_begin_records_the_beginning_compositor_instance() {
        use crate::arch::x86_64::interrupt_context::SyscallContext;
        use crate::service::port::with_ports_for_test;
        const COMP: u64 = 0x6321;
        const REQUESTER: u64 = 0x6322;
        const PICKER_PID: u64 = 0x6323;
        for pid in [PICKER_PID, REQUESTER, COMP] {
            crate::process::register_test_process(pid);
        }
        let generation = |pid: u64| live_generation(pid).expect("registered");
        let server_generation = generation(COMP);
        assert_ne!(server_generation, generation(REQUESTER));
        assert_ne!(server_generation, generation(PICKER_PID));
        let caller = |pid: u64| Caller {
            holder: HolderId(pid),
            generation: generation(pid),
            domain: pid,
        };
        let port = ResourceRef::graphics(0x5300, server_generation);
        let grant = |pid: u64, rights: Rights| {
            crate::capability::grant_root(HolderId(pid), port, rights)
                .expect("grant")
                .encode()
        };
        let serve = grant(COMP, Rights::GFX_SERVE);
        let connects = [REQUESTER, PICKER_PID].map(|pid| (pid, grant(pid, Rights::GFX_CONNECT)));
        with_ports_for_test(|core, table, _| {
            core.register(port, HolderId(COMP), server_generation, PARAMS)
                .expect("registered port");
            for (pid, cap) in connects {
                core.connect(table, caller(pid), cap, port.class as u64, port.id)
                    .expect("connected");
            }
        });
        let frame = SyscallContext {
            rax: 0,
            rdx: REQUESTER,
            rbx: 0,
            rbp: 0,
            rsi: serve,
            rdi: 0,
            r8: SERIAL,
            r9: 0,
            r10: PICK_MODE_OPEN,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            user_rip: 0,
            user_rflags: 0,
            user_rsp: 0,
        };
        assert_eq!(
            begin_with(&frame, HolderId(COMP), || Some(HolderId(PICKER_PID))),
            Ok(PICKER_PID)
        );
        let session = sessions().open().expect("a session");
        assert_eq!(
            (session.server, session.server_generation),
            (HolderId(COMP), server_generation)
        );
        assert_eq!(
            (session.requester, session.requester_generation),
            (HolderId(REQUESTER), generation(REQUESTER))
        );
        assert_eq!(
            (session.picker, session.picker_generation),
            (HolderId(PICKER_PID), generation(PICKER_PID))
        );
        assert_eq!((session.serial, session.mode), (SERIAL, PICK_MODE_OPEN));
    }

    /// #633: each session reports its own first stale submit.
    #[test]
    fn each_session_reports_its_first_stale_submit() {
        let mut sessions = Sessions::new();
        for serial in [SERIAL, SERIAL + 1] {
            sessions.begin(
                (APP.holder, APP.generation),
                (PICKER.holder, PICKER.generation),
                SERVER,
                PICK_MODE_OPEN,
                serial,
            );
            for first in [true, false, false] {
                assert_eq!(
                    sessions.pick(
                        PICKER.holder,
                        PICKER.generation,
                        OBJECT_OP_LOOKUP,
                        serial + 7
                    ),
                    Err(ClaimRefusal::StaleSession { first })
                );
            }
        }
    }
}
