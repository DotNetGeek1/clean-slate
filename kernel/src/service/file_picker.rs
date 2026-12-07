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
//! The session it records replaces an open one the caller began, or one whose beginning
//! instance is no longer live; while another live graphics server instance's session is open,
//! the begin is refused with `EACCES` and audited by the port layer (#638). The answer is the
//! picker's pid, so the compositor knows which of its clients to tell.
//!
//! A session belongs to the compositor instance that began it (#632): only that instance ends
//! it with [`end`] (another live graphics server is refused with `EACCES`, audited by the port
//! layer, #638), and when that instance exits its port teardown ends it
//! ([`on_server_exit`], #638); the picker's next submit is then still refused as `ServerGone`
//! and audited, once, as below ([`Sessions::claim`]). Should a session still be open after its
//! compositor has gone,
//! it takes no pick: the picker's next submit ends it with a `ServerGone` refusal (audited)
//! only while the session has no pick in flight and tries left; otherwise the submit is
//! refused as `NotThePicker` (not audited), and a pick in flight grants nothing when polled,
//! which ends the session. A restarted compositor begins its own sessions.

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

impl ClaimRefusal {
    /// The bit of this kind of refusal in [`DenyFold::kinds`].
    const fn kind_bit(self) -> u8 {
        match self {
            Self::NotThePicker => 1,
            Self::StaleSession { .. } => 2,
            Self::ServerGone => 4,
            Self::WrongOp => 8,
        }
    }
}

/// #638: what the kernel prints for a refused pick submit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DenyLine {
    /// Print the deny line. `folded` names the earlier refusals that were not printed, when
    /// there were any: their holder and how many (printed first, as [`log_folded`] does).
    Print { folded: Option<(HolderId, u32)> },
    /// The same holder instance has had this kind of refusal printed in the same period:
    /// count it.
    Quiet,
}

/// #638: the deny lines of refused pick submits, folded per holder instance and period. A
/// period is the time between two changes of the open session (a begin, an end, a grant's
/// take, the compositor's teardown, a submit that finds the compositor gone), with or without
/// a session open. A refusal prints its line the first time its kind is refused for that
/// holder instance in that period; later ones are counted, and the count is printed when the
/// period ends or a refusal of another holder instance or period is printed. The picker begins
/// no session and ends at most one by itself (its grant, or the submit that finds the
/// compositor gone), so a looping picker prints at most one line per kind per period, and
/// cannot start the count again on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DenyFold {
    /// The holder, its instance generation and the period of the last printed line.
    key: Option<(HolderId, u64, u64)>,
    /// The kinds of refusal printed for `key`.
    kinds: u8,
    /// Refusals for `key` not printed.
    folded: u32,
}

/// The one open session, if any.
pub(crate) struct Sessions {
    open: Option<Session>,
    next_id: u64,
    /// Changes of the open session so far: the deny fold's period ([`DenyFold`]).
    period: u64,
    /// #638: the picker instance of the session the compositor's teardown ended while it had
    /// no pick in flight and tries left. Its next submit while no session is open is refused
    /// as `ServerGone` and audited, as it was before the teardown ended sessions; that submit
    /// or the next begin clears it. It grants nothing.
    gone_picker: Option<(HolderId, u64)>,
    deny: DenyFold,
}

impl Sessions {
    pub(crate) const fn new() -> Self {
        Self {
            open: None,
            next_id: 1,
            period: 0,
            gone_picker: None,
            deny: DenyFold {
                key: None,
                kinds: 0,
                folded: 0,
            },
        }
    }

    /// The open session changed: a new deny-fold period starts, and the count of the last
    /// period's folded refusals is printed (#638).
    fn changed(&mut self) {
        self.period = self.period.wrapping_add(1);
        if let Some((holder, _, _)) = self.deny.key.filter(|_| self.deny.folded != 0) {
            log_folded(holder, self.deny.folded);
        }
        self.deny.folded = 0;
    }

    /// Whether the graphics server instance `server` may begin a session now (#638): no
    /// session is open, the open one is its own, or the instance that began it is no longer
    /// live (`live` gives a pid's live instance generation), so a restarted compositor always
    /// may. Otherwise `Denied`: one live server instance cannot replace another's session.
    pub(crate) fn may_begin(
        &self,
        server: (HolderId, u64),
        live: impl Fn(u64) -> Option<u64>,
    ) -> Result<(), PortError> {
        match self.open {
            Some(open)
                if (open.server, open.server_generation) != server
                    && live(open.server.0) == Some(open.server_generation) =>
            {
                Err(PortError::Denied)
            }
            _ => Ok(()),
        }
    }

    /// Opens a session for the pick `serial` of the graphics server instance `server`,
    /// replacing any open one; returns its id. [`Self::may_begin`] says whether it may.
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
        self.changed();
        self.gone_picker = None;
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

    /// The graphics server instance `server` ends the open session of `requester`. A session
    /// is ended only by the instance that began it (#638): an open session of another instance
    /// is `Denied`, whatever its requester; `PeerClosed` when `requester` has no open session.
    pub(crate) fn end(
        &mut self,
        requester: HolderId,
        server: (HolderId, u64),
    ) -> Result<(), PortError> {
        let open = self.open.ok_or(PortError::PeerClosed)?;
        if (open.server, open.server_generation) != server {
            return Err(PortError::Denied);
        }
        if open.requester != requester {
            return Err(PortError::PeerClosed);
        }
        self.open = None;
        self.changed();
        Ok(())
    }

    /// The graphics server instance `server` is being torn down (#638): ends the session it
    /// began, if one is open, returning its id. Nothing was refused, so nothing is audited
    /// here; when the session could still have taken a pick, its picker instance's next
    /// submit is refused as `ServerGone` and audited ([`Self::claim`]).
    pub(crate) fn server_exited(&mut self, server: (HolderId, u64)) -> Option<u64> {
        let open = self
            .open
            .filter(|open| (open.server, open.server_generation) == server)?;
        self.open = None;
        self.changed();
        if open.submitted.is_none() && open.attempts < PICK_ATTEMPTS_MAX {
            self.gone_picker = Some((open.picker, open.picker_generation));
        }
        Some(open.id)
    }

    /// The current deny-fold period ([`DenyFold`]).
    pub(crate) fn period(&self) -> u64 {
        self.period
    }

    /// #638: whether to print the deny line of the submit of `holder`'s instance `generation`
    /// (0 when it has no live instance) refused as `refusal`, with `period` the period when it
    /// was submitted ([`Self::period`]). See [`DenyFold`].
    pub(crate) fn deny_line(
        &mut self,
        holder: HolderId,
        generation: u64,
        period: u64,
        refusal: ClaimRefusal,
    ) -> DenyLine {
        let bit = refusal.kind_bit();
        let fold = &mut self.deny;
        if fold.key == Some((holder, generation, period)) {
            if fold.kinds & bit != 0 {
                fold.folded = fold.folded.saturating_add(1);
                return DenyLine::Quiet;
            }
            fold.kinds |= bit;
            return DenyLine::Print { folded: None };
        }
        let folded = fold
            .key
            .filter(|_| fold.folded != 0)
            .map(|(earlier, _, _)| (earlier, fold.folded));
        *fold = DenyFold {
            key: Some((holder, generation, period)),
            kinds: bit,
            folded: 0,
        };
        DenyLine::Print { folded }
    }

    /// The picker instance `(picker, generation)` submits `op` for pick `serial`: allowed once
    /// per session, from the session's own picker instance, for the session's serial, in the
    /// session's mode. On success the session is marked submitted (with no request yet:
    /// [`Self::attach`] names it). A refused serial uses up no submit or attempt of the open
    /// session: a pick that belongs to an earlier session only marks the open one as having
    /// refused a stale submit (#633). `live` gives a pid's live instance generation: when the
    /// graphics server instance that began the session is no longer live (#632), the session
    /// ends and takes no pick. With no session open, the picker instance of a session its
    /// compositor's teardown ended is refused once more as `ServerGone` (#638).
    pub(crate) fn claim(
        &mut self,
        picker: HolderId,
        generation: u64,
        op: u64,
        serial: u64,
        live: impl Fn(u64) -> Option<u64>,
    ) -> Result<Claim, ClaimRefusal> {
        if self.open.is_none() && self.gone_picker == Some((picker, generation)) {
            self.gone_picker = None;
            return Err(ClaimRefusal::ServerGone);
        }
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
            self.changed();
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
        self.changed();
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
            let generations = parties(
                core,
                table,
                caller,
                frame.rsi,
                requester,
                picker,
                live_generation,
            )?;
            // #638: last, so a refusal here is the port layer's audited `Denied`.
            sessions()
                .may_begin((caller.holder, caller.generation), live_generation)
                .map(|()| generations)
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

/// `PORT_OP_PICK_END`: the compositor instance that began the requester's session ends it.
/// A session another live graphics server instance began is refused with `EACCES`, recorded
/// by the port layer as any `Denied` decision is (#638).
pub(crate) fn end(frame: &SyscallContext, holder: HolderId) -> Result<u64, PortError> {
    use crate::service::port::serve_check;
    serve_check(holder, frame.rsi, |core, table, caller| {
        authorize(core, table, caller, frame.rsi)
    })?;
    let requester = decode_end(frame.rdx, [frame.r10, frame.r8, frame.r9])?;
    serve_check(holder, frame.rsi, |_, _, caller| {
        sessions().end(requester, (caller.holder, caller.generation))
    })?;
    Ok(0)
}

/// #638: the port teardown slot of `holder`'s instance `generation` (called from
/// `port::on_holder_exit`, after the ports are released). The session that instance began
/// ends with it. Nothing is refused, so nothing goes in the audit ring; one console line says
/// the session ended. It takes no lock and no lifecycle controller or process registry
/// accessor, only the sessions (which no syscall holds across a teardown), so it is safe inside
/// the counted controller and registry methods that tear a process down (#521, #576).
pub(crate) fn on_server_exit(holder: HolderId, generation: u64) {
    if sessions().server_exited((holder, generation)).is_some() {
        crate::capability::object::flush_submit_lines();
        crate::diagnostics::log::kernel_log_fmt(format_args!(
            "[CAP ] pick session ended server={}\n",
            holder.0
        ));
    }
}

/// #638: the line for `count` refused pick submits of `holder` that were not printed.
pub(crate) fn log_folded(holder: HolderId, count: u32) {
    crate::capability::object::flush_submit_lines();
    crate::diagnostics::log::kernel_log_fmt(format_args!(
        "[CAP ] pick deny x{count} holder={}\n",
        holder.0
    ));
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
        assert_eq!(
            sessions.end(STRANGER.holder, SERVER),
            Err(PortError::PeerClosed)
        );
        assert_eq!(sessions.end(APP.holder, SERVER), Ok(()));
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
        assert_eq!(sessions.end(APP.holder, SERVER), Ok(()));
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

    /// #638: only the compositor instance that began a session ends it: another server, or
    /// the same pid's next instance, is `Denied` and the session stays open. Without the
    /// server check in [`Sessions::end`] the first assertion fails (`Ok(())`).
    #[test]
    fn only_the_beginning_compositor_instance_ends_its_session() {
        let mut sessions = Sessions::new();
        sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        let restarted = (COMPOSITOR.holder, COMPOSITOR.generation + 1);
        for server in [(OTHER_SERVER.holder, OTHER_SERVER.generation), restarted] {
            assert_eq!(sessions.end(APP.holder, server), Err(PortError::Denied));
            assert_eq!(
                sessions.end(STRANGER.holder, server),
                Err(PortError::Denied)
            );
        }
        assert!(sessions.open().is_some());
        assert_eq!(
            sessions.end(STRANGER.holder, SERVER),
            Err(PortError::PeerClosed)
        );
        assert_eq!(sessions.end(APP.holder, SERVER), Ok(()));
        assert_eq!(sessions.open(), None);
        assert_eq!(sessions.end(APP.holder, SERVER), Err(PortError::PeerClosed));
    }

    /// #638: a session is replaced by its own compositor instance, or by any once the instance
    /// that began it is gone (a restarted compositor, same pid or not), never while it is live.
    /// Without the check in [`Sessions::may_begin`] the `Denied` assertion fails.
    #[test]
    fn a_live_compositors_session_is_not_replaced_by_another_server() {
        let mut sessions = Sessions::new();
        let other = (OTHER_SERVER.holder, OTHER_SERVER.generation);
        let restarted = (COMPOSITOR.holder, COMPOSITOR.generation + 1);
        assert_eq!(sessions.may_begin(other, World::live), Ok(()), "none open");
        sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        assert_eq!(
            sessions.may_begin(other, World::live),
            Err(PortError::Denied)
        );
        assert_eq!(sessions.may_begin(SERVER, World::live), Ok(()), "its own");
        let gone = |pid: u64| World::live(pid).filter(|_| pid != COMPOSITOR.holder.0);
        let replaced = |pid: u64| {
            if pid == COMPOSITOR.holder.0 {
                Some(restarted.1)
            } else {
                World::live(pid)
            }
        };
        assert_eq!(sessions.may_begin(other, gone), Ok(()));
        assert_eq!(sessions.may_begin(restarted, replaced), Ok(()));
        assert_eq!(sessions.may_begin(other, replaced), Ok(()));
    }

    /// #638: the teardown of the instance that began the session ends it; another process's,
    /// or another instance's on the same pid, does not. Without the generation in the match
    /// [`Sessions::server_exited`] ends it for the compositor pid's next instance, and the
    /// loop's assertion fails.
    #[test]
    fn a_session_ends_with_the_teardown_of_its_compositor_instance() {
        let mut sessions = Sessions::new();
        let id = sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        for exiting in [
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            (COMPOSITOR.holder, COMPOSITOR.generation + 1),
            (OTHER_SERVER.holder, OTHER_SERVER.generation),
        ] {
            assert_eq!(sessions.server_exited(exiting), None);
        }
        assert_eq!(sessions.open().map(|open| open.id), Some(id));
        assert_eq!(sessions.server_exited(SERVER), Some(id));
        assert_eq!(sessions.open(), None);
        assert_eq!(sessions.server_exited(SERVER), None);
    }

    /// #638: a looping picker prints one deny line per kind of refusal in a period, whatever
    /// the number of its submits, and the count of the rest when another holder's refusal is
    /// printed. Without the `Quiet` branch the second assertion fails.
    #[test]
    fn a_looping_pickers_deny_lines_are_folded_per_period() {
        let mut sessions = Sessions::new();
        let stale = ClaimRefusal::StaleSession { first: false };
        let (picker, generation) = (PICKER.holder, PICKER.generation);
        let period = sessions.period();
        let mut line = |holder: HolderId, refusal: ClaimRefusal| {
            sessions.deny_line(holder, generation, period, refusal)
        };
        assert_eq!(
            line(picker, stale),
            DenyLine::Print { folded: None },
            "an honest single refusal is printed"
        );
        for _ in 0..1000 {
            assert_eq!(line(picker, stale), DenyLine::Quiet);
        }
        // Each other kind is printed once in the period, so alternating kinds starts nothing.
        for refusal in [
            ClaimRefusal::WrongOp,
            ClaimRefusal::NotThePicker,
            ClaimRefusal::ServerGone,
        ] {
            assert_eq!(line(picker, refusal), DenyLine::Print { folded: None });
        }
        for refusal in [stale, ClaimRefusal::WrongOp, ClaimRefusal::NotThePicker] {
            assert_eq!(line(picker, refusal), DenyLine::Quiet);
        }
        assert_eq!(
            line(STRANGER.holder, ClaimRefusal::NotThePicker),
            DenyLine::Print {
                folded: Some((picker, 1003))
            },
            "another holder's refusal is printed, after the count"
        );
    }

    /// #638 (review L1/L4): two periods with no session open, with a session begun and
    /// granted between them and no refusal in it, are not folded together, and neither are two
    /// instances of the picker on one pid. Keyed on the open session's id (0 both times), the
    /// second assertion fails.
    #[test]
    fn each_period_and_each_picker_instance_prints_its_own_line() {
        let mut sessions = Sessions::new();
        let (picker, generation) = (PICKER.holder, PICKER.generation);
        let refusal = ClaimRefusal::NotThePicker;
        let before = sessions.period();
        assert_eq!(
            sessions.deny_line(picker, generation, before, refusal),
            DenyLine::Print { folded: None }
        );
        let id = sessions.begin(
            (APP.holder, APP.generation),
            (picker, generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        sessions
            .pick(picker, generation, OBJECT_OP_LOOKUP, SERIAL)
            .unwrap();
        sessions.attach(id, 9);
        assert!(sessions.take(id, 9).is_some());
        let after = sessions.period();
        assert_eq!(
            sessions.deny_line(picker, generation, after, refusal),
            DenyLine::Print { folded: None },
            "the next period with no session prints again"
        );
        assert_eq!(
            sessions.deny_line(picker, generation + 1, after, refusal),
            DenyLine::Print { folded: None },
            "a restarted picker on the same pid prints its own"
        );
        assert_eq!(
            sessions.deny_line(picker, generation + 1, after, refusal),
            DenyLine::Quiet
        );
    }

    /// #638 (review L3): the count of a period's folded refusals is printed when the open
    /// session changes, so the last count is not lost. Without the print in
    /// `Sessions::changed` the log is empty.
    #[test]
    fn a_folded_count_is_printed_when_the_session_changes() {
        let mut sessions = Sessions::new();
        let period = sessions.period();
        let stale = ClaimRefusal::StaleSession { first: false };
        for _ in 0..4 {
            sessions.deny_line(PICKER.holder, PICKER.generation, period, stale);
        }
        crate::diagnostics::log::capture_test_log();
        sessions.begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            SERVER,
            PICK_MODE_OPEN,
            SERIAL,
        );
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            format!("[CAP ] pick deny x3 holder={}\n", PICKER.holder.0)
        );
        assert_eq!(sessions.end(APP.holder, SERVER), Ok(()));
        assert_eq!(crate::diagnostics::log::take_test_log(), "", "printed once");
    }

    /// #638 (review M1): the session's picker instance, and only it, is refused once as
    /// `ServerGone` after the compositor's teardown ended its session; anyone else is
    /// `NotThePicker` and leaves the marker. A session with a pick in flight leaves none,
    /// and a begin clears it. Nothing is granted.
    #[test]
    fn a_session_ended_by_teardown_is_reported_to_its_picker_once() {
        let mut sessions = Sessions::new();
        let begin = |sessions: &mut Sessions| {
            sessions.begin(
                (APP.holder, APP.generation),
                (PICKER.holder, PICKER.generation),
                SERVER,
                PICK_MODE_OPEN,
                SERIAL,
            )
        };
        begin(&mut sessions);
        assert!(sessions.server_exited(SERVER).is_some());
        for (who, generation) in [
            (STRANGER.holder, STRANGER.generation),
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation + 1),
        ] {
            assert_eq!(
                sessions.pick(who, generation, OBJECT_OP_LOOKUP, SERIAL),
                Err(ClaimRefusal::NotThePicker)
            );
        }
        assert_eq!(
            sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
            Err(ClaimRefusal::ServerGone)
        );
        assert_eq!(
            sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
            Err(ClaimRefusal::NotThePicker),
            "once"
        );
        // A pick in flight: its poll reports it instead.
        let id = begin(&mut sessions);
        sessions
            .pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL)
            .unwrap();
        sessions.attach(id, 3);
        assert!(sessions.server_exited(SERVER).is_some());
        assert_eq!(
            sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
            Err(ClaimRefusal::NotThePicker)
        );
        // A begin clears the marker.
        begin(&mut sessions);
        assert!(sessions.server_exited(SERVER).is_some());
        begin(&mut sessions);
        assert_eq!(sessions.end(APP.holder, SERVER), Ok(()));
        assert_eq!(
            sessions.pick(PICKER.holder, PICKER.generation, OBJECT_OP_LOOKUP, SERIAL),
            Err(ClaimRefusal::NotThePicker),
            "the begin cleared it"
        );
    }

    /// #638: the new console lines fit the 64-byte console line at their widest.
    #[test]
    fn the_pick_console_lines_fit_a_console_line() {
        crate::diagnostics::log::capture_test_log();
        log_folded(HolderId(u64::MAX), u32::MAX);
        let folded = crate::diagnostics::log::take_test_log();
        assert_eq!(
            folded,
            format!("[CAP ] pick deny x{} holder={}\n", u32::MAX, u64::MAX)
        );
        assert!(folded.len() <= 64, "{} bytes: {folded}", folded.len());
        let widest = (HolderId(u64::MAX), u64::MAX);
        sessions().begin(
            (APP.holder, APP.generation),
            (PICKER.holder, PICKER.generation),
            widest,
            PICK_MODE_OPEN,
            SERIAL,
        );
        on_server_exit(widest.0, widest.1);
        let ended = crate::diagnostics::log::take_test_log();
        assert_eq!(
            ended,
            format!("[CAP ] pick session ended server={}\n", u64::MAX)
        );
        assert!(ended.len() <= 64, "{} bytes: {ended}", ended.len());
    }

    fn pick_frame(serve: u64, requester: u64, mode: u64, serial: u64) -> SyscallContext {
        SyscallContext {
            rax: 0,
            rdx: requester,
            rbx: 0,
            rbp: 0,
            rsi: serve,
            rdi: 0,
            r8: serial,
            r9: 0,
            r10: mode,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            user_rip: 0,
            user_rflags: 0,
            user_rsp: 0,
        }
    }

    fn audit_records_from(first: u64) -> std::vec::Vec<clean_slate_capability::AuditEvent> {
        crate::capability::audit::with_audit_log(|log| {
            (first..log.next_sequence())
                .filter_map(|sequence| log.get(sequence))
                .collect()
        })
    }

    fn next_audit_sequence() -> u64 {
        crate::capability::audit::with_audit_log(|log| log.next_sequence())
    }

    /// #638: `PORT_OP_PICK_END` and `PORT_OP_PICK_BEGIN` themselves, on this test thread's
    /// process registry, port core, capability space and audit ring: a second live graphics
    /// server can neither end nor replace the first one's session; each refusal is `EACCES`
    /// (`Denied`) with the port layer's `Authorize` refusal record, and the session stays the
    /// first's. The first ends it; and once its instance is gone the other server may begin.
    /// Without the server check in [`Sessions::end`] the first assertion fails (`Ok(0)`), and
    /// without [`Sessions::may_begin`] in [`begin_with`] the second (`Ok(picker)`).
    #[test]
    fn another_live_compositor_can_neither_end_nor_replace_a_session() {
        use crate::service::port::with_ports_for_test;
        use clean_slate_capability::{AuditKind, AuditOutcome, CapabilityError};
        const COMP: u64 = 0x6381;
        const OTHER: u64 = 0x6382;
        const REQUESTER: u64 = 0x6383;
        const PICKER_PID: u64 = 0x6384;
        for pid in [PICKER_PID, REQUESTER, COMP, OTHER] {
            crate::process::register_test_process(pid);
        }
        let generation = |pid: u64| live_generation(pid).expect("registered");
        let caller = |pid: u64| Caller {
            holder: HolderId(pid),
            generation: generation(pid),
            domain: pid,
        };
        let grant = |pid: u64, port: ResourceRef, rights: Rights| {
            crate::capability::grant_root(HolderId(pid), port, rights)
                .expect("grant")
                .encode()
        };
        let ports = [
            (COMP, ResourceRef::graphics(0x5381, generation(COMP))),
            (OTHER, ResourceRef::graphics(0x5382, generation(OTHER))),
        ];
        let serve = ports.map(|(pid, port)| grant(pid, port, Rights::GFX_SERVE));
        let connects = ports.map(|(_, port)| {
            [REQUESTER, PICKER_PID].map(|pid| (pid, grant(pid, port, Rights::GFX_CONNECT)))
        });
        with_ports_for_test(|core, table, _| {
            for ((server, port), clients) in ports.into_iter().zip(connects) {
                core.register(port, HolderId(server), generation(server), PARAMS)
                    .expect("registered port");
                for (pid, cap) in clients {
                    core.connect(table, caller(pid), cap, port.class as u64, port.id)
                        .expect("connected");
                }
            }
        });
        let begin_by = |server: u64, serve: u64| {
            begin_with(
                &pick_frame(serve, REQUESTER, PICK_MODE_OPEN, SERIAL),
                HolderId(server),
                || Some(HolderId(PICKER_PID)),
            )
        };
        let end_by =
            |server: u64, serve: u64| end(&pick_frame(serve, REQUESTER, 0, 0), HolderId(server));
        assert_eq!(begin_by(COMP, serve[0]), Ok(PICKER_PID));
        let session = sessions().open().expect("a session");
        let first = next_audit_sequence();
        assert_eq!(end_by(OTHER, serve[1]), Err(PortError::Denied));
        assert_eq!(begin_by(OTHER, serve[1]), Err(PortError::Denied));
        assert_eq!(
            sessions().open(),
            Some(session),
            "still the first's session"
        );
        // The ring counts the second identical refusal into the first's record, as it does
        // every repeated refusal of a holder's.
        let records = audit_records_from(first);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].count, 2, "both refusals are counted");
        for record in records {
            assert_eq!(record.kind, AuditKind::Authorize);
            assert_eq!(record.resource_id, ports[1].1.id, "the other server's port");
            assert_eq!(record.actor, HolderId(OTHER));
            assert_eq!(
                record.outcome,
                AuditOutcome::from_result(Err(CapabilityError::MissingRight))
            );
        }
        // Review 4a: the session check is last, so a live server whose port the parties are
        // not connected to learns `PeerClosed` as with no session open, not `Denied`. With
        // `may_begin` before `parties` this is `Denied`.
        const THIRD: u64 = 0x6385;
        crate::process::register_test_process(THIRD);
        let third_port = ResourceRef::graphics(0x5385, generation(THIRD));
        let third_serve = grant(THIRD, third_port, Rights::GFX_SERVE);
        with_ports_for_test(|core, _, _| {
            core.register(third_port, HolderId(THIRD), generation(THIRD), PARAMS)
                .expect("registered port");
        });
        assert_eq!(begin_by(THIRD, third_serve), Err(PortError::PeerClosed));
        assert_eq!(sessions().open(), Some(session));
        // The compositor that began it ends it.
        assert_eq!(end_by(COMP, serve[0]), Ok(0));
        assert_eq!(sessions().open(), None);
        // A session of a compositor instance that has exited is replaced.
        assert_eq!(begin_by(COMP, serve[0]), Ok(PICKER_PID));
        let process = unsafe { crate::process::process_registry_mut() }
            .get_mut(COMP)
            .expect("compositor");
        process.instance_generation =
            clean_slate_service_lifecycle::InstanceGeneration(process.instance_generation.0 + 1);
        assert_eq!(begin_by(OTHER, serve[1]), Ok(PICKER_PID));
        assert_eq!(
            sessions().open().map(|open| open.server),
            Some(HolderId(OTHER))
        );
    }

    /// #638: the W5 `Port` teardown slot (`port::on_holder_exit`) of the compositor instance
    /// that began the session ends it, with one console line and no audit record; the
    /// teardown of the requester or the picker, or of another instance on the compositor's
    /// pid, leaves it open. Without the call in `port::on_holder_exit` the session is still
    /// open after the compositor's teardown, and the "ended it" assertion fails.
    #[test]
    fn the_compositors_port_teardown_ends_its_session() {
        use clean_slate_service_lifecycle::InstanceGeneration;
        const COMP: u64 = 0x6391;
        const REQUESTER: u64 = 0x6392;
        const PICKER_PID: u64 = 0x6393;
        for pid in [PICKER_PID, REQUESTER, COMP] {
            crate::process::register_test_process(pid);
        }
        let instance = |pid: u64| (HolderId(pid), live_generation(pid).expect("registered"));
        let exit = |(holder, generation): (HolderId, u64)| {
            crate::service::port::on_holder_exit(
                holder,
                InstanceGeneration(u32::try_from(generation).expect("32-bit generation")),
            )
        };
        let id = sessions().begin(
            instance(REQUESTER),
            instance(PICKER_PID),
            instance(COMP),
            PICK_MODE_OPEN,
            SERIAL,
        );
        crate::diagnostics::log::capture_test_log();
        let first = next_audit_sequence();
        let (comp, comp_generation) = instance(COMP);
        for exiting in [
            instance(REQUESTER),
            instance(PICKER_PID),
            (comp, comp_generation + 1),
        ] {
            exit(exiting);
        }
        assert_eq!(sessions().open().map(|open| open.id), Some(id));
        assert_eq!(crate::diagnostics::log::take_test_log(), "");
        exit(instance(COMP));
        assert_eq!(
            sessions().open(),
            None,
            "the compositor's teardown ended it"
        );
        assert_eq!(
            crate::diagnostics::log::take_test_log(),
            format!("[CAP ] pick session ended server={COMP}\n")
        );
        assert_eq!(next_audit_sequence(), first, "nothing was refused");
    }
}
