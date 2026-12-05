//! #237 init's side of the launcher port: answers `LIST` and `START` from [`SystemInit`] and
//! tells every connected client when a listed row's state or instance changes. #373: a
//! `SYSTEM_STOP` from a connection whose capability holds `LAUNCH_POWER` (the kernel's trusted
//! envelope says which rights it holds) starts init's system stop. #600: a connection whose
//! capability lacks `LAUNCH_START` (the file picker's) may only `START_WITH`: its `LIST` is
//! answered with an empty list and its `START` with `refused`, whatever it names, and it gets
//! no `CHANGED`; the kernel recorded each such refusal when init received it.
//!
//! Host-testable: the port is behind [`LauncherPort`]; `bin/init.rs` implements it with
//! syscall 17 `POST` and `DISCONNECT` on init's `LAUNCH_SERVE` handle.

use clean_slate_capability::Rights;
use clean_slate_native_abi::launcher::{
    AppEntry, LaunchRefusal, LauncherEvent, LauncherRequest, StartResult, StopResult,
    LAUNCHER_FROM_UNLISTED_STARTER,
};
use clean_slate_native_abi::port::PORT_FRAME_BYTES;
use clean_slate_native_abi::RecvKind;
use clean_slate_service_lifecycle::MonotonicTicks;

use crate::control::LifecycleControl;
use crate::runtime::DiagnosticSink;
use crate::system_init::SystemInit;

type Frame = [u8; PORT_FRAME_BYTES];

/// Clients the launcher tracks at once: the kernel's `max_connections` for the port.
pub const LAUNCHER_CLIENTS: usize = 4;

/// Listed rows whose last reported entry the launcher remembers.
const LISTED_ROWS: usize = 12;

/// A refused post: the client's event queue is full, or it is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostRefused;

/// The serving side of the launcher port.
pub trait LauncherPort {
    fn post(&mut self, connection: u64, frame: &Frame) -> Result<(), PostRefused>;
    fn disconnect(&mut self, connection: u64);
    /// #582: init refused the request it received last, for `reason`; the kernel writes the
    /// audit record, charged to the requester. Nothing the client sees changes. `Err` carries
    /// the kernel's status when it wrote no record.
    fn report_launch_refusal(&mut self, reason: LaunchRefusal) -> Result<(), u64>;
}

/// A tracked client: its connection, and (#600) whether its capability holds `LAUNCH_START`,
/// so it may list the rows and is told when one changes. A connection's rights are those of
/// the capability it connected with, so they do not change while it is tracked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Client {
    connection: u64,
    lists: bool,
}

pub struct Launcher {
    clients: [Option<Client>; LAUNCHER_CLIENTS],
    reported: [Option<AppEntry>; LISTED_ROWS],
}

impl Default for Launcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Launcher {
    pub const fn new() -> Self {
        Self {
            clients: [None; LAUNCHER_CLIENTS],
            reported: [None; LISTED_ROWS],
        }
    }

    /// Clients currently tracked.
    pub fn client_count(&self) -> usize {
        self.clients.iter().flatten().count()
    }

    /// One received record. A request from a connection not seen before adds it; a malformed
    /// request, or one the launcher cannot answer in full, ends that connection. `rights` are
    /// the bits of the client's capability, and `pid` the client's pid, both from the record's
    /// trusted envelope; `stamp` is the record's `reason`, which on a launcher request is what
    /// the kernel found when init received it (#596, `LAUNCHER_FROM_UNLISTED_STARTER`).
    #[allow(clippy::too_many_arguments)]
    pub fn on_record<C, D, P, const N: usize>(
        &mut self,
        init: &mut SystemInit<C, D, N>,
        port: &mut P,
        now: MonotonicTicks,
        kind: RecvKind,
        connection: u64,
        rights: u32,
        pid: u64,
        stamp: u32,
        frame: &Frame,
    ) where
        C: LifecycleControl,
        D: DiagnosticSink,
        P: LauncherPort,
    {
        match kind {
            RecvKind::Request => {}
            RecvKind::ClientClosed | RecvKind::ClientExited | RecvKind::ClientRevoked => {
                self.forget(connection);
                return;
            }
        }
        let lists = rights & Rights::LAUNCH_START.bits() != 0;
        if !self.track(connection, lists) {
            port.disconnect(connection);
            return;
        }
        let from_starter = stamp & LAUNCHER_FROM_UNLISTED_STARTER != 0;
        let answered = match LauncherRequest::decode(frame) {
            // #600: refused by the predicate the kernel recorded the refusal by, on the rights
            // it stamped, before anything about the name is looked at: the same answer and line
            // whatever the request names.
            Ok(request) if request.refused_without_start_right(rights) => {
                init.refuse_without_start_right(pid);
                let answer = match request {
                    LauncherRequest::List => LauncherEvent::ListEnd { count: 0 },
                    _ => LauncherEvent::StartResult {
                        result: StartResult::Refused,
                        service: 0,
                    },
                };
                port.post(connection, &answer.encode())
            }
            Ok(LauncherRequest::List) => {
                let mut count = 0u8;
                let mut posted = Ok(());
                for entry in init.launch_entries() {
                    count = count.saturating_add(1);
                    posted =
                        posted.and(port.post(connection, &LauncherEvent::Entry(entry).encode()));
                }
                posted.and(port.post(connection, &LauncherEvent::ListEnd { count }.encode()))
            }
            // #628: refused by the predicate the kernel recorded the refusal by, on the rights it
            // stamped; the connection stays open.
            Ok(request) if request.refused_without_power_right(rights) => {
                init.refuse_system_stop();
                port.post(
                    connection,
                    &LauncherEvent::StopResult(StopResult::Refused).encode(),
                )
            }
            Ok(LauncherRequest::SystemStop(action)) => {
                let result = init.request_system_stop(now, action);
                port.post(connection, &LauncherEvent::StopResult(result).encode())
            }
            Ok(LauncherRequest::Start(name)) => {
                let (result, service) = init.launch(now, name.as_bytes(), pid, from_starter);
                let posted = port.post(
                    connection,
                    &LauncherEvent::StartResult { result, service }.encode(),
                );
                // #582: a refusal during a system stop, reported after the answer. The
                // kernel's request in service is unchanged by the post; only init's next
                // receive replaces it. A not-listed refusal is never reported (#596).
                if let Some(reason) = init.take_launch_refusal() {
                    if let Err(status) = port.report_launch_refusal(reason) {
                        init.launch_refusal_report_failed(reason, status);
                    }
                }
                posted
            }
            // #459: the kernel attaches the file only if this very client (its pid from the
            // envelope) staged it for this very row. Init's refusals are as for `START`.
            Ok(LauncherRequest::StartWith(name)) => {
                let (result, service) =
                    init.launch_with_hand_over(now, name.as_bytes(), pid, from_starter);
                let posted = port.post(
                    connection,
                    &LauncherEvent::StartResult { result, service }.encode(),
                );
                if let Some(reason) = init.take_launch_refusal() {
                    if let Err(status) = port.report_launch_refusal(reason) {
                        init.launch_refusal_report_failed(reason, status);
                    }
                }
                posted
            }
            Err(_) => Err(PostRefused),
        };
        if answered.is_err() {
            self.forget(connection);
            port.disconnect(connection);
        }
    }

    /// After every wake: one `CHANGED` to each client for each listed row whose entry differs
    /// from the one last published. The first call only records the entries, since no client
    /// can have listed before it.
    pub fn publish_changes<C, D, P, const N: usize>(
        &mut self,
        init: &SystemInit<C, D, N>,
        port: &mut P,
    ) where
        C: LifecycleControl,
        D: DiagnosticSink,
        P: LauncherPort,
    {
        for (index, entry) in init.launch_entries().take(LISTED_ROWS).enumerate() {
            let previous = self.reported[index].replace(entry);
            if previous.is_none_or(|previous| previous == entry) {
                continue;
            }
            let frame = LauncherEvent::Changed(entry).encode();
            for slot in 0..LAUNCHER_CLIENTS {
                // #600: a client that may not list is not told of changes either.
                let Some(Client {
                    connection,
                    lists: true,
                }) = self.clients[slot]
                else {
                    continue;
                };
                if port.post(connection, &frame).is_err() {
                    // A client that does not drain its events cannot be kept current.
                    self.clients[slot] = None;
                    port.disconnect(connection);
                }
            }
        }
    }

    fn track(&mut self, connection: u64, lists: bool) -> bool {
        if self
            .clients
            .iter()
            .flatten()
            .any(|client| client.connection == connection)
        {
            return true;
        }
        match self.clients.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(Client { connection, lists });
                true
            }
            None => false,
        }
    }

    fn forget(&mut self, connection: u64) {
        for slot in &mut self.clients {
            if slot.is_some_and(|client| client.connection == connection) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_init::tests::{Harness, SharedLog};
    use clean_slate_native_abi::launcher::StopAction;
    use clean_slate_native_abi::launcher::{AppName, AppState, LauncherFrameError};
    use clean_slate_service_fixtures::manifest::{
        Grant, Liveness, RestartSpec, ServiceImage, ServiceSpec, Start, CONSOLE_SERVICE_SPEC,
        PLAYGROUND_SERVICE_SPEC, SYSTEM_MANIFEST,
    };
    use clean_slate_service_fixtures::{
        CONSOLE_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID, DOCUMENTS_SERVICE_ID, HOSTILE_SERVICE_ID,
        PLAYGROUND_SERVICE_ID, SYSTEM_SHELL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
    };
    use clean_slate_service_lifecycle::LifecycleEventKind;
    use std::vec::Vec;

    #[derive(Default)]
    struct Port {
        posted: Vec<(u64, LauncherEvent)>,
        disconnected: Vec<u64>,
        full: Vec<u64>,
        /// #582: the refusals init reported to the kernel.
        refusals: Vec<LaunchRefusal>,
        /// The status the kernel answers a refusal report with, when it refuses it.
        report_status: Option<u64>,
        /// When set, every post and report is also a line in init's log, in order.
        trace: Option<SharedLog>,
    }

    impl LauncherPort for Port {
        fn report_launch_refusal(&mut self, reason: LaunchRefusal) -> Result<(), u64> {
            if let Some(trace) = &self.trace {
                trace.push(format!("port: report {reason:?}"));
            }
            self.refusals.push(reason);
            self.report_status.map_or(Ok(()), Err)
        }

        fn post(&mut self, connection: u64, frame: &Frame) -> Result<(), PostRefused> {
            if let Some(trace) = &self.trace {
                trace.push(format!(
                    "port: post {connection} {:?}",
                    LauncherEvent::decode(frame)
                ));
            }
            if self.full.contains(&connection) {
                return Err(PostRefused);
            }
            self.posted
                .push((connection, LauncherEvent::decode(frame).unwrap()));
            Ok(())
        }

        fn disconnect(&mut self, connection: u64) {
            self.disconnected.push(connection);
        }
    }

    /// The console row and a playground that starts only on request.
    static ON_REQUEST: &[ServiceSpec] = &[
        CONSOLE_SERVICE_SPEC,
        ServiceSpec {
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::OnRequest,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        },
    ];

    struct Rig {
        harness: Harness,
        launcher: Launcher,
        port: Port,
    }

    impl Rig {
        fn new(manifest: &'static [ServiceSpec]) -> Self {
            let mut rig = Self {
                harness: Harness::boot_manifest_unready(manifest),
                launcher: Launcher::new(),
                port: Port::default(),
            };
            rig.publish();
            rig
        }

        fn request(&mut self, connection: u64, request: LauncherRequest) {
            self.request_from(connection, 0, request);
        }

        /// A request whose envelope names the client `pid`, stamped as the kernel stamps it
        /// (#596): the starter's mark when `pid` is the live instance of the serial shell's row.
        fn request_from(&mut self, connection: u64, pid: u64, request: LauncherRequest) {
            let starter = self
                .harness
                .kernel
                .0
                .borrow()
                .live_pid(SYSTEM_SHELL_SERVICE_ID);
            let stamp = if pid != 0 && starter == Some(pid) {
                LAUNCHER_FROM_UNLISTED_STARTER
            } else {
                0
            };
            self.request_stamped(connection, pid, stamp, request);
        }

        /// A request from `pid` with the kernel's `stamp` as given, on a full client's
        /// connection (`LAUNCH_CONNECT | LAUNCH_START`).
        fn request_stamped(
            &mut self,
            connection: u64,
            pid: u64,
            stamp: u32,
            request: LauncherRequest,
        ) {
            self.request_with(
                connection,
                Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_START),
                pid,
                stamp,
                request,
            );
        }

        /// A request on a connection whose capability holds `rights`.
        fn request_with(
            &mut self,
            connection: u64,
            rights: Rights,
            pid: u64,
            stamp: u32,
            request: LauncherRequest,
        ) {
            self.launcher.on_record(
                &mut self.harness.init,
                &mut self.port,
                1,
                RecvKind::Request,
                connection,
                rights.bits(),
                pid,
                stamp,
                &request.encode(),
            );
        }

        /// The live pid of `service`'s instance.
        fn pid_of(&self, service: ServiceId) -> u64 {
            self.harness.kernel.0.borrow().instance(service).pid.0
        }

        fn publish(&mut self) {
            self.launcher
                .publish_changes(&self.harness.init, &mut self.port);
        }

        fn report(&mut self, service: ServiceId, kind: LifecycleEventKind) {
            self.harness.report(1, service, kind);
            self.publish();
        }

        fn last(&mut self) -> LauncherEvent {
            self.port.posted.pop().expect("an event").1
        }

        fn changes(&mut self) -> Vec<(u64, AppState, u64)> {
            let changes = self
                .port
                .posted
                .iter()
                .filter_map(|(connection, event)| match event {
                    LauncherEvent::Changed(entry) => Some((*connection, entry.state, entry.pid)),
                    _ => None,
                })
                .collect();
            self.port.posted.clear();
            changes
        }
    }

    use clean_slate_service_lifecycle::ServiceId;

    fn start(name: &str) -> LauncherRequest {
        LauncherRequest::Start(AppName::new(name.as_bytes()).unwrap())
    }

    fn result(result: StartResult) -> LauncherEvent {
        LauncherEvent::StartResult {
            result,
            service: PLAYGROUND_SERVICE_ID.0,
        }
    }

    #[test]
    fn list_answers_every_listed_row_then_the_end() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.request(7, LauncherRequest::List);
        assert_eq!(rig.port.posted.len(), 2);
        let LauncherEvent::Entry(entry) = rig.port.posted[0].1 else {
            panic!("{:?}", rig.port.posted)
        };
        assert_eq!(entry.service, PLAYGROUND_SERVICE_ID.0);
        assert_eq!(entry.state, AppState::Idle);
        assert_eq!(entry.pid, 0);
        assert_eq!(entry.name.as_str(), "playground");
        assert_eq!(rig.port.posted[1], (7, LauncherEvent::ListEnd { count: 1 }));
        assert_eq!(rig.launcher.client_count(), 1);
    }

    #[test]
    fn an_on_request_row_starts_only_when_asked_and_once_its_dependencies_run() {
        let mut rig = Rig::new(ON_REQUEST);
        assert_eq!(
            rig.harness.starts_of(PLAYGROUND_SERVICE_ID),
            0,
            "not at boot"
        );
        rig.request(7, start("playground"));
        assert_eq!(
            rig.last(),
            result(StartResult::Busy),
            "the console is not running yet"
        );
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        rig.request(7, start("playground"));
        assert_eq!(rig.last(), result(StartResult::Started));
        assert_eq!(rig.harness.starts_of(PLAYGROUND_SERVICE_ID), 1);
        rig.request(7, start("playground"));
        assert_eq!(rig.last(), result(StartResult::AlreadyRunning));
        rig.request(7, start("nothing"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::UnknownName,
                service: 0
            }
        );
        assert_eq!(rig.harness.starts_of(PLAYGROUND_SERVICE_ID), 1);
        assert_eq!(
            rig.harness
                .lines_with("[INIT] launch name=playground service=21250 result=started")
                .len(),
            1
        );
    }

    #[test]
    fn changes_reach_every_client_and_an_exit_makes_the_row_idle_again() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        rig.request(7, LauncherRequest::List);
        rig.request(8, LauncherRequest::List);
        rig.port.posted.clear();
        rig.request(7, start("playground"));
        rig.publish();
        assert_eq!(
            rig.changes(),
            [(7, AppState::Starting, 102), (8, AppState::Starting, 102)]
        );
        rig.report(PLAYGROUND_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(
            rig.changes(),
            [(7, AppState::Running, 102), (8, AppState::Running, 102)]
        );
        rig.report(PLAYGROUND_SERVICE_ID, LifecycleEventKind::Exited);
        assert_eq!(
            rig.changes(),
            [(7, AppState::Idle, 0), (8, AppState::Idle, 0)]
        );
        assert_eq!(
            rig.harness
                .lines_with("[INIT] service=21250 exited; starts again on request")
                .len(),
            1
        );
        rig.publish();
        assert!(rig.changes().is_empty(), "nothing changed since");
        rig.request(7, start("playground"));
        assert_eq!(
            rig.last(),
            result(StartResult::Started),
            "an idle row starts again on request"
        );
        assert_eq!(rig.harness.starts_of(PLAYGROUND_SERVICE_ID), 2);
    }

    /// Init's lines go to the console one 64-byte message each: the settle line with idle
    /// rows must fit with two-digit counts, or the lanes never see its end.
    #[test]
    fn the_idle_settle_line_fits_one_console_message() {
        let line = "[INIT] boot settled running=99 down=99 idle=99; no deadline";
        assert!(line.len() <= clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES);
    }

    #[test]
    fn a_fault_also_leaves_the_row_idle_and_boot_settles_with_it_idle() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        assert_eq!(
            rig.harness
                .lines_with("[INIT] boot settled running=1 down=0 idle=1; no deadline")
                .len(),
            1
        );
        rig.request(7, start("playground"));
        rig.report(PLAYGROUND_SERVICE_ID, LifecycleEventKind::Faulted);
        assert_eq!(
            rig.harness
                .lines_with("[INIT] service=21250 faulted; starts again on request")
                .len(),
            1
        );
        assert_eq!(
            rig.harness.init.launch_entries().next().unwrap().state,
            AppState::Idle
        );
        assert_eq!(
            rig.harness.init.next_deadline(),
            None,
            "no retry is scheduled"
        );
    }

    /// A launcher client's row: the console's dependant, started at boot.
    const fn client_row(id: ServiceId) -> ServiceSpec {
        ServiceSpec {
            id,
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::AtBoot,
            launch_name: None,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        }
    }

    /// #480: the three launcher clients of the default desktop (the serial shell, the desktop
    /// shell and the terminal's shell), the hostile fixture's window's image as an on-request
    /// row (startable by name, never listed) and a listed on-request row.
    static UNLISTED: &[ServiceSpec] = &[
        CONSOLE_SERVICE_SPEC,
        client_row(SYSTEM_SHELL_SERVICE_ID),
        client_row(DESKTOP_SHELL_SERVICE_ID),
        client_row(TERMINAL_SHELL_SERVICE_ID),
        ServiceSpec {
            id: HOSTILE_SERVICE_ID,
            image: ServiceImage::Hostile,
            launch_name: Some("hostile-window"),
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::OnRequest,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        },
        ServiceSpec {
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::OnRequest,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        },
    ];

    fn unlisted_rig() -> (Rig, [u64; 3]) {
        let mut rig = Rig::new(UNLISTED);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        let clients = [
            SYSTEM_SHELL_SERVICE_ID,
            DESKTOP_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID,
        ];
        for client in clients {
            rig.report(client, LifecycleEventKind::Ready);
        }
        let pids = clients.map(|client| rig.pid_of(client));
        rig.port.posted.clear();
        (rig, pids)
    }

    #[test]
    fn an_unlisted_row_is_never_listed_or_announced() {
        let (mut rig, [serial, _, _]) = unlisted_rig();
        rig.request_from(7, serial, LauncherRequest::List);
        let LauncherEvent::Entry(entry) = rig.port.posted[0].1 else {
            panic!("{:?}", rig.port.posted)
        };
        assert_eq!(
            entry.service, PLAYGROUND_SERVICE_ID.0,
            "only the listed row"
        );
        assert_eq!(rig.port.posted[1], (7, LauncherEvent::ListEnd { count: 1 }));
        rig.port.posted.clear();
        rig.request_from(7, serial, start("hostile-window"));
        rig.port.posted.clear();
        rig.report(HOSTILE_SERVICE_ID, LifecycleEventKind::Ready);
        assert!(
            rig.changes().is_empty(),
            "its state changes are not announced"
        );
        assert_eq!(rig.harness.init.launch_entries().count(), 1);
    }

    #[test]
    fn only_the_serial_shell_starts_an_unlisted_row_and_listed_rows_are_unchanged() {
        let (mut rig, [serial, desktop, terminal]) = unlisted_rig();
        let unknown = LauncherEvent::StartResult {
            result: StartResult::UnknownName,
            service: 0,
        };
        // The desktop shell, the terminal's shell, a pid of no row, and no pid at all are each
        // answered as for a name no row has, with the line a name no row has gets (#596), and
        // nothing starts.
        for pid in [desktop, terminal, 999, 0] {
            rig.request_from(7, pid, start("hostile-window"));
            assert_eq!(rig.last(), unknown, "pid {pid}");
            let line = format!("[INIT] launch result=unknown-name pid={pid}");
            assert!(line.len() < 64, "{line:?} fits one console message");
            assert_eq!(rig.harness.lines_with(&line).len(), 1, "{line}");
        }
        assert_eq!(rig.harness.starts_of(HOSTILE_SERVICE_ID), 0);
        rig.request_from(7, serial, start("hostile-window"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::Started,
                service: HOSTILE_SERVICE_ID.0,
            }
        );
        assert_eq!(rig.harness.starts_of(HOSTILE_SERVICE_ID), 1);
        // A listed row: the desktop shell starts it, and the others are told it runs.
        rig.request_from(7, desktop, start("playground"));
        assert_eq!(rig.last(), result(StartResult::Started));
        for pid in [serial, terminal] {
            rig.request_from(7, pid, start("playground"));
            assert_eq!(rig.last(), result(StartResult::AlreadyRunning), "pid {pid}");
        }
    }

    /// #459: a row holding open-with (the serial shell's here), one launcher client without it,
    /// Documents on request, and the playground on request.
    static HAND_OVER: &[ServiceSpec] = &[
        CONSOLE_SERVICE_SPEC,
        ServiceSpec {
            grants: &[Grant::OpenWith],
            ..client_row(SYSTEM_SHELL_SERVICE_ID)
        },
        client_row(DESKTOP_SHELL_SERVICE_ID),
        ServiceSpec {
            id: DOCUMENTS_SERVICE_ID,
            image: ServiceImage::Documents,
            launch_name: Some("documents"),
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::OnRequest,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        },
        ServiceSpec {
            depends_on: &[CONSOLE_SERVICE_ID],
            grants: &[],
            restart: RestartSpec::Never,
            start: Start::OnRequest,
            liveness: Liveness::Off,
            ..PLAYGROUND_SERVICE_SPEC
        },
    ];

    fn start_with(name: &str) -> LauncherRequest {
        LauncherRequest::StartWith(AppName::new(name.as_bytes()).unwrap())
    }

    /// #459: init passes a `START_WITH` to the kernel only for the live instance of a row that
    /// holds open-with, naming that instance; the kernel attaches only what that instance
    /// staged for that row, and otherwise nothing starts. A running row gets nothing.
    #[test]
    fn start_with_attaches_only_the_openers_own_hand_over_for_that_row() {
        let mut rig = Rig::new(HAND_OVER);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        for client in [SYSTEM_SHELL_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID] {
            rig.report(client, LifecycleEventKind::Ready);
        }
        let opener = rig.pid_of(SYSTEM_SHELL_SERVICE_ID);
        let other = rig.pid_of(DESKTOP_SHELL_SERVICE_ID);
        rig.port.posted.clear();
        let refused = LauncherEvent::StartResult {
            result: StartResult::HandOverRefused,
            service: 0,
        };
        // A client without the grant, a pid of no row and no pid: refused by init, logged,
        // and the kernel is never asked, even with a hand-over staged under that pid.
        for pid in [other, 999, 0] {
            rig.harness
                .kernel
                .0
                .borrow_mut()
                .staged
                .push((pid, DOCUMENTS_SERVICE_ID));
            rig.request_from(7, pid, start_with("documents"));
            assert_eq!(rig.last(), refused, "pid {pid}");
            let line =
                format!("[INIT] launch result=hand-over-refused: no open-with grant, pid={pid}");
            assert_eq!(rig.harness.lines_with(&line).len(), 1, "{line}");
        }
        rig.harness.kernel.0.borrow_mut().staged.clear();
        assert_eq!(rig.harness.starts_of(DOCUMENTS_SERVICE_ID), 0);
        let hand_over_refused = LauncherEvent::StartResult {
            result: StartResult::HandOverRefused,
            service: DOCUMENTS_SERVICE_ID.0,
        };
        // The opener with nothing staged, or with a file staged for another row: the kernel
        // refuses and nothing starts.
        rig.request_from(7, opener, start_with("documents"));
        assert_eq!(rig.last(), hand_over_refused);
        rig.harness
            .kernel
            .0
            .borrow_mut()
            .staged
            .push((opener, PLAYGROUND_SERVICE_ID));
        rig.request_from(7, opener, start_with("documents"));
        assert_eq!(rig.last(), hand_over_refused);
        assert!(rig.harness.kernel.0.borrow().staged.is_empty(), "used up");
        assert_eq!(rig.harness.starts_of(DOCUMENTS_SERVICE_ID), 0);
        // Staged for Documents: started with it attached.
        rig.harness
            .kernel
            .0
            .borrow_mut()
            .staged
            .push((opener, DOCUMENTS_SERVICE_ID));
        rig.request_from(7, opener, start_with("documents"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::Started,
                service: DOCUMENTS_SERVICE_ID.0,
            }
        );
        assert_eq!(
            rig.harness.kernel.0.borrow().handed,
            [(DOCUMENTS_SERVICE_ID, opener)]
        );
        let line = format!(
            "[INIT] hand-over from={opener} service={}",
            DOCUMENTS_SERVICE_ID.0
        );
        // One console message holds 64 bytes.
        assert!(line.len() <= 64);
        // One for each of the opener's three starts with a hand-over: the two the kernel
        // refused and this one.
        assert_eq!(rig.harness.lines_with(&line).len(), 3, "{line}");
        let started = format!(
            "[INIT] launch name=documents service={} result=started",
            DOCUMENTS_SERVICE_ID.0
        );
        assert_eq!(rig.harness.lines_with(&started).len(), 1, "{started}");
        // Running now: a second open gets nothing, and the kernel is not asked.
        rig.harness
            .kernel
            .0
            .borrow_mut()
            .staged
            .push((opener, DOCUMENTS_SERVICE_ID));
        rig.request_from(7, opener, start_with("documents"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::AlreadyRunning,
                service: DOCUMENTS_SERVICE_ID.0,
            }
        );
        assert_eq!(rig.harness.kernel.0.borrow().handed.len(), 1);
        assert_eq!(rig.harness.starts_of(DOCUMENTS_SERVICE_ID), 1);
        // L1: init answered without a start, so it had the kernel discard the stage.
        assert!(rig.harness.kernel.0.borrow().staged.is_empty(), "discarded");
        assert_eq!(
            rig.harness.kernel.0.borrow().discarded,
            [(DOCUMENTS_SERVICE_ID, opener)]
        );
        // Documents exits; a later `START_WITH` without a fresh stage attaches nothing.
        rig.report(DOCUMENTS_SERVICE_ID, LifecycleEventKind::Exited);
        rig.request_from(7, opener, start_with("documents"));
        assert_eq!(rig.last(), hand_over_refused);
        assert_eq!(rig.harness.kernel.0.borrow().handed.len(), 1);
        assert_eq!(rig.harness.starts_of(DOCUMENTS_SERVICE_ID), 1);
        // A refused arm used the stage up already: init asks for no discard after it.
        assert_eq!(rig.harness.kernel.0.borrow().discarded.len(), 1);
        // A name no row has (#600: refused as any row that takes no hand-over): the stage is
        // discarded too, for row 0.
        rig.harness
            .kernel
            .0
            .borrow_mut()
            .staged
            .push((opener, DOCUMENTS_SERVICE_ID));
        rig.request_from(7, opener, start_with("nothing"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::HandOverRefused,
                service: 0,
            }
        );
        assert!(rig.harness.kernel.0.borrow().staged.is_empty(), "discarded");
        assert_eq!(
            rig.harness.kernel.0.borrow().discarded[1..],
            [(ServiceId(0), opener)]
        );
        // A plain start of the playground by the opener attaches nothing.
        rig.request_from(7, opener, start("playground"));
        assert_eq!(rig.last(), result(StartResult::Started));
        assert_eq!(rig.harness.kernel.0.borrow().handed.len(), 1);
    }

    /// Every action init takes for one request, from the receive to the next: its lines,
    /// its posts, disconnects and reports on the port, and its calls on the kernel, in order.
    fn actions_for(rig: &mut Rig, log: &SharedLog, request: impl FnOnce(&mut Rig)) -> Vec<String> {
        let from = log.lines().len();
        request(rig);
        log.lines()[from..].to_vec()
    }

    /// Traces the port and the kernel into init's log.
    fn traced(rig: &mut Rig) -> SharedLog {
        let log = rig.harness.log();
        rig.port.trace = Some(log.clone());
        rig.harness.kernel.0.borrow_mut().trace = Some(log.clone());
        log
    }

    /// #596: between receiving a `START` and its next receive, init does exactly the same, in
    /// the same order, whether a client asks for the unlisted row or for a name no row has:
    /// one line, one answer, no report and no other kernel call. The kernel recorded the
    /// unlisted refusal at the receive, so nothing is left for init to do.
    #[test]
    fn init_does_the_same_for_an_unlisted_row_and_an_unknown_name_up_to_its_next_receive() {
        let (mut rig, [_, desktop, terminal]) = unlisted_rig();
        let log = traced(&mut rig);
        // During a system stop too: neither is a stop refusal.
        for stopping in [false, true] {
            if stopping {
                rig.harness.init.request_system_stop(2, StopAction::Stay);
            }
            for pid in [desktop, terminal, 999] {
                // One look for the name, and only one, for each: no second, name-dependent step.
                let looks = rig.harness.init.name_looks();
                let unlisted = actions_for(&mut rig, &log, |rig| {
                    rig.request_from(7, pid, start("hostile-window"))
                });
                assert_eq!(rig.harness.init.name_looks() - looks, 1);
                let looks = rig.harness.init.name_looks();
                let unknown = actions_for(&mut rig, &log, |rig| {
                    rig.request_from(7, pid, start("hostile-windox"))
                });
                assert_eq!(rig.harness.init.name_looks() - looks, 1);
                assert_eq!(unlisted, unknown, "pid {pid}");
                assert_eq!(unlisted.len(), 2, "{unlisted:?}");
                assert_eq!(
                    unlisted[0],
                    format!("[INIT] launch result=unknown-name pid={pid}")
                );
                assert!(unlisted[1].starts_with("port: post 7 "), "{unlisted:?}");
                assert!(unlisted[1].contains("UnknownName"), "{unlisted:?}");
            }
        }
        assert!(rig.port.refusals.is_empty(), "init reports neither");
        assert_eq!(rig.harness.init.take_launch_refusal(), None);
    }

    /// #596: the same for `START_WITH` from a row holding open-with, the hand-over stage's
    /// discard included: the same discard (row 0), line and answer for both, and nothing after.
    #[test]
    fn init_does_the_same_for_an_unlisted_start_with_and_an_unknown_one_up_to_its_next_receive() {
        let mut rig = Rig::new(UNLISTED_OPEN_WITH);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        for client in [
            SYSTEM_SHELL_SERVICE_ID,
            DESKTOP_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID,
        ] {
            rig.report(client, LifecycleEventKind::Ready);
        }
        let opener = rig.pid_of(TERMINAL_SHELL_SERVICE_ID);
        let desktop = rig.pid_of(DESKTOP_SHELL_SERVICE_ID);
        let log = traced(&mut rig);
        // The opener holds the grant; the desktop shell does not, and is refused before any
        // row is looked for, whatever the name.
        for pid in [opener, desktop] {
            let mut staged_then = |name: &'static str| {
                actions_for(&mut rig, &log, |rig| {
                    rig.harness
                        .kernel
                        .0
                        .borrow_mut()
                        .staged
                        .push((pid, PLAYGROUND_SERVICE_ID));
                    rig.request_from(7, pid, start_with(name));
                })
            };
            let unlisted = staged_then("hostile-window");
            let unknown = staged_then("hostile-windox");
            assert_eq!(unlisted, unknown, "pid {pid}");
            assert!(
                !unlisted.iter().any(|line| line.contains("report")),
                "{unlisted:?}"
            );
            rig.harness.kernel.0.borrow_mut().staged.clear();
        }
        assert_eq!(
            rig.harness.kernel.0.borrow().discarded,
            [(ServiceId(0), opener), (ServiceId(0), opener)],
            "the same discard for both"
        );
        assert!(rig.port.refusals.is_empty());
    }

    /// #596: init decides an unlisted row by the kernel's stamp on the request, not by its own
    /// view of which instance of the serial shell's row is live, so it cannot disagree with the
    /// record the kernel wrote (or did not) at that receive. Here the shell's instance changes
    /// between the kernel's receive and init's answer, both ways.
    #[test]
    fn init_follows_the_kernels_stamp_across_a_restart_of_the_serial_shell() {
        let (mut rig, [serial, _, _]) = unlisted_rig();
        // Received while the serial shell was not (or no longer) the live instance, so the
        // kernel recorded the refusal; init, still counting `serial` as live, refuses too.
        rig.request_stamped(7, serial, 0, start("hostile-window"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::UnknownName,
                service: 0
            }
        );
        assert_eq!(rig.harness.starts_of(HOSTILE_SERVICE_ID), 0);
        // Received from the live serial shell, which exits before init answers (init has
        // already seen the exit): the kernel recorded nothing, and init starts the row for
        // that request.
        rig.report(SYSTEM_SHELL_SERVICE_ID, LifecycleEventKind::Exited);
        rig.request_stamped(
            7,
            serial,
            LAUNCHER_FROM_UNLISTED_STARTER,
            start("hostile-window"),
        );
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::Started,
                service: HOSTILE_SERVICE_ID.0
            }
        );
        assert!(rig.port.refusals.is_empty());
    }

    /// #582: a refusal no caller took belongs to its own request: the next `START`, which
    /// succeeds, reports nothing. #596: an unlisted refusal leaves nothing to take.
    #[test]
    fn a_refusal_not_taken_is_not_reported_for_the_next_start() {
        let (mut rig, [_, desktop, _]) = unlisted_rig();
        assert_eq!(
            rig.harness
                .init
                .launch(1, b"hostile-window", desktop, false),
            (StartResult::UnknownName, 0)
        );
        assert_eq!(rig.harness.init.take_launch_refusal(), None);
        rig.harness.init.request_system_stop(2, StopAction::Stay);
        assert_eq!(
            rig.harness.init.launch(3, b"playground", desktop, false),
            (StartResult::Refused, PLAYGROUND_SERVICE_ID.0)
        );
        assert_eq!(
            rig.harness.init.launch(3, b"no-such-row", desktop, false),
            (StartResult::UnknownName, 0)
        );
        assert_eq!(rig.harness.init.take_launch_refusal(), None, "its own only");
        rig.request_from(7, desktop, start("no-such-row"));
        assert!(rig.port.refusals.is_empty());
    }

    /// #582: a start during a system stop is reported with that reason.
    #[test]
    fn a_start_during_a_system_stop_is_reported() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        rig.harness.init.request_system_stop(2, StopAction::Stay);
        rig.request(7, start("playground"));
        assert_eq!(rig.last(), result(StartResult::Refused));
        assert_eq!(rig.port.refusals, [LaunchRefusal::SystemStopping]);
        rig.request(7, start("nothing"));
        assert_eq!(
            rig.port.refusals.len(),
            1,
            "an unknown name is not reported"
        );
    }

    /// #582: a report the kernel refuses is logged in one console message, and the client's
    /// answer is unchanged.
    #[test]
    fn a_refusal_report_the_kernel_refuses_is_logged_once() {
        use clean_slate_native_abi::status::{STATUS_EACCES, STATUS_EPIPE};
        let (mut rig, [_, desktop, _]) = unlisted_rig();
        // #596: an unlisted refusal is never reported, so never logged as not audited.
        rig.port.report_status = Some(STATUS_EACCES);
        rig.request_from(7, desktop, start("hostile-window"));
        assert!(rig
            .harness
            .lines_with("[INIT] refusal not audited")
            .is_empty());

        rig.harness.init.request_system_stop(2, StopAction::Stay);
        rig.request_from(7, desktop, start("playground"));
        let answer = rig.last();
        let status = STATUS_EACCES as i64;
        assert_eq!(
            rig.harness.lines_with("[INIT] refusal not audited"),
            [format!(
                "[INIT] refusal not audited reason=stopping status={status}"
            )]
        );
        rig.port.report_status = Some(STATUS_EPIPE);
        rig.request_from(7, desktop, start("playground"));
        assert_eq!(rig.last(), answer, "the client's answer is unchanged");
        let lines = rig.harness.lines_with("[INIT] refusal not audited");
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("[INIT] refusal not audited reason=stopping status=-"));
        for line in &lines {
            assert!(line.len() < 63, "{line:?} must fit one console message");
        }
    }

    /// #459 with #582: [`UNLISTED`], the terminal's shell holding open-with.
    static UNLISTED_OPEN_WITH: &[ServiceSpec] = &[
        CONSOLE_SERVICE_SPEC,
        client_row(SYSTEM_SHELL_SERVICE_ID),
        client_row(DESKTOP_SHELL_SERVICE_ID),
        ServiceSpec {
            grants: &[Grant::OpenWith],
            ..client_row(TERMINAL_SHELL_SERVICE_ID)
        },
        UNLISTED[4],
        UNLISTED[5],
    ];

    /// #459 with #582: a `START_WITH` of Documents during a system stop is answered `Refused`,
    /// then reported, as a `START` is. Init's own grant check stays a console line, reported
    /// nowhere, and so does (#600) a `START_WITH` of a row that takes no hand-over.
    #[test]
    fn a_refused_start_with_is_answered_then_reported_as_a_start_is() {
        let mut rig = Rig::new(HAND_OVER);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        for client in [SYSTEM_SHELL_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID] {
            rig.report(client, LifecycleEventKind::Ready);
        }
        let opener = rig.pid_of(SYSTEM_SHELL_SERVICE_ID);
        let log = traced(&mut rig);
        rig.harness.init.request_system_stop(2, StopAction::Stay);
        let actions = actions_for(&mut rig, &log, |rig| {
            rig.request_from(7, opener, start_with("documents"))
        });
        let post = actions
            .iter()
            .position(|line| line.starts_with("port: post"))
            .expect("an answer");
        assert_eq!(actions[post + 1..], ["port: report SystemStopping"]);
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::Refused,
                service: DOCUMENTS_SERVICE_ID.0,
            }
        );
        assert_eq!(rig.port.refusals, [LaunchRefusal::SystemStopping]);
        rig.request_from(7, opener, start_with("playground"));
        let desktop = rig.pid_of(DESKTOP_SHELL_SERVICE_ID);
        rig.request_from(7, desktop, start_with("documents"));
        assert_eq!(rig.port.refusals.len(), 1);
    }

    /// An at-boot row with a launch name, for the `START_WITH` matrix below.
    const fn named_row(id: u32, name: &'static str, restart: RestartSpec) -> ServiceSpec {
        ServiceSpec {
            launch_name: Some(name),
            restart,
            ..client_row(ServiceId(id))
        }
    }

    const RUNNING: ServiceId = ServiceId(0x6101);
    const RESTARTING: ServiceId = ServiceId(0x6102);
    const DOWN: ServiceId = ServiceId(0x6103);

    /// #600: the serial shell holding open-with, Documents, and rows that take no hand-over in
    /// each state a client could tell apart: running, restarting, down, idle (the playground),
    /// and the unlisted hostile window.
    static START_WITH_MATRIX: &[ServiceSpec] = &[
        CONSOLE_SERVICE_SPEC,
        ServiceSpec {
            grants: &[Grant::OpenWith],
            ..client_row(SYSTEM_SHELL_SERVICE_ID)
        },
        HAND_OVER[3],
        named_row(RUNNING.0, "running-app", RestartSpec::Never),
        named_row(
            RESTARTING.0,
            "restarting-app",
            RestartSpec::OnFailure {
                max_attempts: 3,
                backoff_base_ns: 1_000_000_000_000,
                initial_delay_ns: 1_000_000_000_000,
            },
        ),
        named_row(DOWN.0, "down-app", RestartSpec::Never),
        UNLISTED[4],
        HAND_OVER[4],
    ];

    /// #600: a `START_WITH` of any name but Documents' gets one answer (`hand-over-refused`,
    /// service 0), one line and the same discard (row 0), whatever the row's state, whether
    /// it is unlisted, and whether any row has the name, on a narrow connection and on a full
    /// one alike: no kernel start control, no report, one name look. The client learns nothing
    /// about which rows exist or their states.
    #[test]
    fn a_start_with_of_any_row_but_documents_gives_one_answer_whatever_the_row() {
        let mut rig = Rig::new(START_WITH_MATRIX);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        for row in [SYSTEM_SHELL_SERVICE_ID, RUNNING] {
            rig.report(row, LifecycleEventKind::Ready);
        }
        rig.report(RESTARTING, LifecycleEventKind::Faulted);
        rig.report(DOWN, LifecycleEventKind::Faulted);
        let state = |rig: &Rig, id: ServiceId| {
            rig.harness
                .init
                .launch_entries()
                .find(|entry| entry.service == id.0)
                .map(|entry| entry.state)
        };
        assert_eq!(state(&rig, RUNNING), Some(AppState::Running));
        assert_eq!(state(&rig, RESTARTING), Some(AppState::Restarting));
        assert_eq!(state(&rig, DOWN), Some(AppState::Down));
        assert_eq!(state(&rig, PLAYGROUND_SERVICE_ID), Some(AppState::Idle));
        let opener = rig.pid_of(SYSTEM_SHELL_SERVICE_ID);
        let log = traced(&mut rig);
        let refused = LauncherEvent::StartResult {
            result: StartResult::HandOverRefused,
            service: 0,
        };
        for rights in [
            Rights::LAUNCH_CONNECT,
            Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_START),
        ] {
            let mut seen = Vec::new();
            for name in [
                "running-app",
                "restarting-app",
                "down-app",
                "playground",
                "hostile-window",
                "no-such-row",
            ] {
                let looks = rig.harness.init.name_looks();
                let actions = actions_for(&mut rig, &log, |rig| {
                    rig.harness
                        .kernel
                        .0
                        .borrow_mut()
                        .staged
                        .push((opener, DOCUMENTS_SERVICE_ID));
                    rig.request_with(9, rights, opener, 0, start_with(name));
                });
                assert_eq!(rig.harness.init.name_looks() - looks, 1, "{name}");
                assert_eq!(rig.last(), refused, "{name}");
                assert!(
                    !actions
                        .iter()
                        .any(|line| line.starts_with("kernel: control")
                            || line.starts_with("kernel: start")
                            || line.contains("report")),
                    "{name}: {actions:?}"
                );
                seen.push(actions);
            }
            assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:?}");
            assert_eq!(
                seen[0],
                [
                    format!("[INIT] start-with refused pid={opener}"),
                    format!("kernel: discard ServiceId(0) from={opener}"),
                    format!("port: post 9 {:?}", Ok::<_, LauncherFrameError>(refused)),
                ]
            );
            assert!(seen[0][0].len() < 64);
        }
        assert!(
            rig.harness.kernel.0.borrow().staged.is_empty(),
            "every stage went"
        );
        // Only the boot's starts: none for any `START_WITH`.
        for id in [RUNNING, RESTARTING, DOWN] {
            assert_eq!(rig.harness.starts_of(id), 1, "{id:?}");
        }
        assert_eq!(rig.harness.starts_of(PLAYGROUND_SERVICE_ID), 0);
        assert_eq!(rig.harness.starts_of(HOSTILE_SERVICE_ID), 0);
        assert!(rig.port.refusals.is_empty());
    }

    /// #600: a connection with `LAUNCH_CONNECT` alone (the file picker's) may only
    /// `START_WITH`: its `LIST` gets an empty list and its `START` `refused`, whatever it
    /// names, with the same one line and nothing started or reported; it is told of no change;
    /// its `START_WITH` is answered as a full client's is.
    #[test]
    fn a_connection_without_the_start_right_may_only_start_with() {
        let mut rig = Rig::new(HAND_OVER);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        for client in [SYSTEM_SHELL_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID] {
            rig.report(client, LifecycleEventKind::Ready);
        }
        let opener = rig.pid_of(SYSTEM_SHELL_SERVICE_ID);
        let narrow = Rights::LAUNCH_CONNECT;
        rig.port.posted.clear();
        rig.request_with(9, narrow, opener, 0, LauncherRequest::List);
        assert_eq!(rig.port.posted, [(9, LauncherEvent::ListEnd { count: 0 })]);
        let refused = LauncherEvent::StartResult {
            result: StartResult::Refused,
            service: 0,
        };
        let log = traced(&mut rig);
        let mut actions = Vec::new();
        for name in ["playground", "documents", "hostile-window", "no-such-row"] {
            actions.push(actions_for(&mut rig, &log, |rig| {
                rig.request_with(9, narrow, opener, 0, start(name))
            }));
            assert_eq!(rig.last(), refused, "{name}");
        }
        assert!(
            actions.windows(2).all(|pair| pair[0] == pair[1]),
            "{actions:?}"
        );
        assert_eq!(
            actions[0][0],
            format!("[INIT] launch refused: no start right, pid={opener}")
        );
        assert!(actions[0][0].len() < 64);
        assert_eq!(
            actions[0].len(),
            2,
            "one line and the answer: {:?}",
            actions[0]
        );
        assert_eq!(rig.harness.starts_of(PLAYGROUND_SERVICE_ID), 0);
        assert!(rig.port.refusals.is_empty());
        assert_eq!(
            rig.harness
                .lines_with("[INIT] launch refused: no start right")
                .len(),
            5,
            "the LIST and the four starts"
        );
        // A full client lists and starts; only it is told of the change.
        rig.request(7, LauncherRequest::List);
        rig.request(7, start("playground"));
        rig.port.posted.clear();
        rig.publish();
        let playground = rig.pid_of(PLAYGROUND_SERVICE_ID);
        assert_eq!(rig.changes(), [(7, AppState::Starting, playground)]);
        // `START_WITH` on the narrow connection: as for a full client.
        rig.harness
            .kernel
            .0
            .borrow_mut()
            .staged
            .push((opener, DOCUMENTS_SERVICE_ID));
        rig.request_with(9, narrow, opener, 0, start_with("documents"));
        assert_eq!(
            rig.last(),
            LauncherEvent::StartResult {
                result: StartResult::Started,
                service: DOCUMENTS_SERVICE_ID.0,
            }
        );
        assert_eq!(
            rig.harness.kernel.0.borrow().handed,
            [(DOCUMENTS_SERVICE_ID, opener)]
        );
        assert_eq!(rig.launcher.client_count(), 2);
    }

    #[test]
    fn the_base_manifest_lists_nothing() {
        let mut rig = Rig::new(SYSTEM_MANIFEST);
        rig.request(7, LauncherRequest::List);
        assert_eq!(rig.port.posted, [(7, LauncherEvent::ListEnd { count: 0 })]);
    }

    #[test]
    fn malformed_requests_full_queues_and_a_fifth_client_end_the_connection() {
        let mut rig = Rig::new(ON_REQUEST);
        let mut bad = LauncherRequest::List.encode();
        bad[0] = 99;
        rig.launcher.on_record(
            &mut rig.harness.init,
            &mut rig.port,
            1,
            RecvKind::Request,
            7,
            Rights::LAUNCH_CONNECT.bits(),
            0,
            0,
            &bad,
        );
        assert_eq!(rig.port.disconnected, [7]);
        assert_eq!(rig.launcher.client_count(), 0);
        rig.port.full.push(8);
        rig.request(8, LauncherRequest::List);
        assert_eq!(rig.port.disconnected, [7, 8]);
        for connection in 10..14 {
            rig.request(connection, LauncherRequest::List);
        }
        assert_eq!(rig.launcher.client_count(), LAUNCHER_CLIENTS);
        rig.request(14, LauncherRequest::List);
        assert_eq!(rig.port.disconnected, [7, 8, 14]);
        rig.launcher.on_record(
            &mut rig.harness.init,
            &mut rig.port,
            1,
            RecvKind::ClientClosed,
            10,
            0,
            0,
            0,
            &[0; PORT_FRAME_BYTES],
        );
        assert_eq!(rig.launcher.client_count(), LAUNCHER_CLIENTS - 1);
    }

    #[test]
    fn a_client_whose_queue_is_full_is_dropped_on_a_change() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.report(CONSOLE_SERVICE_ID, LifecycleEventKind::Ready);
        rig.request(7, LauncherRequest::List);
        rig.port.full.push(7);
        rig.request(8, start("playground"));
        rig.publish();
        assert_eq!(rig.port.disconnected, [7]);
        assert_eq!(rig.changes(), [(8, AppState::Starting, 102)]);
    }

    #[test]
    fn a_system_stop_needs_launch_power() {
        let mut rig = Rig::new(ON_REQUEST);
        rig.request(7, LauncherRequest::SystemStop(StopAction::PowerOff));
        assert_eq!(
            rig.port.posted,
            [(7, LauncherEvent::StopResult(StopResult::Refused))]
        );
        assert!(!rig.harness.init.system_stopping());
        assert!(rig.port.disconnected.is_empty());
        assert_eq!(
            rig.harness
                .lines_with("[INIT] system stop refused: the client does not hold launch_power")
                .len(),
            1
        );
        rig.port.posted.clear();
        let power = Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_POWER).bits();
        for expected in [StopResult::Accepted, StopResult::AlreadyStopping] {
            rig.launcher.on_record(
                &mut rig.harness.init,
                &mut rig.port,
                1,
                RecvKind::Request,
                8,
                power,
                0,
                0,
                &LauncherRequest::SystemStop(StopAction::PowerOff).encode(),
            );
            assert_eq!(rig.last(), LauncherEvent::StopResult(expected));
        }
        assert!(rig.harness.init.system_stopping());
    }
}
