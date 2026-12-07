//! The row types (#218): images, grants, start and restart policy, and [`ServiceSpec`]
//! itself, with the restart policies the rows share.

use crate::{SYSTEM_SHELL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID};
use clean_slate_service_lifecycle::ServiceId;

/// Built-in image a row runs. Every variant names an ELF or payload the kernel already embeds for
/// at least one build; which builds embed which image is still decided by kernel features.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceImage {
    /// `clean-slate-storage-userspace`.
    Storage,
    /// `clean-slate-network-userspace`.
    Network,
    /// Single-page ring-3 image that exits immediately.
    ImmediateExit,
    /// M3 user-test payload (M3/M4 lifecycle lanes).
    M3UserTest,
    /// M4 supervised crash-service fixture.
    CrashService,
    /// M6 scripted fixture (`clean-slate-m6-fixture-userspace`).
    M6Fixture,
    /// Frozen M8 Linux hello fixture.
    LinuxHello,
    /// BusyBox `ash` from the embedded rootfs, run as `/bin/sh -i` with `PATH=/bin`.
    LinuxShell,
    /// `clean-slate-compositor-userspace`.
    Compositor,
    /// `clean-slate-desktop-shell-userspace`.
    DesktopShell,
    /// `clean-slate-playground-userspace`.
    Playground,
    /// `clean-slate-audit-userspace`, the capability audit log's reader (#219).
    Audit,
    /// `clean-slate-console-userspace`, the console service (#310).
    Console,
    /// `clean-slate-terminal-userspace`, the terminal window (#311).
    Terminal,
    /// `clean-slate-net-probe-userspace`, the native network probe (#353).
    NetProbe,
    /// `clean-slate-monitor-userspace`, the task monitor (#380).
    Monitor,
    /// `clean-slate-documents-userspace`, the Documents app (#415).
    Documents,
    /// `clean-slate-settings-userspace`, the Settings app and its boot instance (#473).
    Settings,
    /// `clean-slate-spawn-probe-userspace`, the native spawn probe (#389).
    SpawnProbe,
    /// `clean-slate-nsh-userspace`, the native shell (#388). It reads a `DesktopLaunchPage`
    /// for its pid and console line, like the desktop images, but draws nothing.
    NativeShell,
    /// `clean-slate-file-picker-userspace`, the file picker (#458). The kernel opens a pick
    /// session only with the live instance of a row running this image.
    FilePicker,
    /// `clean-slate-hostile-window-userspace`, the hostile fixture's window (#480, #481): a
    /// graphics app that asks for a file and the clipboard the ways an app must not get them.
    Hostile,
}

impl ServiceImage {
    /// Whether the image runs under the Linux personality rather than the native ABI.
    pub const fn is_linux(self) -> bool {
        match self {
            Self::LinuxHello | Self::LinuxShell => true,
            Self::Storage
            | Self::Network
            | Self::ImmediateExit
            | Self::M3UserTest
            | Self::CrashService
            | Self::M6Fixture
            | Self::Compositor
            | Self::DesktopShell
            | Self::Playground
            | Self::Audit
            | Self::Console
            | Self::Terminal
            | Self::NetProbe
            | Self::Monitor
            | Self::Documents
            | Self::Settings
            | Self::SpawnProbe
            | Self::NativeShell
            | Self::FilePicker
            | Self::Hostile => false,
        }
    }

    /// The short name a process running the image goes by in the resource snapshot (#379)
    /// when its row has no launch name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Network => "network",
            Self::ImmediateExit => "immediate-exit",
            Self::M3UserTest => "m3-user-test",
            Self::CrashService => "crash-service",
            Self::M6Fixture => "m6-fixture",
            Self::LinuxHello => "linux-hello",
            Self::LinuxShell => "shell",
            Self::Compositor => "compositor",
            Self::DesktopShell => "desktop-shell",
            Self::Playground => "playground",
            Self::Audit => "audit",
            Self::Console => "console",
            Self::Terminal => "terminal",
            Self::NetProbe => "net-probe",
            Self::Monitor => "monitor",
            Self::Documents => "documents",
            Self::Settings => "settings",
            Self::SpawnProbe => "spawn-probe",
            Self::NativeShell => "nsh",
            Self::FilePicker => "file-picker",
            Self::Hostile => "hostile-window",
        }
    }

    /// The #118 desktop images, the #311 terminal, the #380 task monitor, the #415 Documents
    /// app, the #458 file picker, the #473 Settings app and the hostile fixture's window
    /// (#480), which read a `DesktopLaunchPage`.
    pub const fn is_desktop(self) -> bool {
        matches!(
            self,
            Self::Compositor
                | Self::DesktopShell
                | Self::Playground
                | Self::Terminal
                | Self::Monitor
                | Self::Documents
                | Self::Settings
                | Self::FilePicker
                | Self::Hostile
        )
    }
}

/// Kernel authority applied to a service instance when its row is started.
///
/// `ConsoleInput`, `TmpObjects` and `NetworkClient` are Linux-personality grants: the kernel
/// applies them while it builds the Linux process, so only a [`ServiceImage::LinuxShell`] row
/// may hold them. `NativeNetworkClient` is their native counterpart for network access. `Console` is valid on that row, on the desktop images, whose console handle
/// is written into their launch page, and on the audit image, which reads it from its
/// bootstrap page.
///
/// The graphics, display and input grants are separate variants (not one variant with a role
/// field) because rows compare grants by `as u8` in `const` code, and so that the launch audit
/// names each authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// The storage block device (`STORAGE_BLOCK_DEVICE_ID`).
    BlockDevice,
    /// The object-service role; its handle is written into the storage bootstrap page, so only a
    /// [`ServiceImage::Storage`] row may hold it.
    ObjectServiceRole,
    /// Network-service authority over the network device, plus net-bridge registration.
    NetworkService,
    /// One console capability: fd 1 (stdout) and fd 2 (stderr) of a Linux row, or the console
    /// handle in a desktop image's launch page (without it the page says `NO_CONSOLE`).
    Console,
    /// Serial console input, installed as fd 0 (stdin). Requires `Console` earlier in the row,
    /// because fd 0 is added to the fd table `Console` creates.
    ConsoleInput,
    /// `READ | WRITE` on every `/tmp` backing object and the `/home` table object, so `/tmp`
    /// and the persistent `/home` (#304) are writable.
    TmpObjects,
    /// Entitlement to the network service's client authority (Linux sockets). The entitlement
    /// itself authorises nothing; the kernel derives a client capability bound to the live
    /// network instance from it, at launch and each time a network instance registers. The
    /// row does not depend on the network: with no instance live, socket calls fail.
    NetworkClient,
    /// [`Self::NetworkClient`] for a native image (#353): the same entitlement and
    /// instance-bound client capability, which the instance uses through syscalls 14 and 15
    /// (`clean_slate_native_abi::net`) rather than Linux sockets. The kernel attributes the
    /// instance to its row, so the row's per-app network policy applies. Native images other
    /// than the network service only.
    NativeNetworkClient,
    /// `NET_STATS` on the row's native network client capability (#378): it may read the
    /// network service's per-app counters (`clean_slate_native_abi::net`, `STATS`). Requires
    /// `NativeNetworkClient` before it in the row, whose entitlement carries the right.
    NetworkStats,
    /// Registers the row's graphics port, `graphics(row id, instance generation)`, for the
    /// instance being started, plus a root `GFX_SERVE` capability on it. Teardown unregisters
    /// the port (clients see `ServerGone`) and revokes the capability. Compositor rows only;
    /// at most one row of a manifest.
    GraphicsPort,
    /// Root `DISPLAY_PRESENT | INSPECT` on output 0. The presenter is bound by the holder's
    /// first `MAP_SCANOUT`, not at launch. Compositor rows only.
    DisplayPresenter,
    /// Root `INPUT_CONSUME | INSPECT` on seat 0. The consumer is bound by the holder's
    /// `INPUT_BIND_WAKE`, not at launch. Compositor rows only; at most one row of a manifest.
    InputSeat,
    /// Root `GFX_CONNECT | GFX_SHELL` on the graphics port of the live `GraphicsPort` row's
    /// instance. With no live instance the grant fails, and so does the start. Desktop-shell
    /// rows only, which must depend on the `GraphicsPort` row.
    GraphicsShellRole,
    /// Root `GFX_CONNECT` on the live `GraphicsPort` instance's port, as
    /// [`Self::GraphicsShellRole`]. Playground rows only, which must depend on the
    /// `GraphicsPort` row. Playground, terminal and task monitor rows only, which must depend
    /// on the `GraphicsPort` row.
    GraphicsAppRole,
    /// Root `AUDIT_READ` on the capability audit log. Its handle is written into the audit
    /// bootstrap page, so only a [`ServiceImage::Audit`] row may hold it.
    AuditReader,
    /// Root `READ | WRITE | DIRECTORY` on the audit store, the directory whose table is
    /// `AUDIT_STORE_DIRECTORY_ID` (#219 stage D), where the audit service keeps the persisted
    /// log. Its handle is written into the audit bootstrap page, so only a
    /// [`ServiceImage::Audit`] row may hold it, and the row must depend on the object-service
    /// row (the one holding [`Self::ObjectServiceRole`]), which serves its requests.
    AuditStore,
    /// Registers the row's console port, `console_port(row id, instance generation)`, for the
    /// instance being started, with a root `CONSOLE_SERVE` capability on it, and grants root
    /// `WRITE` on the serial console device (#310). Teardown unregisters the port (clients see
    /// `ServerGone`) and revokes both. Console rows only; at most one row of a manifest.
    ConsoleService,
    /// Root `CONSOLE_CONNECT` on the port of the live `ConsoleService` row's instance: one
    /// console stream per connection. With no live instance the grant fails, and so does the
    /// start. Desktop images only, which must depend on the `ConsoleService` row.
    ConsoleClient,
    /// Root `CONSOLE_CONNECT | CONSOLE_SESSION` on the live console port, in place of
    /// `ConsoleClient`: the row's console streams, and those of every process it forks, belong
    /// to the console session (#311), so they go to the session's front end. Linux shell rows
    /// only, which must depend on the `ConsoleService` row.
    ConsoleSession,
    /// Root `CONSOLE_CONNECT | CONSOLE_ATTACH` on the live console port: the instance may
    /// attach as the console session's front end (#311). Terminal rows only, which must depend
    /// on the `ConsoleService` row.
    ConsoleFrontEnd,
    /// Root `LAUNCH_CONNECT | LAUNCH_START` on init's launcher port (#237): the instance may
    /// ask init to start a listed row by name, and list those rows. Init always serves the
    /// port, so the grant needs no dependency. Desktop-shell and native shell rows only.
    LauncherClient,
    /// #375: the row's `LauncherClient` capability also carries `LAUNCH_POWER`, so the instance
    /// may ask init for a system stop and a power-off or restart after it (the rail's Shut down
    /// and Restart, the native shell's `shutdown` and `reboot`). Rides on `LauncherClient`,
    /// which must come before it. Desktop-shell and native shell rows only.
    LauncherPower,
    /// #600: root `LAUNCH_CONNECT` alone on init's launcher port, in place of
    /// [`Self::LauncherClient`]: the instance may send `START_WITH` (start an app with the one
    /// file it staged for it, [`Self::OpenWith`]) and nothing else that starts or lists a
    /// row; init refuses its `LIST` and `START`, and the kernel records each refusal. File
    /// picker rows only, which may not hold `LauncherClient` or `LauncherPower`.
    LauncherStartWith,
    /// The instance may start native programs from the kernel's program table with syscall 30
    /// (`clean_slate_native_abi::spawn`, #389), passing on only grants its row holds. Native
    /// images other than the system services.
    NativeSpawn,
    /// Root `OBSERVE` on `ResourceRef::system_observe()` (#379): the instance may read every
    /// process's row of the resource snapshot (syscall 28 `RESOURCES`, SYSTEM), not only its
    /// own. The kernel finds the capability itself, so no page carries its handle. Native
    /// images only; meant for the task monitor (#380). Init holds it without a row.
    SystemObserver,
    /// Root `READ | WRITE | DIRECTORY` on the home folder,
    /// `clean_slate_native_abi::directory::HOME_DIRECTORY_ID` (#390, #509): the user's files,
    /// defined natively (the Linux personality projects it at `/home`). Its handle is written
    /// into the launch page (`home_handle`). Native shell and file picker (#458) rows only,
    /// which must depend on the object-service row (the one holding
    /// [`Self::ObjectServiceRole`]), which serves its requests. Its `Documents/` folder (#414)
    /// is inside it. It carries no `DELEGATE`: the picker hands out one file at a time only
    /// through the kernel's pick path, never the folder.
    HomeDirectory,
    /// Root `READ | WRITE | DIRECTORY` on the Documents folder alone,
    /// `clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID` (#414, #509): home's
    /// `Documents/` folder, without the rest of home. Written into the same launch
    /// page fields as [`Self::HomeDirectory`]. Native graphics app rows only, which must
    /// depend on the object-service row like a home directory holder.
    DocumentsDirectory,
    /// #410: the privacy-ledger port. Registers `ResourceRef::ledger_port()` for the instance
    /// being started, with a root `AUDIT_READ` serve capability on it (teardown unregisters
    /// the port and readers see `ServerGone`), and root names-only `INSPECT | DIRECTORY` on
    /// the home and `Documents/` folders (#509: listings and lookups, no file's bytes, never
    /// ledgered), whose handles are written into the audit bootstrap page, so file names are
    /// looked up at query time. Audit rows only; at most one row of a manifest.
    LedgerService,
    /// #410: root `LEDGER_READ` on the privacy-ledger port: the instance may ask the audit
    /// service for per-app summaries of file and network access and refusals, and nothing
    /// else; it never holds the raw audit stream. The port has no instance generation, so
    /// the capability outlives an audit service restart, and the grant needs no dependency.
    /// Native images other than the system services.
    LedgerReader,
    /// #624: the row's `LedgerReader` capability also carries `LEDGER_CLEAR` (the `WRITE` bit
    /// on the ledger port), so the instance may ask the audit service to forget the names it
    /// keeps for gone files. A clear changes what the person can later see, so only a place
    /// the person types into holds it: native shell rows only, never the task monitor or a
    /// package (no package grant id names it). Rides on `LedgerReader`, which must come
    /// before it, as `LauncherPower` rides on `LauncherClient`.
    LedgerClearer,
    /// #464: root `READ | WRITE | DIRECTORY` on the row's own state directory, the table
    /// `clean_slate_native_abi::directory::app_state_directory_id(row id)`: a directory no
    /// other row's grant names, so no other app can reach it. Its handle is written into the
    /// launch page's own fields (`state_handle`, `state_directory_id`), so a row may hold it
    /// beside a directory grant. Its accesses are not ledgered as user-file access, and the
    /// storage service holds it to `APP_STATE_MAX_BYTES`. Native graphics app rows only, which
    /// must depend on the object-service row like a directory grant holder.
    AppState,
    /// #473: `GFX_SETTINGS` on the row's `Grant::GraphicsAppRole` capability (the `WRITE` bit
    /// on the graphics port): the instance may set the keyboard layout and the display mode,
    /// and list the display's modes. It adds no surface role. Rides on `GraphicsAppRole`,
    /// which must come before it. Settings rows only.
    GraphicsSettings,
    /// #473: root `READ | DIRECTORY`, never `WRITE`, on the Settings row's state directory
    /// (`SETTINGS_STATE_DIRECTORY_ID`), so the boot instance can read the saved choices and
    /// cannot change them. Its handle is written into the launch page's directory fields
    /// (`home_handle`, `home_directory_id`), so the row holds no directory grant and no
    /// `AppState`. Its reads are not ledgered, as the owner's are not. Settings rows only,
    /// which must depend on the object-service row like a directory grant holder.
    SettingsReader,
    /// #447: root `READ | WRITE | DIRECTORY` on the apps folder,
    /// `clean_slate_native_abi::apps::APPS_DIRECTORY_ID`, where installed packages and their
    /// install records live. Its handle is written into the launch page's own fields
    /// (`apps_handle`, `apps_directory_id`), so a row holds it beside its directory grant. No
    /// other grant reaches the folder: the storage service serves a store id only within the
    /// folder of the capability a request came through. It cannot be passed to a spawned
    /// program (`SpawnGrants` has no bit for it), and a package cannot ask for it. Native
    /// shell rows only, which must depend on the object-service row like a directory grant
    /// holder.
    AppInstaller,
    /// #448: root names-only `INSPECT | DIRECTORY` on the apps folder,
    /// `clean_slate_native_abi::apps::APPS_DIRECTORY_ID`: the instance may list the folder and
    /// look up names in it, seeing names and lengths only. It reads no file's bytes, and
    /// cannot create, write, rename or remove anything (each needs `READ` or `WRITE`, which it
    /// lacks), and its listings are not ledgered (#509, `names_only` in the kernel). Its
    /// handle takes the launch page's apps fields (`apps_handle`, `apps_directory_id`), which
    /// `Self::AppInstaller` also uses; no image may hold both. Desktop-shell rows only: the
    /// rail shows the installed apps by name. It needs no dependency on the object-service row:
    /// without the storage service a listing fails, and the rail shows the built-in rows alone.
    AppNames,
    /// #459: the instance may hand one file it reaches through its home folder capability to
    /// an app it starts (`clean_slate_native_abi::handover`): it stages the hand-over with
    /// `OBJECT_SUBOP_HAND_OVER` and asks init for `START_WITH`. The kernel accepts the stage
    /// only from the live instance of a row holding this grant, so no other process can ask
    /// init to start an app with an object attached. It adds no capability record. Native
    /// shell and file picker rows only, the two places a person chooses a file to open: it
    /// needs `Self::HomeDirectory` (the folder the file comes from) and a launcher grant (the
    /// start: `Self::LauncherClient` on a native shell, `Self::LauncherStartWith` on the file
    /// picker, #600) before it in the row.
    OpenWith,
}

/// #480: the row whose live instance alone may start a row that is not listed
/// ([`ServiceSpec::listed`]): the serial console's shell. Init knows the requester from the
/// pid the kernel stamps on each launcher request, never from anything the client says, and
/// (#596) whether that pid was this row's live instance from the kernel's stamp on the same
/// request (`clean_slate_native_abi::launcher::LAUNCHER_FROM_UNLISTED_STARTER`).
pub const UNLISTED_STARTER: ServiceId = crate::SYSTEM_SHELL_SERVICE_ID;

/// #596: the row of `rows` whose launch name is `name`. Every row is looked at and every
/// comparison runs over [`clean_slate_native_abi::launcher::LAUNCHER_NAME_MAX`] bytes, so the
/// work is the same whether or not, and wherever, a row has the name. Launch names are unique
/// (`validate_manifest`), so at most one row matches. The kernel, when init receives a
/// launcher request, and init, when it answers it, both find the row with this.
pub fn row_named<'a>(
    rows: impl IntoIterator<Item = &'a ServiceSpec>,
    name: &[u8],
) -> Option<&'a ServiceSpec> {
    let mut found = None;
    for spec in rows {
        if spec_named(spec, name) & found.is_none() {
            found = Some(spec);
        }
    }
    found
}

/// #596: whether `spec`'s launch name is `name`, with the same work whatever either is: a row
/// without a launch name, or an empty `name`, never matches. [`row_named`]'s comparison, for a
/// caller that keeps its rows its own way (init's slots).
pub fn spec_named(spec: &ServiceSpec, name: &[u8]) -> bool {
    let own = spec.launch_name.unwrap_or("").as_bytes();
    spec.launch_name.is_some() & !name.is_empty() & same_name(own, name)
}

/// #459, #600: whether the row `target` takes a hand-over (`START_WITH`): Documents, the only
/// app whose launch reads one. The kernel stages and arms a hand-over only for such a row, and
/// init answers a `START_WITH` of any other name with one uniform refusal before it looks at
/// any row's state, so the answer says nothing about which rows exist.
pub const fn accepts_hand_over(target: ServiceId) -> bool {
    target.0 == crate::DOCUMENTS_SERVICE_ID.0
}

/// Whether two names of at most `LAUNCHER_NAME_MAX` bytes are equal, comparing every byte
/// position however early they differ.
fn same_name(own: &[u8], name: &[u8]) -> bool {
    use clean_slate_native_abi::launcher::LAUNCHER_NAME_MAX;
    let mut differ = u8::from(own.len() != name.len());
    for index in 0..LAUNCHER_NAME_MAX {
        let left = own.get(index).copied().unwrap_or(0);
        let right = name.get(index).copied().unwrap_or(0);
        differ |= left ^ right;
    }
    differ == 0 && own.len() <= LAUNCHER_NAME_MAX
}

/// #480, #596: whether a `START` or `START_WITH` of `row` (the row [`row_named`] found, if any)
/// is refused because the row is not listed: it is, and the requester was not the live
/// instance of [`UNLISTED_STARTER`] when init received the request (`from_starter`, the
/// kernel's stamp). The one rule the kernel records the refusal by and init answers by.
pub fn refused_not_listed(row: Option<&ServiceSpec>, from_starter: bool) -> bool {
    row.is_some_and(|row| !row.listed()) && !from_starter
}

impl ServiceSpec {
    /// Whether the launcher lists the row to its clients (#237), so the desktop shell's rail
    /// shows it and a person can start it there. Every row with a launch name is listed but
    /// the hostile fixture's window (#480): init starts that row only when the live instance
    /// of [`UNLISTED_STARTER`] (the serial shell's row) asks for it by name, as
    /// `test-system-isolation` does with `start hostile-window`, and refuses everyone else.
    pub const fn listed(&self) -> bool {
        self.launch_name.is_some() && !matches!(self.image, ServiceImage::Hostile)
    }

    /// The table of the row's own state directory (#464), when it holds `Grant::AppState`:
    /// keyed by the row id, so the kernel mints the capability for this row's directory only.
    pub const fn app_state_directory(&self) -> Option<u64> {
        if self.grants(Grant::AppState) {
            Some(clean_slate_native_abi::directory::app_state_directory_id(
                self.id.0,
            ))
        } else {
            None
        }
    }
}

/// The directory grants (#414): each is root `READ | WRITE | DIRECTORY` on one directory's
/// table, whose handle the kernel writes into the launch page (`home_handle`,
/// `home_directory_id`). A row holds at most one. Another folder grant is one more row here.
/// `Grant::AppState` is not one: its directory depends on the row, and it has page fields of
/// its own.
pub const DIRECTORY_GRANTS: [(Grant, u64); 2] = [
    (
        Grant::HomeDirectory,
        clean_slate_native_abi::directory::HOME_DIRECTORY_ID,
    ),
    (
        Grant::DocumentsDirectory,
        clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID,
    ),
];

/// The directory `grant` gives, when it is a directory grant.
pub const fn directory_grant_id(grant: Grant) -> Option<u64> {
    let mut index = 0;
    while index < DIRECTORY_GRANTS.len() {
        if DIRECTORY_GRANTS[index].0 as u8 == grant as u8 {
            return Some(DIRECTORY_GRANTS[index].1);
        }
        index += 1;
    }
    None
}

/// Whether `object` is the table of a directory grant's directory.
pub const fn is_directory_grant_table(object: u64) -> bool {
    let mut index = 0;
    while index < DIRECTORY_GRANTS.len() {
        if DIRECTORY_GRANTS[index].1 == object {
            return true;
        }
        index += 1;
    }
    false
}

/// When init starts a row (#237).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// At boot, once every row in `depends_on` is running.
    AtBoot,
    /// Only when a launcher client asks for it by its `launch_name`, and again after each exit
    /// or fault only when asked again. Such a row restarts `Never`, and no row depends on it.
    OnRequest,
    /// #568: at boot as [`Start::AtBoot`], for a row with one job to do. Its instance does it,
    /// reports ready and exits with code 0; the kernel reports that exit `Exited` rather than a
    /// failure, init counts the row `done` (settled, not running, not down) and never starts it
    /// again, and a system stop leaves it out (one still running when the stop reaches it is
    /// stopped like any other row). An exit before the ready report, a nonzero code or a
    /// fault is a failure as for any row. Such a row is native, restarts `Never`, has no
    /// `launch_name` and no liveness period, and no row depends on it. Once a system stop has
    /// begun the kernel reports every exit `Exited`, whatever its code, so a one-shot instance
    /// that fails then is counted with the stopped rows as `ok`; nothing restarts in a stop.
    AtBootOnce,
}

/// #376: whether init watches a running instance's health reports (syscall 29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// The row's image does not report health; init only sees it exit or fault.
    Off,
    /// From its ready report on, the instance reports at least every
    /// `HEALTH_REPORT_INTERVAL_NS` from its own loop. One that sends no report for `period_ns`,
    /// or reports itself unhealthy, is terminated, and the row's restart policy applies.
    Period { period_ns: u64 },
}

impl Liveness {
    /// The period, when init watches the row.
    pub const fn period_ns(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Period { period_ns } => Some(period_ns),
        }
    }
}

/// What init does when a started service exits or faults. Init counts ticks in monotonic
/// nanoseconds (`WORK_SET` op `NOW`). Retry `n` waits `initial_delay_ns +
/// backoff_base_ns * (n - 1)` after the failure; after `max_attempts` retries init stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartSpec {
    Never,
    OnFailure {
        max_attempts: u32,
        backoff_base_ns: u64,
        initial_delay_ns: u64,
    },
    /// As `OnFailure`, but every exit is followed by a restart, and the retry count goes back to
    /// zero each time an instance reports ready. `max_attempts` therefore bounds consecutive
    /// instances that exit or fault before reporting ready.
    OnExitUntilUnready {
        max_attempts: u32,
        backoff_base_ns: u64,
        initial_delay_ns: u64,
    },
}

/// One service row. Init starts rows in slice order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub id: ServiceId,
    pub image: ServiceImage,
    /// Bootstrap mode word the image switches on; 0 for images whose bootstrap has none.
    pub mode: u64,
    pub grants: &'static [Grant],
    pub restart: RestartSpec,
    /// Rows that must be running before this one starts; each must appear earlier in the manifest.
    pub depends_on: &'static [ServiceId],
    /// Capability slots each instance may be charged for in place of `HOLDER_SLOT_QUOTA`. The
    /// kernel sets it for the instance's pid when it starts the row and clears it at teardown;
    /// nothing the process does can raise it, and its forks and delegates get the default.
    /// `None` for the default; otherwise above it and at most `MAX_SLOT_ALLOWANCE`.
    pub slot_allowance: Option<usize>,
    /// Pages of native memory (syscall 23 `MEMORY`, #306) each instance may have mapped at once.
    /// The kernel sets it when it starts the row; nothing the process does can raise it. 0 for
    /// none; at most `NATIVE_MEMORY_MAX_BUDGET_PAGES`, and only on native images (Linux rows have
    /// their own brk and mmap budget).
    pub memory_pages: u64,
    /// The name a launcher client lists and starts the row by (#237); `None` keeps the row off
    /// the launcher. Printable ASCII without spaces, at most `LAUNCHER_NAME_MAX` bytes, and
    /// unique in the manifest. A row that is not [`ServiceSpec::listed`] is started by this
    /// name but never listed.
    pub launch_name: Option<&'static str>,
    pub start: Start,
    /// #376: how init watches the instance's health reports. `Off` for images that do not
    /// report; a period only on native images and at least `MIN_LIVENESS_REPORTS` report
    /// intervals.
    pub liveness: Liveness,
}

impl ServiceSpec {
    /// The name its processes go by in the resource snapshot (#379): the launch name, else the
    /// image's name.
    pub const fn process_name(&self) -> &'static str {
        match self.launch_name {
            Some(name) => name,
            None => self.image.name(),
        }
    }

    /// Whether instances of the row are network clients, Linux or native: the rows the per-app
    /// network policy names.
    pub const fn is_network_client(&self) -> bool {
        self.grants(Grant::NetworkClient) || self.grants(Grant::NativeNetworkClient)
    }

    /// A short name for init's lines (#373): the launch name when the row has one, otherwise
    /// one for its image. The two shell rows run the same image, so the terminal's is told apart.
    pub const fn name(&self) -> &'static str {
        if let Some(name) = self.launch_name {
            return name;
        }
        match self.image {
            ServiceImage::Storage => "storage",
            ServiceImage::Network => "network",
            ServiceImage::ImmediateExit => "immediate-exit",
            ServiceImage::M3UserTest => "m3-user-test",
            ServiceImage::CrashService => "crash-service",
            ServiceImage::M6Fixture => "m6-fixture",
            ServiceImage::LinuxHello => "linux-hello",
            ServiceImage::LinuxShell if self.id.0 == TERMINAL_SHELL_SERVICE_ID.0 => {
                "terminal-shell"
            }
            ServiceImage::LinuxShell => "shell",
            ServiceImage::Compositor => "compositor",
            ServiceImage::DesktopShell => "desktop-shell",
            ServiceImage::Playground => "playground",
            ServiceImage::Audit => "audit",
            ServiceImage::Console => "console",
            ServiceImage::Terminal => "terminal",
            ServiceImage::NetProbe => "net-probe",
            ServiceImage::Monitor => "monitor",
            ServiceImage::Documents => "documents",
            ServiceImage::Settings if self.id.0 == crate::SETTINGS_APPLY_SERVICE_ID.0 => {
                "settings-apply"
            }
            ServiceImage::Settings => "settings",
            ServiceImage::SpawnProbe => "spawn-probe",
            ServiceImage::NativeShell if self.id.0 == TERMINAL_SHELL_SERVICE_ID.0 => {
                "terminal-shell"
            }
            ServiceImage::NativeShell if self.id.0 == SYSTEM_SHELL_SERVICE_ID.0 => "shell",
            ServiceImage::NativeShell => "nsh",
            ServiceImage::FilePicker => "file-picker",
            ServiceImage::Hostile => "hostile-window",
        }
    }

    pub const fn grants(&self, grant: Grant) -> bool {
        let mut index = 0;
        while index < self.grants.len() {
            if self.grants[index] as u8 == grant as u8 {
                return true;
            }
            index += 1;
        }
        false
    }
}

pub(super) const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Provisional (#218 S3b open question): three retries, 2 s apart and growing by 2 s, the first
/// one 2 s after the failure. The count does not reset after a long healthy run.
pub(super) const SYSTEM_RESTART: RestartSpec = RestartSpec::OnFailure {
    max_attempts: 3,
    backoff_base_ns: 2 * NANOS_PER_SECOND,
    initial_delay_ns: 2 * NANOS_PER_SECOND,
};

/// Provisional (#218 S5): a shell that exits (`exit`, Ctrl-D) is started again 0.5 s later. At
/// most three restarts run without a ready report (first read of stdin) in between, after 0.5 s,
/// 1.5 s and 2.5 s; if the third restarted shell also exits before reporting ready, init gives up.
pub(super) const SHELL_RESTART: RestartSpec = RestartSpec::OnExitUntilUnready {
    max_attempts: 3,
    backoff_base_ns: NANOS_PER_SECOND,
    initial_delay_ns: NANOS_PER_SECOND / 2,
};

/// Provisional (#218 S6): the serial shell's values. A desktop row that exits is started again
/// 0.5 s later; three consecutive instances that exit before reporting ready stop the loop.
pub(super) const DESKTOP_RESTART: RestartSpec = SHELL_RESTART;
