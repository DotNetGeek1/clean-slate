//! The three #118 desktop images as services: their identities, the compositor's port
//! parameters and the launch page `spawn` writes for a new instance.
//!
//! The system build's manifest rows (#218 S6c) are the only way they launch: the kernel has no
//! desktop launch policy of its own (S6f). A row's page carries a console only when the row
//! holds `Grant::Console`, a directory only when it holds a directory grant
//! (`Grant::HomeDirectory`, #390, or `Grant::DocumentsDirectory`, #414), or the Settings
//! row's state directory read-only for `Grant::SettingsReader` (#473), its own state
//! directory only when it holds `Grant::AppState` (#464), the apps folder only when it holds
//! `Grant::AppInstaller` (#447) or, names only, `Grant::AppNames` (#448), and the tier of the
//! desktop mode init runs with.

use core::sync::atomic::{AtomicU64, Ordering};

use clean_slate_graphics::{
    CLIENT_EVENT_QUEUE_DEPTH, MAX_OUTSTANDING_REQUESTS_PER_CLIENT, SERVER_REQUEST_QUEUE_DEPTH,
};
use clean_slate_native_abi::desktop::{
    DesktopLaunchPage, HAND_OVER_FLAG_WRITABLE, LAUNCH_FLAG_CONSOLE_SESSION,
    LAUNCH_FLAG_INPUT_TRACE, LAUNCH_TIER_Q0, LAUNCH_TIER_Q1, NO_APPS, NO_APP_STATE, NO_CONSOLE,
    NO_HAND_OVER, NO_HOME,
};
use clean_slate_native_abi::PortParams;
use clean_slate_service_fixtures::init_bootstrap::DESKTOP_MODE_FRAMEBUFFER;
use clean_slate_service_fixtures::manifest::{
    Grant, ServiceSpec, DIRECTORY_GRANTS, SETTINGS_STATE_DIRECTORY_ID,
};
pub(crate) use clean_slate_service_fixtures::{
    COMPOSITOR_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID as SHELL_SERVICE_ID, DOCUMENTS_SERVICE_ID,
    FILE_PICKER_SERVICE_ID, HOSTILE_SERVICE_ID, MONITOR_SERVICE_ID, PLAYGROUND_SERVICE_ID,
    SETTINGS_APPLY_SERVICE_ID, SETTINGS_SERVICE_ID, TERMINAL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID,
};
use clean_slate_service_lifecycle::ServiceId;

/// The compositor's service port: one connection per holder. The default desktop can have
/// eight at once: the shell, the playground, the terminal and the file picker (#458) from boot,
/// Settings' boot instance (#473) while it applies the saved choices (it closes its
/// connection after), and the task monitor, Documents and Settings when the rail starts them;
/// the hostile fixture's window (#480) takes the place of the boot instance when
/// `test-system-isolation` starts it.
pub(crate) const COMPOSITOR_PORT_PARAMS: PortParams = PortParams {
    event_depth: CLIENT_EVENT_QUEUE_DEPTH as u16,
    request_depth: SERVER_REQUEST_QUEUE_DEPTH as u16,
    max_connections: 8,
    max_outstanding: MAX_OUTSTANDING_REQUESTS_PER_CLIENT as u16,
    max_connections_per_holder: 1,
};

const _: () = assert!(COMPOSITOR_PORT_PARAMS.validate().is_ok());

/// #569: the kernel's four ports, every one registered on the default desktop, reserve their
/// quotas from the one connection pool. Raising a quota past what the pool can serve fails the
/// build here, rather than the port's registration at boot; a fifth port needs a registry slot
/// and a term here.
const _: () = {
    let quotas = COMPOSITOR_PORT_PARAMS.max_connections as usize
        + crate::capability::console::CONSOLE_PORT_PARAMS.max_connections as usize
        + crate::capability::launcher::LAUNCHER_PORT_PARAMS.max_connections as usize
        + crate::capability::ledger::LEDGER_PORT_PARAMS.max_connections as usize;
    assert!(super::port::PORT_REGISTRY_CAPACITY == 4);
    assert!(quotas <= clean_slate_native_abi::port::PORT_CONNECTION_POOL);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DesktopRole {
    Compositor,
    Shell,
    App,
    /// The #311 terminal window: a desktop app too.
    Terminal,
    /// The #380 task monitor, started from the rail.
    Monitor,
    /// The #415 Documents app, started from the rail.
    Documents,
    /// The #473 Settings app, started from the rail, and its boot instance: one image.
    Settings,
    /// The #388 native shell. It reads the same launch page but draws nothing. Its row is the
    /// terminal's shell row, which runs BusyBox unless the row says
    /// `ServiceImage::NativeShell`, so [`Self::for_spec`] picks it from the row, not the id.
    NativeShell,
    /// The #458 file picker: a graphics client with the home grant, started at boot.
    FilePicker,
    /// The hostile fixture's window (#480, #481), started only by name. Like the picker, the
    /// row's image picks it, not the id.
    Hostile,
}

impl DesktopRole {
    pub(crate) const fn service(self) -> ServiceId {
        match self {
            Self::Compositor => COMPOSITOR_SERVICE_ID,
            Self::Shell => SHELL_SERVICE_ID,
            Self::App => PLAYGROUND_SERVICE_ID,
            Self::Terminal => TERMINAL_SERVICE_ID,
            Self::Monitor => MONITOR_SERVICE_ID,
            Self::Documents => DOCUMENTS_SERVICE_ID,
            Self::Settings => SETTINGS_SERVICE_ID,
            Self::NativeShell => TERMINAL_SHELL_SERVICE_ID,
            Self::FilePicker => FILE_PICKER_SERVICE_ID,
            Self::Hostile => HOSTILE_SERVICE_ID,
        }
    }

    /// The role for a row that names its image: the native shell (#388), whatever its id.
    /// The file picker (#458) too: the kernel runs its image for the row whose image is
    /// `FilePicker`, the same rule `file_picker::live_picker` uses to name the picker.
    pub(crate) fn for_spec(spec: &ServiceSpec) -> Option<Self> {
        use clean_slate_service_fixtures::manifest::ServiceImage;
        match spec.image {
            ServiceImage::NativeShell => Some(Self::NativeShell),
            ServiceImage::FilePicker => Some(Self::FilePicker),
            ServiceImage::Hostile => Some(Self::Hostile),
            _ => None,
        }
    }

    pub(crate) const fn for_service(service: ServiceId) -> Option<Self> {
        match service.0 {
            id if id == COMPOSITOR_SERVICE_ID.0 => Some(Self::Compositor),
            id if id == SHELL_SERVICE_ID.0 => Some(Self::Shell),
            id if id == PLAYGROUND_SERVICE_ID.0 => Some(Self::App),
            id if id == TERMINAL_SERVICE_ID.0 => Some(Self::Terminal),
            id if id == MONITOR_SERVICE_ID.0 => Some(Self::Monitor),
            id if id == DOCUMENTS_SERVICE_ID.0 => Some(Self::Documents),
            id if id == SETTINGS_SERVICE_ID.0 || id == SETTINGS_APPLY_SERVICE_ID.0 => {
                Some(Self::Settings)
            }
            _ => None,
        }
    }

    /// User stack pages (the compositor composes on its stack; clients only paint).
    pub(crate) const fn stack_pages(self) -> u64 {
        match self {
            Self::Compositor => 64,
            Self::Shell
            | Self::App
            | Self::Terminal
            | Self::Monitor
            | Self::Documents
            | Self::Settings
            | Self::NativeShell
            | Self::FilePicker
            | Self::Hostile => 32,
        }
    }
}

/// Tier written into a row's launch page: Q1 unless the boot option chose the framebuffer.
static ROW_TIER: AtomicU64 = AtomicU64::new(LAUNCH_TIER_Q1);

/// Records the boot option's `InitBootstrap.desktop_mode` word for the desktop rows' pages.
#[cfg_attr(not(clean_slate_system_init), allow(dead_code))]
pub(crate) fn set_row_desktop_mode(desktop_mode: u64) {
    ROW_TIER.store(tier_for_mode(desktop_mode), Ordering::Relaxed);
}

const fn tier_for_mode(desktop_mode: u64) -> u64 {
    if clean_slate_service_fixtures::init_bootstrap::desktop_tier(desktop_mode)
        == DESKTOP_MODE_FRAMEBUFFER
    {
        LAUNCH_TIER_Q0
    } else {
        LAUNCH_TIER_Q1
    }
}

/// Per-input console lines are printed only by the hooks build (D5).
const fn row_flags() -> u64 {
    if cfg!(feature = "system-test-hooks") {
        LAUNCH_FLAG_INPUT_TRACE
    } else {
        0
    }
}

/// What `spawn` writes at the launch address for the new `pid` of `spec`'s row; its authority
/// comes from the row alone. The graphics, display and input grants are applied separately,
/// after registration.
pub(crate) fn launch_page_for(
    pid: u64,
    spec: &ServiceSpec,
) -> Result<DesktopLaunchPage, &'static str> {
    let console_handle = if spec.grants(Grant::Console) {
        unsafe { crate::ipc::endpoint_table_mut() }
            .grant_console_capability_for_pid(pid)
            .map_err(|_| "desktop row console grant failed")?
    } else {
        NO_CONSOLE
    };
    // Manifest validation allows one directory grant per row, and none beside the Settings
    // reader (#473), whose read-only handle takes the same fields.
    let directory = match DIRECTORY_GRANTS
        .iter()
        .find(|(grant, _)| spec.grants(*grant))
    {
        Some(&(_, id)) => Some((grant_directory(pid, id)?, id)),
        None if spec.grants(Grant::SettingsReader) => Some((
            grant_read_only_directory(pid, SETTINGS_STATE_DIRECTORY_ID)?,
            SETTINGS_STATE_DIRECTORY_ID,
        )),
        None => None,
    };
    // #464: the row's own state directory, keyed by its id, so only this row's instances
    // are ever given it.
    let state = match spec.app_state_directory() {
        Some(id) => Some((grant_directory(pid, id)?, id)),
        None => None,
    };
    // #447: the apps folder, for the native shell rows' `app` command only; #448: names only,
    // for the desktop shell's rail. No image may hold both grants.
    let apps_id = clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
    let apps = if spec.grants(Grant::AppInstaller) {
        Some((grant_directory(pid, apps_id)?, apps_id))
    } else if spec.grants(Grant::AppNames) {
        Some((grant_names_only(pid, apps_id)?, apps_id))
    } else {
        None
    };
    // #392: the native shell keeps a plain client's stream across console restarts and ends
    // with a session's.
    let session = if spec.grants(Grant::ConsoleSession) {
        LAUNCH_FLAG_CONSOLE_SESSION
    } else {
        0
    };
    let mut page = page(
        pid,
        console_handle,
        Folders {
            directory,
            state,
            apps,
        },
        ROW_TIER.load(Ordering::Relaxed),
        row_flags() | session,
    );
    // #459: the one file a person handed this start, minted last so a failed grant above
    // leaves nothing minted. Only the start init armed it for gets it; a refused mint fails
    // the launch.
    if let Some((handle, staged)) = super::handover::attach_for_launch(pid, spec.id)? {
        let name = staged.name();
        page.hand_over_handle = handle.encode();
        page.hand_over_object = staged.file;
        page.hand_over_flags = if staged
            .rights
            .contains(clean_slate_capability::Rights::WRITE)
        {
            HAND_OVER_FLAG_WRITABLE
        } else {
            0
        };
        page.hand_over_name_len = name.len() as u64;
        page.hand_over_name[..name.len()].copy_from_slice(name);
    }
    Ok(page)
}

/// Root `READ | WRITE | DIRECTORY` on the table of directory `id`, the one the row's directory
/// grant names (`DIRECTORY_GRANTS`), the row's own state directory (#464) or the apps folder
/// (#447): with `DIRECTORY`
/// it covers every file in it, and the named folders inside it (`directory::covers`). A
/// failed spawn's teardown revokes it with the rest of the holder's records.
fn grant_directory(pid: u64, id: u64) -> Result<u64, &'static str> {
    use clean_slate_capability::{HolderId, Rights};
    crate::capability::object::grant_object_capability(
        HolderId(pid),
        id,
        Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
    )
    .map(|handle| handle.encode())
    .map_err(|_| "desktop row directory grant failed")
}

/// #473: root `READ | DIRECTORY` on the table of directory `id`, the Settings row's state
/// directory: the boot instance reads every file in it and can write none.
fn grant_read_only_directory(pid: u64, id: u64) -> Result<u64, &'static str> {
    use clean_slate_capability::{HolderId, Rights};
    crate::capability::object::grant_object_capability(
        HolderId(pid),
        id,
        Rights::READ.union(Rights::DIRECTORY),
    )
    .map(|handle| handle.encode())
    .map_err(|_| "desktop row settings reader grant failed")
}

/// #448: root names-only `INSPECT | DIRECTORY` on folder `id`, the apps folder: listings and
/// lookups of names and lengths, never ledgered, and no `READ` or `WRITE`, so no file's bytes
/// are read and nothing is created, written, renamed or removed through it.
fn grant_names_only(pid: u64, id: u64) -> Result<u64, &'static str> {
    crate::capability::object::grant_object_capability(
        clean_slate_capability::HolderId(pid),
        id,
        APP_NAMES_RIGHTS,
    )
    .map(|handle| handle.encode())
    .map_err(|_| "desktop row app names grant failed")
}

/// The rights `Grant::AppNames` gives on the apps folder (#448).
pub(crate) const APP_NAMES_RIGHTS: clean_slate_capability::Rights =
    clean_slate_capability::Rights::INSPECT.union(clean_slate_capability::Rights::DIRECTORY);

/// The `(handle, id)` pairs a page carries, each when the row holds its grant.
#[derive(Clone, Copy, Default)]
struct Folders {
    /// The row's directory grant's directory.
    directory: Option<(u64, u64)>,
    /// The row's own state directory (#464).
    state: Option<(u64, u64)>,
    /// The apps folder (#447).
    apps: Option<(u64, u64)>,
}

const fn page(
    pid: u64,
    console_handle: u64,
    folders: Folders,
    tier: u64,
    flags: u64,
) -> DesktopLaunchPage {
    let Folders {
        directory,
        state,
        apps,
    } = folders;
    DesktopLaunchPage {
        self_pid: pid,
        graphics_resource_id: COMPOSITOR_SERVICE_ID.0 as u64,
        console_handle,
        flags,
        tier,
        home_handle: match directory {
            Some((handle, _)) => handle,
            None => NO_HOME,
        },
        home_directory_id: match directory {
            Some((_, id)) => id,
            None => NO_HOME,
        },
        state_handle: match state {
            Some((handle, _)) => handle,
            None => NO_APP_STATE,
        },
        state_directory_id: match state {
            Some((_, id)) => id,
            None => NO_APP_STATE,
        },
        apps_handle: match apps {
            Some((handle, _)) => handle,
            None => NO_APPS,
        },
        apps_directory_id: match apps {
            Some((_, id)) => id,
            None => NO_APPS,
        },
        hand_over_handle: NO_HAND_OVER,
        hand_over_object: NO_HAND_OVER,
        hand_over_flags: 0,
        hand_over_name_len: 0,
        hand_over_name: [0; clean_slate_native_abi::handover::HANDED_OVER_NAME_MAX],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_service_fixtures::init_bootstrap::{DESKTOP_MODE_OFF, DESKTOP_MODE_VIRTIO_GPU};

    #[test]
    fn roles_map_to_the_manifest_ids() {
        for role in [
            DesktopRole::Compositor,
            DesktopRole::Shell,
            DesktopRole::App,
            DesktopRole::Terminal,
            DesktopRole::Monitor,
            DesktopRole::Documents,
            DesktopRole::Settings,
        ] {
            assert_eq!(DesktopRole::for_service(role.service()), Some(role));
        }
        assert_eq!(DesktopRole::for_service(ServiceId(0x5400)), None);
        // The terminal's shell row is BusyBox by id; only its row makes it the native shell.
        assert_eq!(DesktopRole::for_service(TERMINAL_SHELL_SERVICE_ID), None);
        // #458: nor is the file picker's id: only a row whose image is the picker runs it.
        assert_eq!(DesktopRole::for_service(FILE_PICKER_SERVICE_ID), None);
        use clean_slate_service_fixtures::manifest::{SYSTEM_SHELL_SPEC, TERMINAL_SHELL_SPEC};
        // #392: both shell rows run the native shell unless BusyBox was asked for.
        for spec in [SYSTEM_SHELL_SPEC, TERMINAL_SHELL_SPEC] {
            assert_eq!(DesktopRole::for_spec(&spec), Some(DesktopRole::NativeShell));
        }
        // #458: the picker's image is chosen by the row's image, as the kernel names the picker.
        assert_eq!(
            DesktopRole::for_spec(
                &clean_slate_service_fixtures::manifest::FILE_PICKER_SERVICE_SPEC
            ),
            Some(DesktopRole::FilePicker)
        );
        // #480: the hostile fixture's window too, by its row's image only.
        assert_eq!(DesktopRole::for_service(HOSTILE_SERVICE_ID), None);
        assert_eq!(
            DesktopRole::for_spec(&clean_slate_service_fixtures::manifest::HOSTILE_SERVICE_SPEC),
            Some(DesktopRole::Hostile)
        );
        // The BusyBox rows exist only with the Linux personality (#441).
        #[cfg(clean_slate_linux)]
        {
            use clean_slate_service_fixtures::manifest::{
                BUSYBOX_SHELL_SPEC, BUSYBOX_TERMINAL_SHELL_SPEC,
            };
            assert_eq!(DesktopRole::for_spec(&BUSYBOX_SHELL_SPEC), None);
            assert_eq!(DesktopRole::for_spec(&BUSYBOX_TERMINAL_SHELL_SPEC), None);
        }
        assert_eq!(
            DesktopRole::NativeShell.service(),
            TERMINAL_SHELL_SERVICE_ID
        );
        assert_eq!(COMPOSITOR_SERVICE_ID, ServiceId(0x5300));
        assert_eq!(SHELL_SERVICE_ID, ServiceId(0x5301));
        assert_eq!(PLAYGROUND_SERVICE_ID, ServiceId(0x5302));
    }

    #[test]
    fn only_a_directory_grant_names_a_directory() {
        use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
        let without = page(5, NO_CONSOLE, Folders::default(), LAUNCH_TIER_Q1, 0);
        assert_eq!(without.home(), None);
        assert_eq!(without.app_state(), None);
        assert_eq!(without.apps(), None);
        assert_eq!(without.handed_over(), None);
        let with = page(
            5,
            NO_CONSOLE,
            Folders {
                directory: Some((0x48, HOME_DIRECTORY_ID)),
                ..Folders::default()
            },
            LAUNCH_TIER_Q1,
            0,
        );
        assert_eq!(with.home(), Some((0x48, HOME_DIRECTORY_ID)));
        // #414: the documents grant uses the same fields.
        let documents = page(
            5,
            NO_CONSOLE,
            Folders {
                directory: Some((0x49, DOCUMENTS_DIRECTORY_ID)),
                ..Folders::default()
            },
            LAUNCH_TIER_Q1,
            0,
        );
        assert_eq!(documents.home(), Some((0x49, DOCUMENTS_DIRECTORY_ID)));
        assert_eq!(
            DIRECTORY_GRANTS,
            [
                (Grant::HomeDirectory, HOME_DIRECTORY_ID),
                (Grant::DocumentsDirectory, DOCUMENTS_DIRECTORY_ID)
            ]
        );
    }

    /// #464: the state directory is the row's own, keyed by its id, in fields of its own, so
    /// a row may hold it beside a directory grant; a row without the grant names none.
    #[test]
    fn only_the_app_state_grant_names_the_rows_own_state_directory() {
        use clean_slate_native_abi::directory::{app_state_directory_id, DOCUMENTS_DIRECTORY_ID};
        use clean_slate_service_fixtures::manifest::{
            DOCUMENTS_SERVICE_SPEC, MONITOR_SERVICE_SPEC, PLAYGROUND_SERVICE_SPEC,
            TERMINAL_SERVICE_SPEC,
        };
        let documents = DOCUMENTS_SERVICE_SPEC.app_state_directory();
        assert_eq!(
            documents,
            Some(app_state_directory_id(DOCUMENTS_SERVICE_ID.0))
        );
        for spec in [
            PLAYGROUND_SERVICE_SPEC,
            MONITOR_SERVICE_SPEC,
            TERMINAL_SERVICE_SPEC,
        ] {
            assert_eq!(spec.app_state_directory(), None, "{:#x}", spec.id.0);
        }
        // Another row holding the grant gets its own directory, never Documents'.
        let mut monitor = MONITOR_SERVICE_SPEC;
        monitor.grants = &[Grant::Console, Grant::GraphicsAppRole, Grant::AppState];
        let other = monitor.app_state_directory().unwrap();
        assert_ne!(Some(other), documents);
        assert_eq!(other, app_state_directory_id(MONITOR_SERVICE_ID.0));
        let both = page(
            5,
            NO_CONSOLE,
            Folders {
                directory: Some((0x49, DOCUMENTS_DIRECTORY_ID)),
                state: Some((0x4A, other)),
                apps: None,
            },
            LAUNCH_TIER_Q1,
            0,
        );
        assert_eq!(both.home(), Some((0x49, DOCUMENTS_DIRECTORY_ID)));
        assert_eq!(both.app_state(), Some((0x4A, other)));
    }

    /// #447: the apps folder has page fields of its own, beside home's, and only the native
    /// shell rows hold the grant that fills them.
    #[test]
    fn only_the_installer_grant_names_the_apps_folder() {
        use clean_slate_native_abi::apps::APPS_DIRECTORY_ID;
        use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
        use clean_slate_service_fixtures::manifest::{
            DOCUMENTS_SERVICE_SPEC, MONITOR_SERVICE_SPEC, PLAYGROUND_SERVICE_SPEC,
            SYSTEM_SHELL_SPEC, TERMINAL_SERVICE_SPEC, TERMINAL_SHELL_SPEC,
        };
        let shell = page(
            5,
            NO_CONSOLE,
            Folders {
                directory: Some((0x48, HOME_DIRECTORY_ID)),
                state: None,
                apps: Some((0x4B, APPS_DIRECTORY_ID)),
            },
            LAUNCH_TIER_Q1,
            0,
        );
        assert_eq!(shell.home(), Some((0x48, HOME_DIRECTORY_ID)));
        assert_eq!(shell.apps(), Some((0x4B, APPS_DIRECTORY_ID)));
        assert_eq!(shell.app_state(), None);
        for spec in [SYSTEM_SHELL_SPEC, TERMINAL_SHELL_SPEC] {
            assert!(spec.grants(Grant::AppInstaller));
        }
        for spec in [
            DOCUMENTS_SERVICE_SPEC,
            MONITOR_SERVICE_SPEC,
            PLAYGROUND_SERVICE_SPEC,
            TERMINAL_SERVICE_SPEC,
        ] {
            assert!(!spec.grants(Grant::AppInstaller), "{:#x}", spec.id.0);
        }
    }

    /// #448: the desktop shell's apps handle is names only (no `READ`, no `WRITE`), it is the
    /// only row that holds that grant, and no row holds it beside the installer grant.
    #[test]
    fn only_the_desktop_shell_holds_the_names_only_apps_grant() {
        use clean_slate_capability::Rights;
        use clean_slate_service_fixtures::manifest::{
            DESKTOP_SHELL_SERVICE_SPEC, SYSTEM_TERMINAL_DESKTOP_MANIFEST,
        };
        assert!(DESKTOP_SHELL_SERVICE_SPEC.grants(Grant::AppNames));
        assert!(!DESKTOP_SHELL_SERVICE_SPEC.grants(Grant::AppInstaller));
        for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
            assert_eq!(
                spec.grants(Grant::AppNames),
                spec.id == SHELL_SERVICE_ID,
                "{:#x}",
                spec.id.0
            );
            assert!(!(spec.grants(Grant::AppNames) && spec.grants(Grant::AppInstaller)));
        }
        assert_eq!(APP_NAMES_RIGHTS, Rights::INSPECT.union(Rights::DIRECTORY));
        assert!(!APP_NAMES_RIGHTS.contains(Rights::READ));
        assert!(!APP_NAMES_RIGHTS.contains(Rights::WRITE));
        assert!(!APP_NAMES_RIGHTS.contains(Rights::DELEGATE));
    }

    #[test]
    fn the_boot_option_picks_the_tier() {
        assert_eq!(tier_for_mode(DESKTOP_MODE_FRAMEBUFFER), LAUNCH_TIER_Q0);
        assert_eq!(tier_for_mode(DESKTOP_MODE_VIRTIO_GPU), LAUNCH_TIER_Q1);
        assert_eq!(tier_for_mode(DESKTOP_MODE_OFF), LAUNCH_TIER_Q1);
    }

    #[test]
    fn only_the_hooks_build_asks_for_per_input_lines() {
        assert_eq!(
            row_flags() & LAUNCH_FLAG_INPUT_TRACE != 0,
            cfg!(feature = "system-test-hooks")
        );
    }
}
