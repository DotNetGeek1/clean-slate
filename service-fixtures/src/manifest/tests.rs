//! The manifest's host tests.

use super::table::{grant_supported_by_image, grants_directory_before};
use super::*;
use crate::init_bootstrap::{DESKTOP_MODE_FRAMEBUFFER, DESKTOP_MODE_VIRTIO_GPU};
use crate::STORAGE_SERVICE_MODE_PERSISTENCE;
use crate::{
    AUDIT_SERVICE_ID, COMPOSITOR_SERVICE_ID, CONSOLE_SERVICE_ID, DESKTOP_SHELL_SERVICE_ID,
    DOCUMENTS_SERVICE_ID, FILE_PICKER_SERVICE_ID, HOSTILE_SERVICE_ID, MONITOR_SERVICE_ID,
    NETWORK_SERVICE_ID, NETWORK_SERVICE_MODE_ACCEPTANCE, PLAYGROUND_SERVICE_ID,
    SETTINGS_APPLY_SERVICE_ID, SETTINGS_SERVICE_ID, STORAGE_SERVICE_ID,
    STORAGE_SERVICE_MODE_OBJECT_SERVICE, SYSTEM_SHELL_SERVICE_ID, TERMINAL_SERVICE_ID,
    TERMINAL_SHELL_SERVICE_ID,
};
use clean_slate_capability::{HOLDER_SLOT_QUOTA, MAX_SLOT_ALLOWANCE};
use clean_slate_graphics::limits::MAX_REGISTERED_BUFFERS;
use clean_slate_native_abi::memory::NATIVE_MEMORY_MAX_BUDGET_PAGES;
use clean_slate_service_lifecycle::ServiceId;

/// The BusyBox serial shell row's image and authority, built here so the checks that need a
/// Linux row run without the `linux-personality` feature too.
const LINUX_SHELL_ROW: ServiceSpec = ServiceSpec {
    image: ServiceImage::LinuxShell,
    grants: &[
        Grant::Console,
        Grant::ConsoleInput,
        Grant::TmpObjects,
        Grant::NetworkClient,
        Grant::ConsoleClient,
    ],
    memory_pages: 0,
    ..SYSTEM_SHELL_SPEC
};

const fn row(id: u32, image: ServiceImage, grants: &'static [Grant]) -> ServiceSpec {
    ServiceSpec {
        id: ServiceId(id),
        image,
        mode: 0,
        grants,
        restart: RestartSpec::Never,
        depends_on: &[],
        slot_allowance: None,
        memory_pages: 0,
        launch_name: None,
        start: Start::AtBoot,
        liveness: Liveness::Off,
    }
}

#[test]
fn only_the_console_row_declares_a_liveness_period() {
    for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
        let expected = (spec.id == CONSOLE_SERVICE_ID).then_some(CONSOLE_LIVENESS_PERIOD_NS);
        assert_eq!(spec.liveness.period_ns(), expected, "{:?}", spec.id);
    }
}

#[test]
fn a_liveness_period_must_be_long_enough_and_on_a_native_row() {
    let mut spec = row(7, ServiceImage::Console, &[]);
    spec.liveness = Liveness::Period {
        period_ns: MIN_LIVENESS_PERIOD_NS,
    };
    assert_eq!(validate_manifest(&[spec]), Ok(()));
    spec.liveness = Liveness::Period {
        period_ns: MIN_LIVENESS_PERIOD_NS - 1,
    };
    assert_eq!(
        validate_manifest(&[spec]),
        Err(ManifestError::LivenessOutOfRange { row: 0 })
    );
    let mut linux = row(7, ServiceImage::LinuxShell, &[]);
    linux.liveness = Liveness::Period {
        period_ns: CONSOLE_LIVENESS_PERIOD_NS,
    };
    assert_eq!(
        validate_manifest(&[linux]),
        Err(ManifestError::LivenessOutOfRange { row: 0 })
    );
}

#[test]
fn only_the_compositor_row_carries_a_slot_allowance() {
    for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
        let expected = (spec.id == COMPOSITOR_SERVICE_ID).then_some(24);
        assert_eq!(spec.slot_allowance, expected, "{:?}", spec.id);
    }
    assert_eq!(
        COMPOSITOR_SLOT_ALLOWANCE,
        COMPOSITOR_SERVICE_SPEC.grants.len() + MAX_REGISTERED_BUFFERS + 4
    );
}

#[test]
fn the_native_apps_have_a_heap_and_nothing_else_does() {
    // One heap chunk (`clean_slate_runtime::heap::CHUNK_PAGES`).
    const CHUNK_PAGES: u64 = 16;
    for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
        let app = [
            DESKTOP_SHELL_SERVICE_ID,
            PLAYGROUND_SERVICE_ID,
            TERMINAL_SERVICE_ID,
            SYSTEM_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID,
            DOCUMENTS_SERVICE_ID,
            SETTINGS_SERVICE_ID,
            SETTINGS_APPLY_SERVICE_ID,
            FILE_PICKER_SERVICE_ID,
        ]
        .contains(&spec.id);
        if app {
            assert!(spec.memory_pages >= CHUNK_PAGES, "{:?}", spec.id);
        } else {
            assert_eq!(spec.memory_pages, 0, "{:?}", spec.id);
        }
    }
    assert_eq!(validate_manifest(SYSTEM_TERMINAL_DESKTOP_MANIFEST), Ok(()));
}

#[test]
fn validation_bounds_each_memory_budget() {
    let mut spec = row(7, ServiceImage::Playground, &[]);
    spec.memory_pages = NATIVE_MEMORY_MAX_BUDGET_PAGES;
    assert_eq!(validate_manifest(&[spec]), Ok(()));
    spec.memory_pages = NATIVE_MEMORY_MAX_BUDGET_PAGES + 1;
    assert_eq!(
        validate_manifest(&[spec]),
        Err(ManifestError::MemoryBudgetOutOfRange { row: 0 })
    );
    let mut linux = row(7, ServiceImage::LinuxShell, &[]);
    linux.memory_pages = 1;
    assert_eq!(
        validate_manifest(&[linux]),
        Err(ManifestError::MemoryBudgetOutOfRange { row: 0 })
    );
}

#[test]
fn validation_bounds_each_slot_allowance() {
    for refused in [0, HOLDER_SLOT_QUOTA, MAX_SLOT_ALLOWANCE + 1] {
        let mut spec = row(7, ServiceImage::ImmediateExit, &[]);
        spec.slot_allowance = Some(refused);
        assert_eq!(
            validate_manifest(&[spec]),
            Err(ManifestError::SlotAllowanceOutOfRange { row: 0 }),
            "{refused}"
        );
    }
    let mut spec = row(7, ServiceImage::ImmediateExit, &[]);
    spec.slot_allowance = Some(MAX_SLOT_ALLOWANCE);
    assert_eq!(validate_manifest(&[spec]), Ok(()));
}

#[test]
fn validation_bounds_the_allowances_together() {
    let rows: Vec<ServiceSpec> = (1..=5)
        .map(|id| {
            let mut spec = row(id, ServiceImage::ImmediateExit, &[]);
            spec.slot_allowance = Some(MAX_SLOT_ALLOWANCE);
            spec
        })
        .collect();
    assert_eq!(validate_manifest(&rows[..4]), Ok(()));
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::SlotAllowancesExceedTable { row: 4 }),
        "five rows of 32 exceed the 128-slot table"
    );
}

#[test]
fn system_manifest_declares_storage_network_console_shell_then_audit() {
    let ids: Vec<u32> = SYSTEM_MANIFEST.iter().map(|spec| spec.id.0).collect();
    assert_eq!(ids, [0x5100, 0x5200, 0x5600, 0x5400, 0x5500]);
    assert_eq!(validate_manifest(SYSTEM_MANIFEST), Ok(()));
}

#[test]
fn the_audit_row_reads_the_log_prints_and_persists_and_depends_on_storage() {
    let audit = find_service(SYSTEM_MANIFEST, AUDIT_SERVICE_ID).unwrap();
    assert_eq!(audit.image, ServiceImage::Audit);
    assert_eq!(
        audit.grants,
        [
            Grant::AuditReader,
            Grant::Console,
            Grant::AuditStore,
            Grant::LedgerService
        ]
    );
    assert_eq!(audit.depends_on, [STORAGE_SERVICE_ID]);
    assert_eq!(audit.restart, STORAGE_SERVICE_SPEC.restart);
    assert_eq!(audit.slot_allowance, None);
    assert!(!ServiceImage::Audit.is_linux());
    assert!(!ServiceImage::Audit.is_desktop());
    assert!(SYSTEM_MANIFEST
        .iter()
        .filter(|spec| spec.id != AUDIT_SERVICE_ID)
        .all(|spec| !spec.grants(Grant::AuditReader)));
}

/// #410: only the audit image serves the ledger, once per manifest, and only native
/// apps (not the system services, not Linux rows) may read it.
#[test]
fn the_ledger_is_served_by_the_audit_row_and_read_by_native_apps() {
    assert!(SYSTEM_MANIFEST
        .iter()
        .chain(SYSTEM_DESKTOP_MANIFEST)
        .filter(|spec| spec.grants(Grant::LedgerService))
        .all(|spec| spec.image == ServiceImage::Audit));
    for image in [
        ServiceImage::Monitor,
        ServiceImage::NativeShell,
        ServiceImage::Playground,
    ] {
        assert!(
            grant_supported_by_image(Grant::LedgerReader, image),
            "{image:?}"
        );
        assert!(
            !grant_supported_by_image(Grant::LedgerService, image),
            "{image:?}"
        );
    }
    for image in [
        ServiceImage::Audit,
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::Console,
        ServiceImage::LinuxShell,
    ] {
        assert!(
            !grant_supported_by_image(Grant::LedgerReader, image),
            "{image:?}"
        );
    }
    let mut second = AUDIT_SERVICE_SPEC;
    second.id = ServiceId(0x5501);
    second.grants = &[Grant::Console, Grant::LedgerService];
    let rows = [STORAGE_SERVICE_SPEC, AUDIT_SERVICE_SPEC, second];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::DuplicateExclusiveGrant { row: 2 })
    );
}

#[test]
fn only_the_audit_image_may_read_the_log_and_it_holds_nothing_else_native() {
    for image in [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::LinuxShell,
        ServiceImage::Compositor,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::M6Fixture,
    ] {
        let rows = [row(7, image, &[Grant::AuditReader])];
        assert_eq!(
            validate_manifest(&rows),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 }),
            "{image:?}"
        );
    }
    for grant in [
        Grant::BlockDevice,
        Grant::NetworkService,
        Grant::ObjectServiceRole,
        Grant::ConsoleInput,
        Grant::TmpObjects,
        Grant::NetworkClient,
        Grant::GraphicsPort,
        Grant::DisplayPresenter,
        Grant::InputSeat,
        Grant::GraphicsShellRole,
        Grant::GraphicsAppRole,
    ] {
        assert!(
            !grant_supported_by_image(grant, ServiceImage::Audit),
            "{grant:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::Console,
        ServiceImage::Audit
    ));
    assert!(grant_supported_by_image(
        Grant::AuditReader,
        ServiceImage::Audit
    ));
}

#[cfg(feature = "linux-personality")]
#[test]
fn shell_row_holds_console_stdin_tmp_network_and_console_client_and_waits_for_storage_and_console()
{
    assert_eq!(LINUX_SHELL_ROW, BUSYBOX_SHELL_SPEC);
    let shell = find_service(BUSYBOX_SYSTEM_MANIFEST, SYSTEM_SHELL_SERVICE_ID).unwrap();
    assert_eq!(shell.image, ServiceImage::LinuxShell);
    assert_eq!(shell.mode, 0);
    assert_eq!(
        shell.grants,
        [
            Grant::Console,
            Grant::ConsoleInput,
            Grant::TmpObjects,
            Grant::NetworkClient,
            Grant::ConsoleClient
        ]
    );
    assert_eq!(shell.depends_on, [STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID]);
    assert_eq!(
        shell.restart,
        RestartSpec::OnExitUntilUnready {
            max_attempts: 3,
            backoff_base_ns: 1_000_000_000,
            initial_delay_ns: 500_000_000,
        }
    );
}

#[test]
fn validation_rejects_linux_grants_outside_linux_rows() {
    for grants in [
        &[Grant::Console] as &'static [Grant],
        &[Grant::TmpObjects],
        &[Grant::NetworkClient],
    ] {
        let rows = [row(7, ServiceImage::Network, grants)];
        assert_eq!(
            validate_manifest(&rows),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 })
        );
    }
    let stdin = [row(
        7,
        ServiceImage::Storage,
        &[Grant::Console, Grant::ConsoleInput],
    )];
    assert_eq!(
        validate_manifest(&stdin),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
}

#[test]
fn validation_rejects_native_grants_on_linux_rows() {
    for grants in [
        &[Grant::BlockDevice] as &'static [Grant],
        &[Grant::NetworkService],
        &[Grant::ObjectServiceRole],
    ] {
        let rows = [row(7, ServiceImage::LinuxShell, grants)];
        assert_eq!(
            validate_manifest(&rows),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 })
        );
    }
}

#[test]
fn validation_requires_console_before_console_input() {
    let missing = [row(7, ServiceImage::LinuxShell, &[Grant::ConsoleInput])];
    assert_eq!(
        validate_manifest(&missing),
        Err(ManifestError::ConsoleInputWithoutConsole { row: 0 })
    );
    let reversed = [row(
        7,
        ServiceImage::LinuxShell,
        &[Grant::ConsoleInput, Grant::Console],
    )];
    assert_eq!(
        validate_manifest(&reversed),
        Err(ManifestError::ConsoleInputWithoutConsole { row: 0 })
    );
    let ordered = [row(
        7,
        ServiceImage::LinuxShell,
        &[Grant::Console, Grant::ConsoleInput],
    )];
    assert_eq!(validate_manifest(&ordered), Ok(()));
}

#[test]
fn network_stats_needs_the_native_client_before_it() {
    let alone = [row(7, ServiceImage::NetProbe, &[Grant::NetworkStats])];
    assert_eq!(
        validate_manifest(&alone),
        Err(ManifestError::NetworkStatsWithoutClient { row: 0 })
    );
    let reversed = [row(
        7,
        ServiceImage::NetProbe,
        &[Grant::NetworkStats, Grant::NativeNetworkClient],
    )];
    assert_eq!(
        validate_manifest(&reversed),
        Err(ManifestError::NetworkStatsWithoutClient { row: 0 })
    );
    let linux = [row(
        7,
        ServiceImage::LinuxShell,
        &[Grant::NetworkClient, Grant::NetworkStats],
    )];
    assert_eq!(
        validate_manifest(&linux),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
    let ordered = [row(
        7,
        ServiceImage::NetProbe,
        &[Grant::NativeNetworkClient, Grant::NetworkStats],
    )];
    assert_eq!(validate_manifest(&ordered), Ok(()));
}

/// #459: only the native shell and the file picker may hand a file over, and each needs home
/// (where the file comes from) and the launcher (the start) before the grant.
#[test]
fn open_with_needs_home_and_the_launcher_before_it_on_a_shell_or_the_picker() {
    const STORAGE: ServiceSpec = STORAGE_SERVICE_SPEC;
    let shell = |grants: &'static [Grant]| ServiceSpec {
        depends_on: &[STORAGE_SERVICE_ID],
        ..row(7, ServiceImage::NativeShell, grants)
    };
    for grants in [
        &[Grant::OpenWith][..],
        &[Grant::HomeDirectory, Grant::OpenWith],
        &[Grant::LauncherClient, Grant::OpenWith],
        &[Grant::OpenWith, Grant::HomeDirectory, Grant::LauncherClient],
        &[Grant::HomeDirectory, Grant::OpenWith, Grant::LauncherClient],
    ] {
        assert_eq!(
            validate_manifest(&[STORAGE, shell(grants)]),
            Err(ManifestError::OpenWithWithoutHomeAndLauncher { row: 1 }),
            "{grants:?}"
        );
    }
    assert_eq!(
        validate_manifest(&[
            STORAGE,
            shell(&[Grant::HomeDirectory, Grant::LauncherClient, Grant::OpenWith])
        ]),
        Ok(())
    );
    for image in [
        ServiceImage::Documents,
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Settings,
        ServiceImage::DesktopShell,
        ServiceImage::Hostile,
        ServiceImage::NetProbe,
    ] {
        assert!(
            !grant_supported_by_image(Grant::OpenWith, image),
            "{image:?}"
        );
    }
    for image in [ServiceImage::NativeShell, ServiceImage::FilePicker] {
        assert!(grant_supported_by_image(Grant::OpenWith, image));
    }
    // The rows that hold it in the shipped manifest: the two native shells and the picker.
    let holders: Vec<ServiceId> = SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .filter(|spec| spec.grants(Grant::OpenWith))
        .map(|spec| spec.id)
        .collect();
    assert_eq!(
        holders,
        [
            SYSTEM_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID,
            FILE_PICKER_SERVICE_ID
        ]
    );
}

/// #600: the `START_WITH`-only launcher grant belongs to the file picker alone, which may
/// hand a file over with it in place of the full client grant; the shells and the rail keep
/// the full one, and nothing else holds either.
#[test]
fn the_start_with_launcher_grant_is_the_pickers_alone() {
    const STORAGE: ServiceSpec = STORAGE_SERVICE_SPEC;
    for image in [
        ServiceImage::NativeShell,
        ServiceImage::DesktopShell,
        ServiceImage::Documents,
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Settings,
        ServiceImage::Hostile,
        ServiceImage::NetProbe,
        ServiceImage::LinuxShell,
    ] {
        assert!(
            !grant_supported_by_image(Grant::LauncherStartWith, image),
            "{image:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::LauncherStartWith,
        ServiceImage::FilePicker
    ));
    for image in [ServiceImage::NativeShell, ServiceImage::DesktopShell] {
        assert!(grant_supported_by_image(Grant::LauncherClient, image));
    }
    // Open-with rides on it as on the full grant, and needs it first.
    let picker = |grants: &'static [Grant]| ServiceSpec {
        grants,
        ..FILE_PICKER_SERVICE_SPEC
    };
    let rows = |spec| [STORAGE, COMPOSITOR_SERVICE_SPEC, spec];
    assert_eq!(
        validate_manifest(&rows(picker(&[
            Grant::HomeDirectory,
            Grant::OpenWith,
            Grant::LauncherStartWith
        ]))),
        Err(ManifestError::OpenWithWithoutHomeAndLauncher { row: 2 })
    );
    assert_eq!(
        validate_manifest(&rows(picker(&[Grant::HomeDirectory, Grant::OpenWith]))),
        Err(ManifestError::OpenWithWithoutHomeAndLauncher { row: 2 })
    );
    assert_eq!(
        validate_manifest(&rows(picker(&[
            Grant::HomeDirectory,
            Grant::LauncherStartWith,
            Grant::OpenWith
        ]))),
        Ok(())
    );
    // The shipped desktop: the shells and the rail hold the full grant, the picker the
    // narrow one.
    let holders = |grant| -> Vec<ServiceId> {
        SYSTEM_TERMINAL_DESKTOP_MANIFEST
            .iter()
            .filter(|spec| spec.grants(grant))
            .map(|spec| spec.id)
            .collect()
    };
    assert_eq!(
        holders(Grant::LauncherClient),
        [
            SYSTEM_SHELL_SERVICE_ID,
            DESKTOP_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID
        ]
    );
    assert_eq!(holders(Grant::LauncherStartWith), [FILE_PICKER_SERVICE_ID]);
}

/// #624: clearing kept ledger names is the native shells' alone. Every holder of the reader
/// grant is listed, so a new reader is a decision; the monitor reads and never clears.
#[test]
fn only_the_native_shells_may_clear_the_ledgers_kept_names() {
    let holders = |grant| -> Vec<ServiceId> {
        SYSTEM_TERMINAL_DESKTOP_MANIFEST
            .iter()
            .chain(SYSTEM_MANIFEST)
            .chain(SYSTEM_DESKTOP_MANIFEST)
            .filter(|spec| spec.grants(grant))
            .map(|spec| spec.id)
            .fold(Vec::new(), |mut ids, id| {
                if !ids.contains(&id) {
                    ids.push(id);
                }
                ids
            })
    };
    assert_eq!(
        holders(Grant::LedgerClearer),
        [SYSTEM_SHELL_SERVICE_ID, TERMINAL_SHELL_SERVICE_ID]
    );
    assert_eq!(
        holders(Grant::LedgerReader),
        [
            SYSTEM_SHELL_SERVICE_ID,
            TERMINAL_SHELL_SERVICE_ID,
            MONITOR_SERVICE_ID
        ]
    );
    for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .chain(SYSTEM_MANIFEST)
        .chain(SYSTEM_DESKTOP_MANIFEST)
    {
        assert_eq!(
            spec.grants(Grant::LedgerClearer),
            spec.image == ServiceImage::NativeShell && spec.grants(Grant::LedgerReader),
            "{:?}",
            spec.id
        );
    }
    for image in [
        ServiceImage::Monitor,
        ServiceImage::Playground,
        ServiceImage::Documents,
        ServiceImage::Settings,
        ServiceImage::FilePicker,
        ServiceImage::DesktopShell,
        ServiceImage::Terminal,
        ServiceImage::Hostile,
        ServiceImage::Audit,
        ServiceImage::Storage,
        ServiceImage::LinuxShell,
    ] {
        assert!(
            !grant_supported_by_image(Grant::LedgerClearer, image),
            "{image:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::LedgerClearer,
        ServiceImage::NativeShell
    ));
    let alone = [row(7, ServiceImage::NativeShell, &[Grant::LedgerClearer])];
    assert_eq!(
        validate_manifest(&alone),
        Err(ManifestError::LedgerClearerWithoutReader { row: 0 })
    );
    let reversed = [row(
        7,
        ServiceImage::NativeShell,
        &[Grant::LedgerClearer, Grant::LedgerReader],
    )];
    assert_eq!(
        validate_manifest(&reversed),
        Err(ManifestError::LedgerClearerWithoutReader { row: 0 })
    );
    let monitor = [row(
        7,
        ServiceImage::Monitor,
        &[Grant::LedgerReader, Grant::LedgerClearer],
    )];
    assert!(validate_manifest(&monitor).is_err());
}

#[test]
fn launcher_power_needs_the_launcher_client_before_it() {
    let alone = [row(7, ServiceImage::NativeShell, &[Grant::LauncherPower])];
    assert_eq!(
        validate_manifest(&alone),
        Err(ManifestError::LauncherPowerWithoutClient { row: 0 })
    );
    let reversed = [row(
        7,
        ServiceImage::NativeShell,
        &[Grant::LauncherPower, Grant::LauncherClient],
    )];
    assert_eq!(
        validate_manifest(&reversed),
        Err(ManifestError::LauncherPowerWithoutClient { row: 0 })
    );
    let app = [row(
        7,
        ServiceImage::NetProbe,
        &[Grant::LauncherClient, Grant::LauncherPower],
    )];
    assert_eq!(
        validate_manifest(&app),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
    let ordered = [row(
        7,
        ServiceImage::NativeShell,
        &[Grant::LauncherClient, Grant::LauncherPower],
    )];
    assert_eq!(validate_manifest(&ordered), Ok(()));
}

#[test]
fn system_observer_is_native_only() {
    let native = [row(7, ServiceImage::NetProbe, &[Grant::SystemObserver])];
    assert_eq!(validate_manifest(&native), Ok(()));
    let linux = [row(7, ServiceImage::LinuxShell, &[Grant::SystemObserver])];
    assert_eq!(
        validate_manifest(&linux),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
}

#[test]
fn process_names_prefer_the_launch_name() {
    assert_eq!(TERMINAL_SERVICE_SPEC.process_name(), "terminal");
    assert_eq!(COMPOSITOR_SERVICE_SPEC.process_name(), "compositor");
    #[cfg(feature = "linux-personality")]
    assert_eq!(BUSYBOX_TERMINAL_SHELL_SPEC.process_name(), "shell");
    assert_eq!(TERMINAL_SHELL_SPEC.process_name(), "nsh");
    for spec in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
        let name = spec.process_name();
        assert!(
            !name.is_empty() && name.len() <= clean_slate_native_abi::resources::PROCESS_NAME_MAX
        );
    }
}

#[test]
fn only_the_linux_images_are_linux() {
    assert!(ServiceImage::LinuxShell.is_linux());
    assert!(ServiceImage::LinuxHello.is_linux());
    assert!(!ServiceImage::Storage.is_linux());
    assert!(!ServiceImage::Network.is_linux());
}

#[test]
fn system_rows_carry_the_modes_and_grants_lanes_use_today() {
    let storage = find_service(SYSTEM_MANIFEST, STORAGE_SERVICE_ID).unwrap();
    assert_eq!(storage.image, ServiceImage::Storage);
    assert_eq!(storage.mode, STORAGE_SERVICE_MODE_OBJECT_SERVICE);
    assert_eq!(
        storage.grants,
        [Grant::BlockDevice, Grant::ObjectServiceRole]
    );

    let network = find_service(SYSTEM_MANIFEST, NETWORK_SERVICE_ID).unwrap();
    assert_eq!(network.image, ServiceImage::Network);
    assert_eq!(network.mode, NETWORK_SERVICE_MODE_ACCEPTANCE);
    assert_eq!(network.grants, [Grant::NetworkService]);
    assert_eq!(network.depends_on, [STORAGE_SERVICE_ID]);
    assert!(storage.depends_on.is_empty());
}

#[test]
fn native_system_rows_restart_three_times_two_seconds_apart() {
    for spec in [STORAGE_SERVICE_SPEC, NETWORK_SERVICE_SPEC] {
        assert_eq!(
            spec.restart,
            RestartSpec::OnFailure {
                max_attempts: 3,
                backoff_base_ns: 2_000_000_000,
                initial_delay_ns: 2_000_000_000,
            }
        );
    }
}

#[test]
fn unknown_service_has_no_row_and_no_grants() {
    assert_eq!(find_service(SYSTEM_MANIFEST, ServiceId(0x5101)), None);
    assert!(grants_for(SYSTEM_MANIFEST, ServiceId(0x5101)).is_empty());
}

#[test]
fn grants_query_matches_the_row() {
    assert!(STORAGE_SERVICE_SPEC.grants(Grant::BlockDevice));
    assert!(STORAGE_SERVICE_SPEC.grants(Grant::ObjectServiceRole));
    assert!(!STORAGE_SERVICE_SPEC.grants(Grant::NetworkService));
    assert!(NETWORK_SERVICE_SPEC.grants(Grant::NetworkService));
    assert!(!NETWORK_SERVICE_SPEC.grants(Grant::BlockDevice));
}

#[test]
fn validation_rejects_zero_and_duplicate_ids() {
    let zero = [row(0, ServiceImage::ImmediateExit, &[])];
    assert_eq!(
        validate_manifest(&zero),
        Err(ManifestError::ZeroServiceId { row: 0 })
    );
    let duplicate = [
        row(7, ServiceImage::ImmediateExit, &[]),
        row(7, ServiceImage::ImmediateExit, &[]),
    ];
    assert_eq!(
        validate_manifest(&duplicate),
        Err(ManifestError::DuplicateServiceId { row: 1 })
    );
}

#[test]
fn validation_rejects_duplicate_grant() {
    let rows = [row(
        7,
        ServiceImage::Storage,
        &[Grant::BlockDevice, Grant::BlockDevice],
    )];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::DuplicateGrant { row: 0 })
    );
}

#[test]
fn validation_rejects_object_role_outside_storage_image() {
    let rows = [row(7, ServiceImage::Network, &[Grant::ObjectServiceRole])];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
}

#[test]
fn validation_rejects_object_role_without_object_service_mode() {
    let mut role_only = row(7, ServiceImage::Storage, &[Grant::ObjectServiceRole]);
    role_only.mode = STORAGE_SERVICE_MODE_PERSISTENCE;
    assert_eq!(
        validate_manifest(&[role_only]),
        Err(ManifestError::ObjectServiceRoleModeMismatch { row: 0 })
    );
}

#[test]
fn validation_rejects_object_service_mode_without_object_role() {
    let mut mode_only = row(7, ServiceImage::Storage, &[Grant::BlockDevice]);
    mode_only.mode = STORAGE_SERVICE_MODE_OBJECT_SERVICE;
    assert_eq!(
        validate_manifest(&[mode_only]),
        Err(ManifestError::ObjectServiceRoleModeMismatch { row: 0 })
    );
    mode_only.grants = &[Grant::BlockDevice, Grant::ObjectServiceRole];
    assert_eq!(validate_manifest(&[mode_only]), Ok(()));
}

#[test]
fn validation_requires_dependencies_to_come_first() {
    let mut later = row(8, ServiceImage::ImmediateExit, &[]);
    later.depends_on = &[ServiceId(7)];
    let ordered = [row(7, ServiceImage::ImmediateExit, &[]), later];
    assert_eq!(validate_manifest(&ordered), Ok(()));
    let reversed = [later, row(7, ServiceImage::ImmediateExit, &[])];
    assert_eq!(
        validate_manifest(&reversed),
        Err(ManifestError::DependencyNotEarlier { row: 0 })
    );
    let mut itself = row(9, ServiceImage::ImmediateExit, &[]);
    itself.depends_on = &[ServiceId(9)];
    assert_eq!(
        validate_manifest(&[itself]),
        Err(ManifestError::DependencyNotEarlier { row: 0 })
    );
}

#[test]
fn row_without_grants_is_valid() {
    let rows = [row(7, ServiceImage::Storage, &[])];
    assert_eq!(validate_manifest(&rows), Ok(()));
    assert!(grants_for(&rows, ServiceId(7)).is_empty());
}

#[test]
fn desktop_manifest_is_the_system_rows_then_compositor_shell_app() {
    let ids: Vec<u32> = SYSTEM_DESKTOP_MANIFEST
        .iter()
        .map(|spec| spec.id.0)
        .collect();
    assert_eq!(
        ids,
        [0x5100, 0x5200, 0x5600, 0x5400, 0x5500, 0x5300, 0x5301, 0x5302]
    );
    assert_eq!(SYSTEM_DESKTOP_MANIFEST[..5], *SYSTEM_MANIFEST);
    assert_eq!(validate_manifest(SYSTEM_DESKTOP_MANIFEST), Ok(()));
}

#[test]
fn the_terminal_desktop_is_the_desktop_then_the_terminal_shell_and_terminal() {
    assert_eq!(
        SYSTEM_TERMINAL_DESKTOP_MANIFEST[..SYSTEM_DESKTOP_MANIFEST.len()],
        *SYSTEM_DESKTOP_MANIFEST
    );
    let ids: Vec<u32> = SYSTEM_TERMINAL_DESKTOP_MANIFEST[SYSTEM_DESKTOP_MANIFEST.len()..]
        .iter()
        .map(|spec| spec.id.0)
        .collect();
    assert_eq!(
        ids,
        [0x5401, 0x5303, 0x5306, 0x5304, 0x5305, 0x5309, 0x5307, 0x5308]
    );
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, TERMINAL_SERVICE_ID).is_none());
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, MONITOR_SERVICE_ID).is_none());
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, DOCUMENTS_SERVICE_ID).is_none());
    use crate::init_bootstrap::{DESKTOP_MODE_OFF, DESKTOP_MODE_TERMINAL};
    for tier in [DESKTOP_MODE_FRAMEBUFFER, DESKTOP_MODE_VIRTIO_GPU] {
        assert_eq!(manifest_for(tier), SYSTEM_DESKTOP_MANIFEST);
        assert_eq!(
            manifest_for(tier | DESKTOP_MODE_TERMINAL),
            SYSTEM_TERMINAL_DESKTOP_MANIFEST
        );
    }
    assert_eq!(
        manifest_for(DESKTOP_MODE_OFF | DESKTOP_MODE_TERMINAL),
        SYSTEM_MANIFEST
    );
}

/// #441: without the Linux personality there are no BusyBox rows, so the BusyBox bit selects
/// the same profile's native manifest.
#[cfg(not(feature = "linux-personality"))]
#[test]
fn without_the_linux_personality_the_busybox_bit_is_ignored() {
    use crate::init_bootstrap::{DESKTOP_MODE_BUSYBOX, DESKTOP_MODE_OFF, DESKTOP_MODE_TERMINAL};
    assert_eq!(
        manifest_for(DESKTOP_MODE_OFF | DESKTOP_MODE_BUSYBOX),
        SYSTEM_MANIFEST
    );
    for tier in [DESKTOP_MODE_FRAMEBUFFER, DESKTOP_MODE_VIRTIO_GPU] {
        assert_eq!(
            manifest_for(tier | DESKTOP_MODE_TERMINAL | DESKTOP_MODE_BUSYBOX),
            SYSTEM_TERMINAL_DESKTOP_MANIFEST
        );
        assert_eq!(
            manifest_for(tier | DESKTOP_MODE_BUSYBOX),
            SYSTEM_DESKTOP_MANIFEST
        );
    }
}

#[cfg(feature = "linux-personality")]
#[test]
fn the_busybox_option_swaps_only_the_shell_rows() {
    use crate::init_bootstrap::{DESKTOP_MODE_BUSYBOX, DESKTOP_MODE_OFF, DESKTOP_MODE_TERMINAL};
    assert_eq!(manifest_for(DESKTOP_MODE_OFF), SYSTEM_MANIFEST);
    assert_eq!(manifest_for(DESKTOP_MODE_BUSYBOX), BUSYBOX_SYSTEM_MANIFEST);
    for tier in [DESKTOP_MODE_FRAMEBUFFER, DESKTOP_MODE_VIRTIO_GPU] {
        assert_eq!(
            manifest_for(tier | DESKTOP_MODE_TERMINAL | DESKTOP_MODE_BUSYBOX),
            BUSYBOX_TERMINAL_DESKTOP_MANIFEST
        );
        assert_eq!(
            manifest_for(tier | DESKTOP_MODE_BUSYBOX),
            BUSYBOX_DESKTOP_MANIFEST
        );
    }
    for (native, busybox) in [
        (SYSTEM_MANIFEST, BUSYBOX_SYSTEM_MANIFEST),
        (SYSTEM_DESKTOP_MANIFEST, BUSYBOX_DESKTOP_MANIFEST),
        (
            SYSTEM_TERMINAL_DESKTOP_MANIFEST,
            BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
        ),
    ] {
        assert_eq!(validate_manifest(busybox), Ok(()));
        assert_eq!(native.len(), busybox.len());
        for (native, busybox) in native.iter().zip(busybox) {
            if native.id == SYSTEM_SHELL_SERVICE_ID {
                assert_eq!(native, &SYSTEM_SHELL_SPEC);
                assert_eq!(busybox, &BUSYBOX_SHELL_SPEC);
            } else if native.id == TERMINAL_SHELL_SERVICE_ID {
                assert_eq!(native, &TERMINAL_SHELL_SPEC);
                assert_eq!(busybox, &BUSYBOX_TERMINAL_SHELL_SPEC);
            } else {
                assert_eq!(native, busybox);
            }
        }
    }
}

#[test]
fn the_shell_rows_run_the_native_shell_by_default() {
    for (shell, console, power, name) in [
        (SYSTEM_SHELL_SPEC, Grant::ConsoleClient, false, "shell"),
        (
            TERMINAL_SHELL_SPEC,
            Grant::ConsoleSession,
            true,
            "terminal-shell",
        ),
    ] {
        assert_eq!(shell.image, ServiceImage::NativeShell);
        assert!(!shell.image.is_linux());
        assert!(!shell.image.is_desktop());
        // #389: the shell starts programs in its console; #391: its system and network
        // commands; #390: its file commands in the home directory; #375: only the
        // terminal's shell may shut down or restart; #411: `ledger` reads the privacy ledger;
        // #447: `app` installs, lists and removes packages in the apps folder; #459: `open`
        // hands one home file to an app it starts; #624: `ledger forget` clears kept names.
        let mut want = vec![
            Grant::Console,
            console,
            Grant::NativeSpawn,
            Grant::NativeNetworkClient,
            Grant::LauncherClient,
        ];
        if power {
            want.push(Grant::LauncherPower);
        }
        want.extend([
            Grant::SystemObserver,
            Grant::HomeDirectory,
            Grant::LedgerReader,
            // #624: the person may clear the ledger's kept names from either shell.
            Grant::LedgerClearer,
            Grant::AppInstaller,
            Grant::OpenWith,
        ]);
        assert_eq!(shell.grants, want.as_slice());
        assert_eq!(shell.restart, LINUX_SHELL_ROW.restart);
        assert_eq!(shell.depends_on, LINUX_SHELL_ROW.depends_on);
        assert_eq!(shell.name(), name);
        assert!(shell.memory_pages >= 16);
    }
    // The Linux grants stay on Linux rows.
    for grant in [Grant::ConsoleInput, Grant::TmpObjects, Grant::NetworkClient] {
        assert!(!grant_supported_by_image(grant, ServiceImage::NativeShell));
    }
    assert!(!grant_supported_by_image(
        Grant::ConsoleFrontEnd,
        ServiceImage::NativeShell
    ));
}

#[test]
fn terminal_rows_hold_the_session_grants() {
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
    ];
    for manifest in manifests {
        let shell = find_service(manifest, TERMINAL_SHELL_SERVICE_ID).unwrap();
        assert!(shell.grants(Grant::ConsoleSession));
        assert!(!shell.grants(Grant::ConsoleClient));
        assert_eq!(shell.depends_on, [STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID]);
    }
    let shell = find_service(SYSTEM_TERMINAL_DESKTOP_MANIFEST, TERMINAL_SHELL_SERVICE_ID).unwrap();
    assert_eq!(shell.image, ServiceImage::NativeShell);
    assert_eq!(shell.depends_on, [STORAGE_SERVICE_ID, CONSOLE_SERVICE_ID]);
    let terminal = find_service(SYSTEM_TERMINAL_DESKTOP_MANIFEST, TERMINAL_SERVICE_ID).unwrap();
    assert_eq!(terminal.image, ServiceImage::Terminal);
    assert!(terminal.image.is_desktop());
    assert_eq!(
        terminal.grants,
        [
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::ConsoleFrontEnd
        ]
    );
    assert_eq!(*terminal.depends_on.last().unwrap(), PLAYGROUND_SERVICE_ID);
}

/// Init registers each row's `depends_on` in a fixed-size edge list; a row listing more fails
/// the whole manifest's registration at boot.
#[test]
fn every_row_fits_inits_dependency_list() {
    use clean_slate_service_lifecycle::MAX_INLINE_DEPENDENCIES;
    let native = [
        SYSTEM_MANIFEST,
        SYSTEM_DESKTOP_MANIFEST,
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
    ];
    // The BusyBox tables exist only with the Linux personality (#441).
    #[cfg(feature = "linux-personality")]
    let linux = [
        BUSYBOX_SYSTEM_MANIFEST,
        BUSYBOX_DESKTOP_MANIFEST,
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
    ];
    #[cfg(not(feature = "linux-personality"))]
    let linux: [&[ServiceSpec]; 0] = [];
    for manifest in native.into_iter().chain(linux) {
        for row in manifest {
            assert!(
                row.depends_on.len() <= MAX_INLINE_DEPENDENCIES,
                "{:#x}",
                row.id.0
            );
        }
    }
}

/// #464: `Grant::AppState` is for the graphics apps, needs the object service, may sit beside
/// a directory grant, and names a directory keyed by the row's id, so two rows holding it
/// never share one.
#[test]
fn the_app_state_grant_is_the_rows_own_and_needs_the_object_service() {
    use clean_slate_native_abi::directory::{
        app_state_directory_id, app_state_directory_of, DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID,
    };
    for image in [
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Documents,
    ] {
        assert!(
            grant_supported_by_image(Grant::AppState, image),
            "{image:?}"
        );
    }
    for image in [
        ServiceImage::LinuxShell,
        ServiceImage::Storage,
        ServiceImage::Audit,
        ServiceImage::Console,
        ServiceImage::DesktopShell,
        ServiceImage::Compositor,
        ServiceImage::NativeShell,
    ] {
        assert!(
            !grant_supported_by_image(Grant::AppState, image),
            "{image:?}"
        );
    }
    // Not a directory grant: no fixed table, and no clash with one.
    assert_eq!(directory_grant_id(Grant::AppState), None);
    for row in SYSTEM_TERMINAL_DESKTOP_MANIFEST {
        if let Some(state) = row.app_state_directory() {
            assert!(!is_directory_grant_table(state));
            assert_eq!(app_state_directory_of(state), Some(state));
            assert_ne!(state, HOME_DIRECTORY_ID);
        }
    }

    const GRANTS: &[Grant] = &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::ConsoleClient,
        Grant::DocumentsDirectory,
        Grant::AppState,
    ];
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.grants = GRANTS;
    app.depends_on = &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        CONSOLE_SERVICE_ID,
    ];
    let base = [
        STORAGE_SERVICE_SPEC,
        CONSOLE_SERVICE_SPEC,
        COMPOSITOR_SERVICE_SPEC,
        DESKTOP_SHELL_SERVICE_SPEC,
    ];
    let manifest = |app: ServiceSpec| {
        let mut rows = base.to_vec();
        rows.push(app);
        validate_manifest(&rows)
    };
    let mut state_only = app;
    state_only.grants = &[Grant::Console, Grant::GraphicsAppRole, Grant::AppState];
    assert_eq!(
        manifest(state_only),
        Err(ManifestError::DirectoryWithoutStorageDependency { row: 4 })
    );
    app.depends_on = &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        CONSOLE_SERVICE_ID,
        STORAGE_SERVICE_ID,
    ];
    // Beside the Documents grant: the launch page has fields for each.
    assert_eq!(manifest(app), Ok(()));
    assert_eq!(
        app.app_state_directory(),
        Some(app_state_directory_id(PLAYGROUND_SERVICE_ID.0))
    );
    assert_ne!(
        app.app_state_directory(),
        DOCUMENTS_SERVICE_SPEC.app_state_directory()
    );
    assert_ne!(app.app_state_directory(), Some(DOCUMENTS_DIRECTORY_ID));
}

/// #380: the task monitor is a rail app init starts only when asked, with the observer
/// right, the network counters and the network client they need, the ledger reader for its
/// Access view (#411), and nothing else.
#[test]
fn the_monitor_row_is_an_on_request_rail_app_that_observes() {
    let monitor = find_service(SYSTEM_TERMINAL_DESKTOP_MANIFEST, MONITOR_SERVICE_ID).unwrap();
    assert_eq!(monitor.image, ServiceImage::Monitor);
    assert!(monitor.image.is_desktop());
    assert!(!monitor.image.is_linux());
    assert_eq!(monitor.launch_name, Some("monitor"));
    assert_eq!(monitor.process_name(), "monitor");
    assert_eq!(monitor.start, Start::OnRequest);
    assert_eq!(monitor.restart, RestartSpec::Never);
    assert_eq!(
        monitor.grants,
        [
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::NativeNetworkClient,
            Grant::NetworkStats,
            Grant::SystemObserver,
            Grant::LedgerReader,
        ]
    );
    assert!(monitor.is_network_client());
    assert_eq!(monitor.memory_pages, 0, "the monitor has no heap");
    // It, Documents, the hostile fixture's window and Settings are the rows not started at
    // boot.
    let on_request: Vec<u32> = SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .filter(|spec| spec.start == Start::OnRequest)
        .map(|spec| spec.id.0)
        .collect();
    assert_eq!(
        on_request,
        [
            MONITOR_SERVICE_ID.0,
            DOCUMENTS_SERVICE_ID.0,
            HOSTILE_SERVICE_ID.0,
            SETTINGS_SERVICE_ID.0
        ]
    );
}

/// #596: `row_named` finds the one row with the name, never a row without a launch name, and
/// looks at every row whatever the name; `refused_not_listed` refuses the unlisted row alone,
/// and only when the request did not come from the live serial shell.
#[test]
fn row_named_looks_at_every_row_and_the_not_listed_rule_names_only_the_unlisted_row() {
    let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
    for (name, want) in [
        (&b"hostile-window"[..], Some(HOSTILE_SERVICE_ID)),
        (b"documents", Some(DOCUMENTS_SERVICE_ID)),
        (b"no-such-row", None),
        (b"hostile-windox", None),
        (b"hostile-windo", None),
        (b"hostile-window-", None),
        (b"", None),
    ] {
        let mut seen = 0;
        let row = row_named(manifest.iter().inspect(|_| seen += 1), name);
        assert_eq!(row.map(|row| row.id), want, "{name:?}");
        assert_eq!(seen, manifest.len(), "every row is looked at for {name:?}");
    }
    let hostile = row_named(manifest, b"hostile-window");
    let documents = row_named(manifest, b"documents");
    assert!(refused_not_listed(hostile, false));
    assert!(!refused_not_listed(hostile, true));
    for from_starter in [false, true] {
        assert!(!refused_not_listed(documents, from_starter));
        assert!(!refused_not_listed(None, from_starter));
    }
}

/// #480: the hostile fixture's window holds its console line and a graphics connection and
/// nothing else, starts only when asked, and is the one row with a launch name that the
/// launcher does not list (so it is not on the rail).
#[test]
fn the_hostile_window_row_is_unlisted_and_holds_only_a_window() {
    let row = find_service(SYSTEM_TERMINAL_DESKTOP_MANIFEST, HOSTILE_SERVICE_ID)
        .expect("the default desktop has the hostile window's row");
    assert_eq!(row.image, ServiceImage::Hostile);
    assert_eq!(row.grants, [Grant::Console, Grant::GraphicsAppRole]);
    assert_eq!(row.start, Start::OnRequest);
    assert_eq!(row.restart, RestartSpec::Never);
    assert_eq!(row.memory_pages, 0, "no heap");
    assert_eq!(row.launch_name, Some("hostile-window"));
    assert!(!row.listed());
    assert!(!row.is_network_client());
    let unlisted: Vec<u32> = SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .filter(|spec| spec.launch_name.is_some() && !spec.listed())
        .map(|spec| spec.id.0)
        .collect();
    assert_eq!(unlisted, [HOSTILE_SERVICE_ID.0]);
    assert!(SYSTEM_TERMINAL_DESKTOP_MANIFEST
        .iter()
        .filter(|spec| spec.launch_name.is_none())
        .all(|spec| !spec.listed()));
    // Only its image may be unlisted: the same image under another name is still unlisted,
    // and no other image is.
    assert!(!ServiceSpec {
        launch_name: Some("other"),
        ..HOSTILE_SERVICE_SPEC
    }
    .listed());
    assert!(DOCUMENTS_SERVICE_SPEC.listed());
    // It is no desktop row the BusyBox or bare profiles carry.
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, HOSTILE_SERVICE_ID).is_none());
    // GraphicsAppRole is allowed on its image; a storage or network grant is not.
    assert!(grant_supported_by_image(
        Grant::GraphicsAppRole,
        ServiceImage::Hostile
    ));
    for grant in [
        Grant::HomeDirectory,
        Grant::DocumentsDirectory,
        Grant::AppState,
        Grant::GraphicsSettings,
        Grant::LauncherClient,
        Grant::AppInstaller,
    ] {
        assert!(
            !grant_supported_by_image(grant, ServiceImage::Hostile),
            "{grant:?}"
        );
    }
}

/// #415: the Documents app is a rail app init starts only when asked, holding the
/// Documents folder and (#464) its own state directory, nothing else of storage, and no
/// network grant.
#[test]
fn the_documents_row_is_an_on_request_rail_app_with_only_its_folder() {
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
    ];
    for manifest in manifests {
        let documents = find_service(manifest, DOCUMENTS_SERVICE_ID).unwrap();
        assert_eq!(*documents, DOCUMENTS_SERVICE_SPEC);
    }
    let documents = DOCUMENTS_SERVICE_SPEC;
    assert_eq!(documents.image, ServiceImage::Documents);
    assert!(documents.image.is_desktop());
    assert!(!documents.image.is_linux());
    assert_eq!(documents.launch_name, Some("documents"));
    assert_eq!(documents.process_name(), "documents");
    assert_eq!(documents.start, Start::OnRequest);
    assert_eq!(documents.restart, RestartSpec::Never);
    assert_eq!(
        documents.grants,
        [
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::DocumentsDirectory,
            Grant::AppState,
        ]
    );
    assert_eq!(
        documents.app_state_directory(),
        Some(clean_slate_native_abi::directory::app_state_directory_id(
            DOCUMENTS_SERVICE_ID.0
        ))
    );
    assert!(!documents.grants(Grant::HomeDirectory));
    assert!(!documents.is_network_client());
    assert_eq!(
        directory_grant_id(Grant::DocumentsDirectory),
        Some(clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID)
    );
    assert!(documents.depends_on.contains(&STORAGE_SERVICE_ID));
    assert_eq!(documents.memory_pages, DOCUMENTS_MEMORY_PAGES);
    assert!(grant_supported_by_image(
        Grant::DocumentsDirectory,
        ServiceImage::Documents
    ));
    assert!(!grant_supported_by_image(
        Grant::HomeDirectory,
        ServiceImage::Documents
    ));
}

/// #473: the Settings app is a rail app holding the settings right, its console and its own
/// state directory; its boot row reads that directory read-only and holds the same graphics
/// rights. Neither has network, home or Documents.
#[test]
fn the_settings_rows_hold_their_controls_and_one_directory() {
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
    ];
    for manifest in manifests {
        assert_eq!(
            *find_service(manifest, SETTINGS_SERVICE_ID).unwrap(),
            SETTINGS_SERVICE_SPEC
        );
        assert_eq!(
            *find_service(manifest, SETTINGS_APPLY_SERVICE_ID).unwrap(),
            SETTINGS_APPLY_SERVICE_SPEC
        );
        assert_eq!(
            find_launchable(manifest, b"settings").map(|spec| spec.id),
            Some(SETTINGS_SERVICE_ID)
        );
        assert!(find_launchable(manifest, b"settings-apply").is_none());
        // No other row, the file picker (#458) among them, can change the layout or mode.
        for row in manifest.iter() {
            assert_eq!(
                row.grants(Grant::GraphicsSettings),
                row.image == ServiceImage::Settings,
                "{:#x}",
                row.id.0
            );
        }
    }
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, SETTINGS_SERVICE_ID).is_none());
    let settings = SETTINGS_SERVICE_SPEC;
    assert_eq!(settings.image, ServiceImage::Settings);
    assert!(settings.image.is_desktop());
    assert_eq!(settings.launch_name, Some("settings"));
    assert_eq!(settings.name(), "settings");
    assert_eq!(settings.start, Start::OnRequest);
    assert_eq!(
        settings.grants,
        [
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::GraphicsSettings,
            Grant::AppState,
        ]
    );
    assert_eq!(
        settings.app_state_directory(),
        Some(SETTINGS_STATE_DIRECTORY_ID)
    );
    let apply = SETTINGS_APPLY_SERVICE_SPEC;
    assert_eq!(apply.image, ServiceImage::Settings);
    assert_eq!(apply.launch_name, None);
    assert_eq!(apply.name(), "settings-apply");
    assert_eq!(
        apply.start,
        Start::AtBootOnce,
        "#568: it exits once applied"
    );
    assert_eq!(
        apply.grants,
        [
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::GraphicsSettings,
            Grant::SettingsReader,
        ]
    );
    assert_eq!(apply.app_state_directory(), None, "no state of its own");
    for row in [settings, apply] {
        assert!(!row.is_network_client());
        assert!(!row.grants(Grant::HomeDirectory));
        assert!(!row.grants(Grant::DocumentsDirectory));
        assert!(!row.grants(Grant::LedgerReader));
        assert!(row.depends_on.contains(&STORAGE_SERVICE_ID));
        assert!(row.depends_on.contains(&COMPOSITOR_SERVICE_ID));
    }
}

#[test]
fn only_the_settings_image_holds_the_settings_grants_and_in_order() {
    for image in [
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Documents,
        ServiceImage::DesktopShell,
        ServiceImage::Compositor,
        ServiceImage::NativeShell,
    ] {
        assert!(!grant_supported_by_image(Grant::GraphicsSettings, image));
        assert!(!grant_supported_by_image(Grant::SettingsReader, image));
    }
    assert!(grant_supported_by_image(
        Grant::GraphicsSettings,
        ServiceImage::Settings
    ));
    let base = &SYSTEM_TERMINAL_DESKTOP_MANIFEST[..SYSTEM_TERMINAL_DESKTOP_MANIFEST.len() - 2];
    let check = |row: ServiceSpec| {
        let mut rows = base.to_vec();
        rows.push(row);
        validate_manifest(&rows)
    };
    let at = base.len();
    assert_eq!(check(SETTINGS_SERVICE_SPEC), Ok(()));
    let at_apply = {
        let mut rows = base.to_vec();
        rows.push(SETTINGS_SERVICE_SPEC);
        rows.push(SETTINGS_APPLY_SERVICE_SPEC);
        validate_manifest(&rows)
    };
    assert_eq!(at_apply, Ok(()));
    // The right rides on the app role, which must come first.
    assert_eq!(
        check(ServiceSpec {
            grants: &[
                Grant::Console,
                Grant::GraphicsSettings,
                Grant::GraphicsAppRole
            ],
            ..SETTINGS_SERVICE_SPEC
        }),
        Err(ManifestError::GraphicsSettingsWithoutAppRole { row: at })
    );
    // The reader takes the page's directory fields: no state of its own, no folder.
    for grants in [
        &[
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::SettingsReader,
            Grant::AppState,
        ][..],
        &[
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::DocumentsDirectory,
            Grant::SettingsReader,
        ],
    ] {
        assert_eq!(
            check(ServiceSpec {
                grants,
                ..SETTINGS_APPLY_SERVICE_SPEC
            }),
            Err(ManifestError::SettingsReaderWithDirectory { row: at })
        );
    }
    // And it reads through the object service.
    assert_eq!(
        check(ServiceSpec {
            depends_on: &[COMPOSITOR_SERVICE_ID],
            ..SETTINGS_APPLY_SERVICE_SPEC
        }),
        Err(ManifestError::DirectoryWithoutStorageDependency { row: at })
    );
    assert_eq!(
        check(ServiceSpec {
            image: ServiceImage::Documents,
            ..SETTINGS_SERVICE_SPEC
        }),
        Err(ManifestError::GrantNotSupportedByImage { row: at })
    );
}

#[test]
fn console_session_and_front_end_are_image_bound_and_need_the_service() {
    assert!(grant_supported_by_image(
        Grant::ConsoleSession,
        ServiceImage::LinuxShell
    ));
    assert!(!grant_supported_by_image(
        Grant::ConsoleSession,
        ServiceImage::Playground
    ));
    assert!(grant_supported_by_image(
        Grant::ConsoleFrontEnd,
        ServiceImage::Terminal
    ));
    assert!(!grant_supported_by_image(
        Grant::ConsoleFrontEnd,
        ServiceImage::LinuxShell
    ));
    let mut shell = TERMINAL_SHELL_SPEC;
    shell.depends_on = &[STORAGE_SERVICE_ID];
    let rows = [
        SYSTEM_MANIFEST[0],
        SYSTEM_MANIFEST[1],
        SYSTEM_MANIFEST[2],
        shell,
    ];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::ConsoleClientWithoutServiceDependency { row: 3 })
    );
    let mut both = TERMINAL_SHELL_SPEC;
    both.grants = &[Grant::ConsoleClient, Grant::ConsoleSession];
    let rows = [
        SYSTEM_MANIFEST[0],
        SYSTEM_MANIFEST[1],
        SYSTEM_MANIFEST[2],
        both,
    ];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::ConsoleClientAndSession { row: 3 })
    );
}

#[test]
fn desktop_rows_hold_the_designed_grants_and_order() {
    let compositor = find_service(SYSTEM_DESKTOP_MANIFEST, COMPOSITOR_SERVICE_ID).unwrap();
    assert_eq!(compositor.image, ServiceImage::Compositor);
    assert_eq!(
        compositor.grants,
        [
            Grant::Console,
            Grant::GraphicsPort,
            Grant::DisplayPresenter,
            Grant::InputSeat
        ]
    );
    assert!(compositor.depends_on.is_empty());
    let shell = find_service(SYSTEM_DESKTOP_MANIFEST, DESKTOP_SHELL_SERVICE_ID).unwrap();
    assert_eq!(
        shell.grants,
        [
            Grant::Console,
            Grant::GraphicsShellRole,
            Grant::LauncherClient,
            Grant::LauncherPower,
            Grant::NativeSpawn,
            Grant::AppNames
        ]
    );
    // #448: the rail lists installed apps by name and starts them; it never installs or
    // removes one, and does not wait for the storage service to come up.
    assert!(!shell.grants(Grant::AppInstaller));
    assert_eq!(shell.depends_on, [COMPOSITOR_SERVICE_ID]);
    let app = find_service(SYSTEM_DESKTOP_MANIFEST, PLAYGROUND_SERVICE_ID).unwrap();
    assert_eq!(
        app.grants,
        [Grant::Console, Grant::GraphicsAppRole, Grant::ConsoleClient]
    );
    assert_eq!(
        app.depends_on,
        [
            COMPOSITOR_SERVICE_ID,
            DESKTOP_SHELL_SERVICE_ID,
            CONSOLE_SERVICE_ID
        ]
    );
    for spec in [compositor, shell, app] {
        assert_eq!(spec.restart, SYSTEM_SHELL_SPEC.restart);
    }
    assert_eq!(
        graphics_port_row(SYSTEM_DESKTOP_MANIFEST).map(|spec| spec.id),
        Some(COMPOSITOR_SERVICE_ID)
    );
    assert_eq!(graphics_port_row(SYSTEM_MANIFEST), None);
}

#[test]
fn the_console_row_serves_streams_and_depends_on_nothing() {
    let console = find_service(SYSTEM_MANIFEST, CONSOLE_SERVICE_ID).unwrap();
    assert_eq!(console.image, ServiceImage::Console);
    assert_eq!(console.grants, [Grant::ConsoleService, Grant::Console]);
    assert!(console.depends_on.is_empty());
    assert_eq!(console.restart, STORAGE_SERVICE_SPEC.restart);
    assert!(!ServiceImage::Console.is_linux());
    assert!(!ServiceImage::Console.is_desktop());
    assert_eq!(
        console_service_row(SYSTEM_DESKTOP_MANIFEST).map(|spec| spec.id),
        Some(CONSOLE_SERVICE_ID)
    );
}

#[test]
fn console_service_is_exclusive_and_on_the_console_image_only() {
    let twice = [
        row(7, ServiceImage::Console, &[Grant::ConsoleService]),
        row(8, ServiceImage::Console, &[Grant::ConsoleService]),
    ];
    assert_eq!(
        validate_manifest(&twice),
        Err(ManifestError::DuplicateExclusiveGrant { row: 1 })
    );
    for image in [
        ServiceImage::Storage,
        ServiceImage::LinuxShell,
        ServiceImage::Compositor,
        ServiceImage::Playground,
        ServiceImage::Audit,
    ] {
        assert_eq!(
            validate_manifest(&[row(7, image, &[Grant::ConsoleService])]),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 }),
            "{image:?}"
        );
    }
    let foreign: [&'static [Grant]; 3] = [
        &[Grant::BlockDevice],
        &[Grant::NetworkService],
        &[Grant::ConsoleClient],
    ];
    for grant in foreign {
        assert_eq!(
            validate_manifest(&[row(7, ServiceImage::Console, grant)]),
            Err(ManifestError::GrantNotSupportedByImage { row: 0 }),
            "{grant:?}"
        );
    }
}

#[test]
fn a_console_client_must_depend_on_the_console_service_row() {
    let service = row(7, ServiceImage::Console, &[Grant::ConsoleService]);
    let mut client = row(8, ServiceImage::Playground, &[Grant::ConsoleClient]);
    assert_eq!(
        validate_manifest(&[service, client]),
        Err(ManifestError::ConsoleClientWithoutServiceDependency { row: 1 })
    );
    client.depends_on = &[ServiceId(7)];
    assert_eq!(validate_manifest(&[service, client]), Ok(()));
    let unrelated = row(7, ServiceImage::Audit, &[]);
    assert_eq!(
        validate_manifest(&[unrelated, client]),
        Err(ManifestError::ConsoleClientWithoutServiceDependency { row: 1 })
    );
    assert_eq!(
        validate_manifest(&[row(8, ServiceImage::Audit, &[Grant::ConsoleClient])]),
        Err(ManifestError::GrantNotSupportedByImage { row: 0 })
    );
    assert_eq!(
        validate_manifest(&[row(8, ServiceImage::LinuxShell, &[Grant::ConsoleClient])]),
        Err(ManifestError::ConsoleClientWithoutServiceDependency { row: 0 })
    );
}

#[test]
fn manifest_for_selects_the_desktop_only_for_q0_and_q1() {
    use crate::init_bootstrap::DESKTOP_MODE_OFF;
    assert_eq!(manifest_for(DESKTOP_MODE_OFF), SYSTEM_MANIFEST);
    assert_eq!(manifest_for(3), SYSTEM_MANIFEST);
    assert_eq!(
        manifest_for(DESKTOP_MODE_FRAMEBUFFER),
        SYSTEM_DESKTOP_MANIFEST
    );
    assert_eq!(
        manifest_for(DESKTOP_MODE_VIRTIO_GPU),
        SYSTEM_DESKTOP_MANIFEST
    );
}

#[test]
fn validation_keeps_each_desktop_grant_on_its_image() {
    let images = [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::LinuxShell,
        ServiceImage::Compositor,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::Audit,
    ];
    let owners = [
        (Grant::GraphicsPort, ServiceImage::Compositor),
        (Grant::DisplayPresenter, ServiceImage::Compositor),
        (Grant::InputSeat, ServiceImage::Compositor),
        (Grant::GraphicsShellRole, ServiceImage::DesktopShell),
        (Grant::GraphicsAppRole, ServiceImage::Playground),
        (Grant::AuditReader, ServiceImage::Audit),
        (Grant::LedgerService, ServiceImage::Audit),
    ];
    for (grant, owner) in owners {
        for image in images {
            assert_eq!(
                grant_supported_by_image(grant, image),
                image == owner,
                "{grant:?} on {image:?}"
            );
        }
    }
    for image in [
        ServiceImage::Compositor,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
    ] {
        assert!(grant_supported_by_image(Grant::Console, image));
        for grant in [
            Grant::ConsoleInput,
            Grant::TmpObjects,
            Grant::NetworkClient,
            Grant::BlockDevice,
            Grant::NetworkService,
            Grant::ObjectServiceRole,
        ] {
            assert!(!grant_supported_by_image(grant, image), "{grant:?}");
        }
    }
}

#[test]
fn validation_rejects_an_app_holding_seat_or_port_authority() {
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.grants = &[Grant::Console, Grant::GraphicsAppRole, Grant::InputSeat];
    let rows = [COMPOSITOR_SERVICE_SPEC, DESKTOP_SHELL_SERVICE_SPEC, app];
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::GrantNotSupportedByImage { row: 2 })
    );
}

#[test]
fn validation_allows_one_graphics_port_and_one_input_seat() {
    let mut second = COMPOSITOR_SERVICE_SPEC;
    second.id = ServiceId(0x5310);
    second.grants = &[Grant::GraphicsPort];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 1 })
    );
    second.grants = &[Grant::InputSeat];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 1 })
    );
    second.grants = &[Grant::DisplayPresenter];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, second]),
        Ok(())
    );
}

/// #709, #710: one row holds the object service role: the kernel keeps one boot epoch and
/// one set of session ends, for one storage service.
#[test]
fn validation_allows_one_object_service_role() {
    let mut second = STORAGE_SERVICE_SPEC;
    second.id = ServiceId(0x5110);
    second.grants = &[Grant::ObjectServiceRole];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 1 })
    );
    second.grants = &[Grant::BlockDevice, Grant::ObjectServiceRole];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 1 })
    );
}

#[test]
fn validation_allows_one_audit_reader_and_one_audit_store() {
    let storage = STORAGE_SERVICE_SPEC;
    let mut second = AUDIT_SERVICE_SPEC;
    second.id = ServiceId(0x5510);
    assert_eq!(
        validate_manifest(&[storage, AUDIT_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 2 })
    );
    second.grants = &[Grant::Console, Grant::AuditStore];
    assert_eq!(
        validate_manifest(&[storage, AUDIT_SERVICE_SPEC, second]),
        Err(ManifestError::DuplicateExclusiveGrant { row: 2 })
    );
    second.grants = &[Grant::Console];
    assert_eq!(
        validate_manifest(&[storage, AUDIT_SERVICE_SPEC, second]),
        Ok(())
    );
}

#[test]
fn the_audit_store_needs_the_object_service_row_as_a_dependency() {
    let mut audit = AUDIT_SERVICE_SPEC;
    assert_eq!(validate_manifest(&[STORAGE_SERVICE_SPEC, audit]), Ok(()));
    audit.depends_on = &[];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, audit]),
        Err(ManifestError::AuditStoreWithoutStorageDependency { row: 1 })
    );
    // A row with that id that does not serve objects is no dependency.
    let mut not_objects = row(STORAGE_SERVICE_ID.0, ServiceImage::Network, &[]);
    not_objects.grants = &[];
    audit.depends_on = &[STORAGE_SERVICE_ID];
    assert_eq!(
        validate_manifest(&[not_objects, audit]),
        Err(ManifestError::AuditStoreWithoutStorageDependency { row: 1 })
    );
    for image in [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::LinuxShell,
        ServiceImage::Compositor,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::Console,
    ] {
        assert!(
            !grant_supported_by_image(Grant::AuditStore, image),
            "{image:?}"
        );
    }
}

#[test]
fn the_home_directory_is_for_the_native_shell_and_needs_the_object_service() {
    let console = CONSOLE_SERVICE_SPEC;
    let mut shell = TERMINAL_SHELL_SPEC;
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, console, shell]),
        Ok(())
    );
    shell.depends_on = &[CONSOLE_SERVICE_ID];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, console, shell]),
        Err(ManifestError::DirectoryWithoutStorageDependency { row: 2 })
    );
    for image in [
        ServiceImage::Storage,
        ServiceImage::LinuxShell,
        ServiceImage::Audit,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Console,
    ] {
        assert!(
            !grant_supported_by_image(Grant::HomeDirectory, image),
            "{image:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::HomeDirectory,
        ServiceImage::NativeShell
    ));
}

/// #447: the installer grant is the native shell's alone, needs the object service, sits
/// beside home's directory grant (it is not one), and only the two native shell rows of the
/// shipped manifests hold it.
#[test]
fn the_installer_grant_is_the_native_shells_and_needs_the_object_service() {
    assert_eq!(directory_grant_id(Grant::AppInstaller), None);
    let console = CONSOLE_SERVICE_SPEC;
    let mut shell = TERMINAL_SHELL_SPEC;
    shell.grants = &[Grant::Console, Grant::ConsoleSession, Grant::AppInstaller];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, console, shell]),
        Ok(())
    );
    shell.depends_on = &[CONSOLE_SERVICE_ID];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, console, shell]),
        Err(ManifestError::DirectoryWithoutStorageDependency { row: 2 })
    );
    for image in [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::LinuxShell,
        ServiceImage::Audit,
        ServiceImage::Console,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Documents,
        ServiceImage::FilePicker,
        ServiceImage::SpawnProbe,
    ] {
        assert!(
            !grant_supported_by_image(Grant::AppInstaller, image),
            "{image:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::AppInstaller,
        ServiceImage::NativeShell
    ));
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_MANIFEST,
        SYSTEM_DESKTOP_MANIFEST,
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
    ];
    for manifest in manifests {
        for row in manifest.iter() {
            let shell =
                row.id.0 == SYSTEM_SHELL_SERVICE_ID.0 || row.id.0 == TERMINAL_SHELL_SERVICE_ID.0;
            assert_eq!(
                row.grants(Grant::AppInstaller),
                shell && row.image == ServiceImage::NativeShell,
                "{:#x}",
                row.id.0
            );
        }
    }
}

/// #448: the names-only apps grant is the desktop shell's alone; no image holds it beside the
/// installer grant, and only the desktop shell row of the shipped manifests holds it.
#[test]
fn the_app_names_grant_is_the_desktop_shells_alone() {
    assert_eq!(directory_grant_id(Grant::AppNames), None);
    for image in [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::LinuxShell,
        ServiceImage::Audit,
        ServiceImage::Console,
        ServiceImage::NativeShell,
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
        ServiceImage::Documents,
        ServiceImage::Settings,
        ServiceImage::FilePicker,
        ServiceImage::SpawnProbe,
    ] {
        assert!(
            !grant_supported_by_image(Grant::AppNames, image),
            "{image:?}"
        );
    }
    assert!(grant_supported_by_image(
        Grant::AppNames,
        ServiceImage::DesktopShell
    ));
    // The two apps-folder grants never share an image, so never a row or the page's fields.
    assert!(!grant_supported_by_image(
        Grant::AppInstaller,
        ServiceImage::DesktopShell
    ));
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_MANIFEST,
        SYSTEM_DESKTOP_MANIFEST,
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
    ];
    for manifest in manifests {
        for row in manifest.iter() {
            assert_eq!(
                row.grants(Grant::AppNames),
                row.id.0 == DESKTOP_SHELL_SERVICE_ID.0,
                "{:#x}",
                row.id.0
            );
        }
    }
}

/// #447: no installed app can take a name the system shows for something else: every
/// program-table name, every row name and process name of the shipped manifests and every
/// image's process name is reserved (`clean_slate_native_abi::apps::RESERVED_APP_NAMES`).
#[test]
fn every_name_the_system_shows_is_reserved_for_apps() {
    use clean_slate_native_abi::apps::reserved_app_name;
    let manifests: &[&[ServiceSpec]] = &[
        SYSTEM_MANIFEST,
        SYSTEM_DESKTOP_MANIFEST,
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_SYSTEM_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_DESKTOP_MANIFEST,
        #[cfg(feature = "linux-personality")]
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST,
    ];
    // #473: the Settings rows, whichever manifests run them.
    let settings = [SETTINGS_SERVICE_SPEC, SETTINGS_APPLY_SERVICE_SPEC];
    for row in manifests
        .iter()
        .flat_map(|manifest| manifest.iter())
        .chain(settings.iter())
    {
        for name in [row.name(), row.process_name()] {
            assert!(reserved_app_name(name.as_bytes()), "{name}");
        }
    }
    for program in crate::native_programs::NATIVE_PROGRAMS {
        assert!(
            reserved_app_name(program.name.as_bytes()),
            "{}",
            program.name
        );
    }
    // Every image: `position` has no `_` arm, so a new image does not compile until it has a
    // place in `IMAGES`, and the check below runs on it.
    const IMAGES: [ServiceImage; 22] = [
        ServiceImage::Storage,
        ServiceImage::Network,
        ServiceImage::ImmediateExit,
        ServiceImage::M3UserTest,
        ServiceImage::CrashService,
        ServiceImage::M6Fixture,
        ServiceImage::LinuxHello,
        ServiceImage::LinuxShell,
        ServiceImage::Compositor,
        ServiceImage::DesktopShell,
        ServiceImage::Playground,
        ServiceImage::Audit,
        ServiceImage::Console,
        ServiceImage::Terminal,
        ServiceImage::NetProbe,
        ServiceImage::Monitor,
        ServiceImage::Documents,
        ServiceImage::SpawnProbe,
        ServiceImage::NativeShell,
        ServiceImage::FilePicker,
        ServiceImage::Settings,
        ServiceImage::Hostile,
    ];
    const fn position(image: ServiceImage) -> usize {
        match image {
            ServiceImage::Storage => 0,
            ServiceImage::Network => 1,
            ServiceImage::ImmediateExit => 2,
            ServiceImage::M3UserTest => 3,
            ServiceImage::CrashService => 4,
            ServiceImage::M6Fixture => 5,
            ServiceImage::LinuxHello => 6,
            ServiceImage::LinuxShell => 7,
            ServiceImage::Compositor => 8,
            ServiceImage::DesktopShell => 9,
            ServiceImage::Playground => 10,
            ServiceImage::Audit => 11,
            ServiceImage::Console => 12,
            ServiceImage::Terminal => 13,
            ServiceImage::NetProbe => 14,
            ServiceImage::Monitor => 15,
            ServiceImage::Documents => 16,
            ServiceImage::SpawnProbe => 17,
            ServiceImage::NativeShell => 18,
            ServiceImage::FilePicker => 19,
            ServiceImage::Settings => 20,
            ServiceImage::Hostile => 21,
        }
    }
    for (index, image) in IMAGES.into_iter().enumerate() {
        assert_eq!(position(image), index, "{image:?}");
        assert!(reserved_app_name(image.name().as_bytes()), "{image:?}");
    }
}

#[test]
fn the_documents_directory_is_for_graphics_apps_and_needs_the_object_service() {
    use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
    assert_eq!(
        directory_grant_id(Grant::HomeDirectory),
        Some(HOME_DIRECTORY_ID)
    );
    assert_eq!(
        directory_grant_id(Grant::DocumentsDirectory),
        Some(DOCUMENTS_DIRECTORY_ID)
    );
    assert_eq!(directory_grant_id(Grant::Console), None);
    assert!(is_directory_grant_table(DOCUMENTS_DIRECTORY_ID));
    assert!(!is_directory_grant_table(DOCUMENTS_DIRECTORY_ID + 1));
    for image in [
        ServiceImage::Playground,
        ServiceImage::Terminal,
        ServiceImage::Monitor,
    ] {
        assert!(grant_supported_by_image(Grant::DocumentsDirectory, image));
    }
    // Never a Linux row, a service or the shells.
    for image in [
        ServiceImage::LinuxShell,
        ServiceImage::LinuxHello,
        ServiceImage::Storage,
        ServiceImage::Audit,
        ServiceImage::Console,
        ServiceImage::DesktopShell,
        ServiceImage::Compositor,
        ServiceImage::NativeShell,
    ] {
        assert!(
            !grant_supported_by_image(Grant::DocumentsDirectory, image),
            "{image:?}"
        );
    }
    let mut linux = LINUX_SHELL_ROW;
    let mut grants = linux.grants.to_vec();
    grants.push(Grant::DocumentsDirectory);
    linux.grants = std::boxed::Box::leak(grants.into_boxed_slice());
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, CONSOLE_SERVICE_SPEC, linux]),
        Err(ManifestError::GrantNotSupportedByImage { row: 2 })
    );
}

#[test]
fn a_documents_app_row_validates_with_the_object_service_dependency_only() {
    const GRANTS: &[Grant] = &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::ConsoleClient,
        Grant::DocumentsDirectory,
    ];
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.grants = GRANTS;
    let base = [
        STORAGE_SERVICE_SPEC,
        CONSOLE_SERVICE_SPEC,
        COMPOSITOR_SERVICE_SPEC,
        DESKTOP_SHELL_SERVICE_SPEC,
    ];
    let manifest = |app: ServiceSpec| {
        let mut rows = base.to_vec();
        rows.push(app);
        validate_manifest(&rows)
    };
    assert_eq!(
        manifest(app),
        Err(ManifestError::DirectoryWithoutStorageDependency { row: 4 })
    );
    app.depends_on = &[
        COMPOSITOR_SERVICE_ID,
        DESKTOP_SHELL_SERVICE_ID,
        CONSOLE_SERVICE_ID,
        STORAGE_SERVICE_ID,
    ];
    assert_eq!(manifest(app), Ok(()));
    // One directory grant per row: the launch page carries one.
    let two = [
        Grant::HomeDirectory,
        Grant::Console,
        Grant::DocumentsDirectory,
    ];
    assert!(grants_directory_before(&two, 2));
    assert!(!grants_directory_before(&two, 0));
    assert!(!grants_directory_before(&[Grant::Console], 1));
}

#[test]
fn validation_requires_role_holders_to_depend_on_the_port_row() {
    let mut shell = DESKTOP_SHELL_SERVICE_SPEC;
    shell.depends_on = &[];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, shell]),
        Err(ManifestError::GraphicsRoleWithoutPortDependency { row: 1 })
    );
    let mut compositor_without_port = COMPOSITOR_SERVICE_SPEC;
    compositor_without_port.grants = &[Grant::Console];
    assert_eq!(
        validate_manifest(&[compositor_without_port, DESKTOP_SHELL_SERVICE_SPEC]),
        Err(ManifestError::GraphicsRoleWithoutPortDependency { row: 1 })
    );
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.depends_on = &[DESKTOP_SHELL_SERVICE_ID];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, DESKTOP_SHELL_SERVICE_SPEC, app]),
        Err(ManifestError::GraphicsRoleWithoutPortDependency { row: 2 })
    );
}

#[test]
fn launch_names_are_valid_unique_and_found() {
    assert_eq!(
        find_launchable(SYSTEM_TERMINAL_DESKTOP_MANIFEST, b"terminal").map(|spec| spec.id),
        Some(TERMINAL_SERVICE_ID)
    );
    assert_eq!(
        find_launchable(SYSTEM_DESKTOP_MANIFEST, b"playground").map(|spec| spec.id),
        Some(PLAYGROUND_SERVICE_ID)
    );
    assert!(find_launchable(SYSTEM_DESKTOP_MANIFEST, b"terminal").is_none());
    assert!(find_launchable(SYSTEM_DESKTOP_MANIFEST, b"desktop-shell").is_none());
    let mut bad = PLAYGROUND_SERVICE_SPEC;
    bad.launch_name = Some("two words");
    let manifest = [COMPOSITOR_SERVICE_SPEC, DESKTOP_SHELL_SERVICE_SPEC, bad];
    let mut with_console = [CONSOLE_SERVICE_SPEC; 4];
    with_console[1..].copy_from_slice(&manifest);
    assert_eq!(
        validate_manifest(&with_console),
        Err(ManifestError::InvalidLaunchName { row: 3 })
    );
    let mut twin = TERMINAL_SERVICE_SPEC;
    twin.launch_name = Some("playground");
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[9] = twin;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::DuplicateLaunchName { row: 9 })
    );
}

#[test]
fn on_request_rows_are_named_never_restart_and_are_no_dependency() {
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[9].start = Start::OnRequest;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::OnRequestRowMisdeclared { row: 9 })
    );
    rows[9].restart = RestartSpec::Never;
    assert_eq!(validate_manifest(&rows), Ok(()));
    rows[9].launch_name = None;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::OnRequestRowMisdeclared { row: 9 })
    );
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[7].start = Start::OnRequest;
    rows[7].restart = RestartSpec::Never;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::DependsOnRequestRow { row: 9 }),
        "the terminal depends on the playground"
    );
}

/// #568: a one-shot row is native, unnamed, unwatched, never restarted, and nothing depends on
/// it, since it is not running once it is done.
#[test]
fn one_shot_rows_are_native_unnamed_unwatched_never_restart_and_are_no_dependency() {
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[10].start = Start::AtBootOnce;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::OneShotRowMisdeclared { row: 10 }),
        "the file picker restarts on failure"
    );
    rows[10].restart = RestartSpec::Never;
    assert_eq!(validate_manifest(&rows), Ok(()));
    rows[10].liveness = Liveness::Period {
        period_ns: MIN_LIVENESS_PERIOD_NS,
    };
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::OneShotRowMisdeclared { row: 10 })
    );
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[13].start = Start::AtBootOnce;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::OneShotRowMisdeclared { row: 13 }),
        "Settings has a launch name"
    );
    let mut shell = LINUX_SHELL_ROW;
    shell.start = Start::AtBootOnce;
    shell.restart = RestartSpec::Never;
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, CONSOLE_SERVICE_SPEC, shell]),
        Err(ManifestError::OneShotRowMisdeclared { row: 2 })
    );
    let mut rows = SYSTEM_TERMINAL_DESKTOP_MANIFEST.to_vec();
    rows[7].start = Start::AtBootOnce;
    rows[7].restart = RestartSpec::Never;
    rows[7].launch_name = None;
    assert_eq!(
        validate_manifest(&rows),
        Err(ManifestError::DependsOnOneShotRow { row: 9 }),
        "the terminal depends on the playground"
    );
}

#[test]
fn the_native_network_client_grant_is_for_native_apps_only() {
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.grants = &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::NativeNetworkClient,
    ];
    let mut rows = SYSTEM_DESKTOP_MANIFEST.to_vec();
    rows[7] = app;
    assert_eq!(validate_manifest(&rows), Ok(()));
    assert!(app.is_network_client());
    let mut shell = LINUX_SHELL_ROW;
    shell.grants = &[Grant::Console, Grant::NativeNetworkClient];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, CONSOLE_SERVICE_SPEC, shell]),
        Err(ManifestError::GrantNotSupportedByImage { row: 2 })
    );
    let mut network = NETWORK_SERVICE_SPEC;
    network.grants = &[Grant::NetworkService, Grant::NativeNetworkClient];
    assert_eq!(
        validate_manifest(&[STORAGE_SERVICE_SPEC, network]),
        Err(ManifestError::GrantNotSupportedByImage { row: 1 })
    );
}

#[test]
fn only_the_desktop_shell_and_the_native_shell_may_hold_the_launcher_client_grant() {
    let mut app = PLAYGROUND_SERVICE_SPEC;
    app.grants = &[
        Grant::Console,
        Grant::GraphicsAppRole,
        Grant::LauncherClient,
    ];
    assert_eq!(
        validate_manifest(&[COMPOSITOR_SERVICE_SPEC, DESKTOP_SHELL_SERVICE_SPEC, app]),
        Err(ManifestError::GrantNotSupportedByImage { row: 2 })
    );
}

#[test]
fn row_names_tell_every_row_of_a_shipped_manifest_apart() {
    for manifest in [
        SYSTEM_MANIFEST,
        SYSTEM_DESKTOP_MANIFEST,
        SYSTEM_TERMINAL_DESKTOP_MANIFEST,
    ] {
        for (index, row) in manifest.iter().enumerate() {
            for other in &manifest[index + 1..] {
                assert_ne!(row.name(), other.name(), "{:?} {:?}", row.id, other.id);
            }
        }
    }
    assert_eq!(SYSTEM_SHELL_SPEC.name(), "shell");
    assert_eq!(TERMINAL_SHELL_SPEC.name(), "terminal-shell");
    assert_eq!(PLAYGROUND_SERVICE_SPEC.name(), "playground");
}

/// #430: every row of `manifest` taken by [`next_to_stop`] until none is left.
fn stop_order(manifest: &[ServiceSpec]) -> Vec<&'static str> {
    let rows: Vec<Option<&ServiceSpec>> = manifest.iter().map(Some).collect();
    let mut done = vec![false; manifest.len()];
    let mut order = Vec::new();
    while let Some(index) = next_to_stop(&rows, |index| !done[index]) {
        done[index] = true;
        order.push(manifest[index].name());
    }
    order
}

#[test]
fn the_audit_reader_stops_after_every_row_but_the_storage_it_needs() {
    assert!(stops_late(&AUDIT_SERVICE_SPEC));
    assert!(!stops_late(&NETWORK_SERVICE_SPEC));
    assert_eq!(
        stop_order(SYSTEM_MANIFEST),
        ["shell", "console", "network", "audit", "storage"]
    );
    let desktop = stop_order(SYSTEM_TERMINAL_DESKTOP_MANIFEST);
    assert_eq!(desktop.len(), SYSTEM_TERMINAL_DESKTOP_MANIFEST.len());
    assert_eq!(desktop[0], "settings-apply");
    assert_eq!(&desktop[desktop.len() - 2..], ["audit", "storage"]);
}

#[test]
fn a_row_never_stops_while_a_row_left_needs_it() {
    let rows: Vec<Option<&ServiceSpec>> = SYSTEM_MANIFEST.iter().map(Some).collect();
    let audit = rows
        .iter()
        .position(|row| row.is_some_and(|row| row.id == AUDIT_SERVICE_ID))
        .unwrap();
    let storage = rows
        .iter()
        .position(|row| row.is_some_and(|row| row.id == STORAGE_SERVICE_ID))
        .unwrap();
    assert!(needs(&rows, audit, STORAGE_SERVICE_ID));
    assert!(!needs(&rows, storage, AUDIT_SERVICE_ID));
    // Only audit and storage left: audit goes first, storage waits for it.
    let left = |index: usize| index == audit || index == storage;
    assert_eq!(next_to_stop(&rows, left), Some(audit));
    // Audit alone, or a manifest without it: plain last-first.
    assert_eq!(next_to_stop(&rows, |index| index == audit), Some(audit));
    assert_eq!(next_to_stop(&rows, |_| false), None);
    let mut without = rows.clone();
    without[audit] = None;
    assert_eq!(next_to_stop(&without, |_| true), Some(rows.len() - 2));
}

/// #458: the file picker holds its console line, a graphics connection and home, and (#459)
/// open-with and (#600) the `START_WITH`-only launcher grant for its file action, nothing
/// else; home is open to it and the native shell, never to a graphics app such as the
/// playground. It may not stop the system, and it may not hold the full launcher client.
#[test]
fn the_file_picker_holds_home_and_nothing_else() {
    assert_eq!(
        FILE_PICKER_SERVICE_SPEC.grants,
        &[
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::HomeDirectory,
            Grant::LauncherStartWith,
            Grant::OpenWith
        ]
    );
    for grant in [Grant::LauncherPower, Grant::LauncherClient] {
        assert!(
            !grant_supported_by_image(grant, ServiceImage::FilePicker),
            "{grant:?}"
        );
    }
    // The full client right in its place, or beside it, is refused.
    for grants in [
        &[
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::HomeDirectory,
            Grant::LauncherClient,
            Grant::OpenWith,
        ][..],
        &[
            Grant::Console,
            Grant::GraphicsAppRole,
            Grant::HomeDirectory,
            Grant::LauncherStartWith,
            Grant::LauncherClient,
            Grant::OpenWith,
        ],
    ] {
        let spec = ServiceSpec {
            grants,
            ..FILE_PICKER_SERVICE_SPEC
        };
        let rows = [STORAGE_SERVICE_SPEC, COMPOSITOR_SERVICE_SPEC, spec];
        assert_eq!(
            validate_manifest(&rows),
            Err(ManifestError::GrantNotSupportedByImage { row: 2 }),
            "{grants:?}"
        );
    }
    assert_eq!(FILE_PICKER_SERVICE_SPEC.image, ServiceImage::FilePicker);
    assert!(FILE_PICKER_SERVICE_SPEC.image.is_desktop());
    assert_eq!(
        find_service(SYSTEM_TERMINAL_DESKTOP_MANIFEST, FILE_PICKER_SERVICE_ID),
        Some(&FILE_PICKER_SERVICE_SPEC)
    );
    assert!(find_service(SYSTEM_DESKTOP_MANIFEST, FILE_PICKER_SERVICE_ID).is_none());
    for image in [
        ServiceImage::Playground,
        ServiceImage::Documents,
        ServiceImage::Terminal,
        ServiceImage::DesktopShell,
    ] {
        let mut spec = FILE_PICKER_SERVICE_SPEC;
        spec.image = image;
        let rows = [STORAGE_SERVICE_SPEC, COMPOSITOR_SERVICE_SPEC, spec];
        assert_eq!(
            validate_manifest(&rows),
            Err(ManifestError::GrantNotSupportedByImage { row: 2 }),
            "{image:?}"
        );
    }
    let rows = [
        STORAGE_SERVICE_SPEC,
        COMPOSITOR_SERVICE_SPEC,
        FILE_PICKER_SERVICE_SPEC,
    ];
    assert_eq!(validate_manifest(&rows), Ok(()));
}
