//! The manifests (the row tables each profile runs), their queries, and the validation
//! every manifest passes. A new row is one more entry in the tables that run it.

use super::audit::AUDIT_SERVICE_SPEC;
#[cfg(feature = "linux-personality")]
use super::busybox::{BUSYBOX_SHELL_SPEC, BUSYBOX_TERMINAL_SHELL_SPEC};
use super::compositor::COMPOSITOR_SERVICE_SPEC;
use super::console::CONSOLE_SERVICE_SPEC;
use super::desktop_shell::DESKTOP_SHELL_SERVICE_SPEC;
use super::documents::DOCUMENTS_SERVICE_SPEC;
use super::file_picker::FILE_PICKER_SERVICE_SPEC;
use super::hostile::HOSTILE_SERVICE_SPEC;
use super::monitor::MONITOR_SERVICE_SPEC;
use super::network::NETWORK_SERVICE_SPEC;
use super::playground::PLAYGROUND_SERVICE_SPEC;
use super::settings::{SETTINGS_APPLY_SERVICE_SPEC, SETTINGS_SERVICE_SPEC};
use super::spec::{directory_grant_id, Grant, RestartSpec, ServiceImage, ServiceSpec, Start};
use super::storage::STORAGE_SERVICE_SPEC;
use super::system_shell::SYSTEM_SHELL_SPEC;
use super::terminal::{TERMINAL_SERVICE_SPEC, TERMINAL_SHELL_SPEC};
#[cfg(feature = "linux-personality")]
use crate::init_bootstrap::desktop_busybox;
use crate::init_bootstrap::{
    desktop_terminal, desktop_tier, DESKTOP_MODE_FRAMEBUFFER, DESKTOP_MODE_VIRTIO_GPU,
};
use crate::STORAGE_SERVICE_MODE_OBJECT_SERVICE;
use clean_slate_capability::{
    HOLDER_SLOT_QUOTA, MAX_SLOTS, MAX_SLOT_ALLOWANCE, MAX_SLOT_ALLOWANCES,
};
use clean_slate_native_abi::launcher::AppName;
use clean_slate_native_abi::memory::NATIVE_MEMORY_MAX_BUDGET_PAGES;
use clean_slate_native_abi::service_health::{HEALTH_REPORT_INTERVAL_NS, MIN_LIVENESS_REPORTS};
use clean_slate_service_lifecycle::ServiceId;

pub const SYSTEM_MANIFEST: &[ServiceSpec] = &[
    STORAGE_SERVICE_SPEC,
    NETWORK_SERVICE_SPEC,
    CONSOLE_SERVICE_SPEC,
    SYSTEM_SHELL_SPEC,
    AUDIT_SERVICE_SPEC,
];

const _: () = assert!(validate_manifest(SYSTEM_MANIFEST).is_ok());

/// [`SYSTEM_MANIFEST`] with BusyBox on the serial console (`opt/clean-slate/shell=busybox`).
#[cfg(feature = "linux-personality")]
pub const BUSYBOX_SYSTEM_MANIFEST: &[ServiceSpec] = &[
    STORAGE_SERVICE_SPEC,
    NETWORK_SERVICE_SPEC,
    CONSOLE_SERVICE_SPEC,
    BUSYBOX_SHELL_SPEC,
    AUDIT_SERVICE_SPEC,
];

#[cfg(feature = "linux-personality")]
const _: () = assert!(validate_manifest(BUSYBOX_SYSTEM_MANIFEST).is_ok());

/// The bare desktop profile (`q0-bare`, `q1-bare`): the five system rows followed by the three
/// desktop rows.
pub const SYSTEM_DESKTOP_MANIFEST: &[ServiceSpec] = &[
    STORAGE_SERVICE_SPEC,
    NETWORK_SERVICE_SPEC,
    CONSOLE_SERVICE_SPEC,
    SYSTEM_SHELL_SPEC,
    AUDIT_SERVICE_SPEC,
    COMPOSITOR_SERVICE_SPEC,
    DESKTOP_SHELL_SERVICE_SPEC,
    PLAYGROUND_SERVICE_SPEC,
];

const _: () = assert!(validate_manifest(SYSTEM_DESKTOP_MANIFEST).is_ok());

/// [`SYSTEM_DESKTOP_MANIFEST`] with BusyBox on the serial console.
#[cfg(feature = "linux-personality")]
pub const BUSYBOX_DESKTOP_MANIFEST: &[ServiceSpec] = &[
    STORAGE_SERVICE_SPEC,
    NETWORK_SERVICE_SPEC,
    CONSOLE_SERVICE_SPEC,
    BUSYBOX_SHELL_SPEC,
    AUDIT_SERVICE_SPEC,
    COMPOSITOR_SERVICE_SPEC,
    DESKTOP_SHELL_SERVICE_SPEC,
    PLAYGROUND_SERVICE_SPEC,
];

#[cfg(feature = "linux-personality")]
const _: () = assert!(validate_manifest(BUSYBOX_DESKTOP_MANIFEST).is_ok());

/// The default desktop profile (`q0`, `q1`): the bare desktop's rows, then the terminal's shell
/// and the terminal (#311), then the file picker (#458), then the task monitor (#380) and the
/// Documents app (#415), which start only when asked, the hostile fixture's window (#480),
/// which starts only when asked by name and is not listed, and Settings and its boot instance
/// (#473). Sixteen rows: every service slot.
pub const SYSTEM_TERMINAL_DESKTOP_MANIFEST: &[ServiceSpec] = &[
    SYSTEM_MANIFEST[0],
    SYSTEM_MANIFEST[1],
    SYSTEM_MANIFEST[2],
    SYSTEM_MANIFEST[3],
    SYSTEM_MANIFEST[4],
    COMPOSITOR_SERVICE_SPEC,
    DESKTOP_SHELL_SERVICE_SPEC,
    PLAYGROUND_SERVICE_SPEC,
    TERMINAL_SHELL_SPEC,
    TERMINAL_SERVICE_SPEC,
    FILE_PICKER_SERVICE_SPEC,
    MONITOR_SERVICE_SPEC,
    DOCUMENTS_SERVICE_SPEC,
    HOSTILE_SERVICE_SPEC,
    SETTINGS_SERVICE_SPEC,
    SETTINGS_APPLY_SERVICE_SPEC,
];

const _: () = assert!(validate_manifest(SYSTEM_TERMINAL_DESKTOP_MANIFEST).is_ok());

/// The default desktop with BusyBox in both shell rows (`opt/clean-slate/shell=busybox`, #392).
#[cfg(feature = "linux-personality")]
pub const BUSYBOX_TERMINAL_DESKTOP_MANIFEST: &[ServiceSpec] = &[
    BUSYBOX_SYSTEM_MANIFEST[0],
    BUSYBOX_SYSTEM_MANIFEST[1],
    BUSYBOX_SYSTEM_MANIFEST[2],
    BUSYBOX_SYSTEM_MANIFEST[3],
    BUSYBOX_SYSTEM_MANIFEST[4],
    COMPOSITOR_SERVICE_SPEC,
    DESKTOP_SHELL_SERVICE_SPEC,
    PLAYGROUND_SERVICE_SPEC,
    BUSYBOX_TERMINAL_SHELL_SPEC,
    TERMINAL_SERVICE_SPEC,
    FILE_PICKER_SERVICE_SPEC,
    MONITOR_SERVICE_SPEC,
    DOCUMENTS_SERVICE_SPEC,
    HOSTILE_SERVICE_SPEC,
    SETTINGS_SERVICE_SPEC,
    SETTINGS_APPLY_SERVICE_SPEC,
];

#[cfg(feature = "linux-personality")]
const _: () = assert!(validate_manifest(BUSYBOX_TERMINAL_DESKTOP_MANIFEST).is_ok());

/// The manifest for an `InitBootstrap.desktop_mode` word: [`SYSTEM_DESKTOP_MANIFEST`] for
/// `q0-bare` or `q1-bare`, [`SYSTEM_TERMINAL_DESKTOP_MANIFEST`] for the default desktop, else
/// [`SYSTEM_MANIFEST`] (off, or a word init does not understand), each with the native shell;
/// with [`crate::init_bootstrap::DESKTOP_MODE_BUSYBOX`], the same profile's BusyBox manifest.
/// The kernel and init both select with this, so they cannot disagree about the rows.
///
/// The BusyBox manifests exist only with the `linux-personality` feature (#441); without it the
/// BusyBox bit is ignored, and a kernel without the Linux personality never sets it.
pub const fn manifest_for(desktop_mode: u64) -> &'static [ServiceSpec] {
    #[cfg(feature = "linux-personality")]
    if desktop_busybox(desktop_mode) {
        return busybox_manifest_for(desktop_mode);
    }
    let tier = desktop_tier(desktop_mode);
    if tier != DESKTOP_MODE_FRAMEBUFFER && tier != DESKTOP_MODE_VIRTIO_GPU {
        SYSTEM_MANIFEST
    } else if desktop_terminal(desktop_mode) {
        SYSTEM_TERMINAL_DESKTOP_MANIFEST
    } else {
        SYSTEM_DESKTOP_MANIFEST
    }
}

/// [`manifest_for`] for a word with the BusyBox bit: the profile's BusyBox manifest.
#[cfg(feature = "linux-personality")]
const fn busybox_manifest_for(desktop_mode: u64) -> &'static [ServiceSpec] {
    let tier = desktop_tier(desktop_mode);
    if tier != DESKTOP_MODE_FRAMEBUFFER && tier != DESKTOP_MODE_VIRTIO_GPU {
        BUSYBOX_SYSTEM_MANIFEST
    } else if desktop_terminal(desktop_mode) {
        BUSYBOX_TERMINAL_DESKTOP_MANIFEST
    } else {
        BUSYBOX_DESKTOP_MANIFEST
    }
}

/// The row for `id`, if `manifest` declares it.
pub const fn find_service(manifest: &[ServiceSpec], id: ServiceId) -> Option<&ServiceSpec> {
    let mut index = 0;
    while index < manifest.len() {
        if manifest[index].id.0 == id.0 {
            return Some(&manifest[index]);
        }
        index += 1;
    }
    None
}

/// #430: whether a system stop keeps this row until every running row that does not need it
/// has stopped. The row draining the audit log (`Grant::AuditReader`) is one: the services
/// that stop after it would otherwise report into a log nobody reads again (the network
/// service's privacy-ledger close reports, #408, are sent at stop).
pub fn stops_late(spec: &ServiceSpec) -> bool {
    spec.grants
        .iter()
        .any(|grant| matches!(grant, Grant::AuditReader))
}

/// Whether row `row` of `rows` needs the row `id`, directly or through the rows it depends on.
/// `None` entries are rows that are not there.
pub fn needs(rows: &[Option<&ServiceSpec>], row: usize, id: ServiceId) -> bool {
    needs_within(rows, row, id, rows.len())
}

fn needs_within(rows: &[Option<&ServiceSpec>], row: usize, id: ServiceId, depth: usize) -> bool {
    let Some(spec) = rows.get(row).copied().flatten() else {
        return false;
    };
    spec.depends_on.iter().any(|dependency| {
        *dependency == id
            || (depth > 0
                && rows
                    .iter()
                    .position(|other| other.is_some_and(|other| other.id == *dependency))
                    .is_some_and(|other| needs_within(rows, other, id, depth - 1)))
    })
}

/// #373, #430: the row a system stop ends next, among those `left` says are still to stop.
/// Rows go last first (every row comes after the rows it depends on), except that a row never
/// stops while a row still left needs it, and a [`stops_late`] row waits until every other row
/// still left is one it needs. `None` once nothing is left.
pub fn next_to_stop(rows: &[Option<&ServiceSpec>], left: impl Fn(usize) -> bool) -> Option<usize> {
    let still = |index: usize| rows[index].is_some() && left(index);
    let ready = |index: usize| {
        let Some(spec) = rows[index] else {
            return false;
        };
        let needed = (0..rows.len())
            .any(|other| other != index && still(other) && needs(rows, other, spec.id));
        let waiting = stops_late(spec)
            && (0..rows.len()).any(|other| {
                other != index
                    && still(other)
                    && rows[other].is_some_and(|other| !needs(rows, index, other.id))
            });
        !needed && !waiting
    };
    (0..rows.len())
        .rev()
        .filter(|index| still(*index))
        .find(|index| ready(*index))
        .or_else(|| (0..rows.len()).rev().find(|index| still(*index)))
}

/// Launch grants for `id`. A service the manifest does not declare gets none.
pub const fn grants_for(manifest: &[ServiceSpec], id: ServiceId) -> &'static [Grant] {
    match find_service(manifest, id) {
        Some(spec) => spec.grants,
        None => &[],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    ZeroServiceId {
        row: usize,
    },
    DuplicateServiceId {
        row: usize,
    },
    DuplicateGrant {
        row: usize,
    },
    GrantNotSupportedByImage {
        row: usize,
    },
    /// A storage row holds `Grant::ObjectServiceRole` without running the object-service mode,
    /// or runs that mode without the role.
    ObjectServiceRoleModeMismatch {
        row: usize,
    },
    /// `depends_on` names a service that is not declared earlier in the manifest.
    DependencyNotEarlier {
        row: usize,
    },
    /// `Grant::ConsoleInput` without `Grant::Console` before it.
    ConsoleInputWithoutConsole {
        row: usize,
    },
    /// `Grant::NetworkStats` without `Grant::NativeNetworkClient` before it.
    NetworkStatsWithoutClient {
        row: usize,
    },
    /// `Grant::LauncherPower` without `Grant::LauncherClient` before it (#375).
    LauncherPowerWithoutClient {
        row: usize,
    },
    /// `Grant::LedgerClearer` without `Grant::LedgerReader` before it (#624).
    LedgerClearerWithoutReader {
        row: usize,
    },
    /// A second row holds `Grant::GraphicsPort`, `Grant::InputSeat`, `Grant::AuditReader`,
    /// `Grant::AuditStore`, `Grant::ConsoleService`, `Grant::LedgerService` or (#709, #710: the
    /// kernel keeps one boot epoch and one set of session ends for one storage service)
    /// `Grant::ObjectServiceRole`.
    DuplicateExclusiveGrant {
        row: usize,
    },
    /// A graphics role holder does not list the `Grant::GraphicsPort` row in `depends_on`
    /// (or no earlier row holds `GraphicsPort`).
    GraphicsRoleWithoutPortDependency {
        row: usize,
    },
    /// A `Grant::ConsoleClient`, `Grant::ConsoleSession` or `Grant::ConsoleFrontEnd` holder
    /// does not list the `Grant::ConsoleService` row in `depends_on` (or no earlier row holds
    /// `ConsoleService`).
    ConsoleClientWithoutServiceDependency {
        row: usize,
    },
    /// A `Grant::AuditStore` holder does not list the `Grant::ObjectServiceRole` row in
    /// `depends_on` (or no earlier row holds `ObjectServiceRole`).
    AuditStoreWithoutStorageDependency {
        row: usize,
    },
    /// A directory grant holder (`Grant::HomeDirectory`, `Grant::DocumentsDirectory`), a
    /// `Grant::AppState` holder (#464) or a `Grant::AppInstaller` holder (#447) does not list
    /// the `Grant::ObjectServiceRole` row in `depends_on` (or no earlier row holds
    /// `ObjectServiceRole`).
    DirectoryWithoutStorageDependency {
        row: usize,
    },
    /// A row holds two directory grants ([`DIRECTORY_GRANTS`](super::DIRECTORY_GRANTS)): the launch page carries one.
    TwoDirectoryGrants {
        row: usize,
    },
    /// A row holds both `Grant::ConsoleClient` and `Grant::ConsoleSession`: one console port
    /// record per holder.
    ConsoleClientAndSession {
        row: usize,
    },
    /// `memory_pages` is above `NATIVE_MEMORY_MAX_BUDGET_PAGES`, or set on a Linux row.
    MemoryBudgetOutOfRange {
        row: usize,
    },
    /// A liveness period on a Linux row, which cannot report health, or one shorter than
    /// `MIN_LIVENESS_REPORTS` report intervals.
    LivenessOutOfRange {
        row: usize,
    },
    /// `slot_allowance` is not above `HOLDER_SLOT_QUOTA` or is above `MAX_SLOT_ALLOWANCE`.
    SlotAllowanceOutOfRange {
        row: usize,
    },
    /// With this row, the allowances add up to more than the `MAX_SLOTS` table.
    SlotAllowancesExceedTable {
        row: usize,
    },
    /// `launch_name` is not a valid launcher name (`AppName`).
    InvalidLaunchName {
        row: usize,
    },
    /// An earlier row has the same `launch_name`.
    DuplicateLaunchName {
        row: usize,
    },
    /// A `Start::OnRequest` row has no `launch_name`, or restarts other than `Never`.
    OnRequestRowMisdeclared {
        row: usize,
    },
    /// `depends_on` names a `Start::OnRequest` row, which may never run.
    DependsOnRequestRow {
        row: usize,
    },
    /// #568: a `Start::AtBootOnce` row is a Linux row, restarts other than `Never`, has a
    /// `launch_name` or a liveness period.
    OneShotRowMisdeclared {
        row: usize,
    },
    /// #568: `depends_on` names a `Start::AtBootOnce` row, which is not running once done.
    DependsOnOneShotRow {
        row: usize,
    },
    /// #473: `Grant::GraphicsSettings` without `Grant::GraphicsAppRole` before it, whose
    /// capability carries the right.
    GraphicsSettingsWithoutAppRole {
        row: usize,
    },
    /// #473: `Grant::SettingsReader` beside a directory grant or `Grant::AppState`: its handle
    /// takes the launch page's directory fields, and the boot instance it is for writes
    /// nothing.
    SettingsReaderWithDirectory {
        row: usize,
    },
    /// #459: `Grant::OpenWith` without `Grant::HomeDirectory` and a launcher grant
    /// (`Grant::LauncherClient` or, #600, `Grant::LauncherStartWith`) before it: the folder
    /// the handed-over file comes from, and the start it rides on.
    OpenWithWithoutHomeAndLauncher {
        row: usize,
    },
}

/// Allowances within the table's total also fit the table's allowance entries, since each is
/// above the default quota.
const _: () = assert!(MAX_SLOTS / (HOLDER_SLOT_QUOTA + 1) <= MAX_SLOT_ALLOWANCES);

/// Checks the invariants the kernel and init rely on. Kernel scenario manifests call this in a
/// `const` assertion so a malformed row fails the build.
/// The shortest liveness period a row may declare.
pub const MIN_LIVENESS_PERIOD_NS: u64 = MIN_LIVENESS_REPORTS * HEALTH_REPORT_INTERVAL_NS;

pub const fn validate_manifest(manifest: &[ServiceSpec]) -> Result<(), ManifestError> {
    let mut allowance_total = 0;
    let mut row = 0;
    while row < manifest.len() {
        let spec = &manifest[row];
        if spec.id.0 == 0 {
            return Err(ManifestError::ZeroServiceId { row });
        }
        if let Some(allowance) = spec.slot_allowance {
            if allowance <= HOLDER_SLOT_QUOTA || allowance > MAX_SLOT_ALLOWANCE {
                return Err(ManifestError::SlotAllowanceOutOfRange { row });
            }
            allowance_total += allowance;
            if allowance_total > MAX_SLOTS {
                return Err(ManifestError::SlotAllowancesExceedTable { row });
            }
        }
        if spec.memory_pages > NATIVE_MEMORY_MAX_BUDGET_PAGES
            || (spec.memory_pages != 0 && spec.image.is_linux())
        {
            return Err(ManifestError::MemoryBudgetOutOfRange { row });
        }
        if let Some(period_ns) = spec.liveness.period_ns() {
            if spec.image.is_linux() || period_ns < MIN_LIVENESS_PERIOD_NS {
                return Err(ManifestError::LivenessOutOfRange { row });
            }
        }
        let mut earlier = 0;
        while earlier < row {
            if manifest[earlier].id.0 == spec.id.0 {
                return Err(ManifestError::DuplicateServiceId { row });
            }
            earlier += 1;
        }
        if let Some(name) = spec.launch_name {
            if AppName::new(name.as_bytes()).is_none() {
                return Err(ManifestError::InvalidLaunchName { row });
            }
            let mut earlier = 0;
            while earlier < row {
                if let Some(other) = manifest[earlier].launch_name {
                    if bytes_equal(other.as_bytes(), name.as_bytes()) {
                        return Err(ManifestError::DuplicateLaunchName { row });
                    }
                }
                earlier += 1;
            }
        }
        if matches!(spec.start, Start::OnRequest)
            && (spec.launch_name.is_none() || !matches!(spec.restart, RestartSpec::Never))
        {
            return Err(ManifestError::OnRequestRowMisdeclared { row });
        }
        if matches!(spec.start, Start::AtBootOnce)
            && (spec.image.is_linux()
                || !matches!(spec.restart, RestartSpec::Never)
                || spec.launch_name.is_some()
                || spec.liveness.period_ns().is_some())
        {
            return Err(ManifestError::OneShotRowMisdeclared { row });
        }
        let mut grant = 0;
        while grant < spec.grants.len() {
            let mut other = grant + 1;
            while other < spec.grants.len() {
                if spec.grants[grant] as u8 == spec.grants[other] as u8 {
                    return Err(ManifestError::DuplicateGrant { row });
                }
                other += 1;
            }
            if !grant_supported_by_image(spec.grants[grant], spec.image) {
                return Err(ManifestError::GrantNotSupportedByImage { row });
            }
            if matches!(spec.grants[grant], Grant::ConsoleInput)
                && !grants_before(spec.grants, grant, Grant::Console)
            {
                return Err(ManifestError::ConsoleInputWithoutConsole { row });
            }
            if matches!(spec.grants[grant], Grant::NetworkStats)
                && !grants_before(spec.grants, grant, Grant::NativeNetworkClient)
            {
                return Err(ManifestError::NetworkStatsWithoutClient { row });
            }
            if matches!(spec.grants[grant], Grant::LauncherPower)
                && !grants_before(spec.grants, grant, Grant::LauncherClient)
            {
                return Err(ManifestError::LauncherPowerWithoutClient { row });
            }
            if matches!(spec.grants[grant], Grant::LedgerClearer)
                && !grants_before(spec.grants, grant, Grant::LedgerReader)
            {
                return Err(ManifestError::LedgerClearerWithoutReader { row });
            }
            if matches!(spec.grants[grant], Grant::OpenWith)
                && !(grants_before(spec.grants, grant, Grant::HomeDirectory)
                    && (grants_before(spec.grants, grant, Grant::LauncherClient)
                        || grants_before(spec.grants, grant, Grant::LauncherStartWith)))
            {
                return Err(ManifestError::OpenWithWithoutHomeAndLauncher { row });
            }
            if matches!(spec.grants[grant], Grant::GraphicsSettings)
                && !grants_before(spec.grants, grant, Grant::GraphicsAppRole)
            {
                return Err(ManifestError::GraphicsSettingsWithoutAppRole { row });
            }
            if matches!(
                spec.grants[grant],
                Grant::GraphicsPort
                    | Grant::InputSeat
                    | Grant::AuditReader
                    | Grant::AuditStore
                    | Grant::ConsoleService
                    | Grant::LedgerService
                    | Grant::ObjectServiceRole
            ) && earlier_row_grants(manifest, row, spec.grants[grant])
            {
                return Err(ManifestError::DuplicateExclusiveGrant { row });
            }
            if matches!(spec.grants[grant], Grant::AuditStore)
                && !depends_on_row_granting(manifest, row, Grant::ObjectServiceRole)
            {
                return Err(ManifestError::AuditStoreWithoutStorageDependency { row });
            }
            if (directory_grant_id(spec.grants[grant]).is_some()
                || matches!(
                    spec.grants[grant],
                    Grant::AppState | Grant::AppInstaller | Grant::SettingsReader
                ))
                && !depends_on_row_granting(manifest, row, Grant::ObjectServiceRole)
            {
                return Err(ManifestError::DirectoryWithoutStorageDependency { row });
            }
            if directory_grant_id(spec.grants[grant]).is_some()
                && grants_directory_before(spec.grants, grant)
            {
                return Err(ManifestError::TwoDirectoryGrants { row });
            }
            if matches!(
                spec.grants[grant],
                Grant::GraphicsShellRole | Grant::GraphicsAppRole
            ) && !depends_on_graphics_port(manifest, row)
            {
                return Err(ManifestError::GraphicsRoleWithoutPortDependency { row });
            }
            if matches!(
                spec.grants[grant],
                Grant::ConsoleClient | Grant::ConsoleSession | Grant::ConsoleFrontEnd
            ) && !depends_on_row_granting(manifest, row, Grant::ConsoleService)
            {
                return Err(ManifestError::ConsoleClientWithoutServiceDependency { row });
            }
            grant += 1;
        }
        if spec.grants(Grant::ConsoleClient) && spec.grants(Grant::ConsoleSession) {
            return Err(ManifestError::ConsoleClientAndSession { row });
        }
        if spec.grants(Grant::SettingsReader)
            && (spec.grants(Grant::AppState)
                || grants_directory_before(spec.grants, spec.grants.len()))
        {
            return Err(ManifestError::SettingsReaderWithDirectory { row });
        }
        if matches!(spec.image, ServiceImage::Storage)
            && spec.grants(Grant::ObjectServiceRole)
                != (spec.mode == STORAGE_SERVICE_MODE_OBJECT_SERVICE)
        {
            return Err(ManifestError::ObjectServiceRoleModeMismatch { row });
        }
        let mut dependency = 0;
        while dependency < spec.depends_on.len() {
            let mut found = false;
            let mut earlier = 0;
            while earlier < row {
                if manifest[earlier].id.0 == spec.depends_on[dependency].0 {
                    found = true;
                }
                earlier += 1;
            }
            if !found {
                return Err(ManifestError::DependencyNotEarlier { row });
            }
            if let Some(depended) = find_service(manifest, spec.depends_on[dependency]) {
                if matches!(depended.start, Start::OnRequest) {
                    return Err(ManifestError::DependsOnRequestRow { row });
                }
                if matches!(depended.start, Start::AtBootOnce) {
                    return Err(ManifestError::DependsOnOneShotRow { row });
                }
            }
            dependency += 1;
        }
        row += 1;
    }
    Ok(())
}

/// Linux-personality grants go only to Linux rows, and Linux rows hold nothing else: the native
/// grants are applied through the native bootstrap page or service registration. `Console` is
/// shared with the desktop, audit and console images, and `ConsoleClient` with the desktop
/// images and the Linux shell, whose output goes through the console service (#310); each graphics, display, input, audit and console-service grant has one image.
pub(super) const fn grant_supported_by_image(grant: Grant, image: ServiceImage) -> bool {
    match grant {
        Grant::ObjectServiceRole => matches!(image, ServiceImage::Storage),
        Grant::BlockDevice | Grant::NetworkService => {
            !matches!(
                image,
                ServiceImage::LinuxShell | ServiceImage::Audit | ServiceImage::Console
            ) && !image.is_desktop()
        }
        Grant::Console => {
            matches!(
                image,
                ServiceImage::LinuxShell
                    | ServiceImage::Audit
                    | ServiceImage::Console
                    | ServiceImage::SpawnProbe
                    | ServiceImage::NativeShell
            ) || image.is_desktop()
        }
        Grant::ConsoleService => matches!(image, ServiceImage::Console),
        Grant::ConsoleClient => {
            image.is_desktop()
                || matches!(image, ServiceImage::LinuxShell | ServiceImage::NativeShell)
        }
        Grant::ConsoleSession => {
            matches!(image, ServiceImage::LinuxShell | ServiceImage::NativeShell)
        }
        Grant::ConsoleFrontEnd => matches!(image, ServiceImage::Terminal),
        Grant::AuditReader | Grant::AuditStore | Grant::LedgerService => {
            matches!(image, ServiceImage::Audit)
        }
        Grant::LedgerReader => {
            !image.is_linux()
                && !matches!(
                    image,
                    ServiceImage::Storage
                        | ServiceImage::Network
                        | ServiceImage::Console
                        | ServiceImage::Audit
                )
        }
        // #624: only where the person types: the native shells.
        Grant::LedgerClearer => matches!(image, ServiceImage::NativeShell),
        Grant::ConsoleInput | Grant::TmpObjects | Grant::NetworkClient => {
            matches!(image, ServiceImage::LinuxShell)
        }
        Grant::NativeNetworkClient | Grant::NetworkStats => {
            !image.is_linux() && !matches!(image, ServiceImage::Network)
        }
        Grant::GraphicsPort | Grant::DisplayPresenter | Grant::InputSeat => {
            matches!(image, ServiceImage::Compositor)
        }
        Grant::GraphicsShellRole => matches!(image, ServiceImage::DesktopShell),
        // The rail, and the native shell's `apps` and `start` (#391).
        Grant::LauncherPower => {
            matches!(
                image,
                ServiceImage::DesktopShell | ServiceImage::NativeShell
            )
        }
        // The rail, and the native shells' `apps`, `start` and `open`. Never the file picker
        // (#600): its open-with starts the app it hands a file to with the narrower grant.
        Grant::LauncherClient => {
            matches!(
                image,
                ServiceImage::DesktopShell | ServiceImage::NativeShell
            )
        }
        // #600: `START_WITH` only, for the file picker's "Open in Documents".
        Grant::LauncherStartWith => matches!(image, ServiceImage::FilePicker),
        // #459: the two places a person chooses a file to open: the native shell's `open` and
        // the file picker's window.
        Grant::OpenWith => matches!(image, ServiceImage::NativeShell | ServiceImage::FilePicker),
        Grant::GraphicsAppRole => {
            matches!(
                image,
                ServiceImage::Playground
                    | ServiceImage::Terminal
                    | ServiceImage::Monitor
                    | ServiceImage::Documents
                    | ServiceImage::Settings
                    | ServiceImage::FilePicker
                    | ServiceImage::Hostile
            )
        }
        // #473: the Settings image alone may change the layout and the display mode, and
        // read its own record from its boot row.
        Grant::GraphicsSettings | Grant::SettingsReader => matches!(image, ServiceImage::Settings),
        Grant::NativeSpawn => {
            !image.is_linux()
                && !matches!(
                    image,
                    ServiceImage::Storage
                        | ServiceImage::Network
                        | ServiceImage::Console
                        | ServiceImage::Audit
                )
        }
        // A Linux process cannot make the native call.
        Grant::SystemObserver => !image.is_linux(),
        // #458: the file picker lists home with it; the kernel hands out only single files.
        Grant::HomeDirectory => {
            matches!(image, ServiceImage::NativeShell | ServiceImage::FilePicker)
        }
        // #447: the native shell's `app install`, `app list` and `app remove`.
        Grant::AppInstaller => matches!(image, ServiceImage::NativeShell),
        // #448: the rail's list of installed apps, by name only.
        Grant::AppNames => matches!(image, ServiceImage::DesktopShell),
        // #464: the graphics apps, whose launch page carries the state directory.
        Grant::DocumentsDirectory | Grant::AppState => matches!(
            image,
            ServiceImage::Playground
                | ServiceImage::Terminal
                | ServiceImage::Monitor
                | ServiceImage::Documents
                | ServiceImage::Settings
        ),
    }
}

/// Whether a grant before index `index` of `grants` is a directory grant.
pub(super) const fn grants_directory_before(grants: &[Grant], index: usize) -> bool {
    let mut earlier = 0;
    while earlier < index {
        if directory_grant_id(grants[earlier]).is_some() {
            return true;
        }
        earlier += 1;
    }
    false
}

const fn earlier_row_grants(manifest: &[ServiceSpec], row: usize, wanted: Grant) -> bool {
    let mut earlier = 0;
    while earlier < row {
        if manifest[earlier].grants(wanted) {
            return true;
        }
        earlier += 1;
    }
    false
}

/// Whether row `row` lists, in `depends_on`, an earlier row holding `Grant::GraphicsPort`.
const fn depends_on_graphics_port(manifest: &[ServiceSpec], row: usize) -> bool {
    depends_on_row_granting(manifest, row, Grant::GraphicsPort)
}

/// Whether row `row` lists, in `depends_on`, an earlier row holding `wanted`.
const fn depends_on_row_granting(manifest: &[ServiceSpec], row: usize, wanted: Grant) -> bool {
    let depends_on = manifest[row].depends_on;
    let mut dependency = 0;
    while dependency < depends_on.len() {
        let mut earlier = 0;
        while earlier < row {
            if manifest[earlier].id.0 == depends_on[dependency].0
                && manifest[earlier].grants(wanted)
            {
                return true;
            }
            earlier += 1;
        }
        dependency += 1;
    }
    false
}

/// The row holding `Grant::ConsoleService`, whose live instance the console client grants name.
pub const fn console_service_row(manifest: &[ServiceSpec]) -> Option<&ServiceSpec> {
    let mut index = 0;
    while index < manifest.len() {
        if manifest[index].grants(Grant::ConsoleService) {
            return Some(&manifest[index]);
        }
        index += 1;
    }
    None
}

/// The row holding `Grant::GraphicsPort`, whose live instance the graphics role grants name.
pub const fn graphics_port_row(manifest: &[ServiceSpec]) -> Option<&ServiceSpec> {
    let mut index = 0;
    while index < manifest.len() {
        if manifest[index].grants(Grant::GraphicsPort) {
            return Some(&manifest[index]);
        }
        index += 1;
    }
    None
}

const fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// The row whose `launch_name` is `name`.
pub fn find_launchable<'a>(manifest: &'a [ServiceSpec], name: &[u8]) -> Option<&'a ServiceSpec> {
    manifest
        .iter()
        .find(|spec| spec.launch_name.is_some_and(|own| own.as_bytes() == name))
}

const fn grants_before(grants: &[Grant], end: usize, wanted: Grant) -> bool {
    let mut index = 0;
    while index < end {
        if grants[index] as u8 == wanted as u8 {
            return true;
        }
        index += 1;
    }
    false
}
