//! #389 native spawn lane (`cargo xtask test-m10-spawn`).
//!
//! The spawn host tests (the ABI's grants, handles, statuses and argument block, the program
//! table, the runtime's `spawn`/`wait`/`stop` against the fake kernel, the hello program and
//! the probe's steps, and the kernel's grant-subset and teardown tests), then one boot of the
//! `m10-spawn-self-test` kernel. A native app whose row holds the console and
//! `Grant::NativeSpawn` starts `hello one two`, which prints its two arguments and exits 0;
//! then an exit code, a fault and a stop. Its start with a grant it does not hold is refused and
//! audited, an unknown program is not found, and the child it exits with is torn down with it.
//!
//! #446: then the installed-package host tests (the apps directory's install record, the
//! kernel's package checks with their fault injection) and one boot of the
//! `m10-spawn-package-self-test` kernel on a data disk this lane writes ([`write_apps_disk`]):
//! a store whose apps directory holds four packages of `hello` under names the program table
//! does not have. The probe starts the good one, which prints its line and exits 0; the one
//! asking for a grant its install record does not allow is refused and audited; the corrupt
//! and the truncated ones are refused, and the kernel does not fault.

use std::fs;
use std::time::Duration;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_native_abi::apps::{InstallRecord, APPS_DIRECTORY_ID};
use clean_slate_native_abi::directory::{entry_object_id, DirectoryTable};
use clean_slate_native_abi::spawn::PROGRAM_BUILTIN_MAX;
use clean_slate_package::{GrantId, HASH_OFFSET, HEADER_SIZE};
use clean_slate_service_fixtures::spawn_probe::{
    PACKAGE_CORRUPT, PACKAGE_HELLO, PACKAGE_HELLO_PROGRAM, PACKAGE_TRUNCATED, PACKAGE_UNDECLARED,
    PACKAGE_UNDECLARED_PROGRAM,
};
use clean_slate_store::service::object_name;
use clean_slate_store::ObjectStore;

use crate::marker_spec::MarkerSet;
use crate::package::hello_package_named;
use crate::{
    build_native_userspace_bin, m5_data_disk_path, m5_storage_vm_config, reset_m5_data_disk_image,
    run_cargo_package_tests, run_vm_inner_with_config, VmLaunchConfig, XtaskError,
    M5_DATA_DISK_SIZE_BYTES,
};

const FEATURE: &str = "m10-spawn-self-test";
const PACKAGE_FEATURE: &str = "m10-spawn-package-self-test";
const TIMEOUT: Duration = Duration::from_secs(90);

pub(crate) const MARKERS: [&str; 15] = [
    "[M10.spawn] probe started pid=",
    "spawn probe started",
    "[SPWN] start program=hello pid=",
    "hello: one two",
    "[M10.spawn] step exit",
    "[M10.spawn] step exit-code",
    "[M10.spawn] step fault",
    "[SPWN] stopped pid=",
    "[M10.spawn] step stop",
    "[SPWN] start refused parent=",
    "[M10.spawn] refusal audited actor=",
    "[M10.spawn] step unknown",
    "[M10.spawn] exiting with child pid=",
    "[M10.spawn] orphan pid=",
    "[M10.spawn] PASS pid=",
];

/// #446: the package boot, in order.
pub(crate) const PACKAGE_MARKERS: [&str; 14] = [
    // The storage service (`STORAGE_SERVICE_ID`, 0x5100).
    "[M10.spawn] service 20736 started pid=",
    "[M10.spawn] probe started pid=",
    "spawn probe started",
    "[SPWN] start package=hellopkg program=32768 pid=",
    "matches-manifest=1",
    "hello: pkg",
    "[M10.spawn] step package-start",
    "[SPWN] package refused parent=",
    "package=grantpkg reason=grant-not-allowed",
    "[M10.spawn] package refusal audited actor=",
    "[M10.spawn] step package-grant-refused",
    "package=badhash reason=package-hash",
    "package=truncpkg reason=package-truncated",
    "[M10.spawn] PASS packages pid=",
];

pub(crate) fn run() -> Result<(), XtaskError> {
    run_cargo_package_tests("clean-slate-native-abi", &["spawn"])?;
    run_cargo_package_tests("clean-slate-service-fixtures", &["native_programs"])?;
    run_cargo_package_tests("clean-slate-service-fixtures", &["spawn_probe"])?;
    run_cargo_package_tests("clean-slate-runtime", &["--features", "fake", "process"])?;
    run_cargo_package_tests("clean-slate-programs", &[])?;
    run_cargo_package_tests("clean-slate-kernel", &["--lib", "--", "native_spawn"])?;

    build_native_userspace_bin("clean-slate-programs", "clean-slate-spawn-probe-userspace")?;
    run_vm_inner_with_config(
        false,
        false,
        &[FEATURE],
        Some((MarkerSet::Ordered(&MARKERS), TIMEOUT)),
        VmLaunchConfig {
            kernel_release: true,
            ..VmLaunchConfig::default()
        },
    )?;

    run_cargo_package_tests("clean-slate-native-abi", &["apps"])?;
    run_cargo_package_tests("clean-slate-kernel", &["--lib", "--", "package_launch"])?;
    reset_m5_data_disk_image()?;
    write_apps_disk()?;
    run_vm_inner_with_config(
        false,
        false,
        &[PACKAGE_FEATURE],
        Some((MarkerSet::Ordered(&PACKAGE_MARKERS), TIMEOUT)),
        VmLaunchConfig {
            kernel_release: true,
            ..m5_storage_vm_config()
        },
    )?;
    println!("[M10.spawn] lane PASS");
    Ok(())
}

/// One app the lane installs: its entry's name, program number, allowed grants (package grant
/// id bits), the package bytes on disk and the hash and length its record states.
struct Installed {
    name: &'static str,
    program: u16,
    allowed: u64,
    package: Vec<u8>,
    recorded_hash: [u8; 32],
    recorded_len: usize,
}

fn bits(grants: &[GrantId]) -> u64 {
    grants.iter().fold(0, |bits, grant| bits | 1 << grant.id())
}

fn hash_of(package: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&package[HASH_OFFSET..HEADER_SIZE]);
    hash
}

fn installed(name: &'static str, program: u16, package: Vec<u8>, allowed: u64) -> Installed {
    Installed {
        name,
        program,
        allowed,
        recorded_hash: hash_of(&package),
        recorded_len: package.len(),
        package,
    }
}

/// The four apps of the package boot. Each is `hello` (`programs/`), packaged under a name the
/// program table does not have; the store, not the kernel image, is where the probe's
/// `hellopkg` comes from.
fn apps() -> Result<Vec<Installed>, XtaskError> {
    let console = bits(&[GrantId::Console]);
    let hello = hello_package_named(PACKAGE_HELLO, &[GrantId::Console])?;
    let undeclared = hello_package_named(
        PACKAGE_UNDECLARED,
        &[GrantId::Console, GrantId::NetworkClient],
    )?;
    // Installed, then one image byte changed: the record's hash is the package's as installed.
    let mut corrupt = installed(
        PACKAGE_CORRUPT,
        PROGRAM_BUILTIN_MAX + 3,
        hello_package_named(PACKAGE_CORRUPT, &[GrantId::Console])?,
        console,
    );
    let last = corrupt.package.len() - 1;
    corrupt.package[last] ^= 0x5a;
    // Cut short by 100 bytes, with a record that states the shorter length.
    let mut truncated = installed(
        PACKAGE_TRUNCATED,
        PROGRAM_BUILTIN_MAX + 4,
        hello_package_named(PACKAGE_TRUNCATED, &[GrantId::Console])?,
        console,
    );
    truncated.package.truncate(truncated.package.len() - 100);
    truncated.recorded_len = truncated.package.len();
    Ok(vec![
        installed(PACKAGE_HELLO, PACKAGE_HELLO_PROGRAM, hello, console),
        installed(
            PACKAGE_UNDECLARED,
            PACKAGE_UNDECLARED_PROGRAM,
            undeclared,
            console,
        ),
        corrupt,
        truncated,
    ])
}

/// The apps-directory entry of `app`: its install record, then its package bytes.
fn entry_bytes(app: &Installed) -> Result<Vec<u8>, XtaskError> {
    let len = u32::try_from(app.recorded_len)
        .map_err(|_| XtaskError::Validation(format!("{}: package too large", app.name)))?;
    let record = InstallRecord::new(
        app.name.as_bytes(),
        app.program,
        app.allowed,
        len,
        app.recorded_hash,
    )
    .ok_or_else(|| XtaskError::Validation(format!("{}: no install record", app.name)))?;
    let mut entry = record.encode().to_vec();
    entry.extend_from_slice(&app.package);
    Ok(entry)
}

/// Writes the m5 data disk as a formatted store whose apps directory holds [`apps`]: the test
/// path that puts packages in the apps directory until the shell's installer (#447) does.
fn write_apps_disk() -> Result<(), XtaskError> {
    let geometry = BlockGeometry::new(
        BlockDeviceId::new(1),
        512,
        M5_DATA_DISK_SIZE_BYTES / 512,
        8,
        false,
    )
    .map_err(|error| XtaskError::Validation(format!("apps disk geometry: {error:?}")))?;
    let device = FakeBlockDevice::new(geometry)
        .map_err(|error| XtaskError::Validation(format!("apps disk: {error:?}")))?;
    let store_error = |error| XtaskError::Validation(format!("apps disk store: {error:?}"));
    let mut store = ObjectStore::format(device).map_err(store_error)?;
    let mut table = DirectoryTable::empty();
    for (slot, app) in apps()?.iter().enumerate() {
        let entry = entry_bytes(app)?;
        table
            .create_at(slot, app.name.as_bytes())
            .map_err(|error| XtaskError::Validation(format!("{}: {error:?}", app.name)))?;
        if let Some(listed) = table.entry_mut(slot) {
            listed.len = u32::try_from(entry.len()).unwrap_or(u32::MAX);
        }
        let id = entry_object_id(APPS_DIRECTORY_ID, slot);
        store
            .write_object(id, &object_name(id), &entry)
            .map_err(store_error)?;
        println!(
            "[M10.spawn] installed {} slot={slot} entry={} bytes",
            app.name,
            entry.len()
        );
    }
    store
        .write_object(
            APPS_DIRECTORY_ID,
            &object_name(APPS_DIRECTORY_ID),
            &table.encode(),
        )
        .map_err(store_error)?;
    store.commit().map_err(store_error)?;
    let device = store.into_inner();
    fs::write(m5_data_disk_path(), device.durable_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_its_record_then_its_package() {
        let app = Installed {
            name: "hellopkg",
            program: PACKAGE_HELLO_PROGRAM,
            allowed: 1 << 1,
            package: vec![1, 2, 3],
            recorded_hash: [9; 32],
            recorded_len: 3,
        };
        let entry = entry_bytes(&app).unwrap();
        let record = InstallRecord::decode(&entry).unwrap();
        assert_eq!(record.name(), b"hellopkg");
        assert_eq!(record.entry_len(), entry.len());
        assert_eq!(&entry[entry.len() - 3..], &[1, 2, 3]);
    }
}
