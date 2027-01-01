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
//! #446: then the installed-package host tests (the apps folder's install record (copied from #447), the
//! kernel's package checks with their fault injection) and one boot of the
//! `m10-spawn-package-self-test` kernel on a data disk this lane writes ([`write_apps_disk`]):
//! a store whose apps folder holds five packages of `hello` under names the program table
//! does not have. The probe starts the good one, which prints its line and exits 0; the one
//! asking for a grant its install record does not allow is refused and audited; the corrupt
//! and the truncated ones are refused, and the kernel does not fault. #563: `hellopkg`'s
//! record is version 2, approving exactly the memory its manifest asks for; `mempkg`'s
//! approves one stack page fewer than its manifest asks for, and it is refused and audited;
//! the other records are version 1 (from before approved memory) and still start or are
//! refused as before. #578: the probe then asks for the same starts queued (START_QUEUED,
//! stepped with LOAD_RESULT each time the kernel sets its work-set bit): `hellopkg` and the
//! table's `hello` start, and each refused start is refused with the same status and leaves the
//! same audit record as its blocking start, which the kernel counts (two of each).

use std::fs;
use std::time::Duration;

use clean_slate_block::fake::FakeBlockDevice;
use clean_slate_block::{BlockDeviceId, BlockGeometry};
use clean_slate_native_abi::apps::{
    package_file_name, record_file_name, ApprovedMemory, InstallRecord, APPS_DIRECTORY_ID,
    INSTALL_RECORD_BYTES,
};
use clean_slate_package::{GrantId, HASH_OFFSET, HEADER_SIZE};
use clean_slate_service_fixtures::spawn_probe::{
    PACKAGE_CORRUPT, PACKAGE_CORRUPT_PROGRAM, PACKAGE_HELLO, PACKAGE_HELLO_PROGRAM, PACKAGE_MEMORY,
    PACKAGE_MEMORY_PROGRAM, PACKAGE_TRUNCATED, PACKAGE_TRUNCATED_PROGRAM, PACKAGE_UNDECLARED,
    PACKAGE_UNDECLARED_PROGRAM,
};
use clean_slate_store::service::{
    ensure_folder_directories, object_name, resolve_folder_directory,
};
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

/// #446: the package boot, in order. #578: then the same starts queued (START_QUEUED, stepped
/// on its work-set bit): both programs start, and each refusal leaves the record its blocking
/// start left.
pub(crate) const PACKAGE_MARKERS: [&str; 27] = [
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
    "[M10.spawn] damaged package audited actor=",
    "package=truncpkg reason=package-truncated",
    "[M10.spawn] damaged package audited actor=",
    "package=mempkg reason=memory-not-approved",
    "[M10.spawn] memory refusal audited actor=",
    "[SPWN] start package=hellopkg program=32768 pid=",
    "[SPWN] start program=hello pid=",
    "[M10.spawn] step package-queued-start",
    "[M10.spawn] queued refusal audited as blocking case=0 records=2",
    "[M10.spawn] queued refusal audited as blocking case=32769 records=2",
    "[M10.spawn] queued refusal audited as blocking case=32770 records=2",
    "[M10.spawn] queued refusal audited as blocking case=32771 records=2",
    "[M10.spawn] queued refusal audited as blocking case=32772 records=2",
    "[M10.spawn] step package-queued-refused",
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

/// One app the lane installs: its name, program number, requested and allowed grants (package
/// grant id bits), the package bytes on disk and the hash and length its record states.
pub(crate) struct Installed {
    name: &'static str,
    program: u16,
    requested: u64,
    allowed: u64,
    package: Vec<u8>,
    recorded_hash: [u8; 32],
    recorded_len: usize,
    /// #563: the memory a version 2 record approves; `None` writes a version 1 record.
    pub(crate) memory: Option<ApprovedMemory>,
}

pub(crate) fn bits(grants: &[GrantId]) -> u64 {
    grants.iter().fold(0, |bits, grant| bits | 1 << grant.id())
}

pub(crate) fn hash_of(package: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&package[HASH_OFFSET..HEADER_SIZE]);
    hash
}

/// `package`, installed as `name` with `allowed` of the grants its manifest asks for.
pub(crate) fn installed(
    name: &'static str,
    program: u16,
    package: Vec<u8>,
    allowed: u64,
) -> Installed {
    let requested = clean_slate_package::Package::parse(&package)
        .map(|parsed| {
            parsed
                .grants()
                .fold(0, |bits, grant| bits | 1 << grant.id())
        })
        .unwrap_or(0);
    Installed {
        name,
        program,
        requested,
        allowed: allowed & requested,
        recorded_hash: hash_of(&package),
        recorded_len: package.len(),
        package,
        memory: None,
    }
}

/// The memory `package`'s manifest asks for, as a version 2 record approves it (#563).
pub(crate) fn asked_memory(package: &[u8]) -> Result<ApprovedMemory, XtaskError> {
    let parsed = clean_slate_package::Package::parse(package)
        .map_err(|error| XtaskError::Validation(format!("package: {error:?}")))?;
    let pages = |pages: u32| {
        u16::try_from(pages).map_err(|_| XtaskError::Validation("package memory".to_owned()))
    };
    Ok(ApprovedMemory {
        heap_pages: pages(parsed.heap_pages())?,
        stack_pages: pages(parsed.stack_pages())?,
    })
}

/// The five apps of the package boot. Each is `hello` (`programs/`), packaged under a name the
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
        PACKAGE_CORRUPT_PROGRAM,
        hello_package_named(PACKAGE_CORRUPT, &[GrantId::Console])?,
        console,
    );
    let last = corrupt.package.len() - 1;
    corrupt.package[last] ^= 0x5a;
    // Cut short by 100 bytes, with a record that states the shorter length.
    let mut truncated = installed(
        PACKAGE_TRUNCATED,
        PACKAGE_TRUNCATED_PROGRAM,
        hello_package_named(PACKAGE_TRUNCATED, &[GrantId::Console])?,
        console,
    );
    truncated.package.truncate(truncated.package.len() - 100);
    truncated.recorded_len = truncated.package.len();
    // #563: the good package's record approves exactly what its manifest asks for.
    let mut good = installed(PACKAGE_HELLO, PACKAGE_HELLO_PROGRAM, hello, console);
    good.memory = Some(asked_memory(&good.package)?);
    // One stack page fewer approved than its manifest asks for.
    let mut memory = installed(
        PACKAGE_MEMORY,
        PACKAGE_MEMORY_PROGRAM,
        hello_package_named(PACKAGE_MEMORY, &[GrantId::Console])?,
        console,
    );
    let asked = asked_memory(&memory.package)?;
    let stack_pages = asked
        .stack_pages
        .checked_sub(1)
        .ok_or_else(|| XtaskError::Validation("hello asks for no stack".to_owned()))?;
    memory.memory = Some(ApprovedMemory {
        stack_pages,
        ..asked
    });
    Ok(vec![
        good,
        installed(
            PACKAGE_UNDECLARED,
            PACKAGE_UNDECLARED_PROGRAM,
            undeclared,
            console,
        ),
        corrupt,
        truncated,
        memory,
    ])
}

/// The install record `NAME.app` of `app`, as the installer (#447) writes it.
fn record_bytes(app: &Installed) -> Result<[u8; INSTALL_RECORD_BYTES], XtaskError> {
    let len = u32::try_from(app.recorded_len)
        .map_err(|_| XtaskError::Validation(format!("{}: package too large", app.name)))?;
    let record = InstallRecord::new(
        app.name.as_bytes(),
        app.program,
        [0; 3],
        app.requested,
        app.allowed,
        len,
        app.recorded_hash,
    )
    .and_then(|record| match app.memory {
        Some(memory) => record.with_memory(memory),
        None => Ok(record),
    })
    .map_err(|error| XtaskError::Validation(format!("{}: record: {error:?}", app.name)))?;
    Ok(record.encode())
}

/// A file's name and bytes.
pub(crate) type NamedFile = (Vec<u8>, Vec<u8>);

/// `app`'s files `NAME.csapp` and `NAME.app`, in the installer's order: the
/// package first, the record last.
pub(crate) fn app_files(app: &Installed) -> Result<[NamedFile; 2], XtaskError> {
    let name = app.name.as_bytes();
    let bad_name = || XtaskError::Validation(format!("{}: name", app.name));
    let package_file = package_file_name(name).ok_or_else(bad_name)?;
    let record_file = record_file_name(name).ok_or_else(bad_name)?;
    Ok([
        (package_file.as_bytes().to_vec(), app.package.clone()),
        (record_file.as_bytes().to_vec(), record_bytes(app)?.to_vec()),
    ])
}

/// Writes the m5 data disk as a formatted store whose apps folder holds [`apps`], each as
/// `NAME.csapp` and `NAME.app`, the files the installer (#447) writes: the test path that puts
/// packages in the apps folder without the shell.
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
    ensure_folder_directories(&mut store).map_err(store_error)?;
    let folder = resolve_folder_directory(&store, APPS_DIRECTORY_ID)
        .ok_or_else(|| XtaskError::Validation("apps disk: no apps folder".to_owned()))?;
    let mut write_file = |name: &[u8], bytes: &[u8]| -> Result<(), XtaskError> {
        let name = std::str::from_utf8(name)
            .map_err(|_| XtaskError::Validation("apps disk: file name".to_owned()))?;
        let id = store.create_file(folder, name).map_err(store_error)?;
        store
            .write_object_at(id, &object_name(id), 0, bytes)
            .map_err(store_error)
    };
    for app in apps()? {
        for (name, bytes) in app_files(&app)? {
            write_file(&name, &bytes)?;
        }
        println!(
            "[M10.spawn] installed {} program={} package={} bytes",
            app.name,
            app.program,
            app.package.len()
        );
    }
    store.commit().map_err(store_error)?;
    let device = store.into_inner();
    fs::write(m5_data_disk_path(), device.durable_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_states_the_package_it_was_written_for() {
        let app = Installed {
            name: "hellopkg",
            program: PACKAGE_HELLO_PROGRAM,
            requested: 1 << 1,
            allowed: 1 << 1,
            package: vec![1, 2, 3],
            recorded_hash: [9; 32],
            recorded_len: 3,
            memory: None,
        };
        let record = InstallRecord::decode(&record_bytes(&app).unwrap()).unwrap();
        assert_eq!(record.name(), b"hellopkg");
        assert_eq!((record.package_len, record.package_sha256), (3, [9; 32]));
        assert_eq!((record.requested, record.allowed), (1 << 1, 1 << 1));
    }
}
