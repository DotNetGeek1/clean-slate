//! #389 native spawn lane (`cargo xtask test-m10-spawn`).
//!
//! The spawn host tests (the ABI's grants, handles, statuses and argument block, the program
//! table, the runtime's `spawn`/`wait`/`stop` against the fake kernel, the hello program and
//! the probe's steps, and the kernel's grant-subset and teardown tests), then one boot of the
//! `m10-spawn-self-test` kernel. A native app whose row holds the console and
//! `Grant::NativeSpawn` starts `hello one two`, which prints its two arguments and exits 0;
//! then an exit code, a fault and a stop. Its start with a grant it does not hold is refused and
//! audited, an unknown program is not found, and the child it exits with is torn down with it.

use std::time::Duration;

use crate::marker_spec::MarkerSet;
use crate::{
    build_native_userspace_bin, run_cargo_package_tests, run_vm_inner_with_config, VmLaunchConfig,
    XtaskError,
};

const FEATURE: &str = "m10-spawn-self-test";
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
    println!("[M10.spawn] lane PASS");
    Ok(())
}
