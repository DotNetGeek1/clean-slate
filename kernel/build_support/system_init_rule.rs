// #218 S3b: the one rule for which kernel builds launch userspace init. Shared by `build.rs`,
// which emits `cfg(clean_slate_system_init)` from it, and by the kernel's drift test.

/// The only Cargo features a build may enable and still launch init. `system-test-hooks`
/// (#218 S7b) is the default image plus the `test-system` fault hook, so it must launch init too.
/// `linux-personality` (#441) is the default image plus the Linux personality and the BusyBox
/// shell rows (`cargo xtask run --busybox`, the BusyBox boot of `test-system`).
pub const SYSTEM_INIT_ALLOWED_FEATURES: &[&str] =
    &["gdb-entry", "system-test-hooks", "linux-personality"];

/// A build launches init exactly when it enables no Cargo feature other than those in
/// [`SYSTEM_INIT_ALLOWED_FEATURES`]. Every other build reaching the end of boot runs the demo
/// threads instead.
pub fn launches_system_init<'a>(enabled_features: impl IntoIterator<Item = &'a str>) -> bool {
    enabled_features
        .into_iter()
        .all(|feature| SYSTEM_INIT_ALLOWED_FEATURES.contains(&feature))
}
