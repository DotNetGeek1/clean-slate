//! `cs doctor`, and the toolchain check `cs build` runs first: rustup, cargo, the SDK, the
//! pinned toolchain, `rust-src` (for `-Z build-std`) and `rust-lld` (which links
//! `x86_64-unknown-none`). `cs doctor` also checks what `cs run` boots with ([`run_checks`]):
//! QEMU, OVMF and the system image.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use crate::guest::{find_image, find_ovmf, find_qemu, install_qemu, ToolEnv, IMAGE_ENV};
use crate::sdk::{check_sdk, read_toolchain_channel, SdkRoot, SDK_ENV};

/// What a program printed, and whether it succeeded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
}

/// The host programs and files the checks look at.
pub trait Host {
    /// Runs `program` with `args`; `None` when it cannot be started (not on `PATH`).
    fn run(&self, program: &str, args: &[&str]) -> Option<Output>;
    fn is_file(&self, path: &Path) -> bool;
    /// When `path` was last written, if that can be read.
    fn modified(&self, _path: &Path) -> Option<SystemTime> {
        None
    }
}

/// The real host. rustup never installs a toolchain on the checks' behalf.
pub struct System;

impl Host for System {
    fn run(&self, program: &str, args: &[&str]) -> Option<Output> {
        let output = Command::new(program)
            .args(args)
            .env("RUSTUP_AUTO_INSTALL", "0")
            .output()
            .ok()?;
        Some(Output {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        })
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn modified(&self, path: &Path) -> Option<SystemTime> {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Missing,
    /// Not checked, because a check it needs is missing.
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub status: Status,
    /// What was checked, and what was found.
    pub what: String,
    /// The command (or step) that fixes a missing piece.
    pub fix: Option<String>,
}

impl Check {
    fn ok(what: impl Into<String>) -> Self {
        Self {
            status: Status::Ok,
            what: what.into(),
            fix: None,
        }
    }

    fn missing(what: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            status: Status::Missing,
            what: what.into(),
            fix: Some(fix.into()),
        }
    }

    fn skipped(what: impl Into<String>) -> Self {
        Self {
            status: Status::Skipped,
            what: what.into(),
            fix: None,
        }
    }
}

/// How to install rustup on this host.
pub fn install_rustup() -> &'static str {
    if cfg!(windows) {
        "download and run rustup-init.exe from https://rustup.rs"
    } else {
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    }
}

fn install_toolchain(channel: &str) -> String {
    format!("rustup toolchain install {channel} --profile minimal --component rust-src")
}

fn add_rust_src(channel: &str) -> String {
    format!("rustup component add rust-src --toolchain {channel}")
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("").trim()
}

/// Whether `rustup toolchain list` names `channel` (`1.89.0` is `1.89.0-<host>`).
pub fn toolchain_listed(list: &str, channel: &str) -> bool {
    list.lines().any(|line| {
        let name = line.split_whitespace().next().unwrap_or("");
        name == channel || name.starts_with(&format!("{channel}-"))
    })
}

/// Whether `rustup component list --installed` names `rust-src`.
pub fn rust_src_listed(list: &str) -> bool {
    list.lines().any(|line| line.trim() == "rust-src")
}

/// The toolchain checks: `channel` installed, with `rust-src`, and its `rust-lld`.
pub fn toolchain_checks(host: &dyn Host, channel: &str) -> Vec<Check> {
    let toolchain = format!("toolchain {channel}");
    let rust_src = format!("rust-src for {channel} (-Z build-std compiles core from it)");
    let lld = format!("rust-lld for {channel} (links x86_64-unknown-none)");
    let Some(list) = host.run("rustup", &["toolchain", "list"]) else {
        return vec![
            Check::skipped(format!("{toolchain} (needs rustup)")),
            Check::skipped(format!("{rust_src} (needs rustup)")),
            Check::skipped(format!("{lld} (needs rustup)")),
        ];
    };
    if !toolchain_listed(&list.stdout, channel) {
        return vec![
            Check::missing(toolchain, install_toolchain(channel)),
            Check::skipped(format!("{rust_src} (needs the toolchain)")),
            Check::skipped(format!("{lld} (needs the toolchain)")),
        ];
    }
    let mut checks = vec![Check::ok(toolchain)];
    match host.run(
        "rustup",
        &["component", "list", "--installed", "--toolchain", channel],
    ) {
        Some(components) if components.success && rust_src_listed(&components.stdout) => {
            checks.push(Check::ok(rust_src));
        }
        _ => checks.push(Check::missing(rust_src, add_rust_src(channel))),
    }
    let toolchain_arg = format!("+{channel}");
    let sysroot = host
        .run("rustc", &[&toolchain_arg, "--print", "sysroot"])
        .filter(|out| out.success)
        .map(|out| PathBuf::from(first_line(&out.stdout)));
    let host_triple = host
        .run("rustc", &[&toolchain_arg, "-vV"])
        .filter(|out| out.success)
        .and_then(|out| {
            out.stdout
                .lines()
                .find_map(|line| line.strip_prefix("host: ").map(|t| t.trim().to_owned()))
        });
    match (sysroot, host_triple) {
        (Some(sysroot), Some(triple)) => {
            let exe = if triple.contains("windows") {
                "rust-lld.exe"
            } else {
                "rust-lld"
            };
            let path = sysroot
                .join("lib")
                .join("rustlib")
                .join(&triple)
                .join("bin")
                .join(exe);
            if host.is_file(&path) {
                checks.push(Check::ok(lld));
            } else {
                checks.push(Check::missing(
                    format!("{lld}: {} not found", path.display()),
                    format!(
                        "rustup toolchain uninstall {channel} && {}",
                        install_toolchain(channel)
                    ),
                ));
            }
        }
        _ => checks.push(Check::missing(
            format!("{lld}: rustc +{channel} did not run"),
            install_toolchain(channel),
        )),
    }
    checks
}

/// Every `cs doctor` check, for the SDK at `sdk`.
pub fn doctor(host: &dyn Host, sdk: &SdkRoot) -> Vec<Check> {
    let mut checks = Vec::new();
    let rustup = host.run("rustup", &["--version"]);
    match &rustup {
        Some(out) if out.success => {
            checks.push(Check::ok(format!("rustup: {}", first_line(&out.stdout))))
        }
        _ => checks.push(Check::missing("rustup", install_rustup())),
    }
    match host.run("cargo", &["--version"]) {
        Some(out) if out.success => {
            checks.push(Check::ok(format!("cargo: {}", first_line(&out.stdout))))
        }
        _ => checks.push(Check::missing(
            "cargo",
            if rustup.is_some() {
                "rustup default stable".to_owned()
            } else {
                install_rustup().to_owned()
            },
        )),
    }
    let channel = match check_sdk(sdk) {
        Ok(path) => {
            checks.push(Check::ok(format!(
                "SDK: {} ({})",
                path.display(),
                sdk.source
            )));
            match read_toolchain_channel(&path) {
                Ok(channel) => Some(channel),
                Err(err) => {
                    checks.push(Check::missing(
                        format!("SDK toolchain: {err}"),
                        "restore rust-toolchain.toml in the SDK checkout (git checkout -- rust-toolchain.toml)",
                    ));
                    None
                }
            }
        }
        Err(err) => {
            checks.push(Check::missing(
                err,
                format!("pass --sdk <clean-slate checkout> or set {SDK_ENV}"),
            ));
            None
        }
    };
    match channel {
        Some(channel) if rustup.is_some() => checks.extend(toolchain_checks(host, &channel)),
        Some(channel) => checks.push(Check::skipped(format!(
            "toolchain {channel} (needs rustup)"
        ))),
        None => checks.push(Check::skipped(
            "toolchain, rust-src and rust-lld (need the SDK's rust-toolchain.toml)",
        )),
    }
    checks
}

/// What `cs run` needs besides the build (#454): QEMU, OVMF and the system image in the SDK
/// checkout `sdk` (`None` when the SDK was not found).
pub fn run_checks(host: &dyn Host, env: &ToolEnv, sdk: Option<&Path>) -> Vec<Check> {
    let mut checks = Vec::new();
    match find_qemu(host) {
        Ok((program, version)) => checks.push(Check::ok(format!(
            "QEMU (for cs run): {program}: {version}"
        ))),
        Err(err) => checks.push(Check::missing(
            format!("QEMU (for cs run): {err}"),
            install_qemu(),
        )),
    }
    match find_ovmf(host, env) {
        Ok(ovmf) => checks.push(Check::ok(format!(
            "OVMF (for cs run): {} and {}",
            ovmf.code.display(),
            ovmf.vars.display()
        ))),
        Err(err) => checks.push(Check::missing(
            format!("OVMF (for cs run): {err}"),
            "install OVMF, or set OVMF_CODE and OVMF_VARS",
        )),
    }
    match sdk {
        Some(sdk) => match find_image(host, None, env, sdk) {
            Ok(image) => checks.push(Check::ok(format!(
                "system image (for cs run): {}",
                image.display()
            ))),
            Err(err) => checks.push(Check::missing(
                format!("system image (for cs run): {err}"),
                format!("cargo xtask build in {}, or set {IMAGE_ENV}", sdk.display()),
            )),
        },
        None => checks.push(Check::skipped(
            "system image (for cs run) (needs the SDK checkout)",
        )),
    }
    checks
}

/// The report, one check per line, with the fix under each missing one.
pub fn render(checks: &[Check]) -> String {
    let mut out = String::new();
    for check in checks {
        let status = match check.status {
            Status::Ok => "ok",
            Status::Missing => "missing",
            Status::Skipped => "skipped",
        };
        out.push_str(&format!("{status:<8} {}\n", check.what));
        if let Some(fix) = &check.fix {
            out.push_str(&format!("         fix: {fix}\n"));
        }
    }
    out
}

/// What `cs build` checks before cargo: the first missing piece of the app's toolchain, if any.
/// Without rustup nothing is checked and cargo reports for itself.
pub fn toolchain_error(host: &dyn Host, channel: &str, app_dir: &Path) -> Option<String> {
    toolchain_checks(host, channel)
        .into_iter()
        .find(|check| check.status == Status::Missing)
        .map(|check| {
            format!(
                "{} is missing (from {}); fix: {}",
                check.what,
                app_dir.join("rust-toolchain.toml").display(),
                check.fix.unwrap_or_default()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::{built_in_sdk, SdkSource};
    use std::collections::HashMap;

    /// A host whose programs answer from a table.
    #[derive(Default)]
    struct Fake {
        runs: HashMap<String, Output>,
        files: Vec<PathBuf>,
    }

    impl Fake {
        fn answer(mut self, command: &str, stdout: &str) -> Self {
            self.runs.insert(
                command.to_owned(),
                Output {
                    success: true,
                    stdout: stdout.to_owned(),
                },
            );
            self
        }

        fn fail(mut self, command: &str) -> Self {
            self.runs.insert(command.to_owned(), Output::default());
            self
        }

        /// A host with everything installed for `1.89.0`.
        fn healthy() -> Self {
            let mut fake = Self::default()
                .answer("rustup --version", "rustup 1.29.0 (x)\n")
                .answer("cargo --version", "cargo 1.89.0 (y)\n")
                .answer(
                    "rustup toolchain list",
                    "stable-x86_64-unknown-linux-gnu (default)\n1.89.0-x86_64-unknown-linux-gnu (active)\n",
                )
                .answer(
                    "rustup component list --installed --toolchain 1.89.0",
                    "cargo-x86_64-unknown-linux-gnu\nrust-src\nrustc-x86_64-unknown-linux-gnu\n",
                )
                .answer("rustc +1.89.0 --print sysroot", "/rust/1.89.0\n")
                .answer(
                    "rustc +1.89.0 -vV",
                    "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu\n",
                );
            fake.files.push(
                Path::new("/rust/1.89.0")
                    .join("lib")
                    .join("rustlib")
                    .join("x86_64-unknown-linux-gnu")
                    .join("bin")
                    .join("rust-lld"),
            );
            fake
        }
    }

    impl Host for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Option<Output> {
            let command = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.runs.get(&command).cloned()
        }

        fn is_file(&self, path: &Path) -> bool {
            self.files.iter().any(|file| file == path)
        }
    }

    fn sdk() -> SdkRoot {
        SdkRoot {
            path: built_in_sdk(),
            source: SdkSource::BuiltIn,
        }
    }

    fn channel() -> String {
        read_toolchain_channel(&built_in_sdk()).unwrap()
    }

    #[test]
    fn lists() {
        let list = "stable-x86_64-pc-windows-msvc (default)\n1.89.0-x86_64-pc-windows-msvc (active)\n1.86-x86_64-pc-windows-msvc\n";
        assert!(toolchain_listed(list, "1.89.0"));
        assert!(toolchain_listed(list, "1.86"));
        assert!(toolchain_listed(list, "stable"));
        assert!(!toolchain_listed(list, "1.89"));
        assert!(!toolchain_listed(list, "nightly"));
        assert!(rust_src_listed("cargo-x\nrust-src\n"));
        assert!(!rust_src_listed("rust-src-extra\n"));
    }

    #[test]
    fn healthy_host_is_all_ok() {
        let checks = toolchain_checks(&Fake::healthy(), "1.89.0");
        assert!(
            checks.iter().all(|c| c.status == Status::Ok),
            "{}",
            render(&checks)
        );
        assert_eq!(
            render(&checks),
            "ok       toolchain 1.89.0\n\
             ok       rust-src for 1.89.0 (-Z build-std compiles core from it)\n\
             ok       rust-lld for 1.89.0 (links x86_64-unknown-none)\n"
        );
        assert_eq!(
            toolchain_error(&Fake::healthy(), "1.89.0", Path::new("app")),
            None
        );
    }

    #[test]
    fn missing_rust_src_names_the_component_and_the_fix() {
        let fake = Fake::healthy().answer(
            "rustup component list --installed --toolchain 1.89.0",
            "cargo-x86_64-unknown-linux-gnu\n",
        );
        let checks = toolchain_checks(&fake, "1.89.0");
        assert_eq!(checks[1].status, Status::Missing);
        assert_eq!(
            checks[1].fix.as_deref(),
            Some("rustup component add rust-src --toolchain 1.89.0")
        );
        let err = toolchain_error(&fake, "1.89.0", Path::new("app")).unwrap();
        assert!(
            err.starts_with("rust-src for 1.89.0 (-Z build-std compiles core from it) is missing"),
            "{err}"
        );
        assert!(
            err.ends_with("fix: rustup component add rust-src --toolchain 1.89.0"),
            "{err}"
        );
    }

    #[test]
    fn missing_toolchain_skips_what_needs_it() {
        let fake = Fake::healthy().answer("rustup toolchain list", "stable-x (default)\n");
        let checks = toolchain_checks(&fake, "1.89.0");
        assert_eq!(
            checks.iter().map(|c| c.status).collect::<Vec<_>>(),
            [Status::Missing, Status::Skipped, Status::Skipped]
        );
        assert_eq!(
            checks[0].fix.as_deref(),
            Some("rustup toolchain install 1.89.0 --profile minimal --component rust-src")
        );
    }

    #[test]
    fn missing_lld_points_at_the_file() {
        let mut fake = Fake::healthy();
        fake.files.clear();
        let checks = toolchain_checks(&fake, "1.89.0");
        assert_eq!(checks[2].status, Status::Missing);
        assert!(
            checks[2].what.ends_with("rust-lld not found"),
            "{}",
            checks[2].what
        );
        let fake = Fake::healthy().fail("rustc +1.89.0 --print sysroot");
        let checks = toolchain_checks(&fake, "1.89.0");
        assert_eq!(
            checks[2].what,
            "rust-lld for 1.89.0 (links x86_64-unknown-none): rustc +1.89.0 did not run"
        );
    }

    #[test]
    fn no_rustup() {
        let fake = Fake::default().answer("cargo --version", "cargo 1.89.0\n");
        let checks = doctor(&fake, &sdk());
        assert_eq!(checks[0].status, Status::Missing);
        assert_eq!(checks[0].fix.as_deref(), Some(install_rustup()));
        assert_eq!(checks[1].status, Status::Ok);
        assert_eq!(checks[2].status, Status::Ok);
        assert_eq!(checks[3].status, Status::Skipped);
        assert_eq!(
            toolchain_error(&fake, "1.89.0", Path::new("app")),
            None,
            "without rustup cargo reports for itself"
        );
    }

    #[test]
    fn doctor_on_a_healthy_host() {
        let channel = channel();
        let mut fake = Fake::healthy();
        if channel != "1.89.0" {
            // Keep the fake in step with the SDK pin.
            for (from, to) in fake.runs.clone() {
                fake.runs.insert(from.replace("1.89.0", &channel), to);
            }
            fake = fake.answer(
                "rustup toolchain list",
                &format!("{channel}-x86_64-unknown-linux-gnu\n"),
            );
        }
        let checks = doctor(&fake, &sdk());
        let report = render(&checks);
        assert!(checks.iter().all(|c| c.status == Status::Ok), "{report}");
        assert!(report.starts_with(
            "ok       rustup: rustup 1.29.0 (x)\nok       cargo: cargo 1.89.0 (y)\nok       SDK: "
        ));
        assert!(
            report.contains("(the checkout cs was built from)\n"),
            "{report}"
        );
    }

    #[test]
    fn run_checks_find_qemu_ovmf_and_the_image() {
        let mut fake = Fake::default().answer(
            "qemu-system-x86_64 --version",
            "QEMU emulator version 8.2.2\n",
        );
        fake.files
            .extend([PathBuf::from("c.fd"), PathBuf::from("v.fd")]);
        let sdk = Path::new("sdk");
        let image = sdk
            .join("target")
            .join("x86_64-unknown-uefi")
            .join("debug")
            .join("clean-slate-kernel.efi");
        fake.files.push(image.clone());
        let env = ToolEnv {
            ovmf_code: Some("c.fd".into()),
            ovmf_vars: Some("v.fd".into()),
            image: None,
        };
        let checks = run_checks(&fake, &env, Some(sdk));
        let report = render(&checks);
        assert!(checks.iter().all(|c| c.status == Status::Ok), "{report}");
        assert_eq!(
            report,
            format!(
                "ok       QEMU (for cs run): qemu-system-x86_64: QEMU emulator version 8.2.2\n\
                 ok       OVMF (for cs run): c.fd and v.fd\n\
                 ok       system image (for cs run): {}\n",
                image.display()
            )
        );

        let checks = run_checks(&Fake::default(), &ToolEnv::default(), None);
        assert_eq!(
            checks.iter().map(|c| c.status).collect::<Vec<_>>(),
            [Status::Missing, Status::Missing, Status::Skipped]
        );
        let checks = run_checks(&fake, &env, Some(Path::new("elsewhere")));
        assert_eq!(checks[2].status, Status::Missing);
        assert_eq!(
            checks[2].fix.as_deref(),
            Some("cargo xtask build in elsewhere, or set CLEAN_SLATE_IMAGE")
        );
    }

    #[test]
    fn doctor_with_a_bad_sdk() {
        let bad = SdkRoot {
            path: built_in_sdk().join("missing"),
            source: SdkSource::Flag,
        };
        let checks = doctor(&Fake::healthy(), &bad);
        assert_eq!(checks[2].status, Status::Missing);
        assert!(checks[2].what.starts_with("SDK path not found: "));
        assert_eq!(
            checks[2].fix.as_deref(),
            Some("pass --sdk <clean-slate checkout> or set CLEAN_SLATE_SDK")
        );
        assert_eq!(checks[3].status, Status::Skipped);
        let report = render(&checks);
        assert!(report.contains("missing  SDK path not found: "), "{report}");
        assert!(report.contains("\n         fix: pass --sdk"), "{report}");
    }
}
