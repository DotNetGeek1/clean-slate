//! `cs run` (#454): where the guest comes from, and the QEMU command that boots it.
//!
//! - **QEMU**: `qemu-system-x86_64` on `PATH`, else QEMU's default Windows install
//!   (`C:\Program Files\qemu`).
//! - **OVMF**: `OVMF_CODE` and `OVMF_VARS` when both are set (as for `cargo xtask`), else the
//!   firmware the usual packages install: the Debian, Fedora and Arch `ovmf` paths, and the
//!   `edk2-x86_64-code.fd` / `edk2-i386-vars.fd` pair QEMU ships on Windows and Homebrew.
//! - **The system image**: `--image <file>`, else `CLEAN_SLATE_IMAGE`, else the default image
//!   in the SDK checkout, `target/x86_64-unknown-uefi/{debug,release}/clean-slate-kernel.efi`
//!   (the newer of the two), which `cargo xtask build` (or `build-release`) writes there. It is
//!   one UEFI file: the kernel with init, the services and the native shell embedded.
//!
//! The machine is the one `cargo xtask run` boots without `--desktop` or `--net`: q35,
//! 512 MiB, the guarded CPU model with RDRAND, no display, COM1 on a loopback socket `cs`
//! listens on, and the data disk as the VirtIO block device the storage service drives.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::doctor::Host;

/// The QEMU binary.
pub const QEMU: &str = "qemu-system-x86_64";
/// Where QEMU's Windows installer puts it.
const QEMU_WINDOWS: &str = "C:\\Program Files\\qemu\\qemu-system-x86_64.exe";
/// The environment variable naming the system image.
pub const IMAGE_ENV: &str = "CLEAN_SLATE_IMAGE";
/// The UEFI target and file name of the kernel in the SDK checkout's target directory.
const KERNEL_TARGET: &str = "x86_64-unknown-uefi";
const KERNEL_FILE: &str = "clean-slate-kernel.efi";

/// The environment the lookups read, so tests can give their own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolEnv {
    pub ovmf_code: Option<OsString>,
    pub ovmf_vars: Option<OsString>,
    pub image: Option<OsString>,
}

impl ToolEnv {
    /// This process's environment.
    pub fn from_process() -> Self {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        Self {
            ovmf_code: var("OVMF_CODE"),
            ovmf_vars: var("OVMF_VARS"),
            image: var(IMAGE_ENV),
        }
    }
}

/// The firmware: its code, and the variable store each boot starts from a copy of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ovmf {
    pub code: PathBuf,
    pub vars: PathBuf,
}

/// The QEMU to start and the first line of its `--version`.
pub fn find_qemu(host: &dyn Host) -> Result<(String, String), String> {
    let version = |program: &str| {
        host.run(program, &["--version"])
            .filter(|out| out.success)
            .map(|out| out.stdout.lines().next().unwrap_or("").trim().to_owned())
    };
    if let Some(line) = version(QEMU) {
        return Ok((QEMU.to_owned(), line));
    }
    if cfg!(windows) && host.is_file(Path::new(QEMU_WINDOWS)) {
        if let Some(line) = version(QEMU_WINDOWS) {
            return Ok((QEMU_WINDOWS.to_owned(), line));
        }
    }
    Err(format!(
        "{QEMU} not found on PATH; install QEMU ({})",
        install_qemu()
    ))
}

/// How to install QEMU and OVMF on this host.
pub fn install_qemu() -> &'static str {
    if cfg!(windows) {
        "the installer from https://qemu.weilnetz.de/w64/ puts both in C:\\Program Files\\qemu"
    } else if cfg!(target_os = "macos") {
        "brew install qemu"
    } else {
        "sudo apt-get install qemu-system-x86 ovmf, or your distribution's packages"
    }
}

/// Firmware file pairs the usual packages install.
fn ovmf_candidates() -> Vec<Ovmf> {
    let pair = |code: &str, vars: &str| Ovmf {
        code: PathBuf::from(code),
        vars: PathBuf::from(vars),
    };
    vec![
        pair(
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/OVMF/OVMF_VARS.fd",
        ),
        pair(
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
        ),
        pair(
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ),
        pair(
            "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd",
            "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd",
        ),
        pair(
            "C:\\Program Files\\qemu\\share\\edk2-x86_64-code.fd",
            "C:\\Program Files\\qemu\\share\\edk2-i386-vars.fd",
        ),
        pair(
            "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
            "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
        ),
        pair(
            "/usr/local/share/qemu/edk2-x86_64-code.fd",
            "/usr/local/share/qemu/edk2-i386-vars.fd",
        ),
    ]
}

/// `OVMF_CODE` and `OVMF_VARS` when both are set, else the first installed pair.
pub fn find_ovmf(host: &dyn Host, env: &ToolEnv) -> Result<Ovmf, String> {
    match (&env.ovmf_code, &env.ovmf_vars) {
        (Some(code), Some(vars)) => {
            let ovmf = Ovmf {
                code: PathBuf::from(code),
                vars: PathBuf::from(vars),
            };
            for (name, path) in [("OVMF_CODE", &ovmf.code), ("OVMF_VARS", &ovmf.vars)] {
                if !host.is_file(path) {
                    return Err(format!("{name} names {}, which is not a file", path.display()));
                }
            }
            Ok(ovmf)
        }
        (Some(_), None) | (None, Some(_)) => {
            Err("set both OVMF_CODE and OVMF_VARS, or neither".to_owned())
        }
        (None, None) => ovmf_candidates()
            .into_iter()
            .find(|ovmf| host.is_file(&ovmf.code) && host.is_file(&ovmf.vars))
            .ok_or_else(|| {
                format!(
                    "OVMF firmware not found; install it ({}) or set OVMF_CODE and OVMF_VARS to its code and variable files",
                    install_qemu()
                )
            }),
    }
}

/// The system image: `flag`, else `CLEAN_SLATE_IMAGE`, else the newer default image in the SDK
/// checkout `sdk`.
pub fn find_image(
    host: &dyn Host,
    flag: Option<&Path>,
    env: &ToolEnv,
    sdk: &Path,
) -> Result<PathBuf, String> {
    let named = flag
        .map(|path| (path.to_path_buf(), "--image"))
        .or_else(|| {
            env.image
                .as_ref()
                .map(|path| (PathBuf::from(path), IMAGE_ENV))
        });
    if let Some((path, source)) = named {
        return if host.is_file(&path) {
            Ok(path)
        } else {
            Err(format!(
                "system image not found: {} (from {source}) is not a file",
                path.display()
            ))
        };
    }
    let built: Vec<PathBuf> = ["debug", "release"]
        .into_iter()
        .map(|profile| {
            sdk.join("target")
                .join(KERNEL_TARGET)
                .join(profile)
                .join(KERNEL_FILE)
        })
        .collect();
    let mut found: Vec<&PathBuf> = built.iter().filter(|path| host.is_file(path)).collect();
    // The newer of the two; without a time, debug (what `cargo xtask build` writes).
    found.sort_by_key(|path| std::cmp::Reverse(host.modified(path)));
    found.first().map(|path| (*path).clone()).ok_or_else(|| {
        format!(
            "system image not found: neither {} nor {} exists; build the default image in the SDK checkout with `cargo xtask build`, or pass --image <clean-slate-kernel.efi>",
            built[0].display(),
            built[1].display()
        )
    })
}

/// What one boot uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The EFI system partition directory (`EFI/BOOT/BOOTX64.EFI` is the image).
    pub esp: PathBuf,
    pub ovmf_code: PathBuf,
    /// This boot's own copy of the variable store.
    pub vars: PathBuf,
    pub disk: PathBuf,
    /// The loopback port COM1 connects to.
    pub serial_port: u16,
}

/// `path` inside a QEMU option value, where a comma separates options and `,,` is a comma.
fn option_path(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

/// QEMU's arguments for `launch`: `cargo xtask run`'s machine without a desktop or network.
pub fn qemu_args(launch: &Launch) -> Vec<String> {
    [
        "-machine",
        "q35",
        "-m",
        "512M",
        "-cpu",
        "qemu64,+rdrand,+smep,+smap,+umip",
        "-display",
        "none",
        "-no-reboot",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        "-serial".to_owned(),
        format!("tcp:127.0.0.1:{}", launch.serial_port),
        "-drive".to_owned(),
        format!(
            "if=pflash,format=raw,readonly=on,file={}",
            option_path(&launch.ovmf_code)
        ),
        "-drive".to_owned(),
        format!("if=pflash,format=raw,file={}", option_path(&launch.vars)),
        "-drive".to_owned(),
        format!("format=raw,file=fat:rw:{}", option_path(&launch.esp)),
        "-drive".to_owned(),
        format!(
            "if=none,format=raw,id=csdisk,file={}",
            option_path(&launch.disk)
        ),
        "-device".to_owned(),
        "virtio-blk-pci,drive=csdisk,serial=clean-slate-m5-data,disable-modern=on,vectors=2"
            .to_owned(),
    ])
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::Output;
    use std::time::{Duration, SystemTime};

    #[derive(Default)]
    struct Fake {
        files: Vec<(PathBuf, u64)>,
        qemu: Option<&'static str>,
        windows_qemu: bool,
    }

    impl Host for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Option<Output> {
            let found = args == ["--version"]
                && ((program == QEMU && self.qemu.is_some())
                    || (program == QEMU_WINDOWS && self.windows_qemu));
            found.then(|| Output {
                success: true,
                stdout: format!("{}\n", self.qemu.unwrap_or("QEMU emulator version 9.0.0")),
            })
        }

        fn is_file(&self, path: &Path) -> bool {
            self.files.iter().any(|(file, _)| file == path)
                || (self.windows_qemu && path == Path::new(QEMU_WINDOWS))
        }

        fn modified(&self, path: &Path) -> Option<SystemTime> {
            self.files
                .iter()
                .find(|(file, _)| file == path)
                .map(|(_, secs)| SystemTime::UNIX_EPOCH + Duration::from_secs(*secs))
        }
    }

    #[test]
    fn qemu_on_path_then_the_windows_install() {
        let fake = Fake {
            qemu: Some("QEMU emulator version 8.2.2"),
            ..Fake::default()
        };
        assert_eq!(
            find_qemu(&fake),
            Ok((QEMU.to_owned(), "QEMU emulator version 8.2.2".to_owned()))
        );
        let windows = Fake {
            windows_qemu: true,
            ..Fake::default()
        };
        let found = find_qemu(&windows);
        if cfg!(windows) {
            assert_eq!(found.unwrap().0, QEMU_WINDOWS);
        } else {
            assert!(found.is_err());
        }
        let err = find_qemu(&Fake::default()).unwrap_err();
        assert!(err.starts_with("qemu-system-x86_64 not found on PATH; install QEMU"));
    }

    #[test]
    fn ovmf_from_the_environment_or_a_package() {
        let env = ToolEnv {
            ovmf_code: Some("c.fd".into()),
            ovmf_vars: Some("v.fd".into()),
            image: None,
        };
        let mut fake = Fake::default();
        assert_eq!(
            find_ovmf(&fake, &env).unwrap_err(),
            "OVMF_CODE names c.fd, which is not a file"
        );
        fake.files = vec![("c.fd".into(), 0), ("v.fd".into(), 0)];
        assert_eq!(
            find_ovmf(&fake, &env),
            Ok(Ovmf {
                code: "c.fd".into(),
                vars: "v.fd".into()
            })
        );
        let half = ToolEnv {
            ovmf_vars: None,
            ..env
        };
        assert_eq!(
            find_ovmf(&fake, &half).unwrap_err(),
            "set both OVMF_CODE and OVMF_VARS, or neither"
        );

        let none = ToolEnv::default();
        assert!(find_ovmf(&fake, &none)
            .unwrap_err()
            .starts_with("OVMF firmware not found; install it ("));
        let fedora = Fake {
            files: vec![
                ("/usr/share/edk2/ovmf/OVMF_CODE.fd".into(), 0),
                ("/usr/share/edk2/ovmf/OVMF_VARS.fd".into(), 0),
                // A code file without its variables is not a pair.
                ("/usr/share/OVMF/OVMF_CODE.fd".into(), 0),
            ],
            ..Fake::default()
        };
        assert_eq!(
            find_ovmf(&fedora, &none).unwrap().code,
            PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE.fd")
        );
    }

    #[test]
    fn image_from_the_flag_the_environment_or_the_newer_build() {
        let sdk = Path::new("sdk");
        let debug = sdk.join("target/x86_64-unknown-uefi/debug/clean-slate-kernel.efi");
        let release = sdk.join("target/x86_64-unknown-uefi/release/clean-slate-kernel.efi");
        let mut fake = Fake {
            files: vec![
                (debug.clone(), 10),
                (release.clone(), 20),
                ("mine.efi".into(), 0),
            ],
            ..Fake::default()
        };
        let none = ToolEnv::default();
        assert_eq!(find_image(&fake, None, &none, sdk), Ok(release.clone()));
        fake.files[0].1 = 30;
        assert_eq!(find_image(&fake, None, &none, sdk), Ok(debug.clone()));

        let env = ToolEnv {
            image: Some("mine.efi".into()),
            ..ToolEnv::default()
        };
        assert_eq!(find_image(&fake, None, &env, sdk), Ok("mine.efi".into()));
        let err = find_image(&fake, Some(Path::new("gone.efi")), &env, sdk).unwrap_err();
        assert_eq!(
            err,
            "system image not found: gone.efi (from --image) is not a file"
        );

        fake.files.clear();
        let err = find_image(&fake, None, &none, sdk).unwrap_err();
        assert!(err.starts_with("system image not found: neither "), "{err}");
        assert!(
            err.ends_with("build the default image in the SDK checkout with `cargo xtask build`, or pass --image <clean-slate-kernel.efi>"),
            "{err}"
        );
    }

    #[test]
    fn the_machine_is_the_plain_run_machine() {
        let args = qemu_args(&Launch {
            esp: "t/esp".into(),
            ovmf_code: "c,1.fd".into(),
            vars: "t/vars.fd".into(),
            disk: "t/data.img".into(),
            serial_port: 4321,
        });
        let line = args.join(" ");
        assert!(line.contains("-serial tcp:127.0.0.1:4321 "), "{line}");
        assert!(
            line.contains("if=pflash,format=raw,readonly=on,file=c,,1.fd "),
            "{line}"
        );
        assert!(line.contains("-display none -no-reboot "), "{line}");
        assert!(line.contains("format=raw,file=fat:rw:t/esp "), "{line}");
        assert!(
            line.ends_with("-device virtio-blk-pci,drive=csdisk,serial=clean-slate-m5-data,disable-modern=on,vectors=2"),
            "{line}"
        );
        // No desktop, no network device, no BusyBox: the default image's base profile.
        assert!(
            !line.contains("fw_cfg") && !line.contains("netdev"),
            "{line}"
        );
    }
}
