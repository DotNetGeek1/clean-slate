//! `cs` (#453): the native app tool.
//!
//! - `cs new <name>` writes an app crate into `./<name>` ([`template`]), outside any workspace,
//!   with its manifest under `[package.metadata.clean-slate]` ([`manifest`]); `--window` writes
//!   a windowed app.
//! - `cs build` builds it with the shared recipe from `sdk-build` and reports the image against
//!   the native ABI's limits ([`app`]).
//! - `cs run` (#454) builds a console app, packages it, boots the default image under QEMU with
//!   the package on the guest's disk, installs and starts it from the serial console's shell,
//!   and prints its console lines ([`run`]).
//! - `cs doctor` checks the toolchain the build needs, and what `cs run` boots with
//!   ([`doctor`]).
//!
//! `main.rs` only reads the process arguments and environment and prints.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub mod app;
pub mod disk;
pub mod doctor;
pub mod guest;
pub mod input;
pub mod interrupt;
pub mod manifest;
pub mod orphan;
pub mod package;
pub mod run;
pub mod sdk;
pub mod template;
pub mod toml;
pub mod transcript;

use run::{RunOptions, BOOT_TIMEOUT};
use sdk::{check_sdk, resolve_sdk, toolchain_channel, BUILT_IN_TOOLCHAIN};
use template::{NewApp, Sdk};

pub const USAGE: &str = "\
usage: cs <command> [options]

commands:
  new <name> [--window] [--sdk <path> [--relative] | --git <url>]
      Write a native app crate into ./<name>: a console app, or with --window a windowed app.
      Its SDK dependencies are paths into the SDK checkout (--sdk, else CLEAN_SLATE_SDK, else
      the checkout cs was built from), relative to the app with --relative, or git
      dependencies on <url> with --git.
  build [--path <dir>] [--debug]
      Build the app in <dir> (default: the current directory) and write its image next to
      the ELF. --debug builds without --release.
  run [--path <dir>] [--debug] [--allow <GRANT,...|none>] [--image <file>] [--sdk <path>]
      [--boot-timeout <secs>] [--timeout <secs>] [--stdin]
      Build a console app, boot the default image under QEMU with the app's package on the
      guest's disk, install it with the grants allowed (asked on a terminal, else --allow),
      start it, and print its console lines until it exits; exit with its exit code (125
      when cs run fails, 130 after Ctrl-C). The image is --image, else CLEAN_SLATE_IMAGE,
      else what `cargo xtask build` wrote in the SDK checkout (--sdk, else CLEAN_SLATE_SDK,
      else the checkout cs was built from). --timeout stops an app still running after it.
      --stdin reads cs's input to its end first and types it into the guest's serial console
      once the app has started, then ends it (at most 1024 bytes of printable ASCII lines;
      \r\n is read as \n, and any other \r or control byte is refused).
  doctor [--sdk <path>]
      Check rustup, cargo, the SDK, its toolchain, rust-src and rust-lld, and QEMU, OVMF and
      the system image for cs run.
  help
      Print this text.
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    New {
        name: String,
        sdk: Option<PathBuf>,
        git: Option<String>,
        window: bool,
        relative: bool,
    },
    Build {
        path: Option<PathBuf>,
        debug: bool,
    },
    Run(RunOptions),
    Doctor {
        sdk: Option<PathBuf>,
    },
    Help,
}

/// Parses the arguments after the program name.
pub fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into);
    let Some(command) = args.next() else {
        return Err("no command given".to_owned());
    };
    let rest: Vec<String> = args.collect();
    let mut rest = rest.into_iter();
    let value = |flag: &str, rest: &mut std::vec::IntoIter<String>| {
        rest.next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| format!("{flag} needs a value"))
    };
    match command.as_str() {
        "new" => {
            let mut name = None;
            let mut sdk = None;
            let mut git = None;
            let mut window = false;
            let mut relative = false;
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--sdk" if sdk.is_none() => {
                        sdk = Some(PathBuf::from(value("--sdk", &mut rest)?))
                    }
                    "--git" if git.is_none() => git = Some(value("--git", &mut rest)?),
                    "--sdk" | "--git" => return Err(format!("{arg} given twice")),
                    "--window" => window = true,
                    "--relative" => relative = true,
                    flag if flag.starts_with('-') => {
                        return Err(format!("cs new: unknown option {flag}"))
                    }
                    _ if name.is_none() => name = Some(arg),
                    _ => return Err(format!("cs new: unexpected argument {arg}")),
                }
            }
            if sdk.is_some() && git.is_some() {
                return Err("cs new: --sdk and --git cannot be used together".to_owned());
            }
            if relative && git.is_some() {
                return Err("cs new: --relative is for SDK paths, not --git".to_owned());
            }
            let name = name.ok_or("cs new: missing <name>")?;
            Ok(Command::New {
                name,
                sdk,
                git,
                window,
                relative,
            })
        }
        "build" => {
            let mut path = None;
            let mut debug = false;
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--path" if path.is_none() => {
                        path = Some(PathBuf::from(value("--path", &mut rest)?))
                    }
                    "--path" => return Err("--path given twice".to_owned()),
                    "--debug" => debug = true,
                    _ => return Err(format!("cs build: unexpected argument {arg}")),
                }
            }
            Ok(Command::Build { path, debug })
        }
        "run" => {
            let mut options = RunOptions {
                path: None,
                debug: false,
                allow: None,
                image: None,
                sdk: None,
                boot_timeout: BOOT_TIMEOUT,
                timeout: None,
                stdin: false,
            };
            let mut boot_timeout = None;
            let secs = |flag: &str, rest: &mut std::vec::IntoIter<String>| {
                let text = value(flag, rest)?;
                match text.parse::<u64>() {
                    Ok(secs) if secs > 0 => Ok(Duration::from_secs(secs)),
                    _ => Err(format!(
                        "{flag} takes a whole number of seconds, not {text}"
                    )),
                }
            };
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--path" if options.path.is_none() => {
                        options.path = Some(PathBuf::from(value("--path", &mut rest)?))
                    }
                    "--allow" if options.allow.is_none() => {
                        options.allow = Some(value("--allow", &mut rest)?)
                    }
                    "--image" if options.image.is_none() => {
                        options.image = Some(PathBuf::from(value("--image", &mut rest)?))
                    }
                    "--sdk" if options.sdk.is_none() => {
                        options.sdk = Some(PathBuf::from(value("--sdk", &mut rest)?))
                    }
                    "--boot-timeout" if boot_timeout.is_none() => {
                        boot_timeout = Some(secs("--boot-timeout", &mut rest)?)
                    }
                    "--timeout" if options.timeout.is_none() => {
                        options.timeout = Some(secs("--timeout", &mut rest)?)
                    }
                    "--path" | "--allow" | "--image" | "--sdk" | "--boot-timeout" | "--timeout" => {
                        return Err(format!("{arg} given twice"))
                    }
                    "--debug" => options.debug = true,
                    "--stdin" => options.stdin = true,
                    _ => return Err(format!("cs run: unexpected argument {arg}")),
                }
            }
            if let Some(timeout) = boot_timeout {
                options.boot_timeout = timeout;
            }
            Ok(Command::Run(options))
        }
        "doctor" => {
            let mut sdk = None;
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--sdk" if sdk.is_none() => {
                        sdk = Some(PathBuf::from(value("--sdk", &mut rest)?))
                    }
                    _ => return Err(format!("cs doctor: unexpected argument {arg}")),
                }
            }
            Ok(Command::Doctor { sdk })
        }
        "help" | "--help" | "-h" => match rest.next() {
            None => Ok(Command::Help),
            Some(arg) => Err(format!("cs help: unexpected argument {arg}")),
        },
        other => Err(format!("unknown command `{other}`")),
    }
}

/// `cs new`: writes the app into `cwd/<name>` (a windowed app with `window`) and returns its
/// directory. With `relative`, SDK paths are written relative to that directory.
pub fn new_app(
    name: &str,
    sdk_flag: Option<&Path>,
    sdk_env: Option<&OsStr>,
    git: Option<&str>,
    window: bool,
    relative: bool,
    cwd: &Path,
) -> Result<PathBuf, String> {
    manifest::validate_app_name(name)?;
    let dir = cwd.join(name);
    let (sdk, channel) = match git {
        Some(url) => {
            if url.is_empty() {
                return Err("cs new: --git needs a URL".to_owned());
            }
            (
                Sdk::Git(url.to_owned()),
                toolchain_channel(BUILT_IN_TOOLCHAIN, "the built-in rust-toolchain.toml")?,
            )
        }
        None => {
            let root = resolve_sdk(sdk_flag, sdk_env, &sdk::built_in_sdk());
            let path = check_sdk(&root)?;
            let channel = sdk::read_toolchain_channel(&path)?;
            if relative {
                (Sdk::Path(relative_sdk(&dir, &path)?), channel)
            } else {
                (Sdk::Path(path), channel)
            }
        }
    };
    NewApp {
        name: name.to_owned(),
        sdk,
        channel,
        window,
    }
    .write(&dir)?;
    Ok(dir)
}

/// The SDK checkout `sdk` relative to the app directory `app` (which need not exist yet), with
/// both resolved through links first.
fn relative_sdk(app: &Path, sdk: &Path) -> Result<PathBuf, String> {
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .map_err(|err| format!("cannot resolve {}: {err}", path.display()))
    };
    let parent = app.parent().unwrap_or(app);
    let from = canonical(parent)?.join(app.file_name().unwrap_or_default());
    template::relative_path(&from, &canonical(sdk)?).ok_or_else(|| {
        format!(
            "cs new: --relative: {} and the SDK {} have no path between them (another drive?)",
            from.display(),
            sdk.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn commands() {
        assert_eq!(
            parse_args(["new", "demo"]),
            Ok(Command::New {
                name: "demo".into(),
                sdk: None,
                git: None,
                window: false,
                relative: false
            })
        );
        assert_eq!(
            parse_args(["new", "--sdk", "C:/a b", "demo"]),
            Ok(Command::New {
                name: "demo".into(),
                sdk: Some("C:/a b".into()),
                git: None,
                window: false,
                relative: false
            })
        );
        assert_eq!(
            parse_args(["new", "demo", "--git", "https://x.test/r.git"]),
            Ok(Command::New {
                name: "demo".into(),
                sdk: None,
                git: Some("https://x.test/r.git".into()),
                window: false,
                relative: false
            })
        );
        assert_eq!(
            parse_args(["new", "--window", "win", "--sdk", "s", "--relative"]),
            Ok(Command::New {
                name: "win".into(),
                sdk: Some("s".into()),
                git: None,
                window: true,
                relative: true
            })
        );
        assert_eq!(
            parse_args(["build"]),
            Ok(Command::Build {
                path: None,
                debug: false
            })
        );
        assert_eq!(
            parse_args(["build", "--debug", "--path", "app"]),
            Ok(Command::Build {
                path: Some("app".into()),
                debug: true
            })
        );
        assert_eq!(
            parse_args(["doctor", "--sdk", "sdk"]),
            Ok(Command::Doctor {
                sdk: Some("sdk".into())
            })
        );
        assert_eq!(parse_args(["doctor"]), Ok(Command::Doctor { sdk: None }));
        let plain = RunOptions {
            path: None,
            debug: false,
            allow: None,
            image: None,
            sdk: None,
            boot_timeout: BOOT_TIMEOUT,
            timeout: None,
            stdin: false,
        };
        assert_eq!(parse_args(["run"]), Ok(Command::Run(plain.clone())));
        assert_eq!(
            parse_args([
                "run",
                "--path",
                "app",
                "--debug",
                "--allow",
                "Console,Spawn",
                "--image",
                "k.efi",
                "--sdk",
                "s",
                "--boot-timeout",
                "300",
                "--timeout",
                "20",
                "--stdin",
            ]),
            Ok(Command::Run(RunOptions {
                path: Some("app".into()),
                debug: true,
                allow: Some("Console,Spawn".into()),
                image: Some("k.efi".into()),
                sdk: Some("s".into()),
                boot_timeout: Duration::from_secs(300),
                timeout: Some(Duration::from_secs(20)),
                stdin: true,
            }))
        );
        assert_eq!(parse_args(["--help"]), Ok(Command::Help));
        assert_eq!(parse_args(["help"]), Ok(Command::Help));
    }

    #[test]
    fn bad_arguments() {
        let none: [&str; 0] = [];
        assert_eq!(parse_args(none), Err("no command given".into()));
        assert_eq!(
            parse_args(["deploy"]),
            Err("unknown command `deploy`".into())
        );
        assert_eq!(
            parse_args(["run", "--timeout", "0"]),
            Err("--timeout takes a whole number of seconds, not 0".into())
        );
        assert_eq!(
            parse_args(["run", "--allow", "none", "--allow", "Console"]),
            Err("--allow given twice".into())
        );
        assert_eq!(
            parse_args(["run", "--allow"]),
            Err("--allow needs a value".into())
        );
        assert_eq!(
            parse_args(["run", "--release"]),
            Err("cs run: unexpected argument --release".into())
        );
        assert_eq!(parse_args(["new"]), Err("cs new: missing <name>".into()));
        assert_eq!(
            parse_args(["new", "a", "b"]),
            Err("cs new: unexpected argument b".into())
        );
        assert_eq!(
            parse_args(["new", "a", "--sdk"]),
            Err("--sdk needs a value".into())
        );
        assert_eq!(
            parse_args(["new", "a", "--sdk", "--git", "u"]),
            Err("--sdk needs a value".into())
        );
        assert_eq!(
            parse_args(["new", "a", "--sdk", "s", "--git", "u"]),
            Err("cs new: --sdk and --git cannot be used together".into())
        );
        assert_eq!(
            parse_args(["new", "a", "--git", "u", "--relative"]),
            Err("cs new: --relative is for SDK paths, not --git".into())
        );
        assert_eq!(
            parse_args(["new", "a", "--force"]),
            Err("cs new: unknown option --force".into())
        );
        assert_eq!(
            parse_args(["build", "--release"]),
            Err("cs build: unexpected argument --release".into())
        );
        assert_eq!(
            parse_args(["build", "--path"]),
            Err("--path needs a value".into())
        );
        assert_eq!(
            parse_args(["doctor", "x"]),
            Err("cs doctor: unexpected argument x".into())
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cs-unit {tag} {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn new_app_uses_the_resolved_sdk() {
        let cwd = scratch("new");
        let sdk = sdk::built_in_sdk();
        let dir = new_app(
            "demo",
            None,
            Some(sdk.as_os_str()),
            None,
            false,
            false,
            &cwd,
        )
        .unwrap();
        assert_eq!(dir, cwd.join("demo"));
        let cargo = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        let runtime = template::toml_path(&std::path::absolute(&sdk).unwrap().join("runtime"));
        assert!(
            cargo.contains(&format!("clean-slate-runtime = {{ path = {runtime} }}")),
            "{cargo}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("rust-toolchain.toml")).unwrap(),
            NewApp {
                name: "demo".into(),
                sdk: Sdk::Git(String::new()),
                channel: sdk::read_toolchain_channel(&sdk).unwrap(),
                window: false,
            }
            .rust_toolchain()
        );
        let err = new_app(
            "demo",
            None,
            Some(sdk.as_os_str()),
            None,
            false,
            false,
            &cwd,
        )
        .unwrap_err();
        assert!(err.contains("already exists and is not empty"), "{err}");

        let err = new_app(
            "other",
            Some(&cwd),
            Some(sdk.as_os_str()),
            None,
            false,
            false,
            &cwd,
        )
        .unwrap_err();
        assert!(err.starts_with("SDK path not found: "), "{err}");
        assert!(
            err.contains("(from --sdk) has no rust-toolchain.toml"),
            "{err}"
        );
        assert!(!cwd.join("other").exists());

        let dir = new_app(
            "viagit",
            Some(&cwd),
            None,
            Some("https://x.test/r.git"),
            false,
            false,
            &cwd,
        )
        .unwrap();
        let cargo = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        assert!(
            cargo.contains("{ git = \"https://x.test/r.git\" }"),
            "{cargo}"
        );

        let err = new_app("bad name", None, None, None, false, false, &cwd).unwrap_err();
        assert!(err.contains("is not a program name"), "{err}");
        fs::remove_dir_all(&cwd).unwrap();
    }

    #[test]
    fn new_window_app_with_relative_sdk_paths() {
        let cwd = scratch("new relative");
        let sdk = sdk::built_in_sdk();
        let dir = new_app("win", Some(&sdk), None, None, true, true, &cwd).unwrap();
        let text = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        let doc = toml::parse(&text).unwrap();
        let app = manifest::app_manifest(&doc, "Cargo.toml").unwrap();
        assert!(app.window);
        assert!(dir.join("src").join("lib.rs").is_file());
        let paths = manifest::sdk_dependency_paths(&doc);
        assert_eq!(paths.len(), 6, "{text}");
        for (crate_name, path) in paths {
            assert!(
                path.starts_with("../") && !path.contains('\\'),
                "{crate_name} = {path}"
            );
        }
        assert_eq!(app::check_sdk_paths(&dir, &doc), Ok(()));
        fs::remove_dir_all(&cwd).unwrap();
    }
}
