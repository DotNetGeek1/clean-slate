//! Where the SDK is: a checkout of this repository, whose `runtime`, `native-abi` and
//! `sdk-build` crates a generated app depends on by path.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::toml::{self, Value};

/// The environment variable naming the SDK checkout.
pub const SDK_ENV: &str = "CLEAN_SLATE_SDK";

/// What makes a directory an SDK checkout.
pub const SDK_FILES: [&str; 7] = [
    "rust-toolchain.toml",
    "runtime/Cargo.toml",
    "native-abi/Cargo.toml",
    "sdk-build/Cargo.toml",
    "graphics/Cargo.toml",
    "raster/Cargo.toml",
    "ui/Cargo.toml",
];

/// The SDK's `rust-toolchain.toml` as `cs` was built, for apps on git dependencies.
pub const BUILT_IN_TOOLCHAIN: &str = include_str!("../../rust-toolchain.toml");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkSource {
    Flag,
    Env,
    BuiltIn,
}

impl fmt::Display for SdkSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flag => "from --sdk",
            Self::Env => "from CLEAN_SLATE_SDK",
            Self::BuiltIn => "the checkout cs was built from",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkRoot {
    pub path: PathBuf,
    pub source: SdkSource,
}

/// The checkout `cs` was built from.
pub fn built_in_sdk() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(manifest_dir).to_path_buf()
}

/// `--sdk`, else `CLEAN_SLATE_SDK` (when set and not empty), else `built_in`.
pub fn resolve_sdk(flag: Option<&Path>, env: Option<&OsStr>, built_in: &Path) -> SdkRoot {
    if let Some(path) = flag {
        return SdkRoot {
            path: path.to_path_buf(),
            source: SdkSource::Flag,
        };
    }
    if let Some(path) = env.filter(|value| !value.is_empty()) {
        return SdkRoot {
            path: PathBuf::from(path),
            source: SdkSource::Env,
        };
    }
    SdkRoot {
        path: built_in.to_path_buf(),
        source: SdkSource::BuiltIn,
    }
}

/// The SDK root as an absolute path, once every file in [`SDK_FILES`] is there.
pub fn check_sdk(root: &SdkRoot) -> Result<PathBuf, String> {
    let path = std::path::absolute(&root.path).map_err(|err| {
        format!(
            "SDK path not found: {} ({}): {err}",
            root.path.display(),
            root.source
        )
    })?;
    if !path.is_dir() {
        return Err(format!(
            "SDK path not found: {} ({}) is not a directory; pass --sdk <clean-slate checkout> or set {SDK_ENV}",
            path.display(),
            root.source
        ));
    }
    for file in SDK_FILES {
        if !path.join(file).is_file() {
            return Err(format!(
                "SDK path not found: {} ({}) has no {file}; pass --sdk <clean-slate checkout> or set {SDK_ENV}",
                path.display(),
                root.source
            ));
        }
    }
    Ok(path)
}

/// `[toolchain] channel` of a `rust-toolchain.toml`.
pub fn toolchain_channel(text: &str, file: &str) -> Result<String, String> {
    let doc = toml::parse(text).map_err(|err| format!("{file}: {err}"))?;
    match doc.get("toolchain", "channel") {
        Some(Value::String(channel)) if !channel.is_empty() => Ok(channel.clone()),
        _ => Err(format!("{file}: no [toolchain] channel")),
    }
}

/// The channel in `dir/rust-toolchain.toml`.
pub fn read_toolchain_channel(dir: &Path) -> Result<String, String> {
    let file = dir.join("rust-toolchain.toml");
    let text = fs::read_to_string(&file)
        .map_err(|err| format!("cannot read {}: {err}", file.display()))?;
    toolchain_channel(&text, &file.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn flag_then_env_then_built_in() {
        let built_in = Path::new("/built/in");
        let env = OsString::from("/from/env");
        assert_eq!(
            resolve_sdk(Some(Path::new("/flag")), Some(&env), built_in),
            SdkRoot {
                path: "/flag".into(),
                source: SdkSource::Flag
            }
        );
        assert_eq!(
            resolve_sdk(None, Some(&env), built_in),
            SdkRoot {
                path: "/from/env".into(),
                source: SdkSource::Env
            }
        );
        assert_eq!(
            resolve_sdk(None, Some(OsStr::new("")), built_in),
            SdkRoot {
                path: "/built/in".into(),
                source: SdkSource::BuiltIn
            }
        );
        assert_eq!(resolve_sdk(None, None, built_in).source, SdkSource::BuiltIn);
    }

    #[test]
    fn built_in_sdk_is_this_checkout() {
        let root = SdkRoot {
            path: built_in_sdk(),
            source: SdkSource::BuiltIn,
        };
        let path = check_sdk(&root).unwrap();
        assert!(path.join("cs").join("Cargo.toml").is_file());
    }

    #[test]
    fn missing_sdk_names_the_piece() {
        let root = SdkRoot {
            path: built_in_sdk().join("cs"),
            source: SdkSource::Flag,
        };
        let err = check_sdk(&root).unwrap_err();
        assert!(err.starts_with("SDK path not found: "), "{err}");
        assert!(
            err.ends_with(
                "(from --sdk) has no rust-toolchain.toml; pass --sdk <clean-slate checkout> or set CLEAN_SLATE_SDK"
            ),
            "{err}"
        );
        let root = SdkRoot {
            path: built_in_sdk().join("no such dir"),
            source: SdkSource::Env,
        };
        let err = check_sdk(&root).unwrap_err();
        assert!(
            err.contains("(from CLEAN_SLATE_SDK) is not a directory"),
            "{err}"
        );
    }

    #[test]
    fn channel_of_the_sdk_toolchain() {
        assert_eq!(
            toolchain_channel(BUILT_IN_TOOLCHAIN, "t").unwrap(),
            read_toolchain_channel(&built_in_sdk()).unwrap()
        );
        assert_eq!(
            toolchain_channel("[toolchain]\nprofile = \"minimal\"\n", "t").unwrap_err(),
            "t: no [toolchain] channel"
        );
    }
}
