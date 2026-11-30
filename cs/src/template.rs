//! The files `cs new` writes.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::manifest::METADATA_TABLE;

/// Where a new app gets the SDK crates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sdk {
    /// An absolute path to an SDK checkout.
    Path(PathBuf),
    /// A git URL of the repository.
    Git(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewApp {
    pub name: String,
    pub sdk: Sdk,
    /// The SDK's toolchain channel, for the app's `rust-toolchain.toml`.
    pub channel: String,
}

/// A TOML basic string.
pub fn toml_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path as a TOML string with forward slashes, which cargo reads on every host. A Windows
/// verbatim prefix (`\\?\C:\`) is dropped.
pub fn toml_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    toml_string(&text.replace('\\', "/"))
}

fn dependency(sdk: &Sdk, member: &str) -> String {
    match sdk {
        Sdk::Path(root) => format!("{{ path = {} }}", toml_path(&root.join(member))),
        Sdk::Git(url) => format!("{{ git = {} }}", toml_string(url)),
    }
}

impl NewApp {
    pub fn cargo_toml(&self) -> String {
        let name = &self.name;
        format!(
            r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
publish = false

# Read by `cs build`. Grant names: Console, ConsoleClient, ConsoleSession, NetworkClient,
# NetworkStats, GraphicsAppRole, HomeDirectory, DocumentsDirectory, Spawn, SystemObserver,
# LedgerReader. heap-pages is the heap budget in 4 KiB pages; 0 is no heap.
[{METADATA_TABLE}]
name = "{name}"
version = "0.1.0"
grants = ["Console"]
heap-pages = 0

[dependencies]
clean-slate-native-abi = {abi}
clean-slate-runtime = {runtime}

[build-dependencies]
clean-slate-sdk-build = {sdk_build}

[profile.dev]
panic = "abort"

[profile.release]
panic = "abort"

# The app is a workspace of its own, also when it sits inside another workspace's tree.
[workspace]
"#,
            abi = dependency(&self.sdk, "native-abi"),
            runtime = dependency(&self.sdk, "runtime"),
            sdk_build = dependency(&self.sdk, "sdk-build"),
        )
    }

    pub fn build_rs(&self) -> String {
        "// Links the app at the address the kernel starts programs from.\n\
fn main() {\n    clean_slate_sdk_build::Layout::Program.emit_linker_script();\n}\n"
            .to_owned()
    }

    pub fn main_rs(&self) -> String {
        let name = &self.name;
        format!(
            r#"//! {name}: a Clean-Slate native program. `cs build` turns it into an image.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::Kernel;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {{
    if let Some(console) = page.console() {{
        let _ = Console::new(console).send(&mut Kernel, b"{name}: hello");
    }}
    0
}}
"#
        )
    }

    pub fn rust_toolchain(&self) -> String {
        format!(
            "[toolchain]\nchannel = {}\nprofile = \"minimal\"\n# -Z build-std compiles core from source.\ncomponents = [\"rust-src\"]\n",
            toml_string(&self.channel)
        )
    }

    pub fn gitignore(&self) -> String {
        "/target\n".to_owned()
    }

    /// Every file, as a path relative to the app directory and its contents.
    pub fn files(&self) -> Vec<(&'static str, String)> {
        vec![
            ("Cargo.toml", self.cargo_toml()),
            ("build.rs", self.build_rs()),
            ("src/main.rs", self.main_rs()),
            ("rust-toolchain.toml", self.rust_toolchain()),
            (".gitignore", self.gitignore()),
        ]
    }

    /// Writes the app into `dir`, which must not exist or be empty.
    pub fn write(&self, dir: &Path) -> Result<(), String> {
        match fs::read_dir(dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(format!(
                        "{} already exists and is not empty; cs new does not overwrite it",
                        dir.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                if dir.exists() {
                    return Err(format!(
                        "{} already exists and is not a directory cs new can write into: {err}",
                        dir.display()
                    ));
                }
                return Err(format!("cannot read {}: {err}", dir.display()));
            }
        }
        for (relative, contents) in self.files() {
            let path = dir.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
            }
            fs::write(&path, contents)
                .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_app_manifest;
    use crate::toml::{self, Value};

    fn app(sdk: Sdk) -> NewApp {
        NewApp {
            name: "demo".into(),
            sdk,
            channel: "1.89.0".into(),
        }
    }

    #[test]
    fn cargo_toml_with_path_dependencies() {
        let toml_text = app(Sdk::Path(PathBuf::from("/home/me/clean slate"))).cargo_toml();
        assert_eq!(
            toml_text,
            r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
publish = false

# Read by `cs build`. Grant names: Console, ConsoleClient, ConsoleSession, NetworkClient,
# NetworkStats, GraphicsAppRole, HomeDirectory, DocumentsDirectory, Spawn, SystemObserver,
# LedgerReader. heap-pages is the heap budget in 4 KiB pages; 0 is no heap.
[package.metadata.clean-slate]
name = "demo"
version = "0.1.0"
grants = ["Console"]
heap-pages = 0

[dependencies]
clean-slate-native-abi = { path = "/home/me/clean slate/native-abi" }
clean-slate-runtime = { path = "/home/me/clean slate/runtime" }

[build-dependencies]
clean-slate-sdk-build = { path = "/home/me/clean slate/sdk-build" }

[profile.dev]
panic = "abort"

[profile.release]
panic = "abort"

# The app is a workspace of its own, also when it sits inside another workspace's tree.
[workspace]
"#
        );
        let manifest = parse_app_manifest(&toml_text, "Cargo.toml").unwrap();
        assert_eq!(manifest.grants, ["Console"]);
        assert_eq!(manifest.heap_pages, 0);
        assert!(toml::parse(&toml_text).unwrap().has_table("workspace"));
    }

    #[test]
    fn cargo_toml_with_git_dependencies() {
        let toml_text = app(Sdk::Git("https://example.test/clean-slate.git".into())).cargo_toml();
        assert!(toml_text.contains(
            "clean-slate-runtime = { git = \"https://example.test/clean-slate.git\" }\n"
        ));
        assert!(toml_text.contains(
            "clean-slate-sdk-build = { git = \"https://example.test/clean-slate.git\" }\n"
        ));
        assert!(!toml_text.contains("path ="));
    }

    #[test]
    fn windows_paths_become_forward_slashes() {
        assert_eq!(
            toml_path(Path::new(r"C:\Users\A B\clean-slate\runtime")),
            "\"C:/Users/A B/clean-slate/runtime\""
        );
        assert_eq!(
            toml_path(Path::new(r"\\?\C:\sdk\runtime")),
            "\"C:/sdk/runtime\""
        );
        assert_eq!(toml_string("a\"b\\c\u{1}"), "\"a\\\"b\\\\c\\u0001\"");
        // What is written reads back as the same path.
        let doc =
            toml::parse(&format!("p = {}\n", toml_path(Path::new("/odd \"dir\"/x")))).unwrap();
        assert_eq!(
            doc.get("", "p"),
            Some(&Value::String("/odd \"dir\"/x".into()))
        );
    }

    #[test]
    fn main_rs_is_a_safe_main() {
        assert_eq!(
            app(Sdk::Git(String::new())).main_rs(),
            r#"//! demo: a Clean-Slate native program. `cs build` turns it into an image.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::Kernel;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    if let Some(console) = page.console() {
        let _ = Console::new(console).send(&mut Kernel, b"demo: hello");
    }
    0
}
"#
        );
    }

    #[test]
    fn other_files() {
        let new = app(Sdk::Git(String::new()));
        assert_eq!(
            new.rust_toolchain(),
            "[toolchain]\nchannel = \"1.89.0\"\nprofile = \"minimal\"\n# -Z build-std compiles core from source.\ncomponents = [\"rust-src\"]\n"
        );
        assert_eq!(
            new.build_rs(),
            "// Links the app at the address the kernel starts programs from.\nfn main() {\n    clean_slate_sdk_build::Layout::Program.emit_linker_script();\n}\n"
        );
        assert_eq!(new.gitignore(), "/target\n");
        let names: Vec<_> = new.files().into_iter().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "Cargo.toml",
                "build.rs",
                "src/main.rs",
                "rust-toolchain.toml",
                ".gitignore"
            ]
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cs-unit {tag} {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn writes_into_a_new_or_empty_directory() {
        let dir = scratch("write");
        let new = app(Sdk::Git("u".into()));
        new.write(&dir.join("demo")).unwrap();
        assert!(dir.join("demo").join("src").join("main.rs").is_file());
        fs::create_dir_all(dir.join("empty")).unwrap();
        new.write(&dir.join("empty")).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("empty").join("Cargo.toml")).unwrap(),
            new.cargo_toml()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_to_overwrite() {
        let dir = scratch("overwrite");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("keep.txt"), "mine").unwrap();
        let err = app(Sdk::Git("u".into())).write(&dir).unwrap_err();
        assert!(
            err.ends_with("already exists and is not empty; cs new does not overwrite it"),
            "{err}"
        );
        assert_eq!(fs::read_to_string(dir.join("keep.txt")).unwrap(), "mine");
        assert!(!dir.join("Cargo.toml").exists());
        let file = dir.join("keep.txt");
        assert!(app(Sdk::Git("u".into())).write(&file).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
