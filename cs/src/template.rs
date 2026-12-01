//! The files `cs new` writes: a console app (`src/main.rs` alone), or with `--window` a windowed
//! app whose window is a library (`src/lib.rs`, host-tested on the runtime's fake kernel) under
//! a start-up `src/main.rs`.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::manifest::METADATA_TABLE;

/// The windowed app's start-up. `__NAME__` is the app's name, `__CRATE__` its crate identifier.
const WINDOW_MAIN_RS: &str = include_str!("../templates/window/main.rs");
/// The windowed app's window, with its host tests.
const WINDOW_LIB_RS: &str = include_str!("../templates/window/lib.rs");

/// Where a new app gets the SDK crates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sdk {
    /// A path to an SDK checkout: absolute, or relative to the app directory (`--relative`).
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
    /// A windowed app (`cs new --window`).
    pub window: bool,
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

/// `to` as a path relative to `from`, both absolute and free of `.` and `..`; `None` when they
/// share no root (two Windows drives).
pub fn relative_path(from: &Path, to: &Path) -> Option<PathBuf> {
    let from: Vec<Component> = from.components().collect();
    let to: Vec<Component> = to.components().collect();
    if from.first() != to.first() {
        return None;
    }
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut relative: PathBuf = from[common..].iter().map(|_| "..").collect();
    relative.extend(&to[common..]);
    if relative.as_os_str().is_empty() {
        relative.push(".");
    }
    Some(relative)
}

/// An SDK crate as a dependency, with `extra` (`features = [...]`) after its source.
fn dependency(sdk: &Sdk, member: &str, extra: &str) -> String {
    let source = match sdk {
        Sdk::Path(root) => format!("path = {}", toml_path(&root.join(member))),
        Sdk::Git(url) => format!("git = {}", toml_string(url)),
    };
    if extra.is_empty() {
        format!("{{ {source} }}")
    } else {
        format!("{{ {source}, {extra} }}")
    }
}

impl NewApp {
    pub fn cargo_toml(&self) -> String {
        let name = &self.name;
        let dep = |member| dependency(&self.sdk, member, "");
        let (grants, heap_pages, window) = if self.window {
            ("\"Console\", \"GraphicsAppRole\"", 16, true)
        } else {
            ("\"Console\"", 0, false)
        };
        let mut text = format!(
            r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
publish = false

# Read by `cs build`. Grant names: Console, ConsoleClient, ConsoleSession, NetworkClient,
# NetworkStats, GraphicsAppRole, HomeDirectory, DocumentsDirectory, Spawn, SystemObserver,
# LedgerReader. heap-pages is the heap budget in 4 KiB pages; 0 is no heap. window = true is a
# windowed app: linked as a desktop app and started with a DesktopLaunchPage.
[{METADATA_TABLE}]
name = "{name}"
version = "0.1.0"
grants = [{grants}]
heap-pages = {heap_pages}
window = {window}
"#
        );
        if self.window {
            text.push_str(&format!(
                r#"
# Start-up runs only on the target. `cargo test` runs the library's tests on the host.
[[bin]]
name = "{name}"
path = "src/main.rs"
test = false

[dependencies]
clean-slate-graphics = {graphics}
clean-slate-native-abi = {abi}
clean-slate-raster = {raster}
clean-slate-runtime = {runtime}
# An image links only the Noto Sans strikes named here (docs/SDK-APPLICATIONS.md, Text and
# image size). 13 px regular and bold draw body, label, caption and heading text; add
# "font-26" or "font-39" (or the "-ascii" subset of either) before drawing title or display
# text, which otherwise falls back to the fixed-width face.
clean-slate-ui = {ui}

# The runtime's fake kernel, for `cargo test` on the host.
[dev-dependencies]
clean-slate-runtime = {fake}
"#,
                graphics = dep("graphics"),
                abi = dep("native-abi"),
                raster = dep("raster"),
                runtime = dep("runtime"),
                ui = dependency(
                    &self.sdk,
                    "ui",
                    "default-features = false, features = [\"font-13\", \"font-13-bold\"]"
                ),
                fake = dependency(&self.sdk, "runtime", "features = [\"fake\"]"),
            ));
        } else {
            text.push_str(&format!(
                "\n[dependencies]\nclean-slate-native-abi = {abi}\nclean-slate-runtime = {runtime}\n",
                abi = dep("native-abi"),
                runtime = dep("runtime"),
            ));
        }
        text.push_str(&format!(
            r#"
[build-dependencies]
clean-slate-sdk-build = {sdk_build}

[profile.dev]
panic = "abort"

[profile.release]
panic = "abort"

# The app is a workspace of its own, also when it sits inside another workspace's tree.
[workspace]
"#,
            sdk_build = dep("sdk-build"),
        ));
        text
    }

    pub fn build_rs(&self) -> String {
        let (what, layout) = if self.window {
            ("desktop apps", "Desktop")
        } else {
            ("programs", "Program")
        };
        format!(
            "// Links the app at the address the kernel starts {what} from.\n\
fn main() {{\n    clean_slate_sdk_build::Layout::{layout}.emit_linker_script();\n}}\n"
        )
    }

    /// A template with `__NAME__` and `__CRATE__` filled in, with `\n` line ends however the
    /// checkout `cs` was built from stores them.
    fn fill(&self, template: &str) -> String {
        template
            .replace("\r\n", "\n")
            .replace("__NAME__", &self.name)
            .replace("__CRATE__", &self.name.replace('-', "_"))
    }

    pub fn main_rs(&self) -> String {
        if self.window {
            return self.fill(WINDOW_MAIN_RS);
        }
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

    /// The windowed app's library; a console app has none.
    pub fn lib_rs(&self) -> Option<String> {
        self.window.then(|| self.fill(WINDOW_LIB_RS))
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
        let mut files = vec![
            ("Cargo.toml", self.cargo_toml()),
            ("build.rs", self.build_rs()),
            ("src/main.rs", self.main_rs()),
        ];
        if let Some(lib) = self.lib_rs() {
            files.push(("src/lib.rs", lib));
        }
        files.push(("rust-toolchain.toml", self.rust_toolchain()));
        files.push((".gitignore", self.gitignore()));
        files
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
            window: false,
        }
    }

    fn window_app(sdk: Sdk) -> NewApp {
        NewApp {
            name: "my-win".into(),
            window: true,
            ..app(sdk)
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
# LedgerReader. heap-pages is the heap budget in 4 KiB pages; 0 is no heap. window = true is a
# windowed app: linked as a desktop app and started with a DesktopLaunchPage.
[package.metadata.clean-slate]
name = "demo"
version = "0.1.0"
grants = ["Console"]
heap-pages = 0
window = false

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
        assert!(!manifest.window);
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
    fn windowed_cargo_toml() {
        let toml_text = window_app(Sdk::Path(PathBuf::from("../.."))).cargo_toml();
        let manifest = parse_app_manifest(&toml_text, "Cargo.toml").unwrap();
        assert_eq!(manifest.grants, ["Console", "GraphicsAppRole"]);
        assert_eq!(manifest.heap_pages, 16);
        assert!(manifest.window);
        let doc = toml::parse(&toml_text).unwrap();
        for member in ["graphics", "native-abi", "raster", "runtime", "ui"] {
            let key = format!("clean-slate-{member}");
            let path = doc
                .get("dependencies", &key)
                .and_then(|dep| dep.get("path"));
            assert_eq!(
                path,
                Some(&Value::String(format!("../../{member}"))),
                "{key}"
            );
        }
        assert!(toml_text.contains(
            "[dev-dependencies]\nclean-slate-runtime = { path = \"../../runtime\", features = [\"fake\"] }\n"
        ));
        // The 13 px strikes only (#515).
        assert!(toml_text.contains(
            "clean-slate-ui = { path = \"../../ui\", default-features = false, features = [\"font-13\", \"font-13-bold\"] }\n"
        ));
        assert!(toml_text
            .contains("[[bin]]\nname = \"my-win\"\npath = \"src/main.rs\"\ntest = false\n"));
        let git = window_app(Sdk::Git("u".into())).cargo_toml();
        assert!(git.contains("clean-slate-runtime = { git = \"u\", features = [\"fake\"] }\n"));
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
    fn relative_paths() {
        let root = std::path::absolute("/").unwrap();
        let repo = root.join("src").join("clean-slate");
        let app = repo.join("examples").join("hello");
        assert_eq!(relative_path(&app, &repo), Some(PathBuf::from("../..")));
        assert_eq!(
            relative_path(&app, &repo.join("runtime")),
            Some(["..", "..", "runtime"].iter().collect())
        );
        assert_eq!(
            relative_path(&root.join("elsewhere").join("app"), &repo),
            Some(["..", "..", "src", "clean-slate"].iter().collect())
        );
        assert_eq!(relative_path(&repo, &repo), Some(PathBuf::from(".")));
        assert_eq!(
            toml_path(&relative_path(&app, &repo).unwrap().join("runtime")),
            "\"../../runtime\""
        );
        if cfg!(windows) {
            assert_eq!(relative_path(Path::new(r"C:\a"), Path::new(r"D:\a")), None);
        }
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
        assert_eq!(app(Sdk::Git(String::new())).lib_rs(), None);
    }

    #[test]
    fn windowed_sources_are_filled_in() {
        let new = window_app(Sdk::Git(String::new()));
        let main = new.main_rs();
        let lib = new.lib_rs().unwrap();
        for text in [&main, &lib] {
            assert!(!text.contains("__NAME__") && !text.contains("__CRATE__"));
            assert!(!text.contains('\r'));
            assert!(text.contains("#![forbid(unsafe_code)]"));
        }
        assert!(main.starts_with("//! my-win: a Clean-Slate windowed app."));
        assert!(main.contains("use my_win::{greeting, run, Client};"));
        assert!(main.contains("clean_slate_runtime::entry!(main);"));
        assert!(main.contains("fn main(page: &DesktopLaunchPage) -> u32 {"));
        assert!(lib.contains("format!(\"Hello from my-win, pid {pid}\")"));
        assert_eq!(
            new.build_rs(),
            "// Links the app at the address the kernel starts desktop apps from.\nfn main() {\n    clean_slate_sdk_build::Layout::Desktop.emit_linker_script();\n}\n"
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
        let names: Vec<_> = window_app(Sdk::Git(String::new()))
            .files()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "Cargo.toml",
                "build.rs",
                "src/main.rs",
                "src/lib.rs",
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
