//! `cs build`: an app directory to an image, through the shared recipe (`NativeBuild`,
//! `materialize_elf_image`), and the report of its size against the native ABI's limits.
//!
//! A console app (a program) is linked at `Layout::Program` and must fit below its launch page.
//! A windowed app (`window = true`) is linked at `Layout::Desktop`; neither the native ABI nor
//! `sdk-build` exports a limit on a desktop image's pages, so its size is reported without one.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clean_slate_native_abi::memory::{MEMORY_PAGE_BYTES, NATIVE_MEMORY_MAX_BUDGET_PAGES};
use clean_slate_native_abi::spawn::PROGRAM_LAUNCH_PAGE_ADDRESS;
use clean_slate_sdk_build::image::materialize_elf_image;
use clean_slate_sdk_build::{BuildStd, Layout, NativeBuild};

use crate::doctor::{install_rustup, toolchain_error, Host};
use crate::manifest::{app_manifest, sdk_dependency_paths, AppManifest};
use crate::toml;

/// Pages a program image may span: from its link address up to its launch page.
pub const fn program_window_pages() -> u64 {
    (PROGRAM_LAUNCH_PAGE_ADDRESS - Layout::Program.base()) / MEMORY_PAGE_BYTES
}

/// An app directory's manifest, once it reads as an app.
pub fn load_app(dir: &Path) -> Result<(AppManifest, toml::Document), String> {
    let file = dir.join("Cargo.toml");
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "not an app directory: {} has no Cargo.toml (run cs build in the app, or pass --path <app>)",
                dir.display()
            ))
        }
        Err(err) => return Err(format!("cannot read {}: {err}", file.display())),
    };
    let name = file.display().to_string();
    let doc = toml::parse(&text).map_err(|err| format!("{name}: {err}"))?;
    let manifest = app_manifest(&doc, &name)?;
    Ok((manifest, doc))
}

/// Each SDK dependency given by path must point at a crate.
pub fn check_sdk_paths(dir: &Path, doc: &toml::Document) -> Result<(), String> {
    for (crate_name, path) in sdk_dependency_paths(doc) {
        let manifest = dir.join(&path).join("Cargo.toml");
        if !manifest.is_file() {
            return Err(format!(
                "SDK path not found: {crate_name} = {{ path = \"{path}\" }} in {}: {} does not exist; point it at a clean-slate checkout, or create the app again with cs new --sdk <checkout>",
                dir.join("Cargo.toml").display(),
                manifest.display()
            ));
        }
    }
    Ok(())
}

/// What the image measures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measure {
    pub image: Vec<u8>,
    /// Pages the kernel maps for the image's segments.
    pub mapped_pages: u64,
    /// Pages from the link address through the end of BSS.
    pub span_pages: u64,
}

/// Where an app is linked: `Desktop` for a windowed app, else `Program`.
pub const fn layout(manifest: &AppManifest) -> Layout {
    if manifest.window {
        Layout::Desktop
    } else {
        Layout::Program
    }
}

/// The ELF-to-image step for an app linked at `layout`, and its pages.
pub fn measure(elf: &[u8], name: &str, layout: Layout) -> Result<Measure, String> {
    let base = layout.base();
    let (image, plan, link_base) = materialize_elf_image(elf, base, name)?;
    if link_base != base {
        return Err(format!(
            "{name} is linked at {link_base:#x}, not at {base:#x}; its build.rs must call clean_slate_sdk_build::Layout::{layout:?}.emit_linker_script()"
        ));
    }
    let mapped_pages = plan
        .total_mapped_pages(MEMORY_PAGE_BYTES)
        .map_err(|err| format!("{name}: mapped pages: {err:?}"))?;
    let end = plan
        .iter_segments()
        .map(|segment| segment.vaddr.saturating_add(segment.memsz))
        .max()
        .unwrap_or(base);
    let span_pages = (end - base).div_ceil(MEMORY_PAGE_BYTES);
    if layout == Layout::Program && span_pages > program_window_pages() {
        return Err(format!(
            "{name} spans {span_pages} pages, over the {} pages below its launch page (PROGRAM_LAUNCH_PAGE_ADDRESS)",
            program_window_pages()
        ));
    }
    Ok(Measure {
        image,
        mapped_pages,
        span_pages,
    })
}

/// The lines `cs build` prints once the image is written.
pub fn render_report(
    manifest: &AppManifest,
    release: bool,
    image: &Path,
    measure: &Measure,
) -> String {
    let grants = if manifest.grants.is_empty() {
        "none".to_owned()
    } else {
        manifest.grants.join(", ")
    };
    let span = if manifest.window {
        format!(
            "spanning {} (windowed: no exported limit)",
            measure.span_pages
        )
    } else {
        format!(
            "spanning {} of {} (PROGRAM_LAUNCH_PAGE_ADDRESS)",
            measure.span_pages,
            program_window_pages()
        )
    };
    format!(
        "built {name} {version} ({profile})\n  image   {path}\n  size    {bytes} bytes\n  mapped  {mapped} pages, {span}\n  heap    {heap} of {heap_max} pages (NATIVE_MEMORY_MAX_BUDGET_PAGES)\n  grants  {grants}\n",
        name = manifest.name,
        version = manifest.version,
        profile = if release { "release" } else { "debug" },
        path = image.display(),
        bytes = measure.image.len(),
        mapped = measure.mapped_pages,
        heap = manifest.heap_pages,
        heap_max = NATIVE_MEMORY_MAX_BUDGET_PAGES,
    )
}

/// `CARGO_TARGET_DIR` (relative to the app), else the app's `target`.
pub fn target_dir(dir: &Path, env_value: Option<&std::ffi::OsStr>) -> PathBuf {
    match env_value.filter(|value| !value.is_empty()) {
        Some(value) => dir.join(value),
        None => dir.join("target"),
    }
}

/// The build recipe for `manifest`: core alone, or core and alloc for an app with a heap.
pub fn recipe<'a>(
    manifest: &'a AppManifest,
    bins: &'a [&'a str],
    release: bool,
) -> NativeBuild<'a> {
    NativeBuild {
        package: &manifest.package,
        bins,
        features: &[],
        build_std: if manifest.heap_pages > 0 {
            BuildStd::CoreAlloc
        } else {
            BuildStd::Core
        },
        release,
    }
}

/// What [`build_app`] made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub manifest: AppManifest,
    /// The app directory, absolute.
    pub dir: PathBuf,
    /// The target directory the build used.
    pub target: PathBuf,
    pub elf: PathBuf,
    pub image: PathBuf,
    pub measure: Measure,
}

/// Builds the app in `dir` and writes its image next to the ELF. Returns the report.
pub fn build(dir: &Path, release: bool, host: &dyn Host) -> Result<String, String> {
    let built = build_app(dir, release, host)?;
    Ok(render_report(
        &built.manifest,
        release,
        &built.image,
        &built.measure,
    ))
}

/// Builds the app in `dir` and writes its image next to the ELF.
pub fn build_app(dir: &Path, release: bool, host: &dyn Host) -> Result<Built, String> {
    let dir = std::path::absolute(dir)
        .map_err(|err| format!("not an app directory: {}: {err}", dir.display()))?;
    let (manifest, doc) = load_app(&dir)?;
    check_sdk_paths(&dir, &doc)?;
    if dir.join("rust-toolchain.toml").is_file() {
        let channel = crate::sdk::read_toolchain_channel(&dir)?;
        if let Some(err) = toolchain_error(host, &channel, &dir) {
            return Err(err);
        }
    }

    let target = target_dir(&dir, env::var_os("CARGO_TARGET_DIR").as_deref());
    let bins = [manifest.package.as_str()];
    let recipe = recipe(&manifest, &bins, release);
    let mut cargo = recipe.command("cargo");
    cargo.current_dir(&dir).arg("--target-dir").arg(&target);
    let status = cargo.status().map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            format!(
                "cargo not found on PATH; install Rust ({}), then run cs doctor",
                install_rustup()
            )
        } else {
            format!("step 1 of 2 (cargo build) could not start cargo: {err}")
        }
    })?;
    if !status.success() {
        return Err(format!(
            "step 1 of 2 (cargo build of {} for {}) failed with {status}; cargo's output is above",
            manifest.package,
            clean_slate_sdk_build::TARGET
        ));
    }

    let elf_path = recipe.elf_path(&target, &manifest.package);
    let elf = fs::read(&elf_path).map_err(|err| {
        format!(
            "step 2 of 2 (ELF to image) cannot read {}: {err}",
            elf_path.display()
        )
    })?;
    let measure = measure(&elf, &manifest.package, layout(&manifest))
        .map_err(|err| format!("step 2 of 2 (ELF to image) failed: {err}"))?;
    let image_path = elf_path.with_file_name(format!("{}.bin", manifest.package));
    fs::write(&image_path, &measure.image)
        .map_err(|err| format!("cannot write {}: {err}", image_path.display()))?;
    Ok(Built {
        manifest,
        dir,
        target,
        elf: elf_path,
        image: image_path,
        measure,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn manifest(heap_pages: u64, grants: &[&str]) -> AppManifest {
        AppManifest {
            package: "demo".into(),
            name: "demo".into(),
            version: "0.1.0".into(),
            grants: grants.iter().map(|g| (*g).to_owned()).collect(),
            heap_pages,
            window: false,
        }
    }

    #[test]
    fn the_program_window_is_below_the_launch_page() {
        assert_eq!(program_window_pages(), 256);
    }

    #[test]
    fn report_lines() {
        let measure = Measure {
            image: vec![0; 5000],
            mapped_pages: 3,
            span_pages: 4,
        };
        assert_eq!(
            render_report(&manifest(16, &["Console", "Spawn"]), true, Path::new("t/demo.bin"), &measure),
            "built demo 0.1.0 (release)\n  image   t/demo.bin\n  size    5000 bytes\n  mapped  3 pages, spanning 4 of 256 (PROGRAM_LAUNCH_PAGE_ADDRESS)\n  heap    16 of 16384 pages (NATIVE_MEMORY_MAX_BUDGET_PAGES)\n  grants  Console, Spawn\n"
        );
        assert!(
            render_report(&manifest(0, &[]), false, Path::new("x"), &measure).contains("(debug)\n")
        );
        assert!(
            render_report(&manifest(0, &[]), false, Path::new("x"), &measure)
                .ends_with("  grants  none\n")
        );
        let windowed = AppManifest {
            window: true,
            ..manifest(16, &["Console", "GraphicsAppRole"])
        };
        assert_eq!(
            render_report(&windowed, true, Path::new("t/demo.bin"), &measure),
            "built demo 0.1.0 (release)\n  image   t/demo.bin\n  size    5000 bytes\n  mapped  3 pages, spanning 4 (windowed: no exported limit)\n  heap    16 of 16384 pages (NATIVE_MEMORY_MAX_BUDGET_PAGES)\n  grants  Console, GraphicsAppRole\n"
        );
    }

    #[test]
    fn a_windowed_app_is_linked_as_a_desktop_app() {
        let mut app = manifest(16, &[]);
        assert_eq!(layout(&app), Layout::Program);
        app.window = true;
        assert_eq!(layout(&app), Layout::Desktop);
    }

    #[test]
    fn heap_picks_alloc() {
        let bins = ["demo"];
        let no_heap = manifest(0, &[]);
        let heap = manifest(16, &[]);
        assert_eq!(recipe(&no_heap, &bins, true).build_std, BuildStd::Core);
        assert_eq!(recipe(&heap, &bins, true).build_std, BuildStd::CoreAlloc);
        let args = recipe(&heap, &bins, false).args();
        assert_eq!(
            args,
            [
                "build",
                "-p",
                "demo",
                "--bin",
                "demo",
                "--target",
                "x86_64-unknown-none",
                "-Z",
                "build-std=core,alloc,compiler_builtins"
            ]
        );
    }

    #[test]
    fn target_dir_follows_cargo() {
        let app = Path::new("app");
        assert_eq!(target_dir(app, None), app.join("target"));
        assert_eq!(target_dir(app, Some(OsStr::new(""))), app.join("target"));
        assert_eq!(target_dir(app, Some(OsStr::new("out"))), app.join("out"));
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("cs-unit {tag} {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn not_an_app_directory() {
        let dir = scratch("no-app");
        let err = load_app(&dir).unwrap_err();
        assert!(err.starts_with("not an app directory: "), "{err}");
        assert!(err.ends_with("has no Cargo.toml (run cs build in the app, or pass --path <app>)"));
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"plain\"\n").unwrap();
        let err = load_app(&dir).unwrap_err();
        assert!(err.starts_with("not a Clean-Slate app: "), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_sdk_path_is_named() {
        let dir = scratch("sdk-path");
        let doc = toml::parse(
            "[dependencies]\nclean-slate-runtime = { path = \"../nowhere/runtime\" }\n",
        )
        .unwrap();
        let err = check_sdk_paths(&dir, &doc).unwrap_err();
        assert!(
            err.starts_with(
                "SDK path not found: clean-slate-runtime = { path = \"../nowhere/runtime\" } in "
            ),
            "{err}"
        );
        let sdk = crate::sdk::built_in_sdk();
        let good = format!(
            "[dependencies]\nclean-slate-runtime = {{ path = {} }}\n",
            crate::template::toml_path(&sdk.join("runtime"))
        );
        assert_eq!(check_sdk_paths(&dir, &toml::parse(&good).unwrap()), Ok(()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn measure_rejects_what_is_not_an_elf() {
        let err = measure(b"not an elf", "demo", Layout::Program).unwrap_err();
        assert!(err.starts_with("load-plan validation"), "{err}");
    }
}
