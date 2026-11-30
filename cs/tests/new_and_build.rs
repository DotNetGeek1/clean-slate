//! #453 acceptance: `cs new` then `cs build` in an empty directory outside the repository,
//! whose path has a space, produce a non-empty image; so does `cs new --window` (#455). A second
//! app inside the repository's tree must still be a workspace of its own.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Removes its directory when the test ends, passed or not.
struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path, tag: &str) -> Self {
        let dir = parent.join(format!("cs {tag} {}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cs(cwd: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_cs"))
        .args(args)
        .current_dir(cwd)
        // The SDK is the checkout cs was built from, and the image lands in the app.
        .env_remove("CLEAN_SLATE_SDK")
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cs {args:?} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn new_then_build_outside_the_repository() {
    let scratch = Scratch::new(&std::env::temp_dir(), "new and build");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    assert!(
        !scratch.0.starts_with(repo),
        "{} is inside the repository",
        scratch.0.display()
    );

    cs(&scratch.0, &["new", "demo"]);
    let app = scratch.0.join("demo");
    for file in [
        "Cargo.toml",
        "build.rs",
        "src/main.rs",
        "rust-toolchain.toml",
        ".gitignore",
    ] {
        assert!(app.join(file).is_file(), "cs new did not write {file}");
    }

    let output = cs(&app, &["build"]);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report.starts_with("built demo 0.1.0 (release)\n"),
        "{report}"
    );
    assert!(
        report.contains("  heap    0 of 16384 pages (NATIVE_MEMORY_MAX_BUDGET_PAGES)\n"),
        "{report}"
    );
    let image = report
        .lines()
        .find_map(|line| line.strip_prefix("  image   "))
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("no image line in\n{report}"));
    assert_eq!(
        image,
        app.join("target")
            .join("x86_64-unknown-none")
            .join("release")
            .join("demo.bin")
    );
    let bytes = fs::metadata(&image).unwrap().len();
    assert!(bytes > 0, "{} is empty", image.display());
    assert!(
        report.contains(&format!("  size    {bytes} bytes\n")),
        "{report}"
    );
}

#[test]
fn new_window_then_build_outside_the_repository() {
    let scratch = Scratch::new(&std::env::temp_dir(), "new window");
    cs(&scratch.0, &["new", "win", "--window"]);
    let app = scratch.0.join("win");
    assert!(app.join("src").join("lib.rs").is_file());

    let report = String::from_utf8(cs(&app, &["build"]).stdout).unwrap();
    assert!(
        report.starts_with("built win 0.1.0 (release)\n"),
        "{report}"
    );
    assert!(
        report.contains(" (windowed: no exported limit)\n"),
        "{report}"
    );
    assert!(
        report.contains("  heap    16 of 16384 pages (NATIVE_MEMORY_MAX_BUDGET_PAGES)\n"),
        "{report}"
    );
    assert!(
        report.ends_with("  grants  Console, GraphicsAppRole\n"),
        "{report}"
    );
    let image = app
        .join("target")
        .join("x86_64-unknown-none")
        .join("release")
        .join("win.bin");
    assert!(fs::metadata(&image).unwrap().len() > 0);
}

#[test]
fn new_inside_the_repository_is_its_own_workspace() {
    // CARGO_TARGET_TMPDIR is under the repository's target directory, inside its workspace.
    let scratch = Scratch::new(Path::new(env!("CARGO_TARGET_TMPDIR")), "in tree");
    cs(&scratch.0, &["new", "intree"]);
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(scratch.0.join("intree"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata = String::from_utf8(output.stdout).unwrap();
    assert!(metadata.contains("\"name\":\"intree\""), "{metadata}");
}
