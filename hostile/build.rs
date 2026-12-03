use std::env;
use std::fs;
use std::path::PathBuf;

use clean_slate_sdk_build::Layout;

/// The program-table image (`hostile <attempt>`) is linked at the program address with
/// `userspace.ld`; the window (#480) is a desktop image, linked at `DESKTOP_IMAGE_BASE`.
fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let program = manifest_dir.join("userspace.ld");
    println!("cargo:rerun-if-changed={}", program.display());
    println!("cargo:rerun-if-changed=build.rs");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let desktop = out_dir.join("desktop.ld");
    fs::write(&desktop, Layout::Desktop.linker_script()).expect("failed to write desktop.ld");
    if env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "none" {
        println!(
            "cargo:rustc-link-arg-bin=clean-slate-hostile-userspace={}",
            Layout::link_arg(&program)
        );
        println!(
            "cargo:rustc-link-arg-bin=clean-slate-hostile-window-userspace={}",
            Layout::link_arg(&desktop)
        );
    }
}
