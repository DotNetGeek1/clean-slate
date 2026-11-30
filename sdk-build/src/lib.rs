//! The one native build recipe (#451): how an app crate becomes an image the kernel loads.
//!
//! - [`NativeBuild`]: the cargo line. Target [`TARGET`], `-Z build-std` with a [`BuildStd`] set,
//!   `RUSTC_BOOTSTRAP=1` for the unstable flag on the pinned stable toolchain.
//! - [`Layout`]: where the image is linked, as a linker script. An app's build script calls
//!   [`Layout::emit_linker_script`].
//! - [`image`]: the ELF-to-image step, file-backed `PT_LOAD` bytes with `R_X86_64_RELATIVE`
//!   fixups applied, which `kernel/build.rs` embeds.
//!
//! `xtask` builds every in-tree native image through [`NativeBuild`]; an app built outside the
//! workspace (`cs`, #453) uses the same three pieces.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub mod image;

/// The target every native image is built for.
pub const TARGET: &str = "x86_64-unknown-none";

/// Which standard crates `-Z build-std` compiles for [`TARGET`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStd {
    /// `core` alone: no heap.
    Core,
    /// `core` and `alloc`, for an app on the runtime heap (`clean_slate_runtime::heap`).
    CoreAlloc,
}

impl BuildStd {
    /// The crate list after `build-std=`.
    pub const fn crates(self) -> &'static str {
        match self {
            Self::Core => "core,compiler_builtins",
            Self::CoreAlloc => "core,alloc,compiler_builtins",
        }
    }

    /// The `-Z` argument.
    pub const fn flag(self) -> &'static str {
        match self {
            Self::Core => "build-std=core,compiler_builtins",
            Self::CoreAlloc => "build-std=core,alloc,compiler_builtins",
        }
    }
}

/// One cargo build of native binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeBuild<'a> {
    pub package: &'a str,
    /// Each becomes one `--bin`.
    pub bins: &'a [&'a str],
    /// Joined into one `--features`; none is no flag.
    pub features: &'a [&'a str],
    pub build_std: BuildStd,
    pub release: bool,
}

impl<'a> NativeBuild<'a> {
    /// A release build of `bins` of `package` with the `userspace` feature, which is how every
    /// in-tree native binary is gated.
    pub const fn userspace(package: &'a str, bins: &'a [&'a str], build_std: BuildStd) -> Self {
        Self {
            package,
            bins,
            features: &["userspace"],
            build_std,
            release: true,
        }
    }

    pub const fn release(self, release: bool) -> Self {
        Self { release, ..self }
    }

    /// The arguments after `cargo`.
    pub fn args(&self) -> Vec<String> {
        let mut args = vec!["build".to_owned(), "-p".to_owned(), self.package.to_owned()];
        for bin in self.bins {
            args.push("--bin".to_owned());
            args.push((*bin).to_owned());
        }
        if !self.features.is_empty() {
            args.push("--features".to_owned());
            args.push(self.features.join(","));
        }
        args.push("--target".to_owned());
        args.push(TARGET.to_owned());
        args.push("-Z".to_owned());
        args.push(self.build_std.flag().to_owned());
        if self.release {
            args.push("--release".to_owned());
        }
        args
    }

    /// The build as a command of `cargo`, in the caller's working directory.
    pub fn command(&self, cargo: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(cargo);
        command.args(self.args()).env("RUSTC_BOOTSTRAP", "1");
        command
    }

    /// Where cargo puts `bin` under `target_dir`.
    pub fn elf_path(&self, target_dir: &Path, bin: &str) -> PathBuf {
        let profile = if self.release { "release" } else { "debug" };
        target_dir.join(TARGET).join(profile).join(bin)
    }
}

/// Where an image is linked, and the kernel maps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// `SERVICE_USER_CODE_ADDRESS`: a program the kernel starts from its program table (#389),
    /// and every bootstrap-page image. A program reads its launch page at
    /// `clean_slate_native_abi::spawn::PROGRAM_LAUNCH_PAGE_ADDRESS`.
    Program,
    /// `clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE`: a desktop app, with its launch page
    /// and stack below the image.
    Desktop,
}

impl Layout {
    /// The link and load address.
    pub const fn base(self) -> u64 {
        match self {
            Self::Program => 0x0000_4000_0000_0000,
            Self::Desktop => clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE,
        }
    }

    /// The linker script: text, then read-only data, then data and BSS, each kind on pages of
    /// its own (W^X).
    pub fn linker_script(self) -> String {
        let base_comment = match self {
            Self::Program => "SERVICE_USER_CODE_ADDRESS, as every bootstrap-page image.",
            Self::Desktop => {
                "clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE: the launch page and stack sit below."
            }
        };
        format!(
            "OUTPUT_ARCH(x86_64)
ENTRY(_start)

SECTIONS
{{
  /* {base_comment} */
  . = {base:#018x};
  .text : {{
    *(.text .text.*)
  }}
  /* Keep R-X text off the same page as R-only rodata when the linker splits them. */
  . = ALIGN(4096);
  .rodata : {{
    *(.rodata .rodata.*)
  }}
  /* RX vs RW must never share a page (W^X). */
  . = ALIGN(4096);
  .data : {{
    *(.data .data.*)
  }}
  .bss : {{
    *(.bss .bss.*)
  }}
}}
",
            base = self.base(),
        )
    }

    /// The linker argument that applies the script at `script`.
    pub fn link_arg(script: &Path) -> String {
        format!("-T{}", script.display().to_string().replace('\\', "/"))
    }

    /// For an app's `build.rs`: writes the script to `OUT_DIR` and, when building for
    /// [`TARGET`], links the crate's binaries with it. Host builds (tests) are not touched.
    pub fn emit_linker_script(self) {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let script = out_dir.join("userspace.ld");
        fs::write(&script, self.linker_script()).expect("failed to write the linker script");
        println!("cargo:rerun-if-changed=build.rs");
        if env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "none" {
            println!("cargo:rustc-link-arg={}", Self::link_arg(&script));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userspace_build_is_the_xtask_line() {
        let build = NativeBuild::userspace(
            "clean-slate-programs",
            &["clean-slate-hello-userspace"],
            BuildStd::Core,
        );
        assert_eq!(
            build.args(),
            [
                "build",
                "-p",
                "clean-slate-programs",
                "--bin",
                "clean-slate-hello-userspace",
                "--features",
                "userspace",
                "--target",
                "x86_64-unknown-none",
                "-Z",
                "build-std=core,compiler_builtins",
                "--release",
            ]
        );
        let command = build.command("cargo");
        assert_eq!(command.get_program(), "cargo");
        assert!(command
            .get_envs()
            .any(|(key, value)| key == "RUSTC_BOOTSTRAP" && value == Some(OsStr::new("1"))));
    }

    #[test]
    fn several_bins_features_and_debug() {
        let build = NativeBuild {
            package: "app",
            bins: &["a", "b"],
            features: &["x", "y"],
            build_std: BuildStd::CoreAlloc,
            release: true,
        }
        .release(false);
        assert_eq!(
            build.args(),
            [
                "build",
                "-p",
                "app",
                "--bin",
                "a",
                "--bin",
                "b",
                "--features",
                "x,y",
                "--target",
                "x86_64-unknown-none",
                "-Z",
                "build-std=core,alloc,compiler_builtins",
            ]
        );
        let no_features = NativeBuild {
            features: &[],
            ..build
        };
        assert!(!no_features.args().iter().any(|arg| arg == "--features"));
        assert_eq!(
            build.elf_path(Path::new("t"), "a"),
            Path::new("t")
                .join("x86_64-unknown-none")
                .join("debug")
                .join("a")
        );
    }

    #[test]
    fn build_std_flag_names_its_crates() {
        for set in [BuildStd::Core, BuildStd::CoreAlloc] {
            assert_eq!(set.flag(), format!("build-std={}", set.crates()));
        }
    }

    #[test]
    fn linker_scripts_link_at_the_kernel_bases() {
        assert_eq!(Layout::Program.base(), 0x0000_4000_0000_0000);
        assert_eq!(Layout::Desktop.base(), 0x0000_4000_0010_0000);
        let program = Layout::Program.linker_script();
        assert!(program.contains("ENTRY(_start)"));
        assert!(program.contains("  . = 0x0000400000000000;\n"));
        let desktop = Layout::Desktop.linker_script();
        assert!(desktop.contains("  . = 0x0000400000100000;\n"));
        // Text, rodata and data each start a page.
        assert_eq!(desktop.matches(". = ALIGN(4096);").count(), 2);
    }

    #[test]
    fn link_arg_uses_forward_slashes() {
        assert_eq!(
            Layout::link_arg(Path::new("out\\userspace.ld")),
            "-Tout/userspace.ld"
        );
    }
}
