//! #445 `cargo xtask package <app> [--out <path>]`: builds a native app's ELF the way the
//! embedded rows are built (`build_native_userspace_bin`), turns it into the image the kernel
//! loads (`clean_slate_sdk_build::image::materialize_elf_image`, the step `kernel/build.rs` and
//! `cs build` use: file-backed `PT_LOAD` bytes from the image base, `R_X86_64_RELATIVE` fixups
//! applied for the load base), writes a `clean-slate-package` file, then reads that file back
//! through `Package::parse`.
//!
//! An app that can be packaged is a row of [`APPS`]: which crate and binary, its load base and
//! its manifest. The default output is `target/packages/<app>.csapp`.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use clean_slate_package::{
    encode, GrantId, LoadSpec, ManifestSpec, Package, Segment, Version, SEGMENT_R, SEGMENT_W,
    SEGMENT_X,
};
use clean_slate_sdk_build::image::materialize_elf_image;
use clean_slate_service_fixtures::native_programs::HELLO_PROGRAM;

use crate::{build_native_userspace_bin, cargo_target_dir, XtaskError};

/// Where a bootstrap-page image is linked and mapped (`programs/userspace.ld`,
/// `SERVICE_USER_CODE_ADDRESS` in `kernel/src/service/spawn.rs`).
const SERVICE_USER_CODE_ADDRESS: u64 = 0x0000_4000_0000_0000;

/// One app `cargo xtask package` can build.
#[derive(Clone, Copy)]
struct PackagedApp {
    /// The package's name, and what the command line names.
    name: &'static str,
    cargo_package: &'static str,
    bin: &'static str,
    load_base: u64,
    has_window: bool,
    heap_pages: u32,
    stack_pages: u32,
    grants: &'static [GrantId],
}

/// `hello` (#389) takes its stack and heap from its program table row and asks only for the
/// console it writes to. `greeter` (#449), the sample app `test-system-apps` installs, is in no
/// program table and asks only for the console; it needs no heap.
const APPS: &[PackagedApp] = &[
    PackagedApp {
        name: "hello",
        cargo_package: "clean-slate-programs",
        bin: "clean-slate-hello-userspace",
        load_base: SERVICE_USER_CODE_ADDRESS,
        has_window: false,
        heap_pages: HELLO_PROGRAM.memory_pages as u32,
        stack_pages: HELLO_PROGRAM.stack_pages as u32,
        grants: &[GrantId::Console],
    },
    PackagedApp {
        name: "greeter",
        cargo_package: "clean-slate-programs",
        bin: "clean-slate-greeter-userspace",
        load_base: SERVICE_USER_CODE_ADDRESS,
        has_window: false,
        heap_pages: 0,
        stack_pages: 4,
        grants: &[GrantId::Console],
    },
];

const USAGE: &str = "usage: cargo xtask package <app> [--out <path>] (apps: hello, greeter)";

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    let (app, out) = parse_args(args)?;
    build_native_userspace_bin(app.cargo_package, app.bin)?;
    let elf_path = cargo_target_dir()
        .join("x86_64-unknown-none")
        .join("release")
        .join(app.bin);
    let elf = fs::read(&elf_path).map_err(|error| {
        XtaskError::Validation(format!("reading {}: {error}", elf_path.display()))
    })?;
    let bytes = package_elf(app, &elf).map_err(XtaskError::Validation)?;
    let out = out.unwrap_or_else(|| {
        cargo_target_dir()
            .join("packages")
            .join(format!("{}.csapp", app.name))
    });
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(XtaskError::Io)?;
    }
    fs::write(&out, &bytes).map_err(XtaskError::Io)?;

    let written = fs::read(&out).map_err(XtaskError::Io)?;
    let package = Package::parse(&written).map_err(|error| {
        XtaskError::Validation(format!("{} does not parse: {error:?}", out.display()))
    })?;
    let grants: Vec<String> = package.grants().map(|grant| format!("{grant:?}")).collect();
    let sha256: String = package
        .sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!(
        "[package] {} {} bytes name={} image={} segments={} entry={:#x} base={:#x} stack={} heap={} window={} grants=[{}] sha256={sha256}",
        out.display(),
        written.len(),
        package.name(),
        package.image().len(),
        package.segment_count(),
        package.entry_offset(),
        package.load_base(),
        package.stack_pages(),
        package.heap_pages(),
        package.has_window(),
        grants.join(","),
    );
    Ok(())
}

fn parse_args(args: &[OsString]) -> Result<(&'static PackagedApp, Option<PathBuf>), XtaskError> {
    let usage = || XtaskError::InvalidCommand(USAGE.to_owned());
    let (name, out) = match args {
        [name] => (name, None),
        [name, flag, path] if flag == "--out" => (name, Some(PathBuf::from(path))),
        _ => return Err(usage()),
    };
    let app = APPS
        .iter()
        .find(|app| name.to_str() == Some(app.name))
        .ok_or_else(usage)?;
    Ok((app, out))
}

/// #446: a package of the `hello` program under another `name`, asking for `grants`: what the
/// `m10-spawn` lane installs on its data disk as apps the program table does not have.
pub(crate) fn hello_package_named(
    name: &'static str,
    grants: &'static [GrantId],
) -> Result<Vec<u8>, XtaskError> {
    package_named(&APPS[0], name, grants)
}

/// #449: a package of the `greeter` sample app under `name`, asking for `grants`: what
/// `test-system-apps` puts in home to install.
pub(crate) fn greeter_package_named(
    name: &'static str,
    grants: &'static [GrantId],
) -> Result<Vec<u8>, XtaskError> {
    package_named(&APPS[1], name, grants)
}

/// A package of `app`'s binary under `name`, asking for `grants`.
fn package_named(
    app: &PackagedApp,
    name: &'static str,
    grants: &'static [GrantId],
) -> Result<Vec<u8>, XtaskError> {
    build_native_userspace_bin(app.cargo_package, app.bin)?;
    let elf_path = cargo_target_dir()
        .join("x86_64-unknown-none")
        .join("release")
        .join(app.bin);
    let elf = fs::read(&elf_path).map_err(|error| {
        XtaskError::Validation(format!("reading {}: {error}", elf_path.display()))
    })?;
    let app = PackagedApp {
        name,
        grants,
        ..*app
    };
    package_elf(&app, &elf).map_err(XtaskError::Validation)
}

/// The package of `app` from its linked ELF.
fn package_elf(app: &PackagedApp, elf: &[u8]) -> Result<Vec<u8>, String> {
    let (image, plan, image_base) = materialize_elf_image(elf, app.load_base, app.name)?;
    // The load table records offsets from the load base, so the app must be linked there.
    if image_base != app.load_base {
        return Err(format!(
            "{}: link base {image_base:#x} is not the load base {:#x}",
            app.name, app.load_base
        ));
    }
    let mut segments = Vec::with_capacity(plan.segment_count);
    for segment in plan.iter_segments() {
        let offset_from_base = segment
            .vaddr
            .checked_sub(image_base)
            .ok_or("segment below the image base")?;
        segments.push(Segment {
            offset_from_base,
            // The image is the sparse file-backed blob: a segment's bytes sit at its offset.
            file_offset: offset_from_base,
            filesz: u32::try_from(segment.filesz).map_err(|_| "segment filesz over 4 GiB")?,
            memsz: u32::try_from(segment.memsz).map_err(|_| "segment memsz over 4 GiB")?,
            flags: perm_bits(
                segment.perms.read,
                segment.perms.write,
                segment.perms.execute,
            ),
        });
    }
    let entry_offset = plan
        .entry
        .checked_sub(image_base)
        .ok_or("ELF entry point below the image base")?;
    let version = workspace_version()?;
    encode(
        &ManifestSpec {
            name: app.name,
            version,
            has_window: app.has_window,
            heap_pages: app.heap_pages,
            grants: app.grants,
        },
        &LoadSpec {
            load_base: app.load_base,
            entry_offset,
            stack_pages: app.stack_pages,
            segments: &segments,
        },
        &image,
    )
    .map_err(|error| format!("{}: package refused: {error:?}", app.name))
}

/// Every workspace crate takes the workspace version, so xtask's is the app's.
fn workspace_version() -> Result<Version, String> {
    let text = env!("CARGO_PKG_VERSION");
    let mut parts = text.split('.').map(str::parse::<u16>);
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) => Ok(Version {
            major,
            minor,
            patch,
        }),
        _ => Err(format!("workspace version {text} is not major.minor.patch")),
    }
}

/// A segment's `R`, `W` and `X` as the package's flag bits (the ELF `p_flags` values).
fn perm_bits(read: bool, write: bool, execute: bool) -> u8 {
    let mut flags = 0u8;
    if read {
        flags |= SEGMENT_R;
    }
    if write {
        flags |= SEGMENT_W;
    }
    if execute {
        flags |= SEGMENT_X;
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_app_and_out() {
        let (app, out) = parse_args(&args(&["hello"])).unwrap();
        assert_eq!(app.name, "hello");
        assert_eq!(out, None);
        let (app, _) = parse_args(&args(&["greeter"])).unwrap();
        assert_eq!(app.bin, "clean-slate-greeter-userspace");
        let (_, out) = parse_args(&args(&["hello", "--out", "x.csapp"])).unwrap();
        assert_eq!(out, Some(PathBuf::from("x.csapp")));
    }

    #[test]
    fn refuses_unknown_app_and_bad_args() {
        for list in [
            &[][..],
            &["nope"][..],
            &["hello", "--out"][..],
            &["hello", "--bad", "x"][..],
        ] {
            assert!(parse_args(&args(list)).is_err(), "{list:?}");
        }
    }

    #[test]
    fn workspace_version_parses() {
        assert!(workspace_version().is_ok());
    }

    #[test]
    fn not_an_elf_is_refused() {
        assert!(package_elf(&APPS[0], b"not an elf").is_err());
        assert!(package_elf(&APPS[0], &[]).is_err());
    }
}
