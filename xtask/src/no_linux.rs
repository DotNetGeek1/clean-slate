//! `cargo xtask check-no-linux` (#442): the native core stays free of the Linux personality.
//!
//! Without arguments it checks the source rules, which need no build:
//!
//! 1. no workspace crate but the kernel and xtask depends on `clean-slate-linux-abi`, and the
//!    kernel only through its `linux-personality` feature: the default kernel's dependency tree
//!    has no `clean-slate-linux-abi`, and the tree with the feature has it (so the check is not
//!    vacuous);
//! 2. generic kernel code names no personality ([`crate::personality_boundary`], #439).
//!
//! `--image [PATH]` checks a built kernel image instead (default: the debug kernel
//! `cargo xtask build` writes): it must hold none of the frozen BusyBox binary's bytes and no
//! part of the packed BusyBox root filesystem. The slices searched for are taken from
//! `fixtures/busybox/frozen` when the check runs, so they follow the fixture.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clean_slate_rootfs::{pack, Manifest, MAGIC};

use crate::{kernel_artifact, personality_boundary, workspace_root, XtaskError};

/// The crate the native core must not depend on.
const LINUX_ABI: &str = "clean-slate-linux-abi";

/// The crates that may depend on [`LINUX_ABI`]: the kernel (behind `linux-personality`, which
/// the tree checks below prove) and xtask, which builds and checks the Linux lanes.
const ALLOWED_DEPENDENTS: &[&str] = &["clean-slate-kernel", "xtask"];

/// Bytes per BusyBox slice searched for in the image.
const SLICE_BYTES: usize = 64;

/// A slice with fewer distinct byte values (padding, a zero run, a repeated table) could match
/// something that is not BusyBox, so it is not used.
const MIN_DISTINCT_BYTES: usize = 16;

/// The BusyBox slices are taken at `len * k / SLICE_POINTS` for `k` in `1..SLICE_POINTS`.
const SLICE_POINTS: usize = 8;

/// Fewer usable slices than this means the fixture is not the binary this check expects.
const MIN_SLICES: usize = 3;

const USAGE: &str = "usage: cargo xtask check-no-linux [--image [PATH]]";

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    match args {
        [] => check_sources(),
        [flag] if flag == "--image" => check_image(&kernel_artifact(false)),
        [flag, path] if flag == "--image" => check_image(Path::new(path)),
        _ => Err(XtaskError::InvalidCommand(USAGE.to_owned())),
    }
}

fn check_sources() -> Result<(), XtaskError> {
    let mut failures = Vec::new();

    let dependents = crate_names(&cargo_tree(&[
        "--workspace",
        "-i",
        LINUX_ABI,
        "--all-features",
        "--target",
        "all",
        "-e",
        "normal,build,dev",
        "--depth",
        "1",
    ])?);
    let refused = refused_dependents(&dependents);
    if refused.is_empty() {
        println!(
            "[XTASK] no-linux: crates depending on {LINUX_ABI}: {}",
            dependents.get(1..).unwrap_or_default().join(", ")
        );
    } else {
        failures.push(format!(
            "{} depend(s) on {LINUX_ABI}; only {} may",
            refused.join(", "),
            ALLOWED_DEPENDENTS.join(" (behind linux-personality) and ")
        ));
    }

    let kernel_tree = [
        "-p",
        "clean-slate-kernel",
        "--target",
        "x86_64-unknown-uefi",
    ];
    if crate_names(&cargo_tree(&kernel_tree)?)
        .iter()
        .any(|name| name == LINUX_ABI)
    {
        failures.push(format!(
            "the default kernel depends on {LINUX_ABI}; it must come only with linux-personality"
        ));
    }
    let mut linux_tree = kernel_tree.to_vec();
    linux_tree.extend(["--features", "linux-personality"]);
    if !crate_names(&cargo_tree(&linux_tree)?)
        .iter()
        .any(|name| name == LINUX_ABI)
    {
        failures.push(format!(
            "the linux-personality kernel does not depend on {LINUX_ABI}; the tree check above \
             would pass for the wrong reason"
        ));
    }

    let boundary = personality_boundary::violations(workspace_root())?;
    if !boundary.is_empty() {
        for line in &boundary {
            eprintln!("{line}");
        }
        failures.push(format!(
            "{} line(s) of generic kernel code name the Linux personality; call it through \
             kernel/src/process/personality.rs instead (#439)",
            boundary.len()
        ));
    }

    finish(
        failures,
        "crates, default kernel tree and personality boundary",
    )
}

fn check_image(image_path: &Path) -> Result<(), XtaskError> {
    let image = read(image_path)?;
    let fixture = workspace_root()
        .join("fixtures")
        .join("busybox")
        .join("frozen");
    let busybox = read(&fixture.join("busybox"))?;
    let slices = busybox_slices(&busybox);
    if slices.len() < MIN_SLICES {
        return Err(XtaskError::Validation(format!(
            "fixtures/busybox/frozen/busybox gave {} usable {SLICE_BYTES}-byte slices, fewer \
             than {MIN_SLICES}",
            slices.len()
        )));
    }
    let rootfs = packed_rootfs(&fixture)?;

    let mut markers: Vec<(String, &[u8])> = slices
        .iter()
        .map(|(offset, bytes)| (format!("BusyBox bytes at offset {offset:#x}"), *bytes))
        .collect();
    markers.push((
        "the packed root filesystem's header and entry table".to_owned(),
        &rootfs[..rootfs.len().min(SLICE_BYTES)],
    ));
    markers.push(("the root filesystem magic".to_owned(), MAGIC.as_slice()));

    let found = found_markers(&image, &markers);
    for line in &found {
        eprintln!("[XTASK] no-linux: {} holds {line}", image_path.display());
    }
    let failures = if found.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "{} holds {} of {} BusyBox or root filesystem markers; the default image must not \
             embed the Linux personality's data (#441)",
            image_path.display(),
            found.len(),
            markers.len()
        )]
    };
    finish(
        failures,
        &format!(
            "{} has none of {} BusyBox and root filesystem markers",
            image_path.display(),
            markers.len()
        ),
    )
}

fn finish(failures: Vec<String>, passed: &str) -> Result<(), XtaskError> {
    if failures.is_empty() {
        println!("[XTASK] no-linux: PASS ({passed})");
        return Ok(());
    }
    for failure in &failures {
        eprintln!("[XTASK] no-linux: FAIL {failure}");
    }
    Err(XtaskError::Validation(format!(
        "check-no-linux: {} rule(s) failed (#442)",
        failures.len()
    )))
}

fn read(path: &Path) -> Result<Vec<u8>, XtaskError> {
    fs::read(path)
        .map_err(|error| XtaskError::Validation(format!("reading {}: {error}", path.display())))
}

/// `cargo tree --prefix none` with `args`, from the workspace root.
fn cargo_tree(args: &[&str]) -> Result<String, XtaskError> {
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .arg("tree")
        .args(args)
        .args(["--prefix", "none"])
        .output()
        .map_err(XtaskError::Io)?;
    if !output.status.success() {
        return Err(XtaskError::CommandFailed {
            command: format!("cargo tree {}", args.join(" ")),
            status: format!(
                "{}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The crate name on each line of `cargo tree --prefix none` output, first line first, without
/// repeats.
fn crate_names(tree: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
    {
        if !names.iter().any(|seen| seen == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The crates of an inverted tree (`cargo tree -i linux-abi`) that may not depend on it. The
/// first line is the crate itself.
fn refused_dependents(names: &[String]) -> Vec<String> {
    names
        .iter()
        .skip(1)
        .filter(|name| !ALLOWED_DEPENDENTS.contains(&name.as_str()))
        .cloned()
        .collect()
}

/// [`SLICE_BYTES`]-byte slices of `busybox` at fixed fractions of its length, each with at least
/// [`MIN_DISTINCT_BYTES`] distinct values, with their offsets.
fn busybox_slices(busybox: &[u8]) -> Vec<(usize, &[u8])> {
    (1..SLICE_POINTS)
        .map(|k| busybox.len() * k / SLICE_POINTS)
        .filter_map(|offset| {
            let slice = busybox.get(offset..offset + SLICE_BYTES)?;
            let mut seen = [false; 256];
            for byte in slice {
                seen[usize::from(*byte)] = true;
            }
            let distinct = seen.iter().filter(|seen| **seen).count();
            (distinct >= MIN_DISTINCT_BYTES).then_some((offset, slice))
        })
        .collect()
}

/// The root filesystem image `kernel/build.rs` embeds with the Linux personality, packed the
/// same way from `rootfs.toml`.
fn packed_rootfs(fixture: &Path) -> Result<Vec<u8>, XtaskError> {
    let manifest_path = fixture.join("rootfs.toml");
    let text = fs::read_to_string(&manifest_path).map_err(|error| {
        XtaskError::Validation(format!("reading {}: {error}", manifest_path.display()))
    })?;
    let manifest = Manifest::parse_toml(&text).map_err(|error| {
        XtaskError::Validation(format!("parsing {}: {error:?}", manifest_path.display()))
    })?;
    pack(&manifest, |source| {
        let name: PathBuf = source
            .file_name()
            .map(PathBuf::from)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "source"))?;
        fs::read(fixture.join(name))
    })
    .map_err(|error| XtaskError::Validation(format!("packing rootfs.toml: {error:?}")))
}

/// The description of every marker found in `image`, with where it was found.
fn found_markers(image: &[u8], markers: &[(String, &[u8])]) -> Vec<String> {
    markers
        .iter()
        .filter_map(|(what, needle)| {
            image
                .windows(needle.len())
                .position(|window| window == *needle)
                .map(|at| format!("{what} (image offset {at:#x})"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_names_takes_the_first_word_once() {
        let tree = "clean-slate-linux-abi v0.0.1 (/w/linux-abi)\n\
                    clean-slate-kernel v0.0.1 (/w/kernel)\n\
                    clean-slate-kernel v0.0.1 (/w/kernel) (*)\n\n";
        assert_eq!(
            crate_names(tree),
            vec!["clean-slate-linux-abi", "clean-slate-kernel"]
        );
    }

    #[test]
    fn only_the_kernel_and_xtask_may_depend_on_linux_abi() {
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        assert!(refused_dependents(&names(&[LINUX_ABI, "clean-slate-kernel", "xtask"])).is_empty());
        assert_eq!(
            refused_dependents(&names(&[
                LINUX_ABI,
                "clean-slate-kernel",
                "clean-slate-nsh"
            ])),
            vec!["clean-slate-nsh"]
        );
    }

    #[test]
    fn low_entropy_slices_are_skipped() {
        let mut bytes = vec![0u8; SLICE_BYTES * SLICE_POINTS * 2];
        let len = bytes.len();
        let at = len * 3 / SLICE_POINTS;
        for (index, byte) in bytes[at..at + SLICE_BYTES].iter_mut().enumerate() {
            *byte = index as u8;
        }
        let slices = busybox_slices(&bytes);
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].0, at);
    }

    #[test]
    fn markers_are_reported_with_their_offset() {
        let image = b"....CSROOTFS....";
        let markers = [
            ("magic".to_owned(), MAGIC.as_slice()),
            ("absent".to_owned(), b"busybox".as_slice()),
        ];
        assert_eq!(
            found_markers(image, &markers),
            vec!["magic (image offset 0x4)"]
        );
    }
}
