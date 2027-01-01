//! `cargo xtask check-slatefs-test-code --image [PATH]` (#550): a shipped kernel holds none of the
//! code that only the SlateFS lane's and the memory gate's kernels may have, and the shipped storage
//! program is not the gate's labelled one.
//!
//! Each such part keeps a text of its own in the image that has it (`SLATE_KERNEL_MARKERS`,
//! `MEMORY_GATE_MARKER`). The lane and the gate run the same search on their own kernels and require
//! the texts there, and a test here holds the sources to the shared constants, so the search cannot go
//! blind unnoticed. By default the kernel is the debug one `cargo xtask build` writes.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use clean_slate_service_fixtures::memory_gate::MEMORY_GATE_MARKER;
use clean_slate_service_fixtures::slatefs_lane::SLATE_KERNEL_MARKERS;

use crate::slatefs_memory_gate::storage_program;
use crate::{kernel_artifact, XtaskError};

const USAGE: &str = "usage: cargo xtask check-slatefs-test-code --image [PATH]";

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    let kernel = match args {
        [flag] if flag == "--image" => kernel_artifact(false),
        [flag, path] if flag == "--image" => PathBuf::from(path),
        _ => return Err(XtaskError::InvalidOption(USAGE.to_owned())),
    };
    let program = storage_program(false);
    let mut found = markers_in(&kernel)?;
    found.extend(markers_in(&program)?);
    if !found.is_empty() {
        return Err(XtaskError::Validation(format!(
            "test code in a shipped image: {}",
            found.join("; ")
        )));
    }
    println!(
        "[XTASK] check-slatefs-test-code PASS: none of {} markers in {} and {}",
        SLATE_KERNEL_MARKERS.len() + 1,
        kernel.display(),
        program.display()
    );
    Ok(())
}

/// Every marker the file at `path` holds.
fn markers_in(path: &Path) -> Result<Vec<String>, XtaskError> {
    let image = fs::read(path)
        .map_err(|error| XtaskError::Validation(format!("{}: {error}", path.display())))?;
    let found = found_in(&image).into_iter();
    Ok(found
        .map(|marker| format!("{} holds {marker:?}", path.display()))
        .collect())
}

fn found_in(image: &[u8]) -> Vec<String> {
    SLATE_KERNEL_MARKERS
        .iter()
        .map(|marker| marker.as_bytes())
        .chain([&MEMORY_GATE_MARKER[..]])
        .filter(|marker| holds(image, marker))
        .map(|marker| String::from_utf8_lossy(marker).into_owned())
        .collect()
}

pub(crate) fn holds(image: &[u8], marker: &[u8]) -> bool {
    image.windows(marker.len()).any(|window| window == marker)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::ci_coverage::kernel_features;
    use crate::workspace_root;

    #[test]
    fn each_marker_is_found_wherever_it_is() {
        assert!(found_in(b"a kernel with none of them").is_empty());
        let markers = SLATE_KERNEL_MARKERS.map(str::as_bytes);
        for marker in markers.into_iter().chain([&MEMORY_GATE_MARKER[..]]) {
            for (before, after) in [("", "after"), ("before", ""), ("before", "after")] {
                let image = [before.as_bytes(), marker, after.as_bytes()].concat();
                assert_eq!(found_in(&image), [String::from_utf8_lossy(marker)]);
            }
            let cut = &marker[..marker.len() - 1];
            assert!(found_in(cut).is_empty());
        }
    }

    /// Each part keeps its marker through the shared constant and `black_box`. Were one to stop, the
    /// search of a shipped kernel would find nothing whatever that kernel held.
    #[test]
    fn the_test_code_keeps_its_markers() {
        let source = |path: &str| {
            // A Windows checkout has CRLF endings, and the search for a function's end needs LF.
            fs::read_to_string(workspace_root().join(path))
                .unwrap()
                .replace("\r\n", "\n")
        };
        for (path, function, marker) in [
            (
                "kernel/src/selftest/slatefs_feeder.rs",
                "pub(crate) fn service_next(",
                "black_box(SLATE_FEEDER_MARKER)",
            ),
            (
                "kernel/src/selftest/slatefs_service.rs",
                "pub(crate) fn before_block_request(",
                "black_box(SLATE_BLOCK_HOOK_MARKER)",
            ),
            (
                "kernel/src/service/spawn.rs",
                "pub(crate) fn launch_slatefs_probe(",
                "black_box(SLATE_LAUNCHER_MARKER)",
            ),
            (
                "service-fixtures/src/memory_gate.rs",
                "pub fn encode(",
                "black_box(MEMORY_GATE_MARKER)",
            ),
            (
                "store/src/slatefs_memory_gate.rs",
                "pub fn pass<",
                "figures.encode()",
            ),
        ] {
            let text = source(path);
            let body = text.split(function).nth(1).unwrap_or_else(|| {
                panic!("{path} has no {function:?}");
            });
            // To the function's end, in or outside an `impl`.
            let end = ["\n}", "\n    }", "\n            }"]
                .iter()
                .filter_map(|close| body.find(&format!("{close}\n")))
                .min();
            let body = end.map_or(body, |end| &body[..end]);
            assert!(body.contains(marker), "{path}, {function:?}: {marker}");
        }
    }

    const TEST_FEATURES: [&str; 3] = [
        "slatefs-service-self-test",
        "slatefs-memory-self-test",
        "slatefs-memory-labelled-self-test",
    ];

    /// No other kernel feature brings one of these in, and the default kernel has none.
    #[test]
    fn no_other_feature_implies_the_test_kernels() {
        let manifest = fs::read_to_string(workspace_root().join("kernel/Cargo.toml")).unwrap();
        let mut seen = BTreeSet::new();
        for (name, implied) in kernel_features(&manifest) {
            let test = TEST_FEATURES.iter().find(|feature| **feature == name);
            seen.extend(test);
            for feature in implied {
                assert!(
                    test.is_some() || !TEST_FEATURES.contains(&feature.as_str()),
                    "{name} implies {feature}"
                );
            }
        }
        assert_eq!(seen, BTreeSet::from(TEST_FEATURES));
    }
}
