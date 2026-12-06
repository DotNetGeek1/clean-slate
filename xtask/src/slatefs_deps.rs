//! `cargo xtask check-slatefs-deps` (#660): the SlateFS extent crypto crate stays a leaf.
//!
//! The SlateFS engine must stay independent of the native ABI and of all platform-specific
//! infrastructure (`docs/SLATEFS-CORE.md` section 7). The engine's own source
//! (`store/src/slatefs/`) may name exactly two in-tree crates, `clean_slate_block` and
//! `clean_slate_store_crypto`; `store/tests/slatefs_tree.rs` checks that at source level. The
//! store crate as a whole also links the native ABI, capability and service crates for its v4
//! store and service binary, so the store's graph cannot show the engine's independence; this
//! check covers the part a dependency graph can show, the crypto crate:
//!
//! 1. Leaf: `cargo tree` of `clean-slate-store-crypto` with every feature, for every target,
//!    over normal, build and dev edges, holds no in-tree crate (a package with a local path
//!    source) but itself. Dev edges are included although they do not ship: the crate's tests
//!    have no reason to reach in-tree code, and a dev edge to the native ABI would be the first
//!    step of a real one.
//! 2. `no_std`: `store-crypto/src/lib.rs` has an unconditional `#![no_std]` and names no `std`.
//!    PR CI also builds the crate for `x86_64-unknown-none` (the bare-metal debug build step).
//! 3. Not vacuous: the crypto tree holds `chacha20poly1305`, and the store's tree holds the
//!    crypto crate.

use std::fs;
use std::process::Command;

use crate::{workspace_root, XtaskError};

/// The crate that must stay a leaf of the in-tree graph.
const CRYPTO: &str = "clean-slate-store-crypto";
/// Its dependent, the store.
const STORE: &str = "clean-slate-store";
/// A third-party crate the crypto tree must hold, so an empty tree does not pass.
const AEAD: &str = "chacha20poly1305";

pub(crate) fn run() -> Result<(), XtaskError> {
    let mut failures = Vec::new();

    let tree = cargo_tree(&[
        "-p",
        CRYPTO,
        "--all-features",
        "--target",
        "all",
        "-e",
        "normal,build,dev",
    ])?;
    failures.extend(leaf_violations(&tree));
    if !packages(&tree).iter().any(|package| package.name == AEAD) {
        failures.push(format!(
            "{CRYPTO}'s dependency tree has no {AEAD}; the check read the wrong tree"
        ));
    }

    let store = cargo_tree(&["-p", STORE, "-e", "normal", "--depth", "1"])?;
    if !packages(&store)
        .iter()
        .any(|package| package.name == CRYPTO)
    {
        failures.push(format!(
            "{STORE} does not depend on {CRYPTO}; the leaf check guards nothing"
        ));
    }

    let lib = workspace_root()
        .join("store-crypto")
        .join("src")
        .join("lib.rs");
    let source = fs::read_to_string(&lib)
        .map_err(|error| XtaskError::Validation(format!("reading {}: {error}", lib.display())))?;
    failures.extend(no_std_violations(&source));

    if failures.is_empty() {
        println!("[XTASK] slatefs-deps: PASS ({CRYPTO} is a no_std leaf of the in-tree graph)");
        return Ok(());
    }
    for failure in &failures {
        eprintln!("[XTASK] slatefs-deps: FAIL {failure}");
    }
    Err(XtaskError::Validation(format!(
        "check-slatefs-deps: {} rule(s) failed (#660)",
        failures.len()
    )))
}

/// One line of `cargo tree --prefix none`.
#[derive(Debug, PartialEq, Eq)]
struct Package<'a> {
    name: &'a str,
    /// A local path source (an in-tree crate), from the line's parenthesised source.
    local: bool,
}

/// The packages of `cargo tree --prefix none` output, first line first.
fn packages(tree: &str) -> Vec<Package<'_>> {
    tree.lines()
        .filter_map(|line| {
            let name = line.split_whitespace().next()?;
            let local = line
                .split('(')
                .skip(1)
                .filter_map(|rest| rest.split(')').next())
                .any(is_local_path);
            Some(Package { name, local })
        })
        .collect()
}

/// True for a parenthesised `cargo tree` source that is a local directory: an absolute Unix
/// path or a Windows drive path. Registry crates have none; `(*)`, `(proc-macro)` and git or
/// registry URLs are not paths.
fn is_local_path(source: &str) -> bool {
    let bytes = source.as_bytes();
    source.starts_with('/')
        || source.starts_with("\\\\")
        || (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// A failure for every in-tree crate in the crypto crate's tree other than the crate itself.
fn leaf_violations(tree: &str) -> Vec<String> {
    let mut seen: Vec<&str> = Vec::new();
    let mut failures = Vec::new();
    for package in packages(tree).iter().skip(1) {
        if !package.local || package.name == CRYPTO || seen.contains(&package.name) {
            continue;
        }
        seen.push(package.name);
        failures.push(format!(
            "{CRYPTO} depends (directly or transitively) on the in-tree crate {}{}; it must be \
             a leaf with no in-tree dependencies, and never reach the native ABI, the kernel, \
             drivers or platform crates",
            package.name,
            role(package.name)
        ));
    }
    failures
}

/// What a forbidden in-tree crate is, for the failure message.
fn role(name: &str) -> &'static str {
    match name {
        "clean-slate-native-abi" => " (the native ABI)",
        "clean-slate-kernel" => " (the kernel)",
        "clean-slate-block" => " (the block device contract)",
        "clean-slate-capability"
        | "clean-slate-runtime"
        | "clean-slate-service-fixtures"
        | "clean-slate-service-lifecycle" => " (platform infrastructure)",
        _ => "",
    }
}

/// Failures unless `source` (the crate root) is unconditionally `no_std` and names no `std`.
fn no_std_violations(source: &str) -> Vec<String> {
    let code: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .collect();
    let mut failures = Vec::new();
    if !code.contains(&"#![no_std]") {
        failures.push(format!(
            "store-crypto/src/lib.rs has no unconditional #![no_std]; {CRYPTO} must stay no_std"
        ));
    }
    if code.iter().any(|line| {
        (line.starts_with("#![cfg_attr") && line.contains("no_std"))
            || line.contains("extern crate std")
            || names_std_path(line)
    }) {
        failures.push(format!(
            "store-crypto/src/lib.rs makes no_std conditional or names std; {CRYPTO} must stay \
             no_std"
        ));
    }
    failures
}

/// True when `line` has a `std::` path that is not the tail of a longer identifier.
fn names_std_path(line: &str) -> bool {
    line.match_indices("std::").any(|(at, _)| {
        !line[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &str = "clean-slate-store-crypto v0.0.1 (C:\\w\\store-crypto)\n\
                        chacha20poly1305 v0.10.1\n\
                        cipher v0.4.4 (*)\n\
                        serde_derive v1.0.0 (proc-macro)\n\
                        hkdf v0.12.4\n";

    #[test]
    fn a_tree_of_registry_crates_is_a_leaf() {
        assert!(leaf_violations(LEAF).is_empty());
        assert!(packages(LEAF).iter().any(|package| package.name == AEAD));
    }

    #[test]
    fn a_direct_in_tree_dependency_fails_and_names_the_native_abi() {
        let tree = format!("{LEAF}clean-slate-native-abi v0.0.1 (C:\\w\\native-abi)\n");
        let failures = leaf_violations(&tree);
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("clean-slate-native-abi (the native ABI)"));
    }

    #[test]
    fn a_transitive_in_tree_dependency_fails_once_per_crate() {
        // A registry-looking crate in between does not hide the in-tree one below it.
        let tree = format!(
            "{LEAF}some-helper v1.0.0\nclean-slate-kernel v0.0.1 (/w/kernel)\n\
             clean-slate-kernel v0.0.1 (/w/kernel) (*)\nclean-slate-block v0.0.1 (/w/block)\n"
        );
        let failures = leaf_violations(&tree);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].contains("(the kernel)"));
        assert!(failures[1].contains("(the block device contract)"));
    }

    #[test]
    fn an_in_tree_crate_is_found_by_its_path_not_its_name() {
        let tree = format!("{LEAF}renamed-thing v0.1.0 (/w/renamed)\n");
        assert_eq!(leaf_violations(&tree).len(), 1);
        let registry = format!("{LEAF}clean-slate-lookalike v0.1.0\n");
        assert!(leaf_violations(&registry).is_empty());
    }

    #[test]
    fn local_paths_are_recognised() {
        assert!(is_local_path("C:\\source\\x"));
        assert!(is_local_path("/home/x"));
        assert!(is_local_path("\\\\server\\share"));
        assert!(!is_local_path("*"));
        assert!(!is_local_path("proc-macro"));
        assert!(!is_local_path("https://github.com/x/y#abc"));
    }

    #[test]
    fn no_std_must_be_unconditional() {
        assert!(no_std_violations("//! doc\n#![no_std]\nuse core::fmt;\n").is_empty());
        assert_eq!(no_std_violations("//! doc\nuse core::fmt;\n").len(), 1);
        assert_eq!(no_std_violations("// #![no_std]\n").len(), 1);
        assert_eq!(
            no_std_violations("#![no_std]\n#![cfg_attr(not(test), no_std)]\n").len(),
            1
        );
        assert_eq!(
            no_std_violations("#![no_std]\nextern crate std;\n").len(),
            1
        );
        assert_eq!(
            no_std_violations("#![no_std]\nuse std::vec::Vec;\n").len(),
            1
        );
        assert!(no_std_violations("#![no_std]\nuse not_std::x;\n").is_empty());
    }
}
