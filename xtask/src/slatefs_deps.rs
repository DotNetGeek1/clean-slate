//! `cargo xtask check-slatefs-deps` (#660): the SlateFS extent crypto crate stays a reviewed,
//! crates.io-only leaf.
//!
//! The SlateFS engine must stay independent of the native ABI and of all platform-specific
//! infrastructure (`docs/SLATEFS-CORE.md` section 7). The engine's own source
//! (`store/src/slatefs/`) may name exactly two in-tree crates, `clean_slate_block` and
//! `clean_slate_store_crypto`; `store/tests/slatefs_tree.rs` checks that at source level. The
//! store crate as a whole also links the native ABI, capability and service crates for its v4
//! store and service binary, so the store's graph cannot show the engine's independence; this
//! check covers the part a dependency graph can show, the crypto crate. It reads the resolved
//! graph from `cargo metadata --format-version 1 --all-features` (every target, every feature,
//! normal, build and dev edges) and takes the crypto crate's whole dependency closure:
//!
//! 1. Sources: every package of the closure but the crate itself comes from crates.io
//!    ([`CRATES_IO`]); a path, git, `file://` or other-registry source, or none, fails. So no
//!    in-tree crate can enter by any route, a renamed or `[patch]`ed one included.
//! 2. Names: every package of the closure is on [`CLOSURE`], and the crate's direct
//!    dependencies (of any kind) are exactly [`DIRECT`]. A new dependency is a reviewed
//!    architecture change to these lists. Dev edges count although they do not ship: the
//!    crate's tests have no reason to reach anything else.
//! 3. Not vacuous: the store depends on the crypto crate.
//! 4. `no_std`, as a fast early signal only: `src/lib.rs` has an unconditional `#![no_std]` and
//!    no file under `src/` names `std`. The real guard is PR CI's bare-metal debug build of the
//!    crate for `x86_64-unknown-none` with `-Z build-std=core,compiler_builtins` (no `std`, no
//!    `alloc`), which cannot link a `std` dependency.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::qmp::json::{self, JsonValue};
use crate::{workspace_root, XtaskError};

/// The crate that must stay a leaf.
const CRYPTO: &str = "clean-slate-store-crypto";
/// Its dependent, the store.
const STORE: &str = "clean-slate-store";
/// The only source a package of the closure may have.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// The crypto crate's direct dependencies, exactly.
const DIRECT: &[&str] = &["chacha20poly1305", "hkdf", "poly1305", "sha2"];
/// Every package the closure may hold (besides the crate itself). `const-oid` arrives through
/// `digest`'s `oid` feature, which another workspace crate turns on (features are unified
/// across the workspace); `cpufeatures` is a target-specific dependency of `chacha20`,
/// `poly1305` and `sha2` on x86 and aarch64, and `libc` one of `cpufeatures` on aarch64 and
/// loongarch64 Linux, Android and Apple targets only.
const CLOSURE: &[&str] = &[
    "aead",
    "block-buffer",
    "cfg-if",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "const-oid",
    "cpufeatures",
    "crypto-common",
    "digest",
    "generic-array",
    "hkdf",
    "hmac",
    "inout",
    "libc",
    "opaque-debug",
    "poly1305",
    "sha2",
    "subtle",
    "typenum",
    "universal-hash",
    "version_check",
    "zeroize",
];

pub(crate) fn run() -> Result<(), XtaskError> {
    let text = cargo_metadata()?;
    let metadata = json::parse(&text)
        .map_err(|error| XtaskError::Validation(format!("parsing cargo metadata: {error}")))?;
    let mut failures = graph_violations(&metadata).map_err(XtaskError::Validation)?;

    let src = workspace_root().join("store-crypto").join("src");
    let mut sources = Vec::new();
    read_sources(&src, &mut sources)?;
    failures.extend(no_std_violations(&sources));

    if failures.is_empty() {
        println!(
            "[XTASK] slatefs-deps: PASS ({CRYPTO}: every dependency from crates.io and on the {}-name allow-list; \
             direct dependencies {})",
            CLOSURE.len(),
            DIRECT.join(", ")
        );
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

/// One package of `cargo metadata`.
struct Package<'a> {
    id: &'a str,
    name: &'a str,
    /// `None` for a path package.
    source: Option<&'a str>,
}

/// The packages and resolved edges of `cargo metadata` output.
struct Graph<'a> {
    packages: Vec<Package<'a>>,
    edges: Vec<(&'a str, Vec<&'a str>)>,
}

impl<'a> Graph<'a> {
    fn read(metadata: &'a JsonValue) -> Result<Self, String> {
        let malformed = |what: &str| format!("cargo metadata: {what}");
        let mut packages = Vec::new();
        for package in metadata
            .get("packages")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| malformed("no packages"))?
        {
            packages.push(Package {
                id: field(package, "id").ok_or_else(|| malformed("a package has no id"))?,
                name: field(package, "name").ok_or_else(|| malformed("a package has no name"))?,
                source: field(package, "source"),
            });
        }
        let mut edges = Vec::new();
        for node in metadata
            .get("resolve")
            .and_then(|resolve| resolve.get("nodes"))
            .and_then(JsonValue::as_array)
            .ok_or_else(|| malformed("no resolve graph"))?
        {
            let id = field(node, "id").ok_or_else(|| malformed("a node has no id"))?;
            let mut deps = Vec::new();
            for dep in node
                .get("deps")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| malformed("a node has no deps"))?
            {
                deps.push(field(dep, "pkg").ok_or_else(|| malformed("a dep has no pkg"))?);
            }
            edges.push((id, deps));
        }
        Ok(Self { packages, edges })
    }

    fn by_name(&self, name: &str) -> Vec<&Package<'a>> {
        self.packages.iter().filter(|p| p.name == name).collect()
    }

    fn package(&self, id: &str) -> Option<&Package<'a>> {
        self.packages.iter().find(|p| p.id == id)
    }

    fn deps(&self, id: &str) -> &[&'a str] {
        self.edges
            .iter()
            .find(|(node, _)| *node == id)
            .map_or(&[], |(_, deps)| deps.as_slice())
    }
}

fn field<'a>(value: &'a JsonValue, key: &str) -> Option<&'a str> {
    value.get(key).and_then(JsonValue::as_str)
}

/// The failures of rules 1 to 3 for `metadata` (`cargo metadata --format-version 1`), or why
/// it could not be read.
fn graph_violations(metadata: &JsonValue) -> Result<Vec<String>, String> {
    let graph = Graph::read(metadata)?;
    let crypto = match graph.by_name(CRYPTO).as_slice() {
        [one] if one.source.is_none() => one.id,
        found => {
            return Err(format!(
                "cargo metadata: expected one path package {CRYPTO}, found {}",
                found.len()
            ))
        }
    };
    let mut failures = Vec::new();

    let mut direct: Vec<&str> = Vec::new();
    for id in graph.deps(crypto) {
        let name = graph.package(id).map_or(*id, |p| p.name);
        if !direct.contains(&name) {
            direct.push(name);
        }
    }
    direct.sort_unstable();
    if direct != DIRECT {
        failures.push(format!(
            "{CRYPTO}'s direct dependencies are [{}], not exactly [{}]; a new dependency of the \
             crypto crate is a reviewed architecture change to DIRECT and CLOSURE in \
             xtask/src/slatefs_deps.rs (#660)",
            direct.join(", "),
            DIRECT.join(", ")
        ));
    }

    let mut seen = vec![crypto];
    let mut stack = vec![crypto];
    while let Some(id) = stack.pop() {
        for dep in graph.deps(id) {
            if !seen.contains(dep) {
                seen.push(dep);
                stack.push(dep);
            }
        }
    }
    for id in seen.iter().skip(1) {
        let Some(package) = graph.package(id) else {
            failures.push(format!(
                "{CRYPTO}'s closure names {id}, which has no package entry"
            ));
            continue;
        };
        if package.source != Some(CRATES_IO) {
            failures.push(format!(
                "{CRYPTO} depends (directly or transitively) on {} from {}; every dependency \
                 must come from crates.io. In-tree crates (the native ABI, kernel, drivers, \
                 platform crates) are refused by any route: path, git, file or another registry",
                package.name,
                package.source.unwrap_or("a local path")
            ));
        }
        if !CLOSURE.contains(&package.name) {
            failures.push(format!(
                "{CRYPTO} depends (directly or transitively) on {}, which is not on CLOSURE; a \
                 new dependency of the crypto crate is a reviewed architecture change to that \
                 list in xtask/src/slatefs_deps.rs (#660)",
                package.name
            ));
        }
    }

    let store_depends = graph
        .by_name(STORE)
        .iter()
        .any(|store| graph.deps(store.id).contains(&crypto));
    if !store_depends {
        failures.push(format!(
            "{STORE} does not depend on {CRYPTO}; the leaf check guards nothing"
        ));
    }
    Ok(failures)
}

/// Every `.rs` file under `dir`, with its path.
fn read_sources(dir: &Path, out: &mut Vec<(String, String)>) -> Result<(), XtaskError> {
    let entries = fs::read_dir(dir)
        .map_err(|error| XtaskError::Validation(format!("reading {}: {error}", dir.display())))?;
    for entry in entries {
        let path = entry.map_err(XtaskError::Io)?.path();
        if path.is_dir() {
            read_sources(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).map_err(|error| {
                XtaskError::Validation(format!("reading {}: {error}", path.display()))
            })?;
            let name = path
                .strip_prefix(workspace_root())
                .unwrap_or(&path)
                .display()
                .to_string();
            out.push((name, text));
        }
    }
    Ok(())
}

/// Failures unless the crate root is unconditionally `no_std` and no source names `std`.
/// `sources` are (path from the workspace root, text).
fn no_std_violations(sources: &[(String, String)]) -> Vec<String> {
    let code = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .map(str::to_owned)
            .collect()
    };
    let mut failures = Vec::new();
    let root = sources
        .iter()
        .find(|(path, _)| path.replace('\\', "/") == "store-crypto/src/lib.rs");
    match root {
        Some((_, text)) if code(text).iter().any(|line| line == "#![no_std]") => {}
        _ => failures.push(format!(
            "store-crypto/src/lib.rs has no unconditional #![no_std]; {CRYPTO} must stay no_std"
        )),
    }
    for (path, text) in sources {
        if code(text).iter().any(|line| {
            (line.starts_with("#![cfg_attr") && line.contains("no_std"))
                || line.contains("extern crate std")
                || names_std_path(line)
        }) {
            failures.push(format!(
                "{path} makes no_std conditional or names std; {CRYPTO} must stay no_std"
            ));
        }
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

/// `cargo metadata --format-version 1 --all-features`, from the workspace root.
fn cargo_metadata() -> Result<String, XtaskError> {
    let args = ["metadata", "--format-version", "1", "--all-features"];
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args(args)
        .output()
        .map_err(XtaskError::Io)?;
    if !output.status.success() {
        return Err(XtaskError::CommandFailed {
            command: format!("cargo {}", args.join(" ")),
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

    const CRYPTO_ID: &str = "path+file:///w/store-crypto#clean-slate-store-crypto@0.0.1";
    const STORE_ID: &str = "path+file:///w/store#clean-slate-store@0.0.1";

    fn registry(name: &str) -> (String, String, Option<String>) {
        (
            format!("{CRATES_IO}#{name}@1.0.0"),
            name.to_owned(),
            Some(CRATES_IO.to_owned()),
        )
    }

    /// A metadata document: the store, the crypto crate depending on `direct`, and `extra`
    /// packages that `extra_edges` connect.
    fn metadata(
        direct: &[&str],
        extra: &[(String, String, Option<String>)],
        extra_edges: &[(&str, &str)],
    ) -> JsonValue {
        let mut packages = vec![
            (CRYPTO_ID.to_owned(), CRYPTO.to_owned(), None),
            (STORE_ID.to_owned(), STORE.to_owned(), None),
        ];
        packages.extend(CLOSURE.iter().map(|name| registry(name)));
        packages.extend(extra.iter().cloned());
        let id_of = |name: &str| {
            packages
                .iter()
                .find(|(_, n, _)| n == name)
                .map(|(id, _, _)| id.clone())
                .unwrap()
        };
        let mut edges: Vec<(String, Vec<String>)> = vec![
            (
                CRYPTO_ID.to_owned(),
                direct.iter().map(|name| id_of(name)).collect(),
            ),
            (STORE_ID.to_owned(), vec![CRYPTO_ID.to_owned()]),
            (
                id_of("chacha20poly1305"),
                vec![id_of("aead"), id_of("chacha20")],
            ),
            (id_of("chacha20"), vec![id_of("cpufeatures")]),
        ];
        for (from, to) in extra_edges {
            let from = id_of(from);
            let to = id_of(to);
            match edges.iter_mut().find(|(id, _)| *id == from) {
                Some((_, deps)) => deps.push(to),
                None => edges.push((from, vec![to])),
            }
        }
        let package_json = packages
            .iter()
            .map(|(id, name, source)| {
                JsonValue::object([
                    ("id", JsonValue::str(id.as_str())),
                    ("name", JsonValue::str(name.as_str())),
                    (
                        "source",
                        source.as_deref().map_or(JsonValue::Null, JsonValue::str),
                    ),
                ])
            })
            .collect();
        let node_json = edges
            .iter()
            .map(|(id, deps)| {
                JsonValue::object([
                    ("id", JsonValue::str(id.as_str())),
                    (
                        "deps",
                        JsonValue::Array(
                            deps.iter()
                                .map(|dep| {
                                    JsonValue::object([("pkg", JsonValue::str(dep.as_str()))])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        // Through the text form, as `run` reads it.
        json::parse(
            &JsonValue::object([
                ("packages", JsonValue::Array(package_json)),
                (
                    "resolve",
                    JsonValue::object([("nodes", JsonValue::Array(node_json))]),
                ),
            ])
            .to_json(),
        )
        .unwrap()
    }

    fn check(
        direct: &[&str],
        extra: &[(String, String, Option<String>)],
        edges: &[(&str, &str)],
    ) -> Vec<String> {
        graph_violations(&metadata(direct, extra, edges)).unwrap()
    }

    #[test]
    fn the_reviewed_graph_passes() {
        assert_eq!(check(DIRECT, &[], &[]), Vec::<String>::new());
    }

    fn in_tree(source: Option<&str>) -> (String, String, Option<String>) {
        (
            format!(
                "{}#clean-slate-native-abi@0.0.1",
                source.unwrap_or("path+file:///w/native-abi")
            ),
            "clean-slate-native-abi".to_owned(),
            source.map(str::to_owned),
        )
    }

    #[test]
    fn an_in_tree_crate_fails_by_every_source() {
        for source in [
            None,
            Some("path+file:///w/native-abi"),
            Some("git+file:///w/native-abi-copy#0123abcd"),
            Some("git+https://github.com/DotNetGeek1/clean-slate#0123abcd"),
            Some("registry+https://my-registry.example/index"),
            Some("sparse+https://my-registry.example/index/"),
        ] {
            let failures = check(
                DIRECT,
                &[in_tree(source)],
                &[("chacha20", "clean-slate-native-abi")],
            );
            assert!(
                failures
                    .iter()
                    .any(|f| f.contains("must come from crates.io")),
                "{source:?}: {failures:?}"
            );
        }
    }

    #[test]
    fn a_crates_io_lookalike_of_an_in_tree_name_still_fails_the_allow_list() {
        let failures = check(
            DIRECT,
            &[in_tree(Some(CRATES_IO))],
            &[("chacha20", "clean-slate-native-abi")],
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("not on CLOSURE"));
    }

    #[test]
    fn an_extra_transitive_crate_fails() {
        let failures = check(DIRECT, &[registry("x86_64")], &[("cpufeatures", "x86_64")]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("x86_64, which is not on CLOSURE"));
        assert!(failures[0].contains("reviewed architecture change"));
    }

    #[test]
    fn an_extra_direct_crate_fails_even_when_it_is_on_the_closure() {
        let mut direct = DIRECT.to_vec();
        direct.push("subtle");
        let failures = check(&direct, &[], &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("not exactly [chacha20poly1305, hkdf, poly1305, sha2]"));
        let failures = check(&DIRECT[1..], &[], &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
    }

    #[test]
    fn a_store_without_the_crypto_crate_fails() {
        let mut doc = metadata(DIRECT, &[], &[]);
        if let JsonValue::Object(top) = &mut doc {
            let resolve = &mut top.iter_mut().find(|(k, _)| k == "resolve").unwrap().1;
            if let JsonValue::Object(resolve) = resolve {
                if let JsonValue::Array(nodes) = &mut resolve[0].1 {
                    nodes.retain(|node| field(node, "id") != Some(STORE_ID));
                }
            }
        }
        let failures = graph_violations(&doc).unwrap();
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("guards nothing"));
    }

    fn sources(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect()
    }

    #[test]
    fn no_std_must_be_unconditional_in_every_file() {
        let ok = "//! doc\n#![no_std]\nuse core::fmt;\n";
        assert!(no_std_violations(&sources(&[("store-crypto/src/lib.rs", ok)])).is_empty());
        assert_eq!(
            no_std_violations(&sources(&[("store-crypto/src/lib.rs", "use core::fmt;\n")])).len(),
            1
        );
        assert_eq!(
            no_std_violations(&sources(&[("store-crypto/src/lib.rs", "// #![no_std]\n")])).len(),
            1
        );
        assert_eq!(
            no_std_violations(&sources(&[(
                "store-crypto/src/lib.rs",
                "#![no_std]\n#![cfg_attr(not(test), no_std)]\n"
            )]))
            .len(),
            1
        );
        for bad in ["extern crate std;\n", "use std::vec::Vec;\n"] {
            let failures = no_std_violations(&sources(&[
                ("store-crypto/src/lib.rs", ok),
                ("store-crypto/src/inner/mod.rs", bad),
            ]));
            assert_eq!(failures.len(), 1, "{bad}");
            assert!(failures[0].starts_with("store-crypto/src/inner/mod.rs"));
        }
        assert!(no_std_violations(&sources(&[(
            "store-crypto/src/lib.rs",
            "#![no_std]\nuse not_std::x;\n"
        )]))
        .is_empty());
    }
}
