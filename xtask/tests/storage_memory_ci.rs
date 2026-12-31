//! The storage memory runs start for every change they depend on (#550, #719).
//!
//! `scripts/storage-changed.sh` lets a change skip them only if every file of it is on a short list.
//! These tests hold that list against what the runs are built from: the crates of the storage
//! service, the storage probe and the kernel, and the sources of the kernel's object path and of
//! the gate itself. How the script compares two commits is its own test
//! (`scripts/storage-changed-test.sh`), and the verdict's too (`storage-memory-result-test.sh`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Crates the kernel links or builds with, that the list still leaves out, and why a change in one
/// cannot change what the memory runs measure.
const KERNEL_REASONS: &[(&str, &str)] = &[
    (
        "linux-abi",
        "optional: only `linux-personality` links it, and a kernel of the memory runs does not \
         compile with that feature",
    ),
    (
        "raster",
        "swaps the bytes of a pixel for the firmware's framebuffer; the rest of it is used by \
         display self-tests only",
    ),
    (
        "rootfs",
        "packs the BusyBox root filesystem in the kernel's build script, for Linux kernels only",
    ),
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask in workspace")
}

fn read(path: impl AsRef<Path>) -> String {
    let path = root().join(path);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .replace("\r\n", "\n")
}

// --- The script's lists ----------------------------------------------------------------------

struct Lists {
    not_storage: Vec<String>,
    storage_anyway: Vec<String>,
}

impl Lists {
    fn read() -> Self {
        let script = read("scripts/storage-changed.sh");
        let list = |name: &str| -> Vec<String> {
            let (_, rest) = script
                .split_once(&format!("\n{name}=(\n"))
                .unwrap_or_else(|| panic!("storage-changed.sh has no {name} list"));
            let (body, _) = rest.split_once("\n)\n").expect("the list ends");
            let entries = body.lines().map(str::trim);
            entries
                .filter(|line| !line.starts_with('#'))
                .map(|line| {
                    let entry = line.strip_prefix('"').and_then(|l| l.strip_suffix('"'));
                    let entry = entry.unwrap_or_else(|| panic!("{name}: not one pattern: {line}"));
                    assert!(
                        !entry.contains(['?', '[', '$', '"', '\\', '{']),
                        "{name}: this test knows only `*`: {entry}"
                    );
                    entry.to_owned()
                })
                .collect()
        };
        Self {
            not_storage: list("NOT_STORAGE"),
            storage_anyway: list("STORAGE_ANYWAY"),
        }
    }

    /// The script's `counts`.
    fn counts(&self, path: &str) -> bool {
        self.storage_anyway.iter().any(|p| matches(p, path))
            || !self.not_storage.iter().any(|p| matches(p, path))
    }
}

/// A pattern of the lists: at most one `*`, for any text.
fn matches(pattern: &str, path: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == path,
        Some((before, after)) => {
            assert!(!after.contains('*'), "more than one `*`: {pattern}");
            path.len() >= before.len() + after.len()
                && path.starts_with(before)
                && path.ends_with(after)
        }
    }
}

/// Every file under `dir` (from the workspace root), with `/`.
fn files(dir: &str, out: &mut Vec<String>) {
    for entry in fs::read_dir(root().join(dir)).expect("read a source folder") {
        let entry = entry.expect("folder entry");
        let name = entry.file_name().into_string().expect("a UTF-8 name");
        let path = format!("{dir}/{name}");
        if entry.path().is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn every_entry_of_the_lists_still_names_something() {
    let lists = Lists::read();
    let mut found = Vec::new();
    for dir in ["docs", "kernel/src", "scripts", "xtask/src"] {
        files(dir, &mut found);
    }
    for pattern in &lists.not_storage {
        let exists = match pattern.strip_suffix("/*") {
            Some(dir) => root().join(dir).is_dir(),
            None => found.iter().any(|path| matches(pattern, path)),
        };
        assert!(exists, "NOT_STORAGE names nothing: {pattern}");
    }
    for path in &lists.storage_anyway {
        assert!(found.contains(path), "STORAGE_ANYWAY names no file: {path}");
        assert!(
            lists.not_storage.iter().any(|p| matches(p, path)),
            "STORAGE_ANYWAY: {path} counts without it"
        );
    }
}

// --- Crates --------------------------------------------------------------------------------------

/// The in-tree crates (their folders) that a build of `package` links or runs in a build script,
/// on any target.
fn closure(package: &str, features: &[&str]) -> BTreeSet<String> {
    let mut command = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()));
    command.current_dir(root()).args(["tree", "--locked"]);
    command.args(["--edges", "normal,build", "--target", "all"]);
    command.args(["--prefix", "none", "--package", package]);
    let output = command.args(features).output().expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree -p {package}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    let crates: BTreeSet<String> = text
        .lines()
        .filter(|line| line.starts_with("clean-slate-"))
        .filter_map(|line| {
            // `name vN (folder)`, then ` (*)` when it was listed before.
            let (_, folder) = line.trim_end_matches(" (*)").split_once(" (")?;
            let folder = PathBuf::from(folder.strip_suffix(')')?);
            Some(folder.file_name()?.to_str()?.to_owned())
        })
        .collect();
    for name in &crates {
        assert!(
            root().join(name).join("Cargo.toml").is_file(),
            "{name} is no crate folder of the workspace"
        );
    }
    crates
}

fn left_out(lists: &Lists, crates: &BTreeSet<String>) -> Vec<String> {
    let source = |name: &&String| !lists.counts(&format!("{name}/src/lib.rs"));
    crates.iter().filter(source).cloned().collect()
}

#[test]
fn every_crate_of_the_storage_service_and_the_probe_counts() {
    let lists = Lists::read();
    for (package, feature, known) in [
        ("clean-slate-store", "userspace", "store-crypto"),
        ("clean-slate-store", "memory-gate", "store-crypto"),
        ("clean-slate-storage-probe", "userspace", "runtime"),
    ] {
        let crates = closure(package, &["--features", feature]);
        assert!(
            crates.contains(known) && crates.contains("service-fixtures"),
            "{package}: not its whole closure: {crates:?}"
        );
        let missed = left_out(&lists, &crates);
        assert!(
            missed.is_empty(),
            "{package} with {feature} is built from {missed:?}: take them off NOT_STORAGE"
        );
    }
}

#[test]
fn a_crate_of_the_kernel_is_left_out_only_with_a_written_reason() {
    let crates = closure("clean-slate-kernel", &["--all-features"]);
    assert!(crates.contains("store") && crates.contains("block"));
    let reasons: Vec<&str> = KERNEL_REASONS.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        left_out(&Lists::read(), &crates),
        reasons,
        "the kernel's crates on NOT_STORAGE (left) and those with a reason here (right)"
    );
    assert!(KERNEL_REASONS.iter().all(|(_, why)| why.len() > 20));
}

// --- Sources -------------------------------------------------------------------------------------

/// `source` without its comment lines and without its last part, the unit tests.
fn code(source: &str) -> String {
    let product = source.split("\n#[cfg(test)]\nmod ").next().unwrap_or("");
    let lines = product.lines();
    lines
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The names that follow `prefix` in `code`: `prefix::a` gives `a`, `prefix::{a::b, c}` both `a`
/// and `c`.
fn names_after(code: &str, prefix: &str) -> BTreeSet<String> {
    let ident = |text: &str| -> String {
        let text = text.trim_start();
        text.chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    let mut names = BTreeSet::new();
    for (at, _) in code.match_indices(prefix) {
        let rest = &code[at + prefix.len()..];
        let Some(group) = rest.strip_prefix('{') else {
            names.insert(ident(rest));
            continue;
        };
        names.insert(ident(group));
        let mut depth = 0;
        for (index, c) in group.char_indices() {
            match c {
                '{' => depth += 1,
                '}' if depth == 0 => break,
                '}' => depth -= 1,
                ',' if depth == 0 => {
                    names.insert(ident(&group[index + 1..]));
                }
                _ => {}
            }
        }
    }
    names.remove("");
    names
}

#[test]
fn names_are_found_in_paths_and_groups() {
    let source = "use crate::{\n    alpha::{self, inner},\n    beta,\n};\ncrate::gamma::run();\n\
        // crate::comment\n#[cfg(test)]\nmod tests {\n    use crate::delta;\n}\n";
    let names = names_after(&code(source), "crate::");
    assert_eq!(
        names,
        BTreeSet::from(["alpha", "beta", "gamma"].map(str::to_owned))
    );
}

/// The gate's own sources, and every xtask module they use, count. A file of `STORAGE_ANYWAY` lends
/// a function or two to them, so what the rest of it uses is not followed.
#[test]
fn every_xtask_module_the_gate_uses_counts() {
    let lists = Lists::read();
    let mut sources = Vec::new();
    files("xtask/src", &mut sources);
    let is_gate = |path: &&String| path.starts_with("xtask/src/slatefs_");
    let mut pending: Vec<String> = sources.iter().filter(is_gate).cloned().collect();
    assert!(pending.contains(&"xtask/src/slatefs_gate_rules.rs".to_owned()));
    let mut seen: BTreeSet<String> = pending.iter().cloned().collect();
    let mut wrong = Vec::new();
    while let Some(path) = pending.pop() {
        if !lists.counts(&path) {
            wrong.push(path);
            continue;
        }
        if lists.storage_anyway.contains(&path) {
            continue;
        }
        let code = code(&read(&path));
        for name in names_after(&code, "clean_slate_") {
            let folder = name.replace('_', "-");
            if !lists.counts(&format!("{folder}/src/lib.rs")) {
                wrong.push(format!("{folder} (used by {path})"));
            }
        }
        for name in names_after(&code, "crate::") {
            let own = format!("xtask/src/{name}.rs");
            let inside = format!("xtask/src/{name}/");
            for source in &sources {
                if (*source == own || source.starts_with(&inside)) && seen.insert(source.clone()) {
                    pending.push(source.clone());
                }
            }
        }
    }
    assert!(seen.contains("xtask/src/storage_stack.rs"), "{seen:?}");
    assert!(
        wrong.is_empty(),
        "the memory gate uses {wrong:?}, which storage-changed.sh leaves out"
    );
}

/// The kernel files an object request or a block request runs through name no capability or service
/// file that is left out. (Self-tests have the next test: most of those named are compiled out.)
#[test]
fn every_kernel_module_the_object_path_uses_counts() {
    let lists = Lists::read();
    let mut sources = Vec::new();
    files("kernel/src", &mut sources);
    let on_path = |path: &&String| {
        path.starts_with("kernel/src/capability/object")
            || path.starts_with("kernel/src/selftest/slatefs_")
            || *path == "kernel/src/service/block_bridge.rs"
    };
    let on_path: Vec<&String> = sources.iter().filter(on_path).collect();
    assert!(on_path.len() >= 6, "{on_path:?}");
    let mut used = BTreeSet::new();
    for path in on_path {
        assert!(lists.counts(path), "{path} is left out");
        let code = code(&read(path));
        for area in ["capability", "service"] {
            for name in names_after(&code, &format!("{area}::")) {
                let module = format!("kernel/src/{area}/{name}.rs");
                if sources.contains(&module) {
                    assert!(lists.counts(&module), "{path} uses {module}, left out");
                    used.insert(module);
                }
            }
        }
    }
    assert!(used.contains("kernel/src/service/net_app.rs"), "{used:?}");
}

/// The self-test modules compiled into the memory gate's kernels: those with no condition, and those
/// `m3-entry-self-test` turns on, which `slatefs-service-self-test` implies.
#[test]
fn every_self_test_module_in_the_gates_kernels_counts() {
    let lists = Lists::read();
    assert!(read("kernel/Cargo.toml")
        .contains("\nslatefs-service-self-test = [\"m3-entry-self-test\"]\n"));
    let source = code(&read("kernel/src/selftest/mod.rs"));
    let mut condition = String::new();
    let mut compiled = Vec::new();
    for line in source.lines() {
        if let Some(name) = line
            .strip_prefix("pub(crate) mod ")
            .or_else(|| line.strip_prefix("mod "))
            .and_then(|rest| rest.strip_suffix(';'))
        {
            let shared = condition.contains("\"m3-entry-self-test\"");
            if condition.is_empty() || shared || condition.contains("\"slatefs-") {
                compiled.push(format!("kernel/src/selftest/{name}.rs"));
            }
            condition.clear();
        } else if line.starts_with("#[cfg(") || line.starts_with([' ', ')']) {
            condition.push_str(line);
        } else {
            condition.clear();
        }
    }
    for known in ["m2_timer", "m3_entry", "slatefs_service"] {
        let path = format!("kernel/src/selftest/{known}.rs");
        assert!(compiled.contains(&path), "{known} not in {compiled:?}");
    }
    for path in &compiled {
        assert!(lists.counts(path), "{path} is left out");
    }
}

// --- The workflow ----------------------------------------------------------------------------------

/// What the workflow's text must keep for the check to mean anything.
#[test]
fn the_workflow_always_gives_its_verdict() {
    let workflow = read(".github/workflows/storage-memory.yml");
    let lines: Vec<&str> = workflow.lines().map(str::trim).collect();
    assert!(
        !lines.contains(&"paths:") && !lines.contains(&"paths-ignore:"),
        "with a path list the required check would never be reported for some pull requests"
    );
    assert!(lines.contains(&"pull_request:") && !workflow.contains("pull_request_target"));
    assert!(workflow.contains("\npermissions:\n  contents: read\n\n"));
    assert!(lines.contains(&"run: [shipped, real-programs, labelled]"));
    assert!(lines.contains(&"fail-fast: false"));

    // Retargeting a stacked pull request to main starts no run, so its own base must not decide.
    for own_base in ["pull_request.base", "base_ref"] {
        assert!(!workflow.contains(own_base), "compares with {own_base}");
    }
    let (compare, _) = workflow
        .split_once("\n  storage-memory-run:\n")
        .expect("the storage-memory-run job");
    for needed in [
        "          fetch-depth: 0\n",
        "          if [ \"$EVENT\" = pull_request ]; then\n",
        "            base=$(git rev-parse --verify -q origin/main || true)\n",
        "bash scripts/storage-changed.sh \"$EVENT\" \"$base\" \"$HEAD_SHA\" >> \"$GITHUB_OUTPUT\"",
    ] {
        assert!(compare.contains(needed), "storage-changes lacks {needed:?}");
    }

    let (_, verdict) = workflow
        .split_once("\n  storage-memory:\n")
        .expect("the storage-memory job");
    for needed in [
        "    name: storage-memory\n",
        "    needs: [storage-changes, storage-memory-run]\n",
        "    if: always()\n",
        "bash scripts/storage-memory-result.sh \"$CHANGES_RESULT\" \"$CHANGED\" \"$RUN_RESULT\"",
    ] {
        assert!(verdict.contains(needed), "storage-memory lacks {needed:?}");
    }

    // An expression inside a command would paste the event's text into a shell.
    for line in lines.iter().filter(|line| line.contains("${{")) {
        let key = line.split(": ").next().unwrap_or("");
        assert!(
            key != "run"
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)),
            "not the value of a plain key: {line}"
        );
    }
}
