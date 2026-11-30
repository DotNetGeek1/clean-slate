//! #455: `examples/` holds exactly what `cs new --relative` writes there, plus a README each, so
//! the templates and the examples cannot drift apart.

use std::fs;
use std::path::{Path, PathBuf};

use clean_slate_cs::sdk::read_toolchain_channel;
use clean_slate_cs::template::{relative_path, NewApp, Sdk};

/// Each example: its name, and whether it is a windowed app.
const EXAMPLES: [(&str, bool); 2] = [("hello-console", false), ("hello-window", true)];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Every file under `dir` but build output, relative and with `/` separators.
fn committed_files(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let relative = format!("{prefix}{name}");
        if entry.file_type().unwrap().is_dir() {
            if prefix.is_empty() && name == "target" {
                continue;
            }
            committed_files(&entry.path(), &format!("{relative}/"), out);
        } else if relative != "Cargo.lock" {
            out.push(relative);
        }
    }
}

#[test]
fn examples_are_what_cs_new_writes() {
    let repo = repo();
    let channel = read_toolchain_channel(&repo).unwrap();
    for (name, window) in EXAMPLES {
        let dir = repo.join("examples").join(name);
        let sdk = relative_path(&dir, &repo).unwrap();
        assert_eq!(sdk, Path::new("../.."), "examples sit two levels down");
        let app = NewApp {
            name: name.to_owned(),
            sdk: Sdk::Path(sdk),
            channel: channel.clone(),
            window,
        };
        let regenerate = format!(
            "regenerate it: move examples/{name}/README.md aside, delete examples/{name}, run `cs new {name}{flag} --sdk .. --relative` in examples/, and put the README back",
            flag = if window { " --window" } else { "" },
        );

        let mut expected: Vec<String> = app
            .files()
            .iter()
            .map(|(file, _)| (*file).to_owned())
            .collect();
        expected.push("README.md".to_owned());
        expected.sort();
        let mut found = Vec::new();
        committed_files(&dir, "", &mut found);
        found.sort();
        assert_eq!(
            found, expected,
            "examples/{name} has other files than cs new writes; {regenerate}"
        );

        for (file, contents) in app.files() {
            let path = dir.join(file);
            // A checkout may store text with `\r\n`.
            let committed = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            assert!(
                committed == contents,
                "examples/{name}/{file} is not what cs new writes; {regenerate}\n--- cs new writes:\n{contents}"
            );
        }
    }
}

#[test]
fn the_workspace_excludes_the_examples() {
    let cargo = fs::read_to_string(repo().join("Cargo.toml")).unwrap();
    assert!(
        cargo.contains("exclude = [\"examples\"]"),
        "the root Cargo.toml must exclude examples/"
    );
    assert!(!cargo.contains("\"examples/"));
}
