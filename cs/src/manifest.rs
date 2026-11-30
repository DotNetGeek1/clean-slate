//! An app's `Cargo.toml`: the crate name, and the `[package.metadata.clean-slate]` section `cs`
//! reads (name, version, grants, heap pages, and whether it is a windowed app).

use clean_slate_native_abi::memory::NATIVE_MEMORY_MAX_BUDGET_PAGES;
use clean_slate_native_abi::spawn::{valid_program_name, PROGRAM_NAME_MAX};

use crate::toml::{self, Document, Value};

/// Where an app's manifest lives in its `Cargo.toml`.
pub const METADATA_TABLE: &str = "package.metadata.clean-slate";

/// The keys of [`METADATA_TABLE`]. Every key but `window` (default `false`) is required.
pub const METADATA_KEYS: [&str; 5] = ["name", "version", "grants", "heap-pages", "window"];

/// Grant names, in on-disk id order (1..=11). The same names as the package format's grant
/// vocabulary on the "native apps from disk" branch; that crate is not a dependency yet.
pub const GRANTS: [&str; 11] = [
    "Console",
    "ConsoleClient",
    "ConsoleSession",
    "NetworkClient",
    "NetworkStats",
    "GraphicsAppRole",
    "HomeDirectory",
    "DocumentsDirectory",
    "Spawn",
    "SystemObserver",
    "LedgerReader",
];

/// The SDK crates a generated app may depend on, and the dependency table each is in. A
/// windowed app also has the graphics, raster and ui crates.
pub const SDK_DEPENDENCIES: [(&str, &str); 6] = [
    ("dependencies", "clean-slate-graphics"),
    ("dependencies", "clean-slate-native-abi"),
    ("dependencies", "clean-slate-raster"),
    ("dependencies", "clean-slate-runtime"),
    ("dependencies", "clean-slate-ui"),
    ("build-dependencies", "clean-slate-sdk-build"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppManifest {
    /// The crate's `[package] name`, which is also its binary's.
    pub package: String,
    pub name: String,
    pub version: String,
    pub grants: Vec<String>,
    pub heap_pages: u64,
    /// A windowed app: linked at `DESKTOP_IMAGE_BASE` and started with a `DesktopLaunchPage`.
    pub window: bool,
}

/// Checks a name for `cs new`: a crate name that is also a native program name.
pub fn validate_app_name(name: &str) -> Result<(), String> {
    if !valid_program_name(name.as_bytes()) {
        return Err(format!(
            "`{name}` is not a program name: 1 to {PROGRAM_NAME_MAX} printable ASCII bytes without spaces"
        ));
    }
    let first = name.as_bytes()[0];
    if !first.is_ascii_alphabetic() {
        return Err(format!(
            "`{name}` is not a crate name: it must start with an ASCII letter"
        ));
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
    {
        return Err(format!(
            "`{name}` is not a crate name: `{bad}` is not allowed (letters, digits, `-` and `_` only)"
        ));
    }
    let ident = name.replace('-', "_");
    if RESERVED.contains(&ident.as_str()) {
        return Err(format!(
            "`{name}` is not a crate name: it is a Rust keyword or a standard crate"
        ));
    }
    if WINDOWS_RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(format!(
            "`{name}` is not a crate name: it is a reserved file name on Windows"
        ));
    }
    Ok(())
}

const RESERVED: &[&str] = &[
    "abstract",
    "alloc",
    "as",
    "async",
    "await",
    "become",
    "box",
    "break",
    "compiler_builtins",
    "const",
    "continue",
    "core",
    "crate",
    "do",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "final",
    "fn",
    "for",
    "gen",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "macro",
    "match",
    "mod",
    "move",
    "mut",
    "override",
    "priv",
    "proc_macro",
    "pub",
    "ref",
    "return",
    "self",
    "static",
    "std",
    "struct",
    "super",
    "test",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "unsafe",
    "unsized",
    "use",
    "virtual",
    "where",
    "while",
    "yield",
];

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Parses an app's `Cargo.toml`. `file` names it in errors.
pub fn parse_app_manifest(text: &str, file: &str) -> Result<AppManifest, String> {
    let doc = toml::parse(text).map_err(|err| format!("{file}: {err}"))?;
    app_manifest(&doc, file)
}

pub fn app_manifest(doc: &Document, file: &str) -> Result<AppManifest, String> {
    let package = match doc.get("package", "name") {
        Some(Value::String(name)) => name.clone(),
        Some(other) => {
            return Err(format!(
                "{file}: [package] name is {}, expected a string",
                other.kind()
            ))
        }
        None => {
            return Err(format!(
                "not an app directory: {file} has no [package] name"
            ))
        }
    };
    if !doc.has_table(METADATA_TABLE) {
        return Err(format!(
            "not a Clean-Slate app: {file} has no [{METADATA_TABLE}] section (`cs new <name>` writes one)"
        ));
    }
    for entry in doc.table(METADATA_TABLE) {
        if !METADATA_KEYS.contains(&entry.key.as_str()) {
            return Err(format!(
                "{file}: unknown key `{}` in [{METADATA_TABLE}]; expected {}",
                entry.key,
                METADATA_KEYS.join(", ")
            ));
        }
    }
    let field = |key: &str| {
        doc.get(METADATA_TABLE, key)
            .ok_or_else(|| format!("{file}: [{METADATA_TABLE}] is missing `{key}`"))
    };
    let wrong = |key: &str, value: &Value, expected: &str| {
        format!(
            "{file}: [{METADATA_TABLE}] {key} is {}, expected {expected}",
            value.kind()
        )
    };

    let name = match field("name")? {
        Value::String(name) => name.clone(),
        other => return Err(wrong("name", other, "a string")),
    };
    if !valid_program_name(name.as_bytes()) {
        return Err(format!(
            "{file}: [{METADATA_TABLE}] name `{name}` is not a program name: 1 to {PROGRAM_NAME_MAX} printable ASCII bytes without spaces"
        ));
    }

    let version = match field("version")? {
        Value::String(version) if !version.is_empty() => version.clone(),
        Value::String(_) => return Err(format!("{file}: [{METADATA_TABLE}] version is empty")),
        other => return Err(wrong("version", other, "a string")),
    };

    let grants = match field("grants")? {
        Value::Array(items) => {
            let mut grants: Vec<String> = Vec::new();
            for item in items {
                let Value::String(grant) = item else {
                    return Err(wrong("grants", item, "an array of grant names"));
                };
                if !GRANTS.contains(&grant.as_str()) {
                    return Err(format!(
                        "{file}: unknown grant `{grant}` in [{METADATA_TABLE}] grants; known grants: {}",
                        GRANTS.join(", ")
                    ));
                }
                if grants.contains(grant) {
                    return Err(format!(
                        "{file}: grant `{grant}` is listed twice in [{METADATA_TABLE}] grants"
                    ));
                }
                grants.push(grant.clone());
            }
            grants
        }
        other => return Err(wrong("grants", other, "an array of grant names")),
    };

    let heap_pages = match field("heap-pages")? {
        Value::Integer(pages) => u64::try_from(*pages)
            .map_err(|_| format!("{file}: [{METADATA_TABLE}] heap-pages is negative"))?,
        other => return Err(wrong("heap-pages", other, "an integer")),
    };
    if heap_pages > NATIVE_MEMORY_MAX_BUDGET_PAGES {
        return Err(format!(
            "{file}: [{METADATA_TABLE}] heap-pages = {heap_pages} is over the limit of {NATIVE_MEMORY_MAX_BUDGET_PAGES} (NATIVE_MEMORY_MAX_BUDGET_PAGES)"
        ));
    }

    let window = match doc.get(METADATA_TABLE, "window") {
        None => false,
        Some(Value::Boolean(window)) => *window,
        Some(other) => return Err(wrong("window", other, "true or false")),
    };

    Ok(AppManifest {
        package,
        name,
        version,
        grants,
        heap_pages,
        window,
    })
}

/// The `path` of each SDK dependency given by path, as written, with the dependency's name.
pub fn sdk_dependency_paths(doc: &Document) -> Vec<(&'static str, String)> {
    let mut paths = Vec::new();
    for (table, crate_name) in SDK_DEPENDENCIES {
        let inline = doc
            .get(table, crate_name)
            .and_then(|value| value.get("path"));
        let dotted = doc.get(&format!("{table}.{crate_name}"), "path");
        if let Some(Value::String(path)) = inline.or(dotted) {
            paths.push((crate_name, path.clone()));
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[package]
name = "demo"
version = "0.1.0"

[package.metadata.clean-slate]
name = "demo"
version = "0.1.0"
grants = ["Console", "Spawn"]
heap-pages = 16

[dependencies]
clean-slate-runtime = { path = "../sdk/runtime" }

[dependencies.clean-slate-native-abi]
path = "../sdk/native-abi"

[build-dependencies]
clean-slate-sdk-build = { git = "https://example.test/sdk" }
"#;

    fn with_metadata(body: &str) -> String {
        format!("[package]\nname = \"demo\"\n\n[package.metadata.clean-slate]\n{body}")
    }

    #[test]
    fn reads_the_metadata() {
        assert_eq!(
            parse_app_manifest(GOOD, "Cargo.toml").unwrap(),
            AppManifest {
                package: "demo".into(),
                name: "demo".into(),
                version: "0.1.0".into(),
                grants: vec!["Console".into(), "Spawn".into()],
                heap_pages: 16,
                window: false,
            }
        );
    }

    #[test]
    fn window_is_optional_and_a_boolean() {
        let base = "name = \"demo\"
version = \"1\"
grants = []
heap-pages = 0
";
        let read = |extra: &str| parse_app_manifest(&with_metadata(&format!("{base}{extra}")), "C");
        assert!(!read("").unwrap().window);
        assert!(
            !read(
                "window = false
"
            )
            .unwrap()
            .window
        );
        assert!(
            read(
                "window = true
"
            )
            .unwrap()
            .window
        );
        assert_eq!(
            read(
                "window = 1
"
            )
            .unwrap_err(),
            "C: [package.metadata.clean-slate] window is an integer, expected true or false"
        );
    }

    #[test]
    fn sdk_paths_inline_and_dotted() {
        let doc = toml::parse(GOOD).unwrap();
        assert_eq!(
            sdk_dependency_paths(&doc),
            [
                ("clean-slate-native-abi", "../sdk/native-abi".to_owned()),
                ("clean-slate-runtime", "../sdk/runtime".to_owned()),
            ]
        );
    }

    #[test]
    fn every_grant_name_is_accepted() {
        let all = GRANTS
            .iter()
            .map(|g| format!("\"{g}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let text = with_metadata(&format!(
            "name = \"demo\"\nversion = \"1\"\ngrants = [{all}]\nheap-pages = 0\n"
        ));
        assert_eq!(parse_app_manifest(&text, "C").unwrap().grants.len(), 11);
    }

    #[test]
    fn unknown_grant_is_named() {
        let text = with_metadata(
            "name = \"demo\"\nversion = \"1\"\ngrants = [\"Console\", \"Network\"]\nheap-pages = 0\n",
        );
        let err = parse_app_manifest(&text, "app/Cargo.toml").unwrap_err();
        assert!(
            err.starts_with(
                "app/Cargo.toml: unknown grant `Network` in [package.metadata.clean-slate] grants; known grants: Console, ConsoleClient,"
            ),
            "{err}"
        );
    }

    #[test]
    fn missing_fields_are_named() {
        for key in METADATA_KEYS.into_iter().filter(|key| *key != "window") {
            let body: String = [
                ("name", "name = \"demo\"\n"),
                ("version", "version = \"1\"\n"),
                ("grants", "grants = []\n"),
                ("heap-pages", "heap-pages = 0\n"),
            ]
            .iter()
            .filter(|(k, _)| *k != key)
            .map(|(_, line)| *line)
            .collect();
            let err = parse_app_manifest(&with_metadata(&body), "Cargo.toml").unwrap_err();
            assert_eq!(
                err,
                format!("Cargo.toml: [package.metadata.clean-slate] is missing `{key}`")
            );
        }
    }

    #[test]
    fn not_an_app() {
        let err = parse_app_manifest("[package]\nname = \"x\"\n", "x/Cargo.toml").unwrap_err();
        assert_eq!(
            err,
            "not a Clean-Slate app: x/Cargo.toml has no [package.metadata.clean-slate] section (`cs new <name>` writes one)"
        );
        let err = parse_app_manifest("[workspace]\n", "Cargo.toml").unwrap_err();
        assert_eq!(
            err,
            "not an app directory: Cargo.toml has no [package] name"
        );
    }

    #[test]
    fn bad_values() {
        let base = "name = \"demo\"\nversion = \"1\"\ngrants = []\n";
        let over = NATIVE_MEMORY_MAX_BUDGET_PAGES + 1;
        let err = parse_app_manifest(&with_metadata(&format!("{base}heap-pages = {over}\n")), "C")
            .unwrap_err();
        assert_eq!(
            err,
            "C: [package.metadata.clean-slate] heap-pages = 16385 is over the limit of 16384 (NATIVE_MEMORY_MAX_BUDGET_PAGES)"
        );
        let max = NATIVE_MEMORY_MAX_BUDGET_PAGES;
        assert!(
            parse_app_manifest(&with_metadata(&format!("{base}heap-pages = {max}\n")), "C").is_ok()
        );
        let err = parse_app_manifest(&with_metadata(&format!("{base}heap-pages = -1\n")), "C")
            .unwrap_err();
        assert!(err.contains("negative"), "{err}");
        let err = parse_app_manifest(&with_metadata(&format!("{base}heap-pages = \"4\"\n")), "C")
            .unwrap_err();
        assert!(
            err.ends_with("heap-pages is a string, expected an integer"),
            "{err}"
        );
        let err = parse_app_manifest(
            &with_metadata("name = \"demo\"\nversion = \"1\"\ngrants = [\"Console\", \"Console\"]\nheap-pages = 0\n"),
            "C",
        )
        .unwrap_err();
        assert!(err.contains("listed twice"), "{err}");
        let err = parse_app_manifest(
            &with_metadata(&format!("{base}heap-pages = 0\nmemory = 3\n")),
            "C",
        )
        .unwrap_err();
        assert_eq!(
            err,
            "C: unknown key `memory` in [package.metadata.clean-slate]; expected name, version, grants, heap-pages, window"
        );
        let err = parse_app_manifest(
            &with_metadata("name = \"my app\"\nversion = \"1\"\ngrants = []\nheap-pages = 0\n"),
            "C",
        )
        .unwrap_err();
        assert!(err.contains("is not a program name"), "{err}");
    }

    #[test]
    fn app_names() {
        for good in ["demo", "a", "my-app_2", &"a".repeat(PROGRAM_NAME_MAX)] {
            assert_eq!(validate_app_name(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "my app",
            "2fast",
            "-x",
            "a.b",
            "caf\u{e9}",
            "core",
            "self",
            "con",
            "LPT1",
            &"a".repeat(PROGRAM_NAME_MAX + 1),
        ] {
            assert!(validate_app_name(bad).is_err(), "{bad}");
        }
        assert_eq!(
            validate_app_name("my app").unwrap_err(),
            "`my app` is not a program name: 1 to 32 printable ASCII bytes without spaces"
        );
        assert_eq!(
            validate_app_name("a.b").unwrap_err(),
            "`a.b` is not a crate name: `.` is not allowed (letters, digits, `-` and `_` only)"
        );
    }
}
