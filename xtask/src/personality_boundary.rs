//! `cargo xtask check-personality-boundary` (#439): generic kernel code names no personality.
//!
//! The scheduler, the port engine, the console stream and the shared time code reach the Linux
//! personality only through the kernel's personality hooks (`kernel/src/process/personality.rs`).
//! This check fails when the code under [`GUARDED`] names `linux` in any case. Comments and
//! string literals do not count: a doc comment may say what a hook is for, and a lane's
//! `cfg(feature = "...")` names the lane, not code.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{workspace_root, XtaskError};

/// Kernel files and directories (searched recursively) that must not name a personality.
pub(crate) const GUARDED: &[&str] = &[
    "kernel/src/sched",
    "kernel/src/service/port.rs",
    "kernel/src/service/console_stream.rs",
    "kernel/src/time",
];

/// The word the guarded code must not contain, compared without case.
const PERSONALITY_WORD: &str = "linux";

pub(crate) fn run() -> Result<(), XtaskError> {
    let found = violations(workspace_root())?;
    if found.is_empty() {
        println!(
            "[XTASK] personality boundary: PASS ({} paths)",
            GUARDED.len()
        );
        return Ok(());
    }
    for line in &found {
        eprintln!("{line}");
    }
    Err(XtaskError::Validation(format!(
        "{} line(s) of generic kernel code name the Linux personality; call it through \
         kernel/src/process/personality.rs instead (#439)",
        found.len()
    )))
}

/// Every guarded code line that names the personality, as `path:line: text`.
pub(crate) fn violations(root: &Path) -> Result<Vec<String>, XtaskError> {
    let mut files = Vec::new();
    for guarded in GUARDED {
        collect_rust_files(&root.join(guarded), &mut files)?;
    }
    files.sort();
    let mut found = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).map_err(XtaskError::Io)?;
        let shown = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        for number in lines_naming_personality(&source) {
            let text = source.lines().nth(number - 1).unwrap_or("").trim();
            found.push(format!("{}:{number}: {text}", shown.replace('\\', "/")));
        }
    }
    Ok(found)
}

fn collect_rust_files(path: &Path, files: &mut Vec<PathBuf>) -> Result<(), XtaskError> {
    if path.is_file() {
        files.push(path.to_path_buf());
        return Ok(());
    }
    if !path.is_dir() {
        return Err(XtaskError::MissingFile(path.to_path_buf()));
    }
    for entry in fs::read_dir(path).map_err(XtaskError::Io)? {
        let entry = entry.map_err(XtaskError::Io)?.path();
        if entry.is_dir() {
            collect_rust_files(&entry, files)?;
        } else if entry.extension().is_some_and(|ext| ext == "rs") {
            files.push(entry);
        }
    }
    Ok(())
}

/// 1-based numbers of the lines whose code (comments and literals removed) names the
/// personality.
fn lines_naming_personality(source: &str) -> Vec<usize> {
    code_only(source)
        .lines()
        .enumerate()
        .filter(|(_, line)| line.to_ascii_lowercase().contains(PERSONALITY_WORD))
        .map(|(index, _)| index + 1)
        .collect()
}

/// `source` with every comment, string literal and char literal blanked to spaces. Newlines
/// stay, so line numbers do not move.
fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let blank = |out: &mut String, c: char| out.push(if c == '\n' { '\n' } else { ' ' });
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let ident_before = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                blank(&mut out, chars[i]);
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    blank(&mut out, chars[i]);
                    i += 1;
                }
            }
        } else if let Some(hashes) = raw_string_start(&chars, i, ident_before) {
            // `r"…"`, `r#"…"#`, `br"…"`: no escapes; ends at a quote and the same hashes.
            let mut j = i;
            while chars[j] != '"' {
                blank(&mut out, chars[j]);
                j += 1;
            }
            blank(&mut out, '"');
            j += 1;
            loop {
                if j >= chars.len() {
                    break;
                }
                if chars[j] == '"' && (1..=hashes).all(|k| chars.get(j + k) == Some(&'#')) {
                    for _ in 0..=hashes {
                        out.push(' ');
                    }
                    j += hashes + 1;
                    break;
                }
                blank(&mut out, chars[j]);
                j += 1;
            }
            i = j;
        } else if c == '"' {
            blank(&mut out, c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                blank(&mut out, d);
                i += 1;
                if d == '\\' && i < chars.len() {
                    blank(&mut out, chars[i]);
                    i += 1;
                } else if d == '"' {
                    break;
                }
            }
        } else if c == '\'' && next == Some('\\') {
            // An escaped char literal: `'\n'`, `'\''`, `'\u{..}'`.
            blank(&mut out, c);
            blank(&mut out, '\\');
            i += 2;
            if i < chars.len() {
                blank(&mut out, chars[i]);
                i += 1;
            }
            while i < chars.len() && chars[i] != '\'' && chars[i] != '\n' {
                blank(&mut out, chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '\'' {
                blank(&mut out, '\'');
                i += 1;
            }
        } else if c == '\'' && chars.get(i + 2) == Some(&'\'') {
            // A plain char literal `'x'`; a lifetime `'a` has no closing quote.
            out.push_str("   ");
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The number of `#`s when a raw string literal starts at `i`.
fn raw_string_start(chars: &[char], i: usize, ident_before: bool) -> Option<usize> {
    if ident_before {
        return None;
    }
    let mut j = i;
    if chars.get(j) == Some(&'b') {
        j += 1;
    }
    if chars.get(j) != Some(&'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while chars.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    (chars.get(j) == Some(&'"')).then_some(hashes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_literals_do_not_count() {
        let source = "\
//! Linux handlers re-check.
/// The Linux personality.
#[cfg(feature = \"m9-linux-trace\")]
fn f() {
    let s = r#\"linux \"quoted\" \"#;
    let b = b\"LINUX\";
    let c = 'l';
    let e = '\\'';
    /* Linux /* nested */ still a comment */
    let after = 1; // linux
}
";
        assert_eq!(lines_naming_personality(source), Vec::<usize>::new());
        assert_eq!(code_only(source).lines().count(), source.lines().count());
    }

    #[test]
    fn identifiers_count_in_any_case() {
        let source = "\
fn f<'a>(x: &'a u8) {
    crate::syscall::linux::poll::wake();
    let _ = \"ok\"; let y = LinuxErrno(1);
    #[cfg(clean_slate_linux_proc)]
    g();
}
";
        assert_eq!(lines_naming_personality(source), vec![2, 3, 4]);
    }

    #[test]
    fn a_lifetime_is_not_a_char_literal() {
        assert_eq!(
            lines_naming_personality("fn f<'a>(x: &'a Linux) {}\n"),
            vec![1]
        );
    }

    #[test]
    fn the_guarded_kernel_code_names_no_personality() {
        let found = violations(workspace_root()).expect("guarded paths are readable");
        assert!(found.is_empty(), "{}", found.join("\n"));
    }
}
