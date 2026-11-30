//! The committed Noto Sans strikes are exactly what `gen_ui_font` produces from the vendored
//! TTF (#469), so the data cannot drift from its recorded source.

#[allow(dead_code)]
#[path = "../examples/gen_ui_font.rs"]
mod gen_ui_font;

use std::path::PathBuf;

#[test]
fn committed_strikes_match_generator() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ttf = std::fs::read(root.join(gen_ui_font::TTF_PATH)).expect("vendored TTF");
    let files = gen_ui_font::generate(&ttf).expect("generate");
    assert_eq!(files.len(), 1 + gen_ui_font::STRIKES.len());
    for (path, bytes) in files {
        let mut committed = std::fs::read(root.join(&path)).expect("committed file");
        if path.ends_with(".rs") {
            // A checkout may have converted line endings despite .gitattributes.
            committed.retain(|&b| b != b'\r');
        }
        assert!(
            committed == bytes,
            "{path} differs from the generator output; run \
             `cargo run -p clean-slate-raster --example gen_ui_font`"
        );
    }
}

#[test]
fn generated_source_records_ttf_hash() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(root.join(gen_ui_font::RUST_PATH)).expect("noto_sans.rs");
    assert!(src.contains(
        "// TTF SHA-256: f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8"
    ));
}
