//! The committed Noto Sans strikes are exactly what `gen_ui_font` produces from the vendored
//! TTFs (#469, #471), so the data cannot drift from its recorded source.

#[allow(dead_code)]
#[path = "../examples/gen_ui_font.rs"]
mod gen_ui_font;

use std::path::PathBuf;

#[test]
fn committed_strikes_match_generator() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ttfs = gen_ui_font::read_faces(&root).expect("vendored TTFs");
    let files = gen_ui_font::generate(&ttfs).expect("generate");
    assert_eq!(
        files.len(),
        1 + gen_ui_font::FACES.len() * gen_ui_font::STRIKES.len()
    );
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
fn generated_source_records_ttf_hashes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(root.join(gen_ui_font::RUST_PATH)).expect("noto_sans.rs");
    assert!(src.contains(
        "// Regular TTF SHA-256: f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8"
    ));
    assert!(src.contains(
        "// Bold TTF SHA-256: 87cb2d84472a7d66da659ee47b6cdb9552326e8c128245231f191b6ac72529d9"
    ));
}
