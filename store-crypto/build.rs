//! #536, #660: a bare-metal build of the store's crypto crate must use the software backends
//! of `chacha20` and `poly1305` (`--cfg chacha20_force_soft --cfg poly1305_force_soft`, set
//! for those targets in `.cargo/config.toml`). Without them a debug build crashes LLVM inside
//! those crates, and a release build would put SIMD code where the kernel does not save XMM
//! state. A build that lost the cfgs (a `RUSTFLAGS` variable replaces the config's lists)
//! stops here with a readable message. Cargo runs this script before it compiles this crate,
//! but not before the crate's dependencies, which build in parallel: a debug build may crash
//! LLVM in `chacha20` or `poly1305` first, and then this message is the explanation to look
//! for, not a guarantee that the crash cannot happen. `src/lib.rs` repeats the check as a
//! `compile_error!`; `store/build.rs` has the same check for the store.

use std::env;
use std::process::ExitCode;

const SOFT_CFGS: [&str; 2] = ["chacha20_force_soft", "poly1305_force_soft"];

fn main() -> ExitCode {
    println!("cargo::rerun-if-changed=build.rs");
    for cfg in SOFT_CFGS {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
    }
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if !matches!(os.as_str(), "none" | "uefi") {
        return ExitCode::SUCCESS;
    }
    let missing: Vec<&str> = SOFT_CFGS
        .into_iter()
        .filter(|cfg| env::var_os(format!("CARGO_CFG_{}", cfg.to_uppercase())).is_none())
        .collect();
    if missing.is_empty() {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "error: building clean-slate-store-crypto for target_os = \"{os}\" needs `--cfg {}`.\n\
         .cargo/config.toml sets them for the bare-metal targets, but a RUSTFLAGS (or \
         CARGO_ENCODED_RUSTFLAGS) variable replaces that list: add \
         `--cfg chacha20_force_soft --cfg poly1305_force_soft` to it.",
        missing.join("` and `--cfg ")
    );
    ExitCode::FAILURE
}
