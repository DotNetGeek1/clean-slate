//! #650, #658: a bare-metal build of the `tls` feature must use the software backends of `aes`
//! and `polyval` (GHASH inside AES-GCM): `--cfg aes_force_soft --cfg polyval_force_soft`, set
//! for those targets in `.cargo/config.toml`. Without them a debug build crashes LLVM inside
//! `aes`'s AES-NI module or `polyval`'s PCLMULQDQ module, and a release build would put SIMD
//! code where the kernel does not save XMM state. A build that lost the cfgs (a `RUSTFLAGS`
//! variable replaces the config's lists) stops here with a readable message. Cargo runs this
//! script before it compiles this crate, but not before the crate's dependencies, which build
//! in parallel: a debug build may crash LLVM in `aes` or `polyval` first, and then this message
//! is the explanation to look for, not a guarantee that the crash cannot happen. `tls/mod.rs`
//! repeats the check as a `compile_error!`.

use std::env;
use std::process::ExitCode;

const SOFT_CFGS: [&str; 2] = ["aes_force_soft", "polyval_force_soft"];

fn main() -> ExitCode {
    println!("cargo::rerun-if-changed=build.rs");
    for cfg in SOFT_CFGS {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
    }
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if env::var_os("CARGO_FEATURE_TLS").is_none() || !matches!(os.as_str(), "none" | "uefi") {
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
        "error: building clean-slate-network with `tls` for target_os = \"{os}\" needs \
         `--cfg {}`.\n.cargo/config.toml sets them for the bare-metal targets, but a RUSTFLAGS \
         (or CARGO_ENCODED_RUSTFLAGS) variable replaces that list: add \
         `--cfg aes_force_soft --cfg polyval_force_soft` to it.",
        missing.join("` and `--cfg ")
    );
    ExitCode::FAILURE
}
