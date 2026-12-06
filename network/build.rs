//! #650: a bare-metal build of the `tls` feature must use the software backend of `aes`
//! (`--cfg aes_force_soft`, set for those targets in `.cargo/config.toml`). Without it a debug
//! build crashes LLVM inside `aes`'s AES-NI module, and the cfg keeps SIMD code out of the
//! kernel, which does not save its own XMM state. This script runs before `aes` compiles, so a
//! build that lost the cfg (a `RUSTFLAGS` variable replaces the config's lists) stops here
//! with a readable message. `tls/mod.rs` repeats the check as a `compile_error!`.

use std::env;
use std::process::ExitCode;

const SOFT_CFG: &str = "aes_force_soft";

fn main() -> ExitCode {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg({SOFT_CFG})");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if env::var_os("CARGO_FEATURE_TLS").is_none() || !matches!(os.as_str(), "none" | "uefi") {
        return ExitCode::SUCCESS;
    }
    if env::var_os("CARGO_CFG_AES_FORCE_SOFT").is_some() {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "error: building clean-slate-network with `tls` for target_os = \"{os}\" needs \
         `--cfg {SOFT_CFG}`.\n.cargo/config.toml sets it for the bare-metal targets, but a \
         RUSTFLAGS (or CARGO_ENCODED_RUSTFLAGS) variable replaces that list: add \
         `--cfg {SOFT_CFG}` to it."
    );
    ExitCode::FAILURE
}
