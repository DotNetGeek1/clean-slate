//! Bounded TLS 1.3 client over [`crate::tcp::TcpTransport`] (#86).

// The AES-NI backend of `aes` and the PCLMULQDQ backend of `polyval` (GHASH in AES-GCM) must
// not be built for the bare-metal targets: debug codegen for them crashes LLVM there, and the
// kernel does not save its own XMM state. The repository passes the cfgs in
// `.cargo/config.toml` (and `RUSTFLAGS` in CI and xtask). `network/build.rs` explains a build
// that lost them; this is the second check.
#[cfg(all(
    feature = "tls",
    any(target_os = "none", target_os = "uefi"),
    not(aes_force_soft)
))]
compile_error!(
    "TLS on a bare-metal target needs `--cfg aes_force_soft` (set in .cargo/config.toml; add \
     it to RUSTFLAGS if you set it)"
);
#[cfg(all(
    feature = "tls",
    any(target_os = "none", target_os = "uefi"),
    not(polyval_force_soft)
))]
compile_error!(
    "TLS on a bare-metal target needs `--cfg polyval_force_soft` (set in .cargo/config.toml; \
     add it to RUSTFLAGS if you set it)"
);

#[cfg(feature = "tls")]
mod error;
#[cfg(feature = "tls")]
mod io;
#[cfg(feature = "tls")]
mod session;
#[cfg(feature = "tls")]
mod trace;
#[cfg(feature = "tls")]
mod transaction;
#[cfg(feature = "tls")]
mod verify;

#[cfg(feature = "tls")]
pub use error::TlsError;
#[cfg(feature = "tls")]
pub use session::TlsConfig;
#[cfg(feature = "m7-handshake-trace")]
pub use trace::HANDSHAKE_MARKER;
#[cfg(feature = "tls")]
pub use transaction::{tls_transaction, TlsTransactionBudget, TlsTransactionClock};
#[cfg(feature = "tls")]
pub use verify::TlsRng;

/// Pages of scratch heap one TLS transaction may use (the network service's runs
/// `clean_slate_runtime`'s size-class heap over this many pages and resets it after each
/// transaction). `embedded-tls`'s certificate parser and RSA verification (`rsa`'s big
/// integers) are what allocate; the host tests check the fixture chains fit in half of it.
pub const TLS_SCRATCH_PAGES: usize = 48;

/// Maximum TLS ciphertext record size (RFC 8446); safe read buffer size for `embedded-tls`.
pub const TLS_RECORD_BUFFER_BYTES: usize = 16_640;

#[cfg(all(test, feature = "alloc", feature = "tls"))]
mod tests;
