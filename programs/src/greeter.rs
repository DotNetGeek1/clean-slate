//! #449 `greeter`: the sample app `test-system-apps` installs from a package. It is in no
//! program table and the kernel image does not carry it; `cargo xtask package greeter` builds
//! its package.
//!
//! It writes [`GREETING`] to the console it was given, then asks for a connection to the network
//! client device, which an app installed with the console alone does not hold. The kernel
//! refuses and audits that, and the privacy ledger files the refusal under the app, so `ledger`
//! names the installed program (#561). It says what it got ([`NETWORK_REFUSED`] or
//! [`NETWORK_ALLOWED`]) and exits 0 when refused, 1 when not.

use clean_slate_capability::ResourceClass;
use clean_slate_native_abi::net::NETWORK_CLIENT_DEVICE_ID;
use clean_slate_runtime::console::Console;
use clean_slate_runtime::port::Connection;
use clean_slate_runtime::Syscalls;

/// The line the app writes first.
pub const GREETING: &str = "greeter: hello from an installed app";
/// The line it writes when the network connection was refused.
pub const NETWORK_REFUSED: &str = "greeter: network refused";
/// The line it writes when it got a network connection it was never given.
pub const NETWORK_ALLOWED: &str = "greeter: network allowed";

/// Greets, tries the network, says what it got; returns the exit code.
pub fn run<S: Syscalls>(sys: &mut S, console: Option<Console>) -> u32 {
    let say = |sys: &mut S, text: &str| {
        if let Some(console) = console {
            console.write_str(sys, text);
        }
    };
    say(sys, GREETING);
    match Connection::connect(sys, ResourceClass::Network, NETWORK_CLIENT_DEVICE_ID) {
        Ok(connection) => {
            let _ = connection.close(sys, 0);
            say(sys, NETWORK_ALLOWED);
            1
        }
        Err(_) => {
            say(sys, NETWORK_REFUSED);
            0
        }
    }
}
