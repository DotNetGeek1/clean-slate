//! #441: init for a kernel with the Linux personality. The same program as `init.rs`, built
//! with the `linux-personality` feature, so its `manifest_for` knows the BusyBox manifests the
//! kernel selects for `opt/clean-slate/shell=busybox`.

#![no_std]
#![no_main]

#[path = "../init_program.rs"]
mod init_program;
