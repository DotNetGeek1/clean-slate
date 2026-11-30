//! #218 S3b userspace init for the default image. The program is `../init_program.rs`, which
//! `init_linux.rs` builds again with the BusyBox manifests (#441).

#![no_std]
#![no_main]

#[path = "../init_program.rs"]
mod init_program;
