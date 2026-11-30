// Links the app at the address the kernel starts programs from.
fn main() {
    clean_slate_sdk_build::Layout::Program.emit_linker_script();
}
