// Links the app at the address the kernel starts desktop apps from.
fn main() {
    clean_slate_sdk_build::Layout::Desktop.emit_linker_script();
}
