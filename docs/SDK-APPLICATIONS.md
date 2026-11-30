# Native SDK & Applications

Rust is the preferred first-class language for native Clean-Slate development, but the operating system ABI should remain language-neutral enough for C, C++, Zig, Go, .NET, scripting runtimes, and other ecosystems to target later.

## Native application model

A native application should consist conceptually of:

```text
immutable application image
        +
private mutable state
        +
explicit capabilities
```

The executable package must not gain ambient access to the user's machine simply because it was launched.

## Rust target

Today a native app is a `no_std` Rust crate built for `x86_64-unknown-none` with `-Z build-std`. The recipe lives in one host crate, `sdk-build/` (#451), which `xtask`, `kernel/build.rs` and app build scripts all call:

- `NativeBuild`: the cargo line (target, `build-std=core,compiler_builtins`, or `core,alloc,compiler_builtins` for an app on the runtime heap, `RUSTC_BOOTSTRAP=1`).
- `Layout`: the linker script, `Program` (linked at `SERVICE_USER_CODE_ADDRESS`, started from the kernel's program table) or `Desktop` (linked at `DESKTOP_IMAGE_BASE`). An app's `build.rs` is one line: `clean_slate_sdk_build::Layout::Program.emit_linker_script();`.
- `image::materialize_elf_image`: the ELF-to-image step, the bytes the kernel embeds and maps.

The runtime supplies start-up. `clean_slate_runtime::entry!(main)` defines `_start` and the panic handler; `main` takes the launch page (`&ProgramLaunchPage` or `&DesktopLaunchPage`) and returns `()` or a `u32` exit code. A panic writes one console line, `panic: <message> at <file>:<line>`, and exits with code 101. `programs/src/bin/hello.rs` is the whole of a minimal app, with `#![forbid(unsafe_code)]`:

```rust
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use clean_slate_native_abi::spawn::ProgramLaunchPage;

clean_slate_runtime::entry!(main);

fn main(page: &ProgramLaunchPage) -> u32 {
    // ...
    0
}
```

A future Rust target could look like:

```text
x86_64-clean_slate
```

The native Rust SDK should wrap stable Clean-Slate userspace APIs and IPC protocols rather than encouraging ordinary applications to depend directly on raw kernel syscalls.

This keeps the kernel free to evolve while maintaining a durable application contract.

## CLI/SDK experience

The intended developer experience is deliberately simple:

```bash
cs new myapp
cd myapp
cs run
```

Expected SDK commands include:

```text
cs new
cs build
cs run
cs test
cs package
cs install
cs deploy
cs debug
cs doctor
cs audit
cs capabilities
cs trace
```

During early development, `cs run` can build the application, launch a QEMU Clean-Slate instance, copy/install the application into the guest, launch it, and stream logs back to the developer.

## Application manifest

A native package should explicitly describe its capabilities.

Example:

```toml
[application]
name = "Image Viewer"
version = "0.1.0"

[capabilities]
filesystem = ["user-selected-files"]
gpu = ["render"]
network = false
```

The manifest is both a packaging declaration and a security contract.

### Heap budget

A native app gets a heap by installing the runtime's allocator and asking for pages in its manifest row (`ServiceSpec::memory_pages` today, #356):

```rust
#[global_allocator]
static HEAP: clean_slate_runtime::heap::RuntimeHeap = clean_slate_runtime::heap::RuntimeHeap::new();
```

The budget is a hard page count the kernel sets when it starts the row; the app cannot raise it. To pick one:

- **At least one chunk.** Small allocations (up to 2 KiB) come from 16-page (64 KiB) chunks, so any heap at all needs 16 pages.
- **Add the largest live set.** Sum what the app holds at its busiest. Allocations over 2 KiB take whole pages of their own.
- **Add the overlap from growing.** Growing a large `Vec` or `VecDeque` maps the new block before it frees the old one, so the last growth needs both at once. Growing towards a known limit (`try_reserve_exact` up to the cap) keeps that overlap small.
- **Round up with room to spare.** Pages are cheap until the address space limit (`NATIVE_MEMORY_MAX_BUDGET_PAGES`, 64 MiB). Running out is the thing to avoid.

The shipped rows give the desktop shell and the playground 32 pages, two chunks for a window list and little else. The terminal gets 768 pages (3 MiB) for 1,000 rows of scrollback: about 1 MiB of rows, plus 0.75 MiB while the last growth copies, plus a chunk. The native shell (#388) also gets 768 pages: its file commands (#390) hold a whole file of up to 1 MiB, as `cat` output or a `>` redirection's capture, about 1.5 MiB at the peak while the last growth copies. The Documents app (#415) gets 1,024 pages (4 MiB): the text editor's arena for a 1 MiB document (about 1.4 MiB, `ui::editor::Limits::DOCUMENT`), the file being opened (up to 1 MiB) and, for a file that is not UTF-8, its lossy copy while the read buffer is still held.

When the heap refuses an allocation, what happens depends on how the app asked:

- A fallible request (`try_reserve`, `try_reserve_exact`) gets an error and the app decides. The terminal reuses its oldest scrollback row instead of growing, so a full budget costs history, not the window.
- Anything else ends in the app's `#[alloc_error_handler]`. Call `clean_slate_runtime::heap::exit_out_of_memory` there. It writes one console line, `<tag> exit reason=out-of-memory bytes=N pages=USED/BUDGET`, and exits normally, so the row's restart policy starts a fresh instance. An app on `entry!` passes the launch page's console with `clean_slate_runtime::start::console()`, as the playground does. The binary is built with `-Z build-std=core,alloc,compiler_builtins`.

### Reference app: Documents

`documents/` (#415, epic #412) is the reference native GUI app. Read it for the whole shape of one:

- **Manifest row** (`DOCUMENTS_SERVICE_SPEC`): `Console`, `GraphicsAppRole` and `DocumentsDirectory`, nothing else. The directory grant (#414) puts a `READ | WRITE | DIRECTORY` handle on the Documents folder alone into the launch page (`DesktopLaunchPage::home`), so the app cannot list or open the rest of home. It holds no network grant, and its launch audit says so (`matches-manifest=1`). It is `Start::OnRequest`: the rail starts it.
- **Library and binary**: everything but the syscalls is a `no_std` library with host tests (`app`, `store`, `document`, `render`, `session`); `src/bin/documents.rs` only reads the launch page, waits on its work set and passes events in. Storage goes through a `Store` trait, so tests run it against an in-memory store (`mem`) and the runtime's fake object store.
- **UI**: the `ui` crate's tokens, widgets and the text editor (#413). Reference renders (`reference.rs`, `examples/render_reference.rs`, `docs/design/m10-documents-*.png`) and point probes check the layout.
- **Not losing work**: a failed save (`ENOSPC`, `EIO`) keeps the buffer dirty; switching files, New and the window's close control ask to save, discard or cancel; the stop notice (#374) saves a dirty buffer to `<name>.unsaved` instead of blocking the system stop.
- **Console lines** in the `[DOC ]` tag (`ready files=N`, `open`, `saved`, `error op=… status=…`, `stop saved=N`), each within one 64-byte console message, are what lanes read.
- **End to end**: `cargo xtask test-system-documents` (#416) drives it from the rail like a person would: New, typed text, Ctrl-S, a reboot, reopening, a draft left unsaved at Shutdown and found again as `<name>.unsaved`. It also checks that the app lists only its folder while the shell has a file elsewhere in home, and compares the window with the host render of the same steps ([DEVELOPMENT.md](DEVELOPMENT.md)).

## Typed capabilities

Rust makes it practical to express authority in the type system.

Conceptually:

```rust
FileCapability<ReadOnly>
FileCapability<ReadWrite>
```

Code holding a read-only capability should not expose write operations.

The Rust SDK should use types to make accidental privilege expansion difficult.

## First-party crates

Potential native SDK crates/modules include:

```text
cs-core
cs-ui
cs-files
cs-net
cs-audio
cs-storage
cs-ipc
cs-process
cs-security
```

Names are provisional; the important point is API separation by system responsibility.

## UI toolkit

The preferred native GUI should not require bundling a browser engine.

A first-party Rust UI toolkit should aim for:

- fast startup;
- modest memory usage;
- GPU acceleration;
- accessibility;
- DPI-independent rendering;
- strong text/font handling;
- asynchronous event handling;
- explicit capability interactions for user-selected files/devices.

Electron and similar stacks can remain supported through compatibility runtimes, but native Clean-Slate applications should have a materially lighter path.

## Stable ABI boundary

The native public application contract should be expressed through stable userspace service protocols/ABIs.

Normal applications should not care about the current internal implementation of the scheduler, filesystem service, compositor, or kernel object layout.

A language-neutral ABI underneath the Rust bindings avoids coupling Clean-Slate's ecosystem permanently to one implementation language.

During M3 bring-up, the kernel may expose a deliberately tiny versioned native syscall ABI strictly for boundary testing. That low-level ABI is intentionally narrow and may evolve; SDK-facing service protocols remain the durable application contract.

## Application packages

A native app on disk is one `.csapp` file (#445, epic #443). The `package/` crate (`clean-slate-package`) defines it: `Package::parse` checks a whole file and returns a view that borrows it, and `encode` (feature `alloc`) writes one. `cargo xtask package <app> [--out <path>]` builds the app's ELF as the embedded rows are built, turns it into the image the kernel loads, writes `target/packages/<app>.csapp` and parses it back. Today `hello` (`programs/`) is the one app it knows; another app is a row in `xtask/src/package.rs`. Nothing installs or starts a package yet: that is #446 and #447.

The file is a fixed header and three sections, back to back in this order. Integers are little-endian.

| Bytes | Header field |
|---|---|
| 0..8 | magic `CSAPPKG\0` |
| 8..10 | format version, `1` |
| 10..12 | header size, `80` |
| 12..16 | total length of the file |
| 16..24 | manifest offset and length (`u32` each) |
| 24..32 | load table offset and length |
| 32..40 | image offset and length |
| 40..48 | reserved, zero |
| 48..80 | SHA-256 of every other byte of the file: bytes 0..48, then 80 to the end |

The **manifest** is 16 fixed bytes, then the name, then the grant ids: version (major, minor, patch, `u16` each), flags (`u8`, bit 0 = the app has a window), name length (`u8`), heap pages (`u32`, the native memory budget), grant count (`u8`), three reserved zero bytes. The name is what starts the app, so it follows the program name rule of syscall 30: 1 to 32 bytes of printable ASCII without spaces. Grant ids are one byte each, strictly ascending, each at most once.

| Id | Grant (system manifest `Grant`) |
|---|---|
| 1 | `Console` |
| 2 | `ConsoleClient` |
| 3 | `ConsoleSession` |
| 4 | `NativeNetworkClient` |
| 5 | `NetworkStats` |
| 6 | `GraphicsAppRole` |
| 7 | `HomeDirectory` |
| 8 | `DocumentsDirectory` |
| 9 | `NativeSpawn` |
| 10 | `SystemObserver` |
| 11 | `LedgerReader` |

The ids are the format's own and never change; a new grant takes the next id. The grants of one system service or of Linux rows have no id, so a package cannot ask for them. A package only asks: which grants an app gets is decided when it is installed and launched (#446), not by this crate, and the rules between grants (at most one directory grant, `NetworkStats` after `NativeNetworkClient`) are checked there.

The **load table** is what `kernel/build.rs` generates for an embedded row: load base (`u64`, page aligned; the image's relocations were applied for it, so the kernel maps it there), entry offset from the load base (`u64`), stack pages (`u32`), segment count (`u16`), two reserved zero bytes, then one 32-byte record per `PT_LOAD` segment: offset from the load base (`u64`), offset of its bytes in the image (`u64`), file size and memory size (`u32` each), flags (`u8`, ELF `PF_R` 4, `PF_W` 2, `PF_X` 1) and seven reserved zero bytes.

The **image** is the file-backed bytes of the segments from the image base, with `R_X86_64_RELATIVE` fixups applied and no zero fill: the bytes the kernel embeds as `*_userspace.bin` for a row today.

`Package::parse` refuses, as an error value and never a panic:

- a file shorter or longer than its header's total length, or longer than the largest package;
- another magic, format version or header size, or a reserved byte that is not zero;
- a section that ends past the file, overlaps the one before it, or leaves a gap, so sections are exactly header, manifest, load table, image;
- a hash that does not match;
- an empty, over-long or non-printable name, unknown manifest flags, an unknown, unsorted or repeated grant id;
- a load base that is zero, not page aligned, or puts the image outside the user half (below `1 << 47`);
- segments with no flags, unknown flags or both `W` and `X`; with no memory or more file bytes than memory; whose bytes are not inside the image; out of address order or overlapping; or an entry point outside the file bytes of an executable segment.

| Limit | Value |
|---|---|
| Name | 32 bytes (`PROGRAM_NAME_MAX`) |
| Grants | 11, each once |
| Heap pages | 16,384 (`NATIVE_MEMORY_MAX_BUDGET_PAGES`, 64 MiB) |
| Stack pages | 1 to 64 |
| Segments | 1 to 16 (`MAX_LOAD_SEGMENTS`) |
| Image section | 16 MiB |
| Image span, zero fill included | 64 MiB from the load base |

The hash finds damage, not tampering: a package is not signed, and anyone can write one with any grants. Signed packages and a publisher trust policy come later (epic #443). A package holds one x86-64 image and no resources.

## Development-time sandbox tooling

The security model should be useful during development.

Examples:

```bash
cs run --deny network
cs run --memory-limit 256M
cs run --trace capabilities
cs audit myapp.csapp
```

A capability trace might report:

```text
GPU.render                GRANTED
File.read: photo.jpg      GRANTED
Network.connect           DENIED
```

This makes security and privacy behaviour testable rather than merely declarative.

## Native development principle

Building a native Clean-Slate application should eventually be easier and lighter than shipping a compatibility application.
