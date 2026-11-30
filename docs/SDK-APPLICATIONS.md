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

The `cs` tool is the host crate `cs/` (#453). Build it from a checkout with `cargo build -p clean-slate-cs`, or install it with `cargo install --path cs`. Three commands exist today:

```bash
cs doctor
cs new myapp
cd myapp
cs build
```

- `cs new <name>` writes an app crate into `./<name>` and refuses a directory that exists and is not empty. The name must be a crate name and a program name (1 to 32 printable ASCII bytes, no spaces). The crate is a workspace of its own (`[workspace]` in its `Cargo.toml`), so it builds anywhere, also inside another workspace's tree. Its files:
  - `Cargo.toml`: depends on `clean-slate-runtime` and `clean-slate-native-abi`, and on `clean-slate-sdk-build` as a build dependency. They are paths into the SDK checkout: `--sdk <path>`, else the `CLEAN_SLATE_SDK` environment variable, else the checkout `cs` was built from. `--git <url>` writes git dependencies on that repository instead. Paths are written with forward slashes on every host.
  - `[package.metadata.clean-slate]` in the same file is the app's manifest: `name`, `version`, `grants` (`["Console"]` by default) and `heap-pages` (`0`, no heap). Grant names are the package format's grant vocabulary: `Console`, `ConsoleClient`, `ConsoleSession`, `NetworkClient`, `NetworkStats`, `GraphicsAppRole`, `HomeDirectory`, `DocumentsDirectory`, `Spawn`, `SystemObserver`, `LedgerReader`.
  - `build.rs`: `Layout::Program.emit_linker_script()`.
  - `src/main.rs`: a `#![forbid(unsafe_code)]` `main` on `entry!` that writes one console line.
  - `rust-toolchain.toml`: the SDK's channel with `rust-src`, and `.gitignore`.
- `cs build` (in the app, or `--path <dir>`) reads the manifest and checks it: unknown keys, unknown grant names, and `heap-pages` over `NATIVE_MEMORY_MAX_BUDGET_PAGES` are errors. It checks that each SDK path dependency exists and that the app's toolchain is installed with `rust-src`. Then it runs the shared recipe (`NativeBuild`: `core`, or `core` and `alloc` when `heap-pages` is not 0), converts the ELF with `materialize_elf_image` and writes `<name>.bin` next to it, in `target/x86_64-unknown-none/release` (`--debug`: `debug`). It reports the image's size in bytes, the pages it maps, the pages it spans against the 256 below its launch page (`PROGRAM_LAUNCH_PAGE_ADDRESS`), the declared heap against `NATIVE_MEMORY_MAX_BUDGET_PAGES`, and the grants. When cargo fails, its output is shown and then one line naming the step that failed.
- `cs doctor` checks rustup, cargo, the SDK checkout, the SDK's pinned toolchain, its `rust-src` component (`-Z build-std` compiles `core` from it) and its `rust-lld` (which links `x86_64-unknown-none`). Each line is `ok` or `missing`, with the command that fixes a missing piece. It never installs anything itself.

An app is a program linked at `SERVICE_USER_CODE_ADDRESS`, the layout the kernel's program table starts. The grants and heap pages are declared and checked, not yet applied: nothing installs an app into a guest yet.

Not available yet, and planned:

```text
cs run            # #454: build, package, boot a guest with the app, stream its console lines
cs test
cs package
cs install
cs deploy
cs debug
cs audit
cs capabilities
cs trace
```

`cs run` is meant to build the application, launch a QEMU Clean-Slate instance, install the application into the guest, launch it, and stream logs back to the developer.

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

A future package format may use a `.csapp` container.

Conceptually:

```text
MyApp.csapp/
  manifest
  resources/
  x86_64/app
  aarch64/app     # possible future target
```

Multi-architecture packages should be possible without changing the application-facing SDK.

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
