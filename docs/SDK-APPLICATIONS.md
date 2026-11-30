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

### Private mutable state (#464)

An app keeps its settings and caches in a state directory of its own, apart from the user's files. Its manifest row asks for it with `Grant::AppState`, which the graphics app images may hold (playground, terminal, task monitor, Documents) and which needs the object-service row in `depends_on`:

- **Its own.** The directory is keyed by the app's identity: the manifest row id today, the package name once apps install from disk. Each row has a 16-object block (a name table and 15 entries, the #312 directory format) in a range of its own, `directory::app_state_directory_id(row id)` (`0x0100_0000_0000 + 16 × id`), clear of home, Documents, the audit store and every other row's block. The kernel mints `READ | WRITE | DIRECTORY` on it for that row's instances only, and `directory::covers` keeps one app's capability from reaching another's table or entries, so no other app can open it, whatever id it names.
- **In the launch page.** The kernel writes the handle and the table id into `DesktopLaunchPage::state_handle` and `state_directory_id` (the page grew from 56 to 72 bytes; fields are only appended, so every earlier offset stays where it was). A row may hold the grant beside a directory grant such as `DocumentsDirectory`: each has fields of its own.
- **Typed handle.** `clean_slate_runtime::storage::app_state(&page)` gives a `storage::Directory`, or `None` without the grant. Call `ensure` once at start: the directory exists from the app's first launch, like Documents. Then `create`, `open`, `set_len` and the rest work as on any directory.
- **Limit.** The directory holds at most `APP_STATE_MAX_BYTES` (64 KiB), its table and every entry together. The storage service refuses a write or truncate that would grow it past that with `ENOSPC`, and stages nothing. The limit is not in the resource snapshot (#379): the kernel does not know an object's size and the snapshot row has no spare field, so reporting it would change the snapshot's layout.
- **Not ledgered.** An app's reads and writes of its own state are not user-file access, so the privacy ledger does not record them (`directory::is_ledgered`).
- **Durable.** It survives a restart of the app and a reboot, as any committed directory does.
- **Needs storage.** A row with `AppState` must depend on the storage service, so init starts it only once storage is ready and blocks or gives it up when storage is down or has given up. Give the grant only to apps that are already useless without storage, never to one that should keep working without a disk (the terminal, the desktop shell).

Documents is the first user (`documents/src/state.rs`): it keeps the name of the last open document in a `last-open` file there, written whenever the open document changes, and on its next launch opens that document again if the Documents folder still has it. It says what it found on serial (`[DOC ] state last=<name> source=restored`, or `last=- source=none`). The state never gets in the way: a read is bounded, bytes that are not a valid name are cleared, a name the folder no longer has is ignored, and a storage failure turns the feature off (`source=off`) with no notice or error line. `cargo xtask test-system-documents` checks that the document open before a reboot is open again after it.

## Rust target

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
- Anything else ends in the app's `#[alloc_error_handler]`. Call `clean_slate_runtime::heap::exit_out_of_memory` there. It writes one console line, `<tag> exit reason=out-of-memory bytes=N pages=USED/BUDGET`, and exits normally, so the row's restart policy starts a fresh instance. The binary is built with `-Z build-std=core,alloc,compiler_builtins`.

### Reference app: Documents

`documents/` (#415, epic #412) is the reference native GUI app. Read it for the whole shape of one:

- **Manifest row** (`DOCUMENTS_SERVICE_SPEC`): `Console`, `GraphicsAppRole`, `DocumentsDirectory` and `AppState`, nothing else. The directory grant (#414) puts a `READ | WRITE | DIRECTORY` handle on the Documents folder alone into the launch page (`DesktopLaunchPage::home`), so the app cannot list or open the rest of home; `AppState` (#464) adds its own state directory (`DesktopLaunchPage::app_state`), where it keeps the last open document's name. It holds no network grant, and its launch audit says so (`matches-manifest=1`). It is `Start::OnRequest`: the rail starts it.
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
