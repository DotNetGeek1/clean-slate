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

### Writing a file so that a failed write changes nothing (#573)

The store has one commit point: `commit`, and every folder change (create, rename, remove), makes every change staged in the store durable, other apps' included, and there is no way to drop one file's staged bytes. So an app that rewrites a file in place with `write_at` and fails partway (out of space, an I/O error) has staged part of it, and the next commit by anyone, its own included, makes that durable: new bytes at the start, old ones after. To keep a failed write from changing the file:

- **After `EIO` on a change, begin again (#826).** `EIO` from a write, a `truncate`, a `commit` or a folder change can mean that the storage service crashed and that changes staged before it are gone, yours or another app's that you read. Look everything up again and begin the save from its first step. Never go on with other changes built on what you read before: a later `commit` would make only those durable. Stop at the first error and do not say "saved". The kernel gives this error once to every app that was answered while something in the store was not durable, for its next change whatever that is, and then refuses its `commit` until a change of it succeeded; reads always work. When that next change is a create, rename or remove that the service had when it crashed, its `EIO` is this one error too, and the change itself may have been done (below). So it can come long after the crash, and for a save that lost nothing: the next try works. An app that writes in place can find its file part old and part new after it, since any app's commit makes the part written so far durable.
- **Write beside it, then rename over it.** Create a file of your own in the same folder, set its length (`truncate(len)`) and write the new bytes to it, then `Folder::rename` it over the file. The rename replaces the file in one change, committed before it completes, with the new file's bytes. Until then the file is untouched, staged or durable, so whatever anyone commits leaves it as it was. If anything before the rename fails, remove the file you made (only if it is still the one you made: compare ids). If the rename itself fails, decide by identity, never by a name being gone: look the target name up, and if it holds your file's id the rename was staged and only its commit failed, so commit once more (if that fails too, the file will be exactly the old bytes or exactly the new ones, never a mix, and which is not known yet: the store's next commit makes the rename durable, a storage restart first drops it); if your file is still under its own name, the rename did not happen, so remove it and report the failure; anything else is a failure, never a save. The file you write beside must be one nobody else can change: Documents' is `.documents-saving` in the Documents folder, a name the storage service keeps the Documents app's alone (`store::access::documents_save_rule`: no other app, and no capability but the Documents folder's, may create, read, write, rename onto or remove it). A leftover from a crash is never deleted (#622): when Documents starts, or at its next save, it is renamed to the first free `recovered-save`, `recovered-save-2`, ... `recovered-save-9`, which the person sees in the list and can open or delete; a person cannot remove it from the shell under the kept name (the store refuses). A file of that exact name that a person made in Documents before this rule existed cannot be told from a leftover, so it is kept the same way, with its bytes unchanged. That is two commits a save: the create and the rename. In a name table (an app's state directory), `Directory::replace` writes the bytes into a free slot no name reaches and names it in one table write and one commit: one commit, as before. Documents does this for Save, its stop recovery and its state file (`DocStore::write` in `documents/src/store.rs`), and Settings for its record (#828). It has two costs.
  - **Room for a second copy.** Until the rename both the old file and the whole new one are in the folder, so a save needs free space for the whole new file, not only for what it grows by. Home, Documents and every folder in it hold `HOME_MAX_BYTES` (1152 KiB, 1,179,648 bytes) together, and the editor holds up to 1 MiB, so a save of N bytes over a file of M bytes needs N + M plus every other file in home to fit in 1152 KiB. In a home holding nothing else, a document of more than 576 KiB (589,824 bytes) can no longer be saved over its own file at about the same size, where before up to 1 MiB could; a new file (M = 0) can still be up to 1 MiB. The store also refuses past its live-byte budget (2.67 MiB, shared by everything), which home's own limit reaches first. Documents says why: `Not saved, your text is kept: no space left in storage; a save needs room for a second copy`, with the text kept, so the person can make room (or save a shorter copy) and save again.
  - **A new store object.** The rename deletes the old object and the file is now another one, under the same name. Whatever reaches the file by name (Documents' own folder, the native shell, the file picker's listing) sees the new bytes. A capability on the old object stops reaching the file: requests through it fail as for a file that is gone, and the holder must be given the file again. Documents itself holds such capabilities only for files from elsewhere (a file picked to open, or handed over by open-with), which it never saves in place (read only, Save copy only), so its own Save never replaces one of them; but if one of them is also a Documents file (the shell's `open Documents/notes`) and Documents saves `notes` from its own list, the handed-over capability Documents holds then reaches nothing: Documents read the file once at its start, so nothing changes for the person. Another app given a Documents file by the picker (Open in the playground, say) loses it at Documents' next Save of that file and must pick it again; before #573 it would have read the new bytes. The ledger shows the replaced object under its old name (`Documents/notes (gone)`, [SECURITY-PRIVACY.md](SECURITY-PRIVACY.md)).
- **A file reached only through its own capability** (one the person picked) cannot be written beside. Reserve its length first with `truncate(len)`, one request the store takes whole or not at all, so running out of space stages nothing; after it the writes grow nothing, so space cannot fail them. If a later request fails, truncate the file back and commit. A failure other than space (an I/O error, a revoked handle) can still let another holder's commit make part of it durable until that cleanup commits, and if the cleanup fails the part stays staged: tell the person. The same window is there with no failure at all: from the reservation (the file zero-filled to its whole length) to the final commit, another holder's commit makes the file as written so far durable, zeros past it, and a crash in that moment leaves it so; the final commit settles it. Documents' Save copy does this (`DocStore::write_picked`).
- **`EIO` from a create, rename or remove: outcome not known.** It may have been done: its commit failed, or the storage service ended while it had the request, which the system never sends a second time (#826). Look the names up before you repeat it, and do not say that the change did not happen.
- SlateFS (#531; streaming saves, #545) is to make a file's new bytes durable without the store's one commit point: create a temporary file, then link it in.

### A file the person picks (#458)

An app that needs one of the person's files asks for it rather than holding a directory grant: `clean_slate_runtime::picker::request(&mut client, serials.ask(), PickMode::Open)` (or `PickMode::Save`; `serials` is the app's `picker::PickSerials`, #572) while its window has keyboard focus (the picker's own input counts only half a second after its window takes focus, so input aimed at the app cannot pick), having negotiated `Features::FILE_PICKER` at `Hello`. The system's picker window lists the person's home; the app's request names no folder, file or name. The answer is a `PickerResult` event quoting the request's serial: `picker::outcome(&event)` reads both, `serials.take(serial)` says whether it answers the request the app waits on (an app that stops waiting calls `serials.abandon()`; any other answer is a late one to a request it gave up on, and a file in it goes to `picker::release(&mut sys, &file, &in_use)`, which drops that capability unless its handle is one of `in_use`, the files the app still uses), and for `PickOutcome::Picked(file)`, `picker::verified_file(&mut sys, &file)` checks the handle in the app's own capability table and gives a `storage::Object` the app reads (open) or reads and writes (save) with `read_at`, `write_at`, `truncate` and `commit`. That object reaches the one file and nothing else: it cannot list the folder, reach a sibling or delete the file. It lasts until the app exits or the picker restarts. The ledger records the app's access to that file. The playground (`playground/src/pick.rs`, Ctrl+O and Ctrl+S) is the example; it holds no storage grant. See [GRAPHICS.md, File picker](GRAPHICS.md#file-picker-458).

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

The `cs` tool is the host crate `cs/` (#453). Build it from a checkout with `cargo build -p clean-slate-cs`, or install it with `cargo install --path cs`. Four commands exist today:

```bash
cs doctor
cs new myapp            # or: cs new myapp --window
cd myapp
cs build
cs run                  # console apps; needs QEMU, OVMF and `cargo xtask build` in the SDK checkout
```

- `cs new <name>` writes an app crate into `./<name>` and refuses a directory that exists and is not empty. The name must be a crate name and a program name (1 to 32 printable ASCII bytes, no spaces). The crate is a workspace of its own (`[workspace]` in its `Cargo.toml`), so it builds anywhere, also inside another workspace's tree. Its files:
  - `Cargo.toml`: depends on `clean-slate-runtime` and `clean-slate-native-abi`, and on `clean-slate-sdk-build` as a build dependency. They are paths into the SDK checkout: `--sdk <path>`, else the `CLEAN_SLATE_SDK` environment variable, else the checkout `cs` was built from. `--relative` writes those paths relative to the app directory (`../../runtime`), for an app kept next to a checkout, as `examples/` is. `--git <url>` writes git dependencies on that repository instead. Paths are written with forward slashes on every host.
  - `[package.metadata.clean-slate]` in the same file is the app's manifest: `name`, `version`, `grants` (`["Console"]` by default), `heap-pages` (`0`, no heap) and `window` (`false`; optional, `false` when left out). Grant names are the package format's grant vocabulary: `Console`, `ConsoleClient`, `ConsoleSession`, `NetworkClient`, `NetworkStats`, `GraphicsAppRole`, `HomeDirectory`, `DocumentsDirectory`, `Spawn`, `SystemObserver`, `LedgerReader`.
  - `build.rs`: `Layout::Program.emit_linker_script()`.
  - `src/main.rs`: a `#![forbid(unsafe_code)]` `main` on `entry!` that writes one console line.
  - `rust-toolchain.toml`: the SDK's channel with `rust-src`, and `.gitignore`.
- `cs new <name> --window` writes a windowed app instead: `window = true`, grants `["Console", "GraphicsAppRole"]`, `heap-pages = 16`, dependencies on `clean-slate-graphics`, `clean-slate-raster` and `clean-slate-ui` (with the 13 px text strikes only, see [Text and image size](#text-and-image-size)) as well, the runtime with its `fake` feature as a dev-dependency, `Layout::Desktop` in `build.rs`, and two sources: `src/main.rs` (start-up) and `src/lib.rs` (the window, with host tests; `cargo test` in the app runs them). [The windowed example](#the-windowed-example) walks through them.
- `cs build` (in the app, or `--path <dir>`) reads the manifest and checks it: unknown keys, unknown grant names, and `heap-pages` over `NATIVE_MEMORY_MAX_BUDGET_PAGES` are errors. It checks that each SDK path dependency exists and that the app's toolchain is installed with `rust-src`. Then it runs the shared recipe (`NativeBuild`: `core`, or `core` and `alloc` when `heap-pages` is not 0), converts the ELF with `materialize_elf_image` at the app's layout (`Program`, or `Desktop` for `window = true`) and writes `<name>.bin` next to it, in `target/x86_64-unknown-none/release` (`--debug`: `debug`). It reports the image's size in bytes, the pages it maps, the pages it spans, the declared heap against `NATIVE_MEMORY_MAX_BUDGET_PAGES`, and the grants. A console app's span is checked against the 256 pages below its launch page (`PROGRAM_LAUNCH_PAGE_ADDRESS`). A windowed app's is reported without a limit: the kernel's loader has one (`MAX_IMAGE_MAP_PAGES`, inside the kernel), but neither `native-abi` nor `sdk-build` exports it, so `cs` does not guess. When cargo fails, its output is shown and then one line naming the step that failed.
- `cs run` builds a console app, boots it in a Clean-Slate guest under QEMU and prints its console lines; see [cs run](#cs-run-454).
- `cs doctor` checks rustup, cargo, the SDK checkout, the SDK's pinned toolchain, its `rust-src` component (`-Z build-std` compiles `core` from it) and its `rust-lld` (which links `x86_64-unknown-none`), then what `cs run` boots with: QEMU, OVMF and the system image. Each line is `ok`, `missing` or `skipped`, with the command that fixes a missing piece, and it exits 1 when one is missing. It never installs anything itself.

A console app is a program linked at `SERVICE_USER_CODE_ADDRESS`, the layout the kernel's program table starts; a windowed app is linked at `DESKTOP_IMAGE_BASE`, the layout of the desktop rows. `cs build` checks the declared grants and heap pages; `cs run` hands them to the guest, where the installer records which grants the person allowed and the kernel applies them.

### cs run (#454)

```bash
cs run [--path <dir>] [--debug] [--allow <GRANT,...|none>] [--image <file>] [--sdk <path>]
       [--boot-timeout <secs>] [--timeout <secs>] [--stdin]
```

On a fresh `cs new demo`, `cs run --allow Console` prints `demo: hello` on stdout and exits 0. What it does, in order:

1. **Checks before any build or boot.** The app must be one the guest can install and start as a program (#446): `window = false`, a name of at most 26 bytes (`APP_NAME_MAX`) that no built-in uses, only grants an installed app may be given (`Console`, `ConsoleClient`, `ConsoleSession`, `NetworkClient`, `Spawn`; not both console kinds), and at most 256 heap pages. Each refusal names the manifest field to change.
2. **Grants.** The grants allowed are exactly the manifest's, as the person decides: on a terminal `cs run` asks once (`demo asks for Console. Allow for this run? [y/N]`); a no stops it there, since the kernel starts an app only with every grant it asks for. Without a terminal, `--allow` decides: grant names the app asks for, or `none`. A name it does not ask for is an error, there is no `all`, and with neither a terminal nor `--allow` nothing runs. `--allow` with fewer grants than the app asks for is passed to the guest as it is, so the person sees the kernel refuse the start.
3. **Tools.** QEMU is `qemu-system-x86_64` on `PATH` (on Windows also `C:\Program Files\qemu`). OVMF is `OVMF_CODE` and `OVMF_VARS` when both are set, as for `cargo xtask`, else the files the usual packages install (Debian, Fedora and Arch `ovmf`, and the `edk2-x86_64-code.fd` / `edk2-i386-vars.fd` pair QEMU ships on Windows and Homebrew). The system image is `--image`, else `CLEAN_SLATE_IMAGE`, else the newer of `target/x86_64-unknown-uefi/{debug,release}/clean-slate-kernel.efi` in the SDK checkout (`--sdk`, else `CLEAN_SLATE_SDK`, else the checkout `cs` was built from), which `cargo xtask build` (or `build-release`) writes: one UEFI file, the kernel with init, the services and the native shell embedded. `cs` does not build it and does not run xtask; a kernel a QEMU lane left there with test features may not reach the shell, so run `cargo xtask build` again or pass `--image`. `cs doctor` checks all three.
4. **Build and package.** `cs build`'s recipe, then the ELF becomes a `.csapp` package (#445) the way `cargo xtask package` makes one: the image, the load table from the same ELF, the manifest's name, version, grants and heap pages, and a stack of 16 pages (64 KiB, the most an install record approves). Its SHA-256 is printed. A package over 160 KiB (`APPS_MAX_BYTES`) is refused here.
5. **Disk.** Each run boots from files in a new temporary directory (printed): the image as `EFI/BOOT/BOOTX64.EFI`, a copy of the OVMF variable store, and a 64 MiB data disk formatted on the host with the `store` crate as the storage service formats a blank disk, with the fixed folders, and the package in home as `NAME.csapp`. Nothing persists between runs: each one installs on an empty store.
6. **Boot.** The machine of `cargo xtask run` without `--desktop` or `--net` (q35, 512 MiB, the guarded CPU with RDRAND, no display, no network device), so the default image boots its base profile and ends at the native shell on the serial console. COM1 is a loopback socket `cs` listens on; everything the guest prints is written to `<target>/cs-run/<name>/serial.log`, and the path is printed again when the run fails.
7. **Install and start** by typing into that shell, as a person would: `app install NAME.csapp --allow <decided> --sha256 <hash>`, then `NAME`. The shell's installer writes the install record and the kernel audits it (#447, #561); the kernel then reads, checks and starts the package with the manifest grants the record allows and the shell can pass (#446). The serial shell passes `Console`, `ConsoleClient`, `NetworkClient` and `Spawn`, so an app asking for `ConsoleSession` is refused there. `cs` never writes an install record or a grant itself.
8. **Output.** The kernel labels every console line with the writer's pid (`[IPC ] console pid=N:` for the console capability, `[CON ] pid=N:` through the console service). The kernel's `[SPWN] start package=NAME ... pid=N parent=<the shell>` names the app's pid, and only that pid's lines are printed, without the label, on stdout; `cs`'s own progress lines go to stderr. Without `--stdin` the app's input is not connected; with it, `cs`'s input is typed into the serial console once the app has started (see [Input](#input-627)).
9. **Exit.** The kernel's `[SPWN] child pid=N ended ...` and the shell's `$?` end the run. `cs run` exits with the app's code as the shell reads it (the low byte of its exit code, `128 + vector` for a fault, 143 if it was stopped), 125 when `cs run` itself failed, with one `error: cs run: ...` line, and 130 after Ctrl-C. `--timeout <secs>` stops an app still running after that long (125).

Each failure reads differently:

| Failure | Error line |
|---|---|
| The build | `error: cs run: build failed: step 1 of 2 (cargo build of NAME ...) failed ...`, after cargo's own output |
| A refused grant | `error: cs run: grant refused: NAME asks for Console and the install denied Console, so the kernel refused to start it (reason=grant-not-allowed ...)`, from the kernel's `[SPWN] package refused` record; any other refusal of the start is `the guest refused to start the app: ...` |
| No grant decision | `error: cs run: grant not allowed: ...`, before anything is built |
| A guest that does not boot | `error: cs run: the guest did not boot: ...`: no serial shell within `--boot-timeout` (default 120 s), a `[FAIL]` record or init's death during boot, the shell coming up without its home directory, or QEMU exiting (with the end of its stderr) |
| The install | `error: cs run: the guest did not install the app: ...` with the shell's `nsh: app: ...` lines |
| An app that is not this one | `error: cs run: the app did not start: ...` when the shell ran a command of its own with the app's name |

**Ctrl-C.** QEMU runs in a process group of its own, so the terminal's interrupt reaches `cs` only; `cs` then stops and reaps QEMU, removes the run's temporary directory and exits 130.

**A `cs` killed outright** (`SIGKILL`, Task Manager, a CI timeout; #627) runs no handler, so (`cs/src/orphan.rs`):

- **QEMU dies with it** on Windows, where QEMU is put in a job object that kills it when `cs`'s handle closes, and on Linux, where QEMU asks for `SIGKILL` when `cs` ends (`PR_SET_PDEATHSIG`). `cs run` prints `cs run: QEMU started (pid N)`, and a warning with the pid when the tie could not be made. Other hosts (macOS) have no such mechanism: there a killed `cs` still leaves its QEMU running, to stop by hand.
- **Its temporary directory is removed by the next `cs run`.** A run holds an exclusive lock on the `lock` file in its directory while it lives, and the operating system drops the lock when the process ends. Each `cs run` first removes every `cs-run-*` directory in the temporary directory whose lock it can take and whose `lock` file is at least 30 s old, and says so on stderr. A directory with no `lock` file (from a `cs` before #627) is left alone.

`cs run` holds no other lock: the build's lock is cargo's own, and `<target>/cs-run/<name>/serial.log` is kept on purpose.

**Windowed apps.** `cs run` refuses an app with `window = true` before building it: the kernel starts an installed app as a console program (#446), with no desktop launch page, and the boot has no display. Running one needs a kernel change first (#627): the package launch path (`kernel/src/service/package_launch.rs`) refuses a package with a window or not linked at the program address, and gives an installed app a program launch page, not a desktop one. With that, `cs run` would boot the `cargo xtask run --desktop` machine (with a display and the compositor rows), start the app from the desktop shell's rail (#448) rather than the serial shell, and show the window in QEMU's display. Build one with `cs build` and test its window logic with `cargo test`, as [the windowed example](#the-windowed-example) does.

#### Input (#627)

`cs run --stdin` reads `cs`'s standard input to its end before it builds anything, checks it, and types it into the serial console once the kernel's `[SPWN] start` record names the app's pid; then it ends the input with Ctrl-D (`cs/src/input.rs`). An app with the `ConsoleClient` grant reads it through `ConsoleStream::read` as it would read a person's typing: the console service hands committed serial input to its oldest waiting non-session reader, and the serial shell does not read while it waits for its child. Each line arrives with its `\n`, a last line without a newline arrives as it is (Ctrl-D commits it), and the read after the last line is `Input::End`. Without `--stdin` nothing is typed, as before. On a terminal, `--stdin` reads until the end of input (Ctrl-D; on Windows Ctrl-Z and Enter) before the build; typing into a running app line by line is not offered, because of the first limit below.

It uses only the serial path the default image already has: nothing is added to the kernel, the services or the image. The kernel's line discipline (`kernel/src/device/serial_console/line_discipline.rs`) has limits `cs` cannot see from the host, so `cs` refuses input it cannot carry whole, with `error: cs run: --stdin: ...` (125), rather than let the guest change or lose it:

- **At most 1024 unread bytes.** The line discipline holds 1024 committed bytes the app has not read; once a finished line waits for space, every byte after it is dropped and not echoed, with no sign on the serial line. All of the input, newlines included, must fit in those 1024 bytes, so none of it is lost however slowly the app reads. More needs a backpressure signal `cs` can see (a kernel record when a deferred line commits, or an input channel of its own such as a second serial port or a VirtIO console).
- **Printable ASCII lines of at most 256 bytes.** The line discipline takes bytes `0x20..=0x7E` and newlines only; a tab, a lone `\r` or a UTF-8 byte is refused, naming its line. A `\r\n` line end is read as `\n`; a `\r` anywhere else, including as the input's last byte, is refused rather than dropped.
- **Nothing whose echo `cs` would misread.** The kernel echoes typed input on COM1, where `cs` reads the guest's console lines and records, so a line with `pid=` or `[FAIL]` in it is refused.
- **Unread input.** What the app leaves unread is read by the serial shell after the app exits, but only after the shell has printed the app's exit status, where the run ends and QEMU is stopped; nothing it does can change the run's result.
- **The template's `Console` grant only writes** (the kernel console capability); an app that reads must ask for `ConsoleClient` as well.

**How long.** A run is the app's build (about 15 s cold for the template) and then about 6 s from starting QEMU to the app's exit on a development machine under QEMU's emulation (TCG); a loaded CI runner is slower, which `--boot-timeout` covers. `cargo test -p clean-slate-cs` runs it end to end (`cs/tests/run.rs`): a fresh app's line and exit 0, a refused grant, an image that does not boot and a build failure, each with its error, and `--stdin` typed into an app that reads it (each line, a last line without a newline, then the end of input); a sixth test, which needs no QEMU, checks that input the serial line cannot carry is refused before the build. Those tests build the default image with `cargo xtask build` first and boot it with `--image`, and print a skip line instead when QEMU or OVMF is not installed, which is the case on the `check` runner that runs `cargo test -p clean-slate-cs`. The PR workflow's `cs-run` job installs QEMU and OVMF and runs `cargo test -p clean-slate-cs --test run` with `CS_RUN_REQUIRE_QEMU=1`, which turns a skip into a failure, so every PR boots it. Another test there kills `cs` outright once QEMU has started and checks that QEMU is gone and the next run removes the directory (Windows and Linux).

### Examples

`examples/hello-console` and `examples/hello-window` (#455) are apps outside the workspace (the root `Cargo.toml` excludes `examples`), built the way a third party's are. Each is exactly what `cs new <name> [--window] --sdk .. --relative` writes in `examples/`, plus a README; `cargo test -p clean-slate-cs` (`cs/tests/examples.rs`) fails when a template and its example differ. PR checks build both with `cs build`, check their formatting, lint them for the target and run the windowed app's host tests, so a `runtime` change that breaks an item they use fails the check.

### The windowed example

`examples/hello-window` opens one window, draws a line of text in it, and exits when the window's close control is used. It has not run in Clean-Slate yet: an installed app starts as a console program, so `cs run` refuses windowed apps ([cs run](#cs-run-454)); its window logic runs on the host, against the runtime's fake kernel.

- **Manifest.** `window = true` makes `cs build` link it at `DESKTOP_IMAGE_BASE` (`build.rs`: `Layout::Desktop.emit_linker_script()`). `GraphicsAppRole` is the grant that lets it connect to the compositor, `Console` gives it console lines, and `heap-pages = 16` is one heap chunk, which also makes `cs build` compile `alloc`.
- **Entry and launch page** (`src/main.rs`). `entry!(main)` with `main(page: &DesktopLaunchPage) -> u32`: a desktop app is started with the desktop launch page, whose `graphics_resource_id` names the compositor port it may connect to and whose console handle `entry!` keeps for `start::console()` and panic lines. The return value is the exit code: 0 after a close, 1 when the window could not be shown or the compositor went away, with one console line saying why.
- **Heap.** `#[global_allocator] static HEAP: RuntimeHeap = RuntimeHeap::new();` takes pages from the kernel up to the budget. `#[alloc_error_handler]` hands a refused allocation to `heap::exit_out_of_memory`, as in [Heap budget](#heap-budget). That attribute needs `#![feature(alloc_error_handler)]`, which the pinned stable toolchain accepts under `RUSTC_BOOTSTRAP=1`, set by `cs build` for `-Z build-std` already; neither it nor the allocator needs `unsafe`, so the crate keeps `#![forbid(unsafe_code)]`. The window's text (`greeting`) is a `String` on this heap.
- **Connecting** (`src/lib.rs`). `CompositorClient::<_, 1>::connect(Kernel, page.graphics_resource_id)` opens the port connection with one buffer slot. `run` allocates and maps the pixel buffer (`client.allocate(0, layout.byte_len())`, an `Xrgb8888` `BufferLayout` of the window's size), then sends `Hello`.
- **The event loop.** `run` waits in `client.next_event(Wait::FOREVER)` and answers each event, one step of the protocol at a time: `Welcome` → `RegisterBuffer` (the buffer's capability travels with it); `BufferRegistered` → `CreateSurface`; `SurfaceCreated` → `AssignRole(Toplevel)` and `CreateWindow`; `WindowCreated` is kept; later `Configure`s are acknowledged with `AckConfigure`. An `Error` before the window is shown ends the app (`Failure::Refused`), and a compositor that exits is `Error::Gone` (`Failure::Kernel`).
- **Drawing.** On the first `Configure`, `draw` paints the buffer through a `raster::Canvas`: the `ui` theme's surface colour (`CLEAN_SLATE_DARK.palette.surface`) and the text in its primary text colour with the theme's font. Then `Attach`, `Commit` carrying the configure's serial, `SetTitle`, `SetSizeLimits` (min and max the same: the window keeps its size) and `Show`. The buffer is drawn once and stays attached, so there is no frame loop; an app whose content changes paints into a buffer the compositor has released (`BufferReleased`) and commits it with `Damage`, as the playground does with two buffers.
- **Exit.** `CloseRequested` → `DestroyWindow`, `DestroySurface`, `UnregisterBuffer`, and `run` returns `Ok(())`. `main` then calls `client.shut_down()`, which closes the connection and releases the buffer, and returns 0.
- **Tests.** `cargo test` in the app runs `src/lib.rs`'s tests on the host (the binary has `test = false`: start-up is for the target). They queue the compositor's side of the conversation on `clean_slate_runtime::fake::FakeKernel`, run `run`, and check the requests it sent, the serial its commit acknowledged, that the text was drawn and that the buffer was released; and that a compositor that exits ends the app with `Error::Gone`.

Not available yet, and planned:

```text
cs test
cs package
cs install
cs deploy
cs debug
cs audit
cs capabilities
cs trace
```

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

The shipped rows give the desktop shell and the playground 32 pages, two chunks for a window list and little else. The terminal gets 768 pages (3 MiB) for 1,000 rows of scrollback: about 1 MiB of rows, plus 0.75 MiB while the last growth copies, plus a chunk. The native shell (#388) also gets 768 pages: its file commands (#390) hold a whole file of up to 1 MiB, as `cat` output or a `>` redirection's capture, about 1.5 MiB at the peak while the last growth copies. The Documents app (#415) gets 1,152 pages (4.5 MiB): the text editor's arena for a 1 MiB document (about 1.52 MiB, `ui::editor::Limits::DOCUMENT`, of which 128 KiB is the proportional view's wrap cache, #471), the file being opened (up to 1 MiB) and, for a file that is not UTF-8, its lossy copy (up to 1 MiB, plus the 0.5 MiB it held while its last growth copied) while the read buffer is still held: about 4.02 MiB at the peak, plus a chunk. The fonts cost no heap: the text strikes are read-only data in the image.

When the heap refuses an allocation, what happens depends on how the app asked:

- A fallible request (`try_reserve`, `try_reserve_exact`) gets an error and the app decides. The terminal reuses its oldest scrollback row instead of growing, so a full budget costs history, not the window.
- Anything else ends in the app's `#[alloc_error_handler]`. Call `clean_slate_runtime::heap::exit_out_of_memory` there. It writes one console line, `<tag> exit reason=out-of-memory bytes=N pages=USED/BUDGET`, and exits normally, so the row's restart policy starts a fresh instance. An app on `entry!` passes the launch page's console with `clean_slate_runtime::start::console()`, as the playground does. The binary is built with `-Z build-std=core,alloc,compiler_builtins`.

### Text and image size

The `ui` crate's proportional text draws from six pre-rasterised Noto Sans strikes (13, 26 and 39 px, regular and bold; [GRAPHICS.md](GRAPHICS.md#linked-strikes-515)) that are read-only data in the image, about 337 KB together. Which ones an image links is a build-time choice (#515): `ui` has a Cargo feature per strike, and an app turns the default (all six) off and names the ones it draws:

```toml
clean-slate-ui = { path = "../ui", default-features = false, features = ["font-13", "font-13-bold"] }
```

- Name the sizes your roles use: `font-13` for body, label and caption text, `font-13-bold` for headings (and widgets' titles), `font-26` for `Title`, `font-39` for `Display`, and `-bold` for a strong style at 26 or 39 px. The 13 px pair is about 31 KB; 26 px adds 48 to 52 KB a weight and 39 px 98 to 108 KB.
- Text the app only ever writes in ASCII (a fixed headline, a number) can take the strike's ASCII subset instead, `font-<px>[-bold]-ascii`: printable ASCII and `…`, identical pixels for those characters, 4 to 27 KB. Any other character in it draws as the replacement glyph, so do not use a subset for text a user or another app supplies.
- A size the app draws but did not name fails a debug assertion in host tests, and a release image draws it in the fixed-width face at that size: visibly wrong, never misplaced. Add the feature.
- `cs new --window` names the 13 px pair. In-tree images name theirs in their own `Cargo.toml`, each with a comment saying why; `cargo xtask build` and the PR checks build each image with `-p`, so an image gets exactly its own features (a workspace-wide build or a host test that pulls in other crates can link more, which changes size, not pixels).
- The image-size cost of each strike is the same in every app: images do not share it yet.

### Reference app: Documents

`documents/` (#415, epic #412) is the reference native GUI app. Read it for the whole shape of one:

- **Manifest row** (`DOCUMENTS_SERVICE_SPEC`): `Console`, `GraphicsAppRole`, `DocumentsDirectory` and `AppState`, nothing else. The directory grant (#414) puts a `READ | WRITE | DIRECTORY` handle on the Documents folder alone into the launch page (`DesktopLaunchPage::home`), so the app cannot list or open the rest of home; `AppState` (#464) adds its own state directory (`DesktopLaunchPage::app_state`), where it keeps the last open document's name. It holds no network grant, and its launch audit says so (`matches-manifest=1`). It is `Start::OnRequest`: the rail starts it.
- **Library and binary**: everything but the launch page is a `no_std` library with host tests (`app`, `store`, `document`, `render`, `session`, and `run`, the loop that waits on the work set and passes events in); `src/bin/documents.rs` only reads the launch page, opens the folder and the last document, connects, and logs why the app ended. Storage goes through a `Store` trait, so tests run it against an in-memory store (`mem`) and the runtime's fake object store.
- **UI**: the `ui` crate's tokens, widgets and the text editor (#413), all in the proportional body face with measured layout (#471): the file list fits names by measured width beside their right-aligned sizes, the title bar's dirty dot follows the measured title (`render::dirty_dot_rect`), and the editor soft-wraps long lines at word boundaries while the status line's `Ln, Col` stays logical. Reference renders (`reference.rs`, `examples/render_reference.rs`, `docs/design/m10-documents-*.png`, including a wrapped paragraph with a selection) and point probes check the layout.
- **Not losing work**: a failed save (`ENOSPC`, `EIO`) keeps the buffer dirty and leaves the file exactly as it was, whatever is committed after it (#573, above: the text goes to `.documents-saving`, which the app never lists, and is renamed over the file); a save whose last commit the store could not confirm says so (`Save not confirmed`: the file has its old text or all of the new); switching files, New and the window's close control ask to save, discard or cancel; the stop notice (#374) saves a dirty buffer to `<name>.unsaved` instead of blocking the system stop. So does the loss of the window (#823, `documents/src/run.rs`): when the compositor ends or closes the connection, or the app can no longer draw or wait, the app closes its connection, saves the buffer as at a stop and ends with its usual exit line. It gives itself 10 s, since only a stop sets the app a time to end by; the deadline of a stop asked for before the loss or during the save counts from then on. A save that fails there for another reason than a busy queue, as when the storage service crashes during it, is made once more from the start if more than 1.5 s are left, unless the text was kept or may have been saved; only the second failure is logged, and the first try can leave an empty `recovered-save` in the list. A stop has no time for that and makes one try. Until the app has ended, a click on Documents in the rail does nothing: one instance runs at a time. Nothing is saved when nothing is unsaved, or when the person chose Discard and the window went while it was closing. What was typed and had not reached the app is lost. A later rescue of the same file replaces its earlier `<name>.unsaved`; and the next start opens the file as it was last saved, with the rescued text beside it as a row in the list and nothing else said of it. Saves go to storage in pieces of 128 KiB through one shared buffer, allocated when the window is set up (#823): 1 MiB is 13 requests. When no buffer is free the app writes 512 bytes a request and asks for a buffer again at the next save. In a rescue, a request that the busy storage queue refuses (`EAGAIN`, so nothing was queued) is sent again every 1 ms, asleep in between, and no request that failed otherwise is (`documents/src/stop.rs`): until 400 ms before the deadline (the one `process::stop_requested` gives once a stop is asked for), 200 ms before it for the rename, and 50 ms before it for what follows a failure. A rescue that wrote the whole text and could not give it its name keeps it: it commits the temporary file, and the next start shows it as `recovered-save`, as below (`error op=recover kept=recovered-save bytes=N`; the number is added at that start when the name is taken). It is not shown when all nine `recovered-save` names are taken (it then stays as it is until one of them is deleted) or when the folder holds more files than the list shows; and when a crash of the storage service lost staged text of the save, the text is not said to be kept (#826): the commit fails, and a `recovered-save` without the text may appear at the next start: empty, or, when another program committed during the save, holding zeros or part of the text with zeros after it. An error the kernel still owes Documents for an earlier crash is taken before the rescue begins, by one commit whose answer is ignored (`DocStore::take_old_refusal`; not sent when less than 1.5 s is left, and not again when the queue is busy). A rescue given up on during its writes removes the temporary file. This makes a rescue beside busy programs likely, not certain: beside two that never pause a save can still fail, and the file is then as it was. That removal is best effort: a temporary file left, which can then hold part of the text, is kept at the next start as well, and for a file from elsewhere an empty `<name>.other.unsaved` can be left too. Before a stop a refused save fails at once and says that storage is busy. A file of the save's name (`.documents-saving`) found when Documents starts or at a save is kept as `recovered-save` (numbered `recovered-save-2` to `-9` when taken), never deleted (#622). A delete that storage refuses for space leaves the file listed and open, and says so: `Not enough free space to complete deletion. The file has been kept.`, in place of `Ln, Col` until the next edit, cursor move, notice or file (#723).
- **Files from elsewhere** (#460), through the file picker (#458), with no grant added to the row: **Open other** (Ctrl+O) opens a file the person picks anywhere in home, and **Save copy** (Ctrl+Shift+S) writes the buffer to a new file the person names; the open file stays open. The store reaches a picked file only after `runtime::picker::verified_file` accepts its handle, each time. A pick to open hands over a read-only handle, so a file opened from elsewhere is never saved in place: it has no row in the list, the title bar says `from elsewhere`, Save, Rename and Delete are off, and Ctrl+S says to use Save copy. It can be edited; a copy of it is where its changes are kept, so after one it counts as saved and the status line says the changes are in the copy and the original is unchanged (a Documents file stays dirty after a copy until Save writes Documents). Switching away from it changed asks Save copy, Discard or Cancel. Unsaved changes are asked about once a file to open is picked, so cancelling the picker changes nothing; a Save on that question that fails keeps the question up, with the picked file still waiting behind it. A picked file over the editor's limits or not UTF-8 opens read-only as a Documents file does (its length is not known, so one byte more than 1 MiB is read), and a read-only file is not copied, since the editor shows only part of it. Busy, unavailable, cancelled and failed picks say so on the status line. A handle revoked by a picker restart is an error that keeps the text: pick again. A copy that fails keeps the text too. The copy reserves the new file's whole length first, so running out of space stages nothing; a later failure makes the store truncate the new file to empty and commit, because the store has one commit point: what a failed copy staged would otherwise be made durable by the next commit of any app. The status line says the file is left empty. If that cleanup fails as well (the handle was revoked between the two), part of the text may stay staged and the next commit makes it durable; Documents cannot prevent that, so the status line says the file may hold part of it. A failed Save stages nothing in the file it saves (above), so a copy's cleanup commit never makes a failed Save durable. While a pick is open the app takes no command, so a copy writes the text it was asked for; Esc stops waiting (for a picker that does not answer), and the window's close question can still be answered, which drops the wait when the window closes. Each pick has its own serial (#572), and only the answer quoting the one waited on is taken: an answer that comes after the wait was dropped is ignored even when a new pick of the same kind is waiting by then, a `Cancelled`, `Busy` or `Failed` from it included, and the new pick's own answer is taken. A file such a late answer picked is released: the app drops its capability at once (`pick outcome=stale`). If it was a save, the new empty file the person named stays in home. At a stop, or when the window is lost (#823), a changed file from elsewhere is kept in Documents as the first free `<name>.other.unsaved`, `<name>.other2.unsaved`, ... (cut to 27 bytes at a character boundary), made with `create`, so it never overwrites another file, `<name>.unsaved` drafts of Documents' own files included; a file made whose write then fails is removed again, so the next stop reuses its name, unless the store could not confirm the write: the file may then hold the whole text, so it is kept (#822). The store decides whether there is room, as for Documents' own recovery (the folder takes files past the 15 the app lists): only when it refuses the new file for space is nothing written, and that text is lost, since the app has nowhere else to put it. A picked name is kept whole (up to 32 bytes) in the title, the question and the notices.
- **Console lines** in the `[DOC ]` tag (`ready files=N`, `open`, `saved`, `error op=… status=…`, `stop saved=N`; for picks `pick outcome=…`, `pick abandoned`, `open-other bytes=N`, `saved-copy bytes=N`, and at a stop or a lost window `saved-other bytes=N` or `error op=recover-other status=…` (or `kept=recovered-save bytes=N`), never a picked file's name), each within one 64-byte console message, are what lanes read.
- **End to end**: `cargo xtask test-system-documents` (#416) drives it from the rail like a person would: New, typed text, Ctrl-S, a reboot, reopening, a draft left unsaved at Shutdown and found again as `<name>.unsaved`, and a line left unsaved when the compositor is made to fault, which the shell then reads from the file it was saved to. It also checks that the app lists only its folder while the shell has a file elsewhere in home, and compares the window with the host render of the same steps ([DEVELOPMENT.md](DEVELOPMENT.md)).

### Settings (#473)

`settings/` is built like Documents: a host-tested `no_std` library (`record`, `store`, `app`, `render`, `session`, `apply`, `reference`) and a thin binary, `src/bin/settings.rs`. Three pages, each a list of options; a click, or Enter or Space on the option the arrow keys move to (Tab changes page), applies the option at once and saves it:

- **Keyboard**: the four layout tables (#470). Sends `SetKeyboardLayout`; a refusal puts the previous layout back.
- **Display**: the sizes the output offers, from `ListDisplayModes`, two to a row; a size the display cannot set is shown and cannot be chosen. Sends `SetDisplayMode`. When the `OutputChanged` for it arrives, a card asks "Keep this display mode?" with a countdown of `app::CONFIRM_NS` (15 s, on the monotonic clock): Enter or Keep keeps it and saves it; Escape, Revert or the countdown running out sends the previous size back and saves nothing. While it asks, only its two buttons and Enter and Escape act, and another size waits until it is kept or reverted. Enter and Keep are armed only `app::CONFIRM_ARM_NS` (1 s) after the card appears, judged by the press's own event time, and a key repeat never keeps; Escape and Revert act at once. A revert the compositor refuses is sent again once a second, `app::REVERT_ATTEMPTS` (5) times in all, then the page says it could not go back. Closing the window, the stop notice, or a monotonic clock that cannot be read sends the previous size back first (best effort, unanswered); a crash leaves the unkept size until the next change or restart, when the boot instance re-applies only what was saved. So the record, and the boot instance that re-applies it, only ever holds a size a person kept while seeing it: a size the device lists but the screen cannot show comes back by itself.
- **Text size**: Standard (13 px) or Large (26 px), one step per `ui` strike: every text role in the Settings window is drawn one strike larger (`render::scaled`). Only the Settings window honours it today. Every other app links only the strikes it draws (#515), mostly the 13 px pair, and reads no shared setting, so honouring it would mean relinking each app with the 26 px strikes and giving it a read path to the choice; the page says that other apps stay at 13 px. The 39 px strike is not offered: a settings page has no room for it.

**Where the choices live.** `settings` in the app's own state directory (#464), a few `key=value` lines (`layout=de`, `display=1024x768`, `text=large`), at most 96 bytes. `record::Settings::decode` treats the bytes as untrusted: a longer file is ignored whole, and a line it does not understand leaves that choice at its default (`src=damaged` on the state line).

**At boot.** The layout and the display size must be in force after a reboot even if Settings is never opened. The Settings image runs a second time at boot as the `settings-apply` row: `Start::AtBootOnce` (#568), after the compositor and storage, with `GraphicsAppRole`, `GraphicsSettings` and `Grant::SettingsReader`, root `READ | DIRECTORY` (never `WRITE`) on the Settings row's state directory alone, written into the launch page's directory fields. Its page has no state directory of its own, which is how the binary knows to apply rather than open a window. It reads the record, sends the layout and the size, waits for the compositor's answer to a `ListDisplayModes` (so both were handled), at most `apply::BOOT_APPLY_TIMEOUT_NS` (5 s), logs `[SET ] boot kb=… mode=… text=… applied` (or `timed-out`), closes its connection, reports ready and exits with code 0 (`[SET ] boot exit reason=done`). As a one-shot row it then counts as done (`[INIT] service=21256 done gen=1`, and `done=1` in the settle line), holds no process slot and, with its capabilities revoked at exit, no `GFX_SETTINGS`: after boot only an open Settings window holds that right. Why this and not the compositor or the shell reading the record: either would have to depend on storage, so a storage service that never comes up would take the display or the rail with it; here it leaves one row down and the desktop on the compositor's defaults. The component that applies the choices cannot change them, and the Settings window holds nothing beyond its own controls and its own directory. Known gap: a compositor restart brings back its defaults until the next boot or the next choice in Settings.

**Manifest rows** (`SETTINGS_SERVICE_SPEC`, `SETTINGS_APPLY_SERVICE_SPEC`): `Console`, `GraphicsAppRole` with `GraphicsSettings`, and `AppState` (the window) or `SettingsReader` (the boot instance). No network, no home, no Documents. Their launch audits count the graphics record under `gfx-settings`. Both run on the default desktop (`q0`, `q1`), the window as `0x5307` on the rail and the boot instance as `0x5308`; the bare desktop has neither.

**Console lines** in the `[SET ]` tag: `state kb=us mode=- text=standard src=restored|none|damaged|off`, `ready page=keyboard`, `kb=de`, `mode=1024x768 asked`, `mode=1024x768 applied`, `mode=1024x768 kept`, `mode=1280x800 reverting reason=timeout|escape|button|close|stop|clock`, `mode=1280x800 reverted`, `text=large`, `saved kb=… mode=… text=…`, refusals (`kb refused code=N`, `mode refused code=N`, `mode=1280x800 revert refused code=N retrying|gave-up`), and from the boot instance `boot src=none` or `boot kb=… mode=… text=… applied|refused|timed-out [kb] [mode]`. Reference renders: `docs/design/m10-settings-{keyboard,display,text,confirm}.png` (`cargo run -p clean-slate-settings --example render_reference -- docs/design`).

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

An app is written against these crates. The template `cs new` writes depends on the first three; `--window` adds `graphics`, `raster` and `ui`.

- **`clean-slate-runtime`** (`runtime/`): the application API. Start-up (`entry!`), the one error type, the console, the heap, ports and work sets, the compositor client, the clocks, storage, the network client and processes. Each module says in its documentation whether it is stable or unstable (#452), and the crate documentation has the whole table; `cargo doc -p clean-slate-runtime --no-deps --open` shows it. Its feature `fake` is a host stand-in for the kernel, for an app's host tests.
- **`clean-slate-native-abi`** (`native-abi/`): the wire types the runtime's calls carry: launch pages (`ProgramLaunchPage`, `DesktopLaunchPage`), spawn grants, console and directory limits, statuses (`Status::name()`). An app reads its launch page from here; it does not issue the calls this crate numbers.
- **`clean-slate-sdk-build`** (`sdk-build/`, #451), a build dependency: the build recipe (`NativeBuild`), the linker layout an app's `build.rs` emits (`Layout::Program` or `Layout::Desktop`) and the ELF-to-image step (`image::materialize_elf_image`).
- **`clean-slate-graphics`** (`graphics/`): the compositor protocol's requests and events, geometry, pixel formats and buffer layouts, which `runtime::compositor::CompositorClient` sends and decodes.
- **`clean-slate-raster`** (`raster/`): the software rasterizer and text, drawing into a buffer a `graphics` layout describes.
- **`clean-slate-ui`** (`ui/`): the design system: tokens (`CLEAN_SLATE_DARK`), quality tiers, widgets, the text editor and window chrome, drawn with `raster`. `no_std` and allocation-free.
- **`cs`** (`cs/`, #453): the host tool, not a dependency. `cs new` writes an app, `cs build` builds it with `sdk-build`, `cs run` boots a guest with it, `cs doctor` checks the toolchain ([CLI/SDK experience](#clisdk-experience)).

There is no separate files, network or IPC crate: those clients are modules of `runtime` (`storage`, `net`, `port`).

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

The contract an app is written against is the Rust API of `runtime` and the types it takes from `native-abi` and `graphics`, not the syscalls underneath. Syscall numbers, argument layouts and kernel object layouts are the kernel's and change with it; `runtime` absorbs that.

`runtime` marks every module stable or unstable (#452):

- **Stable**, what an app may rely on: `entry!` and `start`, `Error`, `Kernel` and the `Syscalls` trait (as the value passed to clients and the trait a test fake implements), `console::Console` and `ConsoleStream`, `heap::RuntimeHeap` and `exit_out_of_memory`, `port` (`Connection`, `Wait`, `Deadline`, `WorkSet`, `now`), `compositor`, `clock`, `storage` (`Directory`, `Entry`, `Object`, `app_state`), `net` (`resolve`, `TcpStream`, `TcpListener`, `UdpSocket`, `tls_exchange`) and `process`.
- **Unstable but public**, used by first-party programs and documented as unstable: calling `Syscalls::syscall` with a number, `buffer`, `resources`, `ledger`, `net::app_stats`, the heap's parts, the console capture calls and `LiveConsoleStream`, storage's shared-buffer transfers, and the `fake` feature's test helpers.
- **Behind the `unstable` feature**, for first-party services only: `sys::raw_syscall`, `port::Server` (the serving end of a port), `console::ConsoleFrontEnd` (the terminal's end of the console session), `health` (the service health report) and `launcher` (asking init to start a row or stop the system). The supervisor, the console service, the terminal, the desktop shell and the native shell enable it. The sample apps, the `cs` templates, `programs/` and Documents build without it.

`cargo doc -p clean-slate-runtime --no-deps` builds with `RUSTDOCFLAGS="-D warnings"` on PR checks, and the crate warns on a public item without documentation.

A language-neutral ABI under the Rust bindings, so the ecosystem is not tied to one language, is later work (bindings for C or other languages are outside epic #450).

## Application packages

A native app on disk is one `.csapp` file (#445, epic #443). The `package/` crate (`clean-slate-package`) defines it: `Package::parse` checks a whole file and returns a view that borrows it, and `encode` (feature `alloc`) writes one. `cargo xtask package <app> [--out <path>]` builds the app's ELF as the embedded rows are built, turns it into the image the kernel loads with the same `sdk-build` step the kernel and `cs build` use (`image::materialize_elf_image`), writes `target/packages/<app>.csapp` and parses it back. Today it knows `hello` and `greeter` (`programs/`; `greeter` is the sample app `test-system-apps` installs, #449, in no program table); another app is a row in `xtask/src/package.rs`. The native shell installs a package (#447) and the kernel starts it (#446), as described below.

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

### Starting an installed app (#446)

An installed app is two files in the apps folder (`native_abi::apps`, #447): its package `NAME.csapp` and its install record `NAME.app`. Syscall 30 starts it by name when the program table has no program of that name; built-ins are always found first. The kernel reads the folder itself through the storage service, with no capability of the caller's (the caller needs only the spawn grant, never the installer grant): its requests name the apps folder as their directory, so the service serves a store id only inside it, they only look up, list and read, they leave no privacy-ledger record, and no object syscall can poll them (a caller's poll of their ids is answered as for an unknown id). It looks up and reads `NAME.app`, lists the folder (at most 6 pages) and reads every other `.app` file, then looks up and reads `NAME.csapp` once into kernel memory; those bytes are what it checks and what it maps. One such load runs at a time, system wide, with one set of buffers. A caller that finds the loader busy, or other callers already waiting for it, waits in line (#563): the loader goes to the first in line once it is free, so a caller starting installed apps in a loop asks again behind everyone who arrived during its load. At most 8 callers wait at once, at most 4 of them from one manifest row (`LOADER_QUEUE_MAX`, `LOADER_ROW_MAX`; one more gets `STATUS_EAGAIN`), and a caller waits 90 seconds (`LOADER_WAIT_NS`: a 10-second load for each of the 7 places that can be ahead of it and for the load in progress, and one more as slack), and never less than 2 seconds longer than the caller ahead of it, so at most 106 seconds, before its start ends with `STATUS_ETIMEDOUT`. Every START that returns without waiting gives up its place, a caller torn down while it waits leaves the line, a place still there a second past its deadline is taken away at the next turn (the caller right behind it wakes at that moment on its own to take it away, #561 review N2), and each place given up wakes the line so the next caller asks again at once. While it reads, the caller blocks; the kernel keeps the request it copied at the start and never reads it from user memory again. A caller that must not block asks with `START_QUEUED` instead (#578, `process::spawn_queued`): the kernel copies and checks the same registers and makes the same refusals and audit records. A refusal of START's first checks is the answer at once, with no ticket: an unknown grant bit, a malformed name or argument block, or both console stream grants named (`STATUS_EINVAL`), or a caller that may not spawn or names a grant it does not hold (`STATUS_EACCES`, audited). Otherwise it takes the same place in the line, but returns a ticket at once. It sets the ticket's work-set bit (`BIND_LOAD`) when a read of the load completes, when the load begins, when the storage service goes away and at the next deadline, and the caller takes each step with `LOAD_RESULT`, which never blocks and answers pending or what START would have; the child is started in that call, so it is the caller's own. One ticket per caller; at most 8 pending at once, 4 per manifest row, as the line holds. A ticket whose outcome is known but unread counts toward neither bound and holds no place; a caller torn down with a ticket loses it, its place and its load. When the loader is free and a queued start is first in line, its turn is kept for it and its caller is woken. The kept turn and the load share one load's time: the load must end 10 seconds after the loader freed, however late the caller took the turn, so one place holds the loader at most 10 seconds (and 1 more until its place is found stale), as `LOADER_WAIT_NS` counts it. The load begins in the caller's own `LOAD_RESULT`, which first checks again what a waiting START checks when it asks again: the caller may still pass on the grants it named, the child table has room, and the storage service is there. A turn not taken in time is taken away by the next caller that asks a second later (the kernel's timer wakes the waiting callers for it). That start ends with `STATUS_ETIMEDOUT` there and then, stops counting toward the bounds, and its caller reads the outcome from its next `LOAD_RESULT`. A load whose caller does not step it is ended at its deadline by the next caller that asks for the loader. The whole load must finish within 10 seconds (`STATUS_ETIMEDOUT`), and ends with `STATUS_EAGAIN` if the storage service goes away; either way the loader is freed and its request withdrawn.

It refuses the app unless, in this order: the record decodes and names the app asked for; the name is not reserved, no program-table program has it in any case, every other record could be read (a record removed since the listing counts as none), and no other record that decodes has the same program number or the same name in any case; the package is the length the record states; it parses (`Package::parse`); its SHA-256 is the one recorded; its manifest names the same app and asks for exactly the grants the record says it requested; every grant it asks for is allowed by the record and is installable (`Console`, `ConsoleClient`, `ConsoleSession`, `NetworkClient`, `Spawn`, and not both console kinds); it has no window, is linked at the program address and its image ends below its launch page, as a program-table image must; it asks for at most 256 heap pages (1 MiB) and 16 stack pages (64 KiB); no running program has its number under another name; and the caller holds every grant the app gets. A package over the memory limits is refused, not cut down. A record without a package, a damaged record, or a package without a record never runs.

Every refusal is audited once, charged to the caller, with the app's row-and-program word as its handle (`native_abi::spawn::package_refusal`): a grant the record does not allow or the caller does not hold is `grant-not-held` with the missing package grant bits as its count, and `STATUS_EACCES`; every other refusal is `invalid-request` with a code for the check as its count, and `STATUS_EINVAL` (`STATUS_EAGAIN` for a number in use by a running program). Another app's record that cannot be read refuses every installed app's start (`package_refusal::UNREADABLE`, `STATUS_EINVAL`); the kernel's log line names that app (`record-of=NAME`). A name with no record is `STATUS_ENOENT` and is not audited. When the storage service fails to look the record up, or has run since boot but is not running, whether the app is installed is not known: the start ends with `STATUS_EIO`, not audited. A corrupt or truncated package never faults the kernel.

An installed app gets exactly its manifest's grants and its manifest's heap pages as its memory budget. The grants the caller passes bound them (#448): every manifest grant must be one the caller holds and also named in its START, and one outside that refuses the start (`grant-not-held`, audited), never silently dropped. The native shell names every grant it may pass on for a name that is not reserved (only an installed app can have one), so what it starts is unchanged; the desktop shell names the console alone. It is given no directory: its launch page carries its pid, console line, grants and arguments only. It runs as its install record's program number under the caller's row. The kernel logs `[SPWN] start package=<name> program=<number> pid=<pid> parent=<pid> grants=<bits> matches-manifest=<0|1>`, comparing what the child holds with its manifest, and names it by its manifest's name. The `m10-spawn` lane writes the two files of five test apps into a store on the host. Since #563 the install record (version 2) carries the heap and stack pages the person installing approved, and the kernel refuses (and audits, `package_refusal::MEMORY_NOT_APPROVED`) a package whose manifest asks for more than its own record approved. A package changed after it was installed is refused before that, as not the installed package (its hash differs from the record's), so this refusal is for a record that approves less than its unchanged package asks for, which the installer never writes. A version 1 record, from before #563, approved no figure: it still starts, held to the installed-app caps (256 heap pages, 16 stack pages) alone, the only limit when it was installed. No new version 1 record can be written: the storage service refuses one in the apps folder, and the kernel takes no install report of one.


### Installed apps on the rail (#448)

The desktop shell shows each installed app on the rail after the built-in rows and starts it on a click. Its row holds two grants for it, neither of which installs or removes anything:

- `Grant::AppNames`: root `INSPECT | DIRECTORY` on the apps folder, in the launch page's apps fields. With it the shell lists the folder and looks up names, seeing names and lengths only. It has no `READ` and no `WRITE`, so the kernel refuses every read of a package's or a record's bytes, every write, truncate, create, rename, remove and folder open through it (`MissingRight`), and it lists and looks up in the folder itself only: a store id inside the folder, which a folder below it would have, is refused (`WrongResource`). Home's and Documents' names-only capabilities, the ledger's, are not held to their folder that way. Its listings are not ledgered, as the ledger's own name lookups are not (#509). Only the desktop shell image may hold it, and no image holds it beside `Grant::AppInstaller`. The shell's launch audit counts the record as `app-names=1`; the installer's record counts under `tmp-objects`, so a shell that gained more than names on the folder fails its audit.
- `Grant::NativeSpawn`: syscall 30, which finds the installed app after the program table and checks it as described under [Starting an installed app](#starting-an-installed-app-446). Its START names `Console` alone, and the kernel gives an installed app only manifest grants its starter both holds and names. So an app started from the rail gets the console line at most: one that asks for the spawn grant, a network client or a console stream is refused (`grant-not-held`, audited) and the shell prints `[SHELL] run NAME refused=access-denied`. Such an app is started from the native shell. The grant also lets the shell start the program table's programs, which it never does (their names are reserved and never shown).

**What the rail shows.** The shell treats every name and length in the listing as untrusted and shows `NAME` only when the loader could start it as far as names and lengths tell (`desktop-shell/src/installed.rs`): `NAME.app` is a file of exactly 128 bytes, `NAME.csapp` a file of 1 byte to 160 KiB, `NAME` is an installable name and not a reserved one, and no other record has the same name ignoring ASCII case. An empty record (an install still under way, or one that stopped part way) or a package without a record is not shown. A record that is there but does not decode is shown; the kernel refuses the start and audits it. Names are shown in ASCII case-insensitive order. An installed app is drawn as a built-in row is (its name with the first letter capitalised, under its initial), so it must not read as one: a name that begins with a built-in row's name, ignoring case, or whose caption cut to the rail's width reads the same as a row's (`documentary` and `documents` both read `Docume…`), is not shown. No installed app is shown until init's first listing of the built-in rows has ended, so none can take a built-in's slot or be compared with only some of the rows; if the launcher cannot be reached, the rail shows no installed apps. Two installed apps whose captions read the same, ignoring case, are both hidden, whichever the listing gives first. Look-alike letters are not handled: names are printable ASCII, and `l`, `I` and `1` or `O` and `0` can still make two different captions look alike. The reference renders `docs/design/m10-rail-installed-none.png`, `-one.png` and `-several.png` show the default desktop's rail with none, one and four installed (`cargo run -p clean-slate-desktop-shell --example render_rail_reference`).

**How many.** The rail has 8 app slots (`RAIL_APPS`). The built-in rows take theirs first, five on the default desktop, and installed apps fill the rest: three there. Apps past the last slot are not shown, and the shell prints `[SHELL] installed listed=N shown=M` whenever either count changes. They can still be started from the native shell.

**Noticing installs and removals.** There is no notification of a change to a folder, and the shell does not poll on a timer: each listing is an audited authorization and a kernel serial line, which a timer would add to an idle desktop forever. The shell lists the apps folder when it is ready, again each time the pointer comes onto the rail (at most once a second, `LIST_MIN_INTERVAL_NS`), and again when a start finds no app by that name. So an app installed or removed with `app install` or `app remove` appears on or leaves the rail as soon as the pointer comes onto the rail, without a restart of the shell, and before a click there can act on it. A listing reads a page of 8 names per request, at most 6 pages. Each poll of a page waits at most 20 ms; a page the storage service has not served by then is polled again, under the same request, every 250 ms up to 20 times, then at the next listing, so the shell never blocks on a stalled service for longer than one poll. After 3 failed listings in a row the shell stops listing and shows no installed apps until it restarts (`[SHELL] installed unavailable reason=list-failed`). The clock is read only when a listing is wanted or a retry is due; a failed read skips that listing (`reason=clock`), and the next visit of the pointer asks again.

**Starting, closing, starting again.** A click on an installed app that is not running starts it with syscall 30 (`[SHELL] rail run=NAME`, then `[SHELL] run NAME pid=PID`). The shell keeps the child's handle and binds its end to a work-set bit; when the child ends the shell reads its status (`[SHELL] ended NAME pid=PID exit=CODE`), which frees the kernel's child record, and the app shows as not running again, so the next click starts it again. While it runs it shows the running dot, its windows are the ones the compositor lists under its pid, a click focuses its window or restores a minimised one, and the minimised mark shows as for a built-in. A removed app's running child keeps running until it ends; it is not on the rail meanwhile. The apps the shell started are its children: they end when the shell does, as when the compositor restarts and the shell is started again. The shell never blocks while the kernel reads and checks the package (#578): a click asks for a queued start (`[SHELL] run NAME queued`), the rail shows the app as running and a click on it asks for nothing, and the shell goes on reading the compositor and its other connections; it takes each step of the start when the kernel sets the start's work-set bit, and prints `[SHELL] run NAME pid=PID` or `refused=STATUS` when the kernel answers. That covers a long load and a wait in the loader's line behind another caller's (up to 106 s, `LOADER_WAIT_NS`) alike. Before #578 the shell blocked in syscall 30, and a shell that stops reading is disconnected once its events back up (after 65 pointer moves, about 110 ms: the port queue holds 64 events, then the 9th stalled flush, 16 ms apart, ends the connection), which ended every app it started; the compositor end-to-end test now shows the shell serving 1,000 pointer moves and over a minute of a load that has not ended. The kernel holds one queued start per process, so a click on another installed app while one is starting is refused (`refused=would-block`).

**Whose app it is.** An installed app runs under the row of the process that started it (`native_abi::spawn::app_with_program`): started from the rail it is the desktop shell's row with the app's program number, started from the native shell it is that shell's row with the same number. The audit log and the privacy ledger therefore file the two as two apps.

`test-system-apps` ([#449](https://github.com/DotNetGeek1/clean-slate/issues/449), see [DEVELOPMENT.md](DEVELOPMENT.md)) exercises this on the default image: it installs the `greeter` sample app from the native shell, starts it from the rail with a queued start (`run greeter queued`, then its pid; the console alone, exit 0), restarts the machine and starts it again, has the kernel refuse a second package whose record denies a grant it asks for (queued, then `refused=access-denied`), and removes the first, which leaves the rail once the pointer comes back onto it. When a listing adds or removes an app under a resting pointer, the rail works out the hovered slot again from where the pointer is ([#593](https://github.com/DotNetGeek1/clean-slate/issues/593)), so a click with no move acts on what is under it; a press held while a listing changes the app in that slot is dropped, so a release never starts an app other than the one pressed. The lane clicks where the pointer already rests. The caption rules and a click while a start is pending (`refused=would-block`) are host-tested only (`desktop-shell` unit tests, the compositor end-to-end test with a stand-in window, and the kernel's `the_rails_names_only_apps_capability_lists_and_does_nothing_else`). Installed apps cannot open a window yet: syscall 30 starts console programs only (#446), so an installed app's window list on the rail is exercised with a stand-in.

### Installing a package

Installed packages live in the **apps folder**, the store folder `apps` in the store's root (fixed id `0x50_0000`, `clean_slate_native_abi::apps::APPS_DIRECTORY_ID`). The storage service makes it when it starts and keeps it as it keeps home: it is never removed, renamed or shadowed, and it holds at most 16 apps, 33 objects (a package and a record per app, and the program mark) and 160 KiB (`APPS_MAX_BYTES`, taken from the live-byte budget beside home, whose limit #447 lowered from 1.25 MiB to 1.125 MiB). A store written before #447 may hold up to the old 1.25 MiB in home; the apps folder then grows only into what home leaves of their shared 1.28 MiB, so packages never take the room the system keeps for the audit store and app state. Only `Grant::AppInstaller` gives a capability that reads or writes in it, root `READ | WRITE | DIRECTORY` in the launch page's `apps_handle` and `apps_directory_id`; the two native shell rows hold it and no app row does. The grant cannot be passed to a spawned program, and a package cannot ask for it. The desktop shell's `Grant::AppNames` (#448) gives a names-only capability on it instead, described under [Installed apps on the rail](#installed-apps-on-the-rail-448). A home capability, or a folder handle opened under home, reaches nothing in the apps folder: the kernel refuses its fixed id under any other capability, and the storage service serves a store id only inside the folder of the capability a request came through. The folder is ledgered, so installs and removals show in the privacy ledger as the shell's file accesses, named `apps/NAME.app` and `apps/NAME.csapp` (#561). The decision itself is on record too (#561): when a write completes `NAME.app` with a whole install record for `NAME`, or a removal takes one away, the storage service reports it (`apps::OBJECT_SUBOP_RECORD_APP`) and the kernel, after checking the request came through the apps folder's capability and decoding the record itself, writes an install or removal audit record charged to the shell: program number, requested and allowed grants, approved memory, the first 8 bytes of the package hash, and the name (`apps::AppAudit`, `apps::app_audit_words`). The audit service prints it as `install 32768 allow=0x2 sha=…` and `appname @0 greeter`, and the ledger names the installed program from it (`nsh > greeter`). So that every record the folder holds is one the kernel reported, the storage service refuses, through the apps folder's capability, every change to a `NAME.app` file it could not report as one install or one removal: a `.app` file may be created empty (at most 16 of them, `APPS_MAX_INSTALLED`), written once with one whole version 2 record naming its app and no reserved name, truncated only to its own length, and removed; any other write, truncate, delete by id or rename from or to a `.app` name is refused, and so is making a folder in the apps folder, which stays flat. Two limits remain: a removal commits before it is reported, so a storage service that dies between the two leaves a removal with no record; and a record that cannot be read back when it is removed is removed without one.

The native shell's `app` command:

- `app inspect FILE` reads `FILE` from home (`name` or `Folder/name`), checks it with `Package::parse`, and prints its name, version, the grants it asks for, its SHA-256, the heap and stack pages it asks for (#563), and the commands that install it pinned to that hash: for a package that asks for grants, one with `--allow none` and one allowing every grant it asks for, so the choice is the person's. A file name that is not a plain word is single-quoted in them, and one with a control byte gets no command; every file name the command echoes shows such bytes as `\xNN`. It writes nothing, and needs no installer grant.
- `app install FILE [--allow GRANT,...|none] [--sha256 HEX]` prints the same name, version, grants and SHA-256, then copies the package into the apps folder with an install record. The person installing decides each grant with `--allow`: the listed grants are allowed, the rest are denied, `--allow none` denies all. A package that asks for grants is refused without `--allow`, and the refusal prints the same two commands, pinned to the hash just shown, so nothing is allowed by default and there is no prompt for a lane to answer. `--sha256` pins the package that was inspected: a file whose hash differs is refused (`package changed: hash mismatch`). Only the grants a program can be started with may ever be allowed: `Console`, `ConsoleClient`, `ConsoleSession`, `NetworkClient` and `Spawn` (`INSTALLABLE_GRANTS`, the `SpawnGrants` set). A package asking for any other grant is refused whatever `--allow` says, and so is `--allow` naming a grant the package does not ask for. So is a package asking for more than 256 heap pages or 16 stack pages (`APPROVED_HEAP_PAGES_MAX`, `APPROVED_STACK_PAGES_MAX`); the record approves exactly the memory the package asks for, printed above it (#563).
- `app list [-v]` prints each app's name, version, program number and the first 16 hex digits of its SHA-256 (all 64 with `-v`), then its allowed and denied grants and its approved memory (`not recorded` for a version 1 record). An app is listed as installed only when its record decodes and its package is there with the record's length and hash; anything else under a name is listed as `damaged` with the reason (an empty or damaged record, a missing, shortened or changed package, a package without a record). It reads every record and package, at most 160 KiB; since the folder is ledgered, the storage service records a read of the folder and of each file for the shell (one ledger entry per file per boot; repeats are counted and reported at most every 10 s).
- `app remove NAME` deletes the record, then the package. It also clears whatever an unfinished install left under the name.

**Names.** An app's name is a program name of at most 26 bytes without `/` (`APP_NAME_MAX`), never one the system already shows for something else (`apps::RESERVED_APP_NAMES`: the program table's `hello` and `hostile`, every manifest row's and image's name as `ps`, `apps`, init and the ledger show them, `init` and `kernel`; `service-fixtures` tests that every shipped name is in the list), and never one the apps folder already holds, compared ignoring ASCII case (`apps::app_name_free`, which the launch path, #446, applies too). So a name in `ps` or the ledger names one program. Updates are later work: an installed name is removed before it is installed again.

**Files and order.** For app `NAME` the folder holds `NAME.csapp`, the package as installed, and `NAME.app`, its install record; the folder also holds `programs.next`, the program mark. An install takes four steps, each committed before the next: it claims the name by creating `NAME.app` empty (a name another install claimed first refuses it, so of two shells installing one name only one gets on); it takes a program number and writes the mark past it; it writes `NAME.csapp`; it writes the record's bytes. Removing deletes `NAME.app`, then `NAME.csapp`; the mark stays. An app is installed when `NAME.app` decodes and `NAME.csapp` is there with the record's length and SHA-256. A crash between steps leaves the name held by an empty record or a package without a record (listed as damaged; the name is refused until `app remove` clears it) and at worst a skipped number. Once its record is written an install lists the folder again: if another shell took a name equal to its own but for case, or the same number, at the same time, it backs out and says so, so at most one of them stays. A back-out that cannot remove a file says which file is left and how to remove it.

**Program numbers are never reused on a store.** Each install takes the number after the highest ever given, from `0x8000` (`PROGRAM_INSTALLED_MIN`, one above the program table's range): the mark's value, or one past the highest number in any record if that is higher (a missing or damaged mark). The mark is written before the record, so a crash can skip a number but never give one twice, and a removed app's number is never given to another app, so a number names one program for the life of the ledger (`native-abi/src/spawn.rs`). The installer reads the mark again once it has claimed the name and right before writing it, and never writes a mark lower than the one on the store, so a shell that listed the folder before another shell's installs does not move it back. Numbers run from `0x8000` to `0xFFFF`: 32,768 installs over the store's life, and a reinstall of a removed name takes a new number. Once `0xFFFF` has been given, no app can be installed on that store, and `app install` says so.

The program mark is 16 bytes, little-endian (`clean_slate_native_abi::apps::ProgramMark`): magic `CSAPPNXT` (0..8), format version `1` (8), three reserved zero bytes (9..12), and the next number to give (`u32`, 12..16), `0x8000` to `0x1_0000` (every number given). Anything else does not decode and counts as a missing mark.

The install record is 128 bytes, little-endian (`clean_slate_native_abi::apps::InstallRecord`):

| Bytes | Field |
|---|---|
| 0..8 | magic `CSAPPREC` |
| 8 | format version: `2` (written since #563), or `1` (read) |
| 9 | name length, 1 to 26 |
| 10..12 | program number (`u16`), `0x8000` or above |
| 12..18 | the app's version: major, minor, patch (`u16` each) |
| 18..24 | reserved, zero |
| 24..32 | requested grants (`u64`): bit `n` is package grant id `n` |
| 32..40 | allowed grants (`u64`): a subset of the requested ones and of the installable ones |
| 40..44 | package length (`u32`), 1 to 160 KiB |
| 44..46 | version 2: approved heap pages (`u16`), 0 to 256; version 1: zero |
| 46..48 | version 2: approved stack pages (`u16`), 0 to 16; version 1: zero |
| 48..80 | the package's SHA-256, as its header holds it |
| 80..112 | name, zero-padded |
| 112..128 | reserved, zero |

`InstallRecord::decode` refuses any other length, magic or version, a name that is not installable or whose padding is not zero, a program number below `0x8000`, a grant bit no grant id has, an allowed grant that was not requested or is not installable, a package length of 0 or over the folder's limit, approved memory over the caps, and a reserved byte that is not zero.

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
