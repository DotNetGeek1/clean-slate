# M10 graphics contract

This document is the frozen M10 graphics, surface, input and window contract (#110). The Wave 1–5 lanes (#195, #111–#119, #196, #197 and the service-port issue, referred to below as **#200**) build against it.

The code is authoritative. Offsets, constants and error codes live in three crates; this document summarises them and records the rules that are not visible in a type signature:

| Crate | Path | Contents |
|---|---|---|
| `clean-slate-graphics` | `graphics/` | geometry, pixels, reference mode, ids, limits, 64-byte protocol codecs, display/input ABI wire types, raw input records, and the reference state machines (roles, surfaces, buffers, windows, input trackers, object tables, connection admission, `FakeDisplay`) |
| `clean-slate-native-abi` | `native-abi/` | `SharedBufferId`, `SharedBufferAccess`, #195 memory limits and syscall-16 wire types; port and work-set ABI (`port.rs`, `work_set.rs`, `status.rs`, #200) |
| `clean-slate-capability` | `capability/` | `ResourceClass`, `Rights`, `ResourceRef` constructors, delegation checks, syscall numbers and status sentinels |
| `clean-slate-raster` | `raster/` | CPU rasterizer and text over `clean-slate-graphics` buffer layouts: fixed-cell Spleen 8x16 (BSD-2-Clause, kept for the terminal) and proportional Noto Sans Regular and Bold strikes (SIL OFL 1.1, #469, #471; see [Proportional text](#proportional-text-469)). The kernel depends on it (GOP RGBX conversion, framebuffer lane), so it must stay `no_std`, `forbid(unsafe_code)` and allocation-free, with `clean-slate-graphics` as its only dependency |

Items marked **(planned)** are fixed in shape but not implemented; their owning lane implements them without changing this contract. Everything else is landed and host-tested (`cargo xtask test-m10-contract`).

## Layering and authority split

```text
 apps (playground, ...)        shell (desktop-shell)
 Graphics{GFX_CONNECT}         Graphics{GFX_CONNECT|GFX_SHELL}   (root grant)
 own SharedBuffers (R/W)       own SharedBuffers (R/W)
        |  64-byte frames + SharedBuffer transfer over the service port (#200)
        v
 compositor (userspace, single-threaded; contains the #115 wm module)
 Graphics{GFX_SERVE}   Display{DISPLAY_PRESENT|INSPECT}   Input{INPUT_CONSUME|INSPECT}
 SharedBuffer{READ} child per registered client buffer
        |  syscall 18 DISPLAY (present from kernel-owned scanout buffers)
        |  syscall 19 INPUT   (drain normalised raw input)
        v
 kernel (mechanism only)
 shared-buffer objects and mappings (#195), service port and work sets (#200),
 ScanoutBackend: GOP (#111) | VirtIO-GPU (#114), VirtIO modern transport (#196),
 i8042 driver and RawInputQueue (#113), launch policy and grants (P5), teardown hooks (P4)
```

**Kernel.** Owns every device, the scanout aperture, GPU BARs and MMIO, VirtIO queues, IRQs, DMA memory and physical addresses. In M10 the display backend is kernel-resident behind a `ScanoutBackend` trait (planned), the same bootstrap compromise M5 made for block; a later driver domain must be able to speak the same contract unchanged. The kernel knows nothing about surfaces, windows, z-order, focus, decorations or layout.

**Compositor.** An ordinary CPL3 service under supervisor lifecycle (#112). It holds the only `Display` and `Input` capabilities, is the only holder of `GFX_SERVE`, and owns composition and window policy (#115 `wm` module). It sees scanout only as two kernel-owned buffers mapped into its address space; it never sees the aperture, a BAR, a queue or a physical address.

**Shell and apps.** Ordinary compositor clients. They render into shared buffers they own and hand the compositor a read-only view through `RegisterBuffer`. The shell differs from an app only by the root-granted `GFX_SHELL` right, which unlocks the `Background` and `ShellPanel` roles.

**What apps never get:** the raw framebuffer or aperture; GPU BARs or MMIO; VirtIO queues or descriptors; physical addresses or frame numbers; a scanout buffer mapping; `Display` or `Input` capabilities; `GFX_SHELL`, `GFX_OVERLAY` or `GFX_SERVE`; any id that resolves outside their own connection.

**Input consumer.** In M10 the compositor drains the kernel raw input queue directly. There is no separate input service. The vocabulary leaves room for one later (it would hold `Input{INPUT_CONSUME}` and speak to the compositor) without a protocol change.

### Compositor (#112)

`clean-slate-compositor` is `no_std`. Its library (`src/lib.rs`: the core, backend traits and fakes) is `forbid(unsafe_code)`; the CPL3 adapter binaries are not — `src/bin/compositor.rs` uses `unsafe` for the `syscall` instruction, the launch page, scanout slices and volatile reads of client shared buffers. The core never issues a syscall; it reaches the kernel only through five traits in `compositor::backend`, so the CPL3 adapter (`src/bin/compositor.rs`) is a thin layer over syscalls 16–20 and host tests drive the same core:

| Trait | Kernel surface | Host fake |
|---|---|---|
| `PortServer` | syscall 17 `RECV` (non-blocking), `POST`, `DISCONNECT` | `FakePort` |
| `SharedBufferMapper` | syscall 16 `MAP` (read) / `UNMAP` of the transferred `SharedBuffer{READ}` child, then `CAP_REVOKE` `DROP` of that child; `read` copies a bounded span out of the mapping | `FakeSharedMemory` |
| `DisplayBackend` | syscall 18 `QUERY_MODE`, `MAP_SCANOUT`, `PRESENT`, `PRESENT_STATUS` | `FakeDisplay` |
| `InputSource` | syscall 19 `READ_BATCH` (woken by syscall 19 `BIND_WAKE`, bit 2) | `FakeInput` |
| `WorkWaiter` | syscall 20 `WAIT`, `NOW` | `ScriptedWaiter` |

- **Wake bits.** Port requests bit 0, port notices bit 1, input bit 2, display bit 3 (`compositor::backend::WAKE_*`). Without display `BIND_WAKE` the loop sets a bounded deadline only while a present is in flight; an idle desktop always blocks with no deadline. A deadline needs a calibrated clock (`WORK_SET NOW` succeeds): without one `WaitRequest::plan` turns every wait into a blocking wait on wake bits, never `NONBLOCK`, and the adapter refuses to start unless display `BIND_WAKE` succeeded (`can_observe_presents`), since nothing else could report a completed present without spinning. Once the display wakes the work set, the clock is needed only for the present timeout and stall retries. Input is read only on bit 2: each input wake re-reads `READ_BATCH` without waiting until a batch comes back short (the queue is then empty, as the edge-triggered wake requires). If input `BIND_WAKE` is refused, the adapter runs without input.
- **Isolation.** Every object lookup goes through the connection's own `ObjectTable`; scene and stacking keys are `(ConnectionId, SurfaceId)`. Role authority comes only from the kernel envelope's rights.
- **Pixels.** Read only through the mapping of an explicit `RegisterBuffer` transfer, bounded to the attested `byte_len`. The client can write its buffer at any time, so the core never borrows mapped memory: `compose::paint` copies each damaged row span into a stack stage through `SharedBufferMapper::read` (volatile loads in the adapter) and blits from the copy. A concurrent write can tear a frame, never the compositor. The compositor never sees a physical address.
- **Capability release.** Every transferred child is released exactly once: `UNMAP` then `DROP` when its registration ends (`UnregisterBuffer`, client close, exit or revoke, compositor teardown), or `DROP` alone for a rejected or stray transfer.
- **Presentation.** Damage is clipped to the output, merged into at most `MAX_PRESENT_DAMAGE_RECTS`, and skipped where opaque surfaces above cover it. Fully occluded surfaces get no frame callback. A move or restack damages the old and new footprint and needs no client repaint.
- **Launch bootstrap (P5, #118).** The adapter reads the [launch page](#desktop-118) and finds its `Graphics{GFX_SERVE}`, `Display` and `Input` handles with each `FIND_HANDLE`. The page's tier selects `Q0` or `Q1`, and its console handle carries the `[COMP]`, `[WIN ]` and `[INPT]` diagnostics.
- **Window management (#115).** Policy lives in `compositor::wm` (state, pure geometry) and `compositor/src/compositor/routing.rs` (transitions). `WindowPolicy` supplies placement, the `ChromeStyle` and the cursor; `DefaultPolicy` uses `clean-slate-ui` (`CLEAN_SLATE_DARK`, `ARROW`, `ShellZones::window_area`). Rules:
  - *Focus.* Click-to-focus with raise. A newly shown toplevel takes focus only when nothing is focused or the focused window belongs to the same connection; otherwise the focused window stays on top (no focus stealing). When the focused window is hidden, destroyed or its client exits, focus moves to the topmost visible toplevel. Focus changes send `KeyboardFocus`, `ModifiersChanged` and a `Configure` toggling `ACTIVATED`, and damage only the chrome strips. There is no client focus request; the shell's `ActivateWindow` (below) is the one way to move focus without a click.
  - *Text input and key repeat (#309).* For a focused client that negotiated `TEXT_INPUT`, a key press is followed by `Text` when the active layout types something (`Config::layout` at start, then whatever the shell's `SetKeyboardLayout` chose, #470), and the newest held key that repeats is re-sent as `KeyRepeat` (plus its `Text`) after `Config::repeat.delay_ns`, then every `interval_ns` (defaults 500 ms and 30 per second; interval 0 turns repeat off). The repeat deadline joins the loop's wait deadline only while a key is held, so an idle desktop still blocks with none. A late wake sends one repeat, not a burst. Release, another key press, a focus change and `InputReset` stop it.
  - *Clipboard (#457).* The compositor holds one text item. A copy, cut or paste chord pressed while a `CLIPBOARD` client's surface has keyboard focus becomes `ClipboardRequest` or `ClipboardPaste` for that client only, after the chord's `Key`; see [Clipboard](#clipboard-457). Clients that did not ask get keys exactly as before.
  - *Window list (#237).* After every loop turn `compositor::window_list` compares the shown toplevels and the focus with what it last reported, and tells every `WINDOW_LIST` connection what changed: `WindowRemoved`, then `WindowAdded` plus `WindowTitle` for a new window, `WindowTitle` on a retitle, `WindowMinimized` when the window is minimised or restored, then `WindowFocused`. A connection that has just negotiated the feature gets the whole list and the focus first. No show, hide, destroy or focus path reports anything itself, so none can forget to. `ActivateWindow` from the shell raises and focuses a listed window exactly as a click on it would, restoring it first if it is minimised; a handle no longer listed is `InvalidObject`, and any other connection gets `UnsupportedFeature`.
  - *Seat routing.* Keys go only to the focused client. Pointer events go to the surface under the pointer (input region aware), or to the capturing surface while a button pressed on it is held. `Overflow` ends every gesture and sends `InputReset` then `ModifiersChanged` to the focused client.
  - *Decorations.* Server-side for toplevels: title-bar press starts a move grab, border or resize-margin press starts a resize grab, Close press-and-release posts `CloseRequested`, and Minimise press-and-release minimises the window (#357). A minimised window is not composited and takes no input, but stays mapped and listed; focus moves to the topmost remaining window. `ActivateWindow` restores it where it was, raised and focused, and a client `Hide` clears the state. There is no Maximise control (#115).
  - *Move and resize.* A move only changes the scene origin (no client repaint), keeping `MIN_VISIBLE` pixels and the title bar on the output; all arithmetic is `i64` and saturating. A resize sends `Configure` with the size clamped to the client's limits and the output; a left or top resize keeps the opposite edge fixed when the client commits. Client `BeginMove` / `BeginResize` must quote the live press serial the client received on that window, still held and captured.
  - *Cursor.* The software cursor is painted by the compositor above every layer and damages exactly its old and new rects. Clients cannot take the `Cursor` role (`UnsupportedFeature`) or `SystemOverlay` (`GFX_OVERLAY`, held by nobody).
  - *Teardown.* Every `Wm` reference is a generation-safe `SurfaceKey` revalidated after each request drain and input batch; destroying a window or surface purges its queued unsolicited `Configure`, `CloseRequested` and `FrameDone`.

### Playground (#117)

`clean-slate-playground` is the reference native app. The library is `no_std` and `forbid(unsafe_code)`; `src/bin/playground.rs` only adapts syscalls 16 and 17 to the `session::Host` trait.

- **Authority.** One `Graphics{GFX_CONNECT}` capability (found with `FIND_HANDLE` for the launch page's `graphics_resource_id`) and the two buffers it allocates. No `Display`, `Input` or framebuffer access.
- **Window.** A fixed 520x360 `Toplevel` (`SetSizeLimits` min = max) titled `System Playground`, opaque `Xrgb8888` at every tier with an opaque region covering it. It draws no title bar or frame; chrome belongs to the window manager.
- **Input.** Only events the compositor routes to its connection: `KeyboardFocus`, `Key`, `Text` and `KeyRepeat` (it asks for `TEXT_INPUT`, #309; printable keys come from `Text`, a held Backspace keeps deleting), `ModifiersChanged`, pointer enter/leave/motion/button, `InputReset`, and `Configure` `ACTIVATED`.
- **Rendering.** The panel is a pure function of a `View` snapshot. An event's damage is the set of regions whose view changed, and a damaged repaint is byte-identical to a full repaint (host-tested at Q0 and Q1).
- **Buffers.** Two buffers, never written while busy (#110 release rule). Each buffer keeps the regions it is missing. A change with neither buffer free waits for `BufferReleased`. Commits use `request_frame = false` and never wait for `FrameDone`.
- **Idle.** No timers. The binary blocks in `RECV_EVENT`, and an event that changes nothing visible sends nothing.
- **Close.** `CloseRequested` leads to `DestroyWindow`, `DestroySurface` and `UnregisterBuffer` for both buffers, and exits without waiting for answers, so a compositor that never answers cannot keep it alive. The binary then sends `CLOSE`, `UNMAP`s and `RELEASE`s its buffers, and exits; the compositor's disconnect path and process teardown release anything the requests did not.
- **Tests.** `playground/tests/compositor_e2e.rs` runs the session against `Compositor<DefaultPolicy>` (real `CleanSlateChrome`) at 1280x800. Every input is a raw `RawInputRecord` routed by the seat and #115 focus and hit-testing: clicks and keys change the shown panel, keys follow click-to-focus between two instances, a title-bar drag moves the window without an app commit, and the close control closes it.
- **Launch page (#118).** The [desktop launch page](#desktop-118). The session lives in a static, so the user stack only holds frames.

### Desktop (#118)

The desktop has one launch policy: init's. In the default image, when the boot option asks for a desktop and a display is installed, the kernel declares three desktop rows after the system services and init starts and restarts them like any other row (`kernel/src/service/system_init.rs`, `kernel/src/service/desktop_image.rs`; see [DEVELOPMENT.md](DEVELOPMENT.md#first-development-loop)). `kernel/build.rs` embeds the three release ELFs. The kernel's earlier M10 policy (`desktop_launch.rs`, kernel features `m10-desktop`, `m10-desktop-self-test` and `m10-desktop-q0`), which launched and relaunched these processes itself, was deleted in #218 S6f.

- **Services.** The compositor (`0x5300`), desktop shell (`0x5301`, `desktop-shell/`, `clean-slate-desktop-shell`) and playground (`0x5302`) are ordinary supervised native CPL3 processes started through the `ServiceLifecycleController`. Init starts them in that order, each after the rows it depends on are ready, so the shell panel is mapped first and the app's first window takes focus.
- **Grants.** `kernel/src/capability/graphics.rs` applies each row's manifest grants (`grant_graphics`, `grant_display_presenter`, `grant_input_seat`), exactly the [holder table](#capability-classes-and-rights), after registration and before the process first runs. The compositor's graphics port is `graphics(0x5300, instance generation)`, so a restarted compositor serves a new resource and every older handle is stale.
- **Launch page.** `native_abi::desktop::DesktopLaunchPage` at `0x0000_4000_0000_1000`: `self_pid`, `graphics_resource_id` (`0x5300`), `console_handle` (an IPC send capability to the kernel console, or `NO_CONSOLE`), `flags` and `tier`. The tier follows the boot option and the installed backend: `q1` gives `LAUNCH_TIER_Q1` on VirtIO-GPU, `q0` gives `LAUNCH_TIER_Q0` on either backend, and `q1` on the GOP framebuffer alone gives `LAUNCH_TIER_Q0` after one `[KERN] desktop tier=Q1 needs VirtIO-GPU; running tier=Q0 on the framebuffer` line. Flag bit 0 is reserved (it was the retired self-test fault key). `LAUNCH_FLAG_INPUT_TRACE` is set only by `system-test-hooks`: it is what prints per-input serial lines (`[APP ] input state=changed`, `[APP ] focus`, `[INPT] focus`, `[WIN ] moved`, and the compositor's `[INPT] button <left|right|middle> <down|up> x= y= hit=` for each routed button edge and `[INPT] pointer settled x= y=` once an input drain that moved the pointer leaves the kernel's queue empty, which `test-system-desktop` paces its input on). Without the flag those lines are not printed; `[COMP] started`, `[SHELL] ready`, `[APP ] ready`, `[WIN ] created` / `closed` and the `exit reason=` lines always are. The created line, `[WIN ] created x= y= windows=N pid=P`, names the window's owner by its kernel-stamped pid (#613), which is how the system lanes find an app's window: the first created line with the app's pid after its launch line. Images load at `0x0000_4000_0010_0000`; the user stack is 64 pages for the compositor (it composes on its stack) and 32 for clients.
- **Ready.** Each image calls syscall 22 `SERVICE_READY` once: the compositor after the kernel has registered its port and the first frame has been submitted (after `[COMP] started`), the shell after both surfaces are committed (after `[SHELL] ready`), the app after its first window is mapped (after `[APP ] ready`). Init has already declared `0x5300`–`0x5302` and started them, so the controller accepts the report from the live `Starting` instance and moves it to `Running`. A pid that is not a live instance (init's own probe) is refused with `STATUS_EACCES` and no state change. The images ignore the result, so a refusal does not stop the desktop.
- **Budgets.** Compositor port: one connection per holder, four connections, the #110 queue depths. Shared buffers: the #195 per-owner quota (8 buffers, 4096 pages).
- **Restart policy.** Init's: an exited or faulted row is restarted with a fresh pid and generation, in dependency order. When the compositor goes, the desktop shell and app see its port go and exit themselves with `reason=compositor-gone`; the kernel terminates nothing. The old compositor's teardown releases its graphics port, presenter and input-consumer bindings (the port registry holds one live port per service id, so a replacement cannot register while its predecessor serves it, #227), then init starts a new compositor generation, the desktop shell once it is ready and the app after that. Clients are relaunched, not reconnected. Every teardown logs `[SVC ] reaped service= pid= residue=<ownership left>`.
- **Resource proof (`system-test-hooks` only).** At the first quiet moment after all desktop rows are ready, once no port request or event is queued and no block request is in flight (or after 5 s of waiting for that, #602), the kernel logs `[RSRC] baseline` (`DesktopResourceSnapshot`: processes, capabilities, work sets, ports, connections, queued port requests and events, undelivered transfers, shared buffers, pages and mappings, presenter, presenter wake and input-consumer bindings, scanout buffers, VirtIO-GPU resources). After each restart it logs a `[RSRC] snapshot` and `[RSRC] compare after=<row>-restart baseline=<match|mismatch>`. A client launched after a compositor restart is handed a record for the previous compositor's port (`[HOOK] stale generation probe … result=stale revoked=1`). The compositor reports its own rows (`[COMP] rows clients= surfaces= windows=`).
- **Idle proof (`system-test-hooks` only).** After the baseline, every stretch of 500 ms with no runnable thread and no present in flight logs `[IDLE ] quiet ms= presents= seq=` once; `presents` counts presents submitted during the stretch, and any thread dispatch or present ends the stretch.
- **Authority probe.** The playground logs `[APP ] authority display=<denied|granted> input=<denied|granted>` from syscall 18 and 19 `FIND_HANDLE` attempts.
- **Faults.** The desktop programs contain no fault code. The `system-test-hooks` build's COM1 bytes fault a live row from the kernel (Ctrl-] the compositor, Ctrl-^ the desktop shell, Ctrl-_ the app; see [DEVELOPMENT.md](DEVELOPMENT.md)).

## Process and thread boundaries

Native processes are single-threaded in M10. Each process runs one event loop that blocks; nothing spins or polls.

```text
compositor: WAIT_WORK(mask) -> port notices -> requests -> raw input (READ_BATCH until 0)
            -> route -> latch + composite damage -> DISPLAY PRESENT -> post events -> loop
client:     PORT_RECV_EVENT (blocks) -> handle -> maybe render + commit -> loop
kernel:     IRQ handlers enqueue and signal work-set bits only
```

`WAIT_WORK` (syscall 20 `WORK_SET WAIT`), `PORT_RECV_EVENT` (syscall 17) and the work-set bits are landed in #200. Display and input syscalls never block (see [Display ABI](#display-abi-syscall-18)).

Process boundaries:

- one compositor process; one shell process; one process per app;
- the display backend, input driver, port and shared-buffer mechanism are kernel code, not processes;
- a compositor restart gives every client `ServerGone` (#200); clients exit and are relaunched by supervisor policy. There is no transparent reconnection, and old `Graphics` capabilities are stale (`ResourceRef::graphics` binds the compositor instance generation).

## Module ownership

Wave order follows #109. A lane may start when every issue it depends on has merged.

| Wave | Issue | Owns |
|---|---|---|
| 0 | #110 | `graphics/` (whole crate); `native-abi/` skeleton; M10 classes, rights and syscall reservations in `capability/`; `cargo xtask test-m10-contract`; this document |
| 1 | #195 | **Core landed:** `native-abi/src/shared_buffer.rs`; `kernel/src/mm/shared_buffer/` (object table, per-process window, syscall 16, kernel-owned buffers W7); process teardown step 5 (`SharedMappings` — drop every window row before private address-space destroy); `EFER.NXE` at boot; gates `test-m10-nxe` and `test-m10-shared-buffer`; transfer attestation W6 (`attest_for_transfer`), which port SEND (syscall 17) calls on every production kernel |
| 1 | #200 | port and work-set ABI in `native-abi` (`port.rs`, `work_set.rs`, `status.rs`); class-agnostic port engine in `port/` (`clean-slate-port`, feature `fake` for host tests); `kernel/src/service/port.rs`, `kernel/src/service/port_syscall.rs`, `kernel/src/sched/work_set.rs`; syscalls 17 and 20; capability transfer on send; gate `test-m10-port` |
| 1 | #111 | **Landed:** GOP framebuffer backend at 1280x800 Xrgb8888 (BGRX; RGBX converted at present-copy), aperture excluded from the write-back direct map and mapped uncached (UC) where the write path is built (WC via PAT deferred, P10 limitation; since #217 the kernel root has no identity alias of the aperture, see ARCHITECTURE.md "M1 virtual memory layout"); `raster/` (`clean-slate-raster`, kernel dependency by design); `kernel/src/boot/gop.rs`; `kernel/src/device/display/{mod.rs, gop.rs, scanout.rs}`; `kernel/src/service/display_syscall.rs`; every syscall 18 subop live (`MAP_SCANOUT` / `PRESENT` on #195's kernel-owned buffers, `BIND_WAKE` on the #200 work sets); teardown slot 2 releases the presenter; missing GOP/mode => no backend (`ENODEV`), boot continues; gate `cargo xtask test-m10-framebuffer` (`-vga std`) |
| 1 | #113 | `kernel/src/device/input/{mod.rs, i8042.rs, device_init.rs, keyboard.rs, mouse.rs, queue.rs}` (the scancode to HID usage table is kernel code in `keyboard.rs`); `kernel/src/service/input_syscall.rs`; syscall 19 subops 1–4 live (`BIND_WAKE` on the #200 work sets); teardown slot 3 releases the consumer and its wake; gate `cargo xtask test-m10-input-smoke` (controller stimulus, then keyboard + pointer injected over a private QMP socket, `xtask/src/qmp/inject.rs`) |
| 1 | #196 | `kernel/src/device/virtio/{modern.rs, modern/, virtqueue.rs, dma.rs}`; `kernel/src/sched/timeout.rs` (W3); `cargo xtask test-m10-virtio-modern` |
| 1 | #197 | `xtask/src/qmp/` (QMP endpoint, client, input and screendump helpers, PPM to PNG, marker-paced script driver); `AcceptanceDriver` hooks in `xtask/src/main.rs`; gate `test-qmp-smoke` |
| 1–3 | #116 | **Landed (host side):** `ui/` (`clean-slate-ui`: tokens, quality tiers, primitives, `ChromeStyle`, cursor visual, shell zones and rail) and [`docs/design/DESIGN-SYSTEM.md`](design/DESIGN-SYSTEM.md). **Wired by #115:** the compositor paints `CleanSlateChrome` frames with live focus, hover and pressed state, and the `ARROW` cursor as a compositor-owned layer. **Landed (#118):** `desktop-shell/` (`clean-slate-desktop-shell`, CPL3 binary `clean-slate-desktop-shell-userspace`): `GFX_CONNECT \| GFX_SHELL` client mapping the `Background` wallpaper and the `ShellPanel` rail at 1280x800, no dock, Q0 opaque |
| 2 | #112 | **Core landed:** `compositor/` (`clean-slate-compositor`): service loop, scene, composition, present tracking and the backend traits, host-tested against `FakePort` / `FakeDisplay` ([Compositor (#112)](#compositor-112)); CPL3 adapter `clean-slate-compositor-userspace` and client fixture `clean-slate-compositor-client-userspace`; gate `cargo xtask test-m10-compositor`. The adapter reads the #118 launch page; P5 launch policy, grant policy (`kernel/src/capability/graphics.rs`), sizing and the QEMU desktop lane landed in #118 |
| 2 | #114 | `kernel/src/device/display/{virtio_gpu.rs, virtio_gpu/}`; `kernel/src/selftest/m10_virtio_gpu.rs`; gate `test-m10-virtio-gpu` |
| 3 | #115 | **Landed (host side):** `compositor/src/wm.rs` (`WindowPolicy`, `DefaultPolicy`, `Wm`, hit targets, move/resize geometry) and `compositor/src/compositor/routing.rs` (focus, stacking, seat routing, gestures, cursor); tests `compositor/src/tests/windows.rs`, run by `cargo xtask test-m10-compositor`. See [Window management (#115)](#compositor-112) |
| 3 | #117 | **App landed (host side):** `playground/` (`clean-slate-playground`): layout, state, damage and rendering on `clean-slate-ui`, the sans-IO protocol session, host-tested end to end against the compositor core and #115 window manager ([Playground (#117)](#playground-117)); CPL3 binary `clean-slate-playground-userspace`; gate `cargo xtask test-m10-app`. Supervised launch (service id `0x5302`) and the QEMU lanes on both backends landed in #118/#119 |
| 4 | #118 | **Landed:** [Desktop (#118)](#desktop-118): init's desktop rows (`kernel/src/service/desktop_image.rs`; the kernel's own launch policy was deleted in #218 S6f), `kernel/src/capability/graphics.rs` (grants), `DesktopResourceSnapshot` in `kernel/src/process/domain.rs`; gate `cargo xtask test-m10-desktop` (`xtask/src/m10_desktop_lane.rs`, `xtask/src/m10_desktop_visual.rs`), CI-QEMU only |
| 5 | #119 | **Landed:** `cargo xtask test-m10` (`M10_MILESTONE_STEPS`) printing `[M10 ] PASS`; `m10` in `scripts/run-tests.sh` / `.ps1` with every M10 lane `CoveredBy` it |

`graphics` has no dependencies at all, including dev-dependencies, so the kernel, every userspace binary and xtask can depend on it. `native-abi` depends on `capability` and uses `graphics` only as a dev-dependency for cross-crate checks; production `native-abi` never depends on `graphics`, and no graphics type may appear in the port ABI.

## Capability classes and rights

The kernel gains exactly four capability classes. Surfaces, windows and client buffer registrations are **not** kernel capabilities: they are compositor-minted, connection-scoped protocol objects (see [Identities](#identities-and-generations)). This keeps window policy out of the kernel and keeps per-frame objects out of the single global 128-slot capability table, of which each process may hold 16. The compositor holds one transferred record per registered client buffer, so its manifest row gives it a slot allowance of 24, computed from `MAX_REGISTERED_BUFFERS` (see [ARCHITECTURE](ARCHITECTURE.md), manifest slot allowances).

Authoritative source: `capability/src/{resource,rights,authorize,error}.rs`.

| `ResourceClass` | Value | `Rights::valid_for` | `ResourceRef` constructor |
|---|---|---|---|
| `SharedBuffer` | 8 | `READ \| WRITE \| DELEGATE \| REVOKE` | `shared_buffer(raw)`: `id` = full `SharedBufferId` encoding (slot and generation), `instance_generation = 0` |
| `Graphics` | 9 | `GFX_CONNECT \| GFX_SHELL \| GFX_OVERLAY \| GFX_SERVE \| DELEGATE \| REVOKE` | `graphics(service_id, instance_generation)`: the compositor service id and live instance, stale after restart (as `network`) |
| `Display` | 10 | `DISPLAY_PRESENT \| INSPECT` | `display(output_index)`: `id` = output index, `instance_generation = 0` (S10) |
| `Input` | 11 | `INPUT_CONSUME \| INSPECT` | `input(seat)`: `id` = seat index (0 in M10), `instance_generation = 0` |

`revoke_resource_tree` matches class and id only and ignores `instance_generation`. Reincarnation is encoded in `id` (`SharedBuffer`), or in `instance_generation` (`Network`, `Graphics`). `Display` and `Input` name a stable physical slot in `id` only; the display backend epoch is not part of the capability resource (S10).

| Right | Bit | Meaning |
|---|---|---|
| `GFX_CONNECT` | `1 << 14` | open a compositor connection; `Toplevel` and `Popup` roles |
| `GFX_SHELL` | `1 << 15` | `Background` and `ShellPanel` roles; the window list (#237); `SetKeyboardLayout` (#470); reserved for global window tokens |
| `GFX_SETTINGS` | `1 << 1` (`WRITE`) | `SetKeyboardLayout`, `ListDisplayModes` and `SetDisplayMode` (#473); no surface role. The `WRITE` bit, which means nothing else on a `Graphics` capability, so it costs no new rights bit. Only a manifest row's `Grant::GraphicsSettings` grants it, on the Settings rows' app role |
| `GFX_OVERLAY` | `1 << 16` | `SystemOverlay` role; **no holder in M10** |
| `GFX_SERVE` | `1 << 17` | serve the compositor port (receive, post, disconnect) |
| `DISPLAY_PRESENT` | `1 << 18` | map scanout buffers, present, query mode |
| `INPUT_CONSUME` | `1 << 19` | drain the normalised raw input queue |

**Root-only rights.** `Rights::root_only_for(Graphics)` is `GFX_SHELL | GFX_OVERLAY | GFX_SERVE | GFX_SETTINGS`; `SharedBuffer` (below) and `Network` (`NET_RAW_DEVICE`, #220) have their own, and every other class returns the empty set. `validate_delegation` refuses any request whose rights intersect that mask with `CapabilityError::NotDelegable` (`EACCES`), even when the parent holds them. A delegated `Graphics` capability therefore carries at most `GFX_CONNECT | DELEGATE | REVOKE`, and role authority cannot be laundered through delegation.

**SharedBuffer delegation.** `Rights::root_only_for(SharedBuffer)` is `WRITE | DELEGATE | REVOKE`. The owner's root grant is `READ | WRITE | DELEGATE | REVOKE`; every delegated child is `READ` only (`shared_buffer_delegation_allows_only_read_children`). `validate_delegation` enforces this on `CAP_DELEGATE`, and a port transfer installs a `READ` child of the sender's handle. Linux `fork` copies capabilities rather than delegating them, but it withholds any record whose rights include a `root_only_for` bit of its class (`fork_inheritable`, #203): a `SharedBuffer` root and every `GFX_SHELL`, `GFX_OVERLAY` or `GFX_SERVE` record stay with the parent, and a READ-only `SharedBuffer` child or a plain `GFX_CONNECT` record is inherited. Syscalls 16 and 17 are native-only, so a Linux-personality process does not hold a `SharedBuffer` capability today.

**Display authority (S10).** `ResourceRef::display(i)` names physical output `i`. The backend epoch lives only in wire `OutputId` values (`PresentRequest`, `PresentStatus`, `DisplayModeInfo`); `PresentRequest::validate` returns `StaleEpoch` when the caller's epoch does not match the kernel's current output. Revoking display id `i` drops every capability for that output index, independent of epoch.

**No `DELEGATE` for Display and Input.** `DELEGATE` is outside `valid_for(Display)` and `valid_for(Input)`, so a grant that includes it fails with `InvalidRights`, and no holder can ever delegate either class. They are structurally non-delegable.

**Role-bit mirrors.** `graphics` cannot depend on `capability`, so `graphics::role` mirrors the three role bits as `GFX_CONNECT_BIT`, `GFX_SHELL_BIT` and `GFX_OVERLAY_BIT`. `native-abi` cross-checks them against `Rights` (module `graphics_role_crosscheck`, e.g. `graphics_role_bit_mirrors_equal_capability_rights`).

**Grant and transfer policy (P2 landed in #200; P5 landed in #118, `kernel/src/capability/graphics.rs`).**

- A port transfer of a `SharedBuffer` capability installs a child for the server holder with `READ` only. The sender must hold `DELEGATE`. The kernel rolls the child back if the enqueue fails.
- `Display` and `Input` are granted only to the live compositor PID.
- The two scanout buffers are owned by the kernel and reach the presenter only through `MAP_SCANOUT`, never through a transferable `SharedBuffer` capability.
- Launch-policy service ids: compositor `0x5300`, desktop shell `0x5301`, playground `0x5302`, denial fixture `0x5303`.

| Holder (M10 desktop) | Capabilities |
|---|---|
| kernel (`HolderId::KERNEL`) | root of every grant; owner of the scanout buffers and of the `Display` and `Input` resources |
| compositor | `Graphics{GFX_SERVE}`; `Display{DISPLAY_PRESENT \| INSPECT}`; `Input{INPUT_CONSUME \| INSPECT}`; one `SharedBuffer{READ}` child per registered client buffer |
| shell | `Graphics{GFX_CONNECT \| GFX_SHELL}` (root grant); owner capabilities for its own buffers |
| apps | `Graphics{GFX_CONNECT}`; owner capabilities for their own buffers |

Shared-buffer allocation is ambient but bounded by a per-owner quota (#195; the bounds are listed in [SECURITY-PRIVACY.md](SECURITY-PRIVACY.md#ambient-creation)); sharing is the capability-controlled act.

## Reserved syscalls

Numbers 16–20 are reserved in `clean_slate_capability::syscall_abi` and aliased in `native-abi`; 3 is defined in `native-abi` alone. Each row gives that syscall's status on this tree; an unimplemented number returns `SYSCALL_ENOSYS` (`u64::MAX - 37`) for every subop. Status sentinels live in `native-abi/src/status.rs`.

| Number | Constant | Owner | Status |
|---|---|---|---|
| 3 | `SYSCALL_NR_IPC_SEND` (`native-abi::desktop`) | #220 | implemented: console output only, in every build. A handle that does not name the console sink is `EBADF` ([ARCHITECTURE.md](ARCHITECTURE.md#m35-initial-capability-authorized-ipc-direction)) |
| 16 | `SYSCALL_NR_SHARED_BUFFER` | #195 | implemented: subops 1–5 ([Shared buffers](#shared-buffers-syscall-16-195)); 0 and 6.. → `EINVAL` |
| 17 | `SYSCALL_NR_SERVICE_PORT` | #200 | implemented: subops 1–9 ([Service port ABI](#service-port-abi-syscall-17)); 0 and 10.. → `EINVAL` |
| 18 | `SYSCALL_NR_DISPLAY` | #111, #114 | implemented: subops 1–6 ([Display ABI](#display-abi-syscall-18)); 0 and 7.. `EINVAL`; subops frozen in `graphics::abi::display` |
| 19 | `SYSCALL_NR_INPUT` | #113 | implemented: subops 1–4 ([Input ABI](#input-abi-syscall-19)); 0 and 5.. → `EINVAL` |
| 20 | `SYSCALL_NR_WORK_SET` | #200 | implemented: subops 1–4 ([Work set ABI](#work-set-abi-syscall-20)); 0 and 5.. → `EINVAL` |

Subop numbers belong to `native-abi` (16, 17, 20) and `graphics::abi` (18, 19), never to `service-fixtures`.

## Service port ABI (syscall 17)

Authoritative: `native-abi/src/port.rs`, `native-abi/src/status.rs`. Port state machine: `clean-slate-port` (`port/`); kernel glue: `kernel/src/service/port.rs`, `kernel/src/service/port_syscall.rs`.

Register convention: `rax = 17`, `rdi = subop`; `rsi` = capability handle for capability-authorised subops, or flags on the connection data path (`SEND`, `RECV_EVENT`); arguments in `rdx`, `r10`, `r8`, `r9`; result in `rax`. Deadlines are absolute monotonic nanoseconds (`0` = none). A nonzero deadline requires a calibrated clock, otherwise `EINVAL`. `NONBLOCK` combined with a deadline gives `EINVAL`. Nonzero unused registers give `EINVAL`.

| # | Subop | `rsi` | `rdx` | `r10` | `r8` | `r9` | Success |
|---|---|---|---|---|---|---|---|
| 0 | reserved | — | — | — | — | — | `EINVAL` |
| 1 | `FIND_HANDLE` | 0 | class (`u8`) | resource id | role: `PORT_ROLE_CONNECT` (1) or `PORT_ROLE_SERVE` (2) | 0 | handle raw |
| 2 | `CONNECT` | client cap | class | resource id | 0 | 0 | `ConnectionId` raw |
| 3 | `SEND` | flags: bit 0 `PORT_SEND_WAIT` | conn | frame ptr (64 B) | transfer handle or 0 | deadline | 0 |
| 4 | `RECV_EVENT` | flags: bit 0 `PORT_RECV_NONBLOCK` | conn | out ptr | out len (80) | deadline | `EventKind` (1–3) |
| 5 | `CLOSE` | 0 | conn | reason (`u32`) | 0 | 0 | 0 |
| 6 | `RECV` | serve cap | out ptr | out len (152) | flags: bit 0 `PORT_RECV_NONBLOCK` | deadline | `RecvKind` (1–4) |
| 7 | `POST` | serve cap | conn | frame ptr | 0 | 0 | 0 |
| 8 | `DISCONNECT` | serve cap | conn | reason (`u32`) | 0 | 0 | 0 |
| 9 | `BIND_WAKE` | serve cap | work-set id | request bit (0..=31) | notice bit (0..=31) | 0 | 0 |
| 10.. | reserved | — | — | — | — | — | `EINVAL` |

`TrustedEnvelope` (80 bytes), `PortRecvRecord` (152 bytes) and `PortEventRecord` (80 bytes) use explicit little-endian `encode`/`decode` with the offsets documented on the types in `native-abi/src/port.rs` (no `repr(C)` transmute). The kernel stamps every envelope field; frame bytes are opaque.

| Name | Value | Used for |
|---|---|---|
| `STATUS_EACCES` | `u64::MAX - 12` | wrong resource, missing right, wrong holder |
| `STATUS_EINVAL` | `u64::MAX - 21` | bad subop, flags, pointer, length or class |
| `STATUS_ENOSPC` | `u64::MAX - 28` | connection or transfer limits; capability table full |
| `STATUS_ENOSYS` | `u64::MAX - 37` | unchanged |
| `STATUS_EAGAIN` | `u64::MAX - 10` | queue full or nothing pending with `NONBLOCK` |
| `STATUS_EEXIST` | `u64::MAX - 16` | second `WORK_SET CREATE` by the same holder |
| `STATUS_EPIPE` | `u64::MAX - 31` | peer closed |
| `STATUS_ETIMEDOUT` | `u64::MAX - 109` | deadline expiry |
| `STATUS_ECONNREFUSED` | `u64::MAX - 110` | no live port for `(class, id)` |
| `STATUS_ESTALE` | `u64::MAX - 116` | stale connection, capability or work set |

`u64::MAX - 15` is the network pending value and is never returned as a port status. Success values are at most 2^48 or a small kind, so they never fall in `STATUS_RANGE_START` (`u64::MAX - 4095`).

ABI maxima (`PORT_MAX_*`, `PortParams::validate`) and `port_rights_for` are in `native-abi/src/port.rs`. Blocking uses `block_current_thread_unless` with `RestartSyscall` and absolute deadlines; port wakes use `wake_all_registered` (never the pending-wake table).

## Work set ABI (syscall 20)

Authoritative: `native-abi/src/work_set.rs`. Kernel table: `kernel/src/sched/work_set.rs` (`WORK_SET_CAPACITY` = 8 slots; at most one work set per holder).

Register convention: `rax = 20`, `rdi = subop`; arguments in `rsi`, `rdx`, `r10`, `r8`; result in `rax`. Deadlines match the port rules above.

| # | Subop | `rsi` | `rdx` | `r10` | `r8` | Success |
|---|---|---|---|---|---|---|
| 0 | reserved | — | — | — | — | `EINVAL` |
| 1 | `CREATE` | 0 | 0 | 0 | 0 | `WorkSetId` raw (`EEXIST` if the holder already has one; `ENOSPC` if full) |
| 2 | `WAIT` | ws | mask (`u32`, nonzero) | deadline (abs ns, 0 = none) | flags: bit 0 `WORK_SET_WAIT_NONBLOCK` | `ready & mask`, cleared on return; `ETIMEDOUT`; `EAGAIN` with `NONBLOCK` |
| 3 | `DESTROY` | ws | 0 | 0 | 0 | 0 |
| 4 | `NOW` | 0 | 0 | 0 | 0 | monotonic ns (`EINVAL` if uncalibrated) |
| 5.. | reserved | — | — | — | — | `EINVAL` |

`WorkSetId` uses the same encoding as `ConnectionId` (slot 0..16, generation 16..48). `work_set::signal` is kernel-internal and IRQ-safe; stale ids are a silent no-op. Port and input `BIND_WAKE`, and (when it lands) display `BIND_WAKE`, store `(WorkSetId, bit)` and signal through `work_set::signal`.

## Shared buffers (syscall 16, #195)

Authoritative constants and limits: `clean_slate_native_abi::shared_buffer`. Kernel object model: `kernel/src/mm/shared_buffer/`. Process teardown ordering for the window is in [ARCHITECTURE.md](ARCHITECTURE.md) (step 5).

### Syscall contract

All subops use `rdi` = subop, `rax` = return value (0 or a positive handle/VA on success; a `STATUS_*` sentinel on failure). Status sentinels match `SHARED_BUFFER_STATUS_*` in `native-abi` (`EINVAL`, `EACCES`, `ESTALE`, `ENOSPC`, `EAGAIN`, `EBADF`; unknown subop → `EINVAL`).

| Subop | `rdi` | `rsi` | `rdx` | `r10` | Success `rax` | Typical errors |
|---|---|---|---|---|---|---|
| `ALLOCATE` (1) | 1 | — | `byte_len` (1..`MAX_SHARED_BUFFER_BYTES`) | `flags` (must be 0) | root capability handle (encoded) | `EINVAL`, `ENOSPC` |
| `MAP` (2) | 2 | capability handle | `access` (`0` = read, `1` = read/write) | — | mapped VA in the shared window | `EINVAL`, `EACCES`, `ESTALE`, `ENOSPC`, `EAGAIN` |
| `UNMAP` (3) | 3 | — | slot VA from `MAP` | — | 0 | `EINVAL`, `EBADF` |
| `QUERY` (4) | 4 | capability handle | user `out` pointer | `out_len` (= 40) | 0 | `EINVAL`, `EACCES`, `ESTALE` |
| `RELEASE` (5) | 5 | capability handle | — | — | 0 | `EACCES`, `ESTALE`, `EAGAIN` |

`MAP` checks the handle's rights against the requested access (`READ` for read-only, `READ|WRITE` for read/write). `RELEASE` requires `REVOKE`, owner depth 0, and no live row for that buffer in the caller's window (`EAGAIN` if still mapped).

A holder that is not the owner (a `READ` child from `CAP_DELEGATE`, a claim or a port transfer) cannot `RELEASE`, and `REVOKE` of its own child would cascade to anything it delegated and leave a `Revoked` slot behind. It gives up its own record with `CAP_REVOKE` op `DROP` (5, `rsi = handle`, #200): `0` on success; `EINVAL` for a malformed handle; `ESTALE` once dropped (idempotent) or reused; `EACCES` if the caller is not the holder; `EAGAIN` while a live row in the caller's window is mapped through that handle or a live child was delegated from it. DROP refuses rather than unmaps, matching `RELEASE`: the holder `UNMAP`s first. Other holders, the parent and the owner's root and rows are unaffected. A drop of an unmapped, undelegated owner root retires the buffer like `RELEASE`. See [ARCHITECTURE.md](ARCHITECTURE.md) for the full op.

`QUERY` writes a 40-byte `SharedBufferInfo` (little-endian): `id@0`, `byte_len@8`, `page_count@16`, `rights_bits@20`, `flags@24`, reserved zero `@28`, `mapped_va@32` (0 when unmapped). Flags: `CALLER_IS_OWNER` (1), `CALLER_MAPPED_READ_WRITE` (2).

### Limits and rationale

| Constant | Value | Role |
|---|---|---|
| `MAX_SHARED_BUFFERS` | 32 | system-wide buffer objects |
| `MAX_SHARED_BUFFERS_PER_OWNER` | 8 | per owning process (≥ `MAX_BUFFERS_PER_CLIENT`) |
| `MAX_SHARED_PAGES_TOTAL` | 8192 (32 MiB) | system-wide backing pages |
| `MAX_SHARED_PAGES_PER_OWNER` | 4096 | per owner (≥ `MAX_BUFFER_BYTES` in pages) |
| `MAX_ATTACHMENTS_PER_BUFFER` | 2 | live window rows per buffer (owner map + one reader, e.g. compositor) |
| `MAX_SHARED_MAPPINGS_PER_PROCESS` | 20 | window rows per process (≥ `MAX_REGISTERED_BUFFERS` + `SCANOUT_BUFFER_COUNT`) |
| `MAX_EXTENTS_PER_BUFFER` | 16 | physical extents per buffer |
| `MAX_SHARED_BUFFER_BYTES` | 8 MiB | max `byte_len` (= `MAX_BUFFER_BYTES`) |
| `SHARED_WINDOW_BASE` | `0x0000_5000_0000_0000` | fixed VA window base |
| `SHARED_WINDOW_SLOT_STRIDE` | 16 MiB | per-row span (≥ 2× `MAX_SHARED_BUFFER_BYTES`, 2 MiB-aligned) |

`proposed_limits_satisfy_graphics_protocol_budget` (`native-abi`) checks compositor headroom: mapping slots, per-owner page quota, and per-owner buffer count versus protocol caps.

### Kernel semantics

- **Identity.** `SharedBufferId`: slot in bits 0..16, generation in 16..48 (generation 0 invalid). Slot reuse bumps generation (`ESTALE` on stale handles).
- **Allocate.** Frames are zero-filled; the owner receives a root capability with `READ | WRITE | DELEGATE | REVOKE`.
- **Map / unmap.** At most one row per (process, buffer); `MAX_ATTACHMENTS_PER_BUFFER` caps cross-process maps. Window page tables are NX at every level; leaves are writable only for `ReadWrite` mappings.
- **Revocation and owner release.** `revoke_for_resource` / `revoke_for_holder` (teardown step 4) call `RevokedBuffers::reconcile`: O(attachments) per noted buffer, no table scans. When the root capability dies or the owner `RELEASE`s, the buffer becomes `Dying`; each attachment whose buffer or capability authority is gone is retargeted to a shared zero page (reads as zeros) and detached. Buffer frames are queued on a pending-free list and reclaimed exactly once when an allocator is available.
- **W6 — `attest_for_transfer`.** Port SEND calls it for every transfer (the `m10-port-self-test` kernel alone attests from its fixture table). Confirms `DELEGATE` on a live buffer and returns kernel-attested `(id, byte_len)` for the transfer slot. Transferred children remain `READ` only. When a port purges an undelivered child (client close or exit, server disconnect, server exit), the kernel reconciles its buffer like a CAP_REVOKE of the child: a row mapped through it is orphaned onto the zero page.
- **W7 — kernel-owned buffers and pins.** Host-tested; consumers land with presenter (#111) and scanout. Kernel-owned buffers have no capability; `allocate_kernel_owned`, `map_kernel_owned_into`, `pin` / `unpin` support scanout without widening app authority.

Acceptance: `cargo xtask test-m10-nxe` and `cargo xtask test-m10-shared-buffer` ([DEVELOPMENT.md](DEVELOPMENT.md)). The shared-buffer QEMU lane runs an NX baseline plus production syscall-16 phases (cross-process map/read, a reader's `CAP_REVOKE` `DROP` of its own child — `EAGAIN` while mapped, then `0` leaving the owner's root and row intact, then `ESTALE` — denial, stale generation, exhaustion, reuse zeroing, kernel-owned pin, read-only write fault, shared-window exec fault, owner exit, reader exit, CAP_REVOKE of the root while mapped) and a resource baseline check. The exit, fault and revoke phases prove each path ends in teardown step 5 (`SharedMappings`) rather than `fatal_kernel_error`.

## Reference mode

`graphics::mode::REFERENCE_MODE` is the M10 boot geometry and the one every lane is pinned to. A lane that tests another size asks for it through the display boot option (see [Display modes](#display-modes-314)); it must not pick one any other way.

| Field | Value |
|---|---|
| size | 1280×800 physical pixels |
| format | `PixelFormat::Xrgb8888` (memory bytes B, G, R, X) |
| scale | `Scale120::ONE` (1.0) |
| scanout stride | 5120 bytes |
| frame size | `REFERENCE_FRAME_BYTES` = 4,096,000 bytes = 1000 pages |
| `refresh_mhz` | 0 (unknown) |

Why: 1280×800 is QEMU `virtio-gpu`'s default and is in OVMF's bochs/stdvga mode list; BGRX matches GOP `PixelBlueGreenRedReserved8BitPerColor`, VirtIO-GPU `B8G8R8X8_UNORM` and Linux DRM `XRGB8888` (M11), so opaque surfaces copy to scanout without conversion.

Pinning (planned, per lane):

- **GOP lane (#111):** `-vga std`. Before `ExitBootServices` the kernel iterates GOP modes and calls `SetMode` for 1280×800 (unless the display option names another offered size, #314), and fails closed if no usable mode is offered. `PixelBlueGreenRedReserved8BitPerColor` copies unchanged; `PixelRedGreenBlueReserved8BitPerColor` is converted at present-copy time; `PixelBitMask` and `PixelBltOnly` are rejected. The aperture stride is backend-private; the compositor always sees the packed stride (5120 at 1280×800).
- **VirtIO lane (#114):** `-vga none -device virtio-gpu-pci,xres=1280,yres=800`. `GET_DISPLAY_INFO` must report an enabled scanout 0, otherwise the backend fails closed; its size is the host's preferred mode (#314), and the boot resource is 1280×800 whatever it says. OVMF's VirtIO-GPU GOP is blit-only, so this lane must not require GOP capture.

### Display modes (#314)

Authoritative: `graphics::mode` (`ModeList`, `ModeFlags`, `mode_size_in_bounds`, `STANDARD_MODE_SIZES`), `graphics::abi::display` (`DisplayModeList`, subops 7 and 8). Kernel: `kernel/src/boot/gop.rs`, `kernel/src/device/display/{mod.rs, engine.rs, virtio_gpu.rs}`.

- **Bounds.** Every mode an output offers is packed `Xrgb8888` at scale 1 (`DisplayMode::packed`: stride = width × 4), each side between 640×480 and `MAX_SURFACE_EXTENT`, and one frame within `MAX_MODE_FRAME_BYTES` = `MAX_BUFFER_BYTES` (8 MiB). 1920×1080 (8,294,400 bytes) is the largest standard size that fits; 1920×1200 does not.
- **Flags.** `CURRENT` (exactly one entry: what scans out now), `PREFERRED` (at most one: the configured size, else the host's own size on a backend that reports one), `SETTABLE` (`SET_MODE` accepts it). The current mode is always settable.
- **Configuration.** QEMU fw_cfg file `opt/clean-slate/display`, `WIDTHxHEIGHT` in decimal and nothing else (`1024x768`). The default image reads it once before `ExitBootServices` and keeps it for the VirtIO-GPU bring-up; self-test kernels never read it. A missing, malformed or out-of-bounds value is no configuration.
- **GOP.** The boot sets the configured size if the firmware offers it, else 1280×800, else the largest usable size (the wider of equal areas), each with B,G,R,X over R,G,B,X. GOP cannot change mode after `ExitBootServices`, so `QUERY_MODES` lists every usable firmware size (at most 16) but only the boot mode is settable.
- **VirtIO-GPU.** The device scans out a resource of any size, so every listed size is settable: the current one, the host's size from `GET_DISPLAY_INFO`, each `STANDARD_MODE_SIZES` entry no larger than it in either axis, and the configured size. A change is one batch: `RESOURCE_DETACH_BACKING` (when a buffer is attached), `RESOURCE_UNREF`, `RESOURCE_CREATE_2D` at the new size. The next present attaches its buffer and links the scanout (`SET_SCANOUT` with the full new mode), exactly as after a bring-up, and must carry full-frame damage. A failed change needs a reset, and the reset brings the device up in the mode that was asked for.
- **Scanout buffers.** Each is allocated on its first `MAP_SCANOUT` with room for the largest frame among the current and the settable modes, in whole pages; `ScanoutMapping.byte_len` is that capacity. A mode change re-lays the buffers out in place, so mappings never move and stay valid across it. Once buffers exist, a listed size whose frame would not fit them loses `SETTABLE`.
- **Epoch.** A mode change bumps the `OutputId` epoch when it takes effect (at once on a synchronous backend, at the device's answer on VirtIO-GPU) and signals the wake bit. Until then the old mode is `CURRENT`, and `PRESENT`, `MAP_SCANOUT` of a new index and another `SET_MODE` are `BufferBusy`. Every request on the old epoch is `StaleEpoch`; the compositor re-queries the mode as after a reset.
- **Choice.** `ModeList::choose` is the compositor's start-up policy: the preferred entry if it is settable, else the largest settable entry (the wider of equal areas), else the current one. `Compositor::start` issues `SET_MODE` for it when it is not the current mode (`Stats::mode_requested`); a refusal keeps the current mode. With the reference launch flags the choice is 1280×800 on both backends: GOP sets only its boot mode, and QEMU's VirtIO-GPU reports `xres`×`yres` as its preferred size.
- **Re-layout.** When a `QUERY_MODE` after an epoch change reports another size (`compositor/src/compositor/output.rs`), the compositor moves every placed toplevel the least distance that puts its whole frame on the output (`wm::fit_inside`), sends each window a `Configure` with the new bounds and, if its frame is still larger than the output, a size that fits (`wm::fit_size`), clamps the pointer, posts `OutputChanged` to every `OUTPUT_EVENTS` connection, repaints the whole output and logs `[COMP] output changed output=WxH`. The desktop shell lays itself out again for the new size with a second buffer set: it registers the new background and rail buffers while the old ones stay on screen, commits both surfaces at once, then unregisters each old buffer when the compositor releases it and releases its memory once that is confirmed; a further change waits until the old set is gone.
- **Lane.** `cargo xtask test-system-display` (`xtask/src/system_display_lane.rs`) boots the hooks build with `opt/clean-slate/display=1024x768` twice. On the `-vga std` framebuffer GOP sets that mode before `ExitBootServices`, and the compositor starts there with no `SET_MODE`. On the VirtIO-GPU the compositor asks for it at start. Each boot's capture must match the host render at 1024×768. On the VirtIO-GPU, the hooks build's Ctrl-V (`0x16`) then asks the display for its smallest other settable mode, 640×480, on the presenter's behalf through `ActiveDisplay::set_mode`. The compositor must log `[COMP] output changed output=640x480`, the app's whole frame (its window found by the app's pid in the created line; any other window fails the lane) must be on the smaller output where `wm::fit_inside` puts it, and the capture must match the host render at 640×480, with the rail laid out for 480 rows.

## Pixels, alpha and colour

| `PixelFormat` | Value | Layout | Semantics |
|---|---|---|---|
| `Xrgb8888` | 1 | little-endian `0xXXRRGGBB`; bytes B, G, R, X | always opaque; consumers ignore X, producers write `0xFF` |
| `Argb8888Premultiplied` | 2 | little-endian `0xAARRGGBB`; bytes B, G, R, A | R, G, B premultiplied by A; each colour channel ≤ A |

There is no straight-alpha format.

**`over`.** `graphics::pixel::over(src, dst)` is the reference premultiplied source-over for B, G, R, A byte arrays: `out = src + div255(dst × (255 − src.a))` per channel, where `div255(x) = (x + 128 + ((x + 128) >> 8)) >> 8`. A source channel above its alpha is clamped to alpha before blending (never undefined behaviour), and the output never exceeds 255. Raster (#111), compositor (#112) and tests all use this exact rounding.

**Colour space.** `ColorSpace::Srgb = 0` is the only value. Pixel values are sRGB-encoded and M10 blends in encoded space, a documented approximation. `ColorSpace` is carried on every `Commit` so linear-light blending can arrive later as a compositor quality tier without a protocol change.

**Buffer layout.** `BufferLayout::new(width, height, stride_bytes, format)` is the only constructor path (fields are private), and every product is checked:

- `width` and `height` in `1..=MAX_SURFACE_EXTENT` (4096), else `EmptyExtent` or `ExtentTooLarge`;
- `stride_bytes % 4 == 0`, else `StrideMisaligned`;
- `width × 4 ≤ stride_bytes ≤ MAX_STRIDE_BYTES` (16384), else `StrideTooSmall` or `StrideTooLarge`;
- `stride_bytes × height ≤ MAX_BUFFER_BYTES` (8 MiB), else `BufferTooLarge`;
- `BufferLayout::packed` uses `align_up(width × 4, 64)` as the stride;
- the compositor also requires `layout.fits_in(byte_len)` against the kernel-attested buffer length (`BufferTooSmall`, planned in #112).

## Coordinate model

| Space | Type | Origin and units | Used for |
|---|---|---|---|
| global logical | `Point`, `Rect` (i32 position, u32 size) | output top-left; +x right, +y down | compositor placement (never client-set) |
| surface-local logical | `Rect`, `Fixed24_8` | surface top-left | opaque and input regions; pointer positions |
| buffer | `BufferRect` (u16 fields) | buffer pixel (0, 0) | damage; present damage |

- **Scale.** `Scale120` counts 1/120 steps; `Scale120::ONE` = 120 = 1.0. Physical = logical × scale / 120, positions rounded down and sizes up. M10 accepts only `ONE`, so the mapping is the identity; any other value is `InvalidScale` (value 0 is rejected by the codec, other values by `SurfaceState::attach` and `WindowConfig::validate_m10`).
- **Output.** `Welcome` carries `OutputInfo { id, mode, logical_size }`: the physical mode and the logical size are separate fields.
- **Pointer.** Positions are `Fixed24_8` (signed 24.8 fixed point), surface-local.
- **Rectangles** are half-open `[x, x + width) × [y, y + height)`.
- **Checked arithmetic.** `Rect::validate` rejects a width or height above `i32::MAX` and any right or bottom edge that overflows i32. `intersect`, `union_bounds` and `clip_to` return `Result<Option<Rect>, GeometryError>`; an empty intersection is `Ok(None)`. `BufferRect::clip_to_extent` works in u32, so u16 damage cannot overflow.
- **`RectSet<N>`** is bounded: zero-area rects are dropped, and an insert beyond `N` collapses the set to its bounding box (`is_collapsed`). A set never grows.
- **Buffer versus surface rects.** Damage is in buffer pixels and is clipped to `[0, 4096)²` at request time and to the committed buffer size at commit and latch. Regions are surface-local logical rects with the same two clip points. Clients never set their absolute window position; they may only request `BeginMove` or `BeginResize` with a live input serial, and placement is compositor policy.

## Identities and generations

Every generation starts at 1; generation 0 is invalid on the wire. Releasing a slot bumps its generation, and a slot whose generation reaches the maximum retires instead of wrapping.

| Id | Width | Layout | Minted by | Scope |
|---|---|---|---|---|
| `SharedBufferId` | u64 | slot 0..16, generation 16..48, bits 48..64 zero | kernel (#195) | global; also `ResourceRef.id` |
| `ConnectionId` | u64 | same shape as `SharedBufferId` | kernel port (#200) | bound to (client holder, compositor instance) |
| `ObjectId` (`SurfaceId`, `WindowId`, `ClientBufferId`) | u32 | slot 0..8, generation 8..32 (max `MAX_OBJECT_GENERATION` = `0xFF_FFFF`) | compositor | one connection |
| `OutputId` | u32 | output index 0..8, backend epoch 8..32 | kernel display module | global; epoch bumps on reset or mode change |
| `InputDeviceId` | u32 | device index 0..8 (`KEYBOARD_INDEX` 0, `MOUSE_INDEX` 1), generation 8..32 | kernel input module | informational, never authority |
| `Serial` | u32 | 0 reserved as "none" | compositor, one `SerialMinter` per connection | one connection; compared by equality only |
| `RawInputRecord.seq` | u64 | starts at 1, +1 per queued record | kernel | per boot |

**Connection-scoped objects (S1).** Each connection has one `ObjectTable<S, W, B>` holding surfaces, windows and buffers in a single generational id space of `MAX_OBJECTS_PER_CLIENT` (20) slots. Consequences:

- an id resolves only in the caller's own table, so guessing another client's id is meaningless, and the same raw id in two tables names each table's own object or nothing;
- lookup errors map through `lookup_error_code`: never-issued or malformed → `InvalidObject`; stale or retired → `StaleObject`; a live id of another kind → `WrongObjectKind`;
- insert checks the per-kind per-client cap, then the per-kind compositor-wide cap (`GlobalBudget`), then table capacity; every failure is `LimitExceeded` and changes nothing. Per-kind caps mean no kind can starve another;
- slot retirement exhausts only the retiring connection's table. There is no cross-connection generation floor, because one would be a shared exhaustible resource;
- any compositor state that spans connections (focus, grabs, stacking order, pending release or frame bookkeeping, damage history) **must be keyed by a generation-safe connection id plus the object id**, never by the object id alone (#112).

**Serials.** `SerialMinter` starts at 1, increments by one and skips 0 on wrap. One minter per connection is shared by every window of that connection and by input serials, so an ack meant for one window can never match another.

**Window handles (#237).** `WindowHandle(u32)` is the compositor-global name of a listed window, issued only on connections that negotiated `WINDOW_LIST` (which needs `GFX_SHELL`), for the rail's task list. It fills the `GlobalWindowToken` reservation. Handles start at 1, skip 0 and are not reused while the compositor runs; a window shown again after a hide gets a new one. A handle confers nothing by itself.

## Lifecycles

### Connection

```text
AwaitingHello --Hello, negotiate ok--> Established --fatal error / close()--> Closed
      |                                     |
      +--any other frame, failed Hello------+--second Hello--> Closed (UnsupportedVersion)
```

`ConnectionPhase::admit(frame)` decides every inbound frame:

1. `Closed` → `Discard`.
2. Decode. On a decode error before `Hello`, a recoverable code is escalated to `UnsupportedVersion`, because nothing may precede `Hello`.
3. `Hello` while `AwaitingHello` → `negotiate(v, f, SERVER_VERSION, M10_SERVER_FEATURES)`. Success → `Welcome` and `Established`; failure → fatal `UnsupportedVersion` with the Hello tag and no `Welcome` (S9: the code is always `UnsupportedVersion`, never forwarded).
4. Any other request before `Hello`, or a second `Hello` → fatal `UnsupportedVersion`.
5. Otherwise → `Dispatch { tag, object, request }`.

Handlers route their semantic errors through `ConnectionPhase::fail`, so fatality is decided in one place. The compositor then resolves object ids in field order (header `object` first, then body ids such as `AssignRole.parent`) before any semantic check.

### Buffers

```text
client: allocate SharedBuffer (#195) -> render
        -> RegisterBuffer{layout} + transfer ---------> BufferRegistered(ClientBufferId)
        -> Attach{buffer} -> Damage -> Commit ---------> buffer is BUSY (client must not write)
compositor latch (composition start) -----------------> BufferReleased(previous current)
newer Commit before latch ----------------------------> BufferReleased(superseded latest)
        -> UnregisterBuffer (only when idle) ---------> BufferUnregistered
```

Synchronisation is ownership handoff; there are no fences. After `Commit` a buffer is busy until `BufferReleased`. No control data lives in shared memory, and pixel bytes are untrusted data: a misbehaving writer corrupts only its own surface.

- **Register (planned, #112/#200).** `RegisterBuffer { layout }` carries only the layout; the `SharedBuffer` capability travels in the port transfer slot, never in the frame. The kernel-attested `byte_len` must satisfy `layout.fits_in(byte_len)` (`BufferTooSmall`); a missing or wrong-class transfer is `TransferMissing` or `TransferWrongClass`. At most `MAX_BUFFERS_PER_CLIENT` (8) per connection and `MAX_REGISTERED_BUFFERS` (16) compositor-wide.
- **Attach.** `SurfaceState::attach` stores the pending buffer. Scale ≠ 120 → `InvalidScale` (checked first). A buffer that is busy anywhere on the connection → `BufferBusy`. `None` means detach.
- **Commit.** See [Surfaces](#surfaces). `BufferTracker::commit` releases the superseded `latest`.
- **Latch.** `SurfaceState::latch` calls `BufferTracker::composited`, which promotes `latest` to `current` and releases the old `current`.
- **Unregister.** A busy buffer → `BufferBusy`, and it stays registered. A pending attach of a buffer that was unregistered before commit fails at commit through the resolver (`StaleObject`).

`BufferTracker<N>` keeps one entry per surface holding a busy buffer: `current` (composited; the compositor may re-read it) and `latest` (committed, not yet composited: empty, a buffer, or detach). Busy buffers per surface never exceed `MAX_IN_FLIGHT_BUFFERS_PER_SURFACE` (2). `ConnectionBufferTracker` has `MAX_BUFFERS_PER_CLIENT` entries, so a compositor that enforces the buffer cap never sees `LimitExceeded` from it. Release ordering, proven by `superseded_latest_is_released_at_commit_and_old_current_at_latch`:

| Step | Released |
|---|---|
| commit A | — |
| latch | — |
| commit B | — |
| commit C | B (never composited; released at supersede) |
| latch | A (the old current) |
| detach commit | — |
| latch | C |

`DestroySurface` calls `BufferTracker::remove_surface`, which returns `[current, latest]`; the compositor posts `BufferReleased` in that order.

### Surfaces

A surface is double-buffered: requests change `PendingState`; `Commit` applies it atomically to `CommittedState`.

```text
CreateSurface -> SurfaceCreated
AssignRole (once) | Attach | Damage | SetOpaqueRegion | SetInputRegion   (pending only)
Commit -> validate (no mutation) -> apply (infallible) -> CommitOutcome
composite -> latch -> Latch{released, damage, geometry_changed}
DestroySurface -> window destroyed first, then [current, latest] released
```

**Role.** `assign_role` checks `RoleAlreadyAssigned` first, then `validate_role`, then `validate_parent`; the role is recorded only on success, so a denied surface stays role-less and may try again. See [Roles](#surface-roles).

**Damage** (`damage`): more than 5 rects in one call → `InvalidDamage`. Rects are clipped to `[0, 4096)²`; zero-area and fully-outside rects are dropped. Overflow of the 16-rect set collapses to the bounding box and never errors.

**Regions** (`set_opaque_region`, `set_input_region`): more than 3 rects, or any rect failing `Rect::validate`, → `InvalidRegion`, all-or-nothing. `replace = true` starts from empty; `replace = false` appends.

- Opaque overflow past `MAX_REGION_RECTS` (8) degrades to `OpaqueRegion::Degraded`, which means "not opaque" (a safe hint). It is sticky until the next `replace = true`.
- Input overflow fails the request with `InvalidRegion` and leaves pending unchanged (S2). There is no overflowed input state.
- A clipped rect equal to `EXTENT_RECT` (`{0, 0, 4096, 4096}`) normalises the input region to `WholeSurface` before the capacity check (C21). This is how a client restores the default. `replace = true` with count 0 means no input. Appending to `WholeSurface` is a no-op.

**Commit validation order** (first failure wins; on any error the surface, the tracker and the configure state are unchanged):

1. `ack = Some(s)`: no window, or `window.check_ack(s)` fails → `SerialMismatch`.
2. A window that was never configured and `ack = None` → `NotConfigured`.
3. Pending `Attach(b)` → `resolve(b)` (the compositor's lookup; its error passes through unchanged). The resolver runs exactly once, and only for `Attach`.
4. `tracker.check_commit` → `BufferBusy`, then `LimitExceeded`.

**Apply** (infallible):

- the ack is applied atomically with the commit (`outcome.acked`);
- `outcome.released` is the superseded `latest`;
- `geometry_changed` is true when (mapped, width, height) changed; commit damage is empty when unmapped, the full buffer when geometry changed, otherwise pending damage clipped to the buffer;
- commit damage accumulates into unlatched damage (collapsing at 16);
- the opaque and input regions are clipped to the buffer size (`Degraded` commits as empty);
- the pending buffer resets to `Unchanged` and pending damage clears; regions and scale persist;
- a commit on a role-less or window-less surface is allowed.

**Composite scheduling (S6).** `CommitOutcome.schedule_composite = geometry_changed || !commit_damage.is_empty() || request_frame || buffer_identity_changed`, where the buffer identity changed on `Attach` of a different id or on `Detach` of a committed buffer. A damage-less buffer swap therefore still schedules a composite, so a double-buffered client's handoff never waits for unrelated damage. A redundant commit schedules nothing, and a composite with no damage still submits no present (S3).

**Latch damage clipping (S7).** `Latch.damage` is the accumulated unlatched damage clipped to the size of the committed buffer being latched, so damage recorded before a shrink never escapes the new buffer. A second latch with no new commit hands over nothing and releases nothing.

**Input hit-testing.** `CommittedState::accepts_input_at(point)` is bounded by the committed surface size and the committed input region.

### Windows

A window is the role object of one `Toplevel` surface. `WindowId` is distinct from `SurfaceId` and from process identity.

```text
CreateWindow(surface) -> WindowCreated
compositor: ConfigureState::send(minter, cfg) -> Configure{serial, size, scale, decoration, states, bounds}
client:     AckConfigure(serial)  or  Commit{ack: serial}  -> configured
Show | Hide | SetTitle | SetSizeLimits | BeginMove | BeginResize
compositor: CloseRequested -> client: DestroyWindow
```

- **Create (S4).** `CreateWindow` on a role-less or non-`Toplevel` surface → `NotPermitted`; a second `CreateWindow` on the same surface → `RoleAlreadyAssigned`. One window per surface. Enforced in #112 (planned).
- **Configure vocabulary.** `WindowConfig::validate_m10` checks, in order: size or bounds above 4096 → `InvalidLayout`; scale ≠ `ONE` → `InvalidScale`; decoration ≠ `Server` or any state other than `ACTIVATED` → `UnsupportedFeature`. `WindowStates` reserves `MAXIMIZED`, `MINIMIZED`, `FULLSCREEN` and `RESIZING` on the wire for later milestones. Size 0 means the client chooses; bounds 0 means unbounded.
- **Outstanding configures (D12).** At most `MAX_OUTSTANDING_CONFIGURES` (4) per window. A refused `send` consumes no serial. On `LimitExceeded` the compositor keeps the newest wanted config and re-sends after the client acks; clients never see this error.
- **Ack (D10, C24).** `AckConfigure(s)` and `Commit.ack = s` are the same operation; the commit form is applied atomically with the commit and only if the whole commit succeeds (D9). Acking `s` consumes `s` and every older outstanding serial. A re-ack, a superseded serial, an unknown serial or serial 0 → `SerialMismatch` with state unchanged.
- **First configure (D11).** A windowed surface cannot commit before its first ack (`NotConfigured`) unless the commit itself carries a valid ack.
- **Placement.** `BeginMove` and `BeginResize` must reference a live pointer-press serial; `ResizeEdges` accepts a single edge or one vertical plus one horizontal edge. Placement, focus, z-order and decorations are compositor policy (#115).
- **Decorations** are server-side (`DecorationMode::Server`); `Client` is reserved for the `CLIENT_DECORATIONS` feature.

### Frames

`FrameState` is `Idle`, `Armed` or `AwaitingPresent { present_seq }`, with at most one callback per surface.

```text
Commit{request_frame}          Idle -> Armed     (a request while Armed/Awaiting merges)
real present (in flight/next)  Armed -> AwaitingPresent{seq}   via frame_submitted(seq)
completion with seq' >= seq    AwaitingPresent -> Idle, FrameDone{presented_ns, output_seq}
```

Rules (S3):

- A composition with no damage submits **no** `PRESENT`. The compositor never presents just to answer a frame request.
- An armed callback rides the present already in flight, or the next real present; `FrameDone` is **never** fired immediately, which would create a client–compositor spin loop.
- `FrameDone` fires on the first observed completion with `completed_seq ≥ present_seq`, whether the present succeeded or timed out, so a timed-out present still unblocks a render loop (D16). `presented_ns` and `output_seq` are the display's `completed_ns` and `completed_seq`.
- The compositor may withhold `FrameDone` indefinitely from occluded surfaces.
- Clients must not gate input handling or commits on `FrameDone`: a commit is always allowed.

### Teardown

- **Connection close (S8).** Every connection teardown path (client exit, revoke, protocol disconnect, queue overflow) calls `ObjectTable::close(&mut budget)`. It returns every live object's budget to the `GlobalBudget` and resets the table in place; the next connection starts with a table equivalent to `ObjectTable::new()`. Budget release `debug_assert!`s against underflow (a foreign or mismatched budget) and saturates in release builds.
- **Storage (S8).** An `ObjectTable<SurfaceState, _, _>` is about 24 KB per connection. The compositor keeps its tables in static or heap memory, never on the stack; `close` works in place so no by-value move is needed.
- **Kernel ordering (P4).** Port teardown and work-set release are landed in #200 (`port::on_holder_exit`, `work_set::on_holder_exit`), and input-consumer release in #113 (`input::release_consumer_for_holder`), all in the shared teardown hook order before `revoke_for_holder`. Shared-mapping teardown is landed in #195 (`TeardownHook::SharedMappings`, after `revoke_for_holder` and before thread reap and address-space destroy). Display presenter release is landed in #111 (`display::release_presenter_for_holder`: drops the presenter binding and wake, unmaps the holder's scanout kernel grants; the buffers stay bound to the output). The #118 baseline proof is the desktop lane's `[RSRC]` compare ([Desktop (#118)](#desktop-118)). On every registered teardown path: port teardown (close the holder's connections and notify the server, or mark every connection `ServerGone` if the holder was the server); display presenter release; input-consumer release; `revoke_for_holder`; shared-mapping teardown; `destroy_process_address_space` for private pages. `ResourceSnapshot` includes `port_connections`, `ports_served` and `work_sets` (#200) and `shared_mappings` (#195: shared-window rows, live or orphaned). The accounting is exact: the scanout kernel-grant rows presenter release (step 2) unmapped plus the rows step 5 removed must equal the snapshot, and step 5 must leave zero rows for the exiting PID (`shared_mapping_release_accounts_for_every_snapshot_row`); the shared-buffer lane checks the count returns to baseline. `DesktopResourceSnapshot` (#118) adds queued port requests and events, undelivered transfers, shared-buffer pages, the presenter, presenter-wake and input-consumer bindings, scanout buffers and VirtIO-GPU resources.

## Surface roles

Role authority comes only from the kernel-stamped rights of the caller's `Graphics` capability, via `RoleGrant::from_rights_bits` (all bits other than the three role bits are ignored), and never from request fields. The layer is derived by the compositor and is not on the wire.

| `SurfaceRole` | Value | Requires | `Layer` |
|---|---|---|---|
| `Toplevel` | 1 | `GFX_CONNECT` | `Windows` (1) |
| `Popup` | 2 | `GFX_CONNECT`; parent is another `Toplevel` or `Popup` surface of the same connection | `Windows` (1) |
| `Background` | 3 | `GFX_CONNECT \| GFX_SHELL` | `Background` (0) |
| `ShellPanel` | 4 | `GFX_CONNECT \| GFX_SHELL` | `ShellFurniture` (2) |
| `SystemOverlay` | 5 | `GFX_CONNECT \| GFX_OVERLAY` | `TrustedOverlay` (3) |
| `Cursor` | 6 | reserved | — |
| `Subsurface` | 7 | reserved | — |

`Layer::Cursor` (4) is compositor-internal: the M10 pointer is drawn by the compositor. `validate_role` precedence:

1. `Cursor` or `Subsurface` → `UnsupportedFeature`, regardless of the grant.
2. No `GFX_CONNECT` → `RoleForbidden` for every role.
3. The role-specific right is missing → `RoleForbidden`.

`GFX_OVERLAY` does not imply `GFX_SHELL`. `GFX_SERVE` alone authorises no role. `validate_parent`: `Popup` without a valid non-self parent → `InvalidParent`; any other role with a parent → `InvalidParent`.

Z-order, bottom to top: `Background`, `Windows` (compositor stacking), `ShellFurniture`, `TrustedOverlay`, cursor. Only the compositor draws the trusted overlay; no process holds `GFX_OVERLAY` in M10.

## Wire protocol summary

Authoritative: `graphics::protocol` (`mod.rs`, `request.rs`, `event.rs`, `frame_spec.rs`), with every body table in the rustdoc of `protocol/reference.rs`. Do not re-derive offsets from this document.

Every compositor message is exactly one 64-byte frame (`FRAME_BYTES`), little-endian, carried as the payload of one port message (#200). Pixels never travel in frames; they live in shared buffers.

| Offset | Width | Field | Rule |
|---|---|---|---|
| 0 | 2 | `opcode` | requests `0x0001..=0x7FFF`, events `0x8001..=0xFFFF`; `0x0000` and `0x8000` are never valid |
| 2 | 1 | `flags` | must be 0 |
| 3 | 1 | reserved | must be 0 |
| 4 | 4 | `tag` | client-chosen; reply events echo it; unsolicited events use 0 |
| 8 | 4 | `object` | the target object, and only here (A1): per opcode, must be 0, required, optional, or raw echo (`Error` only) |
| 12 | 52 | body | per opcode (`BODY_OFFSET`, `BODY_BYTES`); every unassigned byte is padding and must be 0 |

Protocol version `1.0` (`PROTOCOL_MAJOR`, `PROTOCOL_MINOR`); `M10_SERVER_FEATURES` = `Features(0)`. No magic and no in-frame version.

**Decode order** (the first failing step decides the error):

1. length ≠ 64 → `MalformedFrame`;
2. `flags` ≠ 0 → `ReservedBitsSet`;
3. reserved byte ≠ 0 → `ReservedBitsSet`;
4. opcode not in this direction's table, including every reserved-range opcode → `UnknownOpcode`;
5. header `object` rule: nonzero when it must be 0 → `ReservedBitsSet`; required and 0, or generation 0 → `InvalidObject`;
6. static padding → `ReservedBitsSet`;
7. fields in ascending offset order, each with its own rule (unused counted-array slots must be zero).

`encode` applies the same field validation as `decode` and returns the same error. `decode(encode(v, t))` is the identity for every canonical value (`golden_frames`, `all_requests_round_trip`, `all_events_round_trip`).

**Fatality.** `ProtocolError::is_fatal` is true for `UnsupportedVersion`, `MalformedFrame` and `ReservedBitsSet` only. A recoverable error produces `Event::Error { object, request_opcode, code }`, with the request's tag and raw header object echoed, and the connection stays open. A fatal error produces a best-effort `Error` followed by disconnect with `DisconnectReason::ProtocolViolation(code)`. A client that fails to decode an event treats it as fatal and closes. `UnknownOpcode` is recoverable, so a newer client can probe.

| `DisconnectReason` | u32 |
|---|---|
| `ClientExit` | 1 |
| `ServerExit` | 2 |
| `QueueOverflow` | 3 |
| `Revoked` | 4 |
| `ProtocolViolation(code)` | `0x0001_0000 \| code` (fatal codes only) |

**Messages.**

| Group | Requests | Events |
|---|---|---|
| connection | `Hello` 0x0001 | `Welcome` 0x8001, `Error` 0x8002 |
| buffers | `RegisterBuffer` 0x0010, `UnregisterBuffer` 0x0011 | `BufferRegistered` 0x8010, `BufferReleased` 0x8011, `BufferUnregistered` 0x8012 |
| surfaces | `CreateSurface` 0x0020, `DestroySurface` 0x0021, `AssignRole` 0x0022, `Attach` 0x0023, `Damage` 0x0024, `SetOpaqueRegion` 0x0025, `SetInputRegion` 0x0026, `Commit` 0x0027 | `SurfaceCreated` 0x8020, `FrameDone` 0x8021 |
| windows | `CreateWindow` 0x0030, `DestroyWindow` 0x0031, `SetTitle` 0x0032, `SetSizeLimits` 0x0033, `Show` 0x0034, `Hide` 0x0035, `BeginMove` 0x0036, `BeginResize` 0x0037, `AckConfigure` 0x0038 | `WindowCreated` 0x8030, `Configure` 0x8031, `CloseRequested` 0x8032 |
| keyboard | — | `KeyboardFocus` 0x8040, `Key` 0x8041, `ModifiersChanged` 0x8042 |
| pointer | — | `PointerEnter` 0x8050, `PointerLeave` 0x8051, `PointerMotion` 0x8052, `PointerButton` 0x8053, `PointerAxis` 0x8054 |
| seat | — | `InputReset` 0x8060 |
| text input (`TEXT_INPUT`) | `SetKeyboardLayout` 0x0100 (`GFX_SHELL` or `GFX_SETTINGS`), `SetComposition` 0x0101 | `Text` 0x8100, `KeyRepeat` 0x8101, `Preedit` 0x8102 |
| window list (`WINDOW_LIST`, shell only) | `ActivateWindow` 0x0700 | `WindowAdded` 0x8700, `WindowTitle` 0x8701, `WindowRemoved` 0x8702, `WindowFocused` 0x8703, `WindowMinimized` 0x8704 |
| output events (`OUTPUT_EVENTS`) | `ListDisplayModes` 0x0800, `SetDisplayMode` 0x0801 (`GFX_SETTINGS` only, #473) | `OutputChanged` 0x8800, `DisplayModeOffered` 0x8801 |
| clipboard (`CLIPBOARD`) | `ClipboardOffer` 0x0900, `ClipboardOfferData` 0x0901 | `ClipboardRequest` 0x8900, `ClipboardPaste` 0x8901, `ClipboardData` 0x8902 |

Per-frame limits: `Damage` carries at most `DAMAGE_RECTS_PER_FRAME` (5) `BufferRect`s and the region requests at most `REGION_RECTS_PER_FRAME` (3) `Rect`s; larger sets use several requests before one `Commit`. `SetTitle` carries a `WindowTitle` of at most `MAX_TITLE_BYTES` (40) bytes of UTF-8, truncated on a character boundary by the encoder. `Commit` carries `request_frame`, `color_space` and an optional configure `ack`.

**Input events** are raw and focus-routed by the compositor: `Key` carries a HID usage (`KeyUsage`, page 0x07) and `KeyState`, not text. Clients never name the surface that receives input; they receive `KeyboardFocus`, `PointerEnter` and `PointerLeave` for their own surfaces only, with surface-local `Fixed24_8` positions. `Key`, `PointerEnter`, `PointerLeave` and `PointerButton` carry a `Serial` from the connection's minter (move, resize and future popup grabs quote it); `Key`, `PointerMotion`, `PointerButton` and `PointerAxis` carry a monotonic `time_ns`. `Key` also carries the current `Modifiers`.

**Text input (#309).** A client that wants typed text sets `Features::TEXT_INPUT` in `Hello`. The compositor owns the keyboard layout (`graphics::keymap`) and key repeat, so every app gets the same text for the same keys; a client that does not ask (a game) keeps raw `Key` events only and gets no repeats.

- `Text` (0x8100): `serial` u32 @12, `time_ns` u64 @16, `len` u8 @24 (1..=36), 25..28 zero, UTF-8 @28 (`len` bytes, the rest zero; `TextRun`, no control characters). It follows the `Key` press or `KeyRepeat` that produced it, carries the same serial, and goes only to the focused surface's client.
- Text is printable characters only. Enter, Tab, Backspace, Escape, Delete, arrows, navigation and function keys produce none, and nothing is typed while Ctrl, Alt or Super is held: the client maps those from `Key` and `Modifiers`, so no keystroke reaches it twice. The one exception is AltGr (below). Keypad digits need Num Lock (Shift inverts it).
- **Layouts (#470).** Each layout is a table in `graphics::keymap` (`LAYOUTS`): per key usage a `Symbol` (`None`, `Char`, or `Dead(DeadKey)`) at four levels (plain, Shift, AltGr, Shift+AltGr), and whether Caps Lock acts as Shift on that key. Space and the keypad are shared; only the keypad decimal key differs. Shipped: US (`us`, id 1, the #309 behaviour unchanged), UK (`uk`, 2), German QWERTZ (`de`, 3) and French AZERTY (`fr`, 4), written from the Windows layouts (`kbdus`, `kbduk`, `kbdgr`, `kbdfr`). On UK, German and French the right Alt is AltGr: with it (and neither Ctrl, Super nor the left Alt) the AltGr level types, for example German AltGr+Q `@` and AltGr+E `€`, so the `Key` carries `ALT` and a `Text` follows; on US the right Alt is a plain Alt. Caps Lock shifts the letters on every layout, ä, ö and ü on German, and the digit row on French (Caps Lock types its digits); it never changes the AltGr levels. UK, German and French give the ISO key left of Enter the same row under both `0x32` and `0x31`. Simplifications: Ctrl+Alt does not stand in for AltGr, and Caps Lock does not capitalise AltGr characters (UK `á` stays `á`; Shift+AltGr gives `Á`).
- **Dead keys.** A dead key (German `^`, `´` and `` ` ``; French `^`, `¨`, AltGr `~` and AltGr `` ` ``) sends its `Key` and no `Text`; `Layout::lookup` reports it as `Symbol::Dead`, and the compositor composes it with the next key (below).
- `SetKeyboardLayout` (0x0100): object 0, `layout` `LayoutId` u16 @12 (0 is `MalformedFrame`), 14..64 zero. Makes that layout the active one for every client from the next key on; nothing already sent changes, and a held key's later repeats use the new table. Refused, recoverably, with `UnsupportedFeature` if the connection did not negotiate `TEXT_INPUT` or the id names no layout this compositor has, and with `NotPermitted` unless the request's envelope carries `GFX_SHELL` or `GFX_SETTINGS` (#473). The desktop shell holds the first and the Settings rows the second; no other client can change the layout. Success sends nothing.
- **Initial layout.** `Config::layout`, US by default. `keymap::by_name` parses a launch-option value (exactly `us`, `uk`, `de` or `fr`). The boot option that would carry it to the compositor is not wired yet: the compositor binary starts on US. A layout chosen in Settings (#473) is put back in force at boot by Settings' boot instance, which sends `SetKeyboardLayout` once the compositor runs (see [SDK-APPLICATIONS.md](SDK-APPLICATIONS.md#settings-473)).
- `KeyRepeat` (0x8101): `serial` u32 @12, `time_ns` u64 @16, `usage` u16 @24, 26..28 zero, `modifiers` u16 @28 (Key's offsets without the state byte). The compositor repeats the most recently pressed key that repeats (`keymap::repeats`: not modifiers or lock keys) after a delay, at a rate; a `Text` follows each repeat that types. Repeat stops on that key's release, on another key press, on a focus change and on `InputReset`.

**Composed input (#472).** The compositor composes dead-key sequences for the focused `TEXT_INPUT` client from the layout tables and one shared composition table (`graphics::keymap::compose`, host-tested apart from the compositor). How a surface wants it is its `ComposeMode`:

| Mode (wire) | Who | What the client gets |
|---|---|---|
| `Plain` (0) | every surface until it asks otherwise | composed characters as ordinary `Text`; no `Preedit`. A client that knows nothing of composition types `é`, `ê`, `ñ`, `ü` on French and German this way. |
| `Preedit` (1) | a client that asks (composition enabled) | the same `Text`, plus `Preedit` with the pending accent, and an empty `Preedit` (clear) before the `Text` that commits it or whenever the composition is cancelled |
| `Off` (2) | a client that asks (composition disabled, for example a terminal that wants raw keys) | no composition: a dead key types nothing and the next key types its own character, as before #472 |

- `SetComposition` (0x0101): object = the `SurfaceId`, `mode` u8 @12 (0, 1 or 2; anything else is `MalformedFrame`), 13..64 zero. Sets the mode used while that surface has keyboard focus; success sends nothing. Refused, recoverably, with `UnsupportedFeature` if the connection did not negotiate `TEXT_INPUT`, and `InvalidObject` for a surface it does not own. Changing the focused surface's mode cancels a pending dead key (and clears its preedit).
- `Preedit` (0x8102): laid out as `Text` except that `len` is `0..=36` (`TEXT_RUN_MAX_BYTES`): `serial` u32 @12 (nonzero), `time_ns` u64 @16, `len` u8 @24, 25..28 zero, UTF-8 @28 (`len` bytes, no control characters, the rest zero). It replaces the client's preedit; `len` 0 clears it. It follows the `Key` that changed it and quotes its serial; a clear caused by a focus change, a layout switch, a mode change or `InputReset` carries a fresh serial and the input clock's time, and arrives before the `KeyboardFocus { None }` or `InputReset` that goes with it.
- **Commit is `Text`.** There is no separate commit event: the committed characters arrive as an ordinary `Text` right after the clear, quoting the same `Key` serial. A client that ignores `Preedit` (or is in `Plain`) still gets exactly the right text, and the commit replaces a selection just as typing does.
- **Rules** (`Composer::press`), with a dead key pending:
  - a letter the table composes types the composed letter, both cases: `´`+`e` → `é`, `` ` ``+`a` → `à`, `^`+`o` → `ô`, `~`+`n` → `ñ`, `¨`+`U` → `Ü`. The table covers every Latin-1 and Latin Extended-A letter with a precomposed form for the five accents (80 pairs, listed in `compose.rs`);
  - Space types the spacing accent (`^`, `´`, `` ` ``, `~`, `¨`);
  - any dead key (the same one again or another) types both accents and leaves nothing pending, as on Windows for these layouts (`^`,`^` → `^^`);
  - any other character types the accent followed by it (`^`+`x` → `^x`);
  - a key that types no text cancels the composition and types nothing: Escape, Backspace, Enter, Tab, arrows and other navigation and function keys, and any chord with Ctrl, Super or the left Alt (including the clipboard chords, which still act). The `Key` itself is delivered as always. An editor showing a preedit treats Backspace and Escape as consumed by the cancel (the `ui` editor does), so they delete nothing; a `Plain` client cannot tell and sees an ordinary Backspace;
  - modifier and lock keys leave it pending, so Shift or AltGr may be pressed between the dead key and the letter.
- A repeat of a held dead key types nothing and changes no preedit; a held letter after a composition repeats the base letter, never the composed one again.
- A pending dead key never outlives a focus change, a `SetKeyboardLayout` (the new table may not have it), a change of the focused surface's mode or lost input (`InputReset`).
- Clients without `TEXT_INPUT` are untouched: nothing is composed for them and their `Key` events and serials are exactly as before.
- **Versioning.** Both opcodes sit in the text-input ranges reserved for them, and no client sees `Preedit` without first sending `SetComposition`, so protocol 1.0 is unchanged. The one visible change for an existing `TEXT_INPUT` client is that on a layout with dead keys the key after a dead key may now type a composed character (or the accent and the character) where #470 typed the bare character; on US nothing changes, since it has no dead keys.
- **Client side.** `runtime::compositor::CompositorClient::set_composition` sends the request and `text_input` sorts `Preedit` and `Text` into "show this preedit" and "commit this text". The `ui` editor shows a preedit at the cursor ([Text editor](design/DESIGN-SYSTEM.md#text-editor)). Documents and the terminal do not send `SetComposition`, so both run in `Plain`.

**Window list (#237).** The desktop shell sets `Features::WINDOW_LIST` in `Hello` to learn which windows are open and which has focus, and to switch between them from the rail. The compositor offers the bit (`SHELL_SERVER_FEATURES`) only when the `Hello` envelope's rights carry `GFX_SHELL`; anyone else negotiates it off and never receives these events. Every frame has object 0.

- `ActivateWindow` (0x0700): `window` `WindowHandle` u32 @12 (nonzero), 16..64 zero. Raises and focuses the window, like a click, restoring it first if it is minimised.
- `WindowAdded` (0x8700): `window` @12, `pid` u64 @16 (the window's client as the kernel stamped it, so the shell can match the window to a launcher row), 24..64 zero. A `WindowTitle` for the same handle follows.
- `WindowTitle` (0x8701): `window` @12, `len` u8 @16 (0..=40), 17..24 zero, UTF-8 @24..64 (`len` bytes, the rest zero).
- `WindowRemoved` (0x8702): `window` @12. The window was hidden or destroyed, or its client left.
- `WindowFocused` (0x8703): `window` @12, 0 when no listed window has focus (a shell surface or nothing does).
- `WindowMinimized` (0x8704): `window` @12, `minimized` u8 @16 (1 minimised, 0 restored; anything else is `MalformedFrame`), 17..64 zero. A window is listed restored, so on listing (and in a new subscriber's snapshot) this follows `WindowTitle` only for a minimised window (#357).

**Output events (#314).** A client whose surfaces are sized to the output sets `Features::OUTPUT_EVENTS` in `Hello`; the compositor offers it to everyone (`M10_SERVER_FEATURES`), and the desktop shell asks for it. Toplevels need no event: a mode change reaches them as a `Configure` ([Display modes](#display-modes-314)).

- `OutputChanged` (0x8800): object 0, 12..24 zero, the new `OutputInfo` @24..56 laid out as in `Welcome`, 56..64 zero. Sent once per change, after the new mode took effect.

**Display settings (#473).** Two requests in the output events range let the Settings app list the output's modes and change them. Both need `OUTPUT_EVENTS` on the connection (`UnsupportedFeature` otherwise), so the client sees the change it asked for, and `GFX_SETTINGS` in the request's envelope (`NotPermitted` otherwise, checked on every request from the kernel-stamped rights, never a request field). Every frame has object 0. Codecs: `graphics::protocol::settings`.

- `ListDisplayModes` (0x0800): 12..64 zero. The compositor asks the display (`QUERY_MODES`) and answers with one `DisplayModeOffered` per entry, in the display's order, each quoting the request's tag. A display that gives no list is `UnsupportedFeature`.
- `DisplayModeOffered` (0x8801): `index` u8 @12, `count` u8 @13 (1..=`MAX_OFFERED_MODES`, `index < count`), `flags` u8 @14 (`ModeFlags`: `CURRENT`, `PREFERRED`, `SETTABLE`; other bits `MalformedFrame`), 15 zero, `width` u32 @16, `height` u32 @20, 24..64 zero. Each side is `1..=MAX_SURFACE_EXTENT` on the wire; anything else is `MalformedFrame`.
- `SetDisplayMode` (0x0801): `width` u32 @12, `height` u32 @16 (each `1..=MAX_SURFACE_EXTENT`, else `MalformedFrame`), 20..64 zero. The compositor issues `SET_MODE` for it. A size the display does not offer as settable is `UnsupportedFeature`, one it cannot take yet (a present or another change in flight) `BufferBusy`. Success sends nothing; the change then reaches every client as any mode change does ([Display modes](#display-modes-314)): `OutputChanged` to `OUTPUT_EVENTS` clients and a `Configure` with the new bounds to every toplevel.

### Clipboard (#457)

Authoritative: `graphics::protocol::clipboard` (bounds, `ClipboardChunk`, `ClipboardAssembler`), `compositor::clipboard` (state and rules), `compositor/src/compositor/clipboard.rs` (routing). Client helpers: `clean_slate_runtime::compositor::{CompositorClient::offer_clipboard, PasteReceiver}`; editor operations: `clean_slate_ui::editor::Editor::{copy, cut, paste}`.

The compositor holds the clipboard: one UTF-8 text item of at most `MAX_CLIPBOARD_BYTES` (16 KiB), tagged with the connection (and so the pid and domain) that set it. The compositor has no heap (its manifest row has `memory_pages: 0`), so the clipboard, one offer being reassembled and one paste being delivered are three static buffers of that size, 48 KiB in all; the compositor image stays well inside the loader's 512-page limit.

**Security rule.** There is no request that reads the clipboard. Text reaches a client only as a `ClipboardPaste` the compositor sends after it saw the paste chord while that client's surface had keyboard focus, and only that client gets it. A client sets the clipboard only by answering a `ClipboardRequest`, which the compositor sends only after it saw the copy or cut chord while that client's surface had keyboard focus, quoting that request's serial. A background client cannot set or read the clipboard, and nothing a client sends can name another client's text.

**Chords.** Ctrl+C (copy), Ctrl+X (cut) and Ctrl+V (paste), with or without Shift, and with neither Alt, AltGr nor Super held, judged by the character the active layout types on the key without modifiers (`compositor::clipboard::chord`), so they follow the letters on AZERTY and QWERTZ. A key repeat is never a chord. Only a connection that negotiated `CLIPBOARD` has chords: for any other client every key, Ctrl+C included, is delivered exactly as before, and nothing is intercepted. A `CLIPBOARD` client still gets every raw `Key` of the chord, byte for byte; the clipboard event follows the press and quotes its serial, and no extra serial is minted. That is how the terminal keeps Ctrl+C as an interrupt (#460): it negotiates the feature, sends the interrupt on the `Key` and declines the `ClipboardRequest` that follows (or offers only on Ctrl+Shift+C, which it can tell from the `Key`'s modifiers).

**In the apps (#460).** Documents and the terminal negotiate `CLIPBOARD`; neither gains a manifest grant.

- *Documents* (`documents/src/session.rs`, `App::{clipboard_text, offered, paste}`): Ctrl+C offers the editor's selection and Ctrl+X offers it then deletes it as one undo step; Ctrl+V pastes at the cursor in place of the selection, as one undo step (`Editor::paste`). It declines (an empty offer) with nothing selected, no file open, a prompt or the rename field up, a cut of a read-only file ("This file is read-only") and a selection over 16 KiB ("Not copied: 16 KiB at most"). A paste the editor cannot hold is refused whole ("Not pasted: the file would pass 1 MiB or 65536 lines"); a paste with no file open says "Open a file to paste into"; one into a read-only file is refused; while the rename field is up a paste is typed into it (characters a name cannot hold are dropped, the invisible format characters among them; the editor keeps them, since a document may hold them). Console: `[DOC ] copy bytes=N`, `[DOC ] cut bytes=N`, `[DOC ] paste bytes=N` (`into=name` for the field), `[DOC ] paste refused bytes=N`.
- *Terminal* (`terminal/src/select.rs`, `terminal/src/session.rs`, `Terminal::paste`): dragging with the left button selects grid text (reverse video), from the cell the drag started on to the cell it is over, in reading order; a click without a drag selects nothing, and output, typing and scrolling the view end the selection. Ctrl+Shift+C offers it (rows joined by `\n`, trailing blanks dropped). Plain Ctrl+C stays the line editor's interrupt and its `ClipboardRequest` is declined, as are cut (Ctrl+X, Ctrl+Shift+X) and a request whose key press the terminal did not see with Shift; a decline leaves the clipboard as it was. Ctrl+V and Ctrl+Shift+V paste (the line editor uses neither) into the edit line at the edit point, typed and echoed like keys, and nothing is sent: a line break inside the text (including U+2028 and U+2029) becomes one space, those at its end are dropped, a tab becomes a space, and other control characters and the invisible format characters (`graphics::protocol::clipboard::is_hidden_in_a_line`: bidi controls, zero-width characters, the soft hyphen, tags) are dropped and counted, so a paste never runs a command nor shows something other than what runs; the user presses Enter. What does not fit the edit line (255 characters) is dropped and counted. Console: `[TERM] copy bytes=N`, `[TERM] paste bytes=N dropped=M`.

**Copy and cut.** The chord makes the press's serial the one pending offer. The client answers with `ClipboardOffer { serial, total }` then `total` bytes in `ClipboardOfferData` chunks; `total` 0 declines and changes nothing. The compositor accepts an offer only from the connection the request went to, quoting that serial, once; anything else is `SerialMismatch`. The pending offer and an offer in progress are cancelled by the next chord anywhere, by keyboard focus leaving that connection, and by its connection closing. Chunks must arrive in order (`offset` = bytes received so far, else `ClipboardRejected`), may not pass `total` (`LimitExceeded`), and the whole text must be UTF-8 (`ClipboardRejected`); a chunk naming no offer this connection has in progress, such as one interleaved by another connection, is `SerialMismatch` and leaves the offer alone. Every other failure abandons the offer. The text replaces the clipboard only when its last byte arrives, so a refused or abandoned offer leaves the old text in place. For a cut, the client deletes the selection itself.

**Paste.** The chord copies the text into the delivery buffer and the compositor sends `ClipboardPaste { serial, total }` then `ClipboardData` chunks to the focused client. Nothing is sent when the clipboard is empty, and a paste chord while a paste is still being delivered is ignored. Chunks are posted straight to the client's event ring once its outbox is empty, as fast as it reads them, so a paste is not bound by `CLIENT_EVENT_QUEUE_DEPTH`; other events may arrive between chunks. A flush that can post no chunk counts towards `MAX_DELIVERY_STALLS` (8) and the paste is abandoned after that many in a row; abandoning a paste never disconnects the client. While a paste is in flight the loop waits with the stall-retry deadline, as it does for a full outbox.

**Clearing.** The clipboard is emptied when the connection that set it closes for any reason (exit, close, revoke, protocol disconnect, overflow). Nothing is persisted: a compositor restart (the end of the desktop session) starts empty. So no text outlives the app it came from; keeping text after its app quits would need an explicit holder, such as a clipboard manager, and is not provided.

**Ledger record.** Each paste the compositor starts is a `PasteRecord { source, destination, bytes }`: the kernel-stamped pid and domain of the connection that set the text and of the one receiving it, and the byte count, never the text. The compositor keeps up to `PASTE_LOG_CAPACITY` (8) undrained records (`PasteLog`, overflow counted); the adapter drains them every iteration through the `PasteSink` trait, prints `[COMP] paste source=<pid> destination=<pid> bytes=<n>` (kept for lanes) and reports each to the kernel for the privacy ledger (#507) with `PORT_OP_REPORT_PASTE` (syscall 17, op 11): `rsi` its `GFX_SERVE` handle, `rdx` the source pid, `r10` the destination pid, `r8` the bytes, `r9` 0. The kernel (`kernel/src/service/paste_ledger.rs`) first authorises the caller, before it looks at any argument: only the registered, live server of a `Graphics` port, authorised as every serve operation is (the `GFX_SERVE` capability, the port's server and its instance generation); anyone else is `EACCES`, recorded like any refused serve operation, whatever its arguments. Then the report must be well formed (bytes 1..=`MAX_CLIPBOARD_BYTES`, `EINVAL` otherwise), and both pids must be ones the port still holds a connection from (`PortCore::serves_clients`): open, or closed with the close notice not yet taken by the compositor, so a client that left between its paste and the report is still named, but a pid that never connected, or whose close the compositor already took, is `EPIPE`, not audited and nothing written; the compositor cannot name a process that was not its client. On any failure the adapter prints `[COMP] paste ledger status=<status>`. The kernel then attests both apps itself (`net_app::app_of_instance`: the app of the instance that connected, as for the file ledger, or unattributed once that instance is gone) and writes one `AuditKind::Access` record of class `Graphics`, phase `Paste` (`clean_slate_capability::AccessRecord::paste`): `actor` and `app` the destination, `resource_id` the source app, `detail` the bytes and the source pid (`PasteDetail`), rights `GFX_CONNECT`. It is charged to the destination and counts against its ledger budget (`AUDIT_LEDGER_BUDGET`, #432), so ordinary audit traffic cannot displace it. The audit service persists it in the chain and files it in the destination app's ledger summary ([SECURITY-PRIVACY.md, Privacy ledger](SECURITY-PRIVACY.md#privacy-ledger)).

- `ClipboardRequest` (0x8900): `serial` u32 @12 (the chord's `Key` serial), `kind` u8 @16 (1 copy, 2 cut; else `MalformedFrame`), 17..64 zero.
- `ClipboardPaste` (0x8901): `serial` @12, `total` u32 @16 (1..=`MAX_CLIPBOARD_BYTES`, else `MalformedFrame`), 20..64 zero.
- `ClipboardData` (0x8902) and `ClipboardOfferData` (0x0901): `serial` @12, `offset` u32 @16, `len` u8 @20 (1..=`CLIPBOARD_CHUNK_BYTES` = 40, else `MalformedFrame`), 21..24 zero, `len` bytes @24 and the rest zero. `offset + len` above `MAX_CLIPBOARD_BYTES` is `LimitExceeded` in a request and `MalformedFrame` in an event. A chunk may end inside a character; only a whole transfer is UTF-8.
- `ClipboardOffer` (0x0900): `serial` @12, `total` u32 @16 (0 declines; above `MAX_CLIPBOARD_BYTES` is `LimitExceeded`), 20..64 zero.
- Request serials of 0 are `SerialMismatch`, as for every request. Every clipboard frame has object 0. A request from a connection that did not negotiate `CLIPBOARD` is `UnsupportedFeature`.

**Negotiation.** `Hello { version, features }` must be the first request; `Welcome` replies with the negotiated version and features and the output (`OutputInfo`: id, mode, logical size). `negotiate`:

- major mismatch → `UnsupportedVersion`;
- minor = min(client, server);
- features = client ∩ server ∩ `Features::KNOWN`; unknown bits are masked, never rejected.

### File picker (#458)

Authoritative: `graphics::protocol::picker` (messages), `compositor/src/compositor/picker.rs` (routing, the title rule and the system mark), `native-abi/src/picker.rs` and `kernel/src/service/file_picker.rs` (the kernel's sessions), `kernel/src/capability/object.rs` (`OBJECT_SUBOP_PICK`, `mint_picked_in`, `file_handle_directory`), the `file-picker` crate (the service; its state machine and arming in `state.rs` and `session.rs`) and `clean_slate_ui::picker` (its window). Client helpers: `clean_slate_runtime::picker::{request, outcome, PickSerials, verified_file, release}`.

An app with no storage grant gets one file the person picks. The picker is its own service (`FILE_PICKER_SERVICE_SPEC`, image `FilePicker`): it holds `Console`, `GraphicsAppRole` and `HomeDirectory` (`READ | WRITE | DIRECTORY` on home, no `DELEGATE`), lists home through that grant and draws its own window. Since #459 it also holds `OpenWith` and (#600) `LauncherStartWith`, a launcher connection that may send `START_WITH` and no `LIST` or plain `START`, for its "Open in Documents" action: in an open pick, with a file selected and after the 500 ms arming delay, the person's click hands that file to a Documents it starts, read only, and the app that asked for the pick is told `Cancelled` ([SECURITY-PRIVACY.md, Open-with](SECURITY-PRIVACY.md#open-with-459)). The desktop shell and the compositor gain no file access.

**Request.** An app that negotiated `FILE_PICKER` sends `PickerOpen { serial, mode }` (1 open, 2 save). The frame carries the request's serial (#572, below) and the mode and nothing else (17..64 zero): the app cannot name a folder, a file or a name, so it cannot steer the picker or pre-select anything. The compositor first refuses a serial not greater than every one the connection named before (`SerialMismatch`, recoverable; no pick, no answer). Then it checks the sender's surface has keyboard focus and answers `PickerResult { Unavailable }` otherwise, so an app without focus learns nothing, not even that a pick is open; then `{ Busy }` while another pick is open, and `{ Unavailable }` when the kernel finds no picker. Otherwise it numbers the session and asks the kernel to open it (`PORT_OP_PICK_BEGIN`, syscall 17 op 12: `rsi` its `GFX_SERVE` handle, `rdx` the requester's pid, `r10` the mode, `r8` the session's serial, #615). The kernel authorises the caller as the live `Graphics` server first (as for `PORT_OP_REPORT_PASTE`), then finds the picker itself: the live instance of the row with the picker's id whose image is `FilePicker` (the same rule that picks the image the kernel runs). Both the requester and the picker must hold an open connection to the port made by their live instance, and must be two processes (`EPIPE` otherwise). The kernel records the session under that serial (one at a time, nonzero and 32 bits, else `EINVAL`) and returns the picker's pid. The new session replaces an open one the caller's instance began, or one whose beginning instance has exited (so a restarted compositor always begins its own); while a session another live graphics server instance began is open, the begin is refused with `EACCES` after the steps above, and the port layer records the refusal (#638); the compositor's session serial is a compositor-wide number, never 0, and the same number goes to that client in `PickerBegin { serial, mode }`. The compositor never chooses the picker, and no client can make itself one.

**The person picks, and only the person.** The picker shows its window (`PICKER_SIZE`, 520 × 480): the folder's entries, folders first, a way up below home, and for a save a name field. Its window may take keyboard focus from the app it serves (the one exception to no focus stealing). An app could have the person pressing Enter or double-clicking just as it asks, hoping that input lands on the picker; so the picker's input is armed only when it has meaning (`file-picker/src/session.rs`, `ARM_DELAY_NS`):

- Nothing counts until the window has had keyboard focus for `ARM_DELAY_NS` (500 ms), measured on the kernel's monotonic clock: the picker dates the focus change when it handles it, and each key, text and button event by its compositor timestamp. Losing focus disarms it, and regaining focus starts the delay again. Only Escape, the Cancel button and the window's close control work at once; they give nothing.
- Only a press acts. The compositor sends a key press and its repeats to the window that has focus when it is pressed, and stops repeating when focus moves, so a key or button pressed before the picker had focus reaches it at most as a release, which does nothing; the picker ignores `KeyRepeat` altogether.
- A list starts with nothing selected, in every folder. Enter and Open do nothing until the person selects a row while armed; a double-click picks only when both clicks land while armed, since the first only selects.
- A save takes only a name typed while armed; the name field starts empty.

**What arming does not stop.** The delay stops reflexive input, not a patient attacker. The picker's window opens at a predictable place with a fixed row layout, so an app could coach a person into two deliberate clicks after the delay (a row, then Open) and get the file in that row. What stands in the way is that both clicks land in a different window, which visibly took focus and carries the compositor's system mark. Hardening not done yet: a confirm step that shows the chosen file's name before the grant, varying where the window opens and where rows fall, and a minimum time between selecting and confirming. Not tested either: whether an app's popup or subsurface can be stacked above the picker's window while it is open (the picker's window is raised and focused when it maps, but z-order against another client's popup has no test).

When the person picks a file, or confirms a typed name, the picker submits `OBJECT_SUBOP_PICK` (syscall 8 op 8) with a `LOOKUP` (open) or `CREATE_FILE` (save) through its home capability. The submit names the session's serial in `r8` (#615: the one its `PickerBegin` quoted, `r9` zero). The kernel accepts it only from the session's picker instance, in the session's mode, for that serial, one at a time and at most `PICK_ATTEMPTS_MAX` (8) per session (a refused one, a taken name or a vanished file, may be tried again). A submit naming another session's serial (a pick answered for a session that has ended or been replaced) is refused with `EACCES` and uses none of the open session's tries; when a session of this picker is open and can still take a pick, the first such submit of that session is also recorded as a `Delegate` refusal, and later ones of the same session are not (#633; with no such session it is refused as any caller that is not the picker, with the kernel's deny line only). A session belongs to the compositor instance that began it (#632): only that instance ends it with `PORT_OP_PICK_END` (another live graphics server instance is refused with `EACCES` and the port layer records the refusal, #638), and when that instance exits, its port teardown (the W5 `Port` slot, `port::on_holder_exit`) ends the session (#638). If that session had no pick in flight and tries left, the kernel remembers its picker instance: that instance's next submit while no session is open, whatever its serial, is refused with `EACCES` and recorded as a `Delegate` refusal, once (it grants nothing; no other caller can use or clear it, and the next begin clears it). With a pick in flight, polling it mints nothing and is recorded instead (below). The kernel also still checks at submit and at the grant, should a session outlive its compositor: once that instance has exited, the picker's next submit, whatever its serial, is refused with `EACCES`. While the session has no pick in flight and tries left, that refusal is recorded as a `Delegate` refusal and ends the session; otherwise the submit is refused as one from a caller that is not the picker (the deny line only, no record) and the session takes no pick until a pick in flight is polled or a new session replaces it. A pick in flight mints nothing when the picker polls it, which ends the session. A restarted compositor begins its own sessions. The storage service serves it like any folder op, which is its check that the file is inside home; it records nothing of it. When the picker polls the done request, the kernel mints the requester the file and the poll returns the requester's handle (below). The picker answers `PickerDone { serial, Picked { handle, object, writable, name } }`, or `{ serial, Cancelled }`, quoting the session's serial; the compositor accepts it only from the session's picker (`NotPermitted` from anyone else) and only for the session open now (`SerialMismatch` otherwise, ending nothing), and passes it to the app as `PickerResult` quoting the app's request serial, then ends the kernel's session (`PORT_OP_PICK_END`, op 13). If the app leaves first the picker gets `PickerCancel { serial }` and closes that pick's window; if the picker leaves first the app gets `PickerResult { Failed }`.

**Serials (#572).** A picker answer is tied to the request that asked for it. The app names each `PickerOpen` with a serial greater than the last it named on its connection (the runtime's `picker::PickSerials::ask` mints them, from 1); every `PickerResult` for that request quotes it, whether the picker answered or the compositor refused at once (`Busy`, `Unavailable`). The app takes only the answer quoting the serial it waits on (`PickSerials::take`). This matters once an app stops waiting: Documents lets the person press Esc on a picker that does not answer, and the abandoned pick can still end afterwards, even between the app's next `PickerOpen` of the same kind and the compositor reading it; its answer then quotes the old serial and is dropped, so neither a file nor a `Cancelled`, `Busy` or `Failed` from it is taken for the new request. A late answer that picked a file still minted a capability in the app's table: the app releases it (`picker::release(sys, file, in_use)`, which drops the handle with `CAP_REVOKE_OP_DROP` only when it is not one of `in_use`, the picked and handed-over files the app names as in use, and the app's own table holds there what a pick mints: a delegated persistent-object capability with `READ` or `READ | WRITE` and nothing else, whatever the answer says of `writable`). So no answer can make the app drop a directory grant, any other kind of capability, or a file it uses; a wrong answer can make it drop a picked file's capability it holds but did not name in use, which serves it nothing. Documents names the file from elsewhere in its editor, the one waiting behind its question and the one handed over at start; the playground uses each pick at once and names none. A picked file the app takes but then drops unshown (its question cancelled, the wait abandoned) is released too. The abandoned pick's kernel session ends as any pick's does, when its picker answers or either side leaves (`PORT_OP_PICK_END`); until then the compositor answers a new `PickerOpen` with `Busy`. Between the compositor and the picker the session's own serial is used, not the app's (two apps may name the same one): the picker quotes it in `PickerDone`, and closes its window on `PickerCancel` only for the pick that cancel names. So a late answer from a session that ended (its app left, and another app's pick began) is refused rather than given to the new app, including when the picker was waiting on init for "Open in Documents" (#459): the `PickerCancel` and the next `PickerBegin` that arrive meanwhile are held with the picker's other events and handled after init answers, and the handed-over pick's `PickerDone { Cancelled }` quotes its own session.

**The grant.** The minted capability is on `object(file id)`, a child of the picker's home capability, held by the requester and charged to its quota: `READ` for open, `READ | WRITE` for save, attenuated to what the picker holds (a picker without `WRITE` hands out no save), never `DIRECTORY` or `DELEGATE`. Requests through it go to the storage service through the parent's folder (`file_handle_directory`, which takes only a child naming another object than its parent), so the store checks the file is still in home, and each access is in the privacy ledger as the app's, under home. It reaches that one id: any other object is `WrongResource`, every folder op needs `DIRECTORY`, and `DELETE` through it is refused. It is revoked when the app exits and when the picker exits or restarts (revoking the parent revokes the child); the app asks again. The handle number in `PickerResult` is only the picker's word, so the app checks it before use: `runtime::picker::verified_file` finds the handle in the app's own capability table (syscall 10 `CAPABILITY_LIST_OP`) and accepts it only as a delegated persistent-object capability with exactly the rights a pick hands out and no `DIRECTORY`; such a capability reaches only its own object, so a wrong number can never make the app use another of its capabilities as the picked file.

**Records.** A grant writes a `Delegate` audit record (actor the picker, subject the app, the file and the rights) and one privacy-ledger file access record charged to the app with the app the kernel attested: a read for open, a create for save, under home. A pick that mints nothing is recorded too: a `Delegate` refusal when its session has ended (cancel, the app left, a new pick) or the compositor instance that began it has exited, and, for a save whose `CREATE_FILE` the store served, a create access charged to the picker. A refused submit (`OBJECT_SUBOP_PICK`) writes a `Delegate` refusal (actor and subject the picker, the object the submit named, `UnauthorizedHolder`) only for a session's first stale serial and for the submit that finds the session's compositor gone (the picker's first submit after the compositor's teardown ended a session that could still take a pick, or one that finds a session outliving its compositor, which ends it), so a session writes at most two such records (its first stale submit, then the compositor gone) however often the picker repeats a refused submit, and the picker cannot push the grant records out of the ring with them; its other refusals (not the session's picker, the wrong op) write the kernel's deny line only (folded, see Console). A `PORT_OP_PICK_BEGIN` or `PORT_OP_PICK_END` refused because another live graphics server instance began the open session writes the port layer's `Authorize` refusal (actor the caller, its serve handle's port, `MissingRight`), which the ring counts into one record when repeated, as any repeated refusal (#638). The compositor's teardown ending a session writes no record itself: nothing was refused and no authority changed. What it leaves is recorded later: the picker's next submit, as above, or, for a pick in flight, the poll, which mints nothing and writes the `Delegate` refusal for an ended session. That new, empty file stays in the folder; the kernel does not remove it.

**Which window is the picker's.** The compositor marks the window of the client the kernel named as the picker for the open pick, in ways no client can produce: a magenta stripe across the top of its title bar (`SYSTEM_MARK_HEIGHT`, 3 px; the title bar is outside every client's content), and its title drawn with `System: ` in front. Any other window's title that starts with a look-alike of that prefix (`system` in any ASCII case and a colon, `:` or `：`, with spaces or invisible characters before, inside or after) is drawn without it, in the title bar and in the shell's window list. What remains: an app can draw a fake picker inside its own window, and a title using homoglyphs from other scripts (a Cyrillic `Ѕ`) is not caught. Such a window has no stripe and gains nothing: it holds no home grant, and only the kernel-named picker can have a capability minted, only for an app that asked while focused, once per pick.

**Console.** The kernel prints `[CAP ] deny holder=<pid> object=<id> op=<op> reason=no-authority|missing-right` for a refused pick submit, folded (#638). A period lasts from one change of the open session to the next (a begin, `PORT_OP_PICK_END`, a grant's poll ending the session, the compositor's teardown, a submit that finds the compositor gone), whether or not a session is open. Per process instance (pid and instance generation) and period, only the first refusal of each kind (not the picker, stale serial, compositor gone, wrong op) is printed, so an honest single refusal is printed in every period, and a restarted picker on the same pid prints its own; the later ones are counted, and the count is printed as `[CAP ] pick deny x<n> holder=<pid>` when the period ends, or before the next printed pick refusal of another process instance, whichever comes first. The picker cannot start a fold again by itself: it begins no session, and ends at most one per session (its grant, or the submit that finds the compositor gone), so a looping picker prints at most one line per kind per period. Two processes that alternate refused submits each get their lines, as before #638 (a follow-up). A pick claimed and then refused by the folder check prints its deny line every time, at most `PICK_ATTEMPTS_MAX` per session. When a compositor instance's teardown ends its session the kernel prints `[CAP ] pick session ended server=<pid>`. None of these lines changes what is recorded. The compositor prints `[COMP] picker began requester=<pid> picker=<pid> mode=open|save`, `[COMP] picker refused requester=<pid> outcome=busy|unavailable`, `[COMP] picker serial-refused requester=<pid>` (a `PickerOpen` whose serial did not grow), `[COMP] picker stale-done picker=<pid>` (an answer for a session that ended) and `[COMP] picker ended requester=<pid> outcome=picked|cancelled|failed`; the picker prints `[PICK] ready`, `[PICK] begin mode=...` and `[PICK] done outcome=...`; never a file's name. The playground asks with Ctrl+O and Ctrl+S and prints what it could do with the file (`[APP ] pick opened bytes=N text=... list=refused write=refused`, `[APP ] pick saved bytes=N`, `[APP ] pick unverified error=...`). Documents is the first app to use it for real (#460): Open other (Ctrl+O) and Save copy (Ctrl+Shift+S), with no grant added to its row; see [SDK-APPLICATIONS.md, Reference app: Documents](SDK-APPLICATIONS.md#reference-app-documents).

- Every picker frame starts its body with a `serial` u32 @12, never 0 (`SerialMismatch` in a request, `MalformedFrame` in an event): the app's request serial in `PickerOpen` and `PickerResult`, the session's in `PickerBegin`, `PickerDone` and `PickerCancel`.
- `PickerOpen` (0x0A00) and `PickerBegin` (0x8A00): `serial` @12, `mode` u8 @16 (1 open, 2 save; else `MalformedFrame`), 17..64 zero.
- `PickerDone` (0x0A02) and `PickerResult` (0x8A03): `serial` @12, `status` u8 @16 (1 picked, 2 cancelled, 3 busy, 4 unavailable, 5 failed). Picked: `writable` (0 or 1) @17, the handle's 48 bits @18..24 (nonzero; a capability handle is a 16-bit slot and a 32-bit generation), the file's store id u64 @24 (nonzero), the name @32 (1..=32 bytes of UTF-8, no `/`, no control character, so no zero byte), then zeros to 64. Any other status: 17..64 zero.
- `PickerCancel` (0x8A02): `serial` @12, 16..64 zero.
- Frames of the shape before #572 are refused, never misread: an old `PickerOpen` or `PickerBegin` reads its mode as the serial and has no mode (`MalformedFrame`), an old `PickerCancel` has serial 0, and the old `PickerDone` and `PickerResult` opcodes (0x0A01, 0x8A01) are retired and never reassigned (`UnknownOpcode`).
- Every picker frame has object 0. A request from a connection that did not negotiate `FILE_PICKER` is `UnsupportedFeature`.
## Display ABI (syscall 18)

Authoritative: `graphics::abi::display`, `graphics::abi::status`. Kernel implementation: #111 GOP and #114 VirtIO-GPU (both landed), behind one `ScanoutBackend`. Syscall 18 cannot tell them apart: the same mode, buffers, `PresentRequest`, order, statuses and R8 semantics apply to both.

Register convention (matches the network syscall, `SYSCALL_NR_NETWORK_CAPABILITY` = 14): `rax` = 18, `rdi` = subop, `rsi` = capability handle (ignored by `FIND_HANDLE`), `rdx`, `r10`, `r8`, `r9` = arguments; `rax` out = success value or a status sentinel. User pointers are validated over the exact declared struct length; a wrong length is `EINVAL`. **Non-blocking**: waiting happens only through work sets.

| Subop | Name | Arguments | Authority | Returns |
|---|---|---|---|---|
| 1 | `FIND_HANDLE` | `rdx` = `DISPLAY_ABI_VERSION` (1) | a live `Display` capability | handle for that output index (S10) |
| 2 | `QUERY_MODE` | out ptr, len 32 (`DisplayModeInfo`) | `INSPECT` or `DISPLAY_PRESENT` | 0; `DisplayModeInfo.output` is the current `OutputId` |
| 3 | `MAP_SCANOUT` | buffer index, out ptr, len 32 (`ScanoutMapping`) | `DISPLAY_PRESENT`; binds the presenter | 0 |
| 4 | `PRESENT` | in ptr, len 136 (`PresentRequest`) | `DISPLAY_PRESENT` + bound presenter | `present_seq` ≥ 1 |
| 5 | `PRESENT_STATUS` | out ptr, len 40 (`PresentStatus`) | `INSPECT` or `DISPLAY_PRESENT` | 0 |
| 6 | `BIND_WAKE` | work-set handle, bit 0..=31 | `DISPLAY_PRESENT` + bound presenter | 0 |
| 7 | `SET_MODE` | `rdx` = width, `r10` = height (#314) | `DISPLAY_PRESENT` + bound presenter, or none bound yet | 0 |
| 8 | `QUERY_MODES` | out ptr, len 136 (`DisplayModeList`, #314) | `INSPECT` or `DISPLAY_PRESENT` | 0 |
| 0, 9.. | reserved | — | — | `EINVAL` |

Kernel wiring: `kernel/src/service/display_syscall.rs` (order and status mapping) over `device::display::ActiveDisplay` (presenter, buffers, engine).

- **`MAP_SCANOUT` evaluation order:** length or pointer (`EINVAL`) → capability (`DISPLAY_PRESENT`) → no backend (`ENODEV`) → presenter (`EACCES`) → index ≥ 2 (`EBADF`) → first map of that index allocates, pins and binds its buffer (a `ShareError` status such as `NoSpace` when the global limits are exhausted; `EIO` / `ENOTRECOVERABLE` if the output needs a reset or is poisoned) → map into the caller (`ShareError` statuses). The presenter binds only when the mapping succeeds.
- **Buffer lifetime.** Each scanout buffer is allocated on the first `MAP_SCANOUT` of its index (global shared-buffer limits; no per-owner quota), pinned, and bound to the output for the rest of the boot. Presenter exit unmaps them from that process only; a successor presenter maps the same buffers (contents are not cleared).
- **`SET_MODE` evaluation order:** width or height above `u32::MAX` (`EINVAL`) → capability (`DISPLAY_PRESENT`) → no backend (`ENODEV`) → `Poisoned` (`ENOTRECOVERABLE`), `ResetRequired` (`EIO`) → presenter (`EACCES`; a caller may set the mode before it maps, while none is bound, and that does not bind it) → not a settable listed size (`EOPNOTSUPP`) → a present or mode change in flight (`EAGAIN`) → accept. The current size is accepted and changes nothing. See [Display modes](#display-modes-314).
- **`BIND_WAKE` evaluation order:** bit ∉ 0..=31 (`EINVAL`) → capability (`DISPLAY_PRESENT`) → no backend (`ENODEV`) → presenter (`EACCES`, also when no presenter is bound yet) → work-set handle (#200 `work_set::bind` statuses). A later `BIND_WAKE` replaces the binding; teardown drops it.

- **Presenter.** The first successful `MAP_SCANOUT` binds the caller's holder. `MAP_SCANOUT`, `PRESENT` and `BIND_WAKE` from any other holder → `NotPresenter`. Only process teardown releases the binding. `MAP_SCANOUT` is idempotent per index. Mappings are user read-write and NX, and persist across epoch bumps.
- **Scanout buffers.** `SCANOUT_BUFFER_COUNT` (2) kernel-owned buffers, each sized for the largest settable mode and laid out for the current one (#314; at the reference mode alone, stride 5120 and `byte_len` 4,096,000). The compositor renders into the one that is not in flight.
- **`PRESENT` evaluation order** (the first failure wins): length or pointer (`EINVAL`) → capability authorisation (`EINVAL` / `ESTALE` / `EACCES`) → `PresentRequest::decode` (`EINVAL`) → no backend (`ENODEV`), `Poisoned` (`ENOTRECOVERABLE`), `ResetRequired` (`EIO`) → presenter binding (`EACCES`) → `PresentRequest::validate` (output ≠ current → `ESTALE`; index ≥ 2 → `EBADF`; `damage_count` ∉ `1..=16` or a zero-area or out-of-mode rect → `ERANGE`) → index not mapped (`EBADF`) → a present in flight (`EAGAIN`, `MAX_PRESENTS_IN_FLIGHT` = 1) → accept, `present_seq += 1`.
- **Damage** is exact and in bounds; the kernel does not clip.
- **Copy semantics (R8).** On every backend, the kernel copies only the damaged rects of the named buffer to scanout; pixels outside the damage keep their previously presented content. No backend may flip a whole buffer and expose stale undamaged content.
- **Completion.** `PresentStatus { output, state, in_flight_index, last_error, submitted_seq, completed_seq, completed_ns }`. `PresentState`: `Idle` 0, `InFlight` 1, `ResetRequired` 2, `Poisoned` 3. The bound wake bit is signalled on every completion (success or failure), every state change and every epoch bump; the consumer reads `PRESENT_STATUS` after each wake. A synchronous backend may complete inside `PRESENT` and still signals.

| `DisplayError` | Code | Status | Raised when |
|---|---|---|---|
| `NotPresenter` | 1 | `EACCES` | caller is not the bound presenter |
| `StaleEpoch` | 2 | `ESTALE` | `PresentRequest.output` ≠ current `OutputId` |
| `InvalidBuffer` | 3 | `EBADF` | index out of range or not mapped |
| `BufferBusy` | 4 | `EAGAIN` | a present is already in flight |
| `InvalidDamage` | 5 | `ERANGE` | bad damage count or rect |
| `ModeUnavailable` | 6 | `ENODEV` | no active backend (fail-closed boot) |
| `DeviceTimeout` | 7 | `ETIMEDOUT` | only in `PresentStatus.last_error`; never a syscall return |
| `ResetRequired` | 8 | `EIO` | backend timed out and is resetting |
| `Poisoned` | 9 | `ENOTRECOVERABLE` | reset failed; permanent for this boot |
| `UnsupportedMode` | 10 | `EOPNOTSUPP` | `SET_MODE` of a size that is not a settable listed mode (#314) |

`DisplayError::from_status` is lossy for `EACCES` and `ESTALE`, which capability failures share.

### VirtIO-GPU backend (#114)

Production boot claims the modern-only `virtio-gpu-pci` function (#196 transport, MSI-X or INTx; no legacy I/O path exists) only when GOP capture left no display. Interrupts and the W3 timeout path are already live at that point.

- **One host resource.** Resource 1 (`B8G8R8X8_UNORM`, the current mode, 1280×800 at boot) is scanout 0. Bring-up is one batch: `GET_DISPLAY_INFO` (scanout 0 must be enabled, otherwise the backend fails closed; its size is recorded as the host's preferred mode) and `RESOURCE_CREATE_2D`. A mode change recreates the resource ([Display modes](#display-modes-314)). It completes asynchronously. `SET_SCANOUT` waits for the first present after a bring-up, right after that present's `RESOURCE_ATTACH_BACKING`: the virtio 1.2 GPU sequence (§5.7.6.2) links a framebuffer to a scanout only once its backing is attached, and QEMU 6.1 and later answer `SET_SCANOUT` on a resource without backing with `ERR_UNSPEC` (#226). A `PRESENT` accepted before it finishes queues behind it on the in-order control queue. A failed bring-up moves the output to `ResetRequired`.
- **Present.** If the named buffer is not the attached backing, the present detaches the old backing and attaches the buffer's pinned extents (`RESOURCE_ATTACH_BACKING`, ≤ 16 page-aligned extents covering at least the current frame: the whole buffer). When nothing was attached since the bring-up, there is nothing to detach and `SET_SCANOUT` (scanout 0, resource 1, the full mode) follows the attach; a later buffer switch keeps the scanout linked. It then sends one `TRANSFER_TO_HOST_2D` per damage rect (offset `y·stride + x·4`) and one `RESOURCE_FLUSH` of the damage bounding box. Host pixels outside the damage keep their content (R8). The whole present is one batch behind one notify, and every command carries the `DISPLAY_COMMAND_TIMEOUT_NS` W3 deadline.
- **Completion is interrupt driven.** The transport's queue interrupt and W3 expiry both call the backend sink. The sink harvests completions into the engine (`ActiveDisplay::service`) and signals the wake bit. It never resets. A timeout, transport failure, unknown token or any response other than `OK_NODATA` / `OK_DISPLAY_INFO` ends the present with `DeviceTimeout` or `ResetRequired`, exactly once.
- **Reset.** Every syscall-18 entry harvests completions; the reset itself starts only inside a subop, after that subop's capability check passes, and only for a caller whose handle carries `DISPLAY_PRESENT` and that is the bound presenter (or could bind, none being bound). Unauthorised and query-only callers get their normal status and leave the reset pending (`unprivileged_callers_get_their_status_and_leave_the_reset_pending`, `presenter_starts_the_pending_reset`). The reset is a device reset under a new transport generation, which strands every earlier token, forgets the attached backing, then repeats the bring-up batch. Success bumps the epoch. Failure, or a second bring-up failure, poisons the output. **After an epoch bump the host resource is blank** and nothing is attached, so the compositor's first present on the new epoch must carry full-frame damage. It is redrawing everything anyway.
- **Memory.** Descriptors name only 24 static 1 KiB command slots (request at 0, response at 512) and the extents of a bound, pinned scanout buffer. A batch is refused, never partially queued, when the slots are short.

## Input ABI (syscall 19)

Authoritative: `graphics::abi::input`, `graphics::raw_input`, `graphics::input`. Kernel implementation: #113. Same register convention as the display ABI; non-blocking (a consumer blocks only in `WORK_SET` `WAIT`).

| Subop | Name | Arguments | Authority | Returns |
|---|---|---|---|---|
| 1 | `FIND_HANDLE` | `rdx` = `INPUT_ABI_VERSION` (1) | a live `Input` capability | handle |
| 2 | `QUERY_DEVICES` | out ptr, len 16 (`InputDeviceInfo`) | `INSPECT` or `INPUT_CONSUME` | 0 |
| 3 | `READ_BATCH` | out ptr, `max_count` in `1..=READ_BATCH_MAX_RECORDS` (128) | `INPUT_CONSUME` | records written, `0..=max_count` |
| 4 | `BIND_WAKE` | `rdx` = caller's own work-set id, `r10` = bit 0..=31; `r8`, `r9` = 0 | `INPUT_CONSUME`; binds the seat consumer | 0 |
| 0, 5.. | reserved | — | — | `EINVAL` |

- **`READ_BATCH` never blocks**; an empty queue returns 0.
- **Copy rule (R9).** The kernel copies one 32-byte record at a time to user memory and never stages a whole batch (up to 4096 bytes) on the kernel stack. Only fixed structs of at most 256 bytes (`PresentRequest`, 136 bytes, is the largest) are staged on the stack.
- **Wake is edge-triggered.** The bound bit is signalled when a record is queued into an empty queue or an `Overflow` becomes pending on an empty queue, where empty means no queued records and no pending `Overflow`, and on every device readiness change. The consumer must drain with `READ_BATCH` until it returns 0 before waiting again. Binding while records or a loss are already pending signals at once.
- **`BIND_WAKE` statuses.** Non-zero `r8`/`r9` or bit ≥ 32 or an undecodable id → `EINVAL`; missing or wrong capability → its capability status (checked before the work set); a work set that is not live → `ESTALE`; another holder's work set, or another holder already the seat consumer → `EACCES`. A refused call binds nothing. A second `BIND_WAKE` replaces the target; releasing the consumer (teardown slot 3) clears it; destroying the work set makes later signals no-ops.

## Raw input records

`RawInputRecord` is 32 bytes (`RAW_INPUT_RECORD_BYTES`), little-endian:

| Offset | Width | Field |
|---|---|---|
| 0 | 8 | `seq` (0 invalid) |
| 8 | 8 | `time_ns` (monotonic, non-decreasing) |
| 16 | 4 | `device` (`InputDeviceId`) |
| 20 | 1 | kind: `Key` 1, `RelMotion` 2, `Button` 3, `Wheel` 4, `Overflow` 5, `AbsMotion` 6 (#313) |
| 21 | 3 | padding, zero |
| 24 | 8 | payload per kind |

Kernel semantics, binding on #113:

- **Queue.** `RAW_INPUT_QUEUE_DEPTH` (128) records, filled in IRQ context without allocation.
- **Sequence.** `seq` starts at 1 and increases by exactly 1 per queued record, including `Overflow` records; dropped records get no seq, so the consumer always sees contiguous seqs.
- **Coalescing.** At or above `RAW_INPUT_COALESCE_HIGH_WATER` (96) queued records, a new `RelMotion` merges into an unread tail `RelMotion` from the same device with a saturating add per axis, and a new `AbsMotion` replaces the position of an unread tail `AbsMotion` from the same device. Nothing else is coalesced: keys, buttons and wheel steps are never merged.
- **Absolute pointer (#313).** `AbsMotion { x: u32 @24, y: u32 @28 }` is a position, each axis normalised by the driver to `0..=ABS_POINTER_MAX` (65535) from the device's own range; larger values do not decode. The compositor places the pointer at `scale_abs_to_output(x, width)`, `scale_abs_to_output(y, height)`: 0 is the first pixel, `ABS_POINTER_MAX` the last, rounded to nearest. Clients see ordinary pointer motion; the client protocol is unchanged.
- **Loss (C5).** A record that cannot be queued is dropped and counted. `Overflow { dropped }` is materialised **in order** at the first free slot, so every record before it happened before the first loss and every record after it happened after the last loss.
- **Signs.** `dx > 0` is right; `dy > 0` is **down** (the driver negates PS/2 Y). Wheel `vertical > 0` is scroll down, `horizontal > 0` is right; 120 is one detent (`AxisValue120`).
- **Keys.** `KeyUsage` is a USB HID page 0x07 usage; `is_valid` accepts `0x04..=0xA4`, `0xB0..=0xDD` and `0xE0..=0xE7`. The driver emits `Pressed` and `Released` only on transitions, so typematic repeat is suppressed (repeat is compositor or client policy). Unmapped scancodes are dropped and counted in a driver statistic, not in `Overflow`. Buttons are `PointerButton` 1..=5.

**Compositor seat rule (#113, #112).** On `Overflow`, or whenever the compositor decides to send `InputReset`, it calls `reset_seat(&mut ModifierTracker, &mut ButtonTracker)`. That clears held keys and buttons (lock bits survive) and returns `[InputReset, ModifiersChanged]`; the compositor sends **both**, in that order, to the focused client. `ModifiersChanged` is sent even if nothing changed. Outside a reset, `ModifierTracker::fold` returns `Some` only on a real change, and the compositor sends `ModifiersChanged` exactly then.

## Bounds

Every table and queue is fixed-size. Protocol bounds live in `graphics::limits`; memory bounds for shared buffers live in `clean_slate_native_abi::shared_buffer` (#195 owns them and may adjust within `MAX_BUFFER_BYTES`). Exceeding an object bound is `LimitExceeded`.

| Constant | Value | Bounds |
|---|---|---|
| `MAX_CLIENTS` | 8 | compositor port connections |
| `MAX_SURFACES_PER_CLIENT` / `MAX_SURFACES` | 8 / 32 | surfaces per connection / compositor-wide |
| `MAX_WINDOWS_PER_CLIENT` / `MAX_WINDOWS` | 4 / 16 | windows per connection / compositor-wide |
| `MAX_BUFFERS_PER_CLIENT` / `MAX_REGISTERED_BUFFERS` | 8 / 16 | registered client buffers per connection / compositor-wide |
| `MAX_OBJECTS_PER_CLIENT` | 20 | per-connection object table (8 + 4 + 8; asserted ≤ 256 slots) |
| `MAX_IN_FLIGHT_BUFFERS_PER_SURFACE` | 2 | current plus latest |
| `MAX_DAMAGE_RECTS_PER_COMMIT` | 16 | pending, commit and latch damage; overflow collapses to the bounding box |
| `MAX_REGION_RECTS` | 8 | opaque or input region |
| `DAMAGE_RECTS_PER_FRAME` / `REGION_RECTS_PER_FRAME` | 5 / 3 | rects in one `Damage` / region request |
| `MAX_SURFACE_EXTENT` | 4096 | per-axis buffer pixels and logical units |
| `MAX_STRIDE_BYTES` | 16384 | `MAX_SURFACE_EXTENT × 4` |
| `MAX_BUFFER_BYTES` | 8 MiB | attested client buffer length (covers 1920×1080×4) |
| `MAX_TITLE_BYTES` | 40 | UTF-8 bytes in `SetTitle` |
| `MAX_CLIPBOARD_BYTES` | 16384 | clipboard text (#457; `graphics::protocol::clipboard`) |
| `CLIPBOARD_CHUNK_BYTES` | 40 | text bytes per `ClipboardOfferData` / `ClipboardData` frame |
| `MAX_DELIVERY_STALLS` / `PASTE_LOG_CAPACITY` | 8 / 8 | flushes without progress before a paste is abandoned / undrained paste records (`compositor::clipboard`) |
| `MAX_OUTSTANDING_CONFIGURES` | 4 | unacknowledged configures per window |
| `CLIENT_EVENT_QUEUE_DEPTH` | 64 | per-connection event ring (#200) |
| `SERVER_REQUEST_QUEUE_DEPTH` | 64 | port-wide request ring (#200) |
| `MAX_OUTSTANDING_REQUESTS_PER_CLIENT` | 16 | per-client share of the request ring (#200) |
| `MAX_CLIENT_STALL_ITERATIONS` | 8 | consecutive compositor iterations with a full client event ring before `QueueOverflow` disconnect (#112) |
| `RAW_INPUT_QUEUE_DEPTH` | 128 | kernel raw input queue; also `READ_BATCH_MAX_RECORDS` |
| `RAW_INPUT_COALESCE_HIGH_WATER` | 96 | relative-motion coalescing threshold |
| `SCANOUT_BUFFER_COUNT` | 2 | kernel-owned scanout buffers |
| `MAX_PRESENT_DAMAGE_RECTS` | 16 | rects per `PRESENT` |
| `MAX_PRESENTS_IN_FLIGHT` | 1 | per backend (`graphics::abi::display`) |
| `MAX_OUTPUTS` | 1 | physical outputs |
| `DISPLAY_COMMAND_TIMEOUT_NS` | 1,000,000,000 | backend command deadline before `ResetRequired` |
| `MAX_SHARED_BUFFERS` | 32 | shared-buffer objects system-wide (#195) |
| `MAX_SHARED_BUFFERS_PER_OWNER` | 8 | per owner (#195) |
| `MAX_SHARED_PAGES_TOTAL` | 8192 | 32 MiB system-wide (#195) |
| `MAX_SHARED_PAGES_PER_OWNER` | 4096 | per owner (#195) |
| `MAX_ATTACHMENTS_PER_BUFFER` | 2 | mappings of one buffer (#195) |
| `MAX_SHARED_MAPPINGS_PER_PROCESS` | 20 | shared mappings per process (#195) |
| `MAX_EXTENTS_PER_BUFFER` | 16 | physical extents per buffer (#195) |

`proposed_limits_satisfy_graphics_protocol_budget` (`native-abi`) checks that the memory limits can hold the protocol limits: `MAX_SHARED_MAPPINGS_PER_PROCESS` ≥ `MAX_REGISTERED_BUFFERS` + `SCANOUT_BUFFER_COUNT` (the compositor maps every registered buffer plus both scanout buffers), the per-owner page quota covers `MAX_BUFFER_BYTES`, and `MAX_SHARED_BUFFERS_PER_OWNER` ≥ `MAX_BUFFERS_PER_CLIENT`.

## Errors

### Protocol

`ProtocolError` is `#[repr(u16)]`; `from_u16` rejects any other value. Codec errors come from `Request::decode` / `Event::decode`; semantic errors come from the Stage D state machines and the compositor.

| Code | Name | Fatal | Raised by |
|---|---|---|---|
| 1 | `UnsupportedVersion` | yes | major mismatch; any request before a successful `Hello`; a second `Hello`; any failed `Hello` (S9) |
| 2 | `UnknownOpcode` | no | opcode not assigned in this direction, including reserved ranges |
| 3 | `MalformedFrame` | yes | length; bad bool or discriminant; invalid or over-long title; bad resize edges; event range violations |
| 4 | `ReservedBitsSet` | yes | header flags or reserved byte; object present when it must be 0; padding; unused slots; reserved bits in bitsets |
| 10 | `InvalidObject` | no | object 0 when required; generation-0 id; never-issued slot |
| 11 | `StaleObject` | no | stale generation; retired slot |
| 12 | `WrongObjectKind` | no | live id of another kind |
| 13 | `LimitExceeded` | no | per-connection or compositor-wide cap; outstanding configures (compositor-internal); clipboard offer above `MAX_CLIPBOARD_BYTES` or past its declared total (#457) |
| 20 | `RoleForbidden` | no | `validate_role` |
| 21 | `RoleAlreadyAssigned` | no | second `AssignRole`; second `CreateWindow` on a surface |
| 22 | `InvalidParent` | no | `validate_parent` |
| 30 | `InvalidFormat` | no | `PixelFormat` or `ColorSpace` discriminant |
| 31 | `InvalidScale` | no | scale 0 (codec); scale ≠ 120 (M10 semantics) |
| 32 | `InvalidLayout` | no | any `BufferLayout::new` failure; `SetSizeLimits` range; configure size or bounds > 4096 |
| 33 | `BufferTooSmall` | no | layout does not fit the attested `byte_len` (#112) |
| 34 | `BufferBusy` | no | attach or commit of a busy buffer; unregister of a busy buffer |
| 35 | `TransferMissing` | no | `RegisterBuffer` without a transfer (#112) |
| 36 | `TransferWrongClass` | no | transfer is not `SharedBuffer` (#112) |
| 40 | `InvalidDamage` | no | more than 5 rects in one `Damage` |
| 41 | `InvalidRegion` | no | more than 3 rects; `Rect::validate` failure; input-region overflow |
| 42 | `NotConfigured` | no | window commit before the first ack |
| 43 | `SerialMismatch` | no | required request serial 0; unknown, consumed or superseded serial; ack on a window-less surface; a clipboard offer or chunk that answers no pending request of this connection (#457) |
| 50 | `UnsupportedFeature` | no | `Cursor` or `Subsurface` roles; non-M10 configure vocabulary; non-negotiated features |
| 51 | `NotPermitted` | no | `CreateWindow` on a role-less or non-`Toplevel` surface; `SetKeyboardLayout` without `GFX_SHELL` (#470); other state violations (#112) |
| 60 | `ClipboardRejected` | no | clipboard offer chunk out of order, or offered text that is not UTF-8 (#457) |

### Other enums

| Enum | Variants | Maps to |
|---|---|---|
| `GeometryError` | `Overflow`, `EmptyExtent`, `ExtentTooLarge`, `StrideTooSmall`, `StrideTooLarge`, `StrideMisaligned`, `BufferTooLarge`, `OutOfBounds` | `InvalidLayout` in `RegisterBuffer`; `InvalidRegion` in region requests |
| `LookupError` | `Invalid`, `Stale`, `Retired` | `lookup_error_code`: `InvalidObject`, `StaleObject`, `StaleObject` |
| `LimitError` | `Exhausted` | `LimitExceeded` |
| `RawInputDecodeError` | `Truncated`, `ReservedBitsSet`, `UnknownKind`, `InvalidField` | kernel-to-compositor only; never a client protocol error |
| `DisplayWireError`, `InputWireError` | `Malformed` | `EINVAL` |
| `DisplayError` | see [Display ABI](#display-abi-syscall-18) | status sentinels |

### Status sentinels

`graphics::abi::status` mirrors the capability sentinels numerically (`graphics_status_mirrors_capability_syscall_abi` checks this) and adds display statuses. Every status is at least `STATUS_RANGE_START` (`u64::MAX - 4095`); success values are always below it.

| Status | Value | Status | Value |
|---|---|---|---|
| `STATUS_EIO` | `u64::MAX - 4` | `STATUS_ENOSPC` | `u64::MAX - 28` |
| `STATUS_EBADF` | `u64::MAX - 8` | `STATUS_ERANGE` | `u64::MAX - 33` |
| `STATUS_EAGAIN` | `u64::MAX - 10` | `STATUS_ENOSYS` | `u64::MAX - 37` |
| `STATUS_EACCES` | `u64::MAX - 12` | `STATUS_ETIMEDOUT` | `u64::MAX - 109` |
| `STATUS_ENODEV` | `u64::MAX - 18` | `STATUS_ESTALE` | `u64::MAX - 116` |
| `STATUS_EINVAL` | `u64::MAX - 21` | `STATUS_ENOTRECOVERABLE` | `u64::MAX - 130` |

None collides with `NETWORK_STATUS_PENDING` (`u64::MAX - 15`). Capability failures map through `CapabilityError::syscall_status`: bad handle or rights → `EINVAL`; stale or revoked → `ESTALE`; wrong holder, class or right, or not delegable → `EACCES`; capacity → `ENOSPC`.

## Versioning and extension points

- **Version.** `ProtocolVersion { major, minor }`, 1.0 in M10. A major bump is incompatible and rejected at `Hello`. A minor bump may only add opcodes inside the reserved ranges below, and the server may use them only when the negotiated minor allows it.
- **Opcodes.** In 1.0 every reserved or unassigned opcode decodes to `UnknownOpcode` (recoverable). Core growth: requests `0x0002..=0x000F` and unused holes in `0x0010..=0x00FF`; events `0x8003..=0x800F` (`0x8003` is earmarked for output hotplug when `MAX_OUTPUTS > 1`; a mode change of the one output is `OutputChanged` 0x8800, #314) and unused holes in `0x8010..=0x80FF`. Unassigned: `0x0A00..=0x7FFF` and `0x8A00..=0xFFFF`.
- **Features.** `Features(u64)`; `Features::KNOWN` = `0x1FF` (the OR of `Features::TEXT_INPUT` … `Features::CLIPBOARD`). The compositor offers `TEXT_INPUT` (#309), `OUTPUT_EVENTS` (#314) and `CLIPBOARD` (#457) to everyone and `WINDOW_LIST` (#237) to `GFX_SHELL` holders, so every other feature below is negotiated off. Opcodes of a feature not negotiated are never sent. The bit assignments and opcode ranges are frozen in `graphics::protocol`.

| Bit | Feature | Opcodes (request / event) | Future content |
|---|---|---|---|
| `1 << 0` | text input | `0x0100..=0x01FF` / `0x8100..=0x81FF` | `Text` 0x8100 and `KeyRepeat` 0x8101 (#309); `SetKeyboardLayout` 0x0100 (#470; `GFX_SHELL` only); `SetComposition` 0x0101 and `Preedit` 0x8102 (#472, dead keys); later an input method for other scripts |
| `1 << 1` | presentation detail | `0x0200..=0x02FF` / `0x8200..=0x82FF` | detailed presentation feedback |
| `1 << 2` | relative pointer | `0x0300..=0x03FF` / `0x8300..=0x83FF` | relative motion, pointer lock |
| `1 << 3` | fractional scale | `0x0400..=0x04FF` / `0x8400..=0x84FF` | preferred-scale event; `Scale120` ≠ 120 |
| `1 << 4` | client decorations | `0x0500..=0x05FF` / `0x8500..=0x85FF` | decoration negotiation (`DecorationMode::Client`) |
| `1 << 5` | subsurfaces | `0x0600..=0x06FF` / `0x8600..=0x86FF` | `SurfaceRole::Subsurface`, position and stacking |
| `1 << 6` | window list | `0x0700..=0x07FF` / `0x8700..=0x87FF` | `ActivateWindow`; `WindowAdded`, `WindowTitle`, `WindowRemoved`, `WindowFocused` (#237; `GFX_SHELL` only) |
| `1 << 7` | output events | `0x0800..=0x08FF` / `0x8800..=0x88FF` | `OutputChanged` 0x8800 (#314) |
| `1 << 8` | clipboard | `0x0900..=0x09FF` / `0x8900..=0x89FF` | `ClipboardOffer`, `ClipboardOfferData`; `ClipboardRequest`, `ClipboardPaste`, `ClipboardData` (#457); later non-text content |

Other reserved vocabulary: `SurfaceRole::Cursor` (client cursors), `Layer::Cursor`, `WindowStates` bits other than `ACTIVATED`, `ColorSpace` values other than `Srgb`, display subops 9 and above (`RELEASE_PRESENTER`), output hotplug.

**Compatibility shims.** The contract leaves room for Linux (M11: DRM/KMS subset, evdev) and Windows (M13) guest surfaces without adopting their semantics. Shims translate into this protocol as ordinary clients; for example the evdev shim negates `vertical` for `REL_WHEEL`. Nothing in the protocol is a Wayland, X11, DRM or GDI object.

## Event-driven rule and failure states

- **Nothing redraws because time passed.** The compositor wakes only for port notices, raw input, display completions and state changes. Clients render only in response to events (`Configure`, input, `FrameDone`, their own state). There is no periodic tick in any M10 graphics path, and no busy polling.
- **Finite timeouts only.** Every kernel wait on a device has a deadline: `DISPLAY_COMMAND_TIMEOUT_NS` (1 s) per display backend command. A timed-out present completes with `last_error = DeviceTimeout`, moves the backend to `ResetRequired`, and copies nothing (`timeout_enters_reset_required_without_copying`).
- **`ResetRequired`.** `PRESENT` returns `EIO` while the backend resets. A successful reset bumps the `OutputId` epoch and returns to `Idle`; the compositor re-queries the mode, the old epoch is `StaleEpoch`, and it redraws everything.
- **`Poisoned`.** A failed reset, or a reset that would overflow the epoch (`finish_reset_at_max_epoch_poisons`), is permanent for the boot; `PRESENT` returns `ENOTRECOVERABLE`. The compositor keeps serving clients with the last frame on screen.
- **Slow clients.** A client whose event ring stays full for `MAX_CLIENT_STALL_ITERATIONS` (8) consecutive compositor iterations is disconnected with `QueueOverflow`; the compositor never blocks on one client (#112/#200).
- **Input loss** yields `Overflow`, then `InputReset` plus `ModifiersChanged` to the focused client; clients drop pressed-key and button state.

## Scanout ownership

**No direct scanout of client buffers in M10 (S5).** The compositor always composites into a kernel-owned scanout buffer and presents that; a client `SharedBuffer` is never handed to a display backend, never becomes a GOP copy source, and is never attached as a VirtIO-GPU resource. Consequences:

- a client can never change or tear scanout content outside its surface, and cannot observe scanout;
- R8 copy semantics hold on every backend, since only kernel buffers are ever presented;
- `FakeDisplay` never modifies client buffers (`the_display_never_modifies_client_buffers`).

Direct scanout of a fullscreen client buffer is a possible later optimisation. It would need a new feature bit and a new backend contract.

## Non-goals and visual target

M10 non-goals (#109): 3D; OpenGL or Vulkan; Wayland or X11 compatibility; full text shaping; an accessibility stack; multiple monitors; HiDPI perfection (the scale path exists but only 1.0 is accepted); an animation system; any dependency on blur; vendor GPU drivers; an application suite; search, calendar, weather and media widgets. In addition, the #110 contract itself implements no renderer, compositor, driver, visual theme, font shaping or IME.

Visual target (#109, #116; north star `docs/Desktop-design.png`; tokens and rules in [design/DESIGN-SYSTEM.md](design/DESIGN-SYSTEM.md)):

- a dark, cinematic desktop with a persistent **left rail**; **no bottom dock**;
- understated, monochrome server-side window chrome; **no macOS-style red, yellow and green traffic-light controls**;
- restrained cyan, magenta and blue accents;
- quality tier **Q0** is fully opaque (`Xrgb8888` everywhere) and must look intentional with effects disabled; **Q1** adds restrained translucency through `Argb8888Premultiplied` surfaces and `over`, with no blur.

## Proportional text (#469)

`clean-slate-raster` has two text paths. The fixed-cell `GlyphAtlas` path (`SPLEEN_8X16`, `Canvas::draw_text`, `measure_text`) is unchanged and stays for the terminal's grid and the `ui` `Code` role. The proportional path draws Noto Sans Regular and Bold from pre-rasterised strikes, and is what every other `ui` text role uses (#471, below):

- **Strikes.** `NOTO_SANS_13`, `NOTO_SANS_26` and `NOTO_SANS_39` (`NOTO_SANS_STRIKES`) are 13, 26 and 39 px faces on 16, 32 and 48 px lines (ascent 12/24/36, descent 4/8/12): the design system's 1x, 2x and 3x text cells, with the same 12 px baseline as Spleen at 1x. `NOTO_SANS_BOLD_13`, `_26` and `_39` (`NOTO_SANS_BOLD_STRIKES`) are Noto Sans Bold on the same cells, for strong text without drawing a regular run twice (#471).
- **Grid fitting (#471).** The 13 px strikes are grid-fitted by the generator: vertical stems start on a pixel column and are whole pixels wide, horizontal stems fill whole rows, and the baseline, x-height, cap-height, ascender and descender (with their overshoot) land on pixel rows, so straight strokes and flat tops are full-coverage columns and rows rather than two half-covered ones. Each fitted glyph keeps its rounded unfitted left side bearing, and its advance is the fitted ink plus the unfitted right side bearing, so spacing stays even; 13 px text is about 7% wider than unfitted. The fitted space grows with the letters and is at least 4 px (3.38 px unfitted), and the no-break space matches it. Regular 13 px also gets 0.4 px of stem emboldening (a full column plus a partial one) and a midtone coverage boost, because blending in encoded sRGB thins light text on dark surfaces. The 26 and 39 px strikes are unfitted.
- **Coverage.** U+0020–U+007E and U+00A0–U+017F (Latin-1 and Latin Extended-A) have their own glyphs, and so do the hyphens and dashes U+2010–U+2014, the curly quotes U+2018–U+201D, the bullet U+2022, the ellipsis U+2026 and the euro sign U+20AC; C0 and C1 controls and every other character draw the font's U+FFFD. `FontStrike::has_glyph` tells them apart. Each glyph has an advance, a left bearing, a top offset from the baseline and a 4-bit coverage bitmap cropped to its ink. There is no kerning or shaping.
- **API.** `FontStrike::line_metrics` (ascent, descent, line height), `advance`, `glyph` (a `CoverageGlyph`), `measure` (sum of advances, saturating, by the line height; `\n` skipped) and `Canvas::draw_text_strike(strike, origin, text, colour)` with `origin` at the line top-left. Drawing clips like every other raster op and blends coverage times the premultiplied colour with `over` in encoded sRGB (`write_coverage`), forcing byte 3 on `Xrgb8888`.
- **No run-time rasteriser, no cache.** The strikes are static data generated offline by `cargo run -p clean-slate-raster --example gen_ui_font` from `raster/fonts/NotoSans-Regular.ttf` and `NotoSans-Bold.ttf` (integer-only, 16x16-sample non-zero coverage, the 13 px fitting above, no TrueType hinting instructions). Drawing never allocates, so the glyph cache is zero-sized and app heap budgets are unaffected. `raster/tests/ui_font_regen.rs` regenerates the data and requires it to equal the committed files.
- **Size.** Coverage is 11,404, 44,137 and 93,911 bytes for the regular strikes and 11,690, 48,133 and 104,098 bytes for the bold ones, and each strike's metrics table is 334 entries of 12 bytes (4,008 bytes); about 161 KB for the three regular strikes and 176 KB for the three bold ones. Only strikes an image references are linked, and `ui::text` picks a strike by size and weight at run time, so which strikes an image links is a build-time choice (#515, below).
- **Speed.** A 1280x800 screen of 13 px text (50 lines, 17,200 characters) draws in 3 to 8 ms in a host release build on the development machine (`full_screen_of_text_within_frame_budget`, which requires under one 60 Hz frame in release builds).
- **In `ui` (#471).** `TextStyle::face` is `Face::Sans` for the type scale's roles and `Face::Mono` for `Code`. `ui::text::strike(style)` maps scale 1, 2 and 3 to the 13, 26 and 39 px strike and `strong` to the bold one; `measure`, `fit` and `draw_fitted` sum advances, and truncation ends in the `…` glyph (U+2026). Widgets, the window chrome's titles (drawn by the compositor), the shell's rail and search field, Documents and the task monitor all lay out by measured width. The `ui` editor measures too: cursor x, hit testing, selection spans and soft wrap at word boundaries ([Text editor](design/DESIGN-SYSTEM.md#text-editor)). The strikes are static read-only data, so no app's heap grows for text; the editor's wrap cache is part of its caller-provided arena.

### Linked strikes (#515)

`ui` has one Cargo feature per strike slot, and `ui::text::strike` references only the strikes its features name, so the linker drops the rest. `font-13`, `font-13-bold`, `font-26`, `font-26-bold`, `font-39` and `font-39-bold` link the whole strike. `font-<px>[-bold]-ascii` links its printable-ASCII subset instead: U+0020–U+007E and the ellipsis `…`, with the replacement glyph, copied unchanged from the generated data at compile time (`NOTO_SANS_13_ASCII` and its five siblings in `raster`; 2,780 to 25,700 bytes of coverage and a 97-entry table). An ASCII character draws byte-for-byte as the whole strike draws it; any other character draws as the replacement, as an unmapped one always does. When both are on, the whole strike wins. The default is all six whole strikes, which host tests, `xtask` and the reference renders use.

A style whose slot has neither feature is a build mistake. It trips a debug assertion naming the strike and feature, and a release image draws that text exactly as `Face::Mono` would at the same scale: the Spleen cell on the same 16, 32 or 48 px line, three-dot truncation and faux-bold, with measurement matching what is drawn. Nothing is misplaced and no other size is substituted, and the fixed-width face makes the mistake plain on screen.

Each image's manifest names what it draws (`default-features = false`):

| Image | Strikes | Why |
|---|---|---|
| compositor | 13, 13 bold | Window titles: inactive in body, active in heading; any app's text. |
| desktop shell | 13, 13 bold, 26 bold, 39, all ASCII | Rail labels and initials are launcher names (printable ASCII by the launcher ABI); the tagline, power labels, the 26 px bold brand initial and the 39 px wordmark are fixed ASCII. |
| documents | 13, 13 bold | File names and text are the user's. |
| monitor | 13 | Every row is body text. |
| playground | 13, 13 bold, 26 ASCII | The 26 px title and click counter are ASCII. |
| terminal | none drawn | Its grid is Spleen; it reads only palette constants from `ui`. |

Image sizes (`cargo xtask build`, bytes of the `.bin` and pages mapped):

| Image | Before #471 | After #471 | #515 | Pages after #471 → #515 |
|---|---|---|---|---|
| compositor | 488,520 | 828,928 | 521,504 | 205 → 130 |
| desktop shell | 91,664 | 436,168 | 141,144 | 109 → 37 |
| documents | 172,760 | 521,552 | 218,224 | 130 → 56 |
| monitor | 90,392 | 443,552 | 119,664 | 111 → 32 |
| playground | 94,960 | 435,368 | 140,288 | 109 → 37 |

Every image still carries its own copy; one read-only copy mapped into each graphics app (option 2 of #515) would remove the rest.

## Tests and gate

`cargo xtask test-m10-contract` (alias `m10-contract`) is the #110 gate. It runs:

1. `cargo test -p clean-slate-graphics -p clean-slate-native-abi -p clean-slate-capability`;
2. a `x86_64-unknown-uefi` build of `clean-slate-graphics --features fake`, proving the crate stays `no_std` with the test fakes compiled in;
3. a `x86_64-unknown-uefi` build of `clean-slate-native-abi`.

On success it prints `[M10.contract] PASS`. It is a runner constituent (`scripts/run-tests.sh`, `scripts/run-tests.ps1`) and runs under `--exhaustive`. It boots nothing.

`cargo xtask test-m10-port` (aliases `m10-port`, `m10.200`) is the #200 gate. In order it runs:

1. `cargo test -p clean-slate-native-abi`;
2. `cargo test -p clean-slate-port --features fake`;
3. a `x86_64-unknown-uefi` build of `clean-slate-port` with feature `fake`;
4. `cargo test -p clean-slate-kernel -- service::port sched::work_set sched::wait`;
5. `build_m6_fixture_userspace` and `build_storage_userspace`, since the feature embeds both ELFs;
6. QEMU with feature `m10-port-self-test`, ordered `[M10.port]` markers and a 60 s timeout.

The fixtures check each status they get back, but the capacity step does not rest on them: the port engine counts every send or post it refuses at a bound (`PortCore::limit_rejections`: per-connection outstanding, port request queue, transfers in flight, event ring), and at the capacity checkpoint the kernel prints `[M10.port] engine refused outstanding=2 request-queue=1 transfers=0 event-queue=1` and fails unless those are the counts (#223). The two outstanding refusals are A's third send and the first attempt of its blocking send.

On success it prints `[M10.port] PASS` (not `[M10 ] PASS`, which belongs to #119). It is a runner constituent and runs under `--exhaustive`.

The `fake` feature enables `graphics::fake`: `FakeDisplay`, a model of the display ABI with R8 copy semantics, a single present in flight, timeouts, reset and poisoning. It is for host tests only; production code must not enable it. `clean-slate-port` exposes `FakePort` / `FakeConnection` behind feature `fake` for the same port semantics in host tests (#112).

`cargo xtask test-m10-framebuffer` (alias `m10-framebuffer`) is the #111 gate: `cargo test -p clean-slate-raster`, then a QEMU boot with `-vga std` that proves kernel-internal present, damage-only scanout copy, and guest aperture readback against host `clean-slate-raster` expectations (`[M10.2] PASS`). The lane runs under the kernel-lane QMP driver: on `[FB  ] status idle seq=2` a `Screendump` step writes `target/xtask-artifacts/m10-framebuffer/<run>/framebuffer.png` and `check_m10_framebuffer_screenshot` requires every 1280x800 pixel to equal the host render of pattern A then B (the undamaged decoy must be absent); the gate fails if the stage did not run.

#195 gates (landed): `cargo xtask test-m10-nxe` (alias `m10-nxe`) and `cargo xtask test-m10-shared-buffer` (alias `m10-shared-buffer`); see [DEVELOPMENT.md](DEVELOPMENT.md).

`cargo xtask test-m10-virtio-gpu` (alias `m10-virtio-gpu`) is the #114 gate. It runs the kernel `device::display` and `device::virtio` host tests. It then boots the `m10-virtio-gpu-self-test` kernel with `-vga none -device virtio-gpu-pci,disable-legacy=on,xres=1280,yres=800,ioeventfd=off`. The guest uses the syscall-18 `MAP_SCANOUT` / `PRESENT` path with a kernel holder and only reads the status while it waits, so every completion arrives through the interrupt sink. It checks, in order:

1. bring-up (display info and create, two commands);
2. a full present of pattern A from buffer 0 (attach, set scanout, one transfer, one flush);
3. a switch to buffer 1 with the three B rects (detach, attach, three transfers, one flush, and only the damaged bytes moved);
4. a guest-side readback model: the logged transfers replayed from the scanout buffers must give the #111 golden CRC `0x20F2EEC9`, with the decoy absent;
5. a forced timeout (an unnotified batch): `DeviceTimeout`, `ResetRequired`, and `PRESENT` refused;
6. a reset to epoch 2 under a new transport generation, followed by a present that re-attaches the backing and sets the scanout again;
7. detach, unref and device-resetting release.

The host checks the ordered `[VGPU]` markers and the figures they carry, and what QEMU displays. After steps 2, 3 and 6 the guest prints `[VGPU] hold capture=a|b|c` and keeps the scanout still. The lane takes a QMP screendump and compares it pixel for pixel with a host render: pattern A; A with the three B rects; and A, B and the decoy (the full frame of buffer 1 on the new resource). It then releases the guest with one key tap through `input-send-event`. This build has no boot tail and no ISA IRQ routing, so the guest polls the i8042 for the tap's release byte. A hold that is not released within 20 s fails the probe. QEMU writes a `B8G8R8X8_UNORM` scanout to the screendump as R, G, B (pixman `x8r8g8b8`), the same reordering as the GOP lane. The screendump reads the scanout surface, which QEMU backs with the resource itself, so it shows what `TRANSFER_TO_HOST_2D` wrote whether or not a `RESOURCE_FLUSH` followed. The flush is covered by the command counts and the host tests, not by the captures. The lane prints `[M10.virtio-gpu] PASS`. On a failed step the guest prints `[VGPU] fault-context` lines before its `[FAIL]` line: the present status, the command counts, and the first command the device rejected with the device's response type (for example `command=SetScanout type=0x1200`, `ERR_UNSPEC`).

Known to pass on QEMU 11.1.0 (`v11.1.0-12130-ge470268ff4`, Windows host). xtask prints `[QEMU] version=…` before every lane boot, so a transcript names the QEMU it ran on. Before #226 the lane failed on every QEMU from 6.1 onwards, which reject `SET_SCANOUT` on a resource without backing.

`cargo xtask test-m10-desktop` (aliases `m10-desktop`, `m10.118`) is the #118 gate and `cargo xtask test-m10` (aliases `m10`, `m10.119`) the #119 aggregate that runs it and prints `[M10 ] PASS`; see [DEVELOPMENT.md](DEVELOPMENT.md#graphical-desktop-lane-118119).

Contract-level properties that are host-tested today: the size and layout assertions (`frame_layout_assertions`, `abi_size_assertions`, `state_sizes_stay_bounded`), golden frames and round trips for every message, the malformed-frame matrices, negotiation, the role matrix, the buffer handoff property test (`property_buffer_handoff_conserves_buffers`), the scanout model property test (`property_double_buffered_producer_matches_scanout_model`), and the capability `valid_for` and delegation matrices.

## #110 acceptance checklist

Each acceptance item of #110, with the section of this document that records it and the host tests that prove it. "Planned" marks enforcement that lands in a later lane against this contract.

| # | #110 acceptance item | Section | Evidence |
|---|---|---|---|
| 1 | `no_std`-friendly shared types with host tests | [Tests and gate](#tests-and-gate); [Module ownership](#module-ownership) | `cargo xtask test-m10-contract` (host tests plus UEFI builds); `frame_layout_assertions`; `state_sizes_stay_bounded` |
| 2 | Surface memory ownership and producer/compositor synchronization are explicit | [Buffers](#buffers); [Layering and authority split](#layering-and-authority-split) | `superseded_latest_is_released_at_commit_and_old_current_at_latch`; `attaching_a_busy_buffer_fails_on_every_surface_of_the_connection`; `reattaching_the_current_or_latest_buffer_is_buffer_busy`; `property_buffer_handoff_conserves_buffers`; `in_flight_buffer_is_not_writable_and_the_other_one_is`; `the_display_never_modifies_client_buffers` |
| 3 | The protocol references #195 shared buffers through opaque generation-safe handles; no physical addresses cross the app-facing ABI | [Identities and generations](#identities-and-generations); [Buffers](#buffers) | `shared_buffer_id_round_trip_and_rejections`; `shared_buffer_resource_ref_fields`; `shared_buffer_resource_ref_and_revoke_by_full_id`; `object_id_round_trip_and_generation_zero`; `request_body_layout_tiles_with_spec_fields` (`RegisterBuffer` carries only the layout) |
| 4 | No design requires full pixel frames to travel through 64-byte IPC messages | [Wire protocol summary](#wire-protocol-summary) | `frame_layout_assertions`; `golden_frames`; `abi_size_assertions` |
| 5 | Buffer acquire/submit/release lifetime is explicit and stale-safe | [Buffers](#buffers); [Surfaces](#surfaces) | `superseded_latest_is_released_at_commit_and_old_current_at_latch`; `remove_surface_releases_current_then_latest`; `commit_rolls_back_and_passes_resolver_errors_through`; `destroyed_ids_are_stale_for_every_operation_and_reuse_mints_a_new_generation`; `a_released_buffer_can_be_attached_again` |
| 6 | Apps cannot address another surface by guessing an ID | [Identities and generations](#identities-and-generations) (S1) | `the_same_raw_id_names_each_tables_own_object_or_nothing`; `the_same_raw_id_resolves_independently_per_table`; `retirement_only_exhausts_the_retiring_connection`; `retiring_connection_leaves_no_trace_for_the_next_connection`; `wrong_kind_lookups_and_removes_fail_without_side_effects`; `live_slot_with_other_generation_is_stale`. The kernel-stamped `ConnectionId` that selects the table is landed (#200) |
| 7 | Damage and coordinates use checked arithmetic and clipping rules | [Coordinate model](#coordinate-model); [Surfaces](#surfaces) | `checked_right_bottom_extremes`; `validate_rejects_non_representable_extent`; `clip_to_err_on_overflowing_rect_or_bounds`; `buffer_rect_clip_at_u16_max_and_extent`; `rect_set_overflow_collapses_to_bbox`; `buffer_layout_matrix`; `damage_drops_empty_and_out_of_extent_rects_and_clips_the_rest`; `damage_overflow_collapses_to_the_bounding_box_instead_of_failing`; `region_requests_with_an_overflowing_rect_fail_atomically`; `latch_damage_is_clipped_to_the_latched_buffer`; `present_request_validate_matrix` |
| 8 | Logical coordinates and output scale are represented even if M10 uses only scale 1 | [Coordinate model](#coordinate-model) | `attach_rejects_non_unit_scale_first_and_leaves_pending_unchanged`; `send_enforces_m10_vocabulary_without_consuming_a_serial`; `window_config_new_uses_m10_scale_and_server_decorations`; `all_events_round_trip` (`Welcome` with `REFERENCE_MODE` and a separate logical size); `encode_parity_invalid_values` |
| 9 | Alpha-capable surface semantics are defined without requiring translucency/blur in M10 | [Pixels, alpha and colour](#pixels-alpha-and-colour); [Non-goals and visual target](#non-goals-and-visual-target) | `over_fixed_vectors`; `over_clamps_invariant_violating_src`; `over_never_exceeds_255`; `div255_accepts_full_blend_domain`; `opaque_overflow_degrades_to_not_opaque_and_is_sticky_until_replace` |
| 10 | Input events carry no caller-trusted focus identity | [Wire protocol summary](#wire-protocol-summary) (input events); [Raw input records](#raw-input-records) | `raw_input_round_trips_all_kinds` (records carry a device, never a surface); `key_record_layout_tiles`; `event_body_layout_tiles_with_spec_fields`. Focus routing (#115): `keys_reach_only_the_focused_client`, `clients_cannot_steal_focus` |
| 11 | Raw key events are distinct from future text-input events | [Versioning and extension points](#versioning-and-extension-points) | `unknown_opcodes` (text-input range is `UnknownOpcode` in 1.0); `negotiate_matrix`; `key_usage_boundaries` |
| 12 | One concrete M10 reference mode/pixel format is frozen for deterministic acceptance | [Reference mode](#reference-mode) | const assertions in `graphics/src/mode.rs`; `buffer_layout_matrix`; `present_request_validate_matrix`; `all_events_round_trip` |
| 13 | Backend-independent API supports UEFI framebuffer and VirtIO-GPU | [Display ABI](#display-abi-syscall-18); [Reference mode](#reference-mode) | `display_abi_round_trips`; `present_request_validate_matrix`; `present_status_decode_matrix`; `completion_copies_only_damaged_pixels`; `property_double_buffered_producer_matches_scanout_model`; `timeout_enters_reset_required_without_copying`. Both backends landed: GOP (#111, `test-m10-framebuffer`) and VirtIO-GPU (#114, `device::display::virtio_gpu::tests`, `test-m10-virtio-gpu`) |
| 14 | Display/raw-device authority is distinct from application surface authority | [Capability classes and rights](#capability-classes-and-rights) (S10) | `m10_valid_for_masks_exact`; `display_and_input_grant_reject_delegate_via_valid_for`; `display_resource_ref_names_output_index_only`; `display_resource_ref_revoke_is_per_output_index`; `graphics_delegation_refuses_root_only_rights`; `gfx_serve_alone_authorises_no_client_role` |
| 15 | Surface roles cannot be forged to gain trusted-system-overlay authority | [Surface roles](#surface-roles) | `system_overlay_requires_overlay_right`; `overlay_right_does_not_imply_shell_roles`; `delegated_graphics_rights_never_authorise_shell_or_overlay_roles`; `shell_and_overlay_are_root_only_and_connect_is_delegable`; `validate_role_full_matrix_matches_spec_table`; `grant_ignores_every_non_role_bit`; `failed_role_assignment_leaves_the_surface_role_less` |
| 16 | Protocol leaves room for later Linux/Windows surfaces without adopting Wayland/X11/Win32 semantics | [Versioning and extension points](#versioning-and-extension-points); [Non-goals and visual target](#non-goals-and-visual-target) | design property; `negotiate_matrix` and `unknown_opcodes` prove the growth mechanism only |
| 17 | Protocol has a version/feature-negotiation story | [Connection](#connection); [Versioning and extension points](#versioning-and-extension-points) | `negotiate_matrix`; `hello_establishes_and_welcomes_with_negotiated_version_and_features`; `failed_negotiation_is_fatal_with_hello_tag_and_no_welcome`; `second_hello_is_fatal_unsupported_version`; `first_request_other_than_hello_is_fatal_unsupported_version` |
| 18 | Architecture docs record module ownership and thread/process boundaries | [Module ownership](#module-ownership); [Process and thread boundaries](#process-and-thread-boundaries) | [ARCHITECTURE.md](ARCHITECTURE.md) "M10 graphics layering"; [DEVELOPMENT.md](DEVELOPMENT.md) "Kernel source layout" |

Scope notes against the #110 issue text:

- **Capability classes.** The scope lists "shared-buffer/surface" and "window authority" classes. Surfaces and windows are deliberately *not* kernel capabilities: they are connection-scoped compositor objects, and window authority is the `Graphics` role rights. The kernel classes are exactly `SharedBuffer`, `Graphics`, `Display` and `Input`.
- **Focus.** "create/show/hide/move/resize/focus/close" maps to `CreateWindow`, `Show`, `Hide`, `BeginMove`, `BeginResize`, `CloseRequested` / `DestroyWindow`. Focus is compositor policy, reported by `KeyboardFocus` and `Configure` `ACTIVATED`; there is no client focus request.
- **Frame opportunities.** Withholding frame callbacks from occluded surfaces, and the no-busy-poll wake model, are recorded in [Frames](#frames) and [Event-driven rule and failure states](#event-driven-rule-and-failure-states).
- **Reserved syscalls.** Each row of the syscall table above carries its own status. Syscall 16 is dispatched to the shared-buffer handler, 17 and 20 to the port and work-set handlers, 18 to the display handler and 19 to the #113 input service; none of them reaches the dispatcher's default arm, which `dispatch_native_unknown_nr_returns_native_enosys_sentinel` covers with an unrelated number. No M10 subop is still `ENOSYS`: `m10_reserved_nrs_are_contiguous` pins the numbers 16..=20, and `dispatch_native_implemented_m10_nrs_reach_their_handlers` checks that 16, 17 and 20 are not `ENOSYS`, 18 and 19 subop 0 are `EINVAL`, and 18 subops 1–6 and 19 subops 1–4 are not `ENOSYS` (W12).

## Appendix: Input implementation (#113)

Implementation rules of the #113 kernel lane. They are not part of the frozen #110 contract and change with the lane.

- **One consumer.** The first holder to `READ_BATCH` binds the seat; another `INPUT_CONSUME` holder gets `EACCES` until that binding is released. Release turns unread records into one pending `Overflow`. Process teardown releases it from slot 3 (#200 W5), so a consumer that exits frees the seat.
- **Driver.** The i8042 keyboard runs scancode set 2 with controller translation off. Boot runs only the controller-register bootstrap (bounded handshakes, W4 amendment), routes IRQ 1 and IRQ 12 to separate vectors, disables any port that passed its test but got no route, drains the controller once, and starts each device's init program; reset, BAT, set selection, typematic, mouse ID negotiation and scan enable are then advanced from the IRQ handlers, each awaited response guarded by a W3 timeout. A device is reported by `QUERY_DEVICES` only once its program finishes; before that it reads as `None` and queues nothing. Bytes the bootstrap flushes are counted, never decoded.
- **Controller failure (W11).** Handing a byte to a device waits on the controller's input buffer (20 ms, or 40 ms through `D4`). The first such timeout latches the controller failed: every started device fails (a ready one is lost first and reads as `None`), both ports are disabled if the controller still accepts commands, and no device byte is sent again, so a dead controller costs that wait once.
- **Losses.** A keyboard overrun, or a byte that breaks the Pause sequence, is a loss and becomes an `Overflow`; the breaking byte is then decoded from idle.
- **Device self-reset.** A keyboard `0xAA` in any decoder state, or a mouse `AA 00` at a packet start, is a BAT the driver did not ask for: the device's input is lost (an `Overflow` under the old generation), it reads as `None`, and its init program runs again. It reappears with the next `InputDeviceId` generation once the program finishes, or stays `None` if it fails.
- **virtio-input (#313).** `kernel/src/device/input/virtio_input.rs` drives up to two virtio-input functions (modern PCI, device id 0x1052) over the #196 transport. Each is classified from config space: `ABS_X`+`ABS_Y` is a tablet, `REL_X`+`REL_Y` a mouse (both take the pointer slot), letter keys a keyboard. The boot tail brings them up before the i8042, and a slot a virtio device takes is closed to the PS/2 driver for the boot; PS/2 is the fallback for a slot without one (`[INPT] virtio keyboard=<class|none> pointer=<class|none>`). The event queue holds 64 buffers with no W3 deadline and is drained in the queue interrupt. Events are decoded in `SYN_REPORT` frames: motion first, then the wheel, then keys and buttons in order; autorepeat and unchanged transitions are dropped; `SYN_DROPPED` discards the frame and reports a loss. Linux `KEY_*` codes map to page-0x07 usages in `key_usage`. A transport failure reports the device lost. `cargo xtask run --desktop` adds `virtio-keyboard-pci` and `virtio-tablet-pci`; `cargo xtask test-system-tablet` clicks the desktop with single absolute moves and checks each hit and position.
- **Readiness wakes.** Every readiness change (a device published or lost) also signals the consumer's input work, so it re-queries `QUERY_DEVICES`.
- **Wake binding.** `BIND_WAKE` stores one `(WorkSetBinding, bit)` beside the consumer slot. The IRQ handler sets it with `work_set::signal` (no lock, no allocation), so an idle consumer sleeps in `WAIT` while the CPU halts in the idle thread; nothing polls the controller.
- **Acceptance (`test-m10-input-smoke`).** The boot phase injects bytes with the controller's `D2`/`D3` commands (routing, decoders, queue fill, idle hold). The CPL3 phase proves syscall 19 authority, `BIND_WAKE`, and the exclusive consumer. The QMP phase: the rebound consumer binds its own work set, prints `[M10.input] qmp ready`, and blocks; xtask (`m10_input_lane::QMP_STIMULI`, through `qmp::inject`) injects keys (plain, Shift-wrapped, extended), motion in both signs, a drag, left/right/middle, and wheel down/up through QEMU's real PS/2 devices over the lane's private QMP socket, pacing each command on the previous one's last record line. The kernel logs every record as `[M10.input] qmp rec <n> <record>` up to the Escape release, and xtask requires exactly the expected lines in order plus `wakes <= signals <= records`. QEMU stays `-display none`; #119 reuses `qmp::lane::run_kernel_lane` and `m10_input_lane::qmp_injection_steps` / `validate_qmp_output`.
