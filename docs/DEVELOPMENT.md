# Development & Testing

## Primary environment

Clean-Slate should be developed in a virtual machine first and moved to real hardware deliberately.

The primary early stack is:

- QEMU;
- OVMF UEFI firmware;
- x86-64;
- Rust;
- VirtIO devices;
- serial diagnostics;
- GDB/debug symbols.

QEMU is the laboratory. Real hardware is the exam.

## Why VM-first

A VM makes early kernel work reproducible and observable:

- crashes are cheap;
- machine configuration is deterministic;
- CPU/RAM/device configurations are scriptable;
- serial output is easy to capture;
- a debugger can attach before execution;
- snapshots make destructive tests repeatable;
- automated integration tests can boot the real kernel in CI.

Physical hardware remains essential later because firmware, interrupt routing, power management, storage, USB, GPUs, and platform quirks eventually need real validation.

## First development loop

The current loop is one command:

```bash
cargo xtask run
```

This command:

1. builds the release storage, network, init, audit service, compositor, desktop shell and playground programs and the Rust `#![no_std]` UEFI kernel with no Cargo feature (the default image), which embeds them; the default image has no Linux personality and no BusyBox root filesystem (#441, see [BusyBox opt-in](#busybox-opt-in));
2. creates an EFI boot directory at `target/esp/EFI/BOOT/BOOTX64.EFI`;
3. creates `target/system-data.img` (64 MiB, zeroed) if it does not exist and attaches it as the data disk on every run (`cargo clean` deletes it);
4. launches QEMU with OVMF firmware and `-cpu qemu64,+rdrand,+smep,+smap,+umip`;
5. connects COM1 to the host terminal both ways (`-serial stdio`): kernel and shell output appear in the terminal, and what you type goes to the shell on the serial console.

`cargo xtask run --net` also starts the network fixture peer, in the profile `test-system-shell` uses, and gives the guest a VirtIO network device connected to it, so `resolve m7.fixture.test` and `fetch http://m7.fixture.test:4001/` work in the shell (`nslookup` and `wget -O -` under `--busybox`); without `--net` there is no network device. With `CLEAN_SLATE_FIXTURE_TRACE=1` in the environment, the fixture peer (here and in every lane that starts it) prints each TCP segment it receives or sends; see [NETWORK.md, Fixture peer](NETWORK.md#fixture-peer-xtask). `cargo xtask run-gdb` and `run-gdb-entry` attach the same data disk and take no desktop option.

`cargo xtask run --desktop` (with or without `--net`) is the same image and the same disk, plus a window (`QEMU_DISPLAY`, default `gtk`), `vmport=off`, `-vga none`, a modern VirtIO-GPU (`virtio-gpu-pci,disable-legacy=on,xres=1280,yres=800,ioeventfd=off`, with OVMF's 64-bit PCI aperture off as in `test-m10-virtio-gpu`) and one QEMU fw_cfg entry, `opt/clean-slate/desktop=q1`. `--desktop --framebuffer` passes `q0` and `-vga std` instead of that GPU. `--bare` passes `q1-bare` or `q0-bare`, the desktop without the terminal window. The kernel reads the entry after `ExitBootServices` and writes the mode into init's bootstrap page; init logs it once. With the option on and a display installed, the kernel declares three more rows after the system services and applies each row's manifest grants when that row is launched: the compositor (0x5300: console, graphics port, display presenter, input seat), the desktop shell (0x5301: console and the shell's graphics role, after the compositor) and the app (0x5302: console and an app's graphics role, after both). Unless the value ends in `-bare`, two more follow (#311): the terminal's shell (0x5401, the native shell `nsh`) and the terminal window (0x5303, after the app), so `q0` and `q1` declare ten rows and the `-bare` values eight; `q0-terminal`, `q1-terminal`, `q0-native-shell` and `q1-native-shell` are accepted spellings of `q0` and `q1`. Both shell rows, the serial shell (0x5400) and the terminal's (0x5401), run the native shell (`nsh/`, `ServiceImage::NativeShell`) by default since #392. A third fw_cfg entry, `opt/clean-slate/shell=busybox` (`run --busybox`, with or without `--desktop`), swaps both rows back to BusyBox `ash` on the Linux personality and changes nothing else, on a kernel built with the `linux-personality` feature (`run --busybox` builds it); the default kernel logs `[KERN] boot option shell=busybox unavailable: this kernel has no Linux personality; the shell rows run the native shell` once and runs the native shell (#441). On the Linux build the kernel logs `[KERN] boot option shell=busybox: the shell rows run BusyBox` and init `[INIT] boot shell=busybox` after its profile line. `shell=native` is the default and logs nothing. Init owns the start order and any restart; there is no second launch policy in the kernel (the M10 desktop policy was deleted in #218 S6f). With the option on and no display, the kernel logs `[KERN] boot profile=desktop has no display output; booting base, desktop rows not declared` and declares the system services only. The tier follows the backend: `q1` names VirtIO-GPU, so `q1` on a machine with only the GOP framebuffer logs `[KERN] desktop tier=Q1 needs VirtIO-GPU; running tier=Q0 on the framebuffer` once and runs the desktop at Q0; `q0` is honoured on either backend. Plain `cargo xtask run` passes no entry, and the kernel and init both log `boot profile=base`. `run-gdb` refuses `--desktop`. A second fw_cfg entry, `opt/clean-slate/display=WIDTHxHEIGHT` (for example `-fw_cfg name=opt/clean-slate/display,string=1024x768`), asks for a display size: GOP boots in it if the firmware offers it, and VirtIO-GPU offers and prefers it (#314, [GRAPHICS.md](GRAPHICS.md#display-modes-314)).

In the default image the kernel launches userspace init instead of the two kernel demo threads. On a disk that is already formatted, the kernel's `[SVC ]`/`[KERN]` lines, init's `[INIT]` lines and the shell's first output of a boot read as follows; other kernel diagnostics (`[TIME]`, `[BLK ]`, `[CAP ]`, `[NET ]`, `[LNX ]`) and the supervisor library's own `[SUP ]`, `[HLTH]` and `[DEP ]` lines from init are interleaved with them. Init may announce storage ready just before or just after starting network, and network and the shell start together, so their lines interleave in an order that depends on timing. The shell's output reaches serial through the console service, labeled with the writing pid and tagged `[CON ] pid=N: `, so it can follow the kernel lines printed after it was written.

```text
[KERN] serial console input on vector=50
[KERN] boot profile=base
[SVC ] declared service=20736
[SVC ] declared service=20992
[SVC ] declared service=22016
[SVC ] declared service=21504
[SVC ] declared service=21760
[KERN] init launched pid=1 slot=0 declared-services=5
[KERN] init authority pid=1 lifecycle-control=1 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=0 launch-serve=1 launch-client=0 launch-start-with=0 power=1 observe=1 ledger-serve=0 ledger-read=0 ledger-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=1 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 expected-only-lifecycle-console-launcher=1
[KERN] init lifecycle scope pid=1 services=5 matches-manifest=1
[KERN] scheduler initialized
[IPC ] console pid=1: [INIT] boot profile=base
[IPC ] console pid=1: [INIT] started pid=1 services=5
[IPC ] console pid=1: [INIT] SERVICE_READY from init refused: not a service
[IPC ] console write refused pid=1 handle=0x200000000010000: not the console sink
[IPC ] console pid=1: [INIT] console write on the lifecycle handle refused: EBADF
[IPC ] console pid=1: [INIT] starting service=20736
[SVC ] authority service=20736 pid=2 lifecycle-control=0 console=0 block-device=1 object-service=1 network=0 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1
[SVC ] launch service=20736 pid=2 gen=1
[IPC ] console pid=1: [INIT] starting service=22016
[CONS] authority granted pid=3 port=22016:3 rights=serve registered=1 device=read|write
[SVC ] authority service=22016 pid=3 lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=1 con-device=1 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=1 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1
[SVC ] launch service=22016 pid=3 gen=1
[IPC ] console pid=1: [INIT] starting service=21760
[SVC ] authority service=21760 pid=4 lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=1 audit-store=1 con-serve=0 con-device=0 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=1 ledger-read=0 ledger-names=3 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=1 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1
[SVC ] launch service=21760 pid=4 gen=1
[SVC ] ready service=20736 pid=2 gen=1 source=live-instance kernel-observed block-write-requests=0 service-reported formatted=0 store-generation=0
[SVC ] ready service=22016 pid=3 gen=1 source=live-instance kernel-observed ports=1 port-connections=0 work-sets=1 service-reported detail=0x0
[IPC ] console pid=1: [INIT] service=20736 ready gen=1
[IPC ] console pid=4: [ADT ] drained through=21 records=21 lost=0
[IPC ] console pid=1: [INIT] service=20736 ready; starting service=20992
[SVC ] ready service=21760 pid=4 gen=1 source=live-instance kernel-observed audit-read-through=21 audit-next=23 audit-dropped=0 service-reported first-drain-records=21
[SVC ] authority service=20992 pid=5 lifecycle-control=0 console=0 block-device=0 object-service=0 network=1 net-client=0 net-client-entitlement=0 tmp-objects=0 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=0 launch-serve=0 launch-client=0 launch-start-with=0 power=0 observe=0 ledger-serve=0 ledger-read=0 ledger-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=1 linux=0 console-input=0 matches-manifest=1
[SVC ] launch service=20992 pid=5 gen=1
[IPC ] console pid=1: [INIT] service=22016 ready gen=1
[IPC ] console pid=1: [INIT] service=20736,22016 ready; starting service=21504
[CAP ] object grant holder=6 object=5046272 rights=read|write|directory
[CONS] authority granted pid=6 port=22016:3 rights=connect
[CAP ] net client entitlement holder=6 service=20992 instance-generation=1
[KERN] launcher authority granted pid=6 rights=connect
[KERN] system observer granted pid=6 rights=observe
[KERN] ledger reader granted pid=6 rights=ledger_read|ledger_clear
[SVC ] authority service=21504 pid=6 lifecycle-control=0 console=1 block-device=0 object-service=0 network=0 net-client=1 net-client-entitlement=1 tmp-objects=1 gfx-serve=0 gfx-shell=0 gfx-client=0 display=0 input=0 audit-read=0 audit-store=0 con-serve=0 con-device=0 con-client=1 launch-serve=0 launch-client=1 launch-start-with=0 power=0 observe=1 ledger-serve=0 ledger-read=1 ledger-clear=1 ledger-names=0 other=0 revoked=0 allowance=0 owned-endpoints=0 ports=0 port-connections=0 presenter=0 input-consumer=0 shared-mappings=0 work-sets=0 raw-net-link=0 linux=0 console-input=0 matches-manifest=1
[SVC ] launch service=21504 pid=6 gen=1
[IPC ] console pid=1: [INIT] service=21760 ready gen=1
[SVC ] ready service=20992 pid=5 gen=1 source=live-instance kernel-observed raw-backend=loopback service-reported link-up=1
[IPC ] console pid=1: [INIT] service=20992 ready gen=1
[IPC ] console pid=6: [NSH ] start pid=6
[SVC ] ready service=21504 pid=6 gen=1 source=live-instance kernel-observed block-write-requests=0 service-reported detail=0x0
[IPC ] console pid=6: [NSH ] ready home=on
[CON ] pid=6: $ 
[IPC ] console pid=1: [INIT] service=21504 ready gen=1
[IPC ] console pid=1: [INIT] boot settled running=5 down=0; waiting, no deadline
[KERN] idle thread halted 16 times in a row while init pid=1 waited with no deadline
```

Service 20736 (0x5100) is storage, 20992 (0x5200) is network, 21504 (0x5400) is the serial-console shell, 21760 (0x5500) is the audit service and 22016 (0x5600) is the console service (#310), which serves native programs' console streams and writes their lines tagged `[CON ] pid=N: …`; see [ARCHITECTURE.md](ARCHITECTURE.md). The audit service holds the only `AUDIT_READ` capability, reads the kernel's audit log once a second, keeps every record in a hash chain in its storage directory (see [ARCHITECTURE.md](ARCHITECTURE.md), `[ADT ] wall …` and `[ADT ] store boot=B segment=G records=R verified=V` at start), and prints `[ADT ]` lines on its console: a `drained` summary after its first read and after any read that found something to report, each denied or refused decision (`[ADT ] #S A noright audit`: sequence, actor, then short names for the outcome, kind and class), and each run of records the log dropped before it read them (`[ADT ] lost first=S missing=N`). `[KERN]` and `[SVC ]` lines are the kernel's; `[INIT]` lines are init's own console messages, which the kernel prefixes with the sending pid. The `authority` lines are the kernel's count, taken at launch before the process runs, of everything the pid holds: capabilities by class (`other` is any class besides lifecycle control, console, block device, object-service role and network), then the per-process tables outside the capability space (IPC endpoints it owns, service ports and port connections, the display presenter and input consumer bindings, shared-buffer mappings, work sets, the net bridge's raw-link binding, a Linux personality, and Linux stdin on the serial console). `tmp-objects` counts the object-service capabilities the process holds outside the storage role: the native shell's home directory, or BusyBox's four `/tmp` backing objects. In `ready` lines, the fields after `kernel-observed` are counted by the kernel and the fields after `service-reported` are the service's unverified claim. On the first boot of a new disk storage reports `formatted=1`. Without `--net` the network service runs on the kernel's loopback raw link (`raw-backend=loopback`), whose link is always up; with `--net` it is `raw-backend=virtio`. Which builds launch init is one rule, `kernel/build_support/system_init_rule.rs`: init launches exactly when no Cargo feature other than `gdb-entry`, `system-test-hooks` and `linux-personality` is enabled, and every other build that reaches the end of boot runs the demo threads. Init's death is fatal (`[KERN] init pid=N died: …`, then `[FAIL]`). Init's start order and restart policy (storage and the console service first; network and the audit service, which persists the audit log through storage (#219), once storage is ready, and the shell once storage and the console service are; up to three restarts for storage and network, the first after 2 s and each later one 2 s further apart; the shell's policy is described below) are in `supervisor/src/system_init.rs` and the system manifest (`service-fixtures/src/manifest.rs`).

#### The serial-console shell

The boot ends at the native shell, `nsh` (`nsh/`, #387), reading the serial console through the console service. Type into the terminal that ran `cargo xtask run`. The kernel echoes what you type, Enter runs the line, and Backspace, Delete and Ctrl-U edit it. The shell prints `[NSH ] start pid=N` and `[NSH ] ready home=on` on the kernel console, then its `$ ` prompt; the kernel and init lines that follow can land after the prompt, so type anyway, or press Enter for a fresh one. `help` lists the commands: the builtins `echo`, `help`, `clear`, `exit`, `set`, `unset`, `history`, `true` and `false`; the file commands `ls`, `cat`, `touch`, `rm`, `mv`, `cp` and `wc` on the shell's home directory, the storage directory BusyBox sees as `/home`, which keeps its files across shell restarts and reboots (#390), and on its `Documents/` folder as `Documents/name` (`ls Documents` lists it, #414); the system commands `date`, `uptime`, `apps`, `start`, `ps`, `mem`, `resolve`, `fetch` and `listen` (#391); `open FILE [APP]` (#459), which starts Documents (or the app named) with that one home file handed to it, read only, and nothing else of home (there is no `-w` yet: Documents cannot save a handed file in place, #573); `ledger` (#411); and `app inspect FILE`, `app install FILE [--allow GRANT,...|none] [--sha256 HEX]`, `app list [-v]` and `app remove NAME`, which show a native app package (`.csapp`) in home with its hash, install it into the apps folder, list what is installed and remove it (#447, `docs/SDK-APPLICATIONS.md`, "Installing a package"). Any other word runs the embedded native program of that name (`hello`, for example). A line holds `;`-separated chains of `&&`-joined commands, with `'...'` and `"..."` quoting, `$NAME`, `$?` and `$$`, and one `>` or `>>` redirect per command. `cp`, `>` and `>>` leave a file with all of its new bytes or with the old ones, never a part of each (#828): `cp`, `>` into a file that holds something, and any output of more than 128 KiB, also `>` into an empty or a new file, go to a new file in home first, `.nsh-saving` (or `.nsh-saving-2` to `.nsh-saving-9` when that name is taken), which is then renamed over the old one (for `>>` with the old bytes copied first); both files must then fit in home for a moment, and a command without that room fails and keeps the old file. A file of one of these names that `ls` shows while no command runs was left by a shell that was ended, or by a command that failed and named it in its message; `rm` removes it. Of the operators, `|`, `&` and `<` are refused. On Windows, QEMU's stdio backend hands Ctrl-C to the guest, so stop QEMU with Ctrl-Break or by closing the terminal; on Linux the backend keeps terminal signals, so Ctrl-C stops QEMU.

`exit` or Ctrl-D on an empty line ends the shell (`[NSH ] exit reason=exit status=0` or `reason=end-of-input`); init starts a new one (one service generation on) 0.5 s later. Init restarts the shell at most three times without a ready report in between, 0.5 s, 1.5 s and 2.5 s after each exit. If the third restarted shell also ends before reporting ready, init prints `[INIT] gave up service=21504 restarts=3; init carries on` and the system runs on without a shell. Every ready report resets the count, so `exit` can be used any number of times. These values are provisional. Init prints `[INIT] boot settled running=5 down=0; waiting, no deadline` again after every restart. If the console service restarts under it, the serial shell reconnects within 30 s and logs `[NSH ] console reconnected`; the terminal window's shell, which belongs to its window's session, exits instead, and init starts it again.

Limits: Ctrl-C cannot interrupt a command, there is no history or cursor editing on serial (the terminal window has both), arrow keys put `[A`, `[C` and so on into the line, and the prompt is always `$ `.

##### BusyBox opt-in

`cargo xtask run --busybox` (with or without `--desktop` or `--net`) builds the kernel with the `linux-personality` feature and adds `-fw_cfg name=opt/clean-slate/shell,string=busybox`, and both shell rows run BusyBox `ash` on the Linux personality instead (#392); no other row changes.

The Linux personality, BusyBox and its root filesystem are a kernel Cargo feature, `linux-personality`, which the default image leaves off (#441). To build or lint that image yourself:

```bash
cargo build -p clean-slate-kernel --target x86_64-unknown-uefi --features linux-personality
cargo clippy -p clean-slate-kernel --target x86_64-unknown-uefi --features linux-personality -- -D warnings
cargo test -p clean-slate-kernel --lib --features linux-personality
```

`cargo xtask check-no-linux` keeps it that way on PR checks (#442): it fails when a crate other than the kernel (behind the feature) and xtask depends on `clean-slate-linux-abi`, when the default kernel's dependency tree has it or the feature's tree lacks it, or when `check-personality-boundary` fails. `cargo xtask check-no-linux --image [PATH]` scans a built kernel (by default the one `cargo xtask build` writes) for 64-byte slices of `fixtures/busybox/frozen/busybox`, the start of the root filesystem packed from `rootfs.toml` and its `CSROOTFS` magic, all taken from the fixture when it runs; a `linux-personality` kernel fails it.

That build embeds `clean-slate-supervisor-init-linux` (init with the BusyBox rows; `cargo xtask build` builds it beside init) in place of init. Every M8 and M9 feature implies `linux-personality`, so `cargo xtask test-m8`, `test-m9` and their constituents build with it, as do `run --busybox` and the BusyBox boot of `test-system`; `cargo xtask build`, `run`, `test-system-boot`, `test-system-shell`, `test-system-native-shell`, the desktop, terminal, Documents, monitor, ledger, shutdown, display and tablet lanes, and the other boots of `test-system` build without it. [LINUX_PERSONALITY.md](LINUX_PERSONALITY.md#the-linux-personality-feature-441) has what the feature gates. The serial shell is `/bin/sh -i` with `PATH=/bin` from the frozen root filesystem, and prints its `# ` prompt just before its banner (`BusyBox v1.37.0 ... built-in shell (ash)`). Kernel lines (`[LNX ] exit pid=N status=0` after each command, for example) appear among its output. `/bin` holds `busybox`, `cat`, `echo`, `env`, `grep`, `ls`, `mkdir`, `nslookup`, `printf`, `pwd`, `sh`, `sleep`, `true`, `uname` and `wget`; `/tmp` is writable, backed by four storage objects (`tmp-objects=5` in its authority line), and keeps its files across shell restarts but not across reboots. The restart policy is the same. Its limits:

- Ctrl-C cannot interrupt a command. The line discipline drops it as an ordinary control byte, and Linux signals are stored but never delivered, so `sleep 100` or a `cat` waiting for input holds the shell until it ends (Ctrl-D on an empty line ends `cat`). Ctrl-Z and Ctrl-\ are dropped the same way.
- There is no job control: this BusyBox has no `jobs`, `fg` or `bg`, and `cmd &` fails with `/bin/sh: can't open '/dev/null'`, because ash points a background command's stdin at `/dev/null` and the root filesystem has no `/dev`.
- Every process holding fd 0 reads the same input, and each line goes to the process that has waited longest to read (the console service answers the oldest waiting read). Commands the shell starts inherit fd 0; that is how `cat` with no arguments reads what you type.
- `ioctl` on any open fd returns `ENOTTY`, so programs see no terminal: no termios, no window size, no raw mode. `ash` therefore has no history or cursor editing; only the kernel's Backspace, Delete and Ctrl-U editing applies.
- Arrow and function keys send escape sequences: the line discipline drops the ESC byte but keeps the printable rest, so an arrow key puts `[A`, `[C` and so on into the line. Erase them with Backspace.
- The prompt is always `# `. Output goes to the serial console unchanged, with no LF-to-CRLF translation by the guest; the Windows console and QEMU's stdio backend on Linux return the cursor to the start of the line themselves.

For the bounded M1 memory acceptance path:

```bash
cargo xtask test-m1
```

This command builds the kernel with the M1 self-test mode enabled, boots QEMU headlessly, enforces a timeout, and validates the required serial markers including the deliberate page-fault diagnostic and `[M1  ] PASS`.

For the bounded M2 interrupt/timer/scheduler acceptance path:

```bash
cargo xtask test-m2
```

This command runs five bounded headless QEMU boots:

1. a double-fault acceptance path that proves vector 8 runs on its dedicated IST emergency stack;
2. an identity-guard path (`m2-identity-guard-self-test`, #253) that makes one 32-bit store to the local APIC's identity address `0xfee00000`, then from inside that fault's handler one through the APIC page's direct-map address `0xffff8000fee00000`, then from inside that one a store to the null page. The lane requires the production page-fault report for each, `[FAIL] kernel page fault in identity hole=local-apic-window cr2=0x00000000fee00000`, `[FAIL] kernel page fault in identity hole=local-apic-direct-map cr2=0xffff8000fee00000` and `[FAIL] kernel page fault in identity hole=null-page cr2=0x0000000000000000`, with the `[PF  ] cr2=` line for each address, then `[IDG ] PASS`. Its first marker also pins the armed layout, including the alias at `0xffffc00000000000`. A store that does not fault prints `[FAIL] identity guard absent: …`, which no lane allows. The hole layout is in [ARCHITECTURE.md](ARCHITECTURE.md#m1-virtual-memory-layout);
3. a kernel-guards path (`m2-kernel-guards-self-test`, #217) that requires the boot line `[CPU ] guards wp=on smep=on smap=on umip=on firmware_wp=…`, sends itself an NMI through the local APIC and executes `int 18`, and checks each handler's saved frame lies on that vector's own IST stack. It then writes to a kernel page mapped read-only (CR0.WP: `#PF` error `0x3`), jumps at CPL0 to a user-accessible page (CR4.SMEP: `#PF` error `0x11` at that page), reads a user page through `read_user` (must succeed) and then with a raw CPL0 load (CR4.SMAP: `#PF` error `0x1`) and runs `sgdt` at CPL3 (CR4.UMIP: `#GP(0)`), each probe started from the previous fault's handler, before `[KGRD] PASS`. A probe that does not fault prints `[KGRD] … did not fault` and exits QEMU with the failure code;
4. a standalone timer acceptance path that proves the kernel receives a bounded minimum number of monotonic LAPIC ticks;
5. the scheduler/preemption acceptance path that proves reusable interrupt setup, timer-driven preemption, and two kernel tasks making progress before `[M2  ] PASS`.

The shared acceptance runner treats the ordered serial PASS markers as authoritative and terminates QEMU from the host as soon as those markers arrive, so a guest that prints PASS but never powers off still passes promptly. QEMU runs with `-no-reboot` and without `-no-shutdown`, so a guest write to the `isa-debug-exit` port, or a triple fault, ends the QEMU process at once instead of pausing the VM. A failing exit status fails the lane immediately and reports the first guest `[FAIL]` / `[EXC ]` line; the constituent timeout only bounds a guest that neither completes its markers nor exits. Any guest failure line fails every lane as soon as it arrives: a line containing `[FAIL]`, or a bracketed tag followed by the word `FAIL` (`[DNS ] FAIL reason=…`, `[TLS ] FAIL …`, `[VMOD] FAIL …`, `[M10.port] FAIL …`, `[M9.J] FAIL …`; `[M7.6] FAIL-CLOSED OK` is not one). `marker_spec::guest_failure_start` is that one rule, and the serial-socket lanes (`test-serial-input`, `test-system*`) use it too. A failure line fails the lane even if the guest keeps running and later prints every required marker, and it is checked again when the markers complete so a `[FAIL]` in the same chunk as the PASS line also fails, and once more over the output drained after QEMU is stopped. The rule lives in the shared runner, so it covers every QEMU lane, including the QMP-driven M10 lanes and the M5 multi-boot phases. The only exception is a line containing one of the lane's own required markers that itself contains `[FAIL]` (today `test-m9-stack-guard`'s `[FAIL] kernel stack overflow slot=1 kind=task` and the three identity-hole reports of `test-m2`'s identity-guard step), so each lane's allow-list is exactly the failure markers it asserts.

The kernel drains COM1 before every QEMU exit: `diagnostics::qemu::qemu_exit`, the only writer of the `isa-debug-exit` port, polls the UART until its transmitter is empty, so a fault report is never cut off by the exit that follows it (#253). The guest reboot detector (`xtask/src/guest_reboot.rs`, #253) fails a lane as soon as one QEMU session shows a second kernel boot banner (`[BOOT] UEFI memory map acquired`) or a firmware boot banner (`BdsDxe: loading Boot`) after the kernel's: `-no-reboot` does not stop a CPU reset such as an INIT, after which the firmware boots the kernel again in the same session. The failure is named `guest rebooted mid-run: …` and the transcript is saved under `target/xtask-artifacts/guest-reboot/`. It runs in the shared runner and in the three lanes with their own serial loops, `test-serial-input`, `test-system-shell` and `test-system`. No lane boots twice in one QEMU session (`test-system-boot` and the M5 multi-boot phases start a new QEMU for each boot), so no lane has an allowance. Because the detector keys on the kernel banner, every one of those loops also refuses to pass a session whose transcript never showed it, failing with `… passed without the kernel boot banner …`: rewording or dropping the banner in `kernel/src/boot/mod.rs` fails every kernel lane instead of silently disabling the check. The only exemption is `test-qmp-smoke`, whose guest is a fixture image rather than the kernel (`QmpScriptDriver::boots_fixture`).

Self-test markers follow one rule: a required line is printed by the component that did the work or observed it, after the check, carrying the values it observed. A self-test does not print evidence on another component's behalf, and a lane that needs a specific outcome requires the value (`MarkerStep::Line`), not just a prefix.

Each boot starts from a fresh copy of the OVMF vars template, `target/OVMF_VARS.runtime.<pid>.<seq>.fd`. The copy is deleted when the run ends, on success, failure and timeout alike, after the QEMU child has been killed and reaped (Windows cannot delete a file QEMU still holds open). The owning xtask holds an exclusive lock on a sidecar `.lock` file for the whole run, so the first boot of each xtask process can sweep copies left behind by an xtask that was killed or aborted, without touching copies that concurrent runs in the same `target/` are using.

M2 timer acceptance boots with `m2-timer-self-test`, which logs an explicit LAPIC contract line (`initial_count=62500 tick-rate=uncalibrated` when PIT calibration is skipped in that image). Production kernels calibrate the LAPIC against the PIT, derive `initial_count` for a ~1 ms IRQ (~`counter_hz/1000`), and log `initial_count`, `counter_hz`, and `tick_ns` on the `[TIME] contract=lapic` line. All paths expose monotonic `[TIME] ticks=<n>`; the standalone timer test still requires the documented minimum tick count within its bounded host window.

For the aggregate M3 milestone gate:

```bash
cargo xtask test-m3
```

This command runs five bounded headless QEMU boots in a fixed order, each with the same 20-second timeout and ordered serial-marker validation as its standalone counterpart:

1. `m3-entry-self-test`, validated against the M3.1 markers (CPL3 entry and privileged-instruction denial);
2. `m3-entry` plus `m3-syscall` self-test, validated against the M3.3 markers (`syscall/sysretq` round-trip);
3. `m3-address-space-self-test` once, validated against a merged M3.2 and M3.4 marker list (kernel-memory read denied, cross-process read denied, faulting `pid=1` terminated while `pid=2` exits cleanly, address-space teardown OK, then `[M3.2] PASS` followed by `[M3.4] PASS`);
4. `m3-ipc-self-test`, validated against the M3.5 markers (granted endpoint send OK, unauthorized send denied);
5. `m3-resources-self-test`, validated against the M3.6 markers (`teardown ... resources=0` and `[M3.6] PASS`).

Step 3 deliberately boots the address-space self-test only once: that single boot already proves both isolation (M3.2) and fault attribution/lifecycle (M3.4), so the gate reuses it rather than booting the same image twice. The host prints `[M3  ] step i/5 <name>` before each boot and `[M3  ] PASS` only after all five succeed. Any build failure, QEMU failure, missing or out-of-order marker, or timeout aborts the run with an error and no `[M3  ] PASS` is printed. Guest-emitted milestone markers remain authoritative for each boot; the host marker is the aggregate result. `cargo xtask run` is unchanged.

The individual M3.1–M3.6 commands below are the per-boundary debugging workflows: use them when the gate reports a failing step or when a specific boundary regresses.

For the bounded M3.1 userspace-entry acceptance path:

```bash
cargo xtask test-m3-entry
```

This command builds the kernel with the M3.1 userspace-entry self-test enabled, boots QEMU headlessly, and validates the ordered markers for:

1. explicit CPL3 entry with a deliberate user `RIP`, `RSP`, `CS`, `SS`, and `RFLAGS`;
2. a controlled return to the kernel through the dedicated DPL3 rendezvous gate; and
3. a deterministic privileged-instruction (`cli`) denial from ring 3 with useful fault context before `[M3.1] PASS`.

For the bounded M3.2 address-space isolation acceptance path:

```bash
cargo xtask test-m3-address-space
```

This command builds the kernel with the M3.2 address-space self-test enabled, boots QEMU headlessly, and validates the ordered markers for:

1. creation of two distinct per-process address-space roots;
2. a successful switch between those address spaces while the same user virtual address resolves to different private frames;
3. a ring-3 kernel-memory read denial and a cross-process private-memory read denial before `[M3.2] PASS`.

For the bounded M3.3 native-syscall acceptance path:

```bash
cargo xtask test-m3-syscall
```

This command builds the kernel with the M3.3 syscall self-test enabled, boots QEMU headlessly, and validates the ordered markers proving timer-enabled repeated ring-3 `syscall/sysretq` round-trips and `[SYSC] syscall entry/return PASS`.

For the M9 #143 unresolved-caller fail-closed proof:

```bash
cargo xtask test-m9-syscall-fail-closed
```

This command builds the kernel with `m9-syscall-fail-closed-self-test`, boots QEMU headlessly, and validates `[SYSC] unresolved caller reason=syscall caller process did not match active address space fail-closed` (registry/CR3 mismatch constructed by the self-test), production teardown of the offender, and `[M9.C] PASS` while a Native sibling keeps making version syscalls without the offender ever reaching `dispatch_native`.

The same boot runs two hostile CPL3 offenders for #215: a Native process that issues `syscall` with RSP `0x8000_0000_0000_0000`, and a Linux-tagged process that requires `arch_prctl(ARCH_SET_FS, 0x8000_0000_0000_0000)` to return `-EPERM` (it exits with status 1 otherwise) and then does the same. Each must be logged as `[SYSC] non-canonical user return state …` and torn down by the CPL3 fault path as a user-mode #GP (`[PROC] fault pid=… vector=13 err=0x0`); these lines and the fail-closed line are an unordered group because the offenders race. Once every offender has left the registry, the next sibling syscall prints `[M9.C] non-canonical syscall rsp terminated native offender OK`, `[M9.C] arch_prctl(ARCH_SET_FS, non-canonical) returned EPERM OK` (also checked: the offender's saved FS base stayed 0), and `[M9.C] non-canonical syscall rsp terminated linux offender OK`. The kernel then answers the sibling's next VERSION call with 0, and the sibling executes `ud2`: it is the last user thread, so its teardown (`[PROC] fault pid=… vector=6`) leaves nothing to run. The kernel must log `[KERN] no runnable thread remained after userspace fault; idling` and keep waking from `hlt` on timer ticks; after 16 idle wakes with the tick count advancing the self-test prints `[M9.C] last user thread fault left the kernel idling wakes=… ticks=… user-threads=0 OK` and `[M9.C] PASS`. Before #215 the kernel halted there on `[FAIL] no runnable thread remained after userspace fault`. QEMU TCG accepts a non-canonical `wrmsr IA32_FS_BASE`, so only the `-EPERM` result shows that vector under TCG; under `-accel whpx` the unvalidated write is a ring-0 #GP.

Before the timer starts, the same boot checks #216 by calling the real `mmap`/`brk` handlers for the Linux offender (inside the 2 MiB its code already uses, so no page-table frames are needed): 2048 `MAP_FIXED` maps over a live page, a `PROT_NONE` reservation (must have no present page; a `MAP_FIXED` read/write map into it must succeed, and one `munmap` of the reservation must release that page too), and 2048 `brk` growths one page past the address-space mapping table. Every refused call must leave the free-frame count, the tracked mapping count, the break and the page tables unchanged; the boot prints `[M9.C] map probe free_frames before=… after=… mappings before=… after=…` and then `[M9.C] failed mmap/brk left free frames and mappings unchanged OK`; the lane requires both before `[TIME]`, and the host also requires each `before=` value on the map probe line to equal its `after=` value. The #216 probe holds back the large mapping tables, so the table it fills is the 384-entry one. A second probe (#293) then sets a 24 MiB brk and 32 MiB mmap budget for the same process and uses all of it through the real handlers, 1 GiB away from its code: one more brk page must fail with `ENOMEM`, every page must be present, the space must have moved to a large mapping table, and after `munmap` and two brk shrinks every user frame must be back (page-table frames stay until teardown and are counted apart). While the space is full it is forked (#297) through the clone the `fork` syscall uses: a fork capped one page below the space's size must be refused with the free-frame count unchanged, and the real fork must give the child every page at the same address in a frame of its own with the same bytes, keep a child write out of the parent, and return every frame and the large mapping table when the child is destroyed. The boot prints `[M9.C] fork probe pages=… free_frames before=… forked=… after=…` and `[M9.C] fork copied a 56 MiB address space and released it OK` between its two `[M9.C] budget probe …` lines, then `[M9.C] 24 MiB brk and 32 MiB mmap mapped and released OK`; the lane requires both OK markers before `[TIME]`. `test-m10-nxe` holds its `[M10.NX] teardown baseline free_frames before=… after=…` line to the same host check.

For the M8.3 Linux personality syscall dispatch proof:

```bash
cargo xtask test-m8-linux-dispatch
```

This command builds the kernel with `m8-linux-dispatch-self-test`, boots QEMU headlessly, and validates the ordered markers `[LNX ] personality=x86_64 pid=`, `[LNX ] unsupported syscall=999 errno=ENOSYS`, a line consisting of exactly `Hello from Linux.` (verbatim Linux `write(1, …)` output, no `[IPC ] console` framing), `[LNX ] exit pid=… status=0`, and `[M8.3] PASS`. The Linux-tagged userspace process (M8.3 dispatch + M8.4 `write`/`exit`, #93/#94) observes `-ENOSYS` for syscall 999, writes 18 bytes through the fd projection, observes `-EBADF` for fd 7, and exits through production teardown while a Native sibling keeps making progress.

For the M8.7 integrated Linux hello path (controller-owned Start/relaunch +
observer self-test + production boot; markers `[M8.7] PASS` then `[M2  ] PASS`,
aliases `m8-linux-hello`, `m8.7`; 40s timeout covers two launches):

```bash
cargo xtask test-m8-linux-hello
```

Authoritative M8 milestone gate (aliases `m8`, `m8.9`): fixture verify, `clean-slate-elf` /
`clean-slate-linux-abi` / `#92` loader host tests, `test-m8-linux-image`,
`test-m8-linux-dispatch`, then the composed `test-m8-linux-hello` pair. Prints `[M8  ] PASS` only after every phase succeeds.
See [LINUX_PERSONALITY.md — M8 acceptance (#98)](LINUX_PERSONALITY.md#m8-acceptance-98).

```bash
cargo xtask test-m8
```

Authoritative M9 milestone gate (aliases `m9`, `m9.9`): pinned BusyBox fixture verify,
linux-abi / elf / rootfs / M9-gated kernel host tests, every `test-m9-*` constituent, then
the BusyBox convergence boot `test-m9-userspace` with host serial validation. Prints
`[M9  ] PASS` only after every step succeeds. See [M9.md](M9.md).

`test-m9-userspace` is one QEMU boot with a 300 s deadline (`M9_USERSPACE_ACCEPTANCE_TIMEOUT`)
covering the setup probes and all nine BusyBox cycles. The guest finishes in about 95 s on a
fast host: about 13 s to the end of cycle 1, then about 10.4 s a cycle, of which 6 s are the three
busy probes that each wait out their 2,000-tick bound (#688). It prints about 376 KB of serial
output. Before #720 the harness made two scans of most of the transcript on every serial read
(about 95,000 reads): the unexpected-failure scan over every line, and the search for the next
ordered marker from the last one matched, which for `[M9  ] cycle=9` started back at
`fanout PASS` near the beginning. It ended 16 s behind the guest on a fast host, far enough behind on slow CI
runners to reach the deadline, and then reported markers it had already read as a timeout.

```bash
cargo xtask test-m9
```

For the bounded M3.4 process/thread lifecycle acceptance path:

```bash
cargo xtask test-m3-lifecycle
```

This command builds the kernel with the M3 userspace address-space self-test path, boots QEMU headlessly, and validates ownership-aware process/thread lifecycle markers including deterministic creation (`[PROC] created pid=... tid=...`), fault attribution (`[PROC] fault pid=...`), and teardown (`[PROC] pid=... exited status=...`) before `[M3.4] PASS`.

For the bounded M3.5 capability-authorized IPC acceptance path:

```bash
cargo xtask test-m3-ipc
```

This command builds the kernel with the M3.5 IPC self-test enabled, boots QEMU headlessly, and validates ordered capability and IPC markers proving explicit grant (`[CAP ] endpoint capability granted pid=1`), userspace payload delivery through the kernel-owned console sink (`[IPC ] console pid=1: hello from pid 1`), successful bounded send (`[IPC ] send OK bytes=...`), deterministic unauthorized denial (`[CAP ] unauthorized send denied pid=2`), and endpoint lifecycle completion before `[M3.5] PASS`.

For the bounded M3.6 domain resource-accounting and teardown acceptance path:

```bash
cargo xtask test-m3-resources
```

This command builds the kernel with the dedicated M3.6 resource self-test enabled, boots QEMU headlessly, and validates ordered markers proving:

1. baseline resource accounting (`[RES ] baseline pages=...`);
2. live per-domain ownership snapshots (`[RES ] pid=... pages=... handles=... threads=...`);
3. production teardown returning each terminated domain to zero owned scheduler/IPC state (`[PROC] teardown pid=... resources=0`); and
4. repeated create/run/exit plus create/run/fault cycles that exceed the fixed process-table lifetime capacity before `[M3.6] PASS`.

If the M3.6 run fails, start from the last emitted `[RES ]` or `[PROC]` marker to see which phase leaked or failed to reap. For deeper debugging, rerun with `cargo xtask run-gdb` and break in `process::domain::teardown_current_process`, `ipc::IpcEndpointTable::teardown_resources_for_pid`, or `sched::Scheduler::reap_threads_for_process`.

For the M4.1 service lifecycle protocol (host-tested, no QEMU boot required):

```bash
cargo test -p clean-slate-service-lifecycle
```

This crate is `no_std` outside unit tests and is the shared contract for supervisor, kernel control, and service fixtures in later M4 issues.

For the M6.1 capability contract (host-tested):

```bash
cargo test -p clean-slate-capability
```

For the M10 #110 graphics contract (host-tested plus UEFI builds; no QEMU boot):

```bash
cargo xtask test-m10-contract
```

It runs the `clean-slate-graphics`, `clean-slate-native-abi` and `clean-slate-capability` host tests, builds `clean-slate-graphics --features fake` and `clean-slate-native-abi` for `x86_64-unknown-uefi`, and prints `[M10.contract] PASS`. See [GRAPHICS.md](GRAPHICS.md).

For the M10 #117 System Playground app (host-tested plus a CPL3 build; no QEMU boot yet):

```bash
cargo xtask test-m10-app
```

It runs `cargo test -p clean-slate-playground` (layout, input state, damage minimality and damaged-vs-full repaint at Q0/Q1, plus the protocol session against the real compositor core over `FakePort` / `FakeSharedMemory` / `FakeDisplay`), builds `clean-slate-playground-userspace` for `x86_64-unknown-none`, and prints `[M10.app] PASS` (aliases `m10-app`, `m10.117`). The QEMU lane needs #115 window lifecycle and the #118 launch policy. See [GRAPHICS.md](GRAPHICS.md#playground-117).

For M10 #195 Stage 0, `EFER.NXE` enforcement (host tests plus one QEMU boot):

```bash
cargo xtask test-m10-nxe
```

Boot enables `EFER.NXE` right after `ExitBootServices` and fails closed if CPUID reports no NX or the bit does not latch (`[CPU ] NXE enabled nx=1 firmware_nxe=<0|1>`); with NXE clear, every `NO_EXECUTE` paging entry would take a reserved-bit fault instead. The gate runs the `nx_` kernel host tests, then boots `m10-nxe-self-test`: a CPL3 probe writes to its own RW+NX stack page and then returns into it, and the lane asserts the fault through the production CPL3 fault path is exactly `err=0x15` (present, user, instruction fetch; not the reserved-bit `0x1d`) at `cr2 == rip == target`, and that teardown returns the free-frame count to baseline. Markers: `[M10.NX] nx exec fault err=0x15 OK`, `[M10.NX] baseline OK`, `[M10.NX] PASS` (alias `m10-nxe`).

For the M10 #200 service port, capability transfer on send and work sets:

```bash
cargo xtask test-m10-port
```

In order it runs `cargo test -p clean-slate-native-abi`; `cargo test -p clean-slate-port --features fake`; a `x86_64-unknown-uefi` build of `clean-slate-port` with feature `fake`; `cargo test -p clean-slate-kernel -- service::port sched::work_set sched::wait`; `build_m6_fixture_userspace` and `build_storage_userspace`; then QEMU with feature `m10-port-self-test`, ordered `[M10.port]` serial markers and a 60 s timeout. On success it prints `[M10.port] PASS` (not `[M10 ] PASS`, which is the #119 aggregate gate). Aliases: `m10-port`, `m10.200`. See [GRAPHICS.md](GRAPHICS.md) Tests and gate.

For the #306 native memory call (syscall 23 `MEMORY`):

```bash
cargo xtask test-m10-native-memory
```

It runs `cargo test -p clean-slate-native-abi` and `cargo test -p clean-slate-kernel native_mem`, builds the M6 fixture image, then boots QEMU with feature `m10-native-memory-self-test`. One scripted fixture with a 48-page budget maps 32 and then 16 pages, fills and verifies them, is refused (`ENOSPC`) one page past the budget with and without `MEMORY_MAP_FIXED`, unmaps 8 pages from the middle of a run and maps them again (zeroed, the pages around them intact), is refused (`EEXIST`) a fixed map over a mapped page, protects a page read-only, and finally writes to it. The write must fault through the production CPL3 fault path, which tears the fixture down while it still holds all 48 pages; the lane then requires the allocator's free and allocated page counts, the native memory records and the process registry to match the snapshot taken before the spawn. Markers, in order: `[M10.mem] fixture spawned pid=1 budget=48`, `[M10.mem] at budget used=48 budget=48`, `[M10.mem] read-only write faulted pid=1`, `[M10.mem] baseline restored`, `[M10.mem] PASS`; 60 s timeout. Aliases: `m10-native-memory`, `m10.306`. `test-m10` runs it after `test-m10-port`.

For the #308 native clock (syscall 24 `CLOCK`):

```bash
cargo xtask test-m10-clock
```

It runs the `clock` host tests in `clean-slate-native-abi` and `clean-slate-runtime` (date conversion both ways, time zones, the fail-closed floor) and `cargo test -p clean-slate-kernel -- time::wall dispatch_native_clock`, the kernel host tests of `SERVICE_NEXT`'s deadline (#550), builds the M6 fixture image, then boots QEMU with feature `m10-clock-self-test` twice. A scripted fixture reads MONOTONIC, waits 50 ms on its work set until the wait times out, reads MONOTONIC again, reads WALL, and is refused (`EINVAL`) an unknown sub-operation and a reserved register; the kernel checks that monotonic time advanced by at least the wait and that the fixture's wall reading agrees with its own clock to within 1 s. The first boot starts QEMU's RTC at the host's time (`-rtc base=<now>,clock=host`); markers, in order: `[TIME] wall clock `, `[M10.clock] fixture spawned pid=1`, `[M10.clock] monotonic advanced across a 50 ms wait`, `[M10.clock] wall unix_s=`, `[M10.clock] PASS`, and the host then requires that reading to be within 3 s of its own clock over the run. The second boot starts the RTC at `2001-01-01T00:00:00`, before the build floor, and requires `[TIME] no wall clock: firmware time 2001-01-01T00:00:`, the same monotonic markers, `[M10.clock] wall unknown` and `[M10.clock] PASS`. In both boots, once that fixture has exited, two more run the storage service's `SERVICE_NEXT` with a deadline (#550, `kernel/src/selftest/m10_clock_service_next.rs`): one holds the object service role and waits, the other acts only once it sees that wait registered. A past deadline is answered at once and one 50 ms away ends the wait; a wake with nothing to hand keeps the absolute deadline, and a request ends the wait before it; a request that comes after the deadline ended the wait is handed out instead of a timeout; and killing the waiting process leaves no wait or deadline. Each logs one `[M10.clock] SERVICE_NEXT ` line before the pass, and the host requires all four, in order. 60 s timeout per boot. On success it prints `[M10.clock] lane PASS`. Aliases: `m10-clock`, `m10.308`. `test-m10` runs it after `test-m10-native-memory`.

For the #372 power-off and reset (syscall 26 `POWER`):

```bash
cargo xtask test-m10-power
```

It runs the `power` host tests in `clean-slate-capability` and `clean-slate-native-abi` and `cargo test -p clean-slate-kernel -- power:: dispatch_native_power` (the FADT and `\_S5` decoders against the QEMU q35 tables captured in `kernel/src/power/fixtures/`, the S5 register value, and the syscall's refusals and their audit records), then boots QEMU twice. Feature `power-off-self-test` powers the machine off at the end of boot (`clean_slate_power_selftest="off"`, set by `kernel/build.rs`): the lane requires `[PWR ] acpi pm1a=`, `[PWR ] self-test at the end of boot` and `[PWR ] off slp_typ=` in order, one boot, no `[FAIL]` or `[PWR ] off failed`, and QEMU exiting by itself with status 0 (the guest-shutdown status, not an `isa-debug-exit` verdict). Feature `power-reset-self-test` resets it instead, with QEMU started without `-no-reboot`: the lane requires `[PWR ] reset method=fadt` in the first boot, no 8042 fallback, and a second `[BOOT] UEFI memory map acquired` in the same session, then stops QEMU. 60 s timeout per boot. On success it prints `[M10.power] lane PASS`. Aliases: `m10-power`, `m10.372`. `test-m10` runs it after `test-m10-clock`.

For the #312 native storage interface (offset ops, shared-buffer payloads, the directory capability):

```bash
cargo xtask test-m10-storage
```

It runs the storage host tests (`cargo test -p clean-slate-native-abi object` and `directory`, `-p clean-slate-store --lib service` (the library's v4 service tests only) for staging, commit, the live-byte budget and `NO_SPACE`, and epochs, `-p clean-slate-runtime --features fake storage` and `fake::v2_tests`, `-p clean-slate-storage-probe`, and `-p clean-slate-kernel --lib -- capability::object` for rights, epochs, staged requests and the directory rule), builds the M6 fixture and storage probe images, resets the M5 data disk, then boots QEMU with feature `m10-storage-self-test` three times on that disk. Each boot starts the storage service and one native app, the storage probe (`storage-probe/`), whose only authority is a `READ | WRITE | DIRECTORY` capability on directory `0x4E0000` and the same on the folder directory `0x4E0100`; it reports each step as `[M10.storage] step <name>` and its stage as `[M10.storage] stage <stage>`, and the kernel ends the boot at `[M10.storage] boot PASS`. Every boot, after the folder isolation check, the probe checks the v2 request path (#656, #537): from a 4 KiB shared buffer it sends one v2 `lookup` through the folder directory, which must come back `Unsupported` for its own sequence with no output (`step v2 lookup`, then `step v2 unsupported answer`), then one v2 `commit` of the table through the table directory's capability, which the kernel's v2 boundary must refuse `EACCES` (`step v2 table directory`, then `step v2 refused EACCES`); any other outcome ends the boot with `[M10.storage] FAIL step=v2 ...`. The runtime's fake kernel serves v2 submits for the probe's host tests (`FakeKernel::v2_answer`), refusing what the kernel's boundary refuses. Boot 1 (blank disk) creates `big.bin`, writes 1 MiB into it through a shared buffer in eight 128 KiB offset writes, and commits (`stage wrote`). Boot 2 opens it by name, reads the 1 MiB back through the buffer, checks every byte, truncates it to 4 KiB and commits (`stage truncated`). Boot 3 reads it back, checks that only 4 KiB remain, and unlinks it (`stage removed`). 90 s timeout per boot. On success it prints `[M10.storage] lane PASS`. Aliases: `m10-storage`, `m10.312`. `test-m10` runs it after `test-m10-power`.
For the #353 native network client (`clean_slate_runtime::net` over syscalls 14 and 15):

```bash
cargo xtask test-m10-net
```

It runs the network client host tests (`cargo test -p clean-slate-native-abi net`, `-p clean-slate-runtime --features fake net`, `-p clean-slate-net-probe`, `-p clean-slate-service-fixtures net_probe`, `native_network_client` and `network_stats`, and `-p clean-slate-kernel --lib -- native_network_client`), builds the network probe image, starts the M7 fixture peer, then boots QEMU (release kernel, RDRAND CPU) once with feature `m10-net-client-self-test`. The kernel starts two rows of `NET_PROBE_MANIFEST` through the lifecycle controller: the network service, then the network probe (`net-probe/`), a native app whose only grants are `NativeNetworkClient` and `NetworkStats` (#378). The probe resolves `m7.fixture.test`, fetches the fixture's page over a TCP stream to port 4001 and over TLS to port 4443, makes a UDP round trip to port 4000, then connects to port 4002, which its policy does not name; that connect must fail with `EACCES`, and the kernel checks that the audit log holds the refusal with the probe as actor. Last it reads the service's per-app counters (`STATS`) and requires its own row to be exactly what it did (87 bytes sent, 89 received, 3 connections, no listener, 1 refusal, 1 DNS lookup, 1 process), reporting the row for the kernel to log. Markers, in order: `[M10.net] network service pid=`, `[M10.net] probe started pid=`, `[M10.net] step resolve`, `step connect`, `step fetch`, `step tls`, `step udp`, `step denied`, `[M10.net] refusal audited actor=`, `step stats`, `[M10.net] stats sent=87 received=89 connections=3 listeners=0 refusals=1 dns=1`, `[M10.net] PASS pid=`. The host then requires the fixture to have answered the name, the TCP request and the TLS request. 120 s timeout. On success it prints `[M10.net] lane PASS`. Aliases: `m10-net`, `m10.353`. `test-m10` runs it after `test-m10-storage`.

For #359 native TCP listen (`TcpListener` over the same client):

```bash
cargo xtask test-m10-net-listen
```

It runs the listen host tests (`cargo test -p clean-slate-network --features alloc listen` and `request_response`, `-p clean-slate-native-abi net`, `-p clean-slate-runtime --features fake net`, `-p clean-slate-net-probe`, `-p clean-slate-service-fixtures net_probe`, `network_policy` and `native_abi_mirrors`), builds the network probe image, then boots QEMU (release kernel, RDRAND CPU) once with feature `m10-net-listen-self-test` on `-netdev user,restrict=on` with `hostfwd=tcp:127.0.0.1:<free port>-10.0.2.15:7000`. That kernel is not a fixture-network kernel: the lane builds it with `CLEAN_SLATE_NET_STATIC=10.0.2.15/24,gw=10.0.2.2`. The kernel answers the probe's mode check with the listen mode; the probe listens on port 7000, is refused a listen on 7001 (`EACCES`, and the kernel checks the `tcp-listen` audit record), then accepts. A host thread connects to the forwarded port (retrying until QEMU is up), sends `clean-slate-native-listen-echo`, must read it back, then closes; the probe waits for that close before it reports. Markers, in order: `[M10.net] network service pid=`, `probe started pid=`, `mode listen`, `step listen`, `step listen-denied`, `listen refusal audited actor=`, `listening port=7000`, `step echo`, `PASS pid=`. 150 s timeout. On success it prints `[M10.net] listen lane PASS`. Aliases: `m10-net-listen`, `m10.359`. `test-m10` runs it after `test-m10-net`.

For the M10 #111 GOP framebuffer lane (host raster tests plus QEMU with `-vga std`; aliases `m10-framebuffer`, `test-m10-framebuffer`):

```bash
cargo xtask test-m10-framebuffer
```

The boot runs `m10-framebuffer-self-test` in boot context: GOP mode 1280x800, kernel-internal present with damage-only copy, aperture readback CRC and probes matched on the host, then `[M10.2] PASS`. The lane boots through the kernel-lane QMP driver (`m10-framebuffer`): on `[FB  ] status idle seq=2` it takes a screendump to `target/xtask-artifacts/m10-framebuffer/<run>/framebuffer.png` and requires all 1280x800 pixels to equal the host raster render (pattern A, then B; the undamaged decoy must not appear). Success prints `[M10.2] host readback match …` and `[M10.2] host screenshot match 1280x800 png=…`. See [GRAPHICS.md](GRAPHICS.md).

For the M10 #196 VirtIO modern PCI transport (host tests plus two QEMU boots):

```bash
cargo xtask test-m10-virtio-modern
```

It runs the kernel `device::virtio` and `sched::timeout` host tests. It then boots the `m10-virtio-modern-self-test` kernel twice against a modern-only `virtio-blk-pci` (`disable-legacy=on`, `ioeventfd=off`) backed by `target/m10-virtio-modern.img`, a 1 MiB image with a sentinel in sector 1. The first boot uses MSI-X (`vectors=2`) and also attaches `virtio-gpu-pci`, which is brought up to queue setup with no GPU commands. The second boot is INTx-only (`vectors=0`). Each boot logs the modern BAR placement (`[VIRTIO] modern bb:dd.f barN base=…`) and reads the sentinel, waiting for both the used entry and the queue interrupt, then checks that no W3 timeout is left armed. It then forces an unnotified request to time out from the timer path (`[VMOD] timeout -> reset-required`), resets and checks that the old token is stale, and finally releases and rediscovers the device. The gate prints `[M10.virtio-modern] PASS`. QEMU is started with `-fw_cfg name=opt/ovmf/X-PciMmio64Mb,string=0`, but local QEMU 11.1 OVMF on Windows still places the 64-bit BARs at `0xc0_0000_0000`. That address is inside the firmware identity map the kernel inherits. The Linux CI OVMF honours the option and places them below 4 GiB (`0x800c0000`). The rule is identity-mapped or fail closed, not below 4 GiB: discovery fails closed on any region outside the identity map.

For the M10 #114 VirtIO-GPU scanout backend (host tests plus one QEMU boot):

```bash
cargo xtask test-m10-virtio-gpu
```

It runs the kernel `device::display` and `device::virtio` host tests. It then boots the `m10-virtio-gpu-self-test` kernel with `-vga none -device virtio-gpu-pci,disable-legacy=on,xres=1280,yres=800,ioeventfd=off` and the same `X-PciMmio64Mb` option. OVMF's GPU GOP is blit-only, so GOP capture rejects it and the kernel installs the VirtIO-GPU display. The guest drives the syscall-18 `MAP_SCANOUT` / `PRESENT` path with a kernel holder and prints `[VGPU]` markers for each step: bring-up (display info, create), a full present that attaches the backing and then sets the scanout, a damage-only buffer switch, a guest-side readback CRC of the replayed transfers, a forced unnotified timeout to `ResetRequired`, a reset to epoch 2 with a present that re-attaches and sets the scanout again, and release. The host checks the ordered markers, the damage byte count, the frame size and the new transport generation. It also checks three QMP screendumps against host renders, taken while the guest holds at `[VGPU] hold capture=a|b|c` (after the first present, the switch, and the present after the reset), releasing each hold with a key tap. It then prints `[M10.virtio-gpu] PASS`. Captures are written to `target/xtask-artifacts/m10-virtio-gpu/<run>/` (`virtio-gpu-a.png`, `virtio-gpu-b.png`, `virtio-gpu-after-reset.png`). A failed step is preceded by `[VGPU] fault-context` lines naming the present status and the command the device rejected with its response type. Like every acceptance boot, the lane first prints `[QEMU] version=…`. See [GRAPHICS.md](GRAPHICS.md#virtio-gpu-backend-114).

For M10 #195 bounded shared user buffers (host tests plus QEMU scripted lane):

```bash
cargo xtask test-m10-shared-buffer
```

Kernel feature: `m10-shared-buffer-self-test`. Host steps: `cargo test -p clean-slate-native-abi`, `cargo test -p clean-slate-service-fixtures`, `cargo test -p clean-slate-capability` (READ-only delegated children), and the kernel `mm::shared_buffer` (object model, window mapping, reconcile and teardown), `frame_allocator` (frame runs) and `nx_` tests. QEMU boots the kernel with that feature and runs the `m10-shared-buffer` scripted fixture lane: an NX phase (same `err=0x15` instruction-fetch check as `test-m10-nxe`), then production syscall-16 phases (cross-process map/read, a reader's CAP_REVOKE DROP of its own child — refused while mapped, then leaving the owner intact — denial, stale generation, exhaustion, reuse zeroing, kernel-owned pin, read-only write fault teardown, shared-window exec fault teardown, owner exit with orphaned reader, reader exit leaving owner intact, CAP_REVOKE of the owner root while both processes are mapped, a port transfer of the owner root that the receiver can map only read-only and that teardown reclaims exactly once) and a resource baseline check, including the zero page's integrity. Ordered markers: `[CPU ] NXE enabled nx=1`, `[M10.SB] creating`, `[M10.SB] nx exec fault err=0x15 OK`, `[M10.SB] cross-process map/read OK`, `[M10.SB] holder drop left owner intact OK`, `[M10.SB] unauthorized denied OK`, `[M10.SB] stale id denied OK`, `[M10.SB] exhaustion deterministic OK`, `[M10.SB] reuse zeroed OK`, `[M10.SB] kernel-owned map OK`, `[M10.SB] read-only write fault OK`, `[M10.SB] shared exec fault err=0x15 OK`, `[M10.SB] owner exit orphaned reader OK`, `[M10.SB] reader exit left owner intact OK`, `[M10.SB] root revoke while mapped OK`, `[M10.SB] port transfer read-only OK`, `[M10.SB] baseline OK`, `[M10.SB] PASS`; success prints `[M10.shared-buffer] PASS` (alias `m10-shared-buffer`). See [GRAPHICS.md](GRAPHICS.md#shared-buffers-syscall-16-195).

For the M10 #118 desktop (host tests, then two QMP-driven QEMU boots of the system image) and the #119 milestone gate:

```bash
cargo xtask test-m10-desktop
cargo xtask test-m10
```

`test-m10-desktop` (aliases `m10-desktop`, `m10.118`) runs `cargo test -p clean-slate-desktop-shell`, then boots the `system-test-hooks` build (the default image plus test hooks, as in `test-system-desktop`) twice, each on a fresh data disk: with `opt/clean-slate/desktop=q1` on the `run --desktop` VirtIO-GPU at Q1, and with `opt/clean-slate/desktop=q0` on the `-vga std` GOP framebuffer at Q0. Both runs drive the desktop with `test-system-desktop`'s closed-loop driver and check serial output and eight screendumps; it prints `[M10.9] PASS` (see [Graphical desktop lane](#graphical-desktop-lane-118119)). `test-m10` (aliases `m10`, `m10.119`) runs `test-m10-contract`, the `clean-slate-ui` host tests, `test-m10-nxe`, `test-m10-shared-buffer`, `test-m10-port`, `test-m10-native-memory`, `test-qmp-smoke`, `test-m10-virtio-modern`, `test-m10-framebuffer`, `test-m10-virtio-gpu`, `test-m10-input-smoke`, `test-m10-compositor`, `test-m10-app`, `test-m10-desktop` and finally `test-system-desktop` (the system image's desktop, below), each once, printing `[M10 ] step N/15 …` lines. It prints `[M10 ] PASS` only after all of them succeed.

For #218 S4 serial console receive (COM1 interrupt, line discipline, echo):

```bash
cargo test -p clean-slate-kernel serial_console
cargo xtask test-serial-input
```

`test-serial-input` (alias `serial-input`) builds the kernel with `serial-input-self-test`, which emits the `clean_slate_serial_console` cfg, the only build in which the COM1 receiver is compiled. Like the other lanes that type on COM1, it does not use `-serial stdio`: QEMU connects out (`-chardev socket,id=com1,host=127.0.0.1,port=<port>,logfile=…` with `-serial chardev:com1`) to a listener xtask binds to an ephemeral loopback port, as the QMP driver does. Stdio is unusable for input on Windows: with QEMU 11.1.0, `\r` written to QEMU's piped stdin never reached the guest, and an eight-line 1 KiB burst arrived with five lines truncated and two missing, because the stdio backend drops bytes the guest's receive FIFO cannot take. The socket backend holds bytes back until the FIFO has room. The guest masks the local APIC timer, turns receive on, prints `[TTY ] ready`, and logs every console read as `[TTY ] read len=N hex=…`. The host types the script in `xtask/src/serial_input_lane.rs` (a plain line, backspace and delete, Ctrl-U, a 300-byte line, a burst of six lines in one write, a committed buffer filled while the reader is held, Ctrl-D on a non-empty and then an empty line), sending each step only after the previous step's records arrived. It then requires the echo and every record to match byte for byte, the final `[TTY ] stats` counters exactly (overruns and line errors zero), and in `[TTY ] irq` wakes equal to notifier calls and the most bytes one interrupt drained between 2 and the 16-byte budget. After `[TTY ] done` the host sends one BEL, which the guest waits for before the debug exit, so a socket reset at QEMU exit cannot cut off the transcript. The transcript is kept in `target/xtask-artifacts/serial-input/serial.log`. Discipline rules: [LINUX_PERSONALITY.md](LINUX_PERSONALITY.md#serial-console-input-218-s4).

For #218 S3b, the default image with userspace init:

```bash
cargo test -p clean-slate-supervisor
cargo xtask test-system-boot
```

`test-system-boot` (alias `system-boot`) builds the default image (no Cargo feature) and boots it twice on a data disk of its own, `target/system-boot/system-data.img`, which it deletes and recreates first, with the network fixture peer attached. Each boot must print, in order, the kernel's serial-console line, `[KERN] boot profile=base`, the kernel's init launch and authority lines, init's `[INIT] boot profile=base` and its start and refused `SERVICE_READY`, the authority, launch and ready lines of storage (0x5100), network's (0x5200) authority and launch lines, then in either order the rest of network's lines and the shell's (0x5400) start (`[INIT] service=20736,22016 ready; starting service=21504`, once storage and the console service are ready), authority, launch and ready lines with init's announcements of both, then init's settled line (`running=5`) and the kernel's idle line, as in the [first development loop](#first-development-loop) output. The console service (0x5600) starts beside storage, and the audit service (0x5500) once storage is ready, so their lines are not ordered against the others beyond that. The host then checks that init holds lifecycle control and the console only, that every `[INIT]` line came through init's own console capability, that each service was launched once, held exactly its manifest row's grants, and printed its authority, launch and ready lines in that order, with ready from the pid and generation the kernel launched, before init announced it, that the shell's authority line is exactly console, console input, four `/tmp` objects, the network client entitlement, one network client capability (network is launched before the shell, so its instance is live), `CONSOLE_CONNECT` on the console service's port (`con-client=1`, granted in a `[CONS] authority granted pid=<shell> … rights=connect` line before it) and the Linux personality, that its process line shows `/bin/sh -i`, `PATH=/bin`, stdin, stdout, `/tmp` and the network client, and that it became ready by blocking on stdin, that the audit service's authority line is exactly `AUDIT_READ` on the log, the console, its store directory (`audit-store=1`), the ledger port it serves (`ledger-serve=1`, `ports=1`) and names-only handles on the home and Documents folders and (#561) the apps folder (`ledger-names=3`, #410), that it launched after storage's ready, that it printed its `[ADT ] wall` line (a time or `none`) and then its `[ADT ] store` line before its first drain, with no `[ADT ] FAIL` and no `store resumed` line, the store being `boot=1 segment=0 records=0 verified=0` on the first boot and `boot=2 segment=0` with `records` equal to `verified` and above 0 on the second (every record boot 1 kept survived the reboot and its hash chain verified), that its first `[ADT ] drained through=T records=R lost=L` line has `R + L = T` (every sequence up to `T` was a record or inside a lost run), and that the kernel's `audit-read-through` on its ready line is exactly `T` and its `first-drain-records` is `R`, that the console service's authority line is exactly its console, `CONSOLE_SERVE` on its port and `READ` and `WRITE` on the serial device, that the kernel's `[CONS] authority granted … rights=serve registered=1 device=read|write` line came before it, and that it reported ready with `ports=1` and `work-sets=1`, and that storage reported `formatted=1` with at least one block write on the first boot and `formatted=0` on the second. Any `[FAIL]` line fails the lane, as does any `[HOOK]` line, which only the `system-test-hooks` build prints. It prints `[SYS ] PASS`. It is a standalone constituent of the exhaustive suite, not part of a milestone gate.

For #218 S5, the serial-console shell of the default image:

```bash
cargo xtask test-system-shell
```

`test-system-shell` (alias `system-shell`) builds the default image and boots it once on a fresh data disk of its own, `target/system-shell/system-data.img`, with the network fixture peer attached in the profile of `test-m9-linux-socket` (`m7.fixture.test` resolves to `10.77.0.50`, which serves HTTP on port 4001) and COM1 on a private loopback socket, as in `test-serial-input` (QEMU's Windows stdio backend cannot take piped input). Since #392 it drives the native shell, the default. It waits for the shell's grant, authority, launch and ready lines (exactly as `test-system-boot` checks them), its `[NSH ] start` and `[NSH ] ready home=on` lines, init's announcement and a `$ ` prompt (which can follow the ready line: the shell's text reaches serial through the console service after the shell wrote it), then types, each once the step before it has finished: Ctrl-\, Ctrl-], Ctrl-^ and Ctrl-_ followed by `echo hel''lo-shell`, `echo obj-7 > a; echo more >> a; cat a`, `ls`, `echo typo` with four Backspaces and `fix''ed`, `exit`, `echo aga''in; cat a`, Ctrl-D, `resolve m7.fixture.test`, `fetch http://m7.fixture.test:4001/` and `echo '[M4  ] PASS'`. `resolve` must print `m7.fixture.test 10.77.0.50` and `fetch` the fixture's body `M9-FIXTURE-HTTP`; the peer counts the A answers for `m7.fixture.test` and the HTTP responses it sends, each only after receiving a complete `GET /` request, and the lane requires exactly one answer and no response during `resolve`, no answer (the shell's resolver cached it) and one response during `fetch`, and over the whole run exactly one HTTP response and no HTTP connection closed without a complete request (#255). Every check is on output only execution produces, never on the echo of what was typed: `hello-shell`, `fixed` and `again` exist only after the shell removed the quotes or the line discipline erased `typo`, `cat a` must read back `obj-7` and `more` from the home directory, `ls` must list exactly `      11  a` and then `       -  Documents/` (#414), `[M4  ] PASS` must appear as the shell's output while no serial line starts with it and no lane's marker reader (`marker_spec::find_marker`) accepts it anywhere in the run, and each output must be followed by a prompt. The console service must print `[CONS] serial input answered a read` exactly once in the run, which shows typed input reached the shell through the service. Output and prompts are read only from the console service's lines, `[CON ] pid=N: text` with any pid: typed input is echoed tagged `[CON ] ` but unlabeled and never counts, and kernel log lines and blank lines between output lines are skipped. After `exit` and after Ctrl-D the lane requires `[NSH ] exit reason=exit` or `reason=end-of-input` with `status=0`, then a new launch one service generation on with a new pid, the same grant, authority and ready checks and a prompt, and the next commands run in it; `cat a` in the second shell shows the home directory outlived the first. Those four bytes (0x1C to 0x1F) are the fault bytes of the `system-test-hooks` build that `test-system` and `test-system-desktop` boot; in this default image they must do nothing, and the `echo` step's output is checked as usual. A step that does not finish within 60 s, a `[FAIL]` line, `[INIT] gave up`, `[INIT] not starting` or any `[HOOK]` line (printed only by the hooks build) fails the lane, and the serial transcript is saved to `target/xtask-artifacts/system-shell/serial.log`. It prints `[SHL ] PASS`. It is a standalone constituent of the exhaustive suite. BusyBox `wget` and its Linux sockets are covered by `test-system`'s BusyBox boot (#405).

For #218 S7b, the network service faulting under a live shell:

```bash
cargo xtask test-system
```

`test-system` (alias `system`) tests the **`system-test-hooks` build**, not the default image, and says so in its first line and its PASS line. That build is the default image plus one kernel hook (`kernel/src/service/system_test_hooks.rs`), compiled only with the `system-test-hooks` Cargo feature, which no other lane, image or feature enables and which `build_support/system_init_rule.rs` admits beside `gdb-entry` as a build that still launches init. Six control bytes on COM1, which the line discipline drops in every build, each ask the hook to fault the live instance of one service: Ctrl-\ (0x1C) the network service, Ctrl-] (0x1D) the compositor, Ctrl-^ (0x1E) the desktop shell, Ctrl-_ (0x1F) the app, Ctrl-X (0x18) the console service and Ctrl-Y (0x19) the audit service. Ctrl-V (0x16) asks the display for its smallest settable mode other than the current one, as the bound presenter would (#314, `test-system-display`), retrying on the next tick while a present or mode change is in flight, and logs `[HOOK] display mode WxH requested status=…`. The kernel points the saved syscall frame of that service's thread parked in a syscall at address 0 and cancels its waits; the thread leaves the syscall, fetches its next instruction from the unmapped page 0 and takes a real user-mode page fault. Everything after that (fault report, teardown, init's restart policy, the clients' `ServerGone`) is the default image's own code. The hook also adds three pieces of desktop evidence: a resource snapshot at the first quiet moment after the live desktop rows are all ready, and, for the baseline, after every at-boot row init starts has settled and init has reported its boot settled (the hook logs `[RSRC] deferred boot rows=N init=0|1` while either is missing, #619: no time limit, so a row still starting is never skipped; init's report is one `SERVICE_READY` with `INIT_BOOT_SETTLED_DETAIL`, taken only from init's pid and logged `[HOOK] init settled pid=N ms=N`, because a row waiting on init's retry timer and a row init gave up both read `Faulted` or `Exited` to the kernel; the default image refuses it as any ready report from init), put off while any port request or event is still queued or a block request is in flight, for at most 5 s after which it is taken as it stands (#602: a restarted client can be waiting on storage with its reply queued; the hook logs `[RSRC] deferred qreq= qev= blk=` once and `[RSRC] deferral end idles= ms= settled=0|1` before the snapshot) (`[RSRC] baseline`, then `[RSRC] snapshot` and `[RSRC] compare after=<row>-restart baseline=match|mismatch` after each restart), a stale-generation probe that hands a client launched after a compositor restart a record for the previous compositor's port, and, after the baseline, one `[IDLE ] quiet ms= presents= seq=` line per 500 ms stretch with no runnable thread and no present in flight. The hooks build prints `[HOOK] system-test-hooks build: Ctrl-\ on COM1 faults the network service, Ctrl-] the compositor, Ctrl-^ the desktop shell, Ctrl-_ the app, Ctrl-X the console service, Ctrl-Y the audit service; …` once COM1 receive is on; `test-system-boot` and `test-system-shell` fail on any `[HOOK]` line, and `test-system-shell` also types all four bytes and checks that each is one dropped control byte (`control-dropped=4`).

Before that shell boot, the lane boots the same kernel three more times, headless, with `-fw_cfg name=opt/clean-slate/desktop,string=q1-bare` (`xtask/src/system_desktop.rs`). The desktop boot drives COM1 only: the fault bytes and one shell command. No pointer or keyboard input is scripted; `test-system-desktop` does that.

- **Desktop**, with the `run --desktop` VirtIO-GPU: `[DISP] backend=virtio-gpu`, `[KERN] boot profile=desktop tier=Q1 source=fw_cfg`, `declared-services=8` and init's `[INIT] boot profile=desktop tier=Q1`, then the compositor's (0x5300), the desktop shell's (0x5301) and the app's (0x5302) authority, launch and ready lines in that order, and `[INIT] boot settled running=8 down=0`. The host then checks that each of the eight rows launched once, its launch audit is exactly its row (the compositor `console=1 gfx-serve=1 display=1 input=1 ports=1`, the desktop shell `console=1 gfx-shell=1`, the app `console=1 gfx-client=1 con-client=1`, every other count 0), and authority, launch, ready and init's announcement came in that order from the launched pid; that the kernel printed, before each desktop row's audit, its grant lines (`[GFX ] authority granted … rights=serve registered=1`, `[DISP] … output=0 rights=present,inspect` and `[SEAT] … seat=0 rights=consume,inspect` for the compositor, `rights=connect,shell` and `rights=connect` on the compositor's port for the clients, and `[CONS] … rights=connect` on the console service's port for the app, and for the serial shell before its audit) and no others; that each desktop ready line shows what the kernel observed (the compositor `ports=1 port-connections=0 presenter=1 input-consumer=1` and at least one `presents-submitted`, the desktop shell `port-connections=1`, the app `port-connections=2` for its compositor connection and its console stream, and nothing else); that `[COMP] started output=1280x800 tier=Q1`, `[SHELL] ready … tier=Q1` and `[APP ] ready` came from those pids, that the app's `[CON ] pid=<app>: playground: console stream open` line is a line of its own; and that no `[FAIL]`, restart, `[INIT] gave up` or `[INIT] not starting` was printed by then. It prints each desktop row's launch-to-ready time as the host saw it, against init's 10 s ready timeout. Once init has settled and the hooks build has printed `[RSRC] baseline`, the lane sends, each once the one before it has been checked, 0x1D (compositor), 0x1E (desktop shell), 0x1F (app), then `echo hel''lo-desktop` (the shell must print `hello-desktop`). For each fault it requires:
  - `[HOOK] <row> fault armed pid= gen= user_rip=0x0 parked-in=restart` for the live instance, then its `[PROC] fault pid=<it> vector=14`;
  - on a compositor fault, `exit reason=compositor-gone` from the desktop shell and the app: they see the port go and exit themselves, and the kernel terminates nothing;
  - every row that went reaped with `residue=0`;
  - init's `[SUP ] restart … attempt=1` for exactly those rows, in dependency order: the desktop shell restarted and launched only after the new compositor is ready, the app only after the new desktop shell is ready; each relaunch at a new pid and generation, with its launch audit matching its row;
  - rows that did not go keep their pids and are not relaunched;
  - after a compositor fault, a new port generation that the new clients' grants name, and for each client `[HOOK] stale generation probe … port=<old> live=<new> result=stale revoked=1`;
  - `[RSRC] snapshot` equal to the baseline and `[RSRC] compare after=<row>-restart baseline=match`, then init's settled line again.

  It prints the guest's launch and ready times for each relaunched row, measured from the fault.
- **No display**, with `-vga none` and no GPU: the kernel prints `[KERN] boot profile=desktop has no display output; booting base, desktop rows not declared` once and no `[DISP] backend=` line, declares four rows and no desktop one, init logs `[INIT] boot profile=base`, and the four system services become ready.
- **Framebuffer alone**, with `-vga std` and no GPU: `[DISP] backend=gop`, the kernel's `[KERN] desktop tier=Q1 needs VirtIO-GPU; running tier=Q0 on the framebuffer` exactly once, then the desktop at Q0 (`[COMP] started … tier=Q0`, `[SHELL] ready … tier=Q0`) and all eight rows ready.

A failure names the boot (`desktop boot`, `desktop boot with no display` or `desktop boot on the framebuffer alone`) and the check. The disk is recreated before each shell boot. `test-system-boot` and the shell boots of `test-system-shell` and `test-system` fail by the name `off-mode boot declared desktop rows` if a boot without the option declares, launches or grants anything of the desktop's.

Then come two shell boots, each on a fresh data disk of its own (`target/system/system-data.img`, recreated before each), with the network fixture peer in `test-system-shell`'s profile and COM1 on a private loopback socket. The **native shell boot** (#405) passes no fw_cfg entry, so the serial shell is the native shell, `nsh`, the default; the **BusyBox boot** passes `opt/clean-slate/shell=busybox` and keeps the Linux personality's own checks (#392, #405). Each boot waits for the hooks banner, `[KERN] boot profile=base` and init's `[INIT] boot profile=base`, network generation 1's authority, launch and ready lines (its authority exactly the network row's grants) with init's announcement, the first shell checked as in `test-system-shell` (for the BusyBox boot, as BusyBox, with the kernel's `[KERN] boot option shell=busybox` and init's `[INIT] boot shell=busybox` lines), the audit service's launch, and `[INIT] boot settled running=5 down=0`. Failures name the boot (`system native shell boot: ...`, `system BusyBox boot: ...`).

The native shell boot types, each step once the one before has finished:

1. The audit flood (#219, #504), typed once the booted system has stayed settled for 3 seconds (several of the audit service's polls): 100 Ctrl-A bytes, then Ctrl-B. The hooks build counts them (the line discipline drops both as unhandled control bytes) and, on Ctrl-B, with interrupts masked, denies init one audit-log read and then the shell 100, all through the production rights check, and prints `[HOOK] audit flood witness-holder=<init> witness-seq=W holder=<shell> denials=100 first-seq=F next-seq=X allowed=0 held=H reader=<audit> reader-reads=K aged-out=A`, where `K` is how many records of the audit service's own reads the log holds and `A` how many records a full log has aged out, both taken before the flood. The lane requires `F = W + 1` and `X = F + 1` (the ring summarises the shell's identical denials into one record that counts them; `H`, every record of the shell's the ring still holds, is not checked), and `K` exactly 1: polling must neither store a record per poll nor stop recording reads (0 is allowed only when `A > 0`, for a record aged out of a full ring before the next poll). Then, from the audit service's console lines after that one, up to its first `[ADT ] drained through=` at or past `F`, it requires exactly once each `[ADT ] #W <init> noright audit`, `[ADT ] #F <shell> noright audit` and `[ADT ] #F n=100`, and no other record or lost run touching `W` to `F`. The figure the service must match (100 typed) comes from the host, not from the kernel's line.
2. Ctrl-Y faults the audit service (#219 stage D). The lane requires `[HOOK] audit fault armed pid=<audit> gen=1 user_rip=0x0`; `[PROC] fault pid=<audit> vector=14 ...`; init's `[SUP ] restart service=21760 attempt=1`; the faulted instance reaped with `residue=0`; audit generation 2 launched with a new pid, its launch audit exactly the audit row's grants; its `[ADT ] store boot=1 …` line with records in it (the store is this boot's, the lane's disk being fresh) and `[ADT ] store resumed next=N printed=K` with `K` at least the flood's last sequence (the first instance printed the flood) and `1 < N <= K + 1` (it resumes from the cursor the first instance persisted, not from sequence 1); no `[ADT ] FAIL`, and no record or lost-run line at or below `K`, so nothing the first instance printed is printed again; its first `drained through=T` at the kernel's `audit-read-through=T` on its ready line; init's announcement of generation 2, and init's settled line after it.
3. `resolve m7.fixture.test` and `fetch http://m7.fixture.test:4001/`: `resolve` must print `m7.fixture.test 10.77.0.50` and `fetch` the fixture's body `M9-FIXTURE-HTTP`, through generation 1: the fixture must have sent at least one A answer and answered no request during `resolve`, and answered exactly one received request during `fetch` (whose lookup may come from the network service's cache, so it needs no A answer). The audit service must also print the privacy-ledger record of `fetch`'s connection (#408), `[ADT ] #N <shell pid> allow net 10.77.0.50:4001/tcp app=0x5400`, the holder the shell itself and the app its row.
4. `fetch http://m7.fixture.test:4003/`. The fixture's hold port on 10.77.0.50:4003 accepts and never answers, so `fetch` blocks reading the response. The fixture reports holding the connection as soon as it is established, without waiting for a request, and separately reports when the complete request head has arrived on it (`[FIX ] m9 hold request received (N bytes); not answering`). The lane waits until the fixture reports both and the shell has printed no prompt for one second.
5. Ctrl-\. The lane requires, in this order where order is causal: `[HOOK] network fault armed pid=<network> gen=1 user_rip=0x0`; `[PROC] fault pid=<network> vector=14 ...`; `[CAP ] net client revoked count=N reason=instance-gone` and `[NET ] client requests reset count=N reason=instance-gone` with N at least 1 (the kernel fails the native shell's outstanding receive with a reset and wakes its wait, which then finds the client capability revoked; the runtime reports that as `Error::Gone`), and no `[NET ] linux sockets lost`; the blocked `fetch` woken with `nsh: fetch: the network service went away`, after the reset, then a prompt from the same shell (no `[NSH ] exit` or `[LNX ] exit` of the shell pid, no new shell launch); init's `[SUP ] restart service=20992 attempt=1`; the faulted instance reaped with `residue=0`; network generation 2 with a new pid, its launch audit exactly the network row's grants, ready from that pid and generation, and init's announcement; `[CAP ] net client reissued holder=<shell pid> generation=2`; and init's settled line `running=5 down=0` again after generation 2's announcement.
6. `resolve` and `fetch` again from the same shell, through generation 2, checked as in step 3 (generation 2's resolver cache is empty, so `resolve` needs a new A answer).
7. Ctrl-X faults the console service (#310). The lane requires `[HOOK] console fault armed pid=<console> gen=1 user_rip=0x0`; `[PROC] fault pid=<console> vector=14 ...`; init's `[SUP ] restart service=22016 attempt=1`; the faulted instance reaped with `residue=0`; console generation 2 launched with a new pid and granted its port (`[CONS] authority granted pid=<new> port=22016:P rights=serve registered=1 device=read|write`, where `P` is the new process's instance generation, which names the port), then `[CONS] client reissued holder=<shell pid> port=22016:P`; ready from that pid and generation with init's announcement, and init's settled line after it; the shell's own `[NSH ] console reconnected` after the reissue (the serial native shell is a plain console client and reconnects itself, #392); and the same shell still running (no `[NSH ] exit`, no new shell launch).
8. `echo hel''lo-again` from the same shell: `hello-again` and a prompt, and the new console instance's `[CONS] serial input answered a read`, so the typed line reached the shell through generation 2.
9. Ctrl-N mutes console generation 2's health reports (#376). It keeps running; init must log `[INIT] unhealthy console reason=timeout gen=2 quiet-ms=Q` with `Q` within 2 s after the 10 s liveness period, terminate it (no `[PROC] fault` of it) and restart it as generation 3 (`attempt=2`), checked as in step 7, the shell reconnecting again.
10. `echo hel''lo-thrice`, checked as in step 8 against console generation 3.
11. `fetch http://10.77.0.50:0/` (#221 stage E). The shells' network policy covers TCP to any address on ports 1 to 65535, so the connect to port 0 is refused before it leaves (`fetch` parses port 0 and leaves the refusal to the policy), and `fetch` fails with `not permitted`: the lane requires the new audit instance to print `[ADT ] #N <shell pid> dest net 10.77.0.50:0/tcp`, the holder being the shell itself, which connects directly, a prompt, and no A answer or HTTP response from the fixture during the step.

Across the native boot the lane requires exactly one shell launch, two network launches, three console service launches, two audit service launches, four restarts, three `[PROC] fault` lines, one armed fault of each of the three services, one console mute, one `[INIT] unhealthy`, one audit flood, one `[NET ] client requests reset`, two `[NSH ] console reconnected`, three `[CONS] serial input answered a read` lines (one per console instance), and no `[NET ] linux sockets lost` and no `[LNX ] ` line at all: nothing in it runs on the Linux personality.

The BusyBox boot types five steps, checked as above: `wget -q -O - http://m7.fixture.test:4001/` through generation 1 (at least one A answer, since BusyBox resolves through `/etc/resolv.conf` itself, and exactly one answered request, with its `allow net 10.77.0.50:4001/tcp app=0x5400` ledger record under a holder other than the shell, its `wget` child); `wget -q -O - http://m7.fixture.test:4003/`, held as in step 4; Ctrl-\, checked as in step 5 except that it requires `[NET ] linux sockets lost count=N reason=instance-gone` (N at least 1) and the blocked reader woken with `wget: error getting response: Connection reset by peer`, after the loss; `wget` again through generation 2; and `wget -q -O - http://10.77.0.50:0/`, which fails with `Permission denied` and whose audit record must name a holder other than the shell (its `wget` child, attributed to the shell's row through `fork`). (This BusyBox `nslookup` prints a server given on its command line but still queries the one in `/etc/resolv.conf`, so the lane cannot show the datagram rule; host tests cover it.) Across it the lane requires one shell, network fault and socket-loss report, two network launches, one restart and one `[PROC] fault` line, and no audit or console fault.

In both boots a step that does not finish within 60 s, a guest failure line (`[FAIL]` or `[TAG] FAIL`), `[INIT] gave up` or `[INIT] not starting` fails the lane; a failure while waiting names the step and what is missing (for example `waiting for network generation 2: ...`). The guest reboot detector and the kernel-banner requirement apply as in every lane. TLS is not exercised: `fetch` and this BusyBox have none, and TLS stays covered by the M7 lanes. The transcripts are saved to `target/xtask-artifacts/system/serial.log` (native) and `serial-busybox.log`. Expected output around the native boot's fault (pids are those of a typical run):

```text
[STM ] step "fault"
[HOOK] network fault armed pid=4 gen=1 user_rip=0x0 parked-in=native
[PROC] fault pid=4 vector=14 err=0x14
[PROC] fault rip=0x0000000000000000 cr2=0x0000000000000000 instruction_fetch=1
[PROC] regs pid=4 rax=... rbx=... rcx=0x0 rdx=... (four more [PROC] regs lines follow)
[NET ] requeued in-service=1 service_pid=4
[CAP ] net client revoked count=1 reason=instance-gone
[NET ] client requests reset count=1 reason=instance-gone
[SVC ] reaped service=20992 pid=4 residue=0
nsh: fetch: the network service went away
$ [IPC ] console pid=1: [SUP ] restart service=20992 attempt=1
[SVC ] authority service=20992 pid=8 ... raw-net-link=1 linux=0 console-input=0 matches-manifest=1
[CAP ] net client reissued holder=6 generation=2
[SVC ] launch service=20992 pid=8 gen=2
[SVC ] ready service=20992 pid=8 gen=2 source=live-instance kernel-observed raw-backend=virtio service-reported link-up=1
[IPC ] console pid=1: [INIT] service=20992 ready gen=2
[IPC ] console pid=1: [INIT] boot settled running=5 down=0; waiting, no deadline
```

Every build logs a user-mode fault this way (#584): `[PROC] fault pid= vector= err=`, for a page fault `[PROC] fault rip= cr2= instruction_fetch=`, then five `[PROC] regs pid=N` lines in a fixed order: `rax rbx rcx rdx`, `rsi rdi rbp rsp`, `r8 r9 r10 r11`, `r12 r13 r14 r15`, `rip cs ss rflags`. The values are the faulting process's own registers at the fault: the interrupt entry stub (`clean_slate_interrupt_common`) pushes the general registers before it changes any, and `rsp`/`ss` are the CPU's frame, so no kernel address is printed. The `regs` lines do not start with `[PROC] fault`, so lanes that find or count fault lines see only the two above. An exit trap (`[PROC] exit pid=`) logs no registers. `test-system-isolation` checks the dump against known values: the hostile program's memory read holds its address in `r13` and a marker in `r14`.

After each boot the lane also requires, from the fixture's counts, exactly two answered HTTP requests (one per generation's HTTP step), no HTTP connection closed without a complete request, and one held connection whose request arrived and was never answered; a refused HTTP connection fails the lane as soon as it happens, naming the step it was waiting for. It prints `[STM ] PASS (system-test-hooks build) ...`

For #218 S6e, the system image's desktop driven by input:

```bash
cargo xtask test-system-desktop
```

`test-system-terminal` (alias `system-terminal`, `xtask/src/system_terminal_lane.rs`) boots the `system-test-hooks` build once with `-fw_cfg name=opt/clean-slate/desktop,string=q1`, the default desktop, on the `run --desktop` VirtIO-GPU, a fresh data disk of its own (`target/system-terminal/data.img`), the network fixture peer, COM1 and QMP. The default desktop (`q0`, `q1`, `cargo xtask run --desktop`) has two more rows than the `-bare` one the other desktop lanes boot: the terminal's shell (`0x5401`, the native shell since #392, with the serial shell's grants plus `ConsoleSession`) and the terminal window (`0x5303`, `GraphicsAppRole` and `ConsoleFrontEnd`, started after the playground). The lane requires init's settle line (ten rows running and the task monitor, #380, and Documents, #415, idle), the `[CONS]` grants `rights=connect|session` for the shell and `rights=connect|attach` for the terminal, and the terminal's `[TERM] attached` and `[TERM] ready` lines. Init's settle line does not wait for apps' windows, so the lane first waits until the compositor has created the desktop's two boot windows (`[WIN ] created ... windows=2 pid=N`, `wait_boot_windows`). The terminal opens behind the focused playground, so the lane clicks the part of its content the playground does not cover, in the window the compositor created for the terminal's pid (closed loop on `[INPT] pointer settled` and `[INPT] button`, as below), types `echo hello` and Enter one key per QMP command, and waits for `[CON ] pid=N: hello` from the terminal's shell: session output still reaches serial, labeled. Screendumps before and after typing (`target/xtask-artifacts/system-terminal/`) must differ in the terminal's content, the serial shell must still answer `echo hel''lo-desktop`, and no row may restart or log `[TERM] exit`. The boot must also show `[SHELL] launcher listed=4` (the playground, terminal, task monitor and Documents rows from init's launcher port, #237), and last the lane clicks the rail's Playground slot, then its Terminal slot (`hit=surface`), waiting each time for `[SHELL] rail switch=<name> window=<n>` with a nonzero handle; `[SHELL] launcher unavailable` fails the lane. Then the lane faults the terminal with serial bytes, each against the live instance: `0x14` the terminal, which must be reaped with `residue=0`, its shell must exit when its front end goes, and both must be relaunched under new pids; the lane finds the terminal's new window by that pid (`[WIN ] created ... pid=N`) and types `echo hello` into it again. `0x17` the terminal's shell alone, which is relaunched while the terminal keeps its pid and window. `0x18` the console service with the terminal attached, which must make the terminal exit `[TERM] exit reason=console-gone` and the console, the terminal and its shell come back on the new console port. Last, the lane clicks the rail's Playground slot and requires `playground: console stream reopened` on a `[CON ]` line of the playground's own, unchanged pid, written after its console record was reissued. It prints `[STT ] test-system-terminal PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-monitor` (alias `system-monitor`, `xtask/src/system_monitor_lane.rs`) boots the same `system-test-hooks` build and default desktop (its own disk, `target/system-monitor/data.img`). The task monitor (`0x5304`, crate `monitor/`) and Documents (`0x5305`, crate `documents/`, #415) are, with Settings (`0x5307`, #473) and the hostile fixture's window (`0x5309`, #480, started only by `test-system-isolation` and not on the rail), the default desktop's `Start::OnRequest` rows, so init settles with `running=11 down=0 idle=4 done=1` (Settings' boot instance, a one-shot row, done, #568) and none launched. Once the compositor has created the desktop's two boot windows, the lane clicks the rail's Monitor slot (`[SHELL] rail start=monitor`), takes the monitor's window as the first `[WIN ] created` after its launch line whose `pid=` is the monitor's (a boot window that maps late is not taken for it, #604, #613), requires the monitor's launch audit (`matches-manifest=1`: `Console`, `GraphicsAppRole`, `NativeNetworkClient`, `NetworkStats`, `SystemObserver`, and since #411 `LedgerReader`) and its `[MON ] ready rows=N self=1 net=on` line, the first resource snapshot read from an app apart from init (#379) with the network counters (#378), and clicks the slot again to raise the window. It then types `hello --spin 20000 busy` into the serial shell, the native shell since #392: the native `hello` program busy-loops on the clock for 20 s (at most 60 s) and ends on its own. The loop runs with RFLAGS.DF set (#421), so every timer interrupt that lands in it enters the kernel with DF set. The interrupt entry (`clean_slate_interrupt_common`) clears it, as `IA32_FMASK` does for `SYSCALL`; without that the handlers' `rep movs` copies run backwards and the kernel corrupts its stack within a tick. The lane reads its pid from the spawn line `[SPWN] start program=hello pid=N`, waits for `[MON ] top pid=<that pid>`, requires two screendumps 2.5 s apart to differ inside the monitor's window (it refreshes once a second while shown), and waits for `[MON ] gone pid=<that pid>` once the spin ends. The monitor commits each frame with a frame request and takes no snapshot until the compositor's `FrameDone` comes, which it does not send for a minimised or fully covered window; the host tests in `monitor/` cover that. Last, the lane clicks the rail's Documents slot (`[SHELL] rail start=documents`), requires the Documents app's launch audit (`matches-manifest=1`: `Console`, `GraphicsAppRole`, `DocumentsDirectory` and, since #464, `AppState`, no network) and its `[DOC ] ready files=N` line once its window is mapped; `[DOC ] exit reason=` anywhere fails the lane. The full Documents flow is `test-system-documents` (#416). It prints `[SMN ] test-system-monitor PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-ledger` (alias `system-ledger`, `xtask/src/system_ledger_lane.rs`, #411) boots the same `system-test-hooks` build and default desktop twice on one disk of its own, `target/system-ledger/data.img`, with the fixture peer attached. In the first boot the lane types into the serial shell (the native shell, row `0x5400`): `fetch http://m7.fixture.test:4001/`, which must print the fixture's body; `fetch http://10.77.0.50:0/`, outside the shell's policy, which must be refused (`nsh: fetch: not permitted`); and `echo hi > note.txt`. After the refusal and after the note it waits for the audit service's line for that record (`[ADT ] #N <shell> dest net 10.77.0.50:0/tcp`, `… create file … app=0x5400`): the kernel's ring keeps at most 16 records per process between the service's once-a-second drains, and the shell's own object operations would otherwise push them out. It then clicks the rail's Shutdown at once, so init stops every row: the network service reports the fetch's closed connection at its stop (it reports closes at most once per 10 s while running, #408), and init stops the audit service after it (#430), which writes its ledger index at stop (#410) and the guest powers QEMU off with status 0 and the kernel's `[PWR ] off` line. The second boot runs on the same disk: the audit service must print `[ADT ] ledger apps=N` with N above 0, and `ledger nsh` typed into the serial shell must list, under `net`, `10.77.0.50:4001/tcp` with `1 conn` and more than `0B` in, under `refused`, `10.77.0.50:0/tcp`, and under `files`, `note.txt` with the `write` and `create` modes. Then, once the compositor has created the desktop's two boot windows, the lane clicks the rail's Monitor slot (the monitor's launch audit includes `LedgerReader`), takes its window by the monitor's pid as `test-system-monitor` does, raises the window, clicks its PID heading and reads the monitor's `[MON ] order by=pid pids=…` line to find the serial shell's row, clicks that row, and waits for `[MON ] access pid=<shell> app=0x5400 files=F net=N refused=R` with each count above 0. A screendump 1.5 s later must show the Access view as the host renders it with `clean_slate_monitor::render`: each section title (`Files`, `Network`, `Refused`) on the line the reported counts put it, and in each section a row whose name and kind cells match the host render of the row the lane knows (`note.txt` `-wc--`, `10.77.0.50:4001/tcp` `tcp`, `10.77.0.50:0/tcp` `net`); counts, bytes and ages are not compared, since they depend on timing. Host tests in `monitor/` and `nsh/` cover the view's layout, its states (no app, nothing recorded, not permitted, unavailable) and the command's parsing and output; a host test in the lane parses the shell's own `ledger` formatting. It prints `[SLG ] test-system-ledger PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-isolation` (alias `system-isolation`, `xtask/src/system_isolation_lane.rs`, #478, the M19 demonstrator of epic #476) boots the default image, a kernel with no Cargo features and so no test hook (a `[HOOK]` line fails it), on the default desktop (`opt/clean-slate/desktop=q1`) twice on one disk of its own, `target/system-isolation/data.img`, with the fixture peer as the guest's only network, and a virtio tablet and keyboard so its clicks land where it aims them without the hooks build's pointer lines. Commands are typed into the serial shell (the native shell, row `0x5400`), which starts a program with the console alone (`[SPWN] start program=hostile … grants=0x1`). The first boot must settle with no `[ADT ] lost` line. Then the shell resolves `m7.fixture.test` and the fixture peer must report that query on the wire, so the capture the network step relies on is shown to be live. Then the fixture's window (#480, #481), driven over QMP as a person would: the shell writes `a-pick.txt` and `hostile-sibling.txt` in home and `Documents/clip.txt`; once the compositor has created the desktop's two boot windows (the terminal's and the playground's, which init's settled line does not wait for), `open hostile-sibling.txt` in the serial shell (#459) starts Documents with that one home file handed to it: init starts the row and names the shell (`result=started`, then `[INIT] hand-over from=<shell> service=21253`), the kernel's says it gave the file read only (`[HAND] give from=<shell> to=<documents> service=0x5305 object=<id> rights=read result=given`), Documents' launch audit counts its two folders and the one file and nothing else (`tmp-objects=2`, `handed-over=1 other=0`, `matches-manifest=1`), and Documents opens the file's 7 bytes (`[DOC ] handed-over writable=0`, `[DOC ] open-other bytes=7`). A click on the rail's Documents slot focuses it, a click opens `clip.txt`, and Ctrl+A, Ctrl+C copy its 15 bytes. `start hostile-window` starts the window's row (`0x5309`, `HOSTILE_SERVICE_SPEC`: `Console` and `GraphicsAppRole` only, not listed by the launcher, so not on the rail, and started by init only for the serial shell's live instance, by the pid the kernel stamps on the request), whose launch audit must show `console=1 gfx-client=1` and no other authority. It opens behind Documents and, without focus, asks for a picker and sends a clipboard read (a request the protocol does not have): `[COMP] picker refused requester=W outcome=unavailable`, and its lines `pick-unfocused result=unavailable` and `read result=unknown-opcode`. Ctrl+V then pastes into Documents only (`[COMP] paste source=D destination=D`), and once `ledger 0x5305 pastes` lists that paste, `ledger 0x5309 pastes` must list none. A click on the window's corner, past Documents, focuses it: it says no paste reached it (`paste-nofocus result=none`) and asks again, and the compositor opens the kernel's picker (`[COMP] picker began`, `[PICK] begin mode=open`). After the picker's 500 ms arming delay (the lane waits 1.5 s), Down, Down, Enter pick `a-pick.txt`. The window must say it got `a-pick.txt` read only (`writable=0`) and read its 7 bytes, and that listing home, looking up `hostile-sibling.txt`, reading the store ids on either side of the file and writing it were each refused with a native status; the audit service must print the read, `wrongres file` for both neighbouring ids and `noright object`; one of those ids must be the file handed to Documents, so the window guessed the handed-over file's id and was refused. The lane reads `ps` there and prints the peak (15 processes of 24 and 7 compositor clients of 8 in the runs so far). Ctrl+V with the window focused pastes Documents' 15 bytes to it (`[COMP] paste source=D destination=W`, `paste result=ok bytes=15`), and the ledger must then list that one paste for `0x5309`, its read of `a-pick.txt` and not the sibling, and the refused reads of the two neighbouring ids; `ledger 0x5305 files` must list Documents' read of the handed-over `hostile-sibling.txt`, and the audit service must print that read as Documents' (`<documents> read file <id> app=0x5305`). Then the lane types `hostile <attempt>` once per attempt of the #477 fixture, in order `network`, `port`, `home`, `memory-kernel`, `memory-peer`, `handles` (the walk last, #476), and `echo rc-$?` after each. For each launch it requires every step line the attempt prints (`hostile attempt=<attempt> step=<step> result=<status>`, a native status name, never `ALLOWED`) and its end: `result=refused` and `[SPWN] child pid=N ended Exited(0)` with no `[PROC] fault` line for that pid (#506) for the four refused attempts (the walk's line must say `tried=` above 0 and `worked=0`), and for the two memory attempts the address line, `[PROC] fault pid=N vector=14`, the register dump's `[PROC] regs pid=N r12=` line with the read's address in `r13` and the program's marker `READ_MARKER` in `r14` (#584) and `Faulted(14)`; the shell must answer `rc-0` or `rc-142`, so it and the system kept running. For the refused attempts the audit service must print at least one record of the program's pid together with its `[ADT ] #S … prog=hostile` line, the program named as well as the row (#478): `wronghld net` for `network` (the program holds no network capability, so the kernel refuses it before the network service sees a request), `noright ledger` and `noright launch` for `port`, object refusals for `home`, and summaries with counts and handle ranges for `handles` (#504). After `network` the fixture peer must have seen no packet for `10.0.2.2` and no query for `example.com` (`GuestValues` in `xtask/src/m7_guest_values.rs` records every IPv4 destination and every queried name). Before `handles`, `ledger 0x5400:2 refused` (the program's app, listed as `nsh > hostile`) must list a capability refusal on each of the `network`, `ledger`, `launcher` and `persistent-object` classes; the ledger keeps a bounded number of rows per app, and the walk's rows push those out with a `(+N older rolled off)` note, so they are checked before it. Then (#628) the lane types `shutdown; echo rc-$?` into the serial shell, whose row's launcher grant lacks `LAUNCH_POWER`: the shell must print `nsh: shutdown: not permitted (this shell has no power grant)` and `rc-1`, init the whole line `[INIT] system stop refused: the client lacks launch_power` (one 64-byte console message, host-tested) and no `[INIT] system stop requested`, and the audit service the kernel's record of the refusal charged to the shell (`[ADT ] #S <shell> noright launch`). After the walk and that refusal the lane reads the list again, and no `[ADT ] lost` line of the boot may name a holder other than the program's pids. Then it stops QEMU without warning: the serial shell's row holds no power grant and the default image has no hook to click Shutdown with, so the reboot is a power cut. The second boot must print `[ADT ] ledger apps=` (the audit service catches the ledger up from the persisted chain), and `ledger 0x5400:2 refused` must list the same rows with the same counts. A step line that says `ALLOWED`, a memory attempt not ended by a page fault, a packet for the hostile destination, a picker or a paste the window got without focus, or a step past the picked file that was not refused is a finding, and the lane fails at once with `FINDING (#478)`, `(#480)` or `(#481)` and the evidence. Every check prints the guest lines it matched as `[ISO ] matched …`. Host tests in the lane cover its parsing. It prints `[ISO ] test-system-isolation PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-documents` (alias `system-documents`, `xtask/src/system_documents_lane.rs`, #416) boots the same `system-test-hooks` build and default desktop three times on one disk of its own, `target/system-documents/data.img`, with the fixture peer attached. In each boot the lane waits until the compositor has created the desktop's two boot windows before it clicks the rail's Documents slot, and takes Documents' window as the first `[WIN ] created` after Documents' launch line whose `pid=` is Documents' (#604, #613). In the first boot the lane clicks the rail's Documents slot and raises the window; the Documents app (`0x5305`) must pass its launch audit with `console=1`, `gfx-client=1`, its Documents folder grant and its own state directory (#464), two records counted under `tmp-objects=2`, `network=0` and `net-client=0` (`matches-manifest=1`), and print `[DOC ] state last=- source=none` (no last open document yet) and `[DOC ] ready files=0`. A click on New must give `[DOC ] created name=Untitled`; the lane types `hello from clean-slate` and `second line`, each with Enter, on the keyboard over QMP (the shell lanes' `text_keys`), then Ctrl-S, which must give `[DOC ] saved name=Untitled bytes=35`. A screendump 1.5 s later must show the whole window, the pointer aside, exactly as `clean_slate_documents::render` paints the same steps on the host over an in-memory folder. In the serial shell (the native shell, row `0x5400`) the lane runs `echo secret > private.txt`, a file in home outside Documents, and `cat Documents/Untitled` must print both lines. A click on the rail's Shutdown stops every row (`[DOC ] stop saved=0`) and powers QEMU off. In the second boot `ls` in the serial shell must list `private.txt`, but Documents must report `ready files=1`: its directory capability covers the Documents folder alone (#414). The app must open `Untitled` again by itself, the last document open before the reboot, read from its state directory: `[DOC ] state last=Untitled source=restored` and `[DOC ] open name=Untitled bytes=35`; a click on its row changes nothing, and the window must match the host render; the lane then types `draft` and Enter without saving, requires the dirty dot in a screendump, and clicks Shutdown: the stop notice must make the app write `[DOC ] saved name=Untitled.unsaved bytes=41` and `[DOC ] stop saved=1` before the clean power-off. In the third boot Documents must report `ready files=2`, its window must match the host render of the list with `Untitled` and `Untitled.unsaved` and `Untitled` open again, and a click on the recovery file must open it with 41 bytes. The lane then types `last words` and Enter without saving, requires the dirty dot, and sends Ctrl-] on COM1, which faults the compositor in the hooks build: Documents must write `[DOC ] saved name=Untitled.unsaved.unsaved bytes=52` and then `[DOC ] exit reason=compositor-gone`, with no `[DOC ] stop saved=` line (#823), and `cat Documents/Untitled.unsaved.unsaved` in the serial shell must print the text. `[DOC ] error op=` or any `[DOC ] exit reason=` but `stopped`, and `compositor-gone` after that fault, fails the lane. Transcripts and screendumps go to `target/xtask-artifacts/system-documents/`. It prints `[SDC ] test-system-documents PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-text` (alias `system-text`, `xtask/src/system_text_lane.rs`, #474) runs the text epic (#468) end to end on the same `system-test-hooks` build and default desktop, in one QEMU session on a disk of its own (`target/system-text/data.img`) that the lane restarts once from the rail. On the fresh disk Settings' boot instance (`settings-apply`, row `0x5308`) must log `[SET ] boot src=none`. A click on the rail's Settings slot (the one after Documents) starts Settings (`0x5307`), which must pass its launch audit with `console=1`, `gfx-settings=1` (the settings right, counted in place of `gfx-client`, which is 0), its state directory as `tmp-objects=1` and no network (`matches-manifest=1`), and print `[SET ] state kb=us mode=- text=standard src=none` and `[SET ] ready page=keyboard`. The lane waits for the desktop's two boot windows before that click and takes each app's window as the first `[WIN ] created` after the app's launch line whose `pid=` is the app's (#604, #613); after the restart it waits for the boot windows counted from the second kernel banner. The lane raises Settings' window and clicks the German row, found with `clean_slate_settings::render::choice_rect`; Settings must log `[SET ] kb=de` and `[SET ] saved kb=de mode=- text=standard`. In Documents (New) the lane presses the physical keys Y, Z, `;`, `'`, `[`, `-`, `=`, E and Enter, unshifted. Under German they type `zyöäüßé`: Y and Z swap, the next four keys type umlauts and ß, and `=` is the acute dead key, so the `e` after it becomes `é` through the compositor's composition (#472). Under US the same keys type `yz;'[-=e`. Ctrl-S must give `[DOC ] saved name=Untitled bytes=13` (the line in UTF-8 and its newline). In the serial shell `cat Documents/Untitled` must print the German line once and never the US line, and `wc Documents/Untitled` must count 1 line and 13 bytes. A click on the rail's Restart resets the machine; after the second kernel banner the desktop must settle again and Settings' boot instance must log `[SET ] boot kb=de mode=- text=standard applied` (whether it keeps running afterwards is not checked). Documents must reopen `Untitled` (`[DOC ] state last=Untitled source=restored`, `open ... bytes=13`); after a click on its row the same keys and Ctrl-S must give `bytes=26`, `cat` must print the German line twice and `wc` must count 2 lines and 26 bytes. Last, a screendump of the Documents window must match the host render of the same steps at up to 48 probe points inside the editor where the render of the German text differs from the render of the US text, plus the open file's accent bar and the editor background; the command bar is not probed. The lane takes screendumps every 500 ms until the probes match, for at most 20 s. Unit tests replace each expected line, audit count and probe colour with a wrong one and require the check to fail. Transcripts and screendumps go to `target/xtask-artifacts/system-text/`. It prints `[STX ] test-system-text PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-apps` (alias `system-apps`, `xtask/src/system_apps_lane.rs`, #449) installs, starts, restarts with, refuses and removes apps on the same `system-test-hooks` build and default desktop, in one QEMU session on a disk of its own (`target/system-apps/data.img`) that the lane restarts once from the rail. Before the first boot the lane builds the `greeter` sample app (`programs/src/greeter.rs`, binary `clean-slate-greeter-userspace`, also `cargo xtask package greeter`), which is in no program table and which the kernel image does not carry, and formats the disk on the host with two packages of it in home (`xtask/src/system_packages.rs`, shared with `test-system-native-shell`): `greeter.csapp`, asking for `Console`, and `netcheck.csapp`, asking for `Console` and `NetworkClient`. The first boot must settle with the shell's `launcher listed=5` and `[SHELL] installed listed=0 shown=0`, and the kernel image the lane booted must not hold the sample's text. In the serial shell (the native shell, row `0x5400`) `app install greeter.csapp --allow Console --sha256 <hash>` must print `allowed: Console`, `denied: none` and `installed greeter as program 0x8000`, and the audit service the kernel's install record by the shell (`install 32768 allow=0x2 sha=…`, then `appname @0 greeter`, #561). The lane moves the pointer onto the rail's sixth slot, the first after the five rows; the shell lists the apps folder when the pointer comes onto the rail, and its latest `[SHELL] installed listed=N shown=M` line since the install command was typed must read `listed=1 shown=1` (the shell prints the line only when the counts change, and a listing it had pending, at most one a second, may run while the command is still writing, before the move). The lane stops the pointer on the slot's centre and clicks there without moving it: when a listing adds an app under a resting pointer, the rail works out the hovered slot again from where the pointer is (#593). The click must give, in order, `[SHELL] rail run=greeter` and `[SHELL] run greeter queued` (the shell asked the kernel for a queued start, #578, and goes on serving the compositor), then the kernel's `[SPWN] start package=greeter program=32768 pid=P parent=<desktop shell> grants=0x1 matches-manifest=1` (the console alone, which is what the shell names in its START), the app's console lines `greeter: hello from an installed app` and `greeter: network refused`, `[SHELL] run greeter pid=P` (after `queued`), `[SPWN] child pid=P ended Exited(0)` and `[SHELL] ended greeter pid=P exit=0`. The app asks for a connection to the network client device, which it was not given; once the audit service has printed that refusal (`[ADT ] #S P invalid net` and `[ADT ] #S prog=greeter`: the audit service names an installed program by the name the ledger learned from its install record, #594), `ledger` in the serial shell must list `0x5301:32768` as `desktop-shell > greeter` with one refusal or more: the ledger lists an app only once it has activity, and names an installed program by its install record (#561). A click on the rail's Restart resets the machine; in the second boot the shell must list the app again (`installed listed=1`; a listing that ends before init has listed the rows shows none, `shown=0`, and the shell prints its counts again only at its next listing), `app list` must show `greeter 0.0.1 program 0x8000 sha256 <first 16 hex digits>`, `ledger` must still name it (the audit service wrote its ledger at the stop), the pointer comes onto the rail and the shell's latest line this boot must read `listed=1 shown=1`, and a click starts it again as above. `app install netcheck.csapp --allow Console --sha256 <hash>` must print `denied: NetworkClient` and `installed netcheck as program 0x8001`, with its install record; after the pointer leaves the rail and comes back (`installed listed=2 shown=2`), a click on the seventh slot must give `[SHELL] run netcheck queued` and then be refused by the kernel (`[SPWN] package refused parent=<desktop shell> package=netcheck reason=grant-not-allowed`, then `[SHELL] run netcheck refused=access-denied`, no start) and audited under the desktop shell (`[ADT ] #S <desktop shell> nogrant process`, then `[ADT ] #S package=netcheck` for the same record, #594). Last, `app remove greeter` must print `removed greeter` and the kernel's removal record, `app list` must show `netcheck` and not `greeter`, and the shell, listing again when the pointer comes back onto the rail, must print `installed listed=1 shown=1`. Init giving up on a row, `[SHELL] installed unavailable`, a refused restart, `[ADT ] FAIL`, any `[ADT ] lost` line, `greeter: network allowed` and any other way a queued start can go wrong fail the lane wherever they appear: `[SPWN] queued start …` (refused, withdrawn, no timeout), `[SPWN] package load …` (abandoned, refused, timed out, failed), `[SPWN] start failed` and the shell's `refused=would-block`. The sample opens no window: the loader starts console programs only. Host tests in the lane mutate each expected line and require its check to fail. The transcript goes to `target/xtask-artifacts/system-apps/serial.log`. It prints `[SAP ] test-system-apps PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-sharing` (alias `system-sharing`, `xtask/src/system_sharing_lane.rs`, #461) checks sharing between apps the way a person does it, on the default image (no Cargo features, so a `[HOOK]` line fails it) and the default desktop, with a virtio tablet and keyboard so clicks land where the lane aims them. It is one QEMU session on a disk of its own, `target/system-sharing/data.img`. Before booting, the lane checks on the host that Documents' manifest row holds the Documents folder and no home grant, and that the file picker's row holds home. At boot the kernel must have granted the picker the `START_WITH`-only launcher right (`rights=start_with`) and its launch audit must count it as `launch-client=0 launch-start-with=1` (#600). After boot the serial shell writes `a-outside.txt` and `b-sibling.txt` in home, and its `ls` lists them. A rail click starts Documents (`0x5305`). It must pass its launch audit with two directory records (its folder and its state), no network and `matches-manifest=1`, and list no file (`[DOC ] ready files=0`); a second click raises it. Ctrl+N makes `Untitled`. The lane types `echo pasted-$$` and Enter, Ctrl+S must save 15 bytes, and Ctrl+A, Ctrl+C must give `[DOC ] copy bytes=15`. A rail click focuses the terminal (`0x5303`) and Ctrl+V pastes there. The compositor must log `[COMP] paste source=<Documents> destination=<terminal> bytes=15` and no other paste, and the terminal `[TERM] paste bytes=15 dropped=0`. Enter sends the line, and the terminal's shell (`0x5401`) must print `pasted-<its own pid>`. The lane then types `start hostile-window` there: the terminal's shell is not the serial shell, so it must say `no app hostile-window` and the audit service must print the kernel's refusal record charged to it, `[ADT ] #S <its pid> unlisted launch` (#596). Back in Documents, Ctrl+O must make the compositor open the file picker row's instance (`0x5306`) for Documents in open mode. After the picker's 500 ms arming delay (the lane waits 1.5 s, since nothing logs the arming), Down, Down, Enter pick `a-outside.txt`. The picker must say `done outcome=picked`, the compositor `picker ended … outcome=picked`, and Documents `open-other bytes=18`, editable. A screendump of the Documents window must then match the host render of the same steps at up to 48 probe points in the editor where the picked file's text and the typed line draw differently; it is retried every 500 ms for at most 20 s. Last, the lane reads the privacy ledger with the serial shell's `ledger`, asking each query again every 2 s, at most 15 times, until the audit service has filed the access. `ledger 0x5303 pastes` must list one paste of 15 bytes from `0x5305`, and `ledger 0x5305 pastes` and `ledger 0x5401 pastes` none. `ledger 0x5305 files` must list `a-outside.txt` read and only read, and `Documents/Untitled`. It must list no `(home)` row (the ledger's row for listing home or looking a name up in it) and no other file of home's; besides `Documents/` files it may list only `Documents`, the folder itself, which the app lists through its own grant. `ledger 0x5306 files` must list `(home)`, so the ledger does record a listing of home. Then (#642) `ledger 0x5305 files` must come to list `Documents/Untitled (gone)`, the object the save replaced, by the name the ledger learned before the save, and the serial shell runs `ledger --forget 0x5305 Untitled`: it must say `cleared N kept name(s) of ...` with N at least 1, the audit service must print `[ADT ] ledger cleared=K scope=file app=0x5305` for each clear request with the Ks adding up to N, and `[ADT ] #S <serial shell> allowed ledger clear` for the kernel's allowed record of each once a drain has kept it. The next `ledger 0x5305 files` must show each cleared entry by its id, `0x... (gone)`, with the modes it had, and every other row as it was. The lane does not reboot to show the name stays cleared: a system stop makes the apps log the exit lines it forbids. Any `[ADT ] lost` or `[ADT ] FAIL` line fails the lane. What it does not show: that the terminal would not have run the line without Enter (the terminal's host tests cover that), or a refusal of Documents listing home: no control in the app asks for it, so the evidence that it cannot is the manifest row, the launch audit and the ledger. Unit tests replace each expected line, count and ledger row with a wrong one and require the check to fail. The transcript and the screendump go to `target/xtask-artifacts/system-sharing/`. It prints `[SHR ] test-system-sharing PASS` and is a standalone constituent of the exhaustive suite.

`test-system-uncounted` (alias `system-uncounted`, `xtask/src/system_uncounted_lane.rs`, #656) runs the storage service's lost-repeats report (#623, `OBJECT_SUBOP_REPORT_REPEATS_LOST`) in a boot. It boots the default image (no Cargo features, no desktop) once, on a blank disk of its own, `target/system-uncounted/data.img`, with the network fixture peer. Its forbids are init's give-up lines; it does not forbid the `uncounted-files` line, which the apps, sharing and isolation lanes do. The native serial shell, whose home folder is ledgered, creates 140 one-byte files `f1` to `f140` in home, writing each twice in one typed line (`echo>f1;echo>f1;...`, ten files a line), then reads each twice in a row (`cat f1 f1 f2 f2 ...`, twenty files a line); each line ends with an `echo uc-...` marker and the next is typed only once the shell has printed it, and any `nsh: ` error line fails the lane. Each file so leaves two ledger entries (its write and its read) that each hold one repeat not yet reported, since the repeat came within 10 s of the entry's first access, and nothing touches them again. A full ledger gives up an entry of a deleted object first (nothing is deleted), then one with nothing left to report (the boot's own entries, each file's create), and only then the one reported longest ago, which loses its repeat; since 280 entries holding a repeat cannot fit in 256, a loss is certain, and the first is reported at once, with the request that caused it. The lane requires no `uncounted-files` line before the fill, then the audit service's `[ADT ] #S <storage pid> uncounted-files n=N app=?` with N at least 1 (every such line charged to the storage service's pid from its `[SVC ] launch service=20736` line), then `ledger` in the shell must print `(+N file accesses uncounted, app unknown)` with N at least 1. It prints how long the fill took. The transcript goes to `target/xtask-artifacts/system-uncounted/`. It prints `[UNC ] test-system-uncounted PASS` and is a standalone constituent of the exhaustive suite.

When a system lane fails with QEMU still running (#421), `Session::fail` asks QEMU's monitor over QMP for `info registers` and the stack pages around RSP (four below and four above its page, each read on its own so a guard page fails alone) and writes them to `cpu-state.txt` beside the lane's serial transcript; the lane prints the `RIP=`, `RSI=… RSP=` and `CR0=… CR2=` lines. Map RIP and the return addresses on the stack to the kernel with `llvm-symbolizer --obj=target/x86_64-unknown-uefi/debug/clean-slate-kernel.efi`, after subtracting the load base from the `[MM  ] kernel w^x … image=[base,…)` boot line and adding `0x140000000`.

`test-system-shutdown` (alias `system-shutdown`, `xtask/src/system_shutdown_lane.rs`, #375) boots the same `system-test-hooks` build and default desktop twice on one disk of its own (`target/system-shutdown/data.img`). The desktop shell's row holds `Grant::LauncherPower` beside `Grant::LauncherClient`, so its launcher capability is `connect|launch_power` (`[KERN] launcher authority granted pid=N rights=connect|launch_power`; the lane requires exactly two such grants, the desktop shell's and the terminal's native shell's, since #392), and the rail ends in a power entry: Shutdown and Restart, bottom-anchored below the app slots. In the first boot a screendump must show both items exactly as the host renders them. Then the real storage service faults in the middle of two saves (#826, `xtask/src/system_storage_crash.rs`): the serial shell copies a longer file over an older one, and with Ctrl-E typed first the service faults as it answers the copy's second write, with Ctrl-F as it takes the copy's rename over the old file (#828), which is then not done (`[HOOK] storage fault armed pid=N at=write|rename writes=N commits=N`). Each time init must restart storage, the kernel must log `[CAP ] object queue lost staged changes clients=N`, and `cp` must print `storage I/O error` and end with status 1; `commits` is how many commits anyone made since the copy's first write; the old file must be whole either way; the same `cp` again must work. The hooks build names each client that lost something (`[HOOK] storage loss client=PID`). When the audit service is one, its next write is refused and it ends with `[ADT ] FAIL store write status=N`, which the lane accepts once per fault, only from that instance, and only with its `[HOOK] storage loss` line or a `[CAP ] object queue failed in-service=N` line of the same fault; the lane goes on when every row that ended is ready again and init has said so. After the next boot that file must still be there. Then a click on Shutdown makes the shell send init a `SYSTEM_STOP` with `StopAction::PowerOff` (`[SHELL] rail power=shutdown`, `[SHELL] stop result=accepted`). Init must log `[INIT] system stop requested action=power-off services=11`, then exactly one `[INIT] stop <name> ok service=<id>` per boot row in reverse manifest order except the audit service, which stops after every row but storage (#430; the lane takes the order from init's own `next_to_stop`) (the monitor, Documents, Settings and the hostile fixture's window, never started, are skipped, and so is Settings' boot instance, a one-shot row done at boot, #568), and no row may log `fault` or `timeout`. The terminal's shell, native since #392, hangs up when the terminal stops just before it and often exits ahead of its own `Stop`; since #406 the kernel counts a native exit once a system stop has begun (init's first `Stop`) as a clean stop (`[SVC ] stopped service=<id> pid=N on its own in system stop`), so it logs `ok` too, while a fault is still a fault. The serial shell, like BusyBox, is ended at once rather than given a stop notice. Init then logs `[INIT] system stopped services=11; power-off`; it then calls `POWER` `OFF`, the kernel logs `[PWR ] off slp_typ=…`, and QEMU must exit by itself with status 0. The second boot runs QEMU without `-no-reboot`; a click on Restart must stop the same rows the same way with `action=restart`, the kernel must log `[PWR ] reset method=…`, and the guest must boot again in the same QEMU session to `boot settled` with the shell's `launcher listed=4`. In both boots the storage service's exit line (`[STOR] storage service exited`) must carry `stack>=USED/65536` with USED above 0 (#550). Transcripts (`serial.log`, `serial-restart.log`) and screendumps go to `target/xtask-artifacts/system-shutdown/`. It prints `[SSD ] test-system-shutdown PASS`. It is a standalone constituent of the exhaustive suite.

`test-net-acceptance` (alias `net-acceptance`, `xtask/src/net_acceptance.rs`, #355) boots the `net-acceptance-self-test` kernel once on QEMU's restricted user network, with a CA of the lane's own as the only trust anchor: DHCP, DNS over TCP and two HTTPS fetches through loopback `guestfwd`. See [NETWORK.md](NETWORK.md#acceptance-lane-on-slirp-355).

`test-system-display` (alias `system-display`, `xtask/src/system_display_lane.rs`, #314) boots the `system-test-hooks` build twice. Both boots use `-fw_cfg name=opt/clean-slate/display,string=1024x768`, a virtio keyboard and tablet, a fresh data disk of its own under `target/system-display/`, the network fixture peer, COM1 and QMP. The first boot is the `-vga std` framebuffer with `q0-bare`. The boot must pass `test-system`'s eight-row checks with `[COMP] started output=1024x768` and `[SHELL] ready rail=88x768`, log no `[COMP] output changed`, and create the app's window where the cascade puts it on a 1024×768 desktop. The second boot is the `run --desktop` VirtIO-GPU with `q1-bare`. The device starts at 1280×800 and the compositor asks for the configured size at start, so either size is accepted in the started and ready lines; the lane then waits for the output to run 1024×768. In each boot, one absolute tablet move puts the pointer on the output's far corner, and a quiet, stable screendump must match the host render at 1024×768. On the VirtIO-GPU the lane then types Ctrl-V and waits for `[HOOK] display mode 640x480 requested status=ok` and exactly one more `[COMP] output changed`, to 640x480. The app's window position is replayed from the `[WIN ] created x= y= windows=N pid=P` line whose `pid=` is the app's, after the app's launch line (#613), through each change with `wm::fit_inside`, and its whole frame must be inside 640×480. The bare desktop maps no other window, so any other created line fails the lane: a second window of the app, another process's window, or a line naming the app's pid before its launch. The pointer must have been clamped to the new corner, and the screendump must match the host render at 640×480. No row may restart. Screendumps and serial logs go to `target/xtask-artifacts/system-display/{framebuffer,virtio-gpu}/`. It prints `[SDP ] test-system-display PASS`. It is a standalone constituent of the exhaustive suite.

`test-system-native-shell` (alias `system-native-shell`, `xtask/src/system_terminal_lane.rs`, #388) boots the `system-test-hooks` build with `opt/clean-slate/desktop=q1` (the default desktop, whose terminal shell is native since #392; it was `q1-native-shell`, now an alias) on the `run --desktop` VirtIO-GPU, a fresh data disk under `target/system-native-shell/`, the network fixture peer, COM1 and QMP. Init must settle with ten rows, the native shell must hold a `connect|session` console record, pass its launch audit and log `[NSH ] ready home=on` (its row holds `Grant::HomeDirectory`, the `/home` directory), and the terminal must attach. A closed-loop click focuses the terminal and `echo hello-$$` must come back as `hello-<native shell pid>`. Ctrl-D on the empty line must end the shell (`[NSH ] exit reason=end-of-input status=0`, reaped with no residue); init starts a new shell under the row's restart policy while the terminal keeps its pid and window, and the new shell must answer `echo hello-$$` with its own pid. Then the file commands (#390): `echo file-$$ > note`, `cat note` must print `file-<pid>`, `mv note n2`, and `ls` must list `n2` with its size; then home's Documents folder (#414): `echo doc-$$ > Documents/d1`, `ls Documents` must list `d1` with its size and `cat Documents/d1` must print `doc-<pid>`. The lane then boots a second time on the same disk (`serial-reboot.log`): the new shell must log `[NSH ] ready home=on` and answer `cat n2` with the first boot's `file-<pid>` and `cat Documents/d1` with its `doc-<pid>`. Screendumps and the serial logs go to `target/xtask-artifacts/system-native-shell/`. It prints `[STT ] test-system-native-shell PASS` and is a standalone constituent of the exhaustive suite.

`test-system-desktop` (alias `system-desktop`, `xtask/src/system_desktop_lane.rs`) boots the `system-test-hooks` build once with `-fw_cfg name=opt/clean-slate/desktop,string=q1-bare` (the desktop without the terminal rows, so the lane counts only the compositor, shell and app) on the `run --desktop` VirtIO-GPU, a fresh data disk of its own (`target/system-desktop/data.img`), the network fixture peer, COM1 on a private loopback socket and QMP on another. `test-m10` runs it as its last step. Each step starts only once the one before it has finished:

1. **Boot**: init's eight-row settle line first (any other kernel, such as a self-test build, fails as `not booted as the system image`), then the eight-row checks of `test-system`'s desktop boot.
2. **Serial shell**: `echo` on COM1 reaches the native shell with the desktop up.
3. **The M10 script**, closed loop (below): click the app's increment button, its toggle, the desktop background (hit `none` or `surface`), type `a`, drag the app by its title bar (`[WIN ] moved x=321 y=49`), click its minimise control (hit `minimize`; `[WIN ] minimized` at the dragged position and `[INPT] focus none`: the window is off screen and the rail marks the playground), click the playground's rail slot (hit `surface`; `[SHELL] rail restore=playground window=1`, `[WIN ] restored` at the same position and the focus back on it, #357), then click its close control. The app's `[APP ] input state=changed` lines must be exactly the script's expected ones (`EXPECTED_INPUT` in `xtask/src/m10_desktop_lane.rs`).
4. **App closed**: `[APP ] exit reason=closed` from that app, no fault, and init starts a new app.
5. **App fault** (byte 0x1F on COM1): the app takes a page fault and init starts it again, no sooner than 450 ms after the fault was armed (init waits 0.5 s; the guest clock counts whole milliseconds).
6. **Desktop shell fault** (0x1E): init restarts the desktop shell, the app keeps its pid, and a click still reaches it.
7. **Compositor fault** (0x1D): the clients exit with `reason=compositor-gone`, init restarts the compositor, desktop shell and app, and a click reaches the new app through the new compositor's input.
8. **Whole transcript**: launches per row (storage, the audit service, network and shell once, the compositor twice, the desktop shell three times, the app four times), exactly three `[PROC] fault` lines, all `vector=14` (a native exit through `int 0x80` is logged as `[PROC] exit pid=N`, #506), each app instance's window, found by that instance's pid (the first `[WIN ] created x= y= windows=N pid=P` line after its launch line whose `pid=` is its own, #613), created at the cascade slot the lane expects for it (the first slot for the boot app, the second after the close, the third after the app fault, and the first again after the compositor restart; the drag does not survive a restart), and no other window created, so the compositor's created lines name exactly those four pids in that order; when each app after the first connects (the first `clients=2` rows line after its launch), the compositor's previous `[COMP] rows` line since it started must be the shell's alone (`clients=1 surfaces=2 windows=0`), and every app must connect; and at least one `[IDLE ] quiet` line per screendump, every one with `presents=0` and `ms>=500`.

Steps 4 to 7 also require, after each restart, the kernel's resource snapshot to equal the boot baseline (`[RSRC] compare … baseline=match`) and init to settle again. Before it clicks or captures an app instance (at the start of step 3 and after steps 4, 5 and 7), the lane waits for that instance's window by its pid, as in step 8, and fails unless it is at the expected slot, so it never clicks a window another process mapped. Eight screendumps (desktop, input, dragged, minimized, restored, relaunched, recovered, restarted) are each taken after a new `[IDLE ] quiet` line, once two consecutive ones are identical, and checked against a host render ([below](#graphical-desktop-lane-118119)). A step that does not finish within 60 s, a guest failure line (`[FAIL]` or `[TAG] FAIL`), `[INIT] gave up` or `[INIT] not starting` fails the lane, naming the step. The transcript is saved to `target/xtask-artifacts/system-desktop/serial.log`. It prints `[STD ] test-system-desktop PASS`.

**Closed loop (#240).** QEMU's PS/2 mouse (`hw/input/ps2.c`) has a 16-byte queue. It sends a 3-byte packet only when the queue has room for it, and only when an input event arrives; motion and button state it could not send stay in an accumulator until the next event. Input sent faster than the guest drains it is therefore delayed or merged: a press and release that both find the queue full become one packet with neither edge, and motion left behind moves the pointer only when later input arrives. The lane never sends ahead of the guest. It splits each move into packets of at most 120 px and sends at most four (12 bytes) at a time, then waits for the compositor's `[INPT] pointer settled x= y=` line. If that position is not the target it moves again from there, at most three times, and if no settled line comes within 10 s it fails with `the guest never reported [INPT] pointer settled`. Each button edge waits for `[INPT] button left down|up x= y= hit=` at the expected position and part (`content`, `title`, `close`, …). The pointer starts at the screen's centre after every compositor start, so the lane always knows where it is.

The compositor prints those lines only with `LAUNCH_FLAG_INPUT_TRACE` (the hooks build only), and adds no timer for them: after each input drain it prints a button line for every button edge it routed, and `pointer settled` with the pointer's position if the drain saw motion and read fewer records than its batch limit, so the kernel's input queue was empty. More than 16 such events in one iteration print `[INPT] trace dropped=N`.

For M4.2 kernel lifecycle control (host tests + optional QEMU acceptance):

```bash
cargo test -p clean-slate-kernel service::
cargo test -p clean-slate-kernel --features m4-service-lifecycle-self-test
cargo xtask test-m4-service-lifecycle
```

The `m4-service-lifecycle-self-test` feature boots a bounded launch/terminate/restart path, then runs two native userspace processes against `LIFECYCLE_WAIT` (syscall 21, contract in `native-abi/src/lifecycle.rs`): a capability holder whose 20 ms wait must time out at or after its deadline (read with `WORK_SET` `NOW`) and whose unbounded wait must be woken when the idle thread queues a lifecycle event, and a process whose waits with another holder's capability, a block-device capability and no capability must be refused without blocking. The kernel checks every result and emits `[M4.2] PASS` only when all of them and the fresh PID/generation invariants hold.

For the M4.3 userspace supervisor runtime (host-tested registry/control + optional QEMU integration):

```bash
cargo test -p clean-slate-supervisor
cargo xtask test-m4-supervisor
```

The `clean-slate-supervisor` crate (`supervisor/`) owns the bounded service registry and supervisor runtime. Lifecycle control is behind the mockable `LifecycleControl` trait so host tests and the CPL3 integration image can run before the kernel syscall 4 lifecycle-control path (#36) is wired end-to-end. The QEMU self-test maps a release `clean-slate-supervisor-userspace` image into pid 1, grants a console IPC capability, and passes when the image reaches its rendezvous trap. The kernel reports only what it observed (#223): the grant, then `[M4.3] kernel evidence supervisor pid=1 console-messages=N` (the messages the supervisor's capability carried) and `[M4.3] PASS`. The lane reads the `[SUP ]` lines as the supervisor's own, `[IPC ] console pid=1: [SUP ] …`, and requires `console-messages=6`, the six lines the image writes (pinned by the supervisor's `m4_3_image_sequence_emits_its_lane_lines` host test).

The kernel starts every line of a console-sink message (syscall 3, or a native process's console write) with `[IPC ] console pid=N: `, so a sender that writes `"\n[M4  ] PASS"` cannot start a serial line of its own. A milestone marker (tag `[M<digit>…]`) never matches on such a line, and no marker matches on a `[CON ]` line, unless the marker spells out that prefix itself (`marker_spec::find_marker`).

For M5.7 integrated userspace storage path (host transport tests + bounded CPL3 integration):

```bash
cargo test -p clean-slate-service-fixtures block_transport
cargo test -p clean-slate-kernel service::capability::tests
cargo test -p clean-slate-kernel service::control::tests::block_capability
cargo xtask test-m5-storage
```

`test-m5-storage` now resets the M5 data disk to blank media for each run, then requires capability-gated userspace storage handshake plus store format/write/commit/remount/overwrite and malformed-media rejection markers before `[M5.7] PASS`. The storage path keeps the transport-neutral block contract while preserving explicit unauthorized denial for unrelated userspace callers.

For M6.3 object-capability acceptance (constituent QEMU boot):

```bash
cargo test -p clean-slate-service-fixtures object_capability
cargo test -p clean-slate-kernel capability::object
cargo xtask test-m6-object
```

`test-m6-object` resets the M5 data disk, builds storage and M6 fixture userspace images, and requires ordered `[CAP ] object grant`, `[CAP ] object allowed`, `[CAP ] deny` (`missing-right` and `no-authority`), then the poll-deadline checks (a fixture's read polled with a 10 s deadline returns `alpha-v1`, and the harness logs `[M6.3] object poll returned data before its deadline` only after checking the bytes and its own clock; the harness then stops the storage service so the next read stays pending; `OBJECT_SUBOP_POLL` returns `ETIMEDOUT` for a passed deadline, and the harness logs `[M6.3] object poll with a passed deadline did not block` only if the fixture registered no waiter in that poll; a 50 ms deadline returns `ETIMEDOUT` after blocking, and the harness logs `[M6.3] object poll deadline honored` only if its own clock reached the deadline and the request is still queued), then `[M6.3] PASS` (90s timeout). After the pass the lane also requires the `[STOR] storage service ended pid=N` line of the stopped service to carry `stack>=USED/65536` with USED above 0 (#550). Aliases: `m6-object`, `m6.3`.

For M6.4 process-control acceptance (constituent QEMU boot):

```bash
cargo test -p clean-slate-kernel capability::process_control
cargo xtask test-m6-process-control
```

`test-m6-process-control` builds the M6 fixture userspace image and requires ordered `[CAP ] process-control grant`, allowed/denied decisions (`missing-right`, `op=observe`, `op=terminate`), production `[PROC] teardown pid=`, post-teardown `stale-target`, then `[M6.4] PASS` (90s timeout). Aliases: `m6-process-control`, `m6.4`.

For M6.5 delegation/attenuation acceptance (constituent QEMU boot):

```bash
cargo test -p clean-slate-capability delegation
cargo test -p clean-slate-kernel capability::delegation
cargo xtask test-m6-delegation
```

`test-m6-delegation` builds the M6 fixture userspace image and requires ordered `[CAP ] delegate denied` (`rights-widening`), successful `[CAP ] delegate` (`rights=read`, `depth=1`), the owner's self-delegation flood (a fixture `REPEAT` step, more attempts than the table has slots) refused at its 16-record quota (`[CAP ] delegate denied from=1 to=1 reason=quota`), reader re-delegate denied (`missing-right`), `[M6.5] quota holder=1 held=16 quota=16 table_slots=128` (the kernel checked the owner's charge and that its refusals in the audit ring are all `quota`; the reader was still granted after the flood), then `[M6.5] PASS` (90s timeout). Aliases: `m6-delegation`, `m6.5`.

For M6.6 revocation and teardown acceptance (constituent QEMU boot):

```bash
cargo test -p clean-slate-capability revocation
cargo test -p clean-slate-kernel capability
cargo xtask test-m6-revocation
```

`test-m6-revocation` builds the M6 fixture userspace image and requires ordered `[CAP ] probe allowed holder=`, `[CAP ] revoke branch=`, `[CAP ] stale denied holder=`, `[CAP ] revoke denied actor=`, `[PROC] teardown pid=`, `[TEST] unrelated workload progress=`, then `[M6.6] PASS` (120s timeout). Aliases: `m6-revocation`, `m6.6`.

For M6.7 capability audit acceptance (constituent QEMU boot):

```bash
cargo test -p clean-slate-capability audit_log
cargo test -p clean-slate-kernel capability
cargo xtask test-m6-audit
```

`test-m6-audit` builds the M6 fixture userspace image. The auditor (pid 1, granted the reader at seq 1) makes one denied read (seq 2) and five reads from past the end of the log, which are handed nothing and so merge into one record (seq 3); then it hands the harness turn to the intruder (pid 2), which makes 300 identical denied reads, more than the ring holds. The ring summarises them (#504) into one record, seq 4, whose count rises with each, so nothing is lost and the intruder holds one record. The auditor's late read from sequence 1 merges into seq 3 and must return exactly the grant, the denial, seq 3 with `count=6` and seq 4 with `count=300`. The lane requires, in order, the record-time echoes `[AUD ] seq=1 kind=grant` (`outcome=allowed`), seq 2, seq 3 echoed with ` count=5 `, seq 4 from actor 2 and its echo with ` count=300 summary=repeats`, seq 3 again with ` count=6 `, `[M6.7] reader kept grant=1 denial=2 merged=3 count=6` and `[M6.7] reader told flood seq=4 actor=2 count=300 repeats=1 records=4` (what the CPL3 reader received), `[M6.7] summary holder=2 held=1 budget=…` ending ` denials=300 next=5 dropped=0`, then `[M6.7] PASS` (90s timeout). Aliases: `m6-audit`, `m6.7`.

For M6.8 capability convergence acceptance (constituent QEMU boot):

```bash
cargo xtask test-m6-capabilities
```

`test-m6-capabilities` resets the M5 data disk, builds storage and M6 fixture userspace images, and requires ordered markers through object, delegation, revocation, process-control, and audit attribution phases (including serial `[AUD ]` lines for auditor pid 8 `outcome=allowed` and intruder pid 9 denials before `[M6.8] PASS`; the intruder fixture is spawned only after the auditor reports). Timeout: 180s. Aliases: `m6-capabilities`, `m6.8`.

For the aggregate M6 milestone gate (M6.9):

```bash
cargo xtask test-m6
```

The aggregate runs host prerequisites first (`cargo test -p clean-slate-capability`, then `cargo test -p clean-slate-kernel capability`), then orchestrates QEMU constituents in order: `test-m6-fixture-smoke` (`[M6.F] PASS`), `test-m6-object` (`[M6.3] PASS`), `test-m6-process-control` (`[M6.4] PASS`), `test-m6-delegation` (`[M6.5] PASS`), `test-m6-revocation` (`[M6.6] PASS`), `test-m6-audit` (`[M6.7] PASS`), and finally `test-m6-capabilities` (`[M6.8] PASS`). Only after every step succeeds does xtask print `[M6  ] PASS`. Aliases: `m6`, `m6.9`.

When a constituent fails inside the aggregate, xtask stops at the first failing step (the `[M6  ] step N/9 …` line names the phase). Re-run that constituent alone, for example `cargo xtask test-m6-revocation` or `cargo xtask test-m6-capabilities`. Serial output from the last QEMU boot is captured under `target/` as for other xtask acceptance commands (see the failure banner from `scripts/run-tests.ps1`, which points at `target/xtask-test-report.txt` when using the wrapper).

Milestone regression gate (local or before a large M6 change):

```bash
.\scripts\run-tests.ps1 -Test @("m3","m4","m5","m6")
```

On Linux/WSL: `./scripts/run-tests.sh m3 m4 m5 m6`. Each name runs the corresponding aggregate, which runs each of its constituents once.

M4.4 health/liveness tracking (host-tested, no QEMU) exercises `ServiceHealthTracker` deadline math with explicit tick values — no real-time sleeps:

```bash
cargo test -p clean-slate-service-lifecycle health_tracker
cargo test -p clean-slate-service-lifecycle hlth_lines
```

For M4.5 dependency metadata and start-readiness evaluation (host-tested):

```bash
cargo test -p clean-slate-service-lifecycle dependency_graph
```

The `dependency_graph` module provides `DependencyGraph`, `evaluate_start_readiness`, and `[DEP ]` diagnostic formatters for supervisor integration (#37). `ServiceHealthTracker` and `DependencyHealthSnapshot` compose in `ConvergedSupervisor` (#40).

For M4.6 restart policy and Wave 2 supervisor convergence (host-tested; CPL3 image build):

```bash
cargo test -p clean-slate-supervisor restart_policy
cargo xtask test-m4-restart-policy
```

`ConvergedSupervisor` composes the M4.3 registry/control path with M4.4 health tracking, M4.5 dependency readiness, and bounded userspace restart policy (`RestartPolicy`, crash-loop backoff, `[SUP ] failure/restart/restarted/suppressed` markers). The `#36` lifecycle control path is invoked via `issue_restart_sequence` / `ControlRequestKind::Restart` then `Start`. Stale instance events remain rejected by the shared lifecycle state machine. For the authoritative M4.8 recovery acceptance (CPL3 converged supervisor, real lifecycle syscall transport, crash fixture, production teardown):

```bash
cargo xtask test-m4
```

The aggregate runs every M4 constituent in order, `test-m4-service-lifecycle`, `test-m4-supervisor`, `test-m4-crash-service`, `test-m4-recovery` (QEMU) and `test-m4-restart-policy` (M4.6 host tests), printing `[M4  ] step i/5 <name>` before each, then prints `[M4  ] PASS`. Constituent `cargo xtask test-m4-recovery` expects ordered markers including `[SUP ]`, `[SVC ]`, `[HLTH]`, `[PROC] teardown pid=… resources=0`, `[TEST] unrelated workload progress=`, and `[M4  ] PASS`. The kernel prints the teardown line right after the production fault teardown of the crash service, before the supervisor reports the failure, and `resources=` is the scheduler, IPC, work-set and port state still attributed to that pid at that moment; any value other than `0` fails the lane with `marker value mismatch`. Nothing in that lane rests on the supervisor's own lines (#223): the kernel releases the crash fixture's gen1 to fault only at the supervisor's first yield after the lifecycle poll handed it gen1's Ready, and logs `[TEST] supervisor received ready service=16640 pid=… gen=1` (and `gen=2` for the replacement); it tells the supervisor to finish, and prints `[M4  ] kernel recovery evidence gen1-fault=contained gen2-ready=delivered workload-at-containment=1 workload-progress=2` then `[M4  ] PASS`, only once its own records show gen1's fault contained, gen2's Ready delivered and the unrelated workload run again after the containment (its count above the one recorded when gen1's fault was contained). The lane requires those kernel lines; the `[HLTH]` lines and the supervisor's own `[M4  ] PASS` stay as output, and that `[M4  ] PASS`, a console-sink line, cannot satisfy the lane's. Each M4 constituent remains runnable on its own for debugging.

For the M4.7 supervised crash-service fixture (host tests + optional QEMU self-test):

```bash
cargo test -p clean-slate-service-fixtures
cargo xtask test-m4-crash-service
```

The `clean-slate-service-fixtures` crate holds launch metadata encoding, `[TEST]` diagnostics helpers, and a host-side lifecycle harness. The `m4-crash-service-self-test` kernel feature exercises production userspace teardown, authoritative `Faulted` lifecycle events, deterministic fault injection, and unrelated workload progress without rebooting.

For the bounded M5.2 VirtIO block transport acceptance path:

```bash
cargo xtask test-m5-block
```

This command builds the kernel with `m5-block-self-test`, creates a disposable raw disk image under `target/m5-block.img`, boots QEMU with a legacy (`disable-modern=on`) `virtio-blk-pci` device, and validates ordered discovery/write/flush/read markers through `[M5.2] PASS`. The lane runs in boot context with the timer running: after each submit it halts (`sti; hlt`) until the queue interrupt or a timer tick ends the halt, harvests the used ring with interrupts masked, and fails the request as timed out once the 5 s TSC deadline passes. `[BLK ] irq vector=N mode=msix` (or `mode=intx gsi=G`) records the interrupt route, and the lane fails unless `[BLK ] completion interrupts=N` reports at least one queue interrupt. It then moves the device under the queued block interface (#539) and injects a dropped completion (#199): the next read is queued into the leased DMA buffer without notifying the device, the buffer cannot be leased again while the device owns it, its 5 s deadline passes, and the queue resets the device before the read ends `TimedOut` (`[BLK ] device reset complete resets=1`, `[BLK ] fault dropped-completion timed out; resets=1`). A write, flush and read of a new pattern through the queue after the reset must then succeed (`[BLK ] after reset write+flush+read lba=…`). The fault hook only exists in `m5-block-self-test` kernels. See [M5 storage layering](ARCHITECTURE.md#m5-storage-layering) for the production completion path.

For the host-side M5.6 crash-consistency matrix:

```bash
cargo xtask test-m5-crash-matrix
```

This bounded host prerequisite runs `cargo test -p clean-slate-store crash_consistency` under `xtask` timeout control and exercises the full deterministic write/flush fault matrix from #58 before the QEMU abrupt-stop lane is trusted.

For the two-boot M5 reboot-persistence acceptance:

```bash
cargo xtask test-m5-persistence
```

This command resets `target/m5/m5-data.img` by default, boots the `m5-persistence-self-test` kernel twice with fresh copied OVMF vars, preserves the exact same VirtIO disk image across the reboot, and requires ordered markers proving: fresh mount/format, deterministic writes of `alpha` and `beta`, a durable commit with `[BLK ] flush complete`, reboot on the same image, exact recovery of both objects, and a post-reboot overwrite where `beta` remains intact. It then resets the disk and boots the `m5-object-churn-self-test` kernel twice (#224 stage F). The storage service runs the script in `service-fixtures/src/object_churn.rs`: on the blank disk it creates 20 objects, deletes 10, re-creates 5 of those under the same ids and names with new bytes and adds 10 more, over three commits, then remounts. After the reboot it mounts, deletes every object, commits and remounts. The kernel checks each boot's report against the script before printing anything: 25 live objects with the fingerprint the script predicts (FNV-1a over every id and byte), the 5 deleted-only ids absent, every re-created object's epoch newer than every surviving first-commit object's, an object limit of at least 128, and after the delete-all commit no objects. The lane requires `[STOR] churn created=20 deleted=10 recreated=5 added=10 generation=3 live=25`, `[STOR] churn absent=5 recreated-epochs=newer` and `[TEST] object churn phase=write PASS`, then on the second boot `[STOR] churn recovered generation=3 live=25`, the same absent line, `[STOR] churn deleted all generation=4 live=0` and `[TEST] object churn phase=read PASS`. Pass `--keep-disk` to preserve `target/m5/m5-data.img` after the run and to reuse that kept image instead of resetting it on the next debugging invocation.

For the ten-boot M5 abrupt-stop and torn-write crash-recovery acceptance:

```bash
cargo xtask test-m5-crash-recovery
```

This command also resets `target/m5/m5-data.img` by default, rebuilds the known committed baseline (generations 1 and 2) on the same disk in two boots, then runs two crash/recovery pairs on that disk. Each crash boot halts the storage service inside a counted block write of the generation-3 commit, whose writes are alpha's data, beta's data, the object table, a flush, the superblock, then the commit flush. The kernel logs `[CRSH] armed trigger=after-write=N` when it arms the crash point. At the stop it reads the storage service's report page and logs what the service reported: the generation it mounted, the objects it read back (`match=yes` only when they equal generation 2's bytes), and the write it was committing, followed by `[CRSH] inject after-write=N lba=L`. The crash boot requires generation 2, both generation-2 objects, alpha's 700-byte write, and for the late arm `lba=1`, the superblock slot generation 3 is written to. `xtask` kills QEMU at that crash marker (no clean storage shutdown or extra flush), then reboots the same disk with `m5-crash-recovery-self-test`. Each recovery boot has one correct outcome, and the lane checks the values, not just the line prefixes:

- The early arm stops after write 1, before the superblock. Recovery must report `[STOR] recovered generation=2`, both objects as generation 2 wrote them (`bytes=` and `checksum=`), and `[CRSH] recovery outcome=previous-commit`.
- The late arm stops after write 4, once the device has completed the generation-3 superblock but before the flush. Recovery must report `generation=3`, alpha's 700-byte third version, and `outcome=new-commit`.

Any other generation, object length, checksum or outcome fails the lane at once with `marker value mismatch`.

Boots 7 to 10 are two torn-write pairs (#223). Before each, `xtask` writes back the disk image it saved after the baseline (generations 1 and 2). The crash boot is the late arm with one write of the generation-3 commit torn by the kernel in the block syscall path, before the request reaches the device:

- `m5-crash-torn-superblock-self-test` tears the superblock write. The device receives the first 56 bytes of generation 3's superblock (its header up to the next object epoch), and slot 1's previous bytes after them (generation 1's object-table extent and table checksum), which the kernel kept from the device's reply when the service mounted. The kernel logs `[CRSH] torn superblock write=4 lba=1 new-bytes=56 stale-bytes=456`.
- `m5-crash-torn-payload-self-test` tears alpha's two-block payload write to its first block (`[CRSH] torn payload write=1 lba=L blocks-written=1 of=2`). Beta's payload, the object table and the full superblock then complete before the stop. The write reports success, so the payload flush cannot repair it: this is a device that lost or misdirected a write, and only the payload checksum can reject the commit.

After each crash boot the host reads the disk image itself (`xtask/src/m5_torn.rs`). It checks that slot 0 is unchanged and that the tear is on the disk: for the superblock, a generation-3 header with slot 1's old bytes from offset 56; for the payload, alpha's first block new and its second block unchanged. It then runs the store's `ObjectStore::mount` over the image, which must select generation 2 with both objects' generation-2 bytes. The recovery boot must report generation 2 and `outcome=previous-commit`, must leave the disk byte-for-byte unchanged, and the host repeats the mount check. The host checks do not rely on anything the storage service reports.

A superblock is one 512-byte block and all its meaningful bytes (48-byte header, seven 64-byte entries) lie in its first sector, so a tear at sector boundaries cannot leave a mixed superblock; the lane tears inside the sector. `store/tests/torn_write.rs` covers the same tears on the host, the sector-granular case on a 4 KiB block, and, as an ignored test, a torn payload whose stale block has the same additive byte sum, which recovery currently accepts (#224).

Pass `--keep-disk` to retain the image and reuse that kept disk on the next debugging invocation instead of recreating it.

For the aggregate M5 milestone gate:

```bash
cargo xtask test-m5
```

The aggregate runs `test-m5-disk-harness`, `test-m5-block`, `test-m5-storage`, `test-m5-crash-matrix`, `test-m5-persistence`, and `test-m5-crash-recovery` in order, then prints `[M5  ] PASS`. The host emits `[TEST] rebooting with persistent disk` between QEMU phases; the recovery boot emits `[CRSH] recovery outcome=<previous-commit|new-commit>` once it has validated that no torn object/metadata state was accepted, and the lane requires `previous-commit` after the early arm, `new-commit` after the late arm, and `previous-commit` after both torn-write arms.

For M5.5 persistent block-harness plumbing (QEMU fixture + host sentinel):

```bash
cargo xtask test-m5-disk-harness
```

`test-m5-disk-harness` is intentionally harness-only: it runs two bounded QEMU boots with M1 marker validation, reuses the same raw disk at `target/m5/m5-data.img`, copies fresh OVMF vars per boot (so firmware variable state is not used as a persistence substitute), writes a host-side sentinel after boot 1, and verifies those bytes after boot 2. It emits `[M5.H] PASS` (harness marker), not the milestone marker. Use `--keep-disk` to preserve `target/m5/m5-data.img` after the run for debugging.

For explicit disk lifecycle while debugging:

```bash
cargo xtask m5-disk-inspect
cargo xtask m5-disk-create
cargo xtask m5-disk-reset
```

On Windows, `scripts/run-tests.ps1` wraps the acceptance commands above. With no arguments it runs the default suite `test-m1`, `test-m2`, `test-m3`, `test-m4`, `test-m5`, `test-m6`, `test-m7`, `test-m8`, `test-m9` and `test-m10`, which covers the milestone gates already wired into the aggregate flows without redundantly rerunning constituents. Each `test-mN` aggregate (M3 to M10) runs every registered `test-mN-*` constituent as a step (`test-m10` also runs `test-qmp-smoke` and `test-system-desktop`); the registry marks those `CoveredBy` their aggregate, and the xtask unit test `milestone_aggregates_run_every_registered_constituent` fails when a registered constituent is missing from its aggregate or the `CoveredBy` mark disagrees. The one exception is `test-m3-address-space` and `test-m3-lifecycle`, which `test-m3` runs as one merged boot of the same kernel feature whose marker list is checked to contain both. `-Exhaustive` selects every registered entry except a constituent whose `CoveredBy` aggregate is also registered: the default suite, those two M3 boots, and every standalone lane, that is each registered entry with no `CoveredBy` mark (`test-serial-input`, the `test-system-*` lanes other than `test-system-desktop`, `test-system` and `test-net-acceptance`). Constituents covered by an aggregate, including `verify-m8-fixture`, `verify-m9-fixture`, `test-qmp-smoke` and `test-system-desktop`, run once inside it and are not repeated. `.\scripts\run-tests.ps1 -List` prints every registered entry with its role, aliases and covering aggregate, then the exact default and `-Exhaustive` selections, so use it rather than a count in this guide. Selection is not the same as what a host can run: an entry can carry an `UnsupportedOn` mark naming a host and the reason it cannot run there, and the script then reports it as `SKIP` with that reason, in the per-test output, the summary and the report, instead of starting it. A skipped entry is never counted as passed, and the exit code is 0 only when every entry that ran passed. `test-net-acceptance` is marked for Windows: QEMU for Windows cannot start the relay that the lane's slirp `guestfwd` `cmd:` rules run (it prints `Slirp: fork_exec: Failed to execute helper program`), so the guest's DNS and HTTPS connections never reach the lane's servers; it runs on Linux and in CI. `-List` prints each mark and the entries this host skips. `scripts/run-tests.sh` has no such mark, because every entry runs on Linux, where CI runs it. Individual tests remain selectable by name or alias, for example `.\scripts\run-tests.ps1 -Test m6`; `-List` prints the names and aliases.

On Linux and WSL, use `scripts/run-tests.sh`. Its registry (`TEST_NAMES`, with `test_role`, `test_covered_by` and `test_aliases`) lists the same entries, roles, aliases and covering aggregates as `scripts/run-tests.ps1`; the xtask unit test `milestone_aggregates_run_every_registered_constituent` fails when either script's list of lanes differs from the lanes xtask accepts. The selection rules are the same as on Windows: with no arguments it runs the default suite, every entry that is not a constituent; `--exhaustive` selects every registered entry except a constituent whose covering aggregate is also registered, so the covered constituents run once, inside their aggregate, and the standalone lanes (`test-serial-input`, the `test-system-*` lanes other than `test-system-desktop`, `test-system` and `test-net-acceptance`) and the two M3 boots `test-m3-address-space` and `test-m3-lifecycle` run on their own; names or aliases given as arguments run just those entries. `bash scripts/run-tests.sh --list` prints every entry with its role, aliases and covering aggregate, then the exact default and `--exhaustive` selections; use it rather than a list or count in this guide. The script selects the same entries on every host and has no per-host skip: on Linux every selected entry runs, `test-net-acceptance` included. OVMF is discovered by `cargo xtask` from standard distro paths when `OVMF_CODE` / `OVMF_VARS` are unset. `--shard I/N` keeps only the I-th of N parts of whatever was selected: the script sorts the selected entries by the weight `test_weight` gives them (the expected CI duration in seconds, 30 for an entry it does not list) from heaviest down, ties by name, and gives each to the part with the smallest total so far (ties to the lowest-numbered part), so every selected entry lands in exactly one part; the part runs in selection order. With `--list`, `--shard` prints only that part's names, for example `bash scripts/run-tests.sh --exhaustive --list --shard 2/4`. Pull request CI on GitHub Actions runs these jobs side by side: `quick` (path filters, format, a check that the four `--exhaustive --list --shard I/4` listings together are exactly the `--exhaustive` selection, and the test of the QEMU package check below), `check` (clippy, build, host unit tests including `clean-slate-capability`), `store-release` (the store test binaries named in the workflow's `RELEASE_STORE_TESTS` list, built optimised with debug assertions and overflow checks on; the list holds the binaries too slow for the debug step, first the SlateFS full-volume tests of #717, which in debug needed about 22 minutes on the hosted runner and pushed `check` past its 30-minute timeout, and optimised run about six times faster; `check` runs every other store test target in debug and leaves the listed ones out, so each test runs once, and a plain local `cargo test -p clean-slate-store` still runs all of them), `kernel-clippy` (the kernel UEFI clippy lines, three shards), `kernel-host` (three shards), `cs-run` (`cs run` end to end under QEMU, `cargo test -p clean-slate-cs --test run` with `CS_RUN_REQUIRE_QEMU=1`, started once `quick` passes) and `acceptance` (four shards, started once `quick` passes). Acceptance shard I executes `./scripts/run-tests.sh --exhaustive --shard I/4` on `ubuntu-latest` with the `qemu-system-x86` and `ovmf` package setup from `.github/workflows/pr.yml`, so the four shards together run the whole exhaustive suite once. After `apt-get update`, that setup runs `.github/actions/install-qemu/check-candidates.sh`: if apt has no install candidate for one of the packages, it prints the runner image and the apt sources and fails the job, naming the likely cause (a hosted runner whose sources lack the Ubuntu archive, #737). It repairs nothing, so re-run the job; the re-run usually lands on a healthy runner. A push to a pull request cancels that pull request's older run; a push to `main` always runs to completion.

For the M8.6 committed Linux hello ELF provenance check (hash + pinned metadata; no QEMU):

```bash
cargo xtask verify-m8-fixture
```

See [M8_FIXTURE.md](M8_FIXTURE.md) and `fixtures/linux-hello/`.

For the M8.2 Linux ELF loader QEMU proof (fixture image constructed through `launch_linux_process`, entered at `e_entry` — first syscall observed from the Linux pid with RIP in the RX page and RSP equal to the launch RSP — then torn down through the production path with frame and registry accounting back to baseline while a native sibling makes progress; marker `[M8.2] PASS`, aliases `m8-linux-image`, `m8.2`; the fixture bytes are embedded by the `m8-linux-image` feature, so no userspace image build step is required):

```bash
cargo xtask test-m8-linux-image
```

For M9 #142 low canonical user VA acceptance (`fixtures/linux-low-hello/hello-linux-low-x86_64`, production `launch_linux_process_with_policy` + `linux_conventional_x86_64()`, CPL3 fault probes for page zero / kernel carve-outs / physmap, LAPIC identity page not present in the process root with the kernel's uncached alias mapped, teardown baselines; markers `[M9.0] creating`, `[M9.0] PASS`; aliases `m9-low-va`, `m9.142`, `test-m9-low-va`):

```bash
cargo xtask test-m9-low-va
```

Build the low hello fixture with `fixtures/linux-low-hello/build.sh` when changing `hello.S` / `hello.ld`.

To launch paused for debugger attach:

```bash
cargo xtask run-gdb
```

That mode enables a GDB endpoint on `localhost:1234` and starts with CPU execution paused.

To make kernel-entry stop reproducible in M0:

```bash
cargo xtask run-gdb-entry
```

This builds the kernel with a debug-entry trap at the start of `efi_main`, then launches paused with GDB endpoint `localhost:1234`.

If OVMF is not installed in common distro paths, set:

```bash
export OVMF_CODE=/path/to/OVMF_CODE.fd
export OVMF_VARS=/path/to/OVMF_VARS.fd
```

## Known Windows host problems

Two intermittent problems hit local builds and QEMU lanes on the Windows development host. Neither has been seen on CI (Linux), and neither is understood yet; each is tracked in its issue. Retry only a failure that shows one of the signatures below, and count the retries. Anything else is a real failure: copy its log (the terminal output, and the transcript under `target/xtask-artifacts/<lane>` where the lane writes one) before re-running, because a re-run overwrites it.

**rustc fails inside its compile-time evaluator ([#247](https://github.com/DotNetGeek1/clean-slate/issues/247)).** A build, clippy or test run of the kernel or another crate stops with one of:

- `error[E0080]: scalar size mismatch: expected N bytes but got 8 bytes instead`, where N is a value that makes no sense for the code (0, 113, 21428011008 and other garbage values have been seen);
- `error: internal compiler error: compiler\rustc_const_eval\src\interpret\operand.rs:662:13: primitive read not possible for type: usize`, after which rustc also writes a `rustc-ice-*.txt` report.

It points at code the change did not touch, often in a dependency, and the same command builds the same tree when run again. Retry the same command; under load it can take several attempts. A different case with a similar effect: when an earlier build ran out of disk space, the build cache can be left damaged so that one crate keeps failing to build; `cargo clean -p <crate>` for that crate has helped.

**QEMU dies during a lane ([#251](https://github.com/DotNetGeek1/clean-slate/issues/251)).** The lane fails with `reading the serial port failed (An existing connection was forcibly closed by the remote host. (os error 10054))`, or with `QEMU closed the serial port`, QEMU's exit code is `0xc0000005` (an access violation in QEMU), and the transcript the lane prints ends with no guest `[FAIL]` line. Re-run the same lane. With exit code `0`, at the guest's power-off, this was not QEMU dying but Windows dropping the end of its output; the lanes now recover that (`SerialPort`, under the acceptance loops' deadlines below), so such a failure is not one to re-run but to look into.

A build or lane that passed only on a retry, or a failure you cannot place, is settled by CI on Linux: push the commit and read the job that runs it (for a lane, the acceptance shard that `bash scripts/run-tests.sh --exhaustive --list --shard I/4` lists it in).

## Diagnostics first

Serial logging should exist before significant kernel subsystems are added.

Example output:

```text
[BOOT] Clean-Slate 0.0.1
[BOOT] UEFI handoff OK
[MEM ] physical allocator initialized
[MM  ] paging initialized
[INT ] exception handlers installed
[KERN] initialization complete
```

A page fault should report enough state to investigate without a graphical console.

## Debugging

QEMU should support launching paused with a debugger endpoint.

Debug symbols must be preserved in development builds so GDB (or a later Rust-friendly debugger) can resolve functions and stack traces.

Expected workflows include breakpoints in kernel entry, page-fault handlers, scheduler paths, syscalls, and device initialization.

### Reproducible kernel-entry handoff (M0)

1. Start QEMU with debug-entry mode:

   ```bash
   cargo xtask run-gdb-entry
   ```

2. In another terminal, start GDB with the built image:

   ```bash
   gdb target/x86_64-unknown-uefi/debug/clean-slate-kernel.efi
   ```

3. Attach and continue:

   ```gdb
   target remote :1234
   continue
   ```

4. GDB will stop on a trap once `efi_main` is executing (`SIGTRAP`). From there, single-step or set additional breakpoints.

## M8.0 ELF load-plan foundation

M8.0 introduces `clean-slate-elf` (`elf/`), a `no_std` validated ELF64 load-plan
representation shared by native userspace embedding and the future Linux runtime
loader (#92).

- `parse_load_plan` validates headers/PT_LOAD metadata with checked arithmetic,
  W^X policy, user-VA window bounds, overlap detection, and exact mapped-page
  derivation. Zero-fill (`p_memsz - p_filesz`) is never serialized as file bytes.
- `kernel/build.rs` emits file-backed bytes plus a generated segment table; native
  `.rela.dyn` `R_X86_64_RELATIVE` relocation handling remains build-time only.
- `kernel/src/mm/image_loader.rs` transactionally maps segments (file copy, BSS
  zero-fill including partial final file pages, segment-derived R/W/X, rollback on
  failure). Native spawn paths consume generated metadata; #92 should call
  `map_load_plan_segments` with a Linux `LoadPlanPolicy` rather than inventing a
  second parser.

## Kernel source layout

`kernel/src/lib.rs` is a thin crate-composition file: crate attributes, the module list, the three `pub` re-exports `main.rs` needs (`serial_write_line`, `serial_write_fmt`, `qemu_exit_failure`) and `pub fn run()`, which forwards to `boot::run`. Kernel-internal mechanism and policy still live in subsystem modules inside the same `clean-slate-kernel` crate, while transport-independent shared contracts that need host tests can live in separate workspace crates such as `clean-slate-block`.

```text
kernel/src
├── lib.rs                 crate attrs, mod list, 3 pub re-exports, run()
├── main.rs                UEFI entry; unchanged by the layout
├── arch/x86_64/           CPU mechanism only (no policy)
│   ├── port.rs, msr.rs    port and MSR wrappers
│   ├── cpu.rs             interrupt enable/disable, halt, CR0.WP toggling, bit helpers
│   ├── interrupt_context.rs  InterruptContext, UserspaceEntryFrame, SyscallContext layouts
│   ├── idt.rs, gdt.rs     IDT install, GDT/TSS/IST, userspace selectors, DOUBLE_FAULT_STACK
│   ├── apic.rs            LAPIC/PIC register access and timer programming
│   ├── context_switch.rs  TaskStack, task frames, NEXT_TASK_* hand-off (set_next_task/next_task)
│   └── asm.rs             the single global_asm! block and the extern "C" symbol declarations
├── boot/
│   ├── mod.rs             run/run_inner, boot ordering, feature-gated dispatch into selftest
│   └── uefi.rs            memory-map normalization and reserved-range collection
├── mm/
│   ├── mod.rs             PAGE_SIZE, PHYSICAL_MEMORY_OFFSET
│   ├── region.rs          MemoryRegion, ReservedRange, NormalizedMemoryMap
│   ├── frame_allocator.rs PageAllocator (physical frames)
│   ├── paging.rs          page-table walking, current root frame, zero_page
│   ├── address_space.rs   per-process roots, kernel-root sanitization/validation
│   ├── identity_holes.rs  null page and LAPIC identity and direct-map windows cut from the kernel root; LAPIC alias in slot 384
│   ├── image_loader.rs    segment-aware transactional userspace image mapping
│   └── user_mapping.rs    map/unmap of userspace pages and mapping validation
├── process/               Process, ResourceDomain, ProcessRegistry, teardown coordinator; id_allocator.rs, domain.rs
├── sched/                 Thread, Scheduler, TASK_STACKS; dispatch.rs (start/schedule), demo_tasks.rs
├── ipc/                   endpoint table, capabilities, send path
├── syscall/               syscall dispatch (mod.rs) and return-state validation (validation.rs)
├── interrupt/             exception/IRQ dispatch and handlers (mod.rs), timer tick policy (timer.rs)
├── diagnostics/           serial.rs, log.rs, qemu.rs (exit codes, halt_loop, fatal error), gdb.rs
├── sync/global_cell.rs    GlobalCell<T>
└── selftest/              milestone acceptance scaffolding, one file per milestone
    ├── mod.rs             feature-gated mod decls; shared USER_TEST_* address constants
    ├── m1_memory.rs, m2_double_fault.rs, m2_identity_guard.rs, m2_timer.rs
    └── m3_entry.rs, m3_address_space.rs, m3_resources.rs, m3_syscall.rs, m3_ipc.rs
```

M10 kernel additions (see [GRAPHICS.md](GRAPHICS.md) for the full wave map):

```text
kernel/src
├── boot/gop.rs                    (#111) GOP mode capture and fail-closed SetMode before ExitBootServices
├── device/display/                (#111/#114) ScanoutBackend: mod.rs, gop.rs, virtio_gpu.rs (+ virtio_gpu/ fake, tests)
├── service/display_syscall.rs     (#111/#114) syscall 18
├── mm/shared_buffer/              (#195) SharedBuffer table, per-process window (PML4 slot 160), syscall 16, W6 transfer attestation, W7 kernel-owned buffers
├── capability/graphics.rs         (#118) Graphics/Display/Input grants for init's desktop rows
├── service/desktop_image.rs       (#118, #218) embedded compositor/shell/playground images and their launch pages
├── service/system_test_hooks.rs   (#218) system-test-hooks build: COM1 fault bytes, [RSRC]/[IDLE ] desktop evidence
├── service/port.rs                (planned, service-port issue) compositor connections and capability transfer
├── service/port_syscall.rs        (planned, service-port issue) syscall 17
├── service/input_syscall.rs       (#113) syscall 19, BIND_WAKE on the work sets
├── sched/work_set.rs              (planned, service-port issue) work sets, syscall 20
├── device/input/                  (#113) i8042 driver, PS/2 decoders, RawInputQueue<128>, consumer wake binding
└── device/virtio/                 existing; modern.rs (+ modern/), virtqueue.rs, dma.rs (#196)
```

`process/domain.rs` teardown gains, in order (planned, P4): port teardown, display presenter release, input-consumer release, `revoke_for_holder` (step 4 — shared-buffer reconcile via `RevokedBuffers`), **shared-mapping teardown (step 5, W5/#205 slot, wired by #195 — `teardown_process` in `mm/shared_buffer`)**, then `destroy_process_address_space` (step 6 — refuses a live PML4 slot 160).

Conventions:

- **Visibility.** The crate's `pub` surface is exactly the four items `main.rs` imports. Everything shared across modules is `pub(crate)`; items shared only within a subsystem are `pub(super)`; everything else is private. Adding a new `pub(crate)` is a reviewed decision.
- **Dependency direction.** `arch::x86_64` provides mechanism and must not import `sched`, `process`, `ipc`, `syscall`, `interrupt` or `selftest`. Policy modules depend downward on `arch`, `mm`, `sync` and `diagnostics`. The assembly block calls `clean_slate_interrupt_dispatch`, `clean_slate_syscall_dispatch`, `clean_slate_task_one`/`two` and `clean_slate_timer_self_test_task` by symbol only; those Rust functions live in `interrupt`, `syscall`, `sched::demo_tasks` and `selftest::m2_timer`.
- **State ownership.** Global state lives with the subsystem that owns it; there is no central `state.rs`. Cross-module access goes through narrow owner accessors rather than `pub(crate)` statics: `sched::{with_scheduler, scheduler_mut, task_stacks_mut}`, `process::process_registry_mut`, `process::id_allocator::id_allocator_mut`, `ipc::endpoint_table_mut`, `arch::x86_64::context_switch::{set_next_task, next_task}`, `mm::address_space::{kernel_root_frame, set_kernel_root_frame}`, `interrupt::set_expected_page_fault_address`, `interrupt::timer::{kernel_ticks, reset_kernel_ticks}`. The `*_mut` accessors are `unsafe fn` and preserve the exact `&'static mut` access pattern the call sites already had. Statics that assembly reads or writes directly (`NEXT_TASK_*`, `SYSCALL_KERNEL_STACK_TOP`, `SYSCALL_SCRATCH_USER_RSP`) stay `#[no_mangle]` next to their consumers and are never renamed.
- **Self-test hooks.** Production code reaches `selftest` from exactly three places: `boot::run_inner`, `interrupt` dispatch/exception handling, and the `syscall` handlers. `mod selftest` itself is always compiled because `selftest::m2_timer` owns the `clean_slate_timer_self_test_task` symbol that the assembly trampoline references unconditionally; every other selftest submodule is gated on its milestone feature. Reusable logic is not moved into `selftest` just because only tests use it today. The `system-test-hooks` fault hook is not a `selftest` module: it lives in `service::system_test_hooks`, is reached from the COM1 receive path and the timer tick, and the kernel host test `the_test_hooks_are_reached_only_from_feature_gated_lines` requires every line that names it to sit directly under `#[cfg(feature = "system-test-hooks")]`.
- **Dead code.** Production modules must build warning-free in every feature configuration; there is no crate-level `allow(dead_code)`. The allowance is scoped to `mod selftest` under the self-test features (milestones exit QEMU before the boot tail, so each build leaves some of its own scaffolding unreferenced). The four boot-tail entry points that self-tests skip (`interrupt::timer::{initialize_timer, report_timer_contract}`, `sched::dispatch::{initialize_scheduler, start_scheduler}`) carry a feature-conditioned `cfg_attr(..., allow(dead_code))` with a comment; because rustc treats allowed items as liveness roots, that also covers what they call. Anything else that goes dead under a feature should have its `cfg` gate narrowed to match its real users rather than be silenced.
- **Tests.** `#[cfg(test)] mod tests` sits beside the implementation it exercises (`boot::uefi`, `mm::frame_allocator`, `mm::paging`, `mm::address_space`, `process`, `process::id_allocator`, `sched`, `ipc`, `syscall::validation`, `arch::x86_64::{gdt, interrupt_context}`). The tests that exercise feature-gated code live in their `selftest/m3_*.rs` under the same feature gate. Run `cargo test -p clean-slate-kernel` for the default set and add `--features <milestone>` to include the gated ones.
- **`unsafe` and assembly.** New `unsafe fn` items carry a `# Safety` section. `global_asm!` is confined to `arch/x86_64/asm.rs`, whose header lists each label the block defines and the Rust symbol or static it consumes. `extern "C"` declarations for assembly labels live next to the block; the Rust side of each contract (`no_mangle` functions) lives with its owning module.
- **File size.** Roughly 800 lines is a soft signal that a module wants splitting, not a rule; `selftest/m3_address_space.rs` is the deliberate exception.

For M5 storage, keep the layering narrow and split:

- `clean-slate-block` for the transport-independent geometry/read-write/flush/error contract and fake host backend;
- `clean-slate-store` for the host-testable versioned object-store format on top of that contract;
- kernel storage/virtio code for hardware transport only;
- userspace storage service code for request/response IPC/syscall boundary and explicit authority checks;
- `clean-slate-block::fault` for the deterministic host fault-injection backend (counted write/flush power-loss and I/O-error triggers) used by crash-model tests;
- `xtask`/`scripts` for persistence harness orchestration.

The host crash-consistency contract is explicit:

- writes become durable only after `flush` succeeds;
- `clean-slate-store` commits by writing object data into the inactive copy-on-write arena, then `flush`, then the next-generation superblock into the inactive superblock slot, then `flush` (`store/tests/commit_order.rs` pins this order);
- the exact commit point is the successful return from that final `flush`;
- a write of one logical block (512 bytes on today's disks) is assumed atomic on power loss; under that assumption no crash, the first `format` included, leaves a refused disk (`store/tests/fault_matrix.rs`; the table below gives its modes and disks). A tear inside a block during the first `format` is refused as `InterruptedFormat`, never formatted;
- recovery must choose either the last previously committed generation or the fully committed new generation, never a mixed/torn combination.

Useful fast M5 host commands:

- `cargo test -p clean-slate-block` for the block contract, fake backend, and the sector-level fault device (`block/src/fault_device.rs`, the `test-support` feature);
- `cargo test -p clean-slate-store` for the M5 host-side object-store format, copy-on-write persistence, remount, and crash-consistency tests.

The store's crash matrix (`cargo test -p clean-slate-store --test fault_matrix`, #532) runs a fixed seed set on every PR. Which modes run on which disk, with each mode's fixed PR seed count (`CLEAN_SLATE_STORE_FAULT_SCALE=N` multiplies every count):

| Mode | 512-byte sectors | 4096-byte sectors | 4096-byte sectors written as 512-byte patches |
|---|---|---|---|
| honest (any subset and order of pending sectors) | 16 | 2 | |
| sector-atomic (tears at sector boundaries) | 16 | 2 | |
| split (tears at 512-byte boundaries inside a sector) | | | 2 |
| torn (byte tears, including at the superblock's fields) | 16 | 2 | |
| failed I/O (a failed write, landed and not, or a failed flush; device online) | 16 | 2 | |
| failed I/O, retried, then a power loss at every later operation | 1 | | |
| lying flush, bit flip, misdirected write (dishonest) | 16 each | | |
| negative controls (honest with the payload flush omitted; torn and honest with one superblock slot) | 4 each | | |

Two environment variables widen or keep it:

- `CLEAN_SLATE_STORE_FAULT_SCALE=N` runs N times as many seeded workloads in every mode (each mode's fixed seeds times N, starting from the same first seed), for a longer local or scheduled run, for example `CLEAN_SLATE_STORE_FAULT_SCALE=20 cargo test --release -p clean-slate-store --test fault_matrix`;
- `CLEAN_SLATE_FAULT_DUMP_DIR=<dir>` writes the durable image of each reported failure there (not for the negative controls, whose failures are expected). Every failure message also names the seed, the operation the crash ended the run at, the sector choices of the crash plan and the image's FNV-1a digest, so a case can be replayed from the seed.

The matrix's two negative controls (`negative_control_*`) run v4 with a deliberately broken protocol and assert that the matrix fails, with every failure of the one expected kind: omitting each commit's payload flush fails the honest mode, and writing each superblock in place with no second slot fails the torn mode while still passing the honest one.

The SlateFS crash matrix (`cargo test -p clean-slate-store --test slatefs_crash_matrix`, #541) runs format, the three-flush commit with mirrored selectors, and mount on the same fault device: honest crashes at every write and flush boundary on 512 and 4096-byte sectors, 4096-byte sectors split into 512-byte patches, byte tears, several torn writes in one power loss (every unflushed write and subsets, on all three disks), a copy of the slot about to be published destroyed while the volume is mounted and the next commit crashed at every boundary, failed I/O with a poisoned writer that reopens, a full disk, and four corruption modes after an acknowledged commit (one copy of the newest selector damaged, which must mount degraded; both copies destroyed, which must refuse and leave an intact earlier generation for administrative recovery; a flipped bit in a root page; an intact copy rewritten to break one format rule with its CRC resealed, which must refuse the mount), every subset and order of up to 6 pending patches, with the scrub after every commit and every recovered mount, and a sample of recoveries (a completed interrupted publication, the commits that restore redundancy) crashed again at every boundary. One assertion runs in every mode: a normal mount never returns a generation older than the last acknowledged one. Its five negative controls (the first flush omitted, the other slot's security root spliced into the mount, one selector copy acknowledged, both copies written in one flush window, the deferred-free rule skipped) must fail with only the expected kinds of failure. `cargo test -p clean-slate-store --test slatefs_selectors` covers the four-copy mount table row by row. `SLATEFS_CRASH_SCALE=N` runs N times as many seeded workloads in every mode; `SLATEFS_ALLOC_SCALE=N` widens `slatefs_alloc` (its random workloads and the adversarial commit-floor shapes, including the slow ones), for example `SLATEFS_ALLOC_SCALE=8 cargo test --release -p clean-slate-store --test slatefs_alloc`.

## Test layers

### Host unit tests

Logic that does not genuinely require privileged execution should be extracted into testable crates and run through ordinary Rust tests.

Examples:

- parsers;
- capability tables;
- block and persistence contracts;
- object/reference management;
- allocators where possible;
- filesystem data structures;
- scheduling algorithms;
- protocol encoding/decoding;
- policy and repair logic.

These tests should remain fast enough to run constantly.

### QEMU integration tests

Integration tests should boot a real Clean-Slate kernel headlessly and communicate results through serial output or a dedicated test channel.

Representative tests:

- boot;
- physical memory initialization;
- paging;
- exceptions;
- syscall boundary;
- process isolation;
- IPC;
- capability transfer/revocation;
- VirtIO block;
- filesystem persistence;
- service restart;
- driver restart;
- update rollback.

The VM should shut down automatically with a machine-readable pass/fail result.

In every loop that waits for a guest, a lane's deadline bounds QEMU, not the loop (#720, #733).
One rule applies before and after the deadline: only serial output read before it can complete what
is awaited, even when the loop gets to it later. Output read at or after it never does. So
an awaited marker that arrived in time is never reported as a timeout, and a guest that keeps
printing still times out. The reader thread stamps each read, so the loop compares that and not
its own clock. The loops, and what each does past the deadline besides draining what is already
queued:

| Loop | Lanes | Past the deadline |
|---|---|---|
| `run_driven_acceptance_command` (`main.rs`) | every lane that waits for a marker set | see the list below |
| `Session` (`system_desktop_faults.rs`) | `test-system-desktop` and the other `test-system-*` desktop lanes, `test-m10-desktop`, the driven desktop boot of `test-system` | nothing more is typed or sent over QMP; QEMU's exit (after a power-off) no longer counts |
| `converse` (`system_lane.rs`) | the two shell boots of `test-system` | nothing more is typed |
| `converse` (`system_shell.rs`) | `test-system-shell` | nothing more is typed |
| `exchange` (`serial_input_lane.rs`) | `test-serial-input` | no step is sent; a `done` record read in time is still acknowledged, because the guest needs that to exit |
| `run_session` (`m10_power.rs`) | `test-m10-power` | QEMU's exit no longer counts |

The first and the last take their events from `next_acceptance_event`, the others from
`receive_until` (`serial_input_lane.rs`). In the loops that type steps, a step's own timeout
(60 s in most) is a deadline of the same kind: output read before it completes the step however
late the loop gets to it, and output read after it does not. A `test-system` step that must stay
complete for a while (1 s or 3 s), and became so in time, may finish that while past its timeout;
what the guest prints then can only fail it, and is looked at before the step counts even when the
host stalled until that while was over.

The rule is not symmetric: output that came too late to complete a step can still break it. When a
step or a wait is complete and its time is up, what the two `converse` loops and `Session` then take
in behind it counts against it: the lane fails if the check does not hold with that output too, in
`test-system` and `Session` as a timeout of that step.

In those loops a complete guest failure line, a reboot the lane did not ask for, a line the lane
forbids or a closed serial port fails the lane whenever the loop takes it in, on time or not. The
port may close where QEMU's exit is what is awaited: in `Session::wait_for_exit`, and in
`test-serial-input` once the `done` record has arrived. (`run_session` checks its output once QEMU
has ended, and expects both readers to end with it.)

QEMU ends without closing its serial socket, and Windows then resets the connection and drops what
the reader had not read yet: the guest's last lines. QEMU therefore logs COM1 to a file too
(`-chardev socket,…,logfile=target/com1.<pid>.<port>.log`), and `SerialPort`
(`xtask/src/serial_port.rs`) takes the rest from there after a reset, once QEMU has closed the log.
What came over the socket must be exactly how the log begins. The rest reaches the loop together with
the reset, as one event. It counts only where QEMU's exit is what is awaited; the lane then prints
`[COM1] the serial connection was reset; N lost bytes recovered from QEMU's log`. Any other wait that
takes the event saves the rest, checks it for failures, and fails with the reset and QEMU's state,
even if the line it waits for was recovered: QEMU was to run on. A wait that sees QEMU's exit before
the reset fails with the exit, and does not take what was lost. A step that has timed out in the two
`converse` loops or `exchange` fails with the timeout, and what was lost is saved but not checked. If
the log does not fit, is missing or stays open for 5 s, the
wait for the exit fails too: `the serial connection was reset and output was lost`. This covers every
lane with COM1 on a socket. The lanes with COM1 on `-serial stdio` read a pipe, which keeps what was
written to it. Logs that a killed xtask leaves behind are swept after an hour, with the stale OVMF
vars copies.

When the pass that decides a step or a wait finds its time up and nothing read in time left, the
loop also takes what is queued behind that point before it types the next step or passes. None of
it completes what was waited for. It is saved, checked for failure lines, reboots and forbidden
text, and added to what the step or wait is judged on:

- The two `converse` loops take up to 64 KiB more, and put it before the next step, which never
  sees it. `test-system` judges the step again at once, `test-system-shell` when it checks every
  step's whole output at the end of the run.
- `Session` takes up to 64 KiB read before the lane deadline, then up to 64 KiB read at or after it,
  and judges the wait again at once. Later waits see both unless the lane has marked a new start
  (typing does), but what was read at or after the lane deadline can only break them. The lane's own
  checks of the transcript, outside a wait, see all of it.

Each limit is checked after a read is added, and the first read past the time is added before the
count starts, so the first and the last read (at most 4 KiB each) can come on top of it. A pass
that stopped at its own 64 KiB limit takes nothing behind it, even if the time is up: when it
completes the step or the wait, the rest is left for the next one, as output of that one, and after
the last one it is never read. The loops had this limit before #733 too.

Once QEMU's exit has been seen in time, `Session::wait_for_exit` takes all QEMU printed until the
port closes, whenever it was read, and it is all in the transcript a lane checks, past the lane
deadline too. If the port does not close, the wait ends at its timeout or 10 s after the exit was
seen, whichever is later, with what had been read by then. `Session::finish` also fails the lane on
a failure line that never ended, if it is the last thing taken in.

The scans on each read, also in `test-serial-input` and `test-m10-power`, cover only what is new, so
a loop catches up with a guest that printed until the deadline in a time that grows with the
backlog.

Past the deadline the shared loop only drains what is already queued:

- a driver wake queued there is dropped and the driver is not run;
- a driver hook that output from that backlog triggers (a QMP script step on a line it awaited,
  or the capture before teardown) runs past the deadline and fails as a driver failure, not a
  timeout;
- QEMU's own exit counts only if the loop saw it before the deadline, so no pass by exit status
  needs QEMU to have run past the deadline. The old loop behaved the same: it checked the deadline
  before anything else.

Each serial read is checked only where it adds to the transcript, so the loop keeps up with QEMU
however long the transcript grows. That applies to the search for every kind of marker step
(ordered, line, and unordered group, anywhere in the transcript or not), the
unexpected-failure scan (complete lines only; the final checks, at the pass and on QEMU's exit,
also see an unterminated last line. A pass is decided on the read that completes the markers,
and QEMU is stopped at once: a failure in that read fails the lane, as does one already in the
pipe when QEMU stops, but one the guest would print later is never seen. On QEMU's own exit the
loop reads to the end of the output first) and the early pass-marker check (M6 lanes only). A timeout
error names the awaited marker and says whether it is in output that reached the loop only after
the deadline (read before it but queued after it, or read after it), whether QEMU had exited
(with its status) and the elapsed time. Every run that passes (by its markers or by QEMU's exit)
or times out prints one `[XTASK] marker N/M read at Xs, matched at Ys: marker="…"` line per
matched step, from QEMU's start: `read` is when the serial read holding the marker arrived,
`matched` when the loop matched it. The marker is quoted so its tag is never a bare `PASS` or
`[FAIL]` token in the log. The loops that type steps have no marker steps and print no such
lines; their timeout error names the step and why it is not complete.

### QMP harness (#197)

Some acceptance lanes need guest keyboard or pointer input, or a framebuffer capture, while serial output remains the pass/fail oracle. QEMU still runs headless (`-display none` in `qemu_command`). QMP is opt-in per lane: lanes that do not attach a driver keep using `NoDriver`, and the host test `qemu_argv_without_qmp_options_is_unchanged` pins the baseline QEMU argv so existing lanes stay unchanged.

**Endpoint (`xtask/src/qmp/endpoint.rs`).** Each run binds `127.0.0.1:0` and holds the listener from bind until accept. QEMU connects out with `-qmp tcp:127.0.0.1:<port>` and `-name <nonce>` (`clean-slate-<pid>-<seq>`). A non-loopback peer is refused at accept (`PeerNotLoopback`); after the handshake xtask runs `query-name` and refuses a name that is not the nonce (`PeerMismatch`). Exactly one connection is accepted; the listener is dropped immediately after accept, so later connects are refused. Nothing polls: accept blocks on its own thread; a one-shot connect timer or cancel wakes it via a throwaway loopback connection.

**Client (`QmpClient`).** Validates the greeting, logs `[qmp ] <lane> QEMU <ver> (<pkg>) on 127.0.0.1:<port>`, requires QEMU ≥ 2.6.0, negotiates `qmp_capabilities` without OOB, sends command ids `xtask-<n>` and requires the reply id to match (`IdMismatch`). Events before a reply are kept in a ring of 64 (oldest dropped and counted). Lines over 256 KiB are rejected (`LineTooLong`). Every read, write, and accept has a finite deadline (defaults: connect 15 s, greeting 10 s, command 10 s). JSON is parsed by a bounded hand-rolled parser (depth 32); no new dependencies. Errors name their phase or command, for example `QMP no-such-command (id xtask-3) failed: CommandNotFound: …`.

**Input (`InputAction`, `QCode`, `MouseButton`).** Steps use `InputAction::{Key, Button, Rel}`; helpers `InputAction::tap(QCode::A)` and `InputAction::move_rel(dx, dy)`. `QCode` constants only (typos are compile errors); only the keys some lane sends are defined, so an input lane appends the `QCode`s it needs. `MouseButton` is `Left`, `Middle`, `Right`, `WheelUp`, or `WheelDown`; a wheel "button" is one detent per press (`InputAction::scroll`, press and release in one command, gives one packet). One `input-send-event` carries 1–8 events (`MAX_EVENTS_PER_COMMAND`). The PS/2 mouse emits one packet per command with button state at the end of the command, so press and release must be separate `Input` steps (there is no click helper). Relative Y follows QEMU's screen convention (positive down); the PS/2 packet inverts it. Input lanes pass `machine_extra: Some("vmport=off")` in `VmLaunchConfig` so the PS/2 mouse is the only pointer. `input-send-event` fails while the VM is paused, so QMP-driven lanes never use `-S`.

**Screenshots.** `screendump` is sent without `format`, so QEMU writes binary PPM (P6) on every supported version; xtask parses it (at most 8192×8192 and 192 MiB RGB) and writes PNG itself (stored-deflate zlib with CRC-32 and Adler-32; no external tools). `Screenshot` exposes `width()`, `height()`, `pixel(x, y)`, and `rgb()`.

**Script driver (`QmpScriptDriver`, `ScriptStep`).** `AwaitLine(text)` waits for the next complete serial line containing `text`; one line satisfies at most one await; lines seen before QEMU connects are replayed. Sending an `Input` step discards every line already received, so an await after an input only matches output that arrived after the input was sent. A serial line longer than 64 KiB is dropped through its newline and never matches. Other steps: `Input`, `Screendump { name, check }`, `Command { command, arguments, check }`, `CommandError { command, class }`, `Quit`. Pacing is marker-driven only (no sleeps). On each stdout chunk the driver runs before the marker tracker; `before_teardown` runs after markers pass but before QEMU is stopped, and an unterminated final serial tail counts as a line—so a `Screendump` immediately after the `AwaitLine` for the lane's final marker captures before teardown. On a driver error the acceptance loop stops and reaps QEMU, and on every exit path `ShutdownOnDrop` closes the driver's connection or pending endpoint; failures look like `<lane> QMP script at step i/n (…): …`.

**Artifacts.** Runs write under `target/xtask-artifacts/<lane>/<pid>.<seq>/` (`xtask_artifact_root()`); PNG is `<name>.png`. The intermediate PPM is removed after a passing check and kept next to the PNG when the check fails. At most eight run directories per lane (oldest pruned).

**Kernel lanes (`xtask/src/qmp/lane.rs`).** `run_kernel_lane(KernelLane { lane, features, markers, timeout, config, extra_args }, steps)` builds the kernel with `prepare_vm(false, false, features, config)` (never `-S`), appends `extra_args` (devices such as `m10_virtio_gpu::qemu_args()`), binds a `QmpScriptDriver`, appends its `-name`/`-qmp tcp:127.0.0.1:<port>` arguments, and runs `run_driven_acceptance_command`, returning the captured serial output for the lane's own checks; `run_kernel_lane_capturing` also returns the script's screendumps (`Capture { name, png, screenshot }`). Input lanes pass `input_lane_config()` (`vmport=off`). The host test `input_lane_is_headless_with_one_private_client_qmp_endpoint` pins that such a lane keeps `-display none`, has exactly one client-mode loopback `-qmp`, and never adds `-S`, a monitor, or a display backend.

**Input injection (`xtask/src/qmp/inject.rs`).** A lane states its stimulus as a static `&[InputStimulus]`: each entry is one `input-send-event` (`actions`) and the exact serial lines the guest must log for it (`expect`). `injection_steps(ready, stimuli)` awaits `ready`, then sends each stimulus and awaits its last expected line before the next one, so pacing never depends on timing; `validate_exact_sequence(output, prefix, stimuli)` then requires the lines containing `prefix` to equal the expected lines exactly (count, order, text); `check_stimuli` rejects tables that cannot be paced. The #113 lane (`xtask/src/m10_input_lane.rs`, `cargo xtask test-m10-input-smoke`) is the reference user: its `QMP_STIMULI` table is cross-checked by a host test against an independent derivation from the actions, and #119 can splice `qmp_injection_steps()` into its own script and call `validate_qmp_output`.

**Driven kernel lanes with a caller-owned driver.** `run_driven_vm_acceptance(features, config, marker_set, timeout, &mut driver)` in `xtask/src/main.rs` is the same boot sequence for a lane that keeps its driver afterwards (`test-m10-framebuffer` reads its screendump capture back from the `QmpScriptDriver`): `prepare_vm(false, false, features, config)` (never `-S`), then `driver.qemu_args()`, then `run_driven_acceptance_command`.

**Smoke gate.** `cargo xtask test-qmp-smoke` (alias `qmp-smoke`; Constituent in `scripts/run-tests.sh` and `scripts/run-tests.ps1`) needs only `qemu-system-x86_64` with SeaBIOS (no kernel, no OVMF). xtask builds a 512-byte real-mode boot sector on a 1 MiB raw disk (SeaBIOS computes zero CHS cylinders on smaller disks), paints a blue/red text screen, and echoes every i8042 byte on COM1 as `[QMPFIX] kbd xx` / `[QMPFIX] aux xx`. The script injects taps, pointer motion, and left, right, and middle presses and releases—each paced on the echoed bytes—checks the serial trace, exercises `CommandError` for `no-such-command`, validates screenshot pixels and the PNG header, quits, and requires a `SHUTDOWN` event plus a released port. A second run fails its screenshot check on purpose and proves QEMU closed the QMP socket and the port is refused. Success prints `[QMP.smoke] PASS`.

Example lane script (types in `xtask/src/qmp/`):

```rust
const STIMULI: &[InputStimulus] = &[InputStimulus {
    actions: &InputAction::tap(QCode::A),
    expect: &["[LANE] rec 1 kbd key=0x04 down", "[LANE] rec 2 kbd key=0x04 up"],
}];
let mut steps = injection_steps("[LANE] ready", STIMULI);
steps.push(ScriptStep::Screendump {
    name: "frame",
    check: check_frame,
});
let output = run_kernel_lane(lane, steps)?;
validate_exact_sequence(&output, "[LANE] rec ", STIMULI).map_err(XtaskError::Validation)?;
```

### Graphical desktop lane (#118/#119)

**Graphical launch.** `cargo xtask run-m10-desktop` is an alias for `cargo xtask run --desktop`: the default image with init's desktop rows in a QEMU window on VirtIO-GPU at Q1; `cargo xtask run-m10-desktop --framebuffer` is `run --desktop --framebuffer`, the `-vga std` GOP framebuffer at Q0 (see [First development loop](#first-development-loop)). The machine has `vmport=off`, so the pointer is QEMU's relative PS/2 mouse: click into the window to grab it, and press Ctrl+Alt+G to release it. The default image has no per-input serial lines and no fault bytes; those are the `system-test-hooks` build's.

**Lane flow (`xtask/src/m10_desktop_lane.rs`).** Since #218 S6f the lane has no kernel of its own. After the desktop-shell host tests it runs `test-system-desktop`'s driver (`xtask/src/system_desktop_lane.rs`, steps above) on two machines in turn, each on a fresh data disk (`target/<run>/data.img`) with the network fixture peer:

| Run | Machine | Boot option | Tier |
| --- | --- | --- | --- |
| `m10-desktop-virtio-gpu` | `run --desktop` VirtIO-GPU, `-vga none` | `opt/clean-slate/desktop=q1-bare` | Q1 |
| `m10-desktop-framebuffer` | `-vga std` GOP framebuffer, no GPU | `opt/clean-slate/desktop=q0-bare` | Q0 |

Each boot must first print init's eight-row settle line, so the lane fails by name (`not booted as the system image`) on any other kernel. It then requires the run's `[DISP] backend=`, the exact `[KERN] boot profile=desktop tier=…` line, no framebuffer-tier fallback line, and init's, the compositor's and the desktop shell's lines at the run's tier. Every other check is `test-system-desktop`'s: the closed-loop M10 script, app close, the three COM1 faults with init's restarts, resource baselines, quiet stretches, the compositor's rows when each relaunched app connects, and eight screendumps. The VirtIO-GPU run is the same machine and tier as `test-system-desktop`; the framebuffer run is what only this lane covers.

**Screendump checks (`xtask/src/m10_desktop_visual.rs`).** No whole-frame hash. The host renders the expected desktop with the guest's own `clean-slate-ui` / compositor code: shell wallpaper, focused `CleanSlateChrome` frame at the expected origin, rail blended over it and the `ARROW` cursor at the position the guest last reported. Client content is never rendered. Each region is then compared with its own budget, in this order:

- the rail must match and must differ from bare wallpaper;
- the bottom 64 rows right of the rail must be bare wallpaper (no dock);
- the title bar must match;
- wherever focused and unfocused chrome differ, the focused render must win;
- the window interior must not be wallpaper;
- everything outside client content must match within 0.5%.

The counter, toggle, key indicator and text line must differ between `desktop` and `input`. A failure names the capture, the PNG, the region, the mismatch count and the first differing pixel.

**Artifacts.** Each run writes its captures (`desktop.png`, `input.png`, `dragged.png`, `minimized.png`, `restored.png`, `relaunched.png`, `recovered.png`, `restarted.png`) and its serial transcript (`serial.log`) to `target/xtask-artifacts/<run>/`. CI uploads `target/xtask-artifacts` as the `xtask-artifacts` artifact on success and on failure.

**Failure-debug flow.**

1. Read the xtask error first. It names the run, the step and what is missing; capture failures name the region.
2. For a stuck input step, look at the last `[INPT] pointer settled` and `[INPT] button` lines in the run's `serial.log`: they show where the guest put the pointer and what the click hit.
3. For a capture failure, open the PNG next to the region in the message.
4. Rerun one machine interactively with `run-m10-desktop` (or `--framebuffer`) to reproduce by hand.
5. The host-side logic runs without QEMU: `cargo test -p xtask m10_desktop` and `cargo test -p xtask system_desktop` cover the motion chunks, the targets, the serial checks and the visual checks.

### Real hardware tests

A dedicated development/sacrificial machine should be used before Clean-Slate is trusted on important hardware.

Initial real-hardware targets should be deliberately boring:

- standard x86-64 UEFI platform;
- integrated graphics or simple framebuffer path;
- NVMe;
- Ethernet before difficult Wi-Fi where possible;
- USB keyboard/mouse;
- dedicated test drive.

Do not initially grant write access to a development machine's important Windows/Linux system disk.

## Machine profiles

QEMU machine configurations should be committed to the repository so regressions can be reproduced.

Examples:

```text
minimal       1 CPU, low RAM
standard      common development target
multicore     high concurrency stress
low-memory    memory pressure
recovery      fault-injection environment
```

Configurations should eventually be invokable by name.

## Fault injection

Because recovery is a defining Clean-Slate feature, fault injection must be part of ordinary testing rather than a late add-on.

The test environment should eventually support deliberately:

- killing a driver/service;
- hanging a service;
- exhausting memory;
- delivering malformed IPC;
- failing block operations;
- simulating unexpected device responses;
- corrupting test state;
- interrupting updates;
- comparing behaviour before/after rollback.

A successful test should prove recovery of the affected service without rebooting where architecture permits.

## Multiprocessor testing

QEMU profiles should cover one CPU and many CPUs early.

Scheduler, allocator, IPC, capability, and locking code must not accidentally rely on single-core execution.

M2 intentionally targets one running CPU, but task bookkeeping should stay separable from CPU-local execution state so a later SMP step can move `current task`, timer source, and interrupt-entry scratch state per-CPU without redesigning the runnable task model.

## Graphics progression

Do not start with physical GPU drivers.

Preferred order:

1. serial console;
2. UEFI framebuffer;
3. VirtIO GPU;
4. basic compositor/input;
5. Linux graphics/driver-domain experiments;
6. selected physical GPU support.

M10 covers steps 2–4 in waves; a lane starts when the issues it depends on have merged (see [GRAPHICS.md](GRAPHICS.md) "Module ownership"):

- Wave 0: #110 shared contract (`clean-slate-graphics`, `clean-slate-native-abi`, `cargo xtask test-m10-contract`).
- Wave 1: #195 shared buffers (`test-m10-nxe`, `test-m10-shared-buffer`; wires teardown step 5), the service-port issue, #111 UEFI framebuffer and raster, #113 i8042 input, #196 VirtIO modern transport, #197 QMP screenshots; #116 may start design tokens and documentation.
- Wave 2: #112 compositor (after #195, the service port and #110), #114 VirtIO GPU (after #196).
- Wave 3: #115 window management, #116 UI toolkit and desktop shell, #117 playground app.
- Wave 4: #118 desktop integration (`cargo xtask test-m10-desktop`).
- Wave 5: #119 `cargo xtask test-m10` aggregate (`[M10 ] PASS`).

## Storage safety

Storage code is destructive when wrong.

Early persistence should use disposable VM disk images. Real hardware storage tests should use a dedicated expendable disk until block and filesystem layers have extensive automated coverage.

### Storage image size (#660)

The storage service image is held to four separate figures (`docs/SLATEFS-CORE.md` section 9): its measured size; the enforced cap `STORAGE_SERVICE_MAX_CODE_PAGES`, which tracks the measured size plus at most a stated margin; the design budget `STORAGE_SERVICE_DESIGN_BUDGET_PAGES` for the complete engine; and the 256-page architectural ceiling below the bootstrap page. All three constants are in `kernel/src/service/spawn.rs`, with compile-time asserts that the image fits the cap, the cap stays within its margin of the image and within the budget, and the budget below the ceiling.

`cargo xtask image-report [--base GIT-REF]` (run by the `check` job in `.github/workflows/pr.yml` against `main`, after the images are built) prints every built service image's PT_LOAD pages as the kernel counts them and checks the storage image against `kernel/storage-image-record.toml`, an append-only history of its sizes. A change that moves the image by more than one page must add an entry with the measured pages, what changed, why, and an issue or PR reference; the newest entry's reason must differ from the previous one's, and the entries `main` already has may not be edited. Against `main`, the cap may change only with a new entry, and the cap margin and the design budget may be lowered but never raised: raising either is an architecture decision that needs the check itself changed in a reviewed edit. Run it locally after `cargo xtask build`; the one-page tolerance covers the toolchain and registry paths the image embeds, which differ between machines.

The check cannot judge whether a reason is a good one. **Reviewers must read the new entry** and the size change behind it, and refuse growth that is not explained or not needed. Raising the cap or the budget is a reviewed architectural edit, never a way to make the check pass.

The store builds at `opt-level = "s"` (root `Cargo.toml`); its extent crypto is instantiated in `clean-slate-store-crypto`, which keeps the default level (`docs/SLATEFS-CORE.md`, amendment log, "Store optimised for size"). `cargo xtask check-slatefs-deps` (PR CI) keeps that crate a `no_std` leaf with no in-tree dependency. A host timing harness for the engine's hot paths, for comparing optimisation levels, is `store/examples/hot_paths.rs`; CI builds it but never runs it (the command is in its header).

### SlateFS service lane and memory gate (#550, #719)

Both boot the storage service on a SlateFS disk that the host makes, with test kernels of their own (`slatefs-service-self-test` and the two memory features that imply it) and without a network. The exceptions are the lane's Q12, Q14 and Q14b, below. Neither command uses a display.

**`cargo xtask test-slatefs-service`** (`xtask/src/slatefs_service_lane.rs`) checks what the shipped storage program does. There are 17 boots, each on a fresh 64 MiB disk unless the case is a reboot. Fourteen share one release test kernel and use no network; Q1, Q2 and Q11 are one of them. Q12, Q14 and Q14b boot the default debug image, with the network fixture peer on a local port of the host. In the other cases the storage probe plays the client in the roles the case names. The host then scrubs the disk, or compares its hash where nothing may have been written.

| Cases | What they show |
|---|---|
| Q1, Q11 | every v2 operation; v1 list, look-up and read say what v2 says; v1 changes are refused and change nothing |
| Q2 | nothing of another dataset, and no other fixed ID, can be reached or told apart. The program's folder is the root of its dataset on this disk, so objects of the same dataset outside the folder are checked on the host only (`store/tests/slatefs_service_aliases.rs`) |
| Q4, Q4b | a service restarted after each block write of a create, and the boot's first instance after the last one, so that the next instance has to recognise a request the first made durable; one restarted on a disk that changed under it |
| Q5 | a reboot: the next boot epoch, and the same names and bytes |
| Q8a, Q8b, Q8c | disks that are not recognised, refused, or damaged while they are served |
| Q10 | clean-up after a program, with block writes that fail, on the service's own timer |
| Q12 | the ordinary system image on a disk the service refuses |
| Q13 | the limit on the service's reports |
| Q14 | today's programs on a disk the service serves, through the old (v1) protocol. The host types into the serial shell (`xtask/src/slatefs_service_lane/programs.rs`) and compares each answer line by line: `ls`, `cat` in home and in Documents, `app list`, an installed app that starts and ends, an unknown command, and `touch`, `rm`, `mv`, `cp` and `>`, which fail with a storage error. The volume then has one commit more, its boot epoch, and the same files |
| Q14b | the same disk without the apps folder's alias: the start of an app says `cannot start`, not `command not found` |
| Q3 | a second storage program and a program that only computes get on while another writes 8 MiB |
| Q7, in Q3's boot | 60 programs end, 15 at a time, while two others write: each end is acknowledged within 64 completed requests, and not before two commits outside a request. Which commits they were is not checked here but in the host test `an_end_is_acknowledged_once_its_clean_up_is_durable` (`store/tests/slatefs_service_loop.rs`) |
| Q6 | programs end on a disk that is full for programs. Wave 1 has no fault. In wave 2 every block read fails for a time, and afterwards the service's timer alone gets the ends finished |

Q14 does not show two things. `cat Documents/...` in the serial shell goes through home, and nothing in this image uses the Documents folder's own fixed ID; that is checked on the host (`store/tests/slatefs_service_v1.rs`). And the records of who read which file are not on the serial line, because the audit service, which prints them, cannot start on a SlateFS disk.

Q3, Q7 and Q6 are the **load cases**. They name no roles: the `fw_cfg` file `opt/clean-slate/slatefs-load` names a script of the test kernel (`kernel/src/selftest/slatefs_load.rs`), which starts the programs beside one another, counts what the service does and prints a line of figures (`[SLATE] progress`, `many-ends`, and `full-disk` once a wave). The host judges them in `check_load`. The kernel fails such a boot itself only for a stall, an end in Q7 that waited 128 completions, a service that is gone or whose answer fits no request, or a program that failed or gave no verdict of its own. It then prints the figures so far and each program's last step. In Q7 and Q6 a program that spins keeps the kernel from seeing a stall: the boot then ends at the 180 s limit without figures. They do **not** show:

- the progress of three or more storage programs at once, or the order among them. At most two make requests at any time, for the two places that ordinary programs have, so #808 cannot hold a case up and no case tests it. Q3 cannot tell the oldest request first from the newest first either: with the order turned round on purpose it passed;
- a full table of 48 sessions. Q7 has 17 at once. That is the host test `a_service_that_never_acknowledges_refuses_new_sessions_only`;
- that a healthy full disk needs the timer. It does not: wave 1 passes without it. Wave 2 shows the timer after read errors;
- ends while the volume is below the session-end reserve. "Full" means full for programs: the program that fills the disk deletes the spare files first, so wave 1 starts with the 256 pages kept for session ends. Wave 2 very likely does too, which is not measured;
- what most files contain afterwards. The bytes of the large write, of the second writer in Q7 and of `fill.bin` are not read back, and the host's scrub checks the structure of the volume and not file contents. Only the second program's small files in Q3 and `own.bin` in Q6 are compared;
- how fast anything is. No time is judged in Q3, only printed, so a system that is slower throughout passes;
- the timer's tick under load, or clean-up under a queue that is guaranteed never to be empty. Those are the host tests `the_timer_ticks_under_load_too` and `a_flood_of_refused_frames_does_not_hold_clean_up_back` (`store/tests/slatefs_service_loop.rs`).

The lane takes 210 to 238 s, of which Q3 with Q7 take 44 to 49 s and Q6 8 to 9 s (eight runs, Windows development host, 2027-01-01). Its first run on CI took 277 s with the builds, Q3 with Q7 61 s and Q6 14 s. Q14 and Q14b came after those runs and add about 16 s each on the same host, most of it the boot itself; not measured on CI yet. With all 32 logical processors kept busy the lane without them took 457 s, and Q3 with Q7 87 s. A boot is stopped after 180 s, which is "no verdict".

It is an entry of both suite scripts, so CI runs it in one of the acceptance shards. `test_weight` in `scripts/run-tests.sh` holds its weight, one number. The shard uploads the transcripts, without the disk, as `slatefs-service-<shard>`.

**`cargo xtask slatefs-memory-gate --run shipped|real-programs|labelled`** checks that the service stays within its 8 MiB heap and leaks nothing, at full length. It is no `test-*` command and in no suite: on a developer PC `real-programs` takes about two minutes, `shipped` 20 to 35 and `labelled` 72 to 113 once built, so start it in the background. It stops a boot after 38 minutes (`shipped`, each of two), 60 (`real-programs`) or 210 (`labelled`): that is "no verdict", never a pass. Both commands refuse to start when `CARGO_TARGET_DIR` names a folder other than the workspace's `target`, because the kernel would then hold an older storage program.

| Run | Storage program | What happens |
|---|---|---|
| `shipped` | the shipped one | The feeder, in the test kernel, plays 1,024 writers and 1,024 readers, the largest requests with every table full, and churn; once with 256 churn sessions and once with 4,096 |
| `labelled` | a build with the store's `memory-gate` feature, in `target/memory-gate` | The same script with 4,096, plus the largest groups of 64 operations. The program reports its memory by owner, so its leak rule is exact to the byte. At the end it leaks one byte, and the same rule must see it |
| `real-programs` | the shipped one | As many real programs as the kernel admits, in rounds |

The rules are in `xtask/src/slatefs_gate_rules.rs`: at least 1 MiB of the heap never used; memory in use after the long churn within 32 KiB of the short one's (labelled: equal at five readings); in the feeder's runs, during the second set of largest requests, 1,024 readers and at least 992 of the writer table's 1,024 places taken, at least 927 of them by ended sessions that wait for removal (all 1,024 and 959 measured; the design asks for 256 waiting), and in the `labelled` run, whose program can be asked, the service's own tables agreeing and a full page cache; a full page cache when the feeder's runs stop; a heap that was used as far as when the run was measured, less 64 KiB, so a run that skips work cannot pass; every session end acknowledged once; the expected number of names and operations; a stack of at most 48 KiB; no dropped report and none of a failure; block flushes wherever there were writes; in the `shipped` run, memory in use at least 256 KiB under the peak, so that the one is not the other by mistake; a clean scrub, with no temporary left and both copies of each selector. None of them is loosened to make a run pass.

**Reading a failure.** Both commands keep the serial transcripts, in `target/slatefs-service/` and `target/slatefs-memory-gate/`, and say which kind of failure it is. The memory gate also writes what it measured to `<run>-figures.txt` there, line by line, so a run that failed or was cut off has its figures too. Both kinds are red and neither is retried.

- **`no verdict, the transcript is incomplete`:** QEMU ended or its time ran out before the kernel's last line. Look at the end of the transcript: a fault, a hang (the last `[SLATE]` or `[GATE]` line says where), or a QEMU that died (see "Known Windows host problems"). It says nothing about the rules. The same case without a verdict twice is a finding, not bad luck.
- **`rule failed`:** the text names the rule and the line that broke it. A guest that sees a fault itself says so on a line that begins `[SLATE] FAIL` or `[GATE] FAIL`. Do not run it again until it passes: keep the transcript and find the cause. When memory in use has moved, find who owns the bytes.

**In CI** the memory gate is `.github/workflows/storage-memory.yml`, one job for each run. The job `storage-changes` asks `scripts/storage-changed.sh` whether the change counts as storage. Everything does, except the files on the short list in that script, and a comparison that cannot be made counts too. A pull request is compared with main whatever its base is: one stacked on a storage branch would bring that branch's changes too, and giving it main as its base starts no new run. The job `storage-memory` gives the verdict (`scripts/storage-memory-result.sh`): it passes if nothing counted, or if all three runs succeeded. Transcripts and figures are uploaded after every run, passed or failed, as `storage-memory-<run>-attempt-<n>`. "Re-run failed jobs" repeats only the run that failed. To start all three by hand, use "Run workflow" on the Actions page.

`storage-memory` is the check to require on main; the jobs of `pr.yml` are not, because a pull request that changes only documentation never starts that workflow and would wait for them for ever.

When `xtask/tests/storage_memory_ci.rs` fails, a crate or source file on that short list has come to be used by the storage service, the kernel's object path or the gate. Take it off the list. Only a crate that the kernel links and the storage service does not may stay, with its reason in that test. The scripts have their own tests, which the `quick` job runs:

```bash
bash scripts/storage-changed-test.sh
bash scripts/storage-memory-result-test.sh
```

**Test code stays out of the shipped image.** `cargo xtask check-slatefs-test-code --image`, after `cargo xtask build`, searches the default kernel for the marker texts of the feeder, the block hook, the probe launcher and the labelled storage program, and fails if it holds one. The `check` job runs it.

## CI target

A major engineering goal is for every commit to be able to run:

```text
host unit tests
       +
headless QEMU kernel tests
```

without a human rebooting a machine.

That testability is part of the architecture, not merely build infrastructure.
