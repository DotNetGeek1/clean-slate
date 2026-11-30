use clean_slate_elf::{
    parse_load_plan, LoadPlan, LoadPlanPolicy, SegmentPermissions, PF_R, PF_W, PF_X,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "build_support/system_init_rule.rs"]
mod system_init_rule;

const SHT_RELA: u32 = 4;
const R_X86_64_RELATIVE: u32 = 8;
const USERSPACE_IMAGE_LOAD_BASE: u64 = 0x0000_4000_0000_0000;

/// Self-test builds that compile the boot tail out of `run_inner`. Any one of them unsets
/// `clean_slate_boot_tail`. Other self-tests may still diverge before it.
const BOOT_TAIL_COMPILED_OUT_FEATURES: &[&str] = &[
    "m1-self-test",
    "m2-double-fault-self-test",
    "m2-timer-self-test",
    "m3-address-space-self-test",
    "m3-resources-self-test",
    "m4-crash-service-self-test",
    "m4-recovery-self-test",
    "m3-entry-self-test",
    "m8-linux-dispatch-self-test",
    "m8-linux-hello-self-test",
    "m9-syscall-fail-closed-self-test",
    "m9-block-wake-self-test",
    "m5-block-self-test",
    "m10-framebuffer-self-test",
    "m7-net-device-self-test",
    "m10-virtio-modern-self-test",
    "m10-virtio-gpu-self-test",
    "m7-tls-self-test",
    "m7-tls-fail-closed-self-test",
    "m7-dns-self-test",
    "m8-linux-image-self-test",
    "m9-low-va-self-test",
    "m9-linux-exec-self-test",
    "m9-rootfs-self-test",
    "m9-linux-fs-self-test",
];

/// Self-test builds that compile the ISA IRQ path (`route_isa_irq` and its consumers) without the
/// boot tail. The boot tail, or any one of these, sets `clean_slate_isa_irq`.
const ISA_IRQ_WITHOUT_BOOT_TAIL_FEATURES: &[&str] = &["m10-input-self-test"];

/// Self-test builds that bring VirtIO-GPU up without the boot tail. The boot tail, or any one of
/// these, sets `clean_slate_virtio_gpu`.
const VIRTIO_GPU_WITHOUT_BOOT_TAIL_FEATURES: &[&str] = &["m10-virtio-gpu-self-test"];

/// Self-test builds that compile the COM1 receive path (`device::serial_console`). Any one of
/// them, or the build that launches init (its shell reads the console), sets
/// `clean_slate_serial_console`, and with it `clean_slate_isa_irq` for the IRQ 4 route. Every
/// other build leaves COM1 output-only, so input on the line is never echoed.
const SERIAL_CONSOLE_FEATURES: &[&str] = &["serial-input-self-test"];

/// The boot-path dispatch arms in `run_inner` that run instead of the userspace dispatch block,
/// which `m3-entry-self-test` (a dependency of most userspace self-tests) otherwise selects.
/// They are listed in priority order: in a build with features of several arms, the first arm
/// with one of its features sets `clean_slate_boot_selftest="<arm>"`, and that arm alone is
/// compiled. A build with any of these features selects no arm of the userspace dispatch block.
/// A new boot-path arm is a row here and its own `cfg`.
const BOOT_DISPATCH_ARMS: &[(&str, &[&str])] = &[
    ("m9-userspace", &["m9-userspace-self-test"]),
    ("m9-linux-socket", &["m9-linux-socket-self-test"]),
    ("m9-linux-proc", &["m9-linux-proc-self-test"]),
    ("m9-linux-runtime", &["m9-linux-runtime-self-test"]),
    ("m9-linux-fs", &["m9-linux-fs-self-test"]),
    ("m9-rootfs", &["m9-rootfs-self-test"]),
    ("m9-linux-exec", &["m9-linux-exec-self-test"]),
    ("m9-low-va", &["m9-low-va-self-test"]),
    ("m8-linux-hello", &["m8-linux-hello-self-test"]),
    ("m9-block-wake", &["m9-block-wake-self-test"]),
    ("m9-linux-trace", &["m9-linux-trace-self-test"]),
    ("m9-fd-core", &["m9-fd-core-self-test"]),
    (
        "m9-syscall-fail-closed",
        &["m9-syscall-fail-closed-self-test"],
    ),
    ("m8-linux-dispatch", &["m8-linux-dispatch-self-test"]),
    ("m10-nxe", &["m10-nxe-self-test"]),
    ("m10-shared-buffer", &["m10-shared-buffer-self-test"]),
    ("m10-input", &["m10-input-self-test"]),
];

/// The arms of the userspace dispatch block, in priority order. Lanes enable several of these
/// features through Cargo dependencies, so the most specific arm must come first;
/// `m3-entry-self-test` is the fallback. [`BOOT_DISPATCH_ARMS`] (including `m9-linux-fs` and
/// `m9-userspace`) are tested before this list. In an `m3-entry-self-test` build with no
/// boot-path arm, the first arm with one of its features sets
/// `clean_slate_userspace_selftest="<arm>"`, and that arm alone is compiled. A new arm in the
/// block is a row here and its own `cfg`.
const USERSPACE_DISPATCH_ARMS: &[(&str, &[&str])] = &[
    ("m7-net-service", &["m7-net-service-self-test"]),
    ("m4-service-lifecycle", &["m4-service-lifecycle-self-test"]),
    ("m4-supervisor", &["m4-supervisor-self-test"]),
    (
        "m5-storage",
        &[
            "m5-storage-self-test",
            "m5-persistence-self-test",
            "m5-crash-early-self-test",
            "m5-crash-late-self-test",
            "m5-crash-recovery-self-test",
        ],
    ),
    ("m7-net-caps", &["m7-net-caps-self-test"]),
    ("m10-port", &["m10-port-self-test"]),
    ("m10-native-memory", &["m10-native-memory-self-test"]),
    ("m10-clock", &["m10-clock-self-test"]),
    // Before `m6-object`: the storage lane enables the object feature for its storage service.
    ("m10-storage", &["m10-storage-self-test"]),
    ("m10-net", &["m10-net-client-self-test"]),
    ("m10-spawn", &["m10-spawn-self-test"]),
    ("m6-revocation", &["m6-revocation-self-test"]),
    ("m6-capabilities", &["m6-capabilities-self-test"]),
    ("m6-object", &["m6-object-self-test"]),
    ("m6-delegation", &["m6-delegation-self-test"]),
    ("m6-process-control", &["m6-process-control-self-test"]),
    ("m6-audit", &["m6-audit-self-test"]),
    ("m6-fixture-smoke", &["m6-fixture-smoke-self-test"]),
    ("m8-linux-image", &["m8-linux-image-self-test"]),
    ("m3-ipc", &["m3-ipc-self-test"]),
    ("m3-syscall", &["m3-syscall-self-test"]),
    ("m3-entry", &["m3-entry-self-test"]),
];

/// Self-tests with a boot-path arm outside the userspace dispatch block that runs instead of
/// its M3 arms (`m3-ipc`, `m3-syscall`, `m3-entry`).
const M3_ARM_OVERRIDE_FEATURES: &[&str] = &[
    "m7-dns-self-test",
    "m7-net-device-self-test",
    "m10-virtio-modern-self-test",
    "m10-virtio-gpu-self-test",
];
/// Boot-context device self-tests whose halted timer path expires deadlines (`expire_deadlines`)
/// instead of scheduling. Any one of them sets `clean_slate_selftest_timer_wait`.
const SELFTEST_TIMER_WAIT_FEATURES: &[&str] = &[
    "m10-virtio-modern-self-test",
    "m10-virtio-gpu-self-test",
    "m10-input-self-test",
];

fn emit_selftest_timer_wait_cfg() {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_selftest_timer_wait)");
    if any_feature_enabled(SELFTEST_TIMER_WAIT_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_selftest_timer_wait");
    }
}

/// Self-tests that link the kernel bump allocator in `lib.rs` (storage and the two M6 lanes
/// whose fixtures allocate). Any one of them sets `clean_slate_bump_allocator`.
const BUMP_ALLOCATOR_FEATURES: &[&str] = &[
    "m5-storage-self-test",
    "m5-persistence-self-test",
    "m5-crash-early-self-test",
    "m5-crash-late-self-test",
    "m5-crash-recovery-self-test",
    "m6-object-self-test",
    "m6-capabilities-self-test",
    // The kernel-side TLS client: certificate parsing and RSA verification allocate (#221).
    "m7-tls-self-test",
];

fn emit_bump_allocator_cfg() {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_bump_allocator)");
    if any_feature_enabled(BUMP_ALLOCATOR_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_bump_allocator");
    }
}

/// Lanes that construct [`crate::selftest::userspace_process::SpawnedUserspaceProcess`].
/// Socket and proc reset the scheduler world and do not spawn through this helper.
const USERSPACE_SPAWN_FEATURES: &[&str] = &[
    "m3-syscall-self-test",
    "m4-service-lifecycle-self-test",
    "m9-block-wake-self-test",
    "m9-fd-core-self-test",
    "m9-linux-fs-self-test",
    "m9-linux-trace-self-test",
    "m9-syscall-fail-closed-self-test",
    "m9-userspace-self-test",
    "m10-input-self-test",
];

/// #389 native spawn (syscall 30): the build that launches init, whose rows may hold
/// `Grant::NativeSpawn`, and the `m10-spawn` lane. Both embed the program table's images.
fn emit_native_spawn_cfg(system_init: bool) -> bool {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_native_spawn)");
    let native_spawn = system_init || any_feature_enabled(&["m10-spawn-self-test"]);
    if native_spawn {
        println!("cargo::rustc-cfg=clean_slate_native_spawn");
    }
    native_spawn
}

fn emit_userspace_spawn_cfg() {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_userspace_spawn)");
    if any_feature_enabled(USERSPACE_SPAWN_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_userspace_spawn");
    }
}

fn any_feature_enabled(features: &[&str]) -> bool {
    features.iter().any(|feature| {
        let var = format!(
            "CARGO_FEATURE_{}",
            feature.to_ascii_uppercase().replace('-', "_")
        );
        env::var_os(var).is_some()
    })
}

fn emit_boot_tail_cfgs(system_init: bool) {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_boot_tail)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_isa_irq)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_virtio_gpu)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_serial_console)");
    let boot_tail = !any_feature_enabled(BOOT_TAIL_COMPILED_OUT_FEATURES);
    if boot_tail {
        println!("cargo::rustc-cfg=clean_slate_boot_tail");
    }
    let serial_console = system_init || any_feature_enabled(SERIAL_CONSOLE_FEATURES);
    if serial_console {
        println!("cargo::rustc-cfg=clean_slate_serial_console");
    }
    if boot_tail || serial_console || any_feature_enabled(ISA_IRQ_WITHOUT_BOOT_TAIL_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_isa_irq");
    }
    if boot_tail || any_feature_enabled(VIRTIO_GPU_WITHOUT_BOOT_TAIL_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_virtio_gpu");
    }
}

/// Declares a `cfg(<name>, values(...))` over the arm names of `arms`, and returns the first arm
/// with an enabled feature.
fn declare_dispatch_arms(name: &str, arms: &[(&'static str, &[&str])]) -> Option<&'static str> {
    let values: Vec<String> = arms.iter().map(|(arm, _)| format!("\"{arm}\"")).collect();
    println!(
        "cargo::rustc-check-cfg=cfg({name}, values({}))",
        values.join(", ")
    );
    arms.iter()
        .find(|(_, features)| any_feature_enabled(features))
        .map(|(arm, _)| *arm)
}

/// Sets `clean_slate_boot_selftest` by [`BOOT_DISPATCH_ARMS`] and, in a build without one,
/// `clean_slate_userspace_selftest` by [`USERSPACE_DISPATCH_ARMS`]. Returns the userspace arm.
fn emit_userspace_dispatch_cfgs() -> Option<&'static str> {
    let boot_arm = declare_dispatch_arms("clean_slate_boot_selftest", BOOT_DISPATCH_ARMS);
    let selected = declare_dispatch_arms("clean_slate_userspace_selftest", USERSPACE_DISPATCH_ARMS);
    if let Some(arm) = boot_arm {
        println!("cargo::rustc-cfg=clean_slate_boot_selftest=\"{arm}\"");
        return None;
    }
    if !any_feature_enabled(&["m3-entry-self-test"]) {
        return None;
    }
    if let Some(arm) = selected {
        if arm.starts_with("m3-") && any_feature_enabled(M3_ARM_OVERRIDE_FEATURES) {
            return None;
        }
        println!("cargo::rustc-cfg=clean_slate_userspace_selftest=\"{arm}\"");
    }
    selected
}

/// The power self-test boots (#372, `cargo xtask test-m10-power`). They keep the boot tail and
/// keep init out, so the arm runs once the tail has brought the machine up, just before the
/// scheduler would start: `off` powers the machine off, `reset` resets it.
const POWER_SELFTEST_ARMS: &[(&str, &[&str])] = &[
    ("off", &["power-off-self-test"]),
    ("reset", &["power-reset-self-test"]),
];

/// Sets `clean_slate_power_selftest` by [`POWER_SELFTEST_ARMS`].
fn emit_power_selftest_cfg() {
    if let Some(arm) = declare_dispatch_arms("clean_slate_power_selftest", POWER_SELFTEST_ARMS) {
        println!("cargo::rustc-cfg=clean_slate_power_selftest=\"{arm}\"");
    }
}

/// Lanes that spawn an M6 fixture program. The object lane is included only when it is the
/// selected userspace arm: `m9-linux-fs` and `m9-userspace` enable the object feature without
/// running that arm.
const FIXTURE_SPAWN_FEATURES: &[&str] = &[
    "m6-revocation-self-test",
    "m6-process-control-self-test",
    "m6-delegation-self-test",
    "m6-audit-self-test",
    "m6-capabilities-self-test",
    "m6-fixture-smoke-self-test",
    "m7-net-caps-self-test",
    "m10-port-self-test",
    "m10-shared-buffer-self-test",
    "m10-native-memory-self-test",
    "m10-clock-self-test",
];

fn emit_fixture_spawn_cfg(userspace_arm: Option<&str>) {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_fixture_spawn)");
    if userspace_arm == Some("m6-object") || any_feature_enabled(FIXTURE_SPAWN_FEATURES) {
        println!("cargo::rustc-cfg=clean_slate_fixture_spawn");
    }
}
/// Every enabled Cargo feature of this build, by its `Cargo.toml` name (the kernel's feature
/// names use `-`, never `_`).
fn enabled_features() -> Vec<String> {
    let mut features: Vec<String> = env::vars_os()
        .filter_map(|(name, _)| {
            name.to_str()?
                .strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    features
}

/// Sets `clean_slate_system_init` by [`system_init_rule::launches_system_init`], and passes the
/// enabled features on so the kernel's drift test can apply the same rule.
fn emit_system_init_cfg() -> bool {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_system_init)");
    let features = enabled_features();
    println!(
        "cargo::rustc-env=CLEAN_SLATE_ENABLED_FEATURES={}",
        features.join(",")
    );
    let system_init = system_init_rule::launches_system_init(features.iter().map(String::as_str));
    if system_init {
        println!("cargo::rustc-cfg=clean_slate_system_init");
    }
    println!(
        "cargo:rerun-if-changed={}",
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
            .join("build_support")
            .join("system_init_rule.rs")
            .display()
    );
    system_init
}

/// #441: the kernel feature that compiles the Linux personality. Every M8 and M9 feature implies
/// it (`kernel/Cargo.toml`); the default image leaves it off.
const LINUX_PERSONALITY_FEATURE: &str = "linux-personality";

fn linux_personality() -> bool {
    any_feature_enabled(&[LINUX_PERSONALITY_FEATURE])
}

/// `clean_slate_linux` compiles the Linux personality: `syscall::linux`, `process::linux_*`, the
/// Linux ELF load path and the personality hooks it registers at boot. It is set exactly when
/// [`LINUX_PERSONALITY_FEATURE`] is on, and every Linux cfg below implies it.
///
/// The Linux process substrate (`fork`, `execve`, `wait4`, `exit_group`, exit publication) and
/// the embedded BusyBox root filesystem: `m8-linux-image` and `m9-rootfs` compile them for the
/// self-test builds; the build that launches init compiles both for its BusyBox shell rows when
/// it has the Linux personality. `clean_slate_linux_proc` and `clean_slate_linux_rootfs` say
/// "compiled", so code gated on them never names the self-test features.
///
/// `clean_slate_fork` is set with `clean_slate_linux_proc`, and `clean_slate_exec` with
/// `clean_slate_linux`: they compile the personality-neutral pieces fork and exec need from
/// generic code (the scheduler's FPU copy and reset), so that code names no personality
/// (`cargo xtask check-personality-boundary`).
///
/// `clean_slate_linux_socket` compiles the Linux socket fd paths and the launch-time
/// network grant: `m9-linux-socket` for the self-test builds, and the Linux build that launches
/// init so its BusyBox shell row's `NetworkClient` grant can be honoured.
fn emit_linux_cfgs(system_init: bool) {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_linux)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_linux_proc)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_fork)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_exec)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_linux_rootfs)");
    println!("cargo::rustc-check-cfg=cfg(clean_slate_linux_socket)");
    let linux = linux_personality();
    if linux {
        println!("cargo::rustc-cfg=clean_slate_linux");
        println!("cargo::rustc-cfg=clean_slate_exec");
    }
    if linux && (system_init || any_feature_enabled(&["m8-linux-image"])) {
        println!("cargo::rustc-cfg=clean_slate_linux_proc");
        println!("cargo::rustc-cfg=clean_slate_fork");
    }
    if linux && (system_init || any_feature_enabled(&["m9-linux-socket"])) {
        println!("cargo::rustc-cfg=clean_slate_linux_socket");
    }
    if linux_rootfs_compiled(system_init) {
        println!("cargo::rustc-cfg=clean_slate_linux_rootfs");
    }
}

fn linux_rootfs_compiled(system_init: bool) -> bool {
    linux_personality() && (system_init || any_feature_enabled(&["m9-rootfs"]))
}

/// `clean_slate_desktop` compiles the three desktop images, their launch path, the graphics
/// port registry and the graphics, display and input grants, for the desktop rows of the build
/// that launches init.
fn emit_desktop_cfg(system_init: bool) -> bool {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_desktop)");
    if system_init {
        println!("cargo::rustc-cfg=clean_slate_desktop");
    }
    system_init
}

/// `clean_slate_desktop_snapshot` compiles the system-wide desktop resource snapshot the
/// `system-test-hooks` build compares against a baseline after each restart.
fn emit_desktop_snapshot_cfg() {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_desktop_snapshot)");
    if any_feature_enabled(&["system-test-hooks"]) {
        println!("cargo::rustc-cfg=clean_slate_desktop_snapshot");
    }
}

/// #308: the wall-clock floor is the build date when the build names one
/// (`SOURCE_DATE_EPOCH`, as reproducible builds do), and 0 otherwise, which leaves the
/// kernel's built-in floor (`WALL_CLOCK_DEFAULT_FLOOR_UNIX`). The wall time itself is never
/// read here, so a build stays reproducible.
fn emit_wall_clock_floor() {
    println!("cargo::rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let floor = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    println!("cargo::rustc-env=CLEAN_SLATE_BUILD_FLOOR_UNIX={floor}");
}

/// Kernels whose network service runs against the hermetic M7 fixture peer: they hand the
/// service the lab network and trust only the M7 test CA (#221 stage D). Every other kernel
/// gets the production launch inputs below, and the test CA is not compiled into it.
const FIXTURE_NETWORK_FEATURES: &[&str] = &[
    "m7-net-service-self-test",
    "m10-net-client-self-test",
    "m7-net-caps-self-test",
    "m7-tls-self-test",
    "m7-dns-self-test",
    "m7-net-device-self-test",
];

/// #221 stage D launch inputs for the network service.
///
/// - `cfg(clean_slate_fixture_network)` in the fixture lanes above.
/// - `production_trust_anchors.rs`: every `*.der` file in `CLEAN_SLATE_TRUST_ANCHORS_DIR`
///   (default `kernel/trust-anchors`), in name order, as `PRODUCTION_TRUST_ANCHORS`.
/// - `production_network.rs`: `CLEAN_SLATE_NET_STATIC` as `PRODUCTION_NETWORK`, a static
///   configuration `local/prefix[,gw=a.b.c.d][,gw_mac=xx:..][,dns=a.b.c.d[:port]][,tls_name=n]`,
///   or `CLEAN_SLATE_NET_DHCP` as a DHCP configuration
///   `on[,dns=a.b.c.d[:port]][,tls_name=n][,max_lease=secs]` (a `dns` here is used instead of
///   the leased resolver; `max_lease` caps every lease, so it renews sooner, #360).
///   `dns=tcp:a.b.c.d[:port]` sends the queries over TCP. Setting both is an error; neither
///   is an unconfigured network.
fn emit_network_launch_inputs() {
    println!("cargo::rustc-check-cfg=cfg(clean_slate_fixture_network)");
    // #355: the acceptance kernel runs the M7.8 lane (so it has fixture features) but must be
    // launched like production, with no fixture network and no test CA.
    // #359: the listen kernel runs the native probe on slirp, with `CLEAN_SLATE_NET_STATIC`.
    if any_feature_enabled(FIXTURE_NETWORK_FEATURES)
        && !any_feature_enabled(&[NET_ACCEPTANCE_FEATURE, NET_LISTEN_FEATURE])
    {
        println!("cargo::rustc-cfg=clean_slate_fixture_network");
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    emit_acceptance_probe(&out_dir);
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));

    println!("cargo::rerun-if-env-changed=CLEAN_SLATE_TRUST_ANCHORS_DIR");
    let anchors_dir = env::var_os("CLEAN_SLATE_TRUST_ANCHORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("trust-anchors"));
    println!("cargo::rerun-if-changed={}", anchors_dir.display());
    let mut anchors: Vec<PathBuf> = std::fs::read_dir(&anchors_dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
                .collect()
        })
        .unwrap_or_default();
    anchors.sort();
    let mut code = String::from("pub(crate) const PRODUCTION_TRUST_ANCHORS: &[&[u8]] = &[\n");
    for anchor in &anchors {
        println!("cargo::rerun-if-changed={}", anchor.display());
        let path = anchor.canonicalize().expect("trust anchor path");
        code.push_str(&format!(
            "    include_bytes!({:?}),\n",
            path.display().to_string()
        ));
    }
    code.push_str("];\n");
    std::fs::write(out_dir.join("production_trust_anchors.rs"), code)
        .expect("write production_trust_anchors.rs");

    println!("cargo::rerun-if-env-changed=CLEAN_SLATE_NET_STATIC");
    println!("cargo::rerun-if-env-changed=CLEAN_SLATE_NET_DHCP");
    let set = |name| env::var(name).ok().filter(|spec| !spec.trim().is_empty());
    let network = match (set("CLEAN_SLATE_NET_STATIC"), set("CLEAN_SLATE_NET_DHCP")) {
        (Some(_), Some(_)) => {
            panic!("CLEAN_SLATE_NET_STATIC and CLEAN_SLATE_NET_DHCP are both set; pick one")
        }
        (Some(spec), None) => static_network_code(spec.trim())
            .unwrap_or_else(|err| panic!("CLEAN_SLATE_NET_STATIC={spec:?}: {err}")),
        (None, Some(spec)) => dhcp_network_code(spec.trim())
            .unwrap_or_else(|err| panic!("CLEAN_SLATE_NET_DHCP={spec:?}: {err}")),
        (None, None) => "NetworkConfig::UNCONFIGURED".to_string(),
    };
    std::fs::write(
        out_dir.join("production_network.rs"),
        format!("pub(crate) const PRODUCTION_NETWORK: NetworkConfig = {network};\n"),
    )
    .expect("write production_network.rs");
}

/// The kernel feature of `cargo xtask test-net-acceptance` (#355).
const NET_ACCEPTANCE_FEATURE: &str = "net-acceptance-self-test";

/// The kernel feature of `cargo xtask test-m10-net-listen` (#359).
const NET_LISTEN_FEATURE: &str = "m10-net-listen-self-test";

const PLACEHOLDER_ACCEPTANCE_PROBE: &str =
    "name=probe.invalid,ipv4=0.0.0.0,ttl=0,tls_port=443,silent=0.0.0.0:9,request=00,response=00";

/// `acceptance_probe.rs`: what the acceptance kernel's client-mode probe resolves, fetches and
/// expects, from `CLEAN_SLATE_NET_PROBE`
/// (`name=n,ipv4=a.b.c.d,ttl=s,tls_port=p,silent=a.b.c.d:p,request=<hex>,response=<hex>`).
/// Read only by the acceptance kernel.
fn emit_acceptance_probe(out_dir: &Path) {
    println!("cargo::rerun-if-env-changed=CLEAN_SLATE_NET_PROBE");
    let code = if any_feature_enabled(&[NET_ACCEPTANCE_FEATURE]) {
        // Clippy and the kernel host tests build this feature set without the lane; their probe
        // names a reserved name (RFC 2606) that nothing answers.
        let spec = env::var("CLEAN_SLATE_NET_PROBE")
            .ok()
            .filter(|spec| !spec.trim().is_empty())
            .unwrap_or_else(|| PLACEHOLDER_ACCEPTANCE_PROBE.to_string());
        acceptance_probe_code(spec.trim())
            .unwrap_or_else(|err| panic!("CLEAN_SLATE_NET_PROBE={spec:?}: {err}"))
    } else {
        String::new()
    };
    std::fs::write(out_dir.join("acceptance_probe.rs"), code).expect("write acceptance_probe.rs");
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err(format!("odd-length hex {text:?}"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| format!("bad hex {text:?}")))
        .collect()
}

fn acceptance_probe_code(spec: &str) -> Result<String, String> {
    let (mut name, mut ipv4, mut ttl, mut tls_port, mut silent) = (None, None, None, None, None);
    let (mut request, mut response) = (None, None);
    for field in spec.split(',').map(str::trim) {
        let (key, value) = field
            .split_once('=')
            .ok_or(format!("bad field {field:?}"))?;
        match key {
            "name" => name = Some(value.to_string()),
            "ipv4" => ipv4 = Some(parse_ipv4(value)?),
            "ttl" => ttl = Some(value.parse::<u32>().map_err(|_| "bad ttl")?),
            "tls_port" => tls_port = Some(value.parse::<u16>().map_err(|_| "bad tls_port")?),
            "silent" => {
                let (addr, port) = value.split_once(':').ok_or("silent needs a:b:c:d:port")?;
                silent = Some((
                    parse_ipv4(addr)?,
                    port.parse::<u16>().map_err(|_| "bad silent port")?,
                ));
            }
            "request" => request = Some(parse_hex(value)?),
            "response" => response = Some(parse_hex(value)?),
            other => return Err(format!("unknown field {other:?}")),
        }
    }
    let missing = |what: &str| format!("missing {what}");
    let name = name.ok_or_else(|| missing("name"))?;
    let (silent_addr, silent_port) = silent.ok_or_else(|| missing("silent"))?;
    Ok(format!(
        "pub(super) const PROBE_NAME: &[u8] = {name:?}.as_bytes();\n\
         pub(super) const PROBE_IPV4: [u8; 4] = {:?};\n\
         pub(super) const PROBE_TTL: u32 = {};\n\
         pub(super) const PROBE_TLS_PORT: u16 = {};\n\
         pub(super) const PROBE_SILENT: ([u8; 4], u16) = ({silent_addr:?}, {silent_port});\n\
         pub(super) const PROBE_REQUEST: &[u8] = &{:?};\n\
         pub(super) const PROBE_RESPONSE: &[u8] = &{:?};\n",
        ipv4.ok_or_else(|| missing("ipv4"))?,
        ttl.ok_or_else(|| missing("ttl"))?,
        tls_port.ok_or_else(|| missing("tls_port"))?,
        request.ok_or_else(|| missing("request"))?,
        response.ok_or_else(|| missing("response"))?,
    ))
}

fn parse_ipv4(text: &str) -> Result<[u8; 4], String> {
    let octets: Vec<u8> = text
        .split('.')
        .map(|part| {
            part.parse::<u8>()
                .map_err(|_| format!("bad IPv4 address {text:?}"))
        })
        .collect::<Result<_, _>>()?;
    octets
        .try_into()
        .map_err(|_| format!("bad IPv4 address {text:?}"))
}

/// `dns=[tcp:]a.b.c.d[:port]` as `(address, port)`, and whether `tcp:` asked for DNS over
/// TCP (#355).
fn parse_dns(value: &str) -> Result<(([u8; 4], u16), bool), String> {
    let (value, tcp) = match value.strip_prefix("tcp:") {
        Some(rest) => (rest, true),
        None => (value, false),
    };
    Ok((parse_dns_addr(value)?, tcp))
}

fn parse_dns_addr(value: &str) -> Result<([u8; 4], u16), String> {
    let (addr, port) = match value.split_once(':') {
        Some((addr, port)) => (addr, port.parse::<u16>().map_err(|_| "bad dns port")?),
        None => (value, 53),
    };
    Ok((parse_ipv4(addr)?, port))
}

fn dns_code(dns: Option<([u8; 4], u16)>) -> String {
    dns.map_or("None".to_string(), |(a, p)| {
        format!("Some(SocketAddrV4::new(Ipv4Addr::new({a:?}), {p}))")
    })
}

fn dns_tcp_suffix(dns: Option<(([u8; 4], u16), bool)>) -> &'static str {
    match dns {
        Some((_, true)) => ".with_dns_over_tcp()",
        _ => "",
    }
}

/// Rust for a `NetworkConfig::new_dhcp` call from `CLEAN_SLATE_NET_DHCP` (see
/// [`emit_network_launch_inputs`]).
fn dhcp_network_code(spec: &str) -> Result<String, String> {
    let mut fields = spec.split(',').map(str::trim);
    match fields.next() {
        Some("on" | "1") => {}
        _ => return Err("must start with `on`".to_string()),
    }
    let (mut dns, mut tls_name, mut max_lease) = (None, String::new(), 0u16);
    for field in fields {
        let (key, value) = field
            .split_once('=')
            .ok_or(format!("bad field {field:?}"))?;
        match key {
            "dns" => dns = Some(parse_dns(value)?),
            "tls_name" => tls_name = value.to_string(),
            "max_lease" => {
                max_lease = value
                    .parse()
                    .ok()
                    .filter(|&secs| secs >= 4)
                    .ok_or("max_lease must be 4..=65535 seconds")?
            }
            other => return Err(format!("unknown field {other:?}")),
        }
    }
    Ok(format!(
        "NetworkConfig::new_dhcp({}, {tls_name:?}){}.with_dhcp_max_lease_secs({max_lease})",
        dns_code(dns.map(|(addr, _)| addr)),
        dns_tcp_suffix(dns)
    ))
}

/// Rust for a `NetworkConfig::new_static` call from `CLEAN_SLATE_NET_STATIC` (see
/// [`emit_network_launch_inputs`]). The service checks the result again at launch.
fn static_network_code(spec: &str) -> Result<String, String> {
    let mut fields = spec.split(',').map(str::trim);
    let local = fields.next().ok_or("missing local/prefix")?;
    let (local, prefix) = local.split_once('/').ok_or("local address needs /prefix")?;
    let local = parse_ipv4(local)?;
    let prefix: u8 = prefix
        .parse()
        .ok()
        .filter(|&p| (1..=32).contains(&p))
        .ok_or("prefix must be 1..=32")?;
    let (mut gateway, mut gateway_mac, mut dns, mut tls_name) = (None, None, None, String::new());
    for field in fields {
        let (key, value) = field
            .split_once('=')
            .ok_or(format!("bad field {field:?}"))?;
        match key {
            "gw" => gateway = Some(parse_ipv4(value)?),
            "gw_mac" => {
                let octets: Vec<u8> = value
                    .split(':')
                    .map(|part| u8::from_str_radix(part, 16).map_err(|_| "bad gw_mac"))
                    .collect::<Result<_, _>>()?;
                let octets: [u8; 6] = octets.try_into().map_err(|_| "bad gw_mac")?;
                gateway_mac = Some(octets);
            }
            "dns" => dns = Some(parse_dns(value)?),
            "tls_name" => tls_name = value.to_string(),
            other => return Err(format!("unknown field {other:?}")),
        }
    }
    let gateway = gateway.map_or("None".to_string(), |g| {
        format!("Some(Ipv4Addr::new({g:?}))")
    });
    let gateway_mac =
        gateway_mac.map_or("None".to_string(), |m| format!("Some(MacAddr::new({m:?}))"));
    let tcp = dns_tcp_suffix(dns);
    let dns = dns_code(dns.map(|(addr, _)| addr));
    Ok(format!(
        "NetworkConfig::new_static(Ipv4Route {{ local: Ipv4Addr::new({local:?}), prefix_len: {prefix}, gateway: {gateway} }}, {gateway_mac}, {dns}, {tls_name:?}){tcp}"
    ))
}

fn main() {
    emit_wall_clock_floor();
    emit_network_launch_inputs();
    let system_init = emit_system_init_cfg();
    emit_boot_tail_cfgs(system_init);
    emit_linux_cfgs(system_init);
    let desktop = emit_desktop_cfg(system_init);
    emit_desktop_snapshot_cfg();
    let userspace_arm = emit_userspace_dispatch_cfgs();
    emit_fixture_spawn_cfg(userspace_arm);
    emit_power_selftest_cfg();
    emit_selftest_timer_wait_cfg();
    emit_bump_allocator_cfg();
    emit_userspace_spawn_cfg();
    if emit_native_spawn_cfg(system_init) {
        embed_userspace_image("hello_userspace.bin", "clean-slate-hello-userspace", true);
    }
    if env::var("CARGO_FEATURE_M10_SPAWN_SELF_TEST").is_ok() {
        embed_userspace_image(
            "spawn_probe_userspace.bin",
            "clean-slate-spawn-probe-userspace",
            true,
        );
    }
    // Init, the audit service and the console service are embedded only in the build that
    // launches them.
    if system_init {
        // #441: a kernel with the Linux personality embeds the init that knows the BusyBox rows.
        let init = if linux_personality() {
            "clean-slate-supervisor-init-linux"
        } else {
            "clean-slate-supervisor-init"
        };
        embed_userspace_image("init_userspace.bin", init, true);
        embed_userspace_image("audit_userspace.bin", "clean-slate-audit-userspace", true);
        embed_userspace_image(
            "console_userspace.bin",
            "clean-slate-console-userspace",
            true,
        );
    }
    let m6_fixture_self_test = env::var("CARGO_FEATURE_M6_PROCESS_CONTROL_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_DELEGATION_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_REVOCATION_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_AUDIT_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_FIXTURE_SMOKE_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_OBJECT_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M6_CAPABILITIES_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M7_NET_CAPS_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M10_PORT_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M10_SHARED_BUFFER_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M10_NATIVE_MEMORY_SELF_TEST").is_ok()
        || env::var("CARGO_FEATURE_M10_CLOCK_SELF_TEST").is_ok();
    if env::var("CARGO_FEATURE_M4_SUPERVISOR_SELF_TEST").is_ok() {
        embed_userspace_image(
            "supervisor_userspace.bin",
            "clean-slate-supervisor-userspace",
            true,
        );
    }
    if env::var("CARGO_FEATURE_M4_RECOVERY_SELF_TEST").is_ok() {
        embed_userspace_image(
            "recovery_userspace.bin",
            "clean-slate-supervisor-recovery-userspace",
            true,
        );
    }
    // Storage and network ship in every kernel. The fixture image stays behind its self-tests.
    embed_userspace_image(
        "storage_userspace.bin",
        "clean-slate-storage-userspace",
        true,
    );
    if env::var("CARGO_FEATURE_M10_STORAGE_SELF_TEST").is_ok() {
        embed_userspace_image(
            "storage_probe_userspace.bin",
            "clean-slate-storage-probe-userspace",
            true,
        );
    }
    if env::var("CARGO_FEATURE_M10_NET_CLIENT_SELF_TEST").is_ok() {
        embed_userspace_image(
            "net_probe_userspace.bin",
            "clean-slate-net-probe-userspace",
            true,
        );
    }
    if m6_fixture_self_test {
        embed_userspace_image(
            "m6_fixture_userspace.bin",
            "clean-slate-m6-fixture-userspace",
            true,
        );
    }
    embed_userspace_image(
        "network_userspace.bin",
        "clean-slate-network-userspace",
        true,
    );
    if linux_rootfs_compiled(system_init) {
        embed_m9_rootfs_image();
    }
    if desktop {
        for (raw_name, bin_name) in [
            (
                "compositor_userspace.bin",
                "clean-slate-compositor-userspace",
            ),
            (
                "desktop_shell_userspace.bin",
                "clean-slate-desktop-shell-userspace",
            ),
            (
                "playground_userspace.bin",
                "clean-slate-playground-userspace",
            ),
            ("terminal_userspace.bin", "clean-slate-terminal-userspace"),
            ("monitor_userspace.bin", "clean-slate-monitor-userspace"),
            ("documents_userspace.bin", "clean-slate-documents-userspace"),
            ("nsh_userspace.bin", "clean-slate-nsh-userspace"),
        ] {
            embed_userspace_image(raw_name, bin_name, true);
        }
    }
}

fn embed_m9_rootfs_image() {
    use clean_slate_rootfs::{pack, Manifest};

    const BUSYBOX_SHA256: &str = "7ba56acec9fb89deace4ebfab6f4baaa8d1b778754b8f7ae3dbd7cf7990fe380";
    // Keep in sync with `xtask/src/m9_fixture.rs` (`cargo xtask verify-m9-fixture`).
    const ROOTFS_IMAGE_SHA256: &str =
        "03bd40c0f1f7ae56551f597d5f2b33672cc9d1617e13c22360866236aa367a5d";

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let fixture_dir = manifest_dir
        .join("..")
        .join("fixtures")
        .join("busybox")
        .join("frozen");
    let busybox_path = fixture_dir.join("busybox");
    let manifest_path = fixture_dir.join("rootfs.toml");
    let busybox_bytes = fs::read(&busybox_path).expect("read frozen busybox for m9-rootfs embed");
    let actual_hash = hex_sha256(&busybox_bytes);
    if actual_hash != BUSYBOX_SHA256 {
        panic!(
            "BusyBox SHA-256 drift: expected {BUSYBOX_SHA256}, got {actual_hash} ({})",
            busybox_path.display()
        );
    }

    let manifest_toml =
        fs::read_to_string(&manifest_path).expect("read fixtures/busybox/frozen/rootfs.toml");
    let manifest =
        Manifest::parse_toml(&manifest_toml).expect("parse fixtures/busybox/frozen/rootfs.toml");
    let image = pack(&manifest, |source| {
        let rel = source
            .file_name()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "source"))?;
        fs::read(fixture_dir.join(rel))
    })
    .expect("pack m9 rootfs image");
    let image_hash = hex_sha256(&image);
    if image_hash != ROOTFS_IMAGE_SHA256 {
        panic!("M9 rootfs image SHA-256 drift: expected {ROOTFS_IMAGE_SHA256}, got {image_hash}");
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_path = out_dir.join("m9-rootfs.img");
    fs::write(&out_path, &image).expect("write m9-rootfs.img");
    fs::write(
        out_dir.join("m9_fixture_pins.rs"),
        format!(
            "const BUSYBOX_SHA256: &str = {BUSYBOX_SHA256:?};\n\
             const BUSYBOX_BYTES: usize = {};\n\
             const BUSYBOX_CRC32: u32 = {:#010x};\n\
             const ROOTFS_IMAGE_SHA256: &str = {ROOTFS_IMAGE_SHA256:?};\n",
            busybox_bytes.len(),
            clean_slate_rootfs::crc32(&busybox_bytes),
        ),
    )
    .expect("write m9_fixture_pins.rs");

    let commands_path = fixture_dir.join("commands.toml");
    let commands_toml = fs::read_to_string(&commands_path).expect("read commands.toml");
    let matrix = clean_slate_rootfs::commands::CommandMatrix::parse_toml(&commands_toml)
        .unwrap_or_else(|e| panic!("parse fixtures/busybox/frozen/commands.toml: {e}"));
    if matrix.busybox_sha256 != BUSYBOX_SHA256 {
        panic!("commands.toml busybox_sha256 does not match the pinned BusyBox");
    }
    let mut generated = String::from("const M9_COMMAND_MATRIX: &[MatrixCommand] = &[\n");
    for spec in &matrix.commands {
        let stage = match (&spec.stage_path, &spec.stage_body) {
            (Some(path), Some(body)) => format!(
                "Some(({}, {}))",
                byte_string_literal(path.as_bytes()),
                byte_string_literal(body)
            ),
            _ => "None".to_string(),
        };
        let optional = |bytes: &Option<Vec<u8>>| match bytes {
            Some(bytes) => format!("Some({})", byte_string_literal(bytes)),
            None => "None".to_string(),
        };
        let contains: Vec<String> = spec
            .stdout_contains
            .iter()
            .map(|needle| byte_string_literal(needle))
            .collect();
        generated.push_str(&format!(
            "    MatrixCommand {{ name: {:?}, invocation: {}, exit_status: {}, stdout: {}, \
             stdout_prefix: {}, stdout_contains: &[{}], stage: {stage} }},\n",
            spec.name,
            byte_string_literal(spec.invocation().as_bytes()),
            spec.exit_status,
            optional(&spec.stdout),
            optional(&spec.stdout_prefix),
            contains.join(", "),
        ));
    }
    generated.push_str("];\n");
    fs::write(out_dir.join("m9_command_matrix.rs"), generated).expect("write m9_command_matrix.rs");

    println!("cargo:rerun-if-changed={}", busybox_path.display());
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    println!("cargo:rerun-if-changed={}", commands_path.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("build.rs").display()
    );
}

fn byte_string_literal(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes {
        out.extend(std::ascii::escape_default(*byte).map(char::from));
    }
    out.push('"');
    out
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{:02x}", b);
    }
    hex
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Package and `-Z build-std` set for an embedded userspace bin.
/// Storage and network are not the supervisor package, and they need `alloc`, as do the
/// desktop shell, playground, terminal and native shell, which run on the runtime heap (#356).
fn userspace_embed_recipe(bin_name: &str) -> (&'static str, &'static str) {
    match bin_name {
        "clean-slate-supervisor-userspace"
        | "clean-slate-supervisor-recovery-userspace"
        | "clean-slate-supervisor-init"
        | "clean-slate-supervisor-init-linux"
        | "clean-slate-audit-userspace"
        | "clean-slate-m6-fixture-userspace" => {
            ("clean-slate-supervisor", "core,compiler_builtins")
        }
        "clean-slate-console-userspace" => ("clean-slate-console", "core,compiler_builtins"),
        "clean-slate-storage-probe-userspace" => {
            ("clean-slate-storage-probe", "core,compiler_builtins")
        }
        "clean-slate-net-probe-userspace" => ("clean-slate-net-probe", "core,compiler_builtins"),
        "clean-slate-hello-userspace" | "clean-slate-spawn-probe-userspace" => {
            ("clean-slate-programs", "core,compiler_builtins")
        }
        "clean-slate-storage-userspace" => ("clean-slate-store", "core,alloc,compiler_builtins"),
        "clean-slate-network-userspace" => {
            ("clean-slate-net-service", "core,alloc,compiler_builtins")
        }
        "clean-slate-compositor-userspace" => ("clean-slate-compositor", "core,compiler_builtins"),
        "clean-slate-desktop-shell-userspace" => {
            ("clean-slate-desktop-shell", "core,alloc,compiler_builtins")
        }
        "clean-slate-playground-userspace" => {
            ("clean-slate-playground", "core,alloc,compiler_builtins")
        }
        "clean-slate-terminal-userspace" => {
            ("clean-slate-terminal", "core,alloc,compiler_builtins")
        }
        "clean-slate-monitor-userspace" => ("clean-slate-monitor", "core,compiler_builtins"),
        "clean-slate-documents-userspace" => {
            ("clean-slate-documents", "core,alloc,compiler_builtins")
        }
        "clean-slate-nsh-userspace" => ("clean-slate-nsh", "core,alloc,compiler_builtins"),
        _ => panic!("unexpected userspace bin {bin_name}"),
    }
}

fn embed_userspace_image(raw_name: &str, bin_name: &str, record_entry_offset: bool) {
    let target_dir = "target";
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let profile = env::var("PROFILE").expect("PROFILE");
    let elf = userspace_elf(&manifest_dir, target_dir, &profile, bin_name);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let raw_image = out_dir.join(raw_name);

    if !elf.is_file() {
        let (package, build_std) = userspace_embed_recipe(bin_name);
        let features = if bin_name == "clean-slate-supervisor-init-linux" {
            "userspace,linux-personality"
        } else {
            "userspace"
        };
        // When neither copy exists `userspace_elf` returns the release path, which is
        // what the cargo line below builds.
        panic!(
            "missing userspace ELF at {}; run `cargo xtask build`, or:\n  \
             RUSTC_BOOTSTRAP=1 cargo build -p {package} \
             --bin {bin_name} --features {features} \
             --target x86_64-unknown-none -Z build-std={build_std} --release",
            elf.display(),
        );
    }

    // Say which file went in, so a lane result can be traced to the program it tested.
    // Every build logs it; a non-release copy is also a cargo warning, since `xtask`
    // never makes one and it is probably stale.
    println!("embedding userspace ELF {}", elf.display());
    if elf.parent().and_then(Path::file_name) != Some("release".as_ref()) {
        println!(
            "cargo:warning=embedding non-release userspace ELF {} (no release copy found)",
            elf.display()
        );
        // Rebuild once the release copy appears, so it replaces this one.
        let release_elf = elf
            .parent()
            .and_then(Path::parent)
            .map(|base| base.join("release").join(bin_name));
        if let Some(release_elf) = release_elf {
            println!("cargo:rerun-if-changed={}", release_elf.display());
        }
    }

    let elf_bytes = fs::read(&elf).expect("failed to read userspace ELF");
    let load_base = userspace_map_base(raw_name);
    let (image, plan, image_base) = materialize_elf_image(&elf_bytes, load_base, raw_name)
        .unwrap_or_else(|message| {
            panic!(
                "failed to materialize userspace ELF {}: {message}",
                elf.display()
            )
        });

    fs::write(&raw_image, &image).expect("failed to write materialized userspace image");

    if record_entry_offset {
        let entry_offset = plan
            .entry
            .checked_sub(image_base)
            .expect("ELF entry point was below the image base");
        let mapped_pages = plan
            .total_mapped_pages(4096)
            .expect("mapped page derivation failed") as usize;
        let (generated_file, prefix) = match raw_name {
            "supervisor_userspace.bin" => ("supervisor_userspace_entry.rs", "SUPERVISOR_USERSPACE"),
            "recovery_userspace.bin" => ("recovery_userspace_entry.rs", "RECOVERY_SUPERVISOR"),
            "init_userspace.bin" => ("init_userspace_entry.rs", "INIT_USERSPACE"),
            "audit_userspace.bin" => ("audit_userspace_entry.rs", "AUDIT_USERSPACE"),
            "console_userspace.bin" => ("console_userspace_entry.rs", "CONSOLE_USERSPACE"),
            "storage_userspace.bin" => ("storage_userspace_entry.rs", "STORAGE_USERSPACE"),
            "storage_probe_userspace.bin" => (
                "storage_probe_userspace_entry.rs",
                "STORAGE_PROBE_USERSPACE",
            ),
            "net_probe_userspace.bin" => ("net_probe_userspace_entry.rs", "NET_PROBE_USERSPACE"),
            "hello_userspace.bin" => ("hello_userspace_entry.rs", "HELLO_USERSPACE"),
            "spawn_probe_userspace.bin" => {
                ("spawn_probe_userspace_entry.rs", "SPAWN_PROBE_USERSPACE")
            }
            "m6_fixture_userspace.bin" => ("m6_fixture_userspace_entry.rs", "M6_FIXTURE_USERSPACE"),
            "network_userspace.bin" => ("network_userspace_entry.rs", "NETWORK_USERSPACE"),
            "compositor_userspace.bin" => ("compositor_userspace_entry.rs", "COMPOSITOR_USERSPACE"),
            "desktop_shell_userspace.bin" => (
                "desktop_shell_userspace_entry.rs",
                "DESKTOP_SHELL_USERSPACE",
            ),
            "playground_userspace.bin" => ("playground_userspace_entry.rs", "PLAYGROUND_USERSPACE"),
            "terminal_userspace.bin" => ("terminal_userspace_entry.rs", "TERMINAL_USERSPACE"),
            "monitor_userspace.bin" => ("monitor_userspace_entry.rs", "MONITOR_USERSPACE"),
            "documents_userspace.bin" => ("documents_userspace_entry.rs", "DOCUMENTS_USERSPACE"),
            "nsh_userspace.bin" => ("nsh_userspace_entry.rs", "NSH_USERSPACE"),
            _ => panic!("unexpected userspace image {raw_name}"),
        };
        let generated = out_dir.join(generated_file);
        fs::write(
            &generated,
            format_segment_metadata(
                prefix,
                entry_offset,
                mapped_pages,
                image_base,
                load_base,
                &plan,
            ),
        )
        .expect("failed to write userspace_entry metadata");
    }

    println!("cargo:rerun-if-changed={}", elf.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("build.rs").display()
    );
}

/// Only the desktop launches read `IMAGE_BASE`, so only their metadata has it. Every launch
/// takes the segment count from `SEGMENTS`.
fn emits_image_base(prefix: &str) -> bool {
    matches!(
        prefix,
        "COMPOSITOR_USERSPACE"
            | "DESKTOP_SHELL_USERSPACE"
            | "PLAYGROUND_USERSPACE"
            | "TERMINAL_USERSPACE"
            | "MONITOR_USERSPACE"
            | "DOCUMENTS_USERSPACE"
            | "NSH_USERSPACE"
    )
}

fn format_segment_metadata(
    prefix: &str,
    entry_offset: u64,
    mapped_pages: usize,
    image_base: u64,
    load_base: u64,
    plan: &LoadPlan,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "pub(super) const {prefix}_ENTRY_OFFSET: u64 = {entry_offset};\n"
    ));
    out.push_str(&format!(
        "pub(super) const {prefix}_MAPPED_CODE_PAGES: usize = {mapped_pages};\n"
    ));
    if emits_image_base(prefix) {
        out.push_str(&format!(
            "pub(super) const {prefix}_IMAGE_BASE: u64 = {image_base:#x};\n"
        ));
    }
    out.push_str(&format!(
        "pub(super) const {prefix}_RELOCATED_BASE: u64 = {load_base:#x};\n"
    ));
    out.push_str(&format!(
        "pub(super) static {prefix}_SEGMENTS: [crate::mm::image_loader::EmbeddedSegment; {}] = [\n",
        plan.segment_count
    ));
    for segment in plan.iter_segments() {
        let offset_from_base = segment
            .vaddr
            .checked_sub(image_base)
            .expect("segment vaddr below image base");
        let file_offset = offset_from_base; // sparse file-backed blob layout
        let flags = perm_bits(segment.perms);
        out.push_str(&format!(
            "    crate::mm::image_loader::EmbeddedSegment {{ offset_from_base: {offset_from_base}, filesz: {}, memsz: {}, file_offset: {file_offset}, flags: {flags} }},\n",
            segment.filesz, segment.memsz
        ));
    }
    out.push_str("];\n");
    out
}

fn perm_bits(perms: SegmentPermissions) -> u8 {
    let mut flags = 0u8;
    if perms.read {
        flags |= PF_R as u8;
    }
    if perms.write {
        flags |= PF_W as u8;
    }
    if perms.execute {
        flags |= PF_X as u8;
    }
    flags
}

/// Address the kernel maps `raw_name` at.
///
/// Desktop images are mapped at [`clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE`].
/// Every other embedded image is mapped at [`USERSPACE_IMAGE_LOAD_BASE`]. The generated
/// `{prefix}_RELOCATED_BASE` is asserted against those constants where the kernel maps the
/// image, so a name missing from this list fails that build.
fn userspace_map_base(raw_name: &str) -> u64 {
    match raw_name {
        "compositor_userspace.bin"
        | "desktop_shell_userspace.bin"
        | "playground_userspace.bin"
        | "terminal_userspace.bin"
        | "monitor_userspace.bin"
        | "documents_userspace.bin"
        | "nsh_userspace.bin" => clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE,
        _ => USERSPACE_IMAGE_LOAD_BASE,
    }
}

/// Emit only file-backed PT_LOAD bytes (never `p_memsz` zero-fill) plus a validated plan.
///
/// `load_base` is the address the kernel maps the image at. `R_X86_64_RELATIVE` addends are
/// rewritten from the ELF link base to that address.
fn materialize_elf_image(
    elf: &[u8],
    load_base: u64,
    image_name: &str,
) -> Result<(Vec<u8>, LoadPlan, u64), String> {
    let policy = LoadPlanPolicy::native_x86_64();
    let plan =
        parse_load_plan(elf, &policy).map_err(|err| format!("load-plan validation: {err:?}"))?;
    let image_base = plan
        .image_base()
        .ok_or_else(|| "ELF had no PT_LOAD segments".to_string())?;
    // The kernel maps a desktop image at its link address and requires that address to be
    // `DESKTOP_IMAGE_BASE`. Relocating to the constant while the ELF is linked elsewhere would
    // aim every pointer at the wrong pages.
    if load_base == clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE && image_base != load_base {
        return Err(format!(
            "{image_name}: link base {image_base:#x} does not match DESKTOP_IMAGE_BASE {load_base:#x}"
        ));
    }
    let image_span = image_virtual_span(&plan, image_base)?;

    let mut image_end = image_base;
    for segment in plan.iter_segments() {
        if segment.filesz == 0 {
            continue;
        }
        let end = segment
            .vaddr
            .checked_add(segment.filesz)
            .ok_or("segment file-backed end overflow")?;
        image_end = image_end.max(end);
    }
    let image_size = usize::try_from(
        image_end
            .checked_sub(image_base)
            .ok_or("image span underflow")?,
    )
    .map_err(|_| "userspace image span exceeded addressable size")?;
    let mut image = vec![0u8; image_size];

    for segment in plan.iter_segments() {
        if segment.filesz == 0 {
            continue;
        }
        let dest_start = usize::try_from(
            segment
                .vaddr
                .checked_sub(image_base)
                .ok_or("segment virtual address underflow")?,
        )
        .map_err(|_| "segment virtual address underflow")?;
        let dest_end = dest_start
            .checked_add(usize::try_from(segment.filesz).map_err(|_| "filesz too large")?)
            .ok_or("segment file copy overflow")?;
        if dest_end > image.len() {
            return Err("segment file range exceeded materialized image".into());
        }
        let src_start =
            usize::try_from(segment.file_offset).map_err(|_| "file offset too large")?;
        let src_end = src_start
            .checked_add(usize::try_from(segment.filesz).map_err(|_| "filesz too large")?)
            .ok_or("segment file read overflow")?;
        if src_end > elf.len() {
            return Err("segment file range exceeded ELF file".into());
        }
        image[dest_start..dest_end].copy_from_slice(&elf[src_start..src_end]);
    }

    apply_rela_dyn(
        elf, &mut image, image_base, load_base, image_span, image_name,
    )?;
    Ok((image, plan, image_base))
}

/// Bytes from the link base through the last PT_LOAD byte, including BSS (`p_memsz`).
fn image_virtual_span(plan: &LoadPlan, image_base: u64) -> Result<u64, String> {
    let mut virtual_end = image_base;
    for segment in plan.iter_segments() {
        if segment.memsz == 0 {
            continue;
        }
        let end = segment
            .vaddr
            .checked_add(segment.memsz)
            .ok_or("segment memory end overflow")?;
        virtual_end = virtual_end.max(end);
    }
    virtual_end
        .checked_sub(image_base)
        .ok_or_else(|| "image span underflow".to_string())
}

fn apply_rela_dyn(
    elf: &[u8],
    image: &mut [u8],
    link_base: u64,
    load_base: u64,
    image_span: u64,
    image_name: &str,
) -> Result<(), String> {
    let e_shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().map_err(|_| "e_shoff")?);
    let e_shentsize =
        u16::from_le_bytes(elf[0x3a..0x3c].try_into().map_err(|_| "e_shentsize")?) as u64;
    let e_shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().map_err(|_| "e_shnum")?) as u64;
    let e_shstrndx =
        u16::from_le_bytes(elf[0x3e..0x40].try_into().map_err(|_| "e_shstrndx")?) as u64;

    let shstrtab = section_data(elf, e_shoff, e_shentsize, e_shnum, e_shstrndx)?;

    for index in 0..e_shnum {
        let header = section_header(elf, e_shoff, e_shentsize, index)?;
        let name_offset =
            u32::from_le_bytes(header[0..4].try_into().map_err(|_| "sh_name")?) as usize;
        let name = read_cstr(shstrtab, name_offset)?;
        if name != ".rela.dyn" {
            continue;
        }
        let sh_type = u32::from_le_bytes(header[4..8].try_into().map_err(|_| "sh_type")?);
        if sh_type != SHT_RELA {
            return Err(".rela.dyn section had an unexpected type".into());
        }
        let sh_offset = u64::from_le_bytes(header[0x18..0x20].try_into().map_err(|_| "sh_offset")?);
        let sh_size = u64::from_le_bytes(header[0x20..0x28].try_into().map_err(|_| "sh_size")?);
        let sh_entsize =
            u64::from_le_bytes(header[0x38..0x40].try_into().map_err(|_| "sh_entsize")?);
        if sh_entsize != 24 {
            return Err(".rela.dyn entry size was not 24 bytes".into());
        }
        // An addend that does not point inside the image lands outside this window after the
        // rebase. `load_base` is whatever the caller passed; the kernel assert on
        // `{prefix}_RELOCATED_BASE` is what checks that address against the map site.
        let window_end = load_base
            .checked_add(image_span)
            .ok_or_else(|| format!("{image_name}: relocated image span overflowed"))?;
        let count = sh_size / sh_entsize;
        for entry_index in 0..count {
            let entry_offset = sh_offset + entry_index * sh_entsize;
            let entry_end = entry_offset + sh_entsize;
            if entry_end > elf.len() as u64 {
                return Err("relocation entry exceeded ELF bounds".into());
            }
            let entry = &elf[entry_offset as usize..entry_end as usize];
            let r_offset = u64::from_le_bytes(entry[0..8].try_into().map_err(|_| "r_offset")?);
            let r_info = u64::from_le_bytes(entry[8..16].try_into().map_err(|_| "r_info")?);
            let r_addend = i64::from_le_bytes(entry[16..24].try_into().map_err(|_| "r_addend")?);
            let r_type = (r_info & 0xff_ff_ff_ff) as u32;
            match r_type {
                R_X86_64_RELATIVE => {
                    // lld stores absolute virtual addends for this fixed-base PIE link script.
                    let value = (r_addend as u64)
                        .wrapping_sub(link_base)
                        .wrapping_add(load_base);
                    if value < load_base || value >= window_end {
                        return Err(format!(
                            "{image_name}: relocated value {value:#x} at r_offset {r_offset:#x} is outside [{load_base:#x}, {window_end:#x})"
                        ));
                    }
                    write_u64(image, link_base, r_offset, value)?;
                }
                _ => {
                    return Err(format!(
                        "unsupported relocation type {r_type} in .rela.dyn (only R_X86_64_RELATIVE is supported)"
                    ));
                }
            }
        }
        return Ok(());
    }

    Ok(())
}

fn write_u64(image: &mut [u8], load_base: u64, vaddr: u64, value: u64) -> Result<(), String> {
    let offset = usize::try_from(
        vaddr
            .checked_sub(load_base)
            .ok_or("relocation below image base")?,
    )
    .map_err(|_| "relocation virtual address underflow")?;
    let end = offset.checked_add(8).ok_or("relocation write overflow")?;
    if end > image.len() {
        return Err("relocation write exceeded file-backed image (BSS targets are unsupported at embed time)".into());
    }
    image[offset..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn section_header(elf: &[u8], shoff: u64, shentsize: u64, index: u64) -> Result<&[u8], String> {
    let start = shoff + index * shentsize;
    let end = start + shentsize;
    if end > elf.len() as u64 {
        return Err("section header exceeded ELF bounds".into());
    }
    Ok(&elf[start as usize..end as usize])
}

fn section_data(
    elf: &[u8],
    shoff: u64,
    shentsize: u64,
    _shnum: u64,
    index: u64,
) -> Result<&[u8], String> {
    let header = section_header(elf, shoff, shentsize, index)?;
    let sh_offset = u64::from_le_bytes(header[0x18..0x20].try_into().map_err(|_| "sh_offset")?);
    let sh_size = u64::from_le_bytes(header[0x20..0x28].try_into().map_err(|_| "sh_size")?);
    let start = sh_offset as usize;
    let end = start
        .checked_add(sh_size as usize)
        .ok_or("section data overflow")?;
    if end > elf.len() {
        return Err("section data exceeded ELF bounds".into());
    }
    Ok(&elf[start..end])
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&str, String> {
    if offset >= table.len() {
        return Err("section name offset exceeded string table".into());
    }
    let tail = &table[offset..];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("section name was not NUL-terminated")?;
    std::str::from_utf8(&tail[..end]).map_err(|_| "section name was not valid UTF-8".into())
}

/// `xtask` builds every embedded program `--release`, so the release copy wins. The active
/// profile's copy is only a fallback for a hand-built tree with no release copy (#245); a
/// stray debug build must never shadow the one `xtask` just made. When neither exists this
/// returns the release path, which the caller names in its "missing" message.
fn userspace_elf(manifest_dir: &Path, target_dir: &str, profile: &str, bin_name: &str) -> PathBuf {
    let base = manifest_dir
        .join("..")
        .join(target_dir)
        .join("x86_64-unknown-none");
    for profile in ["release", profile] {
        let candidate = base.join(profile).join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
        if env::consts::OS == "windows" {
            let mut with_exe = candidate.clone();
            with_exe.set_extension("exe");
            if with_exe.is_file() {
                return with_exe;
            }
        }
    }
    base.join("release").join(bin_name)
}
