//! Built-in supervised service images launched through production M3 process APIs.
//!
//! Launches can run on a per-thread kernel stack (for example while another
//! userspace process exits through the `USER_TEST_VECTOR` handler), so the
//! per-image launch bodies are kept in separate non-inlined functions: the
//! `ProcessAddressSpace` and `Process` values they move around are large and
//! must not be stacked on top of each other.

use crate::mm::frame_allocator::PageAllocator;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
use crate::mm::PAGE_SIZE;
#[cfg(any(
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service"
))]
include!(concat!(
    env!("OUT_DIR"),
    "/storage_probe_userspace_entry.rs"
));
#[cfg(any(
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service"
))]
const STORAGE_PROBE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/storage_probe_userspace.bin"));
/// The probe's stack holds a directory table and a 4.5 KiB read.
#[cfg(any(
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service"
))]
const STORAGE_PROBE_STACK_PAGES: u64 = 8;
#[cfg(any(
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service"
))]
const _: () = assert!(STORAGE_PROBE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(any(
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service"
))]
const _: () = assert!(
    // The bootstrap page sits 1 MiB above the code address.
    STORAGE_PROBE_USERSPACE_MAPPED_CODE_PAGES < 256
        && STORAGE_PROBE_USERSPACE_MAPPED_CODE_PAGES + (STORAGE_PROBE_STACK_PAGES as usize)
            < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(clean_slate_userspace_selftest = "m10-net")]
include!(concat!(env!("OUT_DIR"), "/net_probe_userspace_entry.rs"));
#[cfg(clean_slate_userspace_selftest = "m10-net")]
const NET_PROBE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/net_probe_userspace.bin"));
/// The probe's stack holds a 4 KiB receive buffer and the request frames.
#[cfg(clean_slate_userspace_selftest = "m10-net")]
const NET_PROBE_STACK_PAGES: u64 = 8;
#[cfg(clean_slate_userspace_selftest = "m10-net")]
const _: () = assert!(NET_PROBE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_userspace_selftest = "m10-net")]
const _: () = assert!(
    // The bootstrap page sits 1 MiB above the code address.
    NET_PROBE_USERSPACE_MAPPED_CODE_PAGES < 256
        && NET_PROBE_USERSPACE_MAPPED_CODE_PAGES + (NET_PROBE_STACK_PAGES as usize)
            < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(clean_slate_native_spawn)]
include!(concat!(env!("OUT_DIR"), "/hello_userspace_entry.rs"));
#[cfg(clean_slate_native_spawn)]
const HELLO_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/hello_userspace.bin"));
#[cfg(clean_slate_native_spawn)]
const _: () = assert!(HELLO_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_native_spawn)]
const _: () = assert!(
    // The launch page sits 1 MiB above the code address.
    HELLO_USERSPACE_MAPPED_CODE_PAGES < 256
        && HELLO_USERSPACE_MAPPED_CODE_PAGES
            + (clean_slate_service_fixtures::native_programs::HELLO_PROGRAM.stack_pages as usize)
            < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(clean_slate_native_spawn)]
include!(concat!(env!("OUT_DIR"), "/hostile_userspace_entry.rs"));
#[cfg(clean_slate_native_spawn)]
const HOSTILE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/hostile_userspace.bin"));
#[cfg(clean_slate_native_spawn)]
const _: () = assert!(HOSTILE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_native_spawn)]
const _: () = assert!(
    // The launch page sits 1 MiB above the code address.
    HOSTILE_USERSPACE_MAPPED_CODE_PAGES < 256
        && HOSTILE_USERSPACE_MAPPED_CODE_PAGES
            + (clean_slate_service_fixtures::native_programs::HOSTILE_PROGRAM.stack_pages as usize)
            < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
include!(concat!(env!("OUT_DIR"), "/spawn_probe_userspace_entry.rs"));
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
const SPAWN_PROBE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/spawn_probe_userspace.bin"));
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
const SPAWN_PROBE_STACK_PAGES: u64 = 4;
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
const _: () = assert!(SPAWN_PROBE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
const _: () = assert!(
    SPAWN_PROBE_USERSPACE_MAPPED_CODE_PAGES < 256
        && SPAWN_PROBE_USERSPACE_MAPPED_CODE_PAGES + (SPAWN_PROBE_STACK_PAGES as usize)
            < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(clean_slate_system_init)]
include!(concat!(env!("OUT_DIR"), "/console_userspace_entry.rs"));
#[cfg(clean_slate_system_init)]
const CONSOLE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/console_userspace.bin"));
#[cfg(clean_slate_system_init)]
const CONSOLE_STACK_PAGES: u64 = 4;
#[cfg(clean_slate_system_init)]
const _: () = assert!(CONSOLE_USERSPACE_MAPPED_CODE_PAGES <= INIT_MAX_CODE_PAGES);
#[cfg(clean_slate_system_init)]
const _: () = assert!(CONSOLE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_system_init)]
const _: () = assert!(
    CONSOLE_USERSPACE_MAPPED_CODE_PAGES + (CONSOLE_STACK_PAGES as usize)
        < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);

#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
use clean_slate_service_fixtures::m6_fixture::{
    M6_FIXTURE_BOOTSTRAP_ADDRESS, M6_FIXTURE_BOOTSTRAP_BYTES,
};
use clean_slate_service_fixtures::manifest::{Grant, ServiceSpec};
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
use clean_slate_service_fixtures::{
    NetworkProbe, NetworkServiceBootstrap, NetworkServiceLaunch, NETWORK_SERVICE_BOOTSTRAP_ADDRESS,
    NETWORK_SERVICE_ID, NETWORK_SERVICE_LAUNCH_OFFSET, NETWORK_SERVICE_TRUST_ADDRESS,
    NETWORK_UNAUTHORIZED_SERVICE_ID,
};
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
use clean_slate_service_fixtures::{
    StorageServiceBootstrap, STORAGE_SERVICE_BOOTSTRAP_ADDRESS, STORAGE_SERVICE_HEAP_ADDRESS,
    STORAGE_SERVICE_HEAP_BYTES, STORAGE_SERVICE_ID, STORAGE_SERVICE_MODE_OBJECT_SERVICE,
    STORAGE_UNAUTHORIZED_SERVICE_ID,
};
use clean_slate_service_lifecycle::InstanceGeneration;
use clean_slate_service_lifecycle::ServiceId;

const SERVICE_USER_CODE_ADDRESS: u64 = 0x0000_4000_0000_0000;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m4-service-lifecycle-self-test"
))]
const SERVICE_USER_DATA_ADDRESS: u64 = SERVICE_USER_CODE_ADDRESS + PAGE_SIZE;
#[cfg(any(
    feature = "m3-address-space-self-test",
    feature = "m3-resources-self-test",
    feature = "m4-crash-service-self-test",
    feature = "m4-recovery-self-test",
    feature = "m4-service-lifecycle-self-test"
))]
const SERVICE_USER_STACK_ADDRESS: u64 = SERVICE_USER_CODE_ADDRESS + (PAGE_SIZE * 2);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
include!(concat!(env!("OUT_DIR"), "/storage_userspace_entry.rs"));
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/storage_userspace.bin"));
/// The page below the stack is never mapped, so an overflow is a page fault of the service and
/// not a write to its bootstrap page.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_STACK_GUARD_ADDRESS: u64 = STORAGE_SERVICE_BOOTSTRAP_ADDRESS + PAGE_SIZE;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_STACK_ADDRESS: u64 = STORAGE_SERVICE_STACK_GUARD_ADDRESS + PAGE_SIZE;
/// 64 KiB: with SlateFS the service used at least 32,632 bytes of stack in the guest (#550
/// trial), 136 short of the 8 pages mapped before.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_STACK_PAGES: u64 = 16;
// The storage image's code size (#660) has four figures, kept apart; `docs/SLATEFS-CORE.md`
// section 9 has the full tables and `kernel/storage-image-record.toml` the size history:
//
// 1. Measured size: `STORAGE_USERSPACE_MAPPED_CODE_PAGES`, the image's PT_LOAD pages from the
//    build-time load plan. 125 pages now that the program serves SlateFS disks as well as v4
//    ones (#550); 30 with the v4 engine alone (release, CI's `RUSTFLAGS`, `opt-level = "s"` on the
//    store with its extent crypto at the default level in `clean-slate-store-crypto`).
// 2. Enforced cap: `STORAGE_SERVICE_MAX_CODE_PAGES`, regression protection now. It tracks the
//    measured size plus a small margin and never more than `STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES`
//    above it: it must not drift towards the ceiling. Raising it goes with a new entry in the
//    record, in the same reviewed change, saying what grew and why (`cargo xtask image-report`
//    fails otherwise).
// 3. Design budget: `STORAGE_SERVICE_DESIGN_BUDGET_PAGES`, the line the complete SlateFS engine
//    must stay under: 17% (44 pages) of architectural headroom below the ceiling. The cap may
//    never exceed it; moving it is an architecture decision, not a way to fit an image.
// 4. Architectural ceiling: 256 pages, where the image would reach its bootstrap page 1 MiB
//    above the code address. Moving that page and the stack is a separate, reviewed layout
//    change (#660 proposes one), never a side effect of a cap raise.
//
// History: 64; #509 raised it to 80 (folder operations, image 72); #540 to 160 for the SlateFS
// parts measured then (image 75, 149 with the parts forced in). #660 moved the fixture modes'
// 128 KiB heap out of the image (32 pages of zeroed `.bss`, counted here though the object
// service never used it): the kernel now maps it at launch like the object service's (see
// `storage_service_heap_pages`), and the image is 43 pages. Measured at #660 on main with each
// part forced in by a temporary edit to `store/src/bin/userspace.rs`, before the heap moved
// (subtract 32 for the image as built now; every row includes the shipped 75):
//
//   image (release, default opt-level)                         pages   .text bytes
//   shipped (v4 store and its migration reader, v1 serving)       75       145,346
//   + B+ tree and codecs (#533)                                   96       226,114
//   + allocator, planner and scrub (#538; has the tree)          140       396,706
//   + extent crypto, software backends (#536)                     84       181,330
//   + service name check, `validate` only (#535)                  79       148,658
//   + volume: format, commit, mount, recovery (#541; has all of
//     the tree, planner and scrub)                               161       482,978
//   + volume, crypto and name check: the engine on main          174       522,194
//
// Pages are as the kernel counts them; `.rodata` embeds the toolchain's and registry's
// absolute source paths, which can move the count by one page between machines, so the
// record's tolerance is one page. Do not raise `MAX_ADDRESS_SPACE_USER_MAPPINGS` to absorb an
// oversized image.
//
// The store then moved to `opt-level = "s"`, its extent crypto kept at the default level in
// `clean-slate-store-crypto` (#660, owner decision): shipped image 43 -> 29 pages, cap 51 ->
// 37. Re-measured on the same commit with the engine forced in (volume, crypto and name
// check; after #668 and the heap move): 129 pages at the default level, 85 at `"s"` with the
// crypto split (84 without it: keeping the crypto at the default level costs one page).
//
// #550 then wired the SlateFS engine, its coordinator and the service loop into the program,
// beside the v4 engine: 30 -> 123 pages, cap 37 -> 131 (owner decision, 2026-12-31). That is
// the measured size plus 8, and it also covers the memory gate's labelled build of the same
// program (the store's `memory-gate` feature, 127 pages), which only a test kernel embeds.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_MAX_CODE_PAGES: usize = 131;
/// The most the cap may sit above the measured image (#660): set at about a quarter of the
/// 43-page image, enough for codegen drift and small fixes, never room for new engine code.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES: usize = 12;
/// The complete engine's design budget (#660): see the figures above.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_DESIGN_BUDGET_PAGES: usize = 212;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    STORAGE_USERSPACE_MAPPED_CODE_PAGES <= STORAGE_SERVICE_MAX_CODE_PAGES,
    "storage service image exceeds STORAGE_SERVICE_MAX_CODE_PAGES (kernel/src/service/spawn.rs): \
     its PT_LOAD page count is STORAGE_USERSPACE_MAPPED_CODE_PAGES in the kernel build's \
     OUT_DIR/storage_userspace_entry.rs. Shrink the image, or measure it, add an entry to \
     kernel/storage-image-record.toml and raise the cap in the same reviewed change (#660)"
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    STORAGE_SERVICE_MAX_CODE_PAGES
        <= STORAGE_USERSPACE_MAPPED_CODE_PAGES + STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES,
    "STORAGE_SERVICE_MAX_CODE_PAGES is more than STORAGE_SERVICE_CAP_MAX_MARGIN_PAGES above the \
     storage image: the cap tracks the measured size, so lower it with the image (#660)"
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    STORAGE_SERVICE_MAX_CODE_PAGES <= STORAGE_SERVICE_DESIGN_BUDGET_PAGES,
    "STORAGE_SERVICE_MAX_CODE_PAGES exceeds the design budget STORAGE_SERVICE_DESIGN_BUDGET_PAGES: \
     the engine has outgrown its budget, which needs an architecture decision (#660)"
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    SERVICE_USER_CODE_ADDRESS + (STORAGE_SERVICE_DESIGN_BUDGET_PAGES as u64) * PAGE_SIZE
        < STORAGE_SERVICE_BOOTSTRAP_ADDRESS,
    "STORAGE_SERVICE_DESIGN_BUDGET_PAGES leaves no headroom below the storage bootstrap page"
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    SERVICE_USER_CODE_ADDRESS + (STORAGE_SERVICE_MAX_CODE_PAGES as u64) * PAGE_SIZE
        <= STORAGE_SERVICE_BOOTSTRAP_ADDRESS,
    "STORAGE_SERVICE_MAX_CODE_PAGES would let the storage image overlap its bootstrap page"
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(STORAGE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_MAPPED_PAGES: usize = STORAGE_USERSPACE_MAPPED_CODE_PAGES
    + STORAGE_SERVICE_STACK_PAGES as usize
    + 1
    + (STORAGE_SERVICE_HEAP_BYTES / PAGE_SIZE) as usize;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    STORAGE_SERVICE_MAPPED_PAGES <= crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    STORAGE_SERVICE_HEAP_ADDRESS
        >= STORAGE_SERVICE_STACK_ADDRESS + STORAGE_SERVICE_STACK_PAGES * PAGE_SIZE
);
/// Every range a storage service's address space can hold user pages in, as (start, bytes): what
/// its launch maps, then the windows system calls map in.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_USER_RANGES: [(u64, u64); 6] = [
    (
        SERVICE_USER_CODE_ADDRESS,
        STORAGE_SERVICE_MAX_CODE_PAGES as u64 * PAGE_SIZE,
    ),
    (STORAGE_SERVICE_BOOTSTRAP_ADDRESS, PAGE_SIZE),
    (
        STORAGE_SERVICE_STACK_ADDRESS,
        STORAGE_SERVICE_STACK_PAGES * PAGE_SIZE,
    ),
    (STORAGE_SERVICE_HEAP_ADDRESS, STORAGE_SERVICE_HEAP_BYTES),
    (
        clean_slate_native_abi::shared_buffer::SHARED_WINDOW_BASE,
        clean_slate_native_abi::shared_buffer::SHARED_WINDOW_BYTES,
    ),
    (
        clean_slate_native_abi::memory::NATIVE_MEMORY_WINDOW_BASE,
        clean_slate_native_abi::memory::NATIVE_MEMORY_WINDOW_BYTES,
    ),
];
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = {
    let mut index = 0;
    while index < STORAGE_SERVICE_USER_RANGES.len() {
        let (start, bytes) = STORAGE_SERVICE_USER_RANGES[index];
        assert!(
            start + bytes <= STORAGE_SERVICE_STACK_GUARD_ADDRESS
                || start >= STORAGE_SERVICE_STACK_GUARD_ADDRESS + PAGE_SIZE,
            "a storage service range covers the guard page below its stack"
        );
        index += 1;
    }
};

/// Heap pages the kernel maps for a fixture mode of the storage service: 128 KiB, the heap
/// those modes had as a zeroed static in the image until #660 (32 of the image's PT_LOAD
/// pages, which the image cap counted although the object service never used them).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const STORAGE_SERVICE_FIXTURE_HEAP_PAGES: u64 = 32;

/// Heap pages the kernel maps for a storage service started in `mode`: the object service's
/// [`STORAGE_SERVICE_HEAP_BYTES`], and [`STORAGE_SERVICE_FIXTURE_HEAP_PAGES`] for every
/// fixture mode. The image holds no heap of its own (#660).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const fn storage_service_heap_pages(mode: u64) -> u64 {
    if mode == STORAGE_SERVICE_MODE_OBJECT_SERVICE {
        STORAGE_SERVICE_HEAP_BYTES / PAGE_SIZE
    } else {
        STORAGE_SERVICE_FIXTURE_HEAP_PAGES
    }
}
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(STORAGE_SERVICE_FIXTURE_HEAP_PAGES * PAGE_SIZE <= STORAGE_SERVICE_HEAP_BYTES);

#[cfg(clean_slate_system_init)]
include!(concat!(env!("OUT_DIR"), "/init_userspace_entry.rs"));
#[cfg(clean_slate_system_init)]
const INIT_USERSPACE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init_userspace.bin"));
#[cfg(clean_slate_system_init)]
const INIT_STACK_PAGES: u64 = 8;
/// Fixed upper bound on init's PT_LOAD pages, like `STORAGE_SERVICE_MAX_CODE_PAGES`.
#[cfg(clean_slate_system_init)]
const INIT_MAX_CODE_PAGES: usize = 64;
#[cfg(clean_slate_system_init)]
const _: () = assert!(INIT_USERSPACE_MAPPED_CODE_PAGES <= INIT_MAX_CODE_PAGES);
#[cfg(clean_slate_system_init)]
const _: () = assert!(INIT_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_system_init)]
const _: () = assert!(
    INIT_USERSPACE_MAPPED_CODE_PAGES + (INIT_STACK_PAGES as usize)
        < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);

#[cfg(clean_slate_system_init)]
include!(concat!(env!("OUT_DIR"), "/audit_userspace_entry.rs"));
#[cfg(clean_slate_system_init)]
const AUDIT_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/audit_userspace.bin"));
#[cfg(clean_slate_system_init)]
const AUDIT_STACK_PAGES: u64 = 8;
#[cfg(clean_slate_system_init)]
const _: () = assert!(AUDIT_USERSPACE_MAPPED_CODE_PAGES <= INIT_MAX_CODE_PAGES);
#[cfg(clean_slate_system_init)]
const _: () = assert!(AUDIT_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(clean_slate_system_init)]
const _: () = assert!(
    AUDIT_USERSPACE_MAPPED_CODE_PAGES + (AUDIT_STACK_PAGES as usize)
        < crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);

#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
include!(concat!(env!("OUT_DIR"), "/m6_fixture_userspace_entry.rs"));
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const _: () = assert!(M6_FIXTURE_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/m6_fixture_userspace.bin"));
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_BOOTSTRAP_PAGES: u64 = 2;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_STACK_PAGES: u64 = 4;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_STACK_ADDRESS: u64 =
    M6_FIXTURE_BOOTSTRAP_ADDRESS + M6_FIXTURE_BOOTSTRAP_PAGES * PAGE_SIZE;
// Deliberate fixed upper bound on M6 fixture PT_LOAD pages; exact demand comes from
// `M6_FIXTURE_USERSPACE_MAPPED_CODE_PAGES` generated metadata.
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_MAX_CODE_PAGES: usize = 16;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const _: () = assert!(M6_FIXTURE_USERSPACE_MAPPED_CODE_PAGES <= M6_FIXTURE_MAX_CODE_PAGES);
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const M6_FIXTURE_MAPPED_PAGES: usize = M6_FIXTURE_USERSPACE_MAPPED_CODE_PAGES
    + M6_FIXTURE_BOOTSTRAP_PAGES as usize
    + M6_FIXTURE_STACK_PAGES as usize;
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const _: () = assert!(
    M6_FIXTURE_BOOTSTRAP_BYTES <= (M6_FIXTURE_BOOTSTRAP_PAGES as usize) * PAGE_SIZE as usize
);
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
const _: () =
    assert!(M6_FIXTURE_MAPPED_PAGES <= crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuiltinServiceImage {
    /// Minimal ring-3 image that exits immediately (used by lifecycle host tests in QEMU).
    ImmediateExit,
    /// Reuses the M3 user-test payload mapped at the canonical test code address.
    #[cfg(any(
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m4-service-lifecycle-self-test"
    ))]
    M3UserTestPayload,
    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    StorageUserspacePayload,
    #[cfg(any(
        feature = "m6-object-self-test",
        feature = "m6-process-control-self-test",
        feature = "m6-delegation-self-test",
        feature = "m6-revocation-self-test",
        feature = "m6-audit-self-test",
        feature = "m6-capabilities-self-test",
        feature = "m6-fixture-smoke-self-test",
        feature = "m10-native-memory-self-test",
        feature = "m10-clock-self-test",
        feature = "m7-net-caps-self-test",
        feature = "m10-port-self-test",
        feature = "m10-shared-buffer-self-test"
    ))]
    M6FixturePayload,
    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    NetworkUserspacePayload,
    /// Frozen M8 Linux hello fixture launched through `service::linux_launch` (#97).
    #[cfg(feature = "m8-linux-hello")]
    LinuxHello,
    /// #218 S5 serial-console BusyBox shell launched by `service::system_shell`.
    #[cfg(clean_slate_system_init)]
    LinuxShell,
    /// #219 capability audit log reader.
    #[cfg(clean_slate_system_init)]
    AuditUserspacePayload,
    /// #310 console service.
    #[cfg(clean_slate_system_init)]
    ConsoleUserspacePayload,
    /// #353 native network probe, the `m10-net` lane's app.
    #[cfg(clean_slate_userspace_selftest = "m10-net")]
    NetProbePayload,
    /// #389 native spawn probe, the `m10-spawn` lane's app.
    #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
    SpawnProbePayload,
    /// #118 desktop images: the system build's desktop rows.
    #[cfg(clean_slate_desktop)]
    Desktop(super::desktop_image::DesktopRole),
}

impl BuiltinServiceImage {
    /// The image for one launch: the row decides where its image is not fixed by its id (the
    /// terminal's shell row runs the native shell when the row says so, #388); otherwise the id.
    pub(crate) fn for_launch(service: ServiceId, context: LaunchContext) -> Self {
        #[cfg(clean_slate_desktop)]
        if let Some(role) = context
            .spec
            .and_then(super::desktop_image::DesktopRole::for_spec)
        {
            return Self::Desktop(role);
        }
        let _ = context;
        Self::for_service(service)
    }

    pub(crate) const fn for_service(service: ServiceId) -> Self {
        #[cfg(clean_slate_desktop)]
        if let Some(role) = super::desktop_image::DesktopRole::for_service(service) {
            return Self::Desktop(role);
        }
        match service.0 {
            #[cfg(any(
                feature = "m3-address-space-self-test",
                feature = "m3-resources-self-test",
                feature = "m4-crash-service-self-test",
                feature = "m4-recovery-self-test",
                feature = "m4-service-lifecycle-self-test"
            ))]
            1 => Self::M3UserTestPayload,
            #[cfg(not(any(
                feature = "m1-self-test",
                feature = "m2-double-fault-self-test",
                feature = "m2-timer-self-test"
            )))]
            id if id == STORAGE_SERVICE_ID.0 => Self::StorageUserspacePayload,
            #[cfg(not(any(
                feature = "m1-self-test",
                feature = "m2-double-fault-self-test",
                feature = "m2-timer-self-test"
            )))]
            id if id == STORAGE_UNAUTHORIZED_SERVICE_ID.0 => Self::StorageUserspacePayload,
            #[cfg(any(
                feature = "m6-object-self-test",
                feature = "m6-process-control-self-test",
                feature = "m6-delegation-self-test",
                feature = "m6-revocation-self-test",
                feature = "m6-audit-self-test",
                feature = "m6-capabilities-self-test",
                feature = "m6-fixture-smoke-self-test",
                feature = "m10-native-memory-self-test",
                feature = "m10-clock-self-test",
                feature = "m7-net-caps-self-test",
                feature = "m10-port-self-test",
                feature = "m10-shared-buffer-self-test"
            ))]
            id if id >= 0x6000 && id <= 0x60ff => Self::M6FixturePayload,
            #[cfg(not(any(
                feature = "m1-self-test",
                feature = "m2-double-fault-self-test",
                feature = "m2-timer-self-test"
            )))]
            id if id == NETWORK_SERVICE_ID.0 || id == NETWORK_UNAUTHORIZED_SERVICE_ID.0 => {
                Self::NetworkUserspacePayload
            }
            #[cfg(feature = "m8-linux-hello")]
            id if id == crate::service::linux_launch::LINUX_HELLO_SERVICE_ID.0 => Self::LinuxHello,
            #[cfg(clean_slate_system_init)]
            id if id == clean_slate_service_fixtures::SYSTEM_SHELL_SERVICE_ID.0 => Self::LinuxShell,
            #[cfg(clean_slate_system_init)]
            id if id == clean_slate_service_fixtures::TERMINAL_SHELL_SERVICE_ID.0 => {
                Self::LinuxShell
            }
            #[cfg(clean_slate_system_init)]
            id if id == clean_slate_service_fixtures::AUDIT_SERVICE_ID.0 => {
                Self::AuditUserspacePayload
            }
            #[cfg(clean_slate_system_init)]
            id if id == clean_slate_service_fixtures::CONSOLE_SERVICE_ID.0 => {
                Self::ConsoleUserspacePayload
            }
            #[cfg(clean_slate_userspace_selftest = "m10-net")]
            id if id == clean_slate_service_fixtures::net_probe::NET_PROBE_SERVICE_ID.0 => {
                Self::NetProbePayload
            }
            #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
            id if id == clean_slate_service_fixtures::spawn_probe::SPAWN_PROBE_SERVICE_ID.0 => {
                Self::SpawnProbePayload
            }
            _ => Self::ImmediateExit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpawnedServiceInstance {
    pub(crate) pid: u64,
    pub(crate) tid: u64,
    pub(crate) domain_id: u64,
    pub(crate) scheduler_slot: usize,
}

/// What the lifecycle controller knows about one launch that an image's bootstrap block needs.
/// Processes spawned outside the controller pass [`LaunchContext::UNMANAGED`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct LaunchContext {
    /// The service's row in the controller's active manifest; `None` if it has none.
    pub(crate) spec: Option<&'static ServiceSpec>,
    pub(crate) generation: InstanceGeneration,
    /// Storage handle the previous instance reported, for images that resume from it.
    pub(crate) previous_handle: u64,
    /// The live network instance's generation, for a launch that grants `NetworkClient`: the
    /// launch runs inside the controller, which it must not take again to look it up (#521).
    /// Only the system shell's Linux rows read it.
    #[cfg_attr(not(all(clean_slate_system_init, clean_slate_linux)), allow(dead_code))]
    pub(crate) network_generation: Option<InstanceGeneration>,
    /// The network service's authoritative generation (`None` while its row is undeclared),
    /// for the M8 Linux hello launch, whose full authority includes the network: the launch
    /// runs inside the controller, which it must not take again to look it up (#576).
    #[cfg(feature = "m8-linux-hello")]
    pub(crate) network_service_generation: Option<InstanceGeneration>,
}

impl LaunchContext {
    // Only the M6 fixture launcher names this. The M4 builds deny dead code in `service`
    // and do not compile that launcher, so the allowance stays for those two features.
    #[cfg_attr(
        any(
            feature = "m4-service-lifecycle-self-test",
            feature = "m4-recovery-self-test"
        ),
        allow(dead_code)
    )]
    pub(crate) const UNMANAGED: Self = Self {
        spec: None,
        generation: InstanceGeneration(0),
        previous_handle: 0,
        network_generation: None,
        #[cfg(feature = "m8-linux-hello")]
        network_service_generation: None,
    };

    /// Post-spawn and bootstrap-time grants of the row; none without one.
    pub(crate) fn grants(&self) -> &'static [Grant] {
        match self.spec {
            Some(spec) => spec.grants,
            None => &[],
        }
    }
}

#[cfg(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
))]
pub(crate) fn launch_builtin_service(
    _allocator: &mut PageAllocator,
    _kernel_stack_top: u64,
    _scheduler_slot: usize,
    _service: ServiceId,
    _context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    Err("built-in service launch is unavailable in early self-test builds")
}

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
pub(crate) fn launch_builtin_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    service: ServiceId,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    let image = BuiltinServiceImage::for_launch(service, context);
    match image {
        #[cfg(not(any(
            feature = "m1-self-test",
            feature = "m2-double-fault-self-test",
            feature = "m2-timer-self-test"
        )))]
        BuiltinServiceImage::StorageUserspacePayload => {
            launch_storage_userspace_service(allocator, kernel_stack_top, scheduler_slot, context)
        }
        #[cfg(any(
            feature = "m6-object-self-test",
            feature = "m6-process-control-self-test",
            feature = "m6-delegation-self-test",
            feature = "m6-revocation-self-test",
            feature = "m6-audit-self-test",
            feature = "m6-capabilities-self-test",
            feature = "m6-fixture-smoke-self-test",
            feature = "m10-native-memory-self-test",
            feature = "m10-clock-self-test",
            feature = "m7-net-caps-self-test",
            feature = "m10-port-self-test",
            feature = "m10-shared-buffer-self-test"
        ))]
        BuiltinServiceImage::M6FixturePayload => {
            launch_m6_fixture_service(allocator, kernel_stack_top, scheduler_slot, service)
        }
        #[cfg(not(any(
            feature = "m1-self-test",
            feature = "m2-double-fault-self-test",
            feature = "m2-timer-self-test"
        )))]
        BuiltinServiceImage::NetworkUserspacePayload => {
            launch_network_userspace_service(allocator, kernel_stack_top, scheduler_slot, context)
        }
        #[cfg(feature = "m8-linux-hello")]
        BuiltinServiceImage::LinuxHello => {
            let launched = super::linux_launch::launch_linux_hello_fixture(
                allocator,
                kernel_stack_top,
                scheduler_slot,
                || context.network_service_generation,
            )?;
            if let Err(message) = super::linux_launch::note_linux_hello_launch(launched) {
                // Process is already Ready; fail closed through production teardown
                // so the controller never observes a SpawnFailed with a live orphan.
                return Err(super::linux_launch::rollback_ready_linux_hello(
                    allocator,
                    launched.pid,
                    message,
                ));
            }
            Ok(SpawnedServiceInstance {
                pid: launched.pid,
                tid: launched.tid,
                domain_id: launched.pid,
                scheduler_slot: launched.scheduler_slot,
            })
        }
        #[cfg(all(clean_slate_system_init, clean_slate_linux))]
        BuiltinServiceImage::LinuxShell => {
            super::system_shell::launch(allocator, kernel_stack_top, scheduler_slot, context)
        }
        // #441: a kernel without the Linux personality refuses a Linux image at load.
        #[cfg(all(clean_slate_system_init, not(clean_slate_linux)))]
        BuiltinServiceImage::LinuxShell => {
            crate::diagnostics::log::kernel_log_fmt(format_args!(
                "[LNX ] load refused service={}: this kernel has no Linux personality (build with --features linux-personality)\n",
                service.0
            ));
            Err("linux image refused: the linux personality is not in this build")
        }
        #[cfg(clean_slate_system_init)]
        BuiltinServiceImage::AuditUserspacePayload => {
            launch_audit_userspace_service(allocator, kernel_stack_top, scheduler_slot, context)
        }
        #[cfg(clean_slate_system_init)]
        BuiltinServiceImage::ConsoleUserspacePayload => {
            launch_console_userspace_service(allocator, kernel_stack_top, scheduler_slot, context)
        }
        #[cfg(clean_slate_userspace_selftest = "m10-net")]
        BuiltinServiceImage::NetProbePayload => {
            launch_net_probe(allocator, kernel_stack_top, scheduler_slot)
        }
        #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
        BuiltinServiceImage::SpawnProbePayload => {
            launch_spawn_probe(allocator, kernel_stack_top, scheduler_slot, context)
        }
        #[cfg(clean_slate_desktop)]
        BuiltinServiceImage::Desktop(role) => {
            launch_desktop_image(allocator, kernel_stack_top, scheduler_slot, role, context)
        }
        _ => launch_single_page_service(allocator, kernel_stack_top, scheduler_slot, image),
    }
}

/// Pure registration preconditions shared by the checked launch path and host tests.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn registration_preconditions_ok(
    scheduler_slot: usize,
    thread_capacity: usize,
    slot_is_empty: bool,
    occupied_slots: usize,
    registry_capacity: usize,
) -> Result<(), &'static str> {
    if scheduler_slot >= thread_capacity {
        return Err("supervised launch: scheduler slot exceeded fixed capacity");
    }
    if !slot_is_empty {
        return Err("supervised launch: scheduler slot was occupied");
    }
    if occupied_slots >= registry_capacity {
        return Err("supervised launch: process registry capacity exceeded");
    }
    Ok(())
}

/// Transactional registration: pre-check scheduler/registry under
/// `without_interrupts`, destroy the address space on precondition failure, and
/// roll back a post-insert `configure_thread` failure fail-closed.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_spawned_process_checked(
    allocator: &mut PageAllocator,
    address_space: crate::mm::address_space::ProcessAddressSpace,
    pid: u64,
    tid: u64,
    kernel_stack_top: u64,
    saved_stack_pointer: u64,
    launch_entry: u64,
    scheduler_slot: usize,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::cpu::without_interrupts;
    use crate::ipc::endpoint_table_mut;
    use crate::process::domain::{rollback_registered_process, RegistrationRollback};
    use crate::process::personality::ExecutionPersonality;
    use crate::process::process_registry_mut;
    use crate::process::Process;
    use crate::process::ProcessState;
    use crate::process::ResourceDomain;
    use crate::process::PROCESS_REGISTRY_CAPACITY;
    use crate::sched::scheduler_mut;
    use crate::sched::ThreadKind;
    use crate::sched::ThreadState;

    enum RegisterOutcome {
        Ready(SpawnedServiceInstance),
        Precondition(&'static str),
        ConfigureFailed { pid: u64, message: &'static str },
        InsertFailed(&'static str),
    }

    let mut address_space_slot = Some(address_space);
    let outcome = without_interrupts(|| {
        let precondition = unsafe {
            let scheduler = scheduler_mut();
            let slot_is_empty = scheduler_slot < scheduler.thread_capacity()
                && scheduler.threads[scheduler_slot].state == ThreadState::Empty;
            registration_preconditions_ok(
                scheduler_slot,
                scheduler.thread_capacity(),
                slot_is_empty,
                process_registry_mut().occupied_slots(),
                PROCESS_REGISTRY_CAPACITY,
            )
        };
        if let Err(message) = precondition {
            return RegisterOutcome::Precondition(message);
        }

        let address_space = match address_space_slot.take() {
            Some(space) => space,
            None => {
                return RegisterOutcome::InsertFailed(
                    "supervised launch: address space missing during registration",
                );
            }
        };
        let process = Process {
            id: pid,
            instance_generation: clean_slate_service_lifecycle::InstanceGeneration(0),
            state: ProcessState::Ready,
            resource_domain: ResourceDomain::with_address_space(pid, address_space),
            live_threads: 1,
            exit_status: None,
            execution_personality: ExecutionPersonality::Native,
        };
        if let Err(rejected) = unsafe { process_registry_mut().insert_or_return(process) } {
            // The refused record comes back with its address space, which is destroyed below
            // as on a failed precondition, not dropped.
            let mut process = rejected.process;
            address_space_slot = process.resource_domain.take_address_space();
            return RegisterOutcome::InsertFailed(rejected.reason);
        }
        if let Err(message) = unsafe {
            scheduler_mut().configure_thread(
                scheduler_slot,
                tid,
                pid,
                ThreadKind::User,
                kernel_stack_top,
                saved_stack_pointer,
                launch_entry,
            )
        } {
            return RegisterOutcome::ConfigureFailed { pid, message };
        }
        let _ = unsafe { endpoint_table_mut() };
        RegisterOutcome::Ready(SpawnedServiceInstance {
            pid,
            tid,
            domain_id: pid,
            scheduler_slot,
        })
    });

    match outcome {
        RegisterOutcome::Ready(instance) => Ok(instance),
        RegisterOutcome::Precondition(message) => {
            let address_space = address_space_slot
                .as_ref()
                .expect("precondition failure retains address space");
            discard_address_space(address_space, allocator, message)
        }
        RegisterOutcome::ConfigureFailed { pid, message } => {
            match rollback_registered_process(
                pid,
                allocator,
                RegistrationRollback {
                    best_effort: false,
                    process_missing: "supervised launch rollback: process missing from registry",
                    address_space_missing:
                        "supervised launch rollback: process had no address space",
                },
            ) {
                Ok(()) => Err(message),
                Err(rollback) => Err(rollback),
            }
        }
        RegisterOutcome::InsertFailed(message) => match address_space_slot.as_ref() {
            Some(address_space) => discard_address_space(address_space, allocator, message),
            None => Err(message),
        },
    }
}

/// User mapping flags for a single-page built-in code image.
///
/// Payload bytes are written through the kernel identity map
/// (`PHYSICAL_MEMORY_OFFSET + frame`) before this mapping is installed, so the
/// CPL3 view must never be writable (architectural W^X).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn single_page_code_page_flags() -> x86_64::structures::paging::PageTableFlags {
    use x86_64::structures::paging::PageTableFlags;
    PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
}

/// Tear down a freshly created process address space after a failed launch.
///
/// Prefer the destroy error when teardown itself fails (fail closed).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn discard_address_space(
    address_space: &crate::mm::address_space::ProcessAddressSpace,
    allocator: &mut PageAllocator,
    original_error: &'static str,
) -> Result<SpawnedServiceInstance, &'static str> {
    match crate::mm::address_space::destroy_process_address_space(address_space, allocator) {
        Ok(()) => Err(original_error),
        Err(destroy_error) => Err(destroy_error),
    }
}

/// Maps the launch or bootstrap page `frame` at `virtual_address`. On a refusal nothing was
/// mapped and the frame is still the caller's (`map_process_page`), so the address space's
/// teardown would not free it: it is freed here, and a failure to free it is reported in place
/// of the refusal.
#[cfg(any(
    clean_slate_system_init,
    clean_slate_native_spawn,
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service",
    clean_slate_userspace_selftest = "m10-net"
))]
fn map_page_or_free(
    address_space: &mut crate::mm::address_space::ProcessAddressSpace,
    virtual_address: u64,
    frame: u64,
    flags: x86_64::structures::paging::PageTableFlags,
    allocator: &mut PageAllocator,
) -> Result<(), &'static str> {
    let Err(message) = crate::mm::address_space::map_process_page(
        address_space,
        virtual_address,
        frame,
        flags,
        allocator,
    ) else {
        return Ok(());
    };
    unsafe { allocator.free_page(frame) }?;
    Err(message)
}

/// Create a process address space, run `body`, and destroy it if `body` fails
/// before taking ownership (for `register_spawned_process_checked`).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn with_process_address_space<F>(
    allocator: &mut PageAllocator,
    user_region_base: x86_64::VirtAddr,
    body: F,
) -> Result<SpawnedServiceInstance, &'static str>
where
    F: FnOnce(
        &mut PageAllocator,
        &mut Option<crate::mm::address_space::ProcessAddressSpace>,
    ) -> Result<SpawnedServiceInstance, &'static str>,
{
    let mut address_space_slot = Some(crate::mm::address_space::create_process_address_space(
        allocator,
        user_region_base,
    )?);
    match body(allocator, &mut address_space_slot) {
        Ok(instance) => Ok(instance),
        Err(error) => match address_space_slot.as_ref() {
            Some(address_space) => discard_address_space(address_space, allocator, error),
            None => Err(error),
        },
    }
}

/// Launches the single-page built-in images (`ImmediateExit`, M3 user-test payload).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
#[inline(never)]
fn launch_single_page_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    image: BuiltinServiceImage,
) -> Result<SpawnedServiceInstance, &'static str> {
    #[cfg(any(
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m4-service-lifecycle-self-test"
    ))]
    use crate::arch::x86_64::asm::clean_slate_user_address_space_test_end;
    #[cfg(any(
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m4-service-lifecycle-self-test"
    ))]
    use crate::arch::x86_64::asm::clean_slate_user_address_space_test_start;
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::diagnostics::log::kernel_log_fmt;
    use crate::mm::address_space::map_process_page;
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    #[repr(C)]
    struct ImmediateExitPage {
        halt_instruction: u16,
    }

    #[cfg(any(
        feature = "m3-address-space-self-test",
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        feature = "m4-recovery-self-test",
        feature = "m4-service-lifecycle-self-test"
    ))]
    fn copy_m3_user_test_payload(frame_address: u64) -> Result<(), &'static str> {
        let payload_size = (&raw const clean_slate_user_address_space_test_end as usize)
            .saturating_sub(&raw const clean_slate_user_address_space_test_start as usize);
        if payload_size > PAGE_SIZE as usize {
            return Err("built-in M3 user-test payload exceeded one page");
        }
        unsafe {
            ptr::copy_nonoverlapping(
                &raw const clean_slate_user_address_space_test_start,
                (phys_to_virt(frame_address)) as *mut u8,
                payload_size,
            );
        }
        Ok(())
    }

    let code_address = SERVICE_USER_CODE_ADDRESS;
    let stack_address = match image {
        #[cfg(any(
            feature = "m3-address-space-self-test",
            feature = "m3-resources-self-test",
            feature = "m4-crash-service-self-test",
            feature = "m4-recovery-self-test",
            feature = "m4-service-lifecycle-self-test"
        ))]
        BuiltinServiceImage::M3UserTestPayload => SERVICE_USER_STACK_ADDRESS,
        _ => SERVICE_USER_CODE_ADDRESS + PAGE_SIZE,
    };

    with_process_address_space(allocator, VirtAddr::new(code_address), |allocator, slot| {
        let address_space = slot
            .as_mut()
            .ok_or("supervised service address space missing")?;
        let (pid, tid) = {
            let ids = unsafe { id_allocator_mut() };
            (ids.allocate_pid()?, ids.allocate_tid()?)
        };

        let code_frame = allocator
            .allocate_page()
            .ok_or("allocator could not provide a code page for supervised service")?;
        zero_page(code_frame);
        match image {
            #[cfg(any(
                feature = "m3-address-space-self-test",
                feature = "m3-resources-self-test",
                feature = "m4-crash-service-self-test",
                feature = "m4-recovery-self-test",
                feature = "m4-service-lifecycle-self-test"
            ))]
            BuiltinServiceImage::M3UserTestPayload => copy_m3_user_test_payload(code_frame)?,
            #[cfg(not(any(
                feature = "m1-self-test",
                feature = "m2-double-fault-self-test",
                feature = "m2-timer-self-test"
            )))]
            BuiltinServiceImage::StorageUserspacePayload => {
                return Err("storage userspace image must use the storage launch path");
            }
            #[cfg(clean_slate_system_init)]
            BuiltinServiceImage::AuditUserspacePayload => {
                return Err("audit userspace image must use the audit launch path");
            }
            #[cfg(clean_slate_system_init)]
            BuiltinServiceImage::ConsoleUserspacePayload => {
                return Err("console userspace image must use the console launch path");
            }
            #[cfg(clean_slate_userspace_selftest = "m10-net")]
            BuiltinServiceImage::NetProbePayload => {
                return Err("net probe image must use the net probe launch path");
            }
            #[cfg(clean_slate_userspace_selftest = "m10-spawn")]
            BuiltinServiceImage::SpawnProbePayload => {
                return Err("spawn probe image must use the spawn probe launch path");
            }
            #[cfg(any(
                feature = "m6-object-self-test",
                feature = "m6-process-control-self-test",
                feature = "m6-delegation-self-test",
                feature = "m6-revocation-self-test",
                feature = "m6-audit-self-test",
                feature = "m6-capabilities-self-test",
                feature = "m6-fixture-smoke-self-test",
                feature = "m10-native-memory-self-test",
                feature = "m10-clock-self-test",
                feature = "m7-net-caps-self-test",
                feature = "m10-port-self-test",
                feature = "m10-shared-buffer-self-test"
            ))]
            BuiltinServiceImage::M6FixturePayload => {
                return Err("m6 fixture image must use the fixture launch path");
            }
            #[cfg(not(any(
                feature = "m1-self-test",
                feature = "m2-double-fault-self-test",
                feature = "m2-timer-self-test"
            )))]
            BuiltinServiceImage::NetworkUserspacePayload => {
                return Err("network userspace image must use the network launch path");
            }
            #[cfg(feature = "m8-linux-hello")]
            BuiltinServiceImage::LinuxHello => {
                return Err("linux hello image must use the linux_launch path");
            }
            #[cfg(clean_slate_system_init)]
            BuiltinServiceImage::LinuxShell => {
                return Err("system shell image must use the system_shell path");
            }
            #[cfg(clean_slate_desktop)]
            BuiltinServiceImage::Desktop(_) => {
                return Err("desktop image must use the desktop launch path");
            }
            BuiltinServiceImage::ImmediateExit => unsafe {
                ptr::write(
                    (phys_to_virt(code_frame)) as *mut ImmediateExitPage,
                    ImmediateExitPage {
                        halt_instruction: 0xF4F4,
                    },
                );
            },
        }
        map_process_page(
            address_space,
            code_address,
            code_frame,
            single_page_code_page_flags(),
            allocator,
        )
        .inspect_err(|&message| {
            kernel_log_fmt(format_args!(
                "[SVC ] map code failed image={image:?} va={code_address:#x} err={message}\n"
            ));
        })?;

        let stack_frame = allocator
            .allocate_page()
            .ok_or("allocator could not provide a stack page for supervised service")?;
        zero_page(stack_frame);
        map_process_page(
            address_space,
            stack_address,
            stack_frame,
            PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::NO_EXECUTE
                | PageTableFlags::USER_ACCESSIBLE,
            allocator,
        )?;

        #[cfg(any(
            feature = "m3-address-space-self-test",
            feature = "m3-resources-self-test",
            feature = "m4-crash-service-self-test",
            feature = "m4-recovery-self-test",
            feature = "m4-service-lifecycle-self-test"
        ))]
        if matches!(image, BuiltinServiceImage::M3UserTestPayload) {
            let data_frame = allocator
                .allocate_page()
                .ok_or("allocator could not provide a data page for supervised service")?;
            zero_page(data_frame);
            map_process_page(
                address_space,
                SERVICE_USER_DATA_ADDRESS,
                data_frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE,
                allocator,
            )?;
        }
        let user_stack_pointer = stack_address + PAGE_SIZE;
        let saved_stack_pointer =
            build_userspace_entry_frame(kernel_stack_top, code_address, user_stack_pointer)?;
        let address_space = slot
            .take()
            .ok_or("supervised service address space missing")?;
        register_spawned_process_checked(
            allocator,
            address_space,
            pid,
            tid,
            kernel_stack_top,
            saved_stack_pointer,
            code_address,
            scheduler_slot,
        )
    })
}

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
struct KernelBootstrapGrants;

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
impl crate::service::grants::BootstrapGrantAuthority for KernelBootstrapGrants {
    fn grant_object_service_role(&mut self, pid: u64) -> Result<u64, &'static str> {
        crate::capability::object::grant_object_service_role(clean_slate_capability::HolderId(pid))
            .map(|role| role.encode())
            .map_err(|_| "object service role grant failed")
    }

    fn grant_audit_reader(&mut self, pid: u64) -> Result<u64, &'static str> {
        crate::capability::audit::grant_audit_reader(clean_slate_capability::HolderId(pid))
            .map(|handle| handle.encode())
            .map_err(|_| "audit reader grant failed")
    }

    fn grant_audit_store(&mut self, pid: u64) -> Result<u64, &'static str> {
        use clean_slate_capability::{HolderId, Rights};
        use clean_slate_service_fixtures::audit_service::AUDIT_STORE_DIRECTORY_ID;
        let handle = crate::capability::object::grant_object_capability(
            HolderId(pid),
            AUDIT_STORE_DIRECTORY_ID,
            Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY),
        )
        .map_err(|_| "audit store grant failed")?;
        // #665: the holder of the audit store is the audit service: one object request slot
        // is kept for it. No `DELEGATE` right, so no other process can come to hold it.
        crate::capability::object::set_audit_service_holder(HolderId(pid));
        Ok(handle.encode())
    }

    fn grant_console(&mut self, pid: u64) -> Result<u64, &'static str> {
        unsafe { crate::ipc::endpoint_table_mut() }.grant_console_capability_for_pid(pid)
    }

    /// #410, #509: names only on the home and Documents folders: `INSPECT | DIRECTORY`, which
    /// lists and looks up names and lengths and reads no file. The kernel marks its requests
    /// unledgered, so the ledger's own name lookups are not ledgered.
    fn grant_ledger_names(&mut self, pid: u64) -> Result<(u64, u64, u64), &'static str> {
        use clean_slate_capability::{HolderId, Rights};
        use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, HOME_DIRECTORY_ID};
        let grant = |folder| {
            crate::capability::object::grant_object_capability(
                HolderId(pid),
                folder,
                Rights::INSPECT.union(Rights::DIRECTORY),
            )
            .map(|handle| handle.encode())
            .map_err(|_| "ledger name folder grant failed")
        };
        Ok((
            grant(HOME_DIRECTORY_ID)?,
            grant(DOCUMENTS_DIRECTORY_ID)?,
            // #561: the apps folder, so the ledger names its files too.
            grant(clean_slate_native_abi::apps::APPS_DIRECTORY_ID)?,
        ))
    }
}

/// Launches userspace init (`clean-slate-supervisor-init`, #218 S3b) directly on
/// `scheduler_slot`; init is not a supervised service. `bootstrap_for` gets init's pid before the
/// process can run and returns the page init reads at `INIT_BOOTSTRAP_ADDRESS`, so every
/// authority init holds is granted there.
#[cfg(clean_slate_system_init)]
#[inline(never)]
pub(crate) fn launch_init_image(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    bootstrap_for: impl FnOnce(
        u64,
    ) -> Result<
        clean_slate_service_fixtures::init_bootstrap::InitBootstrap,
        &'static str,
    >,
) -> Result<SpawnedServiceInstance, &'static str> {
    use clean_slate_service_fixtures::init_bootstrap::INIT_BOOTSTRAP_ADDRESS;

    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: INIT_USERSPACE_IMAGE,
            segments: &INIT_USERSPACE_SEGMENTS,
            entry_offset: INIT_USERSPACE_ENTRY_OFFSET,
            stack_pages: INIT_STACK_PAGES,
            bootstrap_address: INIT_BOOTSTRAP_ADDRESS,
        },
        bootstrap_for,
    )
}

/// Launches the audit service (`clean-slate-audit-userspace`, #219). Its three handles come from
/// its manifest row; a row without any of them cannot launch it. The page also carries the log's
/// read cursor, so the instance can tell the boot's first launch from a restart.
#[cfg(clean_slate_system_init)]
#[inline(never)]
fn launch_audit_userspace_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::service::grants::apply_bootstrap_grants;
    use clean_slate_service_fixtures::audit_service::{
        AuditServiceBootstrap, AUDIT_SERVICE_BOOTSTRAP_ADDRESS, AUDIT_STORE_DIRECTORY_ID,
    };

    let spec = context.spec.ok_or("audit service has no manifest row")?;
    let log_read_through = crate::capability::audit::with_audit_log(|log| log.read_through());
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: AUDIT_USERSPACE_IMAGE,
            segments: &AUDIT_USERSPACE_SEGMENTS,
            entry_offset: AUDIT_USERSPACE_ENTRY_OFFSET,
            stack_pages: AUDIT_STACK_PAGES,
            bootstrap_address: AUDIT_SERVICE_BOOTSTRAP_ADDRESS,
        },
        |pid| {
            let handles = apply_bootstrap_grants(spec.grants, pid, &mut KernelBootstrapGrants)?;
            Ok(AuditServiceBootstrap {
                self_pid: pid,
                audit_capability: handles
                    .audit_reader
                    .ok_or("audit service row grants no AUDIT_READ")?,
                console_capability: handles
                    .console
                    .ok_or("audit service row grants no console")?,
                store_capability: handles
                    .audit_store
                    .ok_or("audit service row grants no audit store")?,
                store_directory_id: AUDIT_STORE_DIRECTORY_ID,
                log_read_through,
                home_names_capability: handles.ledger_names.map_or(0, |names| names.0),
                documents_names_capability: handles.ledger_names.map_or(0, |names| names.1),
                apps_names_capability: handles.ledger_names.map_or(0, |names| names.2),
            })
        },
    )
}

/// Launches the console service (`clean-slate-console-userspace`, #310). Its console handle
/// comes from its manifest row; the port and device grants (`Grant::ConsoleService`) are
/// instance grants, applied once the instance has a generation.
#[cfg(clean_slate_system_init)]
#[inline(never)]
fn launch_console_userspace_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::service::grants::apply_bootstrap_grants;
    use clean_slate_service_fixtures::console_service::{
        ConsoleServiceBootstrap, CONSOLE_SERVICE_BOOTSTRAP_ADDRESS,
    };

    let spec = context.spec.ok_or("console service has no manifest row")?;
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: CONSOLE_USERSPACE_IMAGE,
            segments: &CONSOLE_USERSPACE_SEGMENTS,
            entry_offset: CONSOLE_USERSPACE_ENTRY_OFFSET,
            stack_pages: CONSOLE_STACK_PAGES,
            bootstrap_address: CONSOLE_SERVICE_BOOTSTRAP_ADDRESS,
        },
        |pid| {
            let handles = apply_bootstrap_grants(spec.grants, pid, &mut KernelBootstrapGrants)?;
            Ok(ConsoleServiceBootstrap {
                self_pid: pid,
                console_capability: handles
                    .console
                    .ok_or("console service row grants no console")?,
                port_resource_id: u64::from(spec.id.0),
            })
        },
    )
}

/// An embedded native image that reads a `repr(C)` bootstrap page, with its stack directly
/// above that page.
#[cfg(any(
    clean_slate_system_init,
    clean_slate_native_spawn,
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service",
    clean_slate_userspace_selftest = "m10-net"
))]
struct BootstrapPageImage<'a> {
    bytes: &'a [u8],
    segments: &'a [crate::mm::image_loader::EmbeddedSegment],
    entry_offset: u64,
    stack_pages: u64,
    bootstrap_address: u64,
}

/// Maps `image` at the service code address, its stack and its bootstrap page, then registers
/// it Ready on `scheduler_slot`. `bootstrap_for` gets the pid before the process can run, so
/// every handle it grants is in the page before the first instruction.
#[cfg(any(
    clean_slate_system_init,
    clean_slate_native_spawn,
    clean_slate_userspace_selftest = "m10-storage",
    clean_slate_userspace_selftest = "slatefs-service",
    clean_slate_userspace_selftest = "m10-net"
))]
fn launch_bootstrap_page_image<B: Copy>(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    image: &BootstrapPageImage<'_>,
    bootstrap_for: impl FnOnce(u64) -> Result<B, &'static str>,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::mm::image_loader::map_embedded_segments;
    use crate::mm::image_loader::map_user_stack_pages;
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    const { assert!(core::mem::size_of::<B>() <= PAGE_SIZE as usize) };
    let stack_address = image.bootstrap_address + PAGE_SIZE;
    with_process_address_space(
        allocator,
        VirtAddr::new(SERVICE_USER_CODE_ADDRESS),
        |allocator, slot| {
            let address_space = slot
                .as_mut()
                .ok_or("bootstrap image address space missing")?;
            let (pid, tid) = {
                let ids = unsafe { id_allocator_mut() };
                (ids.allocate_pid()?, ids.allocate_tid()?)
            };
            map_embedded_segments(
                address_space,
                allocator,
                SERVICE_USER_CODE_ADDRESS,
                image.bytes,
                image.segments,
            )?;
            map_user_stack_pages(address_space, allocator, stack_address, image.stack_pages)?;
            // The page's grants first: a refused one then leaves no frame to free.
            let bootstrap = bootstrap_for(pid)?;
            let data_frame = allocator
                .allocate_page()
                .ok_or("allocator could not provide a bootstrap page")?;
            zero_page(data_frame);
            unsafe {
                ptr::write(phys_to_virt(data_frame) as *mut B, bootstrap);
            }
            map_page_or_free(
                address_space,
                image.bootstrap_address,
                data_frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE,
                allocator,
            )?;
            let user_stack_pointer = stack_address + image.stack_pages * PAGE_SIZE;
            let entry_rip = SERVICE_USER_CODE_ADDRESS + image.entry_offset;
            let saved_stack_pointer =
                build_userspace_entry_frame(kernel_stack_top, entry_rip, user_stack_pointer)?;
            let address_space = slot.take().ok_or("bootstrap image address space missing")?;
            register_spawned_process_checked(
                allocator,
                address_space,
                pid,
                tid,
                kernel_stack_top,
                saved_stack_pointer,
                entry_rip,
                scheduler_slot,
            )
        },
    )
}

/// #550: launches the storage probe as `role` with one capability, `READ | WRITE | DIRECTORY` on
/// the probe's folder. Only the SlateFS lanes' kernels have it: its marker says so in the image.
#[cfg(clean_slate_userspace_selftest = "slatefs-service")]
#[inline(never)]
pub(crate) fn launch_slatefs_probe(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    role: clean_slate_service_fixtures::slatefs_lane::SlateRole,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::capability::object::grant_object_capability;
    use clean_slate_capability::{HolderId, Rights};
    use clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;
    use clean_slate_service_fixtures::slatefs_lane::{SlateProbeBootstrap, SLATE_LAUNCHER_MARKER};
    use clean_slate_service_fixtures::storage_probe::{
        StorageProbeBootstrap, STORAGE_PROBE_BOOTSTRAP_ADDRESS,
    };

    core::hint::black_box(SLATE_LAUNCHER_MARKER);
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: STORAGE_PROBE_USERSPACE_IMAGE,
            segments: &STORAGE_PROBE_USERSPACE_SEGMENTS,
            entry_offset: STORAGE_PROBE_USERSPACE_ENTRY_OFFSET,
            stack_pages: STORAGE_PROBE_STACK_PAGES,
            bootstrap_address: STORAGE_PROBE_BOOTSTRAP_ADDRESS,
        },
        |pid| {
            let rights = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
            let folder = grant_object_capability(HolderId(pid), STORAGE_PROBE_FOLDER_ID, rights)
                .map_err(|_| "storage probe folder grant failed")?;
            Ok(SlateProbeBootstrap {
                probe: StorageProbeBootstrap {
                    self_pid: pid,
                    directory_handle: 0,
                    directory_id: 0,
                    folder_handle: folder.encode(),
                    folder_id: STORAGE_PROBE_FOLDER_ID,
                },
                role: role.code(),
            })
        },
    )
}

/// #312: launches the native storage probe (`clean-slate-storage-probe-userspace`) with one
/// capability, `READ | WRITE | DIRECTORY` on the directory whose table is `directory_id`.
/// Outside the controller, like the M6 fixtures: it is the lane's app, not a service.
#[cfg(clean_slate_userspace_selftest = "m10-storage")]
#[inline(never)]
pub(crate) fn launch_storage_probe(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    directory_id: u64,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::capability::object::grant_object_capability;
    use clean_slate_capability::{HolderId, Rights};
    use clean_slate_service_fixtures::storage_probe::{
        StorageProbeBootstrap, STORAGE_PROBE_BOOTSTRAP_ADDRESS,
    };

    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: STORAGE_PROBE_USERSPACE_IMAGE,
            segments: &STORAGE_PROBE_USERSPACE_SEGMENTS,
            entry_offset: STORAGE_PROBE_USERSPACE_ENTRY_OFFSET,
            stack_pages: STORAGE_PROBE_STACK_PAGES,
            bootstrap_address: STORAGE_PROBE_BOOTSTRAP_ADDRESS,
        },
        |pid| {
            let rights = Rights::READ.union(Rights::WRITE).union(Rights::DIRECTORY);
            let handle = grant_object_capability(HolderId(pid), directory_id, rights)
                .map_err(|_| "storage probe directory grant failed")?;
            // #509: the folder directory the probe checks folder isolation in.
            let folder_id = clean_slate_native_abi::directory::STORAGE_PROBE_FOLDER_ID;
            let folder = grant_object_capability(HolderId(pid), folder_id, rights)
                .map_err(|_| "storage probe folder grant failed")?;
            Ok(StorageProbeBootstrap {
                self_pid: pid,
                directory_handle: handle.encode(),
                directory_id,
                folder_handle: folder.encode(),
                folder_id,
            })
        },
    )
}

/// #353: launches the native network probe (`clean-slate-net-probe-userspace`) for its manifest
/// row. Its network client capability comes from the row's `NativeNetworkClient` instance
/// grant, applied after the spawn; the bootstrap page carries only its pid.
#[cfg(clean_slate_userspace_selftest = "m10-net")]
#[inline(never)]
fn launch_net_probe(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
) -> Result<SpawnedServiceInstance, &'static str> {
    use clean_slate_service_fixtures::net_probe::NET_PROBE_BOOTSTRAP_ADDRESS;

    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: NET_PROBE_USERSPACE_IMAGE,
            segments: &NET_PROBE_USERSPACE_SEGMENTS,
            entry_offset: NET_PROBE_USERSPACE_ENTRY_OFFSET,
            stack_pages: NET_PROBE_STACK_PAGES,
            bootstrap_address: NET_PROBE_BOOTSTRAP_ADDRESS,
        },
        Ok::<u64, &'static str>,
    )
}

/// #389: launches the spawn probe (`clean-slate-spawn-probe-userspace`) for its manifest row,
/// with the kernel console handle from its row's `Grant::Console`. Its spawn grant is the row's,
/// checked by syscall 30.
#[cfg(clean_slate_userspace_selftest = "m10-spawn")]
#[inline(never)]
fn launch_spawn_probe(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    use clean_slate_service_fixtures::spawn_probe::{
        SpawnProbeBootstrap, SPAWN_PROBE_BOOTSTRAP_ADDRESS,
    };

    // #446: the row's mode picks the program-table steps or the installed-package steps.
    let mode = context.spec.map_or(0, |spec| spec.mode);
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: SPAWN_PROBE_USERSPACE_IMAGE,
            segments: &SPAWN_PROBE_USERSPACE_SEGMENTS,
            entry_offset: SPAWN_PROBE_USERSPACE_ENTRY_OFFSET,
            stack_pages: SPAWN_PROBE_STACK_PAGES,
            bootstrap_address: SPAWN_PROBE_BOOTSTRAP_ADDRESS,
        },
        |pid| {
            let console_handle = unsafe { crate::ipc::endpoint_table_mut() }
                .grant_console_capability_for_pid(pid)
                .map_err(|_| "spawn probe console grant failed")?;
            Ok(SpawnProbeBootstrap {
                self_pid: pid,
                console_handle,
                mode,
            })
        },
    )
}

/// #389: launches a program from the native program table (syscall 30) with its launch page.
/// `launch_page_for` gets the pid before the process can run, so every handle it grants is in
/// the page before the first instruction.
#[cfg(clean_slate_native_spawn)]
#[inline(never)]
pub(crate) fn launch_program(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    program: &'static clean_slate_service_fixtures::native_programs::NativeProgram,
    launch_page_for: impl FnOnce(
        u64,
    ) -> Result<
        clean_slate_native_abi::spawn::ProgramLaunchPage,
        &'static str,
    >,
) -> Result<SpawnedServiceInstance, &'static str> {
    use clean_slate_native_abi::spawn::PROGRAM_LAUNCH_PAGE_ADDRESS;
    use clean_slate_service_fixtures::native_programs::ProgramImage;

    let (bytes, segments, entry_offset): (&'static [u8], &'static [_], u64) = match program.image {
        ProgramImage::Hello => (
            HELLO_USERSPACE_IMAGE,
            &HELLO_USERSPACE_SEGMENTS,
            HELLO_USERSPACE_ENTRY_OFFSET,
        ),
        ProgramImage::Hostile => (
            HOSTILE_USERSPACE_IMAGE,
            &HOSTILE_USERSPACE_SEGMENTS,
            HOSTILE_USERSPACE_ENTRY_OFFSET,
        ),
    };
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes,
            segments,
            entry_offset,
            stack_pages: program.stack_pages,
            bootstrap_address: PROGRAM_LAUNCH_PAGE_ADDRESS,
        },
        launch_page_for,
    )
}

/// #446: launches an installed package's program, which `package_launch::check_entry` has
/// checked, the way [`launch_program`] launches a program-table image: the same address, the
/// same launch page, its stack above it. `segments` are the plan's, bounded by the package
/// format's segment limit.
#[cfg(clean_slate_native_spawn)]
#[inline(never)]
pub(crate) fn launch_package_program(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    plan: &crate::service::package_launch::PackagePlan<'_>,
    launch_page_for: impl FnOnce(
        u64,
    ) -> Result<
        clean_slate_native_abi::spawn::ProgramLaunchPage,
        &'static str,
    >,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::mm::image_loader::EmbeddedSegment;
    use crate::service::package_launch::PROGRAM_LOAD_BASE;
    use clean_slate_native_abi::spawn::PROGRAM_LAUNCH_PAGE_ADDRESS;
    use clean_slate_package::MAX_SEGMENTS;

    const { assert!(PROGRAM_LOAD_BASE == SERVICE_USER_CODE_ADDRESS) };
    let planned = plan.segments();
    let mut segments = [EmbeddedSegment {
        offset_from_base: 0,
        filesz: 0,
        memsz: 0,
        file_offset: 0,
        flags: 0,
    }; MAX_SEGMENTS];
    let count = planned.len().min(MAX_SEGMENTS);
    for (out, segment) in segments.iter_mut().zip(&planned[..count]) {
        *out = EmbeddedSegment {
            offset_from_base: segment.offset_from_base,
            filesz: segment.filesz,
            memsz: segment.memsz,
            file_offset: segment.file_offset,
            flags: segment.flags,
        };
    }
    launch_bootstrap_page_image(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        &BootstrapPageImage {
            bytes: plan.image,
            segments: &segments[..count],
            entry_offset: plan.entry_offset,
            stack_pages: plan.stack_pages,
            bootstrap_address: PROGRAM_LAUNCH_PAGE_ADDRESS,
        },
        launch_page_for,
    )
}

/// The storage service's bootstrap page before its grants: its mode, the previous instance's
/// handle, the heap mapped for it, and (#709) the boot epoch an earlier instance of this
/// kernel boot reported, if any: with it the instance resumes that epoch, without it it starts
/// one.
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn storage_service_bootstrap(
    mode: u64,
    previous_handle: u64,
    heap_pages: u64,
) -> StorageServiceBootstrap {
    let mut bootstrap = StorageServiceBootstrap::new(mode, previous_handle);
    bootstrap.heap_address = STORAGE_SERVICE_HEAP_ADDRESS;
    bootstrap.heap_bytes = heap_pages * PAGE_SIZE;
    bootstrap.reported_boot_epoch =
        crate::capability::object::session::reported_storage_boot_epoch().unwrap_or(0);
    bootstrap
}

/// Launches the real CPL3 storage-service image (`clean-slate-storage-userspace`).
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
#[inline(never)]
fn launch_storage_userspace_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::mm::address_space::map_process_page;
    use crate::mm::image_loader::map_embedded_segments;
    use crate::mm::image_loader::map_user_stack_pages;
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use crate::service::grants::apply_bootstrap_grants;
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    if STORAGE_USERSPACE_MAPPED_CODE_PAGES > STORAGE_SERVICE_MAX_CODE_PAGES {
        return Err("storage userspace image exceeded mapped code budget");
    }
    let spec = context.spec.ok_or("storage service has no manifest row")?;
    with_process_address_space(
        allocator,
        VirtAddr::new(SERVICE_USER_CODE_ADDRESS),
        |allocator, slot| {
            let address_space = slot
                .as_mut()
                .ok_or("supervised service address space missing")?;
            let (pid, tid) = {
                let ids = unsafe { id_allocator_mut() };
                (ids.allocate_pid()?, ids.allocate_tid()?)
            };
            map_embedded_segments(
                address_space,
                allocator,
                SERVICE_USER_CODE_ADDRESS,
                STORAGE_USERSPACE_IMAGE,
                &STORAGE_USERSPACE_SEGMENTS,
            )?;
            address_space
                .guard_user_stack(STORAGE_SERVICE_STACK_ADDRESS, STORAGE_SERVICE_STACK_PAGES);
            map_user_stack_pages(
                address_space,
                allocator,
                STORAGE_SERVICE_STACK_ADDRESS,
                STORAGE_SERVICE_STACK_PAGES,
            )?;
            // The object service holds every object in memory and copies them on each
            // commit, so it gets a large heap of its own here, outside the image (#304). The
            // fixture modes get their small one here too, so the image carries no heap (#660).
            let heap_pages = storage_service_heap_pages(spec.mode);
            map_user_stack_pages(
                address_space,
                allocator,
                STORAGE_SERVICE_HEAP_ADDRESS,
                heap_pages,
            )
            .map_err(|_| "allocator could not provide the storage service heap")?;
            let data_frame = allocator
                .allocate_page()
                .ok_or("allocator could not provide a storage bootstrap page")?;
            zero_page(data_frame);
            let mut bootstrap =
                storage_service_bootstrap(spec.mode, context.previous_handle, heap_pages);
            let handles = apply_bootstrap_grants(spec.grants, pid, &mut KernelBootstrapGrants)?;
            if let Some(handle) = handles.object_service_role {
                bootstrap.object_role_handle = handle;
            }
            unsafe {
                ptr::write(
                    (phys_to_virt(data_frame)) as *mut StorageServiceBootstrap,
                    bootstrap,
                );
            }
            map_process_page(
                address_space,
                STORAGE_SERVICE_BOOTSTRAP_ADDRESS,
                data_frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE,
                allocator,
            )?;
            let user_stack_pointer =
                STORAGE_SERVICE_STACK_ADDRESS + STORAGE_SERVICE_STACK_PAGES * PAGE_SIZE;
            let entry_rip = SERVICE_USER_CODE_ADDRESS + STORAGE_USERSPACE_ENTRY_OFFSET;
            let saved_stack_pointer =
                build_userspace_entry_frame(kernel_stack_top, entry_rip, user_stack_pointer)?;
            let address_space = slot
                .take()
                .ok_or("supervised service address space missing")?;
            register_spawned_process_checked(
                allocator,
                address_space,
                pid,
                tid,
                kernel_stack_top,
                saved_stack_pointer,
                entry_rip,
                scheduler_slot,
            )
        },
    )
}

/// Launches the M6 scripted fixture CPL3 image (`clean-slate-m6-fixture-userspace`).
#[cfg(any(
    feature = "m6-object-self-test",
    feature = "m6-process-control-self-test",
    feature = "m6-delegation-self-test",
    feature = "m7-net-caps-self-test",
    feature = "m10-port-self-test",
    feature = "m10-shared-buffer-self-test",
    feature = "m6-revocation-self-test",
    feature = "m6-audit-self-test",
    feature = "m6-capabilities-self-test",
    feature = "m6-fixture-smoke-self-test",
    feature = "m10-native-memory-self-test",
    feature = "m10-clock-self-test"
))]
#[inline(never)]
fn launch_m6_fixture_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    service: ServiceId,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::mm::address_space::map_process_page;
    use crate::mm::image_loader::map_embedded_segments;
    use crate::mm::image_loader::map_user_stack_pages;
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use crate::selftest::m6_fixture::consume_fixture_program;
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    let bootstrap = consume_fixture_program(service)?;
    if M6_FIXTURE_USERSPACE_MAPPED_CODE_PAGES > M6_FIXTURE_MAX_CODE_PAGES {
        return Err("m6 fixture userspace image exceeded mapped code budget");
    }
    with_process_address_space(
        allocator,
        VirtAddr::new(SERVICE_USER_CODE_ADDRESS),
        |allocator, slot| {
            let address_space = slot
                .as_mut()
                .ok_or("supervised service address space missing")?;
            let (pid, tid) = {
                let ids = unsafe { id_allocator_mut() };
                (ids.allocate_pid()?, ids.allocate_tid()?)
            };
            map_embedded_segments(
                address_space,
                allocator,
                SERVICE_USER_CODE_ADDRESS,
                M6_FIXTURE_USERSPACE_IMAGE,
                &M6_FIXTURE_USERSPACE_SEGMENTS,
            )?;
            let bootstrap_bytes = unsafe {
                core::slice::from_raw_parts(
                    &bootstrap as *const _ as *const u8,
                    M6_FIXTURE_BOOTSTRAP_BYTES,
                )
            };
            for page in 0..M6_FIXTURE_BOOTSTRAP_PAGES {
                let frame = allocator
                    .allocate_page()
                    .ok_or("allocator could not provide an m6 fixture bootstrap page")?;
                zero_page(frame);
                let offset = page as usize * PAGE_SIZE as usize;
                let end = (offset + PAGE_SIZE as usize).min(bootstrap_bytes.len());
                if offset < bootstrap_bytes.len() {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            bootstrap_bytes[offset..end].as_ptr(),
                            (phys_to_virt(frame)) as *mut u8,
                            end - offset,
                        );
                    }
                }
                map_process_page(
                    address_space,
                    M6_FIXTURE_BOOTSTRAP_ADDRESS + page * PAGE_SIZE,
                    frame,
                    PageTableFlags::PRESENT
                        | PageTableFlags::WRITABLE
                        | PageTableFlags::NO_EXECUTE
                        | PageTableFlags::USER_ACCESSIBLE,
                    allocator,
                )?;
            }
            map_user_stack_pages(
                address_space,
                allocator,
                M6_FIXTURE_STACK_ADDRESS,
                M6_FIXTURE_STACK_PAGES,
            )?;
            let user_stack_pointer = M6_FIXTURE_STACK_ADDRESS + M6_FIXTURE_STACK_PAGES * PAGE_SIZE;
            let entry_rip = SERVICE_USER_CODE_ADDRESS + M6_FIXTURE_USERSPACE_ENTRY_OFFSET;
            let saved_stack_pointer =
                build_userspace_entry_frame(kernel_stack_top, entry_rip, user_stack_pointer)?;
            let address_space = slot
                .take()
                .ok_or("supervised service address space missing")?;
            register_spawned_process_checked(
                allocator,
                address_space,
                pid,
                tid,
                kernel_stack_top,
                saved_stack_pointer,
                entry_rip,
                scheduler_slot,
            )
        },
    )
}

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
include!(concat!(env!("OUT_DIR"), "/network_userspace_entry.rs"));
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(NETWORK_USERSPACE_RELOCATED_BASE == SERVICE_USER_CODE_ADDRESS);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const NETWORK_USERSPACE_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/network_userspace.bin"));
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const NETWORK_SERVICE_STACK_GUARD_PAGES: u64 = 1;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const NETWORK_SERVICE_STACK_ADDRESS: u64 =
    NETWORK_SERVICE_BOOTSTRAP_ADDRESS + (NETWORK_SERVICE_STACK_GUARD_PAGES + 1) * PAGE_SIZE;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
/// The M7 userspace image carries both the ordinary client path and the service-owned
/// DNS/TCP/TLS bridge logic. Exact PT_LOAD demand is `NETWORK_USERSPACE_MAPPED_CODE_PAGES`
/// from load-plan metadata; this ceiling remains a deliberate fail-closed bound. Do not
/// raise `MAX_ADDRESS_SPACE_USER_MAPPINGS` solely to absorb image growth.
const NETWORK_SERVICE_STACK_PAGES: u64 = 80;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const NETWORK_SERVICE_MAX_CODE_PAGES: usize = 420;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(NETWORK_USERSPACE_MAPPED_CODE_PAGES <= NETWORK_SERVICE_MAX_CODE_PAGES);
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const NETWORK_SERVICE_MAPPED_PAGES: usize =
    NETWORK_USERSPACE_MAPPED_CODE_PAGES + NETWORK_SERVICE_STACK_PAGES as usize + 1;
#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
const _: () = assert!(
    NETWORK_SERVICE_MAPPED_PAGES <= crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS
);

#[cfg(feature = "m7-net-service-self-test")]
pub(crate) fn launch_network_aux_process(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    bootstrap: NetworkServiceBootstrap,
) -> Result<SpawnedServiceInstance, &'static str> {
    // Self-test aux instances are the client-mode probes of the fixture peer.
    launch_network_userspace_with_bootstrap(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        bootstrap,
        crate::service::net_launch::self_test_probe(),
    )
}

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn launch_network_userspace_service(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    let spec = context.spec.ok_or("network service has no manifest row")?;
    let bootstrap = NetworkServiceBootstrap::new(spec.mode, u64::from(context.generation.0));
    launch_network_userspace_with_bootstrap(
        allocator,
        kernel_stack_top,
        scheduler_slot,
        bootstrap,
        NetworkProbe::NONE,
    )
}

#[cfg(not(any(
    feature = "m1-self-test",
    feature = "m2-double-fault-self-test",
    feature = "m2-timer-self-test"
)))]
fn launch_network_userspace_with_bootstrap(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    bootstrap: NetworkServiceBootstrap,
    probe: NetworkProbe,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::mm::address_space::map_process_page;
    use crate::mm::image_loader::map_embedded_segments;
    use crate::mm::image_loader::map_user_stack_pages;
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    if NETWORK_USERSPACE_MAPPED_CODE_PAGES > NETWORK_SERVICE_MAX_CODE_PAGES {
        return Err("network userspace image exceeded mapped code budget");
    }
    with_process_address_space(
        allocator,
        VirtAddr::new(SERVICE_USER_CODE_ADDRESS),
        |allocator, slot| {
            let address_space = slot
                .as_mut()
                .ok_or("supervised service address space missing")?;
            let (pid, tid) = {
                let ids = unsafe { id_allocator_mut() };
                (ids.allocate_pid()?, ids.allocate_tid()?)
            };
            map_embedded_segments(
                address_space,
                allocator,
                SERVICE_USER_CODE_ADDRESS,
                NETWORK_USERSPACE_IMAGE,
                &NETWORK_USERSPACE_SEGMENTS,
            )?;
            map_user_stack_pages(
                address_space,
                allocator,
                NETWORK_SERVICE_STACK_ADDRESS,
                NETWORK_SERVICE_STACK_PAGES,
            )?;
            let data_frame = allocator
                .allocate_page()
                .ok_or("allocator could not provide a network bootstrap page")?;
            zero_page(data_frame);
            unsafe {
                ptr::write(
                    (phys_to_virt(data_frame)) as *mut NetworkServiceBootstrap,
                    bootstrap,
                );
            }
            // #221 stage D: the network, the trust anchors and the probe, beside the bootstrap.
            // SAFETY: the page was zeroed above, and all-zero is a valid launch block; the block
            // fits the page after the bootstrap (asserted in service-fixtures).
            let launch = unsafe {
                &mut *((phys_to_virt(data_frame) + NETWORK_SERVICE_LAUNCH_OFFSET)
                    as *mut NetworkServiceLaunch)
            };
            launch.network = crate::service::net_launch::network_config();
            launch.probe = probe;
            // The trust anchors, read-only, on pages of their own.
            let trust = crate::service::net_launch::TRUST_STORE.as_bytes();
            for (index, bytes) in trust.chunks(PAGE_SIZE as usize).enumerate() {
                let frame = allocator
                    .allocate_page()
                    .ok_or("allocator could not provide a network trust page")?;
                zero_page(frame);
                // SAFETY: a fresh, zeroed, mapped kernel view of one page; `bytes` is at most
                // a page.
                unsafe {
                    ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        phys_to_virt(frame) as *mut u8,
                        bytes.len(),
                    );
                }
                map_process_page(
                    address_space,
                    NETWORK_SERVICE_TRUST_ADDRESS + index as u64 * PAGE_SIZE,
                    frame,
                    PageTableFlags::PRESENT
                        | PageTableFlags::NO_EXECUTE
                        | PageTableFlags::USER_ACCESSIBLE,
                    allocator,
                )?;
            }
            map_process_page(
                address_space,
                NETWORK_SERVICE_BOOTSTRAP_ADDRESS,
                data_frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE,
                allocator,
            )?;
            let user_stack_pointer =
                NETWORK_SERVICE_STACK_ADDRESS + NETWORK_SERVICE_STACK_PAGES * PAGE_SIZE;
            let entry_rip = SERVICE_USER_CODE_ADDRESS + NETWORK_USERSPACE_ENTRY_OFFSET;
            let saved_stack_pointer =
                build_userspace_entry_frame(kernel_stack_top, entry_rip, user_stack_pointer)?;
            let address_space = slot
                .take()
                .ok_or("supervised service address space missing")?;
            register_spawned_process_checked(
                allocator,
                address_space,
                pid,
                tid,
                kernel_stack_top,
                saved_stack_pointer,
                entry_rip,
                scheduler_slot,
            )
        },
    )
}

#[cfg(clean_slate_desktop)]
mod desktop_images {
    include!(concat!(env!("OUT_DIR"), "/compositor_userspace_entry.rs"));
    include!(concat!(
        env!("OUT_DIR"),
        "/desktop_shell_userspace_entry.rs"
    ));
    include!(concat!(env!("OUT_DIR"), "/playground_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/terminal_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/monitor_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/documents_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/settings_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/nsh_userspace_entry.rs"));
    include!(concat!(env!("OUT_DIR"), "/file_picker_userspace_entry.rs"));
    include!(concat!(
        env!("OUT_DIR"),
        "/hostile_window_userspace_entry.rs"
    ));

    pub(super) const COMPOSITOR_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/compositor_userspace.bin"));
    pub(super) const DESKTOP_SHELL_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/desktop_shell_userspace.bin"));
    pub(super) const PLAYGROUND_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/playground_userspace.bin"));
    pub(super) const TERMINAL_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/terminal_userspace.bin"));
    pub(super) const MONITOR_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/monitor_userspace.bin"));
    pub(super) const DOCUMENTS_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/documents_userspace.bin"));
    pub(super) const SETTINGS_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/settings_userspace.bin"));
    pub(super) const NSH_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/nsh_userspace.bin"));
    pub(super) const FILE_PICKER_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/file_picker_userspace.bin"));
    pub(super) const HOSTILE_WINDOW_USERSPACE_IMAGE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/hostile_window_userspace.bin"));
}

/// One embedded #118 desktop image and its fixed user layout.
#[cfg(clean_slate_desktop)]
struct DesktopImage {
    bytes: &'static [u8],
    segments: &'static [crate::mm::image_loader::EmbeddedSegment],
    image_base: u64,
    relocated_base: u64,
    entry_offset: u64,
    mapped_code_pages: usize,
    stack_pages: u64,
}

#[cfg(clean_slate_desktop)]
impl DesktopImage {
    const fn for_role(role: super::desktop_image::DesktopRole) -> Self {
        use super::desktop_image::DesktopRole;
        use desktop_images::*;
        match role {
            DesktopRole::Compositor => Self {
                bytes: COMPOSITOR_USERSPACE_IMAGE,
                segments: &COMPOSITOR_USERSPACE_SEGMENTS,
                image_base: COMPOSITOR_USERSPACE_IMAGE_BASE,
                relocated_base: COMPOSITOR_USERSPACE_RELOCATED_BASE,
                entry_offset: COMPOSITOR_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: COMPOSITOR_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Shell => Self {
                bytes: DESKTOP_SHELL_USERSPACE_IMAGE,
                segments: &DESKTOP_SHELL_USERSPACE_SEGMENTS,
                image_base: DESKTOP_SHELL_USERSPACE_IMAGE_BASE,
                relocated_base: DESKTOP_SHELL_USERSPACE_RELOCATED_BASE,
                entry_offset: DESKTOP_SHELL_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: DESKTOP_SHELL_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::App => Self {
                bytes: PLAYGROUND_USERSPACE_IMAGE,
                segments: &PLAYGROUND_USERSPACE_SEGMENTS,
                image_base: PLAYGROUND_USERSPACE_IMAGE_BASE,
                relocated_base: PLAYGROUND_USERSPACE_RELOCATED_BASE,
                entry_offset: PLAYGROUND_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: PLAYGROUND_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Terminal => Self {
                bytes: TERMINAL_USERSPACE_IMAGE,
                segments: &TERMINAL_USERSPACE_SEGMENTS,
                image_base: TERMINAL_USERSPACE_IMAGE_BASE,
                relocated_base: TERMINAL_USERSPACE_RELOCATED_BASE,
                entry_offset: TERMINAL_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: TERMINAL_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Monitor => Self {
                bytes: MONITOR_USERSPACE_IMAGE,
                segments: &MONITOR_USERSPACE_SEGMENTS,
                image_base: MONITOR_USERSPACE_IMAGE_BASE,
                relocated_base: MONITOR_USERSPACE_RELOCATED_BASE,
                entry_offset: MONITOR_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: MONITOR_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Documents => Self {
                bytes: DOCUMENTS_USERSPACE_IMAGE,
                segments: &DOCUMENTS_USERSPACE_SEGMENTS,
                image_base: DOCUMENTS_USERSPACE_IMAGE_BASE,
                relocated_base: DOCUMENTS_USERSPACE_RELOCATED_BASE,
                entry_offset: DOCUMENTS_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: DOCUMENTS_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Settings => Self {
                bytes: SETTINGS_USERSPACE_IMAGE,
                segments: &SETTINGS_USERSPACE_SEGMENTS,
                image_base: SETTINGS_USERSPACE_IMAGE_BASE,
                relocated_base: SETTINGS_USERSPACE_RELOCATED_BASE,
                entry_offset: SETTINGS_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: SETTINGS_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::NativeShell => Self {
                bytes: NSH_USERSPACE_IMAGE,
                segments: &NSH_USERSPACE_SEGMENTS,
                image_base: NSH_USERSPACE_IMAGE_BASE,
                relocated_base: NSH_USERSPACE_RELOCATED_BASE,
                entry_offset: NSH_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: NSH_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::FilePicker => Self {
                bytes: FILE_PICKER_USERSPACE_IMAGE,
                segments: &FILE_PICKER_USERSPACE_SEGMENTS,
                image_base: FILE_PICKER_USERSPACE_IMAGE_BASE,
                relocated_base: FILE_PICKER_USERSPACE_RELOCATED_BASE,
                entry_offset: FILE_PICKER_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: FILE_PICKER_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
            DesktopRole::Hostile => Self {
                bytes: HOSTILE_WINDOW_USERSPACE_IMAGE,
                segments: &HOSTILE_WINDOW_USERSPACE_SEGMENTS,
                image_base: HOSTILE_WINDOW_USERSPACE_IMAGE_BASE,
                relocated_base: HOSTILE_WINDOW_USERSPACE_RELOCATED_BASE,
                entry_offset: HOSTILE_WINDOW_USERSPACE_ENTRY_OFFSET,
                mapped_code_pages: HOSTILE_WINDOW_USERSPACE_MAPPED_CODE_PAGES,
                stack_pages: role.stack_pages(),
            },
        }
    }

    /// Image + stack + launch page.
    const fn mapped_pages(&self) -> usize {
        self.mapped_code_pages + self.stack_pages as usize + 1
    }
}

#[cfg(clean_slate_desktop)]
const _: () = {
    use super::desktop_image::DesktopRole;
    use clean_slate_native_abi::desktop::{
        DESKTOP_IMAGE_BASE, DESKTOP_LAUNCH_ADDRESS, DESKTOP_STACK_ADDRESS,
    };
    let roles = [
        DesktopRole::Compositor,
        DesktopRole::Shell,
        DesktopRole::App,
        DesktopRole::Terminal,
        DesktopRole::Monitor,
        DesktopRole::Documents,
        DesktopRole::Settings,
        DesktopRole::NativeShell,
        DesktopRole::FilePicker,
        DesktopRole::Hostile,
    ];
    let mut index = 0;
    while index < roles.len() {
        let image = DesktopImage::for_role(roles[index]);
        assert!(image.image_base == DESKTOP_IMAGE_BASE);
        assert!(image.relocated_base == DESKTOP_IMAGE_BASE);
        assert!(DESKTOP_STACK_ADDRESS + image.stack_pages * PAGE_SIZE <= DESKTOP_IMAGE_BASE);
        assert!(image.mapped_pages() <= crate::mm::address_space::MAX_ADDRESS_SPACE_USER_MAPPINGS);
        index += 1;
    }
    assert!(DESKTOP_LAUNCH_ADDRESS >= SERVICE_USER_CODE_ADDRESS);
};

/// Maps a desktop image at its link address, its stack, and the launch page for the new pid
/// (from its manifest row), then registers the process Ready.
#[cfg(clean_slate_desktop)]
#[inline(never)]
fn launch_desktop_image(
    allocator: &mut PageAllocator,
    kernel_stack_top: u64,
    scheduler_slot: usize,
    role: super::desktop_image::DesktopRole,
    context: LaunchContext,
) -> Result<SpawnedServiceInstance, &'static str> {
    use crate::arch::x86_64::context_switch::build_userspace_entry_frame;
    use crate::mm::image_loader::{map_embedded_segments, map_user_stack_pages};
    use crate::mm::paging::zero_page;
    use crate::mm::phys_to_virt;
    use crate::process::id_allocator::id_allocator_mut;
    use clean_slate_native_abi::desktop::{
        DesktopLaunchPage, DESKTOP_LAUNCH_ADDRESS, DESKTOP_STACK_ADDRESS,
    };
    use core::ptr;
    use x86_64::structures::paging::PageTableFlags;
    use x86_64::VirtAddr;

    let image = DesktopImage::for_role(role);
    with_process_address_space(
        allocator,
        VirtAddr::new(SERVICE_USER_CODE_ADDRESS),
        |allocator, slot| {
            let address_space = slot
                .as_mut()
                .ok_or("desktop service address space missing")?;
            let (pid, tid) = {
                let ids = unsafe { id_allocator_mut() };
                (ids.allocate_pid()?, ids.allocate_tid()?)
            };
            map_embedded_segments(
                address_space,
                allocator,
                image.image_base,
                image.bytes,
                image.segments,
            )?;
            map_user_stack_pages(
                address_space,
                allocator,
                DESKTOP_STACK_ADDRESS,
                image.stack_pages,
            )?;
            let spec = context.spec.ok_or("desktop service has no manifest row")?;
            let page = super::desktop_image::launch_page_for(pid, spec)?;
            let data_frame = allocator
                .allocate_page()
                .ok_or("allocator could not provide a desktop launch page")?;
            zero_page(data_frame);
            unsafe { ptr::write(phys_to_virt(data_frame) as *mut DesktopLaunchPage, page) };
            map_page_or_free(
                address_space,
                DESKTOP_LAUNCH_ADDRESS,
                data_frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE,
                allocator,
            )?;
            let user_stack_pointer = DESKTOP_STACK_ADDRESS + image.stack_pages * PAGE_SIZE;
            let entry_rip = image.image_base + image.entry_offset;
            let saved_stack_pointer =
                build_userspace_entry_frame(kernel_stack_top, entry_rip, user_stack_pointer)?;
            let address_space = slot.take().ok_or("desktop service address space missing")?;
            register_spawned_process_checked(
                allocator,
                address_space,
                pid,
                tid,
                kernel_stack_top,
                saved_stack_pointer,
                entry_rip,
                scheduler_slot,
            )
        },
    )
}

#[cfg(all(
    test,
    not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    ))
))]
mod tests {
    use super::registration_preconditions_ok;
    use super::single_page_code_page_flags;
    use x86_64::structures::paging::PageTableFlags;

    #[test]
    fn single_page_code_page_flags_are_not_writable() {
        let flags = single_page_code_page_flags();
        assert!(flags.contains(PageTableFlags::PRESENT));
        assert!(flags.contains(PageTableFlags::USER_ACCESSIBLE));
        assert!(!flags.contains(PageTableFlags::WRITABLE));
        assert!(!flags.contains(PageTableFlags::NO_EXECUTE));
    }

    #[test]
    fn registration_preconditions_accept_happy_path() {
        assert!(registration_preconditions_ok(1, 4, true, 0, 8).is_ok());
    }

    #[test]
    fn registration_preconditions_reject_slot_out_of_range() {
        assert_eq!(
            registration_preconditions_ok(4, 4, true, 0, 8),
            Err("supervised launch: scheduler slot exceeded fixed capacity")
        );
    }

    #[test]
    fn registration_preconditions_reject_occupied_slot() {
        assert_eq!(
            registration_preconditions_ok(1, 4, false, 0, 8),
            Err("supervised launch: scheduler slot was occupied")
        );
    }

    /// #599 review: an allocator over `pages` leaked pages of host memory, which host tests
    /// address as physical.
    #[cfg(clean_slate_desktop)]
    fn leaked_allocator(pages: usize) -> crate::mm::frame_allocator::PageAllocator {
        use crate::boot::uefi::normalize_memory_map_boxed;
        use uefi::mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryType};
        #[repr(align(4096))]
        struct Page([u8; crate::mm::PAGE_SIZE as usize]);
        let memory: &'static mut [Page] = std::boxed::Box::leak(
            (0..pages)
                .map(|_| Page([0; crate::mm::PAGE_SIZE as usize]))
                .collect::<std::vec::Vec<_>>()
                .into_boxed_slice(),
        );
        let descriptors = [MemoryDescriptor {
            ty: MemoryType::CONVENTIONAL,
            phys_start: memory.as_mut_ptr() as u64,
            virt_start: 0,
            page_count: pages as u64,
            att: MemoryAttribute::empty(),
        }];
        let map = normalize_memory_map_boxed(descriptors.iter(), &[]).expect("normalize map");
        crate::mm::frame_allocator::PageAllocator::new(&map).expect("allocator")
    }

    /// #599 review: a bare process address space on a fresh zeroed page.
    #[cfg(clean_slate_desktop)]
    fn bare_space(
        allocator: &mut crate::mm::frame_allocator::PageAllocator,
    ) -> crate::mm::address_space::ProcessAddressSpace {
        let root = allocator.allocate_page().expect("root page");
        crate::mm::paging::zero_page(root);
        crate::mm::address_space::ProcessAddressSpace::new_for_tests(root).expect("space")
    }

    /// #599 review: a launch page `map_process_page` refuses is freed, not leaked. The refusal
    /// here is the shared-buffer window, one the host can reach; the host cannot run the
    /// page-table write itself (it toggles CR0.WP), where a failure leaves the frame the
    /// caller's in the same way.
    #[cfg(clean_slate_desktop)]
    #[test]
    fn a_refused_launch_page_mapping_frees_its_frame() {
        let mut allocator = leaked_allocator(4);
        let mut space = bare_space(&mut allocator);
        let frame = allocator.allocate_page().expect("launch page");
        let free = allocator.stats().free_pages;
        let refused = super::map_page_or_free(
            &mut space,
            clean_slate_native_abi::shared_buffer::SHARED_WINDOW_BASE,
            frame,
            PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE,
            &mut allocator,
        );
        assert_eq!(
            refused,
            Err("user mapping overlaps the shared-buffer window")
        );
        assert_eq!(allocator.stats().free_pages, free + 1);
    }

    /// #599 review: a registration the registry refuses (a pid it already holds) destroys the
    /// address space it was handed instead of dropping it.
    #[cfg(clean_slate_desktop)]
    #[test]
    fn a_refused_registry_insert_destroys_the_address_space() {
        const PID: u64 = 5_991;
        crate::process::register_test_process(PID);
        unsafe { *crate::sched::scheduler_mut() = crate::sched::Scheduler::new() };
        let mut allocator = leaked_allocator(4);
        let free = allocator.stats().free_pages;
        let space = bare_space(&mut allocator);
        assert_eq!(allocator.stats().free_pages, free - 1);
        let refused = super::register_spawned_process_checked(
            &mut allocator,
            space,
            PID,
            9_000,
            crate::sched::Scheduler::user_kernel_stack_top(1),
            0x1000,
            0x40_0000,
            1,
        );
        assert_eq!(
            refused.map(|instance| instance.pid),
            Err("process id already existed in registry")
        );
        assert_eq!(allocator.stats().free_pages, free);
    }

    #[test]
    fn registration_preconditions_reject_registry_full() {
        assert_eq!(
            registration_preconditions_ok(1, 4, true, 8, 8),
            Err("supervised launch: process registry capacity exceeded")
        );
    }

    /// #709: every storage-service instance's bootstrap carries the boot epoch: absent for
    /// the boot's first instances, the reported one for every instance started after the
    /// report; the words a service before #709 reads are what they were.
    #[test]
    fn a_storage_bootstrap_hands_over_the_reported_boot_epoch() {
        use clean_slate_capability::{HolderId, ResourceRef, Rights};
        use clean_slate_service_fixtures::{
            StorageServiceBootstrap, OBJECT_SERVICE_ROLE_ID, STORAGE_SERVICE_HEAP_ADDRESS,
            STORAGE_SERVICE_MODE_OBJECT_SERVICE,
        };
        let mode = STORAGE_SERVICE_MODE_OBJECT_SERVICE;
        let first = super::storage_service_bootstrap(mode, 0, 2048);
        assert_eq!(first.boot_epoch(), None);
        let mut before = StorageServiceBootstrap::new(mode, 0);
        before.heap_address = STORAGE_SERVICE_HEAP_ADDRESS;
        before.heap_bytes = 2048 * 4096;
        assert_eq!(first, before, "nothing else changes");

        let service = HolderId(95);
        let role = crate::capability::grant_root(
            service,
            ResourceRef::object(OBJECT_SERVICE_ROLE_ID),
            Rights::INSPECT,
        )
        .unwrap()
        .encode();
        assert_eq!(
            crate::capability::object::session::report_boot_epoch(service, role, 41),
            0
        );
        let restarted = super::storage_service_bootstrap(mode, 7, 2048);
        assert_eq!(restarted.boot_epoch(), Some(41));
        assert_eq!(restarted.reported_boot_epoch, 41);
        assert_eq!(
            StorageServiceBootstrap {
                reported_boot_epoch: 0,
                previous_handle: 0,
                ..restarted
            },
            before
        );
    }
}

#[cfg(test)]
mod audit_grant_tests {
    /// #665: the kernel's audit store grant names its holder the audit service, whose requests
    /// use the object queue slot kept for it, and its exit forgets it. The capability carries
    /// no `DELEGATE` right, so no other process can come to hold it; and the kept slot follows
    /// the process the kernel granted it to, not any capability.
    #[cfg(not(any(
        feature = "m1-self-test",
        feature = "m2-double-fault-self-test",
        feature = "m2-timer-self-test"
    )))]
    #[test]
    fn the_audit_store_grant_names_the_audit_service_and_cannot_be_delegated() {
        use crate::capability::object::{audit_service_holder, reclaim_object_requests_for_holder};
        use crate::service::grants::BootstrapGrantAuthority;
        use clean_slate_capability::{CapabilityHandle, HolderId, Rights};
        let audit_service = HolderId(93);
        let handle = super::KernelBootstrapGrants
            .grant_audit_store(audit_service.0)
            .unwrap();
        assert_eq!(audit_service_holder(), Some(audit_service));
        let handle = CapabilityHandle::decode(handle).unwrap();
        let record =
            crate::capability::with_capability_space(|table| table.record(handle)).unwrap();
        assert!(!record.rights.contains(Rights::DELEGATE));
        reclaim_object_requests_for_holder(HolderId(94));
        assert_eq!(
            audit_service_holder(),
            Some(audit_service),
            "another's exit"
        );
        reclaim_object_requests_for_holder(audit_service);
        assert_eq!(audit_service_holder(), None);
    }
}
