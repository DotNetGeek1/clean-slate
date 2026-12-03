//! Capacities shared by every boot. Self-test features do not select these.
//!
//! The task stacks are the expensive part: twenty-five guarded stacks
//! (twenty-four application slots, plus idle) at 128 KiB plus a 4 KiB guard
//! are 3,300 KiB of `.bss`. The mapping-table pool is the next largest
//! static table, at 256 KiB. Everything else below is a few kilobytes.

/// Application and userspace scheduler slots. Idle is extra
/// ([`SCHEDULER_THREAD_SLOTS`]).
///
/// Consumed by the scheduler table, the task-stack array, FPU images,
/// the wait table, and the Linux per-process memory and signal tables.
/// Cost: each of the twenty-five slots owns a 128 KiB stack and a 4 KiB guard. It matches
/// [`PROCESS_REGISTRY_CAPACITY`]: every process runs at least one thread.
pub(crate) const TASK_COUNT: usize = 24;

/// `TASK_COUNT` application slots plus the idle thread.
pub(crate) const SCHEDULER_THREAD_SLOTS: usize = TASK_COUNT + 1;

/// IST stacks: double fault, NMI and machine check (16 KiB each plus a guard).
pub(crate) const IST_STACK_COUNT: usize = 3;

/// Records the boot arms: every scheduler slot (including idle), the boot
/// stack and the [`IST_STACK_COUNT`] IST stacks.
///
/// The record table itself is a few hundred bytes. The stacks it describes
/// are the `TASK_COUNT` cost above.
pub(crate) const MAX_GUARDED_STACKS: usize = SCHEDULER_THREAD_SLOTS + 1 + IST_STACK_COUNT;

/// Process registry slots. The Linux fd-table registry uses the same count.
///
/// Each `Process` carries an inline page-table frame list
/// ([`BASE_ADDRESS_SPACE_PAGE_TABLE_FRAMES`] plus the carve-out tables).
/// Twenty-four of those lists are a few kilobytes. The user-mapping tables are
/// not inline; they live in the pool sized from this capacity.
///
/// Twenty-four (#473): the default desktop runs thirteen processes once it settles (init and
/// twelve rows), and the task monitor, Documents, Settings and a command or two from a shell
/// must fit beside them. The resource snapshot holds as many rows
/// (`clean_slate_native_abi::resources::SNAPSHOT_MAX_ROWS`).
pub(crate) const PROCESS_REGISTRY_CAPACITY: usize = 24;

const _: () = assert!(TASK_COUNT >= PROCESS_REGISTRY_CAPACITY);

/// User pages every address space can track in its pooled mapping table.
///
/// The pool holds `PROCESS_REGISTRY_CAPACITY + 8` tables (spaces in flight
/// during exec, fork and spawn). Each entry is two `u64`s, so the pool is
/// 32 × 512 × 16 = 256 KiB. The largest native space is the network
/// service's: about 400 image pages (RSA/P-384 verification and its TLS
/// scratch heap, #221), an 80-page stack, its bootstrap page and 8 trust pages.
pub(crate) const SMALL_ADDRESS_SPACE_USER_MAPPINGS: usize = 512;

/// User pages one address space can track at most (64 MiB of 4 KiB pages):
/// the ceiling for a Linux process's image, stack, brk and mmap together.
///
/// A space that outgrows its small table moves to one of
/// [`LARGE_USER_MAPPING_TABLES`] large tables, so only big processes pay
/// for the capacity. Each large table is 16,384 × 16 = 256 KiB.
pub(crate) const MAX_ADDRESS_SPACE_USER_MAPPINGS: usize = 16 * 1024;

/// Large mapping tables, shared by every address space (1.25 MiB of `.bss`).
///
/// Four cover two large Linux processes, each with an exec replacement
/// in flight; the fifth is the object storage service's, whose heap is
/// 2048 pages (#304). Beyond that a growing space fails with `ENOMEM` once
/// its small table is full.
pub(crate) const LARGE_USER_MAPPING_TABLES: usize = 5;

/// Page-table frames tracked inside `ProcessAddressSpace`, before the fixed
/// carve-out tables are added.
///
/// One page table maps 2 MiB, so a 64 MiB process needs 32 of them plus
/// its directories. The list is inline and the address space is moved by
/// value on kernel stacks: 61 `u64`s is 488 bytes per address space.
pub(crate) const BASE_ADDRESS_SPACE_PAGE_TABLE_FRAMES: usize = 61;

/// Declared services. The desktop set is ten (storage, audit, console, network, the serial
/// shell, compositor, desktop shell, playground, the terminal's shell and the terminal); the
/// default desktop adds the task monitor, Documents and the file picker (#458), thirteen in all;
/// sixteen leaves room for three more. A `ServiceRecord` is a few dozen bytes, so the table is
/// about a kilobyte.
pub(crate) const SERVICE_REGISTRY_CAPACITY: usize = 16;
