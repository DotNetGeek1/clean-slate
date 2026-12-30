//! The coordinator-maximum driver (`slatefs_group_driver`, #550) against the host stress test it
//! stands in for in the guest (`slatefs_service_memory_stress.rs`, #719): both run their
//! 64-member groups from the same states, and every figure must be equal.
//!
//! The stress test keeps its workload and its counting allocator private, and it is not edited
//! for this. So its source is compiled in here as a module, and the comparison is put inside it:
//! this file's `thread_local!` stands in for the standard one there, and adds the module
//! `compare` after the item it was asked for. What runs is the stress test's own code, never a
//! copy that could drift. Without the test harness (`harness = false`) the stress test's own
//! `#[test]` is left out of this binary, so its long run is not repeated.

macro_rules! thread_local {
    ($($items:tt)*) => {
        ::std::thread_local! { $($items)* }

        #[path = "slatefs_group_driver/compare.rs"]
        pub mod compare;
    };
}

// The comparison needs a part of it.
#[allow(dead_code, unused_imports)]
#[path = "slatefs_service_memory_stress.rs"]
mod stress;

fn main() {
    // On a thread of its own, as the test harness runs a test.
    std::thread::spawn(stress::compare::run)
        .join()
        .expect("the comparison failed");
}
