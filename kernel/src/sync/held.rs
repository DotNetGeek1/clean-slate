//! Debug-only re-entry counts for the kernel globals handed out as `&mut` (#521, #576): the
//! service lifecycle controller, the scheduler and the process registry.
//!
//! A method of one of them that calls out of its own type holds `&mut self` until it returns,
//! so nothing it reaches may take the same global again, not even to read it. Host tests and
//! `system-test-hooks` kernels count those methods in the global's [`HeldCount`] while they
//! run, and the global's accessors panic while the count is not zero. Other kernels compile
//! none of it: [`HeldCount`] holds nothing and both of its calls do nothing.

#[cfg(any(test, feature = "system-test-hooks"))]
mod count {
    use crate::sync::global_cell::GlobalCell;

    /// How many counted methods of one global are running.
    pub(crate) struct HeldCount {
        depth: GlobalCell<u32>,
        refusal: &'static str,
    }

    impl HeldCount {
        /// A count whose accessors panic with `refusal` while it is not zero.
        pub(crate) const fn new(refusal: &'static str) -> Self {
            Self {
                depth: GlobalCell::new(0),
                refusal,
            }
        }

        /// One counted method is running until the returned guard drops.
        pub(crate) fn enter(&'static self) -> Held {
            unsafe { *self.depth.get() += 1 };
            Held(self)
        }

        /// Panics while a counted method is running.
        pub(crate) fn assert_free(&self) {
            assert!(unsafe { *self.depth.get() } == 0, "{}", self.refusal);
        }
    }

    /// One counted method is running.
    pub(crate) struct Held(&'static HeldCount);

    impl Drop for Held {
        fn drop(&mut self) {
            unsafe { *self.0.depth.get() -= 1 };
        }
    }
}

#[cfg(not(any(test, feature = "system-test-hooks")))]
mod count {
    pub(crate) struct HeldCount;

    impl HeldCount {
        pub(crate) const fn new(_refusal: &'static str) -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn enter(&'static self) -> Held {
            Held
        }

        #[inline(always)]
        pub(crate) fn assert_free(&self) {}
    }

    pub(crate) struct Held;
}

pub(crate) use count::HeldCount;

#[cfg(test)]
std::thread_local! {
    static PROBE: core::cell::Cell<Option<fn()>> = const { core::cell::Cell::new(None) };
}

/// Host tests only: `probe` runs at each place a counted method calls out to (a lifecycle
/// wake, the scheduler's clock read, the audit ring's member table), standing in for a second
/// borrow reached from there.
#[cfg(test)]
pub(crate) fn set_probe(probe: fn()) {
    PROBE.with(|slot| slot.set(Some(probe)));
}

/// Runs the probe [`set_probe`] set on this test thread, if any.
#[cfg(test)]
pub(crate) fn run_probe() {
    if let Some(probe) = PROBE.with(|slot| slot.get()) {
        probe();
    }
}
