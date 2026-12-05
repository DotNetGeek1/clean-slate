//! Counted fault triggers armed after a device has been handed over.
//!
//! [`FaultInjectingBlockDevice`] is a thin front for the sector-level
//! [`FaultDevice`](crate::fault_device::FaultDevice): a [`FaultController`]
//! arms one write or flush fault by its 1-based count, and a reboot keeps only
//! what the device persisted. Crash tests that choose what a power loss keeps
//! use the fault device itself.
//!
//! Since it moved onto the fault device (#532) it differs from the wrapper it
//! replaced in three ways:
//! - [`FaultInjectingBlockDevice::new`] starts from `inner`'s durable bytes:
//!   writes `inner` holds that were never flushed are dropped;
//! - cloning shares one device (and its controller), it no longer copies it;
//! - [`FaultController::arm`] no longer powers a dead device back on; arming
//!   one after its power loss panics. Reboot it with
//!   [`FaultInjectingBlockDevice::rebooted_from_durable`] instead.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::fake::{FakeBlockDevice, FakeBlockDeviceError};
use crate::fault_device::{
    power_loss_error, FailedFlush, FailedWrite, FaultDevice, OpRef, PowerLoss,
};
use crate::{BlockDevice, BlockGeometry, BlockIoError};

/// When an armed fault fires, counted from the moment the plan is armed
/// (counts are cumulative over the device's lifetime, not reset by `arm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultTrigger {
    /// Fire on the `n`th `write_blocks` call (1-based).
    AfterWrite(u64),
    /// Fire on the `n`th `flush` call (1-based).
    AfterFlush(u64),
}

/// What happens when a fault fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAction {
    /// The triggering operation completes against the live image, then the
    /// device powers off: the call returns an error and every later call
    /// fails until the device is rebooted from its durable bytes.
    PowerLoss,
    /// The triggering operation is rejected without touching the live image
    /// and the device stays online.
    IoError(BlockIoError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultPlan {
    pub trigger: FaultTrigger,
    pub action: FaultAction,
}

/// Shared handle used to arm faults on a [`FaultInjectingBlockDevice`] after
/// ownership of the device has moved into the code under test.
#[derive(Clone, Debug)]
pub struct FaultController {
    device: FaultDevice,
    early_persist_writes: Rc<RefCell<Vec<u64>>>,
}

impl FaultController {
    /// Arm `plan`, replacing any plan that has not fired.
    ///
    /// # Panics
    /// If the device has lost power: reboot it first.
    pub fn arm(&self, plan: FaultPlan) {
        assert!(
            !self.device.is_powered_off(),
            "arm does not power a device back on; reboot it with rebooted_from_durable"
        );
        self.device.configure(|config| {
            config.power_loss = None;
            config.failed_writes.clear();
            config.failed_flushes.clear();
            let (ordinal, at) = match plan.trigger {
                FaultTrigger::AfterWrite(n) => (ordinal(n), OpRef::Write(ordinal(n))),
                FaultTrigger::AfterFlush(n) => (ordinal(n), OpRef::Flush(ordinal(n))),
            };
            match (plan.action, plan.trigger) {
                (FaultAction::PowerLoss, _) => {
                    config.power_loss = Some(PowerLoss {
                        at,
                        completes: true,
                    })
                }
                (FaultAction::IoError(error), FaultTrigger::AfterWrite(_)) => {
                    config.failed_writes.push(FailedWrite {
                        write: ordinal,
                        landed: false,
                        error,
                    })
                }
                (FaultAction::IoError(error), FaultTrigger::AfterFlush(_)) => {
                    config.failed_flushes.push(FailedFlush {
                        flush: ordinal,
                        error,
                    })
                }
            }
        });
    }

    /// The device's cache writes these 1-based writes back as soon as they
    /// land, before any flush.
    pub fn set_early_persist_writes(&self, writes: &[u64]) {
        let mut early = self.early_persist_writes.borrow_mut();
        early.clear();
        early.extend_from_slice(writes);
    }

    pub fn write_count(&self) -> u64 {
        count(self.device.write_count())
    }

    pub fn flush_count(&self) -> u64 {
        count(self.device.flush_count())
    }
}

fn ordinal(one_based: u64) -> usize {
    usize::try_from(one_based.checked_sub(1).expect("fault counts start at 1"))
        .expect("count fits usize")
}

fn count(value: usize) -> u64 {
    u64::try_from(value).expect("count fits u64")
}

/// Block device that fails deterministically at counted write/flush
/// boundaries so host tests can exercise a store's crash model.
#[derive(Clone, Debug)]
pub struct FaultInjectingBlockDevice {
    device: FaultDevice,
    controller: FaultController,
}

impl FaultInjectingBlockDevice {
    /// A device whose live and durable images start as `inner`'s durable
    /// bytes.
    pub fn new(inner: FakeBlockDevice) -> Self {
        Self::on(FaultDevice::from_image(
            inner.geometry(),
            inner.durable_bytes(),
        ))
    }

    fn on(device: FaultDevice) -> Self {
        Self {
            controller: FaultController {
                device: device.clone(),
                early_persist_writes: Rc::new(RefCell::new(Vec::new())),
            },
            device,
        }
    }

    pub fn controller(&self) -> FaultController {
        self.controller.clone()
    }

    /// The fault device underneath, to crash it with a plan of one's own.
    pub fn fault_device(&self) -> FaultDevice {
        self.device.clone()
    }

    pub fn durable_bytes(&self) -> Vec<u8> {
        self.device.durable_image()
    }

    /// Model a reboot: a fresh, powered-on device whose live and durable
    /// images both equal this device's durable bytes. Un-flushed writes and
    /// any armed fault plan are discarded.
    pub fn rebooted_from_durable(&self) -> Result<Self, FakeBlockDeviceError> {
        Ok(Self::on(self.device.rebooted(&[])))
    }
}

impl BlockDevice for FaultInjectingBlockDevice {
    fn geometry(&self) -> BlockGeometry {
        self.device.geometry()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        blocks: u32,
        buffer: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.device.read_blocks(lba, blocks, buffer)
    }

    fn write_blocks(&mut self, lba: u64, blocks: u32, buffer: &[u8]) -> Result<(), BlockIoError> {
        let before = self.device.write_count();
        let result = self.device.write_blocks(lba, blocks, buffer);
        if self.device.write_count() > before
            && (result.is_ok() || result == Err(power_loss_error()))
            && self
                .controller
                .early_persist_writes
                .borrow()
                .contains(&count(self.device.write_count()))
        {
            self.device.write_back(before);
        }
        result
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.device.flush()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{BlockDeviceId, BlockGeometry, BlockTransportError};

    fn geometry() -> BlockGeometry {
        BlockGeometry::new(BlockDeviceId::new(11), 512, 8, 4, false).unwrap()
    }

    fn device() -> FaultInjectingBlockDevice {
        FaultInjectingBlockDevice::new(FakeBlockDevice::new(geometry()).unwrap())
    }

    #[test]
    fn power_loss_after_write_keeps_old_durable_bytes() {
        let mut device = device();
        device.controller().arm(FaultPlan {
            trigger: FaultTrigger::AfterWrite(1),
            action: FaultAction::PowerLoss,
        });

        let result = device.write_blocks(0, 1, &vec![0x55; 512]);

        assert_eq!(result, Err(power_loss_error()));
        assert!(device.durable_bytes().iter().all(|byte| *byte == 0));
        assert!(device.rebooted_from_durable().unwrap().durable_bytes() == device.durable_bytes());
    }

    #[test]
    #[should_panic(expected = "does not power a device back on")]
    fn arming_a_device_after_its_power_loss_fails_loudly() {
        let mut device = device();
        let controller = device.controller();
        controller.arm(FaultPlan {
            trigger: FaultTrigger::AfterWrite(1),
            action: FaultAction::PowerLoss,
        });
        assert!(device.write_blocks(0, 1, &vec![1; 512]).is_err());
        controller.arm(FaultPlan {
            trigger: FaultTrigger::AfterWrite(2),
            action: FaultAction::PowerLoss,
        });
    }

    #[test]
    fn configured_write_can_persist_before_flush() {
        let mut device = device();
        device.controller().set_early_persist_writes(&[1]);

        device.write_blocks(0, 1, &vec![0x33; 512]).unwrap();

        assert_eq!(&device.durable_bytes()[..512], &vec![0x33; 512]);
        assert!(device.durable_bytes()[512..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn failed_flush_does_not_make_new_bytes_durable() {
        let mut device = device();
        device.write_blocks(0, 1, &vec![0xaa; 512]).unwrap();
        device.controller().arm(FaultPlan {
            trigger: FaultTrigger::AfterFlush(1),
            action: FaultAction::IoError(power_loss_error()),
        });

        let result = device.flush();

        assert_eq!(result, Err(power_loss_error()));
        assert!(device.durable_bytes().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn power_loss_on_a_flush_completes_it_and_an_io_error_on_a_write_changes_nothing() {
        let reset = BlockIoError::Transport(BlockTransportError::ResetRequired);
        let mut device = device();
        let controller = device.controller();
        controller.arm(FaultPlan {
            trigger: FaultTrigger::AfterWrite(1),
            action: FaultAction::IoError(reset),
        });
        assert_eq!(device.write_blocks(0, 1, &vec![0x11; 512]), Err(reset));
        let mut read = vec![0xff; 512];
        device.read_blocks(0, 1, &mut read).unwrap();
        assert_eq!(read, vec![0; 512]);

        device.write_blocks(1, 1, &vec![0x22; 512]).unwrap();
        controller.arm(FaultPlan {
            trigger: FaultTrigger::AfterFlush(1),
            action: FaultAction::PowerLoss,
        });
        assert_eq!(device.flush(), Err(power_loss_error()));
        assert_eq!(device.flush(), Err(power_loss_error()));
        assert_eq!((controller.write_count(), controller.flush_count()), (2, 1));
        assert!(device.durable_bytes()[..512].iter().all(|byte| *byte == 0));
        assert_eq!(&device.durable_bytes()[512..1024], &vec![0x22; 512]);
    }
}
