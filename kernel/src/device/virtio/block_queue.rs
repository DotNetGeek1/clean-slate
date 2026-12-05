//! The queued block interface over a device that finishes requests by
//! interrupt (FS1d, #539).
//!
//! [`DeviceBlockQueue`] implements `clean_slate_block::queue::BlockQueue`
//! over a small [`QueueHardware`] trait: the virtio-blk driver behind
//! [`VirtioBlockHardware`] in the kernel, and a test device in host tests that
//! holds several requests, completes them out of order and is reset while it
//! holds them. It settles the three things the trait leaves to the concrete
//! queue:
//!
//! - **Buffers** come from [`DeviceBlockQueue::lease_buffer`], a bounded pool
//!   owned by the hardware. The virtio-blk pool is its one DMA region, so at
//!   most one buffer exists; a dropped buffer goes back to the pool.
//! - **Deadlines.** A request gets `timeout_ns` from the moment it is given to
//!   the device, on the hardware's monotonic clock. Every
//!   [`take_completion`](BlockQueue::take_completion) checks them, and
//!   [`DeviceBlockQueue::next_deadline`] tells a waiter how long it may sleep.
//!   A missed deadline resets the device, which stops its DMA, before the
//!   request ends `TimedOut` and its buffer can be taken back.
//! - **Notification.** The device's completion interrupt wakes a wait key
//!   (for virtio-blk, `service::block_bridge::BLOCK_COMPLETION_KEY`). The
//!   consumer blocks on it with `next_deadline` as its timeout and calls
//!   `take_completion` when woken. `take_completion` harvests finished
//!   requests and starts waiting ones; it never blocks and nothing spins.
//!
//! The queue starts at most `QueueHardware::depth` requests at once. The
//! virtio-blk driver has depth 1; deeper devices are only the host test
//! device so far.

use clean_slate_block::queue::{
    BlockQueue, BlockRequest, CancelOutcome, Completion, Outcome, Rejected, RequestId, RequestKind,
    SubmitError,
};
use clean_slate_block::{BlockGeometry, BlockIoError, BlockTransportError};

use super::block::{BlockResetError, DmaBuffer, VirtioBlockDevice};

/// The device under a [`DeviceBlockQueue`].
pub(crate) trait QueueHardware {
    /// A buffer the device reads a write from or writes a read into.
    type Buffer: AsRef<[u8]> + AsMut<[u8]>;

    fn geometry(&self) -> BlockGeometry;

    /// How many requests the device may hold at once; at least 1.
    fn depth(&self) -> usize;

    /// Monotonic nanoseconds, the clock deadlines are measured on.
    fn now_ns(&self) -> u64;

    /// Whether the device takes requests; a failed reset leaves it closed.
    /// Informational only (logs): the queue never checks it and relies on
    /// `start` refusing a closed device instead.
    fn is_ready(&self) -> bool;

    /// A buffer of `len` bytes from the bounded pool, or `None` when every
    /// buffer is lent out.
    fn lease_buffer(&mut self, len: usize) -> Option<Self::Buffer>;

    /// Give one request to the device. `Err` means the device never got it.
    fn start(
        &mut self,
        id: RequestId,
        request: &mut BlockRequest<Self::Buffer>,
    ) -> Result<(), BlockIoError>;

    /// The next request the device finished. Once it is returned the device
    /// no longer touches that request's buffer. A `Timeout` or
    /// `ResetRequired` result, or an ID the device does not hold, makes the
    /// queue call `reset` at once, even if the device already reset itself,
    /// so `reset` must be harmless on a device holding nothing.
    fn poll(&mut self) -> Option<(RequestId, Result<(), BlockIoError>)>;

    /// Stop the device and forget every request it holds. When this returns,
    /// `Ok` or `Err`, the device touches none of their buffers.
    fn reset(&mut self) -> Result<(), BlockResetError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Waiting,
    Started { deadline_ns: u64 },
    Done(Outcome),
}

struct Slot<B> {
    id: RequestId,
    request: BlockRequest<B>,
    state: SlotState,
}

/// A bounded [`BlockQueue`] of `N` slots over [`QueueHardware`]; see the
/// module documentation.
pub(crate) struct DeviceBlockQueue<H: QueueHardware, const N: usize> {
    hardware: H,
    slots: [Option<Slot<H::Buffer>>; N],
    /// The next ID to issue; `None` once they have run out.
    next_id: Option<u64>,
    timeout_ns: u64,
}

impl<H: QueueHardware, const N: usize> DeviceBlockQueue<H, N> {
    pub(crate) fn new(hardware: H, timeout_ns: u64) -> Self {
        const { assert!(N > 0, "a block queue needs at least one slot") };
        Self {
            hardware,
            slots: core::array::from_fn(|_| None),
            next_id: Some(1),
            timeout_ns,
        }
    }

    pub(crate) fn hardware(&self) -> &H {
        &self.hardware
    }

    /// Fault injection reaches the device through this.
    #[cfg(feature = "m5-block-self-test")]
    pub(crate) fn hardware_mut(&mut self) -> &mut H {
        &mut self.hardware
    }

    pub(crate) fn lease_buffer(&mut self, len: usize) -> Option<H::Buffer> {
        self.hardware.lease_buffer(len)
    }

    /// The earliest deadline of a request the device holds.
    pub(crate) fn next_deadline(&self) -> Option<u64> {
        self.slots
            .iter()
            .flatten()
            .filter_map(|slot| match slot.state {
                SlotState::Started { deadline_ns } => Some(deadline_ns),
                _ => None,
            })
            .min()
    }

    /// Index of the slot with the lowest ID matching `pick`.
    fn oldest(&self, pick: impl Fn(&Slot<H::Buffer>) -> bool) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                slot.as_ref()
                    .filter(|slot| pick(slot))
                    .map(|slot| (slot.id, index))
            })
            .min()
            .map(|(_, index)| index)
    }

    fn started(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| matches!(slot.state, SlotState::Started { .. }))
            .count()
    }

    fn validate(&self, request: &BlockRequest<H::Buffer>) -> Result<(), BlockIoError> {
        let geometry = self.hardware.geometry();
        match request {
            BlockRequest::Read {
                lba,
                blocks,
                buffer,
            } => geometry
                .validate_read(*lba, *blocks, buffer.as_ref().len())
                .map(drop),
            BlockRequest::Write {
                lba,
                blocks,
                buffer,
            } => geometry
                .validate_write(*lba, *blocks, buffer.as_ref().len())
                .map(drop),
            BlockRequest::Flush => Ok(()),
        }
    }

    /// Whether the flush fence keeps request `id` of `kind` from starting: a
    /// flush waits for every earlier request, and everything waits for an
    /// earlier flush.
    fn fenced(&self, id: RequestId, kind: RequestKind) -> bool {
        self.slots.iter().flatten().any(|slot| {
            slot.id < id
                && !matches!(slot.state, SlotState::Done(_))
                && (kind == RequestKind::Flush || slot.request.kind() == RequestKind::Flush)
        })
    }

    /// Give waiting requests to the device, oldest first, while it has room
    /// and the fence allows.
    fn pump(&mut self) {
        while self.started() < self.hardware.depth() {
            let Some(index) = self.oldest(|slot| slot.state == SlotState::Waiting) else {
                return;
            };
            let Some((id, kind)) = self.slots[index]
                .as_ref()
                .map(|slot| (slot.id, slot.request.kind()))
            else {
                return;
            };
            // Everything after a fenced request is fenced too.
            if self.fenced(id, kind) {
                return;
            }
            let deadline_ns = self.hardware.now_ns().saturating_add(self.timeout_ns);
            let Some(slot) = self.slots[index].as_mut() else {
                return;
            };
            match self.hardware.start(id, &mut slot.request) {
                Ok(()) => slot.state = SlotState::Started { deadline_ns },
                Err(error) => self.end(index, Outcome::Failed(error)),
            }
        }
    }

    /// End the request in `index` with `outcome`, and what that means for the
    /// rest: a device that gave up a request gave up all of them, and a flush
    /// that did not complete cancels every later request still waiting.
    fn end(&mut self, index: usize, outcome: Outcome) {
        let Some(slot) = self.slots[index].as_mut() else {
            return;
        };
        slot.state = SlotState::Done(outcome);
        let (id, kind) = (slot.id, slot.request.kind());
        if matches!(outcome, Outcome::TimedOut | Outcome::Reset) {
            // Only `harvest` ends a request this way: the device reported it.
            // Reset it whatever else it holds; a device need not have stopped
            // itself.
            self.reset_device(true);
        } else if kind == RequestKind::Flush && outcome != Outcome::Completed {
            for slot in self.slots.iter_mut().flatten() {
                if slot.id > id && slot.state == SlotState::Waiting {
                    slot.state = SlotState::Done(Outcome::Cancelled);
                }
            }
        }
    }

    /// Reset the device if it holds anything (or `always`), then end every
    /// request it held `Reset` and every waiting one `Cancelled`. The reset
    /// comes first, so no buffer can be taken back while the device may still
    /// reach it.
    fn reset_device(&mut self, always: bool) {
        if always || self.started() > 0 {
            // A failed reset still stops the device (see `QueueHardware`),
            // which then refuses every later start.
            let _ = self.hardware.reset();
        }
        for slot in self.slots.iter_mut().flatten() {
            match slot.state {
                SlotState::Started { .. } => slot.state = SlotState::Done(Outcome::Reset),
                SlotState::Waiting => slot.state = SlotState::Done(Outcome::Cancelled),
                SlotState::Done(_) => {}
            }
        }
    }

    /// Take every finished request off the device.
    fn harvest(&mut self) {
        while let Some((id, result)) = self.hardware.poll() {
            let started = self
                .oldest(|slot| slot.id == id && matches!(slot.state, SlotState::Started { .. }));
            match started {
                Some(index) => self.end(index, outcome_of(result)),
                // The device answered for a request it does not hold, so
                // nothing it says about the others can be trusted.
                None => self.reset_device(true),
            }
        }
    }

    /// End the oldest request past its deadline `TimedOut`, resetting the
    /// device first.
    fn expire(&mut self) {
        let now_ns = self.hardware.now_ns();
        let Some(index) = self.oldest(|slot| {
            matches!(slot.state, SlotState::Started { deadline_ns } if now_ns >= deadline_ns)
        }) else {
            return;
        };
        self.reset_device(false);
        if let Some(slot) = self.slots[index].as_mut() {
            slot.state = SlotState::Done(Outcome::TimedOut);
        }
    }
}

fn outcome_of(result: Result<(), BlockIoError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Completed,
        Err(BlockIoError::Transport(BlockTransportError::Timeout)) => Outcome::TimedOut,
        Err(BlockIoError::Transport(BlockTransportError::ResetRequired)) => Outcome::Reset,
        Err(error) => Outcome::Failed(error),
    }
}

impl<H: QueueHardware, const N: usize> BlockQueue for DeviceBlockQueue<H, N> {
    type Buffer = H::Buffer;

    fn geometry(&self) -> BlockGeometry {
        self.hardware.geometry()
    }

    fn capacity(&self) -> usize {
        N
    }

    fn outstanding(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    fn submit(
        &mut self,
        request: BlockRequest<H::Buffer>,
    ) -> Result<RequestId, Rejected<H::Buffer>> {
        let Some(free) = self.slots.iter().position(Option::is_none) else {
            return Err(Rejected {
                error: SubmitError::QueueFull,
                request,
            });
        };
        if let Err(error) = self.validate(&request) {
            return Err(Rejected {
                error: SubmitError::Invalid(error),
                request,
            });
        }
        let Some(raw) = self.next_id else {
            return Err(Rejected {
                error: SubmitError::IdsExhausted,
                request,
            });
        };
        let id = RequestId::new(raw);
        self.next_id = raw.checked_add(1);
        self.slots[free] = Some(Slot {
            id,
            request,
            state: SlotState::Waiting,
        });
        self.pump();
        Ok(id)
    }

    fn cancel(&mut self, id: RequestId) -> CancelOutcome {
        let Some(index) = self.oldest(|slot| slot.id == id) else {
            return CancelOutcome::Unknown;
        };
        match self.slots[index].as_ref().map(|slot| slot.state) {
            Some(SlotState::Waiting) => {
                self.end(index, Outcome::Cancelled);
                self.pump();
                CancelOutcome::Cancelled
            }
            Some(SlotState::Started { .. }) => CancelOutcome::Started,
            Some(SlotState::Done(_)) => CancelOutcome::Terminal,
            None => CancelOutcome::Unknown,
        }
    }

    fn take_completion(&mut self) -> Option<Completion<H::Buffer>> {
        self.harvest();
        self.expire();
        self.pump();
        let index = self.oldest(|slot| matches!(slot.state, SlotState::Done(_)))?;
        let SlotState::Done(outcome) = self.slots[index].as_ref()?.state else {
            return None;
        };
        let slot = self.slots[index].take()?;
        Some(Completion {
            id: slot.id,
            kind: slot.request.kind(),
            outcome,
            buffer: slot.request.into_buffer(),
        })
    }

    fn reset(&mut self) {
        self.reset_device(false);
    }
}

impl<H: QueueHardware, const N: usize> Drop for DeviceBlockQueue<H, N> {
    /// The buffers drop with the slots, so the device lets go of them first.
    fn drop(&mut self) {
        if self.started() > 0 {
            let _ = self.hardware.reset();
        }
    }
}

/// The virtio-blk driver as [`QueueHardware`]: depth 1, buffers lent from its
/// DMA region, deadlines on the TSC monotonic clock, and the reset after a
/// timeout from #199.
pub(crate) struct VirtioBlockHardware {
    device: VirtioBlockDevice,
    in_flight: Option<RequestId>,
}

impl VirtioBlockHardware {
    pub(crate) fn new(device: VirtioBlockDevice) -> Self {
        Self {
            device,
            in_flight: None,
        }
    }

    #[cfg(feature = "m5-block-self-test")]
    pub(crate) fn device(&self) -> &VirtioBlockDevice {
        &self.device
    }

    #[cfg(feature = "m5-block-self-test")]
    pub(crate) fn device_mut(&mut self) -> &mut VirtioBlockDevice {
        &mut self.device
    }
}

impl QueueHardware for VirtioBlockHardware {
    type Buffer = DmaBuffer;

    fn geometry(&self) -> BlockGeometry {
        self.device.geometry()
    }

    fn depth(&self) -> usize {
        1
    }

    fn now_ns(&self) -> u64 {
        crate::time::monotonic_ns()
    }

    fn is_ready(&self) -> bool {
        self.device.is_ready()
    }

    fn lease_buffer(&mut self, len: usize) -> Option<DmaBuffer> {
        self.device.lease_dma_buffer(len)
    }

    fn start(
        &mut self,
        id: RequestId,
        request: &mut BlockRequest<DmaBuffer>,
    ) -> Result<(), BlockIoError> {
        if self.in_flight.is_some() {
            return Err(BlockIoError::Transport(BlockTransportError::ResetRequired));
        }
        match request {
            BlockRequest::Read {
                lba,
                blocks,
                buffer,
            } => self.device.submit_read_into(*lba, *blocks, buffer)?,
            BlockRequest::Write {
                lba,
                blocks,
                buffer,
            } => self.device.submit_write_from(*lba, *blocks, buffer)?,
            BlockRequest::Flush => self.device.submit_flush()?,
        }
        self.in_flight = Some(id);
        Ok(())
    }

    fn poll(&mut self) -> Option<(RequestId, Result<(), BlockIoError>)> {
        let id = self.in_flight?;
        let result = self.device.take_completion(None)?;
        self.in_flight = None;
        Some((id, result))
    }

    /// With nothing in flight, including after the driver reset itself on a
    /// bad completion, this resets nothing and counts no reset.
    fn reset(&mut self) -> Result<(), BlockResetError> {
        self.in_flight = None;
        self.device.abandon_in_flight()
    }
}

/// A host test device: it holds up to `depth` requests, finishes them in
/// whatever order a test says, and is reset while it holds them. Its buffers
/// panic if anyone touches them while the device owns them.
#[cfg(test)]
pub(crate) mod test_device {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use clean_slate_block::queue::{BlockRequest, RequestId, RequestKind};
    use clean_slate_block::{BlockDeviceId, BlockGeometry, BlockIoError, BlockTransportError};

    use super::QueueHardware;
    use crate::device::virtio::block::BlockResetError;

    pub(crate) const BLOCK: usize = 512;
    pub(crate) const BLOCKS: usize = 8;
    /// What a freshly leased buffer holds.
    pub(crate) const POISON: u8 = 0xa5;

    #[derive(Debug)]
    pub(crate) struct GuardedBuffer {
        bytes: Vec<u8>,
        device_owned: Rc<Cell<bool>>,
        lent: Rc<Cell<usize>>,
    }

    impl GuardedBuffer {
        pub(crate) fn device_owned(&self) -> bool {
            self.device_owned.get()
        }
    }

    impl AsRef<[u8]> for GuardedBuffer {
        fn as_ref(&self) -> &[u8] {
            assert!(
                !self.device_owned.get(),
                "buffer read while the device owns it"
            );
            &self.bytes
        }
    }

    impl AsMut<[u8]> for GuardedBuffer {
        fn as_mut(&mut self) -> &mut [u8] {
            assert!(
                !self.device_owned.get(),
                "buffer written while the device owns it"
            );
            &mut self.bytes
        }
    }

    impl Drop for GuardedBuffer {
        fn drop(&mut self) {
            // A second panic while unwinding would abort the test run.
            if !std::thread::panicking() {
                assert!(
                    !self.device_owned.get(),
                    "buffer dropped while the device owns it"
                );
            }
            self.lent.set(self.lent.get() - 1);
        }
    }

    pub(crate) struct Held {
        pub(crate) id: RequestId,
        kind: RequestKind,
        lba: u64,
        data: Vec<u8>,
        owned: Rc<Cell<bool>>,
    }

    pub(crate) struct DeviceState {
        pub(crate) now_ns: u64,
        /// What reads see: every completed write.
        pub(crate) disk: Vec<u8>,
        /// What survives power loss: the disk at the last completed flush.
        pub(crate) durable: Vec<u8>,
        pub(crate) held: Vec<Held>,
        finished: VecDeque<(RequestId, Result<(), BlockIoError>)>,
        /// Every request given to the device, in order.
        pub(crate) started: Vec<RequestId>,
        pub(crate) resets: u32,
        pub(crate) reset_fails: bool,
        pub(crate) failed_closed: bool,
        /// The next start fails with this error.
        pub(crate) refuse_next_start: Option<BlockIoError>,
        /// Finish every request as soon as it starts, inside `start`.
        pub(crate) finish_on_start: bool,
        lent: Rc<Cell<usize>>,
        pool: usize,
    }

    impl DeviceState {
        pub(crate) fn holds(&self, id: RequestId) -> bool {
            self.held.iter().any(|held| held.id == id)
        }

        pub(crate) fn lent(&self) -> usize {
            self.lent.get()
        }

        pub(crate) fn fill_block(&mut self, lba: usize, byte: u8) {
            self.disk[lba * BLOCK..(lba + 1) * BLOCK].fill(byte);
        }

        pub(crate) fn block(&self, image: &[u8], lba: usize) -> Vec<u8> {
            image[lba * BLOCK..(lba + 1) * BLOCK].to_vec()
        }

        /// Finish held request `id` with `result`; its buffer is the
        /// caller's again once the queue reports it.
        pub(crate) fn finish(&mut self, id: RequestId, result: Result<(), BlockIoError>) {
            let index = self
                .held
                .iter()
                .position(|held| held.id == id)
                .expect("the device holds the request it finishes");
            let held = self.held.remove(index);
            held.owned.set(false);
            if result.is_ok() {
                match held.kind {
                    RequestKind::Write => {
                        let start = held.lba as usize * BLOCK;
                        self.disk[start..start + held.data.len()].copy_from_slice(&held.data);
                    }
                    RequestKind::Flush => self.durable.clone_from(&self.disk),
                    RequestKind::Read => {}
                }
            }
            self.finished.push_back((id, result));
        }

        /// Report a completion for `id` whether or not the device holds it.
        pub(crate) fn post(&mut self, id: RequestId, result: Result<(), BlockIoError>) {
            self.finished.push_back((id, result));
        }
    }

    pub(crate) struct TestHardware {
        state: Rc<RefCell<DeviceState>>,
        depth: usize,
    }

    /// A device holding up to `depth` requests, with `pool` buffers.
    pub(crate) fn test_hardware(
        depth: usize,
        pool: usize,
    ) -> (TestHardware, Rc<RefCell<DeviceState>>) {
        let state = Rc::new(RefCell::new(DeviceState {
            now_ns: 0,
            disk: vec![0; BLOCK * BLOCKS],
            durable: vec![0; BLOCK * BLOCKS],
            held: Vec::new(),
            finished: VecDeque::new(),
            started: Vec::new(),
            resets: 0,
            reset_fails: false,
            failed_closed: false,
            refuse_next_start: None,
            finish_on_start: false,
            lent: Rc::new(Cell::new(0)),
            pool,
        }));
        let hardware = TestHardware {
            state: Rc::clone(&state),
            depth,
        };
        (hardware, state)
    }

    impl QueueHardware for TestHardware {
        type Buffer = GuardedBuffer;

        fn geometry(&self) -> BlockGeometry {
            BlockGeometry::new(
                BlockDeviceId::new(77),
                BLOCK as u32,
                BLOCKS as u64,
                4,
                false,
            )
            .unwrap()
        }

        fn depth(&self) -> usize {
            self.depth
        }

        fn now_ns(&self) -> u64 {
            self.state.borrow().now_ns
        }

        fn is_ready(&self) -> bool {
            !self.state.borrow().failed_closed
        }

        fn lease_buffer(&mut self, len: usize) -> Option<GuardedBuffer> {
            let state = self.state.borrow();
            if state.lent.get() >= state.pool {
                return None;
            }
            state.lent.set(state.lent.get() + 1);
            Some(GuardedBuffer {
                // Poison, so nothing can pass for a zeroed read.
                bytes: vec![POISON; len],
                device_owned: Rc::new(Cell::new(false)),
                lent: Rc::clone(&state.lent),
            })
        }

        fn start(
            &mut self,
            id: RequestId,
            request: &mut BlockRequest<GuardedBuffer>,
        ) -> Result<(), BlockIoError> {
            let mut state = self.state.borrow_mut();
            if state.failed_closed {
                return Err(BlockIoError::Transport(BlockTransportError::ResetRequired));
            }
            if let Some(error) = state.refuse_next_start.take() {
                return Err(error);
            }
            assert!(state.held.len() < self.depth, "queue overfilled the device");
            assert!(
                state
                    .held
                    .iter()
                    .all(|held| held.kind != RequestKind::Flush),
                "a request started while a flush was on the device"
            );
            let kind = request.kind();
            assert!(
                kind != RequestKind::Flush || state.held.is_empty(),
                "a flush started before every earlier request finished"
            );
            let (lba, data, owned) = match request {
                BlockRequest::Read { lba, buffer, .. } => {
                    // A DMA read may land any time before completion; this
                    // device does it at once.
                    let start = *lba as usize * BLOCK;
                    let len = buffer.bytes.len();
                    buffer
                        .as_mut()
                        .copy_from_slice(&state.disk[start..start + len]);
                    (*lba, Vec::new(), Rc::clone(&buffer.device_owned))
                }
                BlockRequest::Write { lba, buffer, .. } => (
                    *lba,
                    buffer.as_ref().to_vec(),
                    Rc::clone(&buffer.device_owned),
                ),
                BlockRequest::Flush => (0, Vec::new(), Rc::new(Cell::new(false))),
            };
            owned.set(kind != RequestKind::Flush);
            state.held.push(Held {
                id,
                kind,
                lba,
                data,
                owned,
            });
            state.started.push(id);
            if state.finish_on_start {
                state.finish(id, Ok(()));
            }
            Ok(())
        }

        fn poll(&mut self) -> Option<(RequestId, Result<(), BlockIoError>)> {
            self.state.borrow_mut().finished.pop_front()
        }

        fn reset(&mut self) -> Result<(), BlockResetError> {
            let mut state = self.state.borrow_mut();
            state.resets += 1;
            for held in state.held.drain(..) {
                held.owned.set(false);
            }
            state.finished.clear();
            if state.reset_fails {
                state.failed_closed = true;
                return Err(BlockResetError::Stuck);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use clean_slate_block::queue::{
        BlockQueue, BlockRequest, CancelOutcome, Completion, Outcome, RequestId, RequestKind,
        SubmitError,
    };
    use clean_slate_block::{BlockIoError, BlockRequestError, BlockTransportError};

    use super::test_device::{
        test_hardware, DeviceState, GuardedBuffer, TestHardware, BLOCK, POISON,
    };
    use super::{DeviceBlockQueue, QueueHardware};

    const TIMEOUT: u64 = 1_000;

    type Queue<const N: usize> = DeviceBlockQueue<TestHardware, N>;

    fn queue<const N: usize>(depth: usize, pool: usize) -> (Queue<N>, Rc<RefCell<DeviceState>>) {
        let (hardware, state) = test_hardware(depth, pool);
        (DeviceBlockQueue::new(hardware, TIMEOUT), state)
    }

    fn write<const N: usize>(
        queue: &mut Queue<N>,
        lba: u64,
        byte: u8,
    ) -> BlockRequest<GuardedBuffer> {
        let mut buffer = queue.lease_buffer(BLOCK).expect("a free buffer");
        buffer.as_mut().fill(byte);
        BlockRequest::Write {
            lba,
            blocks: 1,
            buffer,
        }
    }

    fn read<const N: usize>(queue: &mut Queue<N>, lba: u64) -> BlockRequest<GuardedBuffer> {
        BlockRequest::Read {
            lba,
            blocks: 1,
            buffer: queue.lease_buffer(BLOCK).expect("a free buffer"),
        }
    }

    fn submit<const N: usize>(
        queue: &mut Queue<N>,
        request: BlockRequest<GuardedBuffer>,
    ) -> RequestId {
        queue.submit(request).expect("request accepted")
    }

    fn submit_write<const N: usize>(queue: &mut Queue<N>, lba: u64, byte: u8) -> RequestId {
        let request = write(queue, lba, byte);
        submit(queue, request)
    }

    fn submit_read<const N: usize>(queue: &mut Queue<N>, lba: u64) -> RequestId {
        let request = read(queue, lba);
        submit(queue, request)
    }

    fn take<const N: usize>(queue: &mut Queue<N>) -> Completion<GuardedBuffer> {
        queue.take_completion().expect("a completion is ready")
    }

    fn outcome<const N: usize>(queue: &mut Queue<N>) -> (RequestId, Outcome) {
        let completion = take(queue);
        (completion.id, completion.outcome)
    }

    fn set_now(state: &Rc<RefCell<DeviceState>>, now_ns: u64) {
        state.borrow_mut().now_ns = now_ns;
    }

    fn finish(state: &Rc<RefCell<DeviceState>>, id: RequestId) {
        state.borrow_mut().finish(id, Ok(()));
    }

    /// #539 acceptance: a timed-out request ends `TimedOut` only after the
    /// device was reset, and its buffer is never handed out again before then.
    #[test]
    fn a_timed_out_request_completes_after_the_reset_and_keeps_its_buffer_until_then() {
        let (mut queue, state) = queue::<2>(1, 2);
        let slow = submit_read(&mut queue, 0);
        let behind = submit_write(&mut queue, 1, 0xaa);
        assert!(state.borrow().holds(slow));
        assert_eq!(queue.next_deadline(), Some(TIMEOUT));

        set_now(&state, TIMEOUT - 1);
        assert!(
            queue.take_completion().is_none(),
            "never blocks, nothing done"
        );
        assert!(queue.lease_buffer(BLOCK).is_none(), "both buffers are lent");
        assert_eq!(queue.outstanding(), 2);
        assert_eq!(state.borrow().resets, 0);

        set_now(&state, TIMEOUT);
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (slow, Outcome::TimedOut)
        );
        assert_eq!(state.borrow().resets, 1);
        assert!(state.borrow().held.is_empty());
        let buffer = completion.buffer.expect("a read returns its buffer");
        assert!(!buffer.device_owned());
        assert_eq!(buffer.as_ref().len(), BLOCK);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (behind, Outcome::Cancelled)
        );
        assert_eq!(completion.buffer.unwrap().as_ref(), &[0xaa; BLOCK][..]);
        assert_eq!(state.borrow().started, [slow]);

        drop(buffer);
        assert_eq!(state.borrow().lent(), 0);
        let after = submit_write(&mut queue, 1, 0xbb);
        assert!(after > behind);
        finish(&state, after);
        assert_eq!(outcome(&mut queue), (after, Outcome::Completed));
        assert_eq!(state.borrow().block(&state.borrow().disk, 1), [0xbb; BLOCK]);
    }

    #[test]
    fn a_started_request_cannot_be_cancelled_and_a_waiting_one_can() {
        let (mut queue, state) = queue::<3>(1, 3);
        let running = submit_write(&mut queue, 0, 0x01);
        let waiting = submit_write(&mut queue, 1, 0x02);

        assert_eq!(queue.cancel(running), CancelOutcome::Started);
        assert_eq!(queue.cancel(waiting), CancelOutcome::Cancelled);
        assert_eq!(queue.cancel(waiting), CancelOutcome::Terminal);
        assert_eq!(queue.cancel(RequestId::new(99)), CancelOutcome::Unknown);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (waiting, Outcome::Cancelled)
        );
        assert_eq!(completion.buffer.unwrap().as_ref(), &[0x02; BLOCK][..]);
        assert!(queue.take_completion().is_none());

        finish(&state, running);
        assert_eq!(outcome(&mut queue), (running, Outcome::Completed));
        assert_eq!(state.borrow().started, [running]);
        assert_eq!(queue.cancel(running), CancelOutcome::Unknown);
    }

    #[test]
    fn reset_ends_started_requests_reset_and_waiting_ones_cancelled() {
        let (mut queue, state) = queue::<4>(2, 4);
        let first = submit_write(&mut queue, 0, 0x10);
        let second = submit_write(&mut queue, 1, 0x11);
        let third = submit_write(&mut queue, 2, 0x12);
        assert!(state.borrow().holds(first) && state.borrow().holds(second));

        queue.reset();

        assert_eq!(state.borrow().resets, 1);
        let mut outcomes = Vec::new();
        while let Some(completion) = queue.take_completion() {
            assert!(!completion.buffer.as_ref().unwrap().device_owned());
            outcomes.push((completion.id, completion.outcome));
        }
        assert_eq!(
            outcomes,
            [
                (first, Outcome::Reset),
                (second, Outcome::Reset),
                (third, Outcome::Cancelled),
            ]
        );
        assert_eq!(state.borrow().lent(), 0);
        let after = submit_read(&mut queue, 0);
        assert!(state.borrow().holds(after));
    }

    #[test]
    fn completions_come_back_in_the_order_the_device_finishes() {
        let (mut queue, state) = queue::<3>(3, 3);
        let a = submit_write(&mut queue, 0, 0x20);
        let b = submit_write(&mut queue, 1, 0x21);
        let c = submit_read(&mut queue, 5);
        assert_eq!(state.borrow().held.len(), 3);

        finish(&state, c);
        assert_eq!(outcome(&mut queue), (c, Outcome::Completed));
        assert!(queue.take_completion().is_none());
        finish(&state, a);
        assert_eq!(outcome(&mut queue), (a, Outcome::Completed));
        finish(&state, b);
        assert_eq!(outcome(&mut queue), (b, Outcome::Completed));
        assert_eq!(queue.outstanding(), 0);
    }

    /// With several requests at the device, a flush waits for every earlier
    /// one, holds every later one back, and covers all earlier writes.
    #[test]
    fn a_flush_fence_covers_every_earlier_write_with_several_outstanding() {
        let (mut queue, state) = queue::<4>(3, 4);
        let a = submit_write(&mut queue, 0, 0x30);
        let b = submit_write(&mut queue, 1, 0x31);
        let fence = submit(&mut queue, BlockRequest::Flush);
        let c = submit_write(&mut queue, 2, 0x32);
        assert_eq!(state.borrow().started, [a, b]);

        finish(&state, b);
        assert_eq!(outcome(&mut queue), (b, Outcome::Completed));
        assert_eq!(state.borrow().started, [a, b], "the flush waits for a");

        finish(&state, a);
        assert_eq!(outcome(&mut queue), (a, Outcome::Completed));
        assert_eq!(state.borrow().started, [a, b, fence]);
        assert!(!state.borrow().holds(c), "c waits behind the flush");

        finish(&state, fence);
        let completion = take(&mut queue);
        assert_eq!(
            (
                completion.id,
                completion.outcome,
                completion.buffer.is_none()
            ),
            (fence, Outcome::Completed, true)
        );
        let durable = state.borrow().durable.clone();
        assert_eq!(state.borrow().block(&durable, 0), [0x30; BLOCK]);
        assert_eq!(state.borrow().block(&durable, 1), [0x31; BLOCK]);
        assert!(state.borrow().holds(c));

        finish(&state, c);
        assert_eq!(outcome(&mut queue), (c, Outcome::Completed));
        let durable = state.borrow().durable.clone();
        assert_eq!(state.borrow().block(&durable, 2), [0; BLOCK]);
    }

    #[test]
    fn a_failed_flush_cancels_every_later_request_before_it_starts() {
        let (mut queue, state) = queue::<4>(3, 4);
        let a = submit_write(&mut queue, 0, 0x40);
        let fence = submit(&mut queue, BlockRequest::Flush);
        let selector = submit_write(&mut queue, 1, 0x41);
        let reader = submit_read(&mut queue, 0);

        finish(&state, a);
        assert_eq!(outcome(&mut queue), (a, Outcome::Completed));
        let fault = BlockIoError::Transport(BlockTransportError::DeviceFault);
        state.borrow_mut().finish(fence, Err(fault));

        assert_eq!(outcome(&mut queue), (fence, Outcome::Failed(fault)));
        assert_eq!(outcome(&mut queue), (selector, Outcome::Cancelled));
        assert_eq!(outcome(&mut queue), (reader, Outcome::Cancelled));
        assert_eq!(state.borrow().started, [a, fence]);
        assert_eq!(state.borrow().resets, 0);
    }

    #[test]
    fn a_timeout_with_several_outstanding_resets_the_rest_and_cancels_the_waiting() {
        let (mut queue, state) = queue::<4>(2, 4);
        let slow = submit_write(&mut queue, 0, 0x50);
        set_now(&state, 10);
        let other = submit_write(&mut queue, 1, 0x51);
        let waiting = submit_write(&mut queue, 2, 0x52);
        assert_eq!(queue.next_deadline(), Some(TIMEOUT));

        set_now(&state, TIMEOUT);
        assert_eq!(outcome(&mut queue), (slow, Outcome::TimedOut));
        assert_eq!(outcome(&mut queue), (other, Outcome::Reset));
        assert_eq!(outcome(&mut queue), (waiting, Outcome::Cancelled));
        assert_eq!(state.borrow().resets, 1);
        assert_eq!(state.borrow().started, [slow, other]);
    }

    #[test]
    fn a_device_reset_of_one_request_resets_the_others_it_held() {
        let (mut queue, state) = queue::<3>(2, 3);
        let a = submit_write(&mut queue, 0, 0x60);
        let b = submit_write(&mut queue, 1, 0x61);
        let c = submit_write(&mut queue, 2, 0x62);
        state.borrow_mut().finish(
            b,
            Err(BlockIoError::Transport(BlockTransportError::ResetRequired)),
        );

        let outcomes: Vec<_> = (0..3).map(|_| outcome(&mut queue)).collect();
        assert_eq!(
            outcomes,
            [
                (a, Outcome::Reset),
                (b, Outcome::Reset),
                (c, Outcome::Cancelled)
            ]
        );
        assert_eq!(state.borrow().resets, 1, "a was still on the device");
    }

    #[test]
    fn a_request_the_device_refuses_fails_without_starting() {
        let (mut queue, state) = queue::<2>(1, 2);
        let fault = BlockIoError::Transport(BlockTransportError::DeviceFault);
        state.borrow_mut().refuse_next_start = Some(fault);
        let refused = submit_write(&mut queue, 0, 0x70);
        let next = submit_write(&mut queue, 1, 0x71);

        assert_eq!(outcome(&mut queue), (refused, Outcome::Failed(fault)));
        assert_eq!(state.borrow().started, [next]);
    }

    #[test]
    fn a_failed_reset_closes_the_device_and_later_requests_fail() {
        let (mut queue, state) = queue::<2>(1, 2);
        state.borrow_mut().reset_fails = true;
        let slow = submit_read(&mut queue, 0);
        set_now(&state, TIMEOUT);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (slow, Outcome::TimedOut)
        );
        assert!(!completion.buffer.unwrap().device_owned());
        assert!(!queue.hardware().is_ready());

        let later = submit_read(&mut queue, 0);
        assert_eq!(
            outcome(&mut queue),
            (
                later,
                Outcome::Failed(BlockIoError::Transport(BlockTransportError::ResetRequired))
            )
        );
    }

    #[test]
    fn a_completion_for_a_request_the_device_does_not_hold_resets_it() {
        let (mut queue, state) = queue::<2>(2, 2);
        let a = submit_write(&mut queue, 0, 0x80);
        state.borrow_mut().post(RequestId::new(42), Ok(()));

        assert_eq!(outcome(&mut queue), (a, Outcome::Reset));
        assert_eq!(state.borrow().resets, 1);
    }

    #[test]
    fn dropping_the_queue_resets_the_device_before_its_buffers_drop() {
        let (mut queue, state) = queue::<2>(1, 2);
        submit_write(&mut queue, 0, 0x90);
        submit_read(&mut queue, 1);

        // A buffer dropped while the device owns it panics.
        drop(queue);

        assert_eq!(state.borrow().resets, 1);
        assert_eq!(state.borrow().lent(), 0);
    }

    #[test]
    fn rejected_requests_come_back_whole_and_take_no_id() {
        let (mut queue, state) = queue::<1>(1, 3);
        let short = BlockRequest::Read {
            lba: 0,
            blocks: 2,
            buffer: queue.lease_buffer(BLOCK).unwrap(),
        };
        let rejected = queue.submit(short).unwrap_err();
        assert_eq!(
            rejected.error,
            SubmitError::Invalid(BlockIoError::InvalidRequest(
                BlockRequestError::BufferLengthMismatch {
                    buffer_len: BLOCK,
                    expected_len: 2 * BLOCK,
                }
            ))
        );
        drop(rejected);

        let first = submit_read(&mut queue, 0);
        assert_eq!(first, RequestId::new(1));
        let request = write(&mut queue, 1, 0xa0);
        let full = queue.submit(request).unwrap_err();
        assert_eq!(full.error, SubmitError::QueueFull);
        assert_eq!(
            full.request.into_buffer().unwrap().as_ref(),
            &[0xa0; BLOCK][..]
        );
        assert_eq!(state.borrow().started, [first]);

        finish(&state, first);
        take(&mut queue);
        queue.next_id = Some(u64::MAX);
        assert_eq!(
            submit(&mut queue, BlockRequest::Flush),
            RequestId::new(u64::MAX)
        );
        finish(&state, RequestId::new(u64::MAX));
        take(&mut queue);
        let exhausted = queue.submit(BlockRequest::Flush).unwrap_err();
        assert_eq!(exhausted.error, SubmitError::IdsExhausted);
    }

    #[test]
    fn the_pool_is_bounded_and_dropped_buffers_return_to_it() {
        let (mut queue, state) = queue::<2>(1, 1);
        let buffer = queue.lease_buffer(BLOCK).unwrap();
        assert!(queue.lease_buffer(BLOCK).is_none());
        assert_eq!(state.borrow().lent(), 1);
        drop(buffer);
        assert!(queue.lease_buffer(2 * BLOCK).is_some());
    }

    #[test]
    fn a_flush_kind_is_reported_with_no_buffer() {
        let (mut queue, state) = queue::<1>(1, 1);
        let fence = submit(&mut queue, BlockRequest::Flush);
        finish(&state, fence);
        let completion = take(&mut queue);
        assert_eq!(completion.kind, RequestKind::Flush);
        assert!(completion.buffer.is_none());
        assert_eq!(vec![completion.id], state.borrow().started);
    }

    /// The test device does not reset itself when it reports a request
    /// reset or timed out; the queue resets it, even with nothing else held.
    #[test]
    fn a_reported_reset_or_timeout_resets_the_device_even_with_nothing_else_held() {
        for error in [
            BlockTransportError::ResetRequired,
            BlockTransportError::Timeout,
        ] {
            let (mut queue, state) = queue::<2>(1, 2);
            let only = submit_write(&mut queue, 0, 0xb0);
            state
                .borrow_mut()
                .finish(only, Err(BlockIoError::Transport(error)));
            assert_eq!(state.borrow().resets, 0);

            let completion = take(&mut queue);
            let expected = match error {
                BlockTransportError::Timeout => Outcome::TimedOut,
                _ => Outcome::Reset,
            };
            assert_eq!((completion.id, completion.outcome), (only, expected));
            assert_eq!(state.borrow().resets, 1);
        }
    }

    #[test]
    fn a_completion_for_an_unknown_id_resets_the_device_with_nothing_started() {
        let (mut queue, state) = queue::<2>(1, 2);
        state.borrow_mut().post(RequestId::new(7), Ok(()));

        assert!(queue.take_completion().is_none());
        assert_eq!(state.borrow().resets, 1);
        let after = submit_write(&mut queue, 0, 0xc0);
        assert!(state.borrow().holds(after));
    }

    #[test]
    fn a_leased_buffer_starts_poisoned() {
        let (mut queue, _state) = queue::<1>(1, 1);
        let buffer = queue.lease_buffer(BLOCK).unwrap();
        assert!(buffer.as_ref().iter().all(|byte| *byte == POISON));
    }
}
