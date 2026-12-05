//! Bounded queued block interface (FS1d, #534).
//!
//! [`BlockQueue`] sits above the synchronous [`BlockDevice`] contract. A
//! caller submits a [`BlockRequest`] that owns its buffer, gets back a
//! [`RequestId`] chosen by the queue, and later takes exactly one terminal
//! [`Completion`] for that ID, which hands the buffer back. Between submit and
//! completion the queue owns the buffer, so the type system stops a caller
//! from reading or writing memory the device may still be using:
//!
//! ```compile_fail,E0382
//! use clean_slate_block::queue::{BlockQueue, BlockRequest, SyncBlockQueue};
//! # use clean_slate_block::{BlockDevice, BlockDeviceId, BlockGeometry, BlockIoError};
//! # struct D;
//! # impl BlockDevice for D {
//! #     fn geometry(&self) -> BlockGeometry {
//! #         BlockGeometry::new(BlockDeviceId::new(1), 512, 8, 4, false).unwrap()
//! #     }
//! #     fn read_blocks(&mut self, _: u64, _: u32, _: &mut [u8]) -> Result<(), BlockIoError> { Ok(()) }
//! #     fn write_blocks(&mut self, _: u64, _: u32, _: &[u8]) -> Result<(), BlockIoError> { Ok(()) }
//! #     fn flush(&mut self) -> Result<(), BlockIoError> { Ok(()) }
//! # }
//! let mut queue: SyncBlockQueue<D, Vec<u8>, 1> = SyncBlockQueue::new(D);
//! let mut buffer = vec![0u8; 512];
//! queue.submit(BlockRequest::Read { lba: 0, blocks: 1, buffer }).unwrap();
//! buffer[0] = 1; // the queue owns the buffer until its completion is taken
//! ```
//!
//! The rules every implementation keeps are on [`BlockQueue`]. The only
//! implementation here is [`SyncBlockQueue`], which runs any synchronous
//! `BlockDevice` one request at a time.

use crate::{BlockDevice, BlockGeometry, BlockIoError, BlockTransportError};

/// Identity of one submitted request, issued by the queue at submit.
///
/// IDs strictly increase in submission order within one queue instance and
/// are never reused: once they run out, `submit` answers
/// [`SubmitError::IdsExhausted`]. A caller never picks one; `new` is public
/// only so queue implementations in other crates can issue them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(u64);

impl RequestId {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// One request. Reads and writes move their buffer into the queue; its
/// `as_ref().len()` must equal `blocks` times the logical block size.
#[derive(Debug, PartialEq, Eq)]
pub enum BlockRequest<B> {
    Read {
        lba: u64,
        blocks: u32,
        buffer: B,
    },
    Write {
        lba: u64,
        blocks: u32,
        buffer: B,
    },
    /// A two-sided fence; see [`BlockQueue`].
    Flush,
}

impl<B> BlockRequest<B> {
    pub fn kind(&self) -> RequestKind {
        match self {
            Self::Read { .. } => RequestKind::Read,
            Self::Write { .. } => RequestKind::Write,
            Self::Flush => RequestKind::Flush,
        }
    }

    pub fn into_buffer(self) -> Option<B> {
        match self {
            Self::Read { buffer, .. } | Self::Write { buffer, .. } => Some(buffer),
            Self::Flush => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    Read,
    Write,
    Flush,
}

/// The terminal state of a request. Every accepted request reaches exactly
/// one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The device finished the request. A completed read filled the buffer;
    /// a completed write is readable through this queue but durable only
    /// after a later flush completes; a completed flush made every write that
    /// completed before it durable.
    Completed,
    /// The device reported an error. A failed write leaves its range
    /// unknown. A failed flush guarantees nothing: some, all or none of the
    /// earlier completed writes may be durable.
    Failed(BlockIoError),
    /// The device did not finish within the implementation's deadline. The
    /// implementation reset the device to take the buffer back; every other
    /// request already given to the device ends [`Outcome::Reset`] and every
    /// request not yet given to it ends [`Outcome::Cancelled`]. A timed-out
    /// write leaves its range unknown; a timed-out flush guarantees nothing,
    /// like a failed one.
    TimedOut,
    /// The request had been given to the device when a device reset, asked
    /// for by [`BlockQueue::reset`] or by the device, ended it. Its effect is
    /// unknown: a write may or may not have reached the medium.
    Reset,
    /// The request was never given to the device and had no effect: the
    /// caller cancelled it, a flush before it did not complete, or a timeout
    /// or reset ended the queue's work before it started.
    Cancelled,
}

/// The terminal completion of one request, carrying its buffer back.
#[derive(Debug, PartialEq, Eq)]
pub struct Completion<B> {
    pub id: RequestId,
    pub kind: RequestKind,
    pub outcome: Outcome,
    /// The request's buffer, `None` only for a flush.
    pub buffer: Option<B>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// Every slot holds a request whose completion has not been taken.
    QueueFull,
    /// The request failed the geometry checks of [`BlockGeometry`].
    Invalid(BlockIoError),
    /// The queue has issued every [`RequestId`] it can; it accepts nothing
    /// more.
    IdsExhausted,
}

/// A request the queue did not accept, handed back whole with its buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Rejected<B> {
    pub error: SubmitError,
    pub request: BlockRequest<B>,
}

/// Result of [`BlockQueue::cancel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The request had not started; it now ends [`Outcome::Cancelled`].
    Cancelled,
    /// The device has the request; it ends normally. Only
    /// [`BlockQueue::reset`] abandons a started request.
    Started,
    /// The request is already terminal and its completion is waiting to be
    /// taken; nothing changed.
    Terminal,
    /// No outstanding request has this ID.
    Unknown,
}

/// A bounded queue of block requests with device-owned IDs and buffers.
///
/// - **Bounded.** At most [`capacity`](Self::capacity) requests are
///   outstanding, counted from submit until their completion is taken. A
///   submit past that is rejected with [`SubmitError::QueueFull`]; nothing
///   grows. A full queue is checked before the request's geometry. A read
///   or write buffer's `as_ref().len()` must equal `blocks` times the
///   logical block size, or the request is [`SubmitError::Invalid`].
/// - **Buffer ownership.** An accepted request's buffer belongs to the queue
///   until its terminal completion is taken, whatever the outcome; a rejected
///   request returns it at once. An implementation that lets hardware reach a
///   buffer (DMA) must stop that access before it reports any terminal
///   outcome, and must quiesce the device before it drops buffers.
/// - **Exactly one completion.** Every accepted request ends with one
///   [`Completion`] from [`take_completion`](Self::take_completion).
///   Completions need not come in submission order.
/// - **Ordering.** Requests between two flushes may run in any order and
///   concurrently, so a caller must not overlap a write with another request
///   on the same blocks without waiting for the first completion or placing
///   a flush between them.
/// - **Flush fence.** A flush starts only after every request submitted
///   before it is terminal, and no request submitted after it starts until
///   the flush is terminal. A completed flush makes durable every write that
///   completed before it. A flush that ends any other way guarantees
///   nothing: some, all or none of the earlier completed writes may be
///   durable. If a flush ends any way but [`Outcome::Completed`], including
///   by cancellation, every later request still waiting when it becomes
///   terminal ends [`Outcome::Cancelled`], so nothing written past a failed
///   fence can reach the medium ahead of the writes it was meant to cover.
///   Requests submitted after the flush became terminal are not fenced by
///   it. There is no FUA and no write-through: a completed write alone is
///   never durable.
/// - **Cancellation.** [`cancel`](Self::cancel) ends a request that has not
///   been given to the device with [`Outcome::Cancelled`] and no effect; a
///   started request runs to its own outcome. [`reset`](Self::reset) is the
///   only way to abandon started requests.
/// - **Timeout and reset.** One rule covers both: a request already given to
///   the device ends [`Outcome::Reset`] (effect unknown) and a request not
///   yet given to it ends [`Outcome::Cancelled`] (no effect). A device that
///   misses its deadline ends that request [`Outcome::TimedOut`] and every
///   other non-terminal one by that rule; [`reset`](Self::reset) ends every
///   non-terminal request by that rule. The queue accepts new requests
///   afterwards.
/// - **Waiting.** [`take_completion`](Self::take_completion) never blocks.
///   A queue driven by device interrupts returns `None` while requests are in
///   flight, and the caller then waits on the device's completion
///   notification instead of spinning. The synchronous adapter does the
///   device work inside `take_completion` and never returns `None` while a
///   request is outstanding.
/// - **Left to the implementation.** How a consumer obtains a `Buffer`, how
///   deadlines are driven and how the completion notification is obtained
///   belong to the concrete queue (the virtio-blk queue of #539), not to
///   this trait.
pub trait BlockQueue {
    /// The buffer a request owns. A `Copy` buffer such as an array is copied
    /// into the request, so the caller only keeps an unrelated copy; a buffer
    /// the device reaches by DMA must not be `Copy`.
    type Buffer: AsRef<[u8]> + AsMut<[u8]>;

    fn geometry(&self) -> BlockGeometry;

    fn capacity(&self) -> usize;

    /// Requests submitted whose completion has not been taken.
    fn outstanding(&self) -> usize;

    fn submit(
        &mut self,
        request: BlockRequest<Self::Buffer>,
    ) -> Result<RequestId, Rejected<Self::Buffer>>;

    fn cancel(&mut self, id: RequestId) -> CancelOutcome;

    fn take_completion(&mut self) -> Option<Completion<Self::Buffer>>;

    fn reset(&mut self);
}

#[derive(Debug)]
struct Slot<B> {
    id: RequestId,
    request: BlockRequest<B>,
    outcome: Option<Outcome>,
}

/// [`BlockQueue`] over a synchronous [`BlockDevice`] with `N` slots.
///
/// The device runs one request at a time (device depth 1), strictly in
/// submission order, inside [`take_completion`](BlockQueue::take_completion).
/// No request is ever started when `cancel` or `reset` is called, so
/// `cancel` never answers [`CancelOutcome::Started`] and `reset` ends every
/// waiting request [`Outcome::Cancelled`]. A device error
/// `Transport(Timeout)` ends the request `TimedOut` and
/// `Transport(ResetRequired)` ends it `Reset`; other errors end it `Failed`.
/// After `TimedOut`, `Reset`, or a flush that did not complete, every waiting
/// request ends `Cancelled`, since none of them had started.
///
/// [`reset`](BlockQueue::reset) only abandons queued requests. Recovering the
/// device, including the reset a `TimedOut` implies, belongs to the
/// underlying [`BlockDevice`]; this adapter never touches the device outside
/// a request.
#[derive(Debug)]
pub struct SyncBlockQueue<D, B, const N: usize> {
    device: D,
    slots: [Option<Slot<B>>; N],
    /// The next ID to issue; `None` once they have run out.
    next_id: Option<u64>,
}

impl<D, B, const N: usize> SyncBlockQueue<D, B, N>
where
    D: BlockDevice,
    B: AsRef<[u8]> + AsMut<[u8]>,
{
    pub fn new(device: D) -> Self {
        const { assert!(N > 0, "a block queue needs at least one slot") };
        Self {
            device,
            slots: core::array::from_fn(|_| None),
            next_id: Some(1),
        }
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    /// Gives the device back, only once no request is outstanding.
    pub fn into_device(self) -> Result<D, Self> {
        if self.slots.iter().any(Option::is_some) {
            return Err(self);
        }
        Ok(self.device)
    }

    fn validate(&self, request: &BlockRequest<B>) -> Result<(), BlockIoError> {
        let geometry = self.device.geometry();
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

    /// Removes the slot with the lowest ID matching `pick`.
    fn take_oldest(&mut self, pick: impl Fn(&Slot<B>) -> bool) -> Option<Slot<B>> {
        self.slots
            .iter_mut()
            .filter(|slot| slot.as_ref().is_some_and(&pick))
            .min_by_key(|slot| slot.as_ref().map(|s| s.id))
            .and_then(Option::take)
    }

    /// Ends every request that has not started, and is newer than `after`,
    /// with `outcome`.
    fn end_waiting(&mut self, after: RequestId, outcome: Outcome) {
        for slot in self.slots.iter_mut().flatten() {
            if slot.outcome.is_none() && slot.id > after {
                slot.outcome = Some(outcome);
            }
        }
    }

    /// Runs a request taken out of its slot and returns its outcome.
    fn run(&mut self, slot: &mut Slot<B>) -> Outcome {
        let result = match &mut slot.request {
            BlockRequest::Read {
                lba,
                blocks,
                buffer,
            } => self.device.read_blocks(*lba, *blocks, buffer.as_mut()),
            BlockRequest::Write {
                lba,
                blocks,
                buffer,
            } => self.device.write_blocks(*lba, *blocks, buffer.as_ref()),
            BlockRequest::Flush => self.device.flush(),
        };
        let outcome = match result {
            Ok(()) => Outcome::Completed,
            Err(BlockIoError::Transport(BlockTransportError::Timeout)) => Outcome::TimedOut,
            Err(BlockIoError::Transport(BlockTransportError::ResetRequired)) => Outcome::Reset,
            Err(error) => Outcome::Failed(error),
        };

        // Requests run in ID order, so every request still waiting is newer
        // and has not started.
        let failed_fence =
            slot.request.kind() == RequestKind::Flush && outcome != Outcome::Completed;
        if failed_fence || matches!(outcome, Outcome::TimedOut | Outcome::Reset) {
            self.end_waiting(slot.id, Outcome::Cancelled);
        }
        outcome
    }
}

impl<D, B, const N: usize> BlockQueue for SyncBlockQueue<D, B, N>
where
    D: BlockDevice,
    B: AsRef<[u8]> + AsMut<[u8]>,
{
    type Buffer = B;

    fn geometry(&self) -> BlockGeometry {
        self.device.geometry()
    }

    fn capacity(&self) -> usize {
        N
    }

    fn outstanding(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    fn submit(&mut self, request: BlockRequest<B>) -> Result<RequestId, Rejected<B>> {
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
        let id = RequestId(raw);
        self.next_id = raw.checked_add(1);
        self.slots[free] = Some(Slot {
            id,
            request,
            outcome: None,
        });
        Ok(id)
    }

    fn cancel(&mut self, id: RequestId) -> CancelOutcome {
        let Some(slot) = self.slots.iter_mut().flatten().find(|slot| slot.id == id) else {
            return CancelOutcome::Unknown;
        };
        if slot.outcome.is_some() {
            return CancelOutcome::Terminal;
        }
        slot.outcome = Some(Outcome::Cancelled);
        if slot.request.kind() == RequestKind::Flush {
            self.end_waiting(id, Outcome::Cancelled);
        }
        CancelOutcome::Cancelled
    }

    fn take_completion(&mut self) -> Option<Completion<B>> {
        let mut slot = self
            .take_oldest(|slot| slot.outcome.is_some())
            .or_else(|| self.take_oldest(|_| true))?;
        let outcome = match slot.outcome {
            Some(outcome) => outcome,
            None => self.run(&mut slot),
        };
        Some(Completion {
            id: slot.id,
            kind: slot.request.kind(),
            outcome,
            buffer: slot.request.into_buffer(),
        })
    }

    fn reset(&mut self) {
        for slot in self.slots.iter_mut().flatten() {
            slot.outcome.get_or_insert(Outcome::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::rc::Rc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::Cell;

    use super::*;
    use crate::fake::FakeBlockDevice;
    use crate::fault::{FaultAction, FaultInjectingBlockDevice, FaultPlan, FaultTrigger};
    use crate::{BlockDeviceId, BlockRequestError};

    const BLOCK: usize = 512;

    fn geometry() -> BlockGeometry {
        BlockGeometry::new(BlockDeviceId::new(21), 512, 8, 4, false).unwrap()
    }

    fn fake_queue<const N: usize>() -> SyncBlockQueue<FakeBlockDevice, Vec<u8>, N> {
        SyncBlockQueue::new(FakeBlockDevice::new(geometry()).unwrap())
    }

    fn fault_queue<const N: usize>() -> SyncBlockQueue<FaultInjectingBlockDevice, Vec<u8>, N> {
        SyncBlockQueue::new(FaultInjectingBlockDevice::new(
            FakeBlockDevice::new(geometry()).unwrap(),
        ))
    }

    fn write(lba: u64, byte: u8) -> BlockRequest<Vec<u8>> {
        BlockRequest::Write {
            lba,
            blocks: 1,
            buffer: vec![byte; BLOCK],
        }
    }

    fn read(lba: u64) -> BlockRequest<Vec<u8>> {
        BlockRequest::Read {
            lba,
            blocks: 1,
            buffer: vec![0; BLOCK],
        }
    }

    fn submit<Q: BlockQueue>(queue: &mut Q, request: BlockRequest<Q::Buffer>) -> RequestId {
        queue.submit(request).ok().expect("request accepted")
    }

    fn take<Q: BlockQueue>(queue: &mut Q) -> Completion<Q::Buffer> {
        queue.take_completion().expect("a completion is ready")
    }

    fn durable_block(
        queue: &SyncBlockQueue<FaultInjectingBlockDevice, Vec<u8>, 4>,
        lba: usize,
    ) -> Vec<u8> {
        queue.device().durable_bytes()[lba * BLOCK..(lba + 1) * BLOCK].to_vec()
    }

    fn arm(
        queue: &SyncBlockQueue<FaultInjectingBlockDevice, Vec<u8>, 4>,
        trigger: FaultTrigger,
        action: FaultAction,
    ) {
        queue
            .device()
            .controller()
            .arm(FaultPlan { trigger, action });
    }

    #[test]
    fn requests_complete_in_submission_order_with_increasing_ids() {
        // The overlapping writes and read on LBA 3 check this adapter's
        // strict FIFO order. They are not a pattern for callers: the
        // contract lets requests between flushes run in any order.
        let mut queue = fake_queue::<4>();

        let first = submit(&mut queue, write(3, 0x11));
        let second = submit(&mut queue, write(3, 0x22));
        let reader = submit(&mut queue, read(3));
        let fence = submit(&mut queue, BlockRequest::Flush);
        assert!(first < second && second < reader && reader < fence);
        assert_eq!(queue.outstanding(), 4);

        for (id, kind) in [
            (first, RequestKind::Write),
            (second, RequestKind::Write),
            (reader, RequestKind::Read),
            (fence, RequestKind::Flush),
        ] {
            let completion = take(&mut queue);
            assert_eq!((completion.id, completion.kind), (id, kind));
            assert_eq!(completion.outcome, Outcome::Completed);
            if kind == RequestKind::Read {
                assert_eq!(completion.buffer, Some(vec![0x22; BLOCK]));
            }
        }
        assert_eq!(queue.outstanding(), 0);
        assert!(queue.take_completion().is_none());
        assert_eq!(queue.device().flush_count(), 1);
    }

    #[test]
    fn depth_one_queue_is_full_until_its_completion_is_taken() {
        let mut queue = fake_queue::<1>();
        assert_eq!(queue.capacity(), 1);
        let first = submit(&mut queue, write(0, 0x01));

        let rejected = queue.submit(write(1, 0x02)).unwrap_err();
        assert_eq!(rejected.error, SubmitError::QueueFull);
        assert_eq!(rejected.request, write(1, 0x02));

        let completion = take(&mut queue);
        assert_eq!(completion.id, first);
        assert_eq!(queue.outstanding(), 0);
        let second = submit(&mut queue, write(1, 0x02));
        assert!(second > first);
    }

    #[test]
    fn a_terminal_completion_still_holds_its_slot() {
        let mut queue = fake_queue::<1>();
        let id = submit(&mut queue, write(0, 0x01));
        assert_eq!(queue.cancel(id), CancelOutcome::Cancelled);

        assert_eq!(
            queue.submit(read(0)).unwrap_err().error,
            SubmitError::QueueFull
        );
        assert_eq!(take(&mut queue).outcome, Outcome::Cancelled);
        submit(&mut queue, read(0));
    }

    #[test]
    fn invalid_requests_are_rejected_with_their_buffer_and_take_no_id() {
        let mut queue = fake_queue::<2>();
        let short = BlockRequest::Read {
            lba: 0,
            blocks: 2,
            buffer: vec![7; BLOCK],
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
        assert_eq!(rejected.request.into_buffer(), Some(vec![7; BLOCK]));
        assert_eq!(queue.outstanding(), 0);
        assert_eq!(submit(&mut queue, read(0)), RequestId::new(1));
    }

    #[test]
    fn flush_fence_makes_every_earlier_completed_write_durable() {
        let mut queue = fault_queue::<4>();
        submit(&mut queue, write(0, 0xa0));
        submit(&mut queue, write(1, 0xa1));
        let fence = submit(&mut queue, BlockRequest::Flush);
        submit(&mut queue, write(2, 0xa2));

        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
        assert!(queue.device().durable_bytes().iter().all(|byte| *byte == 0));

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (fence, Outcome::Completed)
        );
        assert_eq!(completion.buffer, None);
        assert_eq!(durable_block(&queue, 0), &[0xa0; BLOCK][..]);
        assert_eq!(durable_block(&queue, 1), &[0xa1; BLOCK][..]);

        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
        let rebooted = queue.device().rebooted_from_durable().unwrap();
        assert!(rebooted.durable_bytes()[2 * BLOCK..3 * BLOCK]
            .iter()
            .all(|byte| *byte == 0));
    }

    #[test]
    fn a_failed_flush_cancels_every_later_request_and_guarantees_nothing() {
        let mut queue = fault_queue::<4>();
        arm(
            &queue,
            FaultTrigger::AfterFlush(1),
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::DeviceFault)),
        );
        submit(&mut queue, write(0, 0xb0));
        let fence = submit(&mut queue, BlockRequest::Flush);
        let selector = submit(&mut queue, write(1, 0xb1));
        let reader = submit(&mut queue, read(0));

        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
        let completion = take(&mut queue);
        assert_eq!(completion.id, fence);
        assert_eq!(
            completion.outcome,
            Outcome::Failed(BlockIoError::Transport(BlockTransportError::DeviceFault))
        );
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (selector, Outcome::Cancelled)
        );
        assert_eq!(completion.buffer, Some(vec![0xb1; BLOCK]));
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (reader, Outcome::Cancelled)
        );

        assert_eq!(queue.device().controller().write_count(), 1);
        // This fault device persists nothing on a rejected flush. That is its
        // behaviour, not the contract: after a failed flush some, all or none
        // of the earlier completed writes may be durable.
        assert!(queue.device().durable_bytes().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn power_loss_mid_batch_fails_the_fence_and_leaves_the_old_image() {
        let mut queue = fault_queue::<4>();
        arm(&queue, FaultTrigger::AfterWrite(2), FaultAction::PowerLoss);
        submit(&mut queue, write(0, 0xc0));
        submit(&mut queue, write(1, 0xc1));
        submit(&mut queue, BlockRequest::Flush);
        submit(&mut queue, write(2, 0xc2));

        let device_fault =
            Outcome::Failed(BlockIoError::Transport(BlockTransportError::DeviceFault));
        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
        assert_eq!(take(&mut queue).outcome, device_fault);
        assert_eq!(take(&mut queue).outcome, device_fault);
        assert_eq!(take(&mut queue).outcome, Outcome::Cancelled);

        // As above, an empty durable image is this fault device's behaviour on
        // power loss before any flush, not a guarantee of the contract.
        let rebooted = queue.device().rebooted_from_durable().unwrap();
        assert!(rebooted.durable_bytes().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_timeout_ends_the_request_timed_out_and_cancels_every_waiting_one() {
        let mut queue = fault_queue::<4>();
        arm(
            &queue,
            FaultTrigger::AfterWrite(1),
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::Timeout)),
        );
        let slow = submit(&mut queue, write(0, 0xd0));
        let behind = submit(&mut queue, write(1, 0xd1));
        let fence = submit(&mut queue, BlockRequest::Flush);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (slow, Outcome::TimedOut)
        );
        assert_eq!(completion.buffer, Some(vec![0xd0; BLOCK]));
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (behind, Outcome::Cancelled)
        );
        assert_eq!(completion.buffer, Some(vec![0xd1; BLOCK]));
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (fence, Outcome::Cancelled)
        );
        assert_eq!(queue.device().controller().write_count(), 1);
        assert_eq!(queue.device().controller().flush_count(), 0);

        let after = submit(&mut queue, write(1, 0xd2));
        assert!(after > fence);
        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
    }

    #[test]
    fn a_device_reset_ends_the_request_reset_and_cancels_every_waiting_one() {
        let mut queue = fault_queue::<4>();
        arm(
            &queue,
            FaultTrigger::AfterFlush(1),
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::ResetRequired)),
        );
        submit(&mut queue, BlockRequest::Flush);
        let behind = submit(&mut queue, write(0, 0xe0));

        assert_eq!(take(&mut queue).outcome, Outcome::Reset);
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (behind, Outcome::Cancelled)
        );
        assert_eq!(queue.device().controller().write_count(), 0);
    }

    #[test]
    fn a_reset_required_write_mid_batch_cancels_the_rest() {
        let mut queue = fault_queue::<4>();
        arm(
            &queue,
            FaultTrigger::AfterWrite(2),
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::ResetRequired)),
        );
        let first = submit(&mut queue, write(0, 0xe1));
        let second = submit(&mut queue, write(1, 0xe2));
        let fence = submit(&mut queue, BlockRequest::Flush);
        let third = submit(&mut queue, write(2, 0xe3));

        let outcomes: Vec<_> = (0..4)
            .map(|_| {
                let completion = take(&mut queue);
                (completion.id, completion.outcome)
            })
            .collect();
        assert_eq!(
            outcomes,
            [
                (first, Outcome::Completed),
                (second, Outcome::Reset),
                (fence, Outcome::Cancelled),
                (third, Outcome::Cancelled),
            ]
        );
        assert_eq!(queue.device().controller().write_count(), 2);
        assert_eq!(queue.device().controller().flush_count(), 0);
    }

    #[test]
    fn a_timed_out_flush_cancels_every_later_request() {
        let mut queue = fault_queue::<4>();
        arm(
            &queue,
            FaultTrigger::AfterFlush(1),
            FaultAction::IoError(BlockIoError::Transport(BlockTransportError::Timeout)),
        );
        let before = submit(&mut queue, write(0, 0xf0));
        let fence = submit(&mut queue, BlockRequest::Flush);
        let selector = submit(&mut queue, write(1, 0xf1));
        let reader = submit(&mut queue, read(1));

        let outcomes: Vec<_> = (0..4)
            .map(|_| {
                let completion = take(&mut queue);
                (completion.id, completion.outcome)
            })
            .collect();
        assert_eq!(
            outcomes,
            [
                (before, Outcome::Completed),
                (fence, Outcome::TimedOut),
                (selector, Outcome::Cancelled),
                (reader, Outcome::Cancelled),
            ]
        );
        assert_eq!(queue.device().controller().write_count(), 1);
    }

    #[test]
    fn reset_ends_waiting_requests_and_keeps_finished_ones() {
        let mut queue = fake_queue::<4>();
        let done = submit(&mut queue, write(0, 0x01));
        let waiting = submit(&mut queue, write(1, 0x02));
        let cancelled = submit(&mut queue, write(2, 0x03));
        let first = take(&mut queue);
        assert_eq!((first.id, first.outcome), (done, Outcome::Completed));
        assert_eq!(queue.cancel(cancelled), CancelOutcome::Cancelled);

        queue.reset();

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (waiting, Outcome::Cancelled)
        );
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (cancelled, Outcome::Cancelled)
        );
        assert!(queue.take_completion().is_none());

        let after = submit(&mut queue, read(1));
        assert!(after > cancelled);
        let completion = take(&mut queue);
        assert_eq!(completion.outcome, Outcome::Completed);
        assert_eq!(completion.buffer, Some(vec![0; BLOCK]));
    }

    #[test]
    fn cancel_ends_a_waiting_request_with_no_effect() {
        let mut queue = fault_queue::<4>();
        let kept = submit(&mut queue, write(0, 0x10));
        let dropped = submit(&mut queue, write(1, 0x11));

        assert_eq!(queue.cancel(dropped), CancelOutcome::Cancelled);
        assert_eq!(queue.cancel(dropped), CancelOutcome::Terminal);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (dropped, Outcome::Cancelled)
        );
        assert_eq!(completion.buffer, Some(vec![0x11; BLOCK]));
        assert_eq!(queue.cancel(dropped), CancelOutcome::Unknown);
        assert_eq!(queue.cancel(RequestId::new(99)), CancelOutcome::Unknown);

        assert_eq!(take(&mut queue).id, kept);
        submit(&mut queue, BlockRequest::Flush);
        take(&mut queue);
        assert_eq!(queue.device().controller().write_count(), 1);
        assert!(durable_block(&queue, 1).iter().all(|byte| *byte == 0));
    }

    #[test]
    fn cancelling_a_flush_cancels_every_later_request() {
        let mut queue = fault_queue::<4>();
        let before = submit(&mut queue, write(0, 0x20));
        let fence = submit(&mut queue, BlockRequest::Flush);
        let after = submit(&mut queue, write(1, 0x21));

        assert_eq!(queue.cancel(fence), CancelOutcome::Cancelled);

        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (fence, Outcome::Cancelled)
        );
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (after, Outcome::Cancelled)
        );
        let completion = take(&mut queue);
        assert_eq!(
            (completion.id, completion.outcome),
            (before, Outcome::Completed)
        );
        assert_eq!(queue.device().controller().flush_count(), 0);
        assert_eq!(queue.device().controller().write_count(), 1);
    }

    #[test]
    fn a_request_submitted_after_a_cancelled_flush_is_not_fenced_by_it() {
        let mut queue = fault_queue::<4>();
        let first = submit(&mut queue, write(0, 0x30));
        let fence = submit(&mut queue, BlockRequest::Flush);
        assert_eq!(queue.cancel(fence), CancelOutcome::Cancelled);
        let second = submit(&mut queue, write(1, 0x31));

        let outcomes: Vec<_> = (0..3)
            .map(|_| {
                let completion = take(&mut queue);
                (completion.id, completion.outcome)
            })
            .collect();
        assert_eq!(
            outcomes,
            [
                (fence, Outcome::Cancelled),
                (first, Outcome::Completed),
                (second, Outcome::Completed),
            ]
        );
        assert_eq!(queue.device().controller().write_count(), 2);
        assert_eq!(queue.device().controller().flush_count(), 0);
    }

    #[test]
    fn reset_cancels_a_waiting_flush_and_everything_behind_it() {
        let mut queue = fault_queue::<4>();
        let before = submit(&mut queue, write(0, 0x40));
        let fence = submit(&mut queue, BlockRequest::Flush);
        let after = submit(&mut queue, write(1, 0x41));

        queue.reset();

        for id in [before, fence, after] {
            let completion = take(&mut queue);
            assert_eq!(
                (completion.id, completion.outcome),
                (id, Outcome::Cancelled)
            );
        }
        assert_eq!(queue.device().controller().write_count(), 0);
        assert_eq!(queue.device().controller().flush_count(), 0);
    }

    #[test]
    fn a_full_queue_is_reported_before_an_invalid_request() {
        let mut queue = fake_queue::<1>();
        submit(&mut queue, read(0));
        let invalid = BlockRequest::Read {
            lba: 99,
            blocks: 1,
            buffer: vec![5; BLOCK],
        };

        let rejected = queue.submit(invalid).unwrap_err();

        assert_eq!(rejected.error, SubmitError::QueueFull);
        assert_eq!(rejected.request.into_buffer(), Some(vec![5; BLOCK]));
    }

    #[test]
    fn a_write_to_read_only_geometry_is_rejected_with_its_buffer() {
        let geometry = BlockGeometry::new(BlockDeviceId::new(22), 512, 8, 4, true).unwrap();
        let mut queue: SyncBlockQueue<_, Vec<u8>, 2> =
            SyncBlockQueue::new(FakeBlockDevice::new(geometry).unwrap());

        let rejected = queue.submit(write(0, 0x50)).unwrap_err();

        assert_eq!(
            rejected.error,
            SubmitError::Invalid(BlockIoError::Unsupported(
                crate::BlockUnsupportedError::WriteProtected
            ))
        );
        assert_eq!(rejected.request.into_buffer(), Some(vec![0x50; BLOCK]));
        assert_eq!(queue.outstanding(), 0);
    }

    #[test]
    fn running_out_of_ids_rejects_instead_of_reusing_one() {
        let mut queue = fake_queue::<2>();
        queue.next_id = Some(u64::MAX);

        assert_eq!(submit(&mut queue, read(0)), RequestId::new(u64::MAX));
        let rejected = queue.submit(read(1)).unwrap_err();

        assert_eq!(rejected.error, SubmitError::IdsExhausted);
        assert_eq!(rejected.request, read(1));
        assert_eq!(take(&mut queue).outcome, Outcome::Completed);
    }

    /// A buffer that counts its drops, so a test sees whether the queue ever
    /// let one go instead of handing it back.
    #[derive(Debug)]
    struct Tracked {
        bytes: Vec<u8>,
        drops: Rc<Cell<u32>>,
    }

    impl AsRef<[u8]> for Tracked {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl AsMut<[u8]> for Tracked {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.bytes
        }
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    #[test]
    fn every_buffer_comes_back_once_whatever_the_outcome() {
        let drops = Rc::new(Cell::new(0));
        let tracked = |byte: u8| Tracked {
            bytes: vec![byte; BLOCK],
            drops: Rc::clone(&drops),
        };
        let mut queue: SyncBlockQueue<_, Tracked, 3> = SyncBlockQueue::new(
            FaultInjectingBlockDevice::new(FakeBlockDevice::new(geometry()).unwrap()),
        );
        queue.device().controller().arm(FaultPlan {
            trigger: FaultTrigger::AfterWrite(2),
            action: FaultAction::IoError(BlockIoError::Transport(BlockTransportError::Timeout)),
        });
        let write = |lba, byte| BlockRequest::Write {
            lba,
            blocks: 1,
            buffer: tracked(byte),
        };

        submit(&mut queue, write(0, 1));
        let cancelled = submit(&mut queue, write(1, 2));
        submit(&mut queue, write(2, 3));
        let full = queue.submit(write(3, 4)).unwrap_err();
        assert_eq!(full.error, SubmitError::QueueFull);
        assert_eq!(drops.get(), 0);
        let returned = full.request.into_buffer().unwrap();
        assert_eq!(returned.bytes, vec![4; BLOCK]);
        drop(returned);
        assert_eq!(drops.get(), 1);

        assert_eq!(queue.cancel(cancelled), CancelOutcome::Cancelled);
        let mut queue = match queue.into_device() {
            Ok(_) => panic!("device given back while requests are outstanding"),
            Err(queue) => queue,
        };

        let mut returned = Vec::new();
        while let Some(completion) = queue.take_completion() {
            returned.push((completion.outcome, completion.buffer.unwrap()));
        }
        let outcomes: Vec<_> = returned
            .iter()
            .map(|(outcome, buffer)| (*outcome, buffer.bytes[0]))
            .collect();
        assert_eq!(
            outcomes,
            [
                (Outcome::Cancelled, 2),
                (Outcome::Completed, 1),
                (Outcome::TimedOut, 3),
            ]
        );
        assert_eq!(drops.get(), 1);
        drop(returned);
        assert_eq!(drops.get(), 4);
        assert!(queue.into_device().is_ok());
    }

    #[test]
    fn dropping_a_queue_drops_its_outstanding_buffers_once() {
        let drops = Rc::new(Cell::new(0));
        let mut queue: SyncBlockQueue<_, Tracked, 2> =
            SyncBlockQueue::new(FakeBlockDevice::new(geometry()).unwrap());
        submit(
            &mut queue,
            BlockRequest::Read {
                lba: 0,
                blocks: 1,
                buffer: Tracked {
                    bytes: vec![0; BLOCK],
                    drops: Rc::clone(&drops),
                },
            },
        );

        drop(queue);

        assert_eq!(drops.get(), 1);
    }
}
