//! Backend adapters over the host fakes (`cfg(any(test, feature = "fake"))`).
//!
//! [`FakePort`] and [`FakeDisplay`] are the same engines the kernel lanes use, so host tests
//! drive the real port admission, envelope stamping, capability transfer and present rules.
//! [`FakeSharedMemory`] stands in for the #195 shared-window mappings: it only hands out bytes
//! for a transferred `SharedBuffer{READ}` child, bounded to the kernel-attested length.

use clean_slate_capability::{ResourceClass, Rights};
use clean_slate_graphics::abi::display::{
    DisplayError, DisplayModeInfo, PresentRequest, PresentStatus,
};
use clean_slate_graphics::fake::FakeDisplay;
use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::limits::{MAX_PRESENT_DAMAGE_RECTS, SCANOUT_BUFFER_COUNT};
use clean_slate_graphics::mode::ModeList;
use clean_slate_graphics::protocol::picker::PickMode;
use clean_slate_graphics::protocol::DisconnectReason;
use clean_slate_graphics::raw_input::RawInputRecord;
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EPIPE, STATUS_ESTALE};
use clean_slate_native_abi::{ConnectionId, PortRecvRecord, TransferredCap};
use clean_slate_port::fake::FakePort;

use crate::backend::{
    BufferMapping, DisplayBackend, InputFailure, InputSource, MapFailure, PortFailure, PortServer,
    SharedBufferMapper, WaitFailure, WorkWaiter,
};

fn port_failure(status: u64) -> PortFailure {
    match status {
        STATUS_EAGAIN => PortFailure::Full,
        STATUS_EPIPE | STATUS_ESTALE => PortFailure::Gone,
        other => PortFailure::Status(other),
    }
}

impl PortServer for FakePort {
    fn recv(&mut self) -> Result<Option<PortRecvRecord>, PortFailure> {
        match self.server_recv() {
            Ok(record) => Ok(Some(record)),
            Err(STATUS_EAGAIN) => Ok(None),
            Err(status) => Err(port_failure(status)),
        }
    }

    fn post(&mut self, connection: ConnectionId, frame: &[u8; 64]) -> Result<(), PortFailure> {
        self.server_post(connection, frame).map_err(port_failure)
    }

    fn disconnect(
        &mut self,
        connection: ConnectionId,
        reason: DisconnectReason,
    ) -> Result<(), PortFailure> {
        self.server_disconnect(connection, reason.encode())
            .map_err(port_failure)
    }
}

impl<const BYTES: usize> DisplayBackend for FakeDisplay<BYTES> {
    fn query_mode(&mut self) -> Result<DisplayModeInfo, DisplayError> {
        Ok(DisplayModeInfo {
            output: self.output(),
            mode: self.mode(),
            scanout_buffer_count: SCANOUT_BUFFER_COUNT as u8,
            max_present_damage_rects: MAX_PRESENT_DAMAGE_RECTS as u8,
        })
    }

    fn scanout(&mut self, index: u8) -> Result<&mut [u8], DisplayError> {
        self.buffer_mut(index)
    }

    fn present(&mut self, request: &PresentRequest) -> Result<u64, DisplayError> {
        FakeDisplay::present(self, request)
    }

    fn status(&mut self) -> Result<PresentStatus, DisplayError> {
        Ok(FakeDisplay::status(self))
    }

    fn query_modes(&mut self) -> Result<ModeList, DisplayError> {
        Ok(FakeDisplay::modes(self))
    }

    fn set_mode(&mut self, width: u32, height: u32) -> Result<(), DisplayError> {
        FakeDisplay::set_mode(self, width, height)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Backing {
    buffer_id: u64,
    byte_len: usize,
    mappings: u32,
}

/// Shared-buffer backing store for host tests: `SLOTS` buffers of up to `BYTES` bytes.
///
/// Clients write through [`Self::client_bytes`] (their own read-write mapping); the compositor
/// can only read through [`SharedBufferMapper`], which demands a transferred capability.
pub struct FakeSharedMemory<const SLOTS: usize, const BYTES: usize> {
    store: [[u8; BYTES]; SLOTS],
    backing: [Option<Backing>; SLOTS],
    mapped: u32,
    unmapped: u32,
    discarded: u32,
    /// Remaining `map_read` calls before `NoSpace` (`u32::MAX` = unlimited).
    map_budget: u32,
    /// Child handles released by `unmap` or `discard`, in order (the first [`RELEASE_LOG`]).
    released: [u64; RELEASE_LOG],
    released_count: usize,
    /// Child handles successfully mapped, in order (the first [`RELEASE_LOG`]).
    mapped_log: [u64; RELEASE_LOG],
}

/// Released handles [`FakeSharedMemory`] remembers.
pub const RELEASE_LOG: usize = 64;

impl<const SLOTS: usize, const BYTES: usize> FakeSharedMemory<SLOTS, BYTES> {
    pub const fn new() -> Self {
        Self {
            store: [[0; BYTES]; SLOTS],
            backing: [None; SLOTS],
            mapped: 0,
            unmapped: 0,
            discarded: 0,
            map_budget: u32::MAX,
            released: [0; RELEASE_LOG],
            released_count: 0,
            mapped_log: [0; RELEASE_LOG],
        }
    }

    /// Allocates the backing for `buffer_id` (the client's `ALLOCATE`).
    pub fn allocate(&mut self, buffer_id: u64, byte_len: usize) -> bool {
        if byte_len > BYTES {
            return false;
        }
        match self.backing.iter_mut().find(|b| b.is_none()) {
            Some(slot) => {
                *slot = Some(Backing {
                    buffer_id,
                    byte_len,
                    mappings: 0,
                });
                true
            }
            None => false,
        }
    }

    fn slot_of(&self, buffer_id: u64) -> Option<usize> {
        self.backing
            .iter()
            .position(|b| matches!(b, Some(b) if b.buffer_id == buffer_id))
    }

    /// The client's `RELEASE` of `buffer_id`: frees its backing for reuse. `false`, freeing
    /// nothing, if it is unknown or the compositor still maps it.
    pub fn free(&mut self, buffer_id: u64) -> bool {
        let Some(slot) = self.slot_of(buffer_id) else {
            return false;
        };
        if self.backing[slot].is_some_and(|b| b.mappings > 0) {
            return false;
        }
        self.backing[slot] = None;
        true
    }

    /// The owning client's read-write view.
    pub fn client_bytes(&mut self, buffer_id: u64) -> Option<&mut [u8]> {
        let slot = self.slot_of(buffer_id)?;
        let len = self.backing[slot]?.byte_len;
        Some(&mut self.store[slot][..len])
    }

    /// Mappings currently held by the compositor.
    pub fn live_mappings(&self) -> u32 {
        self.mapped - self.unmapped
    }

    pub fn discarded(&self) -> u32 {
        self.discarded
    }

    /// Child handles the compositor mapped, in order.
    pub fn mapped_handles(&self) -> &[u64] {
        &self.mapped_log[..(self.mapped as usize).min(RELEASE_LOG)]
    }

    /// Child handles the compositor released, in order.
    pub fn released_handles(&self) -> &[u64] {
        &self.released[..self.released_count.min(RELEASE_LOG)]
    }

    /// How many times `handle` was released.
    pub fn releases_of(&self, handle: u64) -> usize {
        self.released_handles()
            .iter()
            .filter(|&&released| released == handle)
            .count()
    }

    fn note_release(&mut self, handle: u64) {
        if let Some(slot) = self.released.get_mut(self.released_count) {
            *slot = handle;
        }
        self.released_count += 1;
    }

    /// Makes the next `n` maps succeed and every later one fail with `NoSpace`.
    pub fn limit_maps(&mut self, n: u32) {
        self.map_budget = n;
    }
}

impl<const SLOTS: usize, const BYTES: usize> Default for FakeSharedMemory<SLOTS, BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const BYTES: usize> SharedBufferMapper for FakeSharedMemory<SLOTS, BYTES> {
    fn map_read(&mut self, transfer: &TransferredCap) -> Result<BufferMapping, MapFailure> {
        if transfer.class != ResourceClass::SharedBuffer.as_u8()
            || transfer.rights & Rights::READ.bits() == 0
        {
            return Err(MapFailure::Denied);
        }
        let slot = self.slot_of(transfer.buffer_id).ok_or(MapFailure::Denied)?;
        if self.map_budget == 0 {
            return Err(MapFailure::NoSpace);
        }
        if self.map_budget != u32::MAX {
            self.map_budget -= 1;
        }
        let backing = self.backing[slot].as_mut().ok_or(MapFailure::Denied)?;
        backing.mappings += 1;
        if let Some(slot) = self.mapped_log.get_mut(self.mapped as usize) {
            *slot = transfer.handle;
        }
        self.mapped += 1;
        Ok(BufferMapping {
            handle: transfer.handle,
            buffer_id: transfer.buffer_id,
            byte_len: transfer.byte_len.min(backing.byte_len as u64),
            token: slot as u64,
        })
    }

    fn read(&self, mapping: &BufferMapping, offset: u64, dst: &mut [u8]) -> bool {
        let Some(slot) = usize::try_from(mapping.token).ok() else {
            return false;
        };
        let Some(Some(backing)) = self.backing.get(slot).copied() else {
            return false;
        };
        if backing.buffer_id != mapping.buffer_id || backing.mappings == 0 {
            return false;
        }
        let limit = mapping.byte_len.min(backing.byte_len as u64);
        let (Ok(start), Some(end)) = (
            usize::try_from(offset),
            offset.checked_add(dst.len() as u64),
        ) else {
            return false;
        };
        if end > limit {
            return false;
        }
        dst.copy_from_slice(&self.store[slot][start..start + dst.len()]);
        true
    }

    fn unmap(&mut self, mapping: BufferMapping) {
        if let Some(Some(backing)) = usize::try_from(mapping.token)
            .ok()
            .and_then(|slot| self.backing.get_mut(slot))
        {
            backing.mappings = backing.mappings.saturating_sub(1);
        }
        self.unmapped += 1;
        self.note_release(mapping.handle);
    }

    fn discard(&mut self, transfer: &TransferredCap) {
        self.discarded += 1;
        self.note_release(transfer.handle);
    }
}

/// Bounded raw-input queue for host tests.
pub struct FakeInput {
    queue: [Option<RawInputRecord>; 256],
    head: usize,
    len: usize,
}

impl FakeInput {
    pub const fn new() -> Self {
        Self {
            queue: [None; 256],
            head: 0,
            len: 0,
        }
    }

    pub fn push(&mut self, record: RawInputRecord) -> bool {
        if self.len == self.queue.len() {
            return false;
        }
        let at = (self.head + self.len) % self.queue.len();
        self.queue[at] = Some(record);
        self.len += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for FakeInput {
    fn default() -> Self {
        Self::new()
    }
}

impl InputSource for FakeInput {
    fn read_batch(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(RawInputRecord),
    ) -> Result<usize, InputFailure> {
        let mut n = 0;
        while n < max && self.len > 0 {
            if let Some(record) = self.queue[self.head].take() {
                sink(record);
            }
            self.head = (self.head + 1) % self.queue.len();
            self.len -= 1;
            n += 1;
        }
        Ok(n)
    }
}

/// `WAIT` status the scripted waiter returns instead of blocking forever.
pub const WAIT_WOULD_BLOCK_FOREVER: u64 = u64::MAX - 0x100;

/// Work set with a manual clock: ready bits are raised by the test; a wait with nothing ready
/// jumps the clock to its deadline, and a wait with neither fails with
/// [`WAIT_WOULD_BLOCK_FOREVER`] so a test can prove the loop is idle-blocked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptedWaiter {
    pub now_ns: u64,
    pub ready: u32,
    pub waits: u32,
    pub deadline_wakes: u32,
    pub last_deadline: Option<u64>,
}

impl ScriptedWaiter {
    pub const fn new() -> Self {
        Self {
            now_ns: 1,
            ready: 0,
            waits: 0,
            deadline_wakes: 0,
            last_deadline: None,
        }
    }

    pub fn raise(&mut self, bits: u32) {
        self.ready |= bits;
    }
}

impl WorkWaiter for ScriptedWaiter {
    fn wait(&mut self, mask: u32, deadline_ns: Option<u64>) -> Result<u32, WaitFailure> {
        self.waits += 1;
        self.last_deadline = deadline_ns;
        let bits = self.ready & mask;
        if bits != 0 {
            self.ready &= !bits;
            return Ok(bits);
        }
        match deadline_ns {
            Some(deadline) => {
                self.now_ns = self.now_ns.max(deadline);
                self.deadline_wakes += 1;
                Ok(0)
            }
            None => Err(WaitFailure(WAIT_WOULD_BLOCK_FOREVER)),
        }
    }

    fn now_ns(&mut self) -> u64 {
        self.now_ns
    }
}

/// The kernel's half of the file picker (#458) for host tests: which client pid the kernel
/// would name as the picker, and the session it holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelPicker {
    /// The live picker's pid; `None` when no picker runs.
    pub picker: Option<u64>,
    /// The open session: requester pid and mode.
    pub open: Option<(u64, PickMode)>,
    /// The serial the open session was begun with (#615: the `r8` of `PORT_OP_PICK_BEGIN`).
    pub serial: Option<Serial>,
    /// `PORT_OP_PICK_BEGIN` calls that opened a session.
    pub begun: u32,
    /// `PORT_OP_PICK_END` calls that ended one.
    pub ended: u32,
}

/// A port backend that answers the picker ops as the kernel does (#458): `begin_pick` names
/// [`KernelPicker::picker`] unless there is none or it is the requester, and replaces any open
/// session; `end_pick` ends the requester's.
pub struct PickingPort<'a, P: PortServer> {
    pub port: &'a mut P,
    pub kernel: &'a mut KernelPicker,
}

impl<P: PortServer> PortServer for PickingPort<'_, P> {
    fn recv(&mut self) -> Result<Option<PortRecvRecord>, PortFailure> {
        self.port.recv()
    }

    fn post(&mut self, connection: ConnectionId, frame: &[u8; 64]) -> Result<(), PortFailure> {
        self.port.post(connection, frame)
    }

    fn disconnect(
        &mut self,
        connection: ConnectionId,
        reason: DisconnectReason,
    ) -> Result<(), PortFailure> {
        self.port.disconnect(connection, reason)
    }

    fn begin_pick(
        &mut self,
        requester: u64,
        mode: PickMode,
        serial: Serial,
    ) -> Result<u64, PortFailure> {
        let picker = self
            .kernel
            .picker
            .filter(|picker| *picker != requester)
            .ok_or(PortFailure::Gone)?;
        self.kernel.open = Some((requester, mode));
        self.kernel.serial = Some(serial);
        self.kernel.begun += 1;
        Ok(picker)
    }

    fn end_pick(&mut self, requester: u64) {
        if self.kernel.open.is_some_and(|(open, _)| open == requester) {
            self.kernel.open = None;
            self.kernel.serial = None;
            self.kernel.ended += 1;
        }
    }
}
