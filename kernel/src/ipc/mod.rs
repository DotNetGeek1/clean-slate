//! Endpoint-based IPC: endpoint slots, send capabilities with generation
//! checks, and the endpoint table. Owns `IPC_ENDPOINT_TABLE`.

use crate::capability::grant_root;
use crate::capability::handle_family::HandleFamily;
use crate::sync::global_cell::GlobalCell;
use clean_slate_capability::{HolderId, ResourceRef, Rights};

pub(super) const IPC_MAX_MESSAGE_BYTES: usize = 64;
/// Fixed endpoint-slot bound (host-testable; Linux console grants reuse one slot).
pub(crate) const IPC_ENDPOINT_CAPACITY: usize = 4;
/// Fixed send-capability-slot bound (one grant per holder; released on holder teardown). The
/// terminal desktop's init and nine console-holding rows need ten; sixteen leaves room for
/// restarts that overlap a teardown.
pub(crate) const IPC_CAPABILITY_CAPACITY: usize = 16;
#[cfg(any(feature = "m3-ipc-self-test", test))]
pub(super) const USERSPACE_IPC_TEST_PID: u64 = 1;
#[cfg(any(feature = "m3-ipc-self-test", test))]
pub(super) const USERSPACE_IPC_UNAUTHORIZED_TEST_PID: u64 = 2;
#[cfg(any(
    feature = "m4-supervisor-self-test",
    feature = "m4-recovery-self-test",
    test
))]
#[allow(dead_code)]
pub(crate) const USERSPACE_SUPERVISOR_TEST_PID: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpcEndpointState {
    Vacant,
    Active,
    Retired,
}

/// Mailboxes exist only in the two self-test builds that account for them; every other build,
/// the system kernel included, has console sinks alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpcEndpointKind {
    #[cfg(any(
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        test
    ))]
    Mailbox,
    ConsoleSink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpcEndpoint {
    owner_pid: u64,
    generation: u16,
    state: IpcEndpointState,
    /// Meaningful only while `state` is `Active`: a vacant slot keeps its last kind, so every
    /// kind check must also require `Active`.
    kind: IpcEndpointKind,
    last_message_len: u16,
    last_message: [u8; IPC_MAX_MESSAGE_BYTES],
}

impl IpcEndpoint {
    const EMPTY: Self = Self {
        owner_pid: 0,
        generation: 0,
        state: IpcEndpointState::Vacant,
        kind: IpcEndpointKind::ConsoleSink,
        last_message_len: 0,
        last_message: [0; IPC_MAX_MESSAGE_BYTES],
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndpointCapability {
    holder_pid: u64,
    generation: u16,
    endpoint_slot: u16,
    endpoint_generation: u16,
    active: bool,
    retired: bool,
}

impl EndpointCapability {
    const EMPTY: Self = Self {
        holder_pid: 0,
        generation: 0,
        endpoint_slot: 0,
        endpoint_generation: 0,
        active: false,
        retired: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndpointCapabilityHandleParts {
    capability_slot: u16,
    capability_generation: u16,
    endpoint_slot: u16,
    endpoint_generation: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IpcProcessResources {
    pub(crate) owned_endpoints: usize,
    pub(crate) held_capabilities: usize,
}

// The endpoint slot has 8 bits in the handle, below the family tag (#288).
const _: () = assert!(IPC_ENDPOINT_CAPACITY <= 1 << 8);

impl EndpointCapabilityHandleParts {
    /// `cap_slot | cap_gen << 16 | ep_slot << 32 | ep_gen << 40`, tagged
    /// [`HandleFamily::IpcSend`] in bits 56..64 (#288).
    fn encode(self) -> u64 {
        debug_assert!(usize::from(self.endpoint_slot) < IPC_ENDPOINT_CAPACITY);
        HandleFamily::IpcSend.tag(
            u64::from(self.capability_slot)
                | (u64::from(self.capability_generation) << 16)
                | (u64::from(self.endpoint_slot & 0xff) << 32)
                | (u64::from(self.endpoint_generation) << 40),
        )
    }

    /// `None` for a handle of another family.
    fn decode(raw: u64) -> Option<Self> {
        let payload = HandleFamily::IpcSend.untag(raw, 0x00ff_ffff_ffff_ffff)?;
        Some(Self {
            capability_slot: payload as u16,
            capability_generation: (payload >> 16) as u16,
            endpoint_slot: u16::from((payload >> 32) as u8),
            endpoint_generation: (payload >> 40) as u16,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IpcSendError {
    /// The handle does not name a live console sink.
    NotConsoleSink,
    InvalidCapability,
    Unauthorized,
    StaleCapability,
    InvalidMessageLength,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IpcEndpointTable {
    endpoints: [IpcEndpoint; IPC_ENDPOINT_CAPACITY],
    capabilities: [EndpointCapability; IPC_CAPABILITY_CAPACITY],
}

impl IpcEndpointTable {
    pub(super) const fn new() -> Self {
        Self {
            endpoints: [IpcEndpoint::EMPTY; IPC_ENDPOINT_CAPACITY],
            capabilities: [EndpointCapability::EMPTY; IPC_CAPABILITY_CAPACITY],
        }
    }

    #[cfg(any(feature = "m3-ipc-self-test", feature = "m4-supervisor-self-test"))]
    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }

    fn next_generation(current: u16) -> Option<u16> {
        if current == u16::MAX {
            None
        } else {
            Some(current + 1)
        }
    }

    #[cfg(any(
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        test
    ))]
    pub(super) fn create_endpoint(&mut self, owner_pid: u64) -> Result<usize, &'static str> {
        self.create_endpoint_with_kind(owner_pid, IpcEndpointKind::Mailbox)
    }

    pub(super) fn create_console_sink(&mut self, owner_pid: u64) -> Result<usize, &'static str> {
        self.create_endpoint_with_kind(owner_pid, IpcEndpointKind::ConsoleSink)
    }

    /// Trusted bootstrap helper: grant a send capability on the **shared**
    /// kernel-owned `ConsoleSink` to `holder_pid`.
    ///
    /// Lazily creates a single `ConsoleSink` owned by [`crate::process::KERNEL_PROCESS_ID`]
    /// on first use, then reuses that endpoint for every subsequent grant.
    /// Holder teardown via [`Self::teardown_resources_for_pid`] retires the
    /// capability only — the shared endpoint stays so replacement processes do
    /// not permanently consume `IPC_ENDPOINT_CAPACITY` slots (#95).
    // The M1/M2 self-test kernels launch no process that holds a console (#441: they no longer
    // compile the Linux fd table either).
    #[cfg_attr(
        any(
            feature = "m1-self-test",
            feature = "m2-double-fault-self-test",
            feature = "m2-timer-self-test"
        ),
        allow(dead_code)
    )]
    pub(crate) fn grant_console_capability_for_pid(
        &mut self,
        holder_pid: u64,
    ) -> Result<u64, &'static str> {
        let endpoint_slot = match self.shared_kernel_console_sink_slot() {
            Some(slot) => slot,
            None => self.create_console_sink(crate::process::KERNEL_PROCESS_ID)?,
        };
        let ipc_handle = self.grant_send_capability(holder_pid, endpoint_slot)?;
        let resource = ResourceRef::ipc_endpoint(endpoint_slot as u64);
        grant_root(HolderId(holder_pid), resource, Rights::WRITE)
            .map_err(|_| "m6 console capability grant failed")?;
        Ok(ipc_handle)
    }

    /// Stable identity of the shared kernel console sink endpoint.
    #[cfg_attr(not(clean_slate_linux), allow(dead_code))]
    pub(crate) fn kernel_console_sink_identity(&self) -> Result<(u16, u16), &'static str> {
        let slot = self
            .shared_kernel_console_sink_slot()
            .ok_or("kernel console sink was not created")?;
        let generation = self.endpoint_generation(slot)?;
        Ok((
            u16::try_from(slot).map_err(|_| "ipc endpoint slot exceeded u16")?,
            generation,
        ))
    }

    /// Active `ConsoleSink` owned by the kernel process, if one already exists.
    pub(crate) fn shared_kernel_console_sink_slot(&self) -> Option<usize> {
        self.endpoints
            .iter()
            .enumerate()
            .find_map(|(slot, endpoint)| {
                if endpoint.state == IpcEndpointState::Active
                    && endpoint.kind == IpcEndpointKind::ConsoleSink
                    && endpoint.owner_pid == crate::process::KERNEL_PROCESS_ID
                {
                    Some(slot)
                } else {
                    None
                }
            })
    }

    fn create_endpoint_with_kind(
        &mut self,
        owner_pid: u64,
        kind: IpcEndpointKind,
    ) -> Result<usize, &'static str> {
        for (slot, endpoint) in self.endpoints.iter_mut().enumerate() {
            if endpoint.state != IpcEndpointState::Vacant {
                continue;
            }
            endpoint.owner_pid = owner_pid;
            if endpoint.generation == 0 {
                endpoint.generation = 1;
            }
            endpoint.state = IpcEndpointState::Active;
            endpoint.kind = kind;
            endpoint.last_message_len = 0;
            endpoint.last_message = [0; IPC_MAX_MESSAGE_BYTES];
            return Ok(slot);
        }
        Err("ipc endpoint table capacity exceeded or generation exhausted")
    }

    fn endpoint_generation(&self, endpoint_slot: usize) -> Result<u16, &'static str> {
        let endpoint = self
            .endpoints
            .get(endpoint_slot)
            .ok_or("ipc endpoint slot was out of range")?;
        if endpoint.state != IpcEndpointState::Active {
            return Err("ipc endpoint was not active");
        }
        Ok(endpoint.generation)
    }

    fn retire_capability(capability: &mut EndpointCapability) {
        capability.active = false;
        capability.holder_pid = 0;
        if let Some(next_generation) = Self::next_generation(capability.generation) {
            capability.generation = next_generation;
        } else {
            capability.retired = true;
        }
    }

    pub(super) fn grant_send_capability(
        &mut self,
        holder_pid: u64,
        endpoint_slot: usize,
    ) -> Result<u64, &'static str> {
        let endpoint_generation = self.endpoint_generation(endpoint_slot)?;
        for (slot, capability) in self.capabilities.iter_mut().enumerate() {
            if capability.active || capability.retired {
                continue;
            }
            let next_generation = match Self::next_generation(capability.generation) {
                Some(next_generation) => next_generation,
                None => {
                    capability.retired = true;
                    continue;
                }
            };
            capability.holder_pid = holder_pid;
            capability.generation = next_generation;
            capability.endpoint_slot = u16::try_from(endpoint_slot)
                .map_err(|_| "ipc endpoint slot exceeded u16 handle field")?;
            capability.endpoint_generation = endpoint_generation;
            capability.active = true;
            return Ok(EndpointCapabilityHandleParts {
                capability_slot: u16::try_from(slot)
                    .map_err(|_| "ipc capability slot exceeded u16 handle field")?,
                capability_generation: capability.generation,
                endpoint_slot: capability.endpoint_slot,
                endpoint_generation,
            }
            .encode());
        }
        Err("ipc capability table capacity exceeded or generation exhausted")
    }

    fn lookup_send_capability(
        &self,
        sender_pid: u64,
        raw_handle: u64,
    ) -> Result<usize, IpcSendError> {
        let Some(handle) = EndpointCapabilityHandleParts::decode(raw_handle) else {
            return Err(IpcSendError::InvalidCapability);
        };
        let capability = match self.capabilities.get(handle.capability_slot as usize) {
            Some(capability) => capability,
            None => return Err(IpcSendError::InvalidCapability),
        };
        if capability.generation == 0 {
            return Err(IpcSendError::InvalidCapability);
        }
        if capability.generation != handle.capability_generation {
            return Err(IpcSendError::StaleCapability);
        }
        if !capability.active {
            return Err(IpcSendError::StaleCapability);
        }
        if capability.holder_pid != sender_pid {
            return Err(IpcSendError::Unauthorized);
        }
        if capability.endpoint_slot != handle.endpoint_slot
            || capability.endpoint_generation != handle.endpoint_generation
        {
            return Err(IpcSendError::StaleCapability);
        }
        let endpoint = match self.endpoints.get(capability.endpoint_slot as usize) {
            Some(endpoint) => endpoint,
            None => return Err(IpcSendError::StaleCapability),
        };
        if endpoint.state != IpcEndpointState::Active
            || endpoint.generation != capability.endpoint_generation
        {
            return Err(IpcSendError::StaleCapability);
        }
        Ok(capability.endpoint_slot as usize)
    }

    fn is_live_console_sink(&self, endpoint_slot: usize, endpoint_generation: u16) -> bool {
        self.endpoints.get(endpoint_slot).is_some_and(|endpoint| {
            endpoint.state == IpcEndpointState::Active
                && endpoint.generation == endpoint_generation
                && endpoint.kind == IpcEndpointKind::ConsoleSink
        })
    }

    fn deliver(&mut self, endpoint_slot: usize, message: &[u8]) -> Result<usize, IpcSendError> {
        let endpoint = self
            .endpoints
            .get_mut(endpoint_slot)
            .ok_or(IpcSendError::StaleCapability)?;
        endpoint.last_message = [0; IPC_MAX_MESSAGE_BYTES];
        endpoint.last_message[..message.len()].copy_from_slice(message);
        endpoint.last_message_len = message.len() as u16;
        Ok(message.len())
    }

    /// Delivers a Linux console write after the caller has authorized against the M6
    /// `IpcEndpoint` resource.
    #[cfg_attr(not(clean_slate_linux), allow(dead_code))]
    pub(crate) fn send_console_message_to_endpoint(
        &mut self,
        endpoint_slot: usize,
        endpoint_generation: u16,
        message: &[u8],
    ) -> Result<usize, IpcSendError> {
        if message.is_empty() || message.len() > IPC_MAX_MESSAGE_BYTES {
            return Err(IpcSendError::InvalidMessageLength);
        }
        let endpoint = self
            .endpoints
            .get(endpoint_slot)
            .ok_or(IpcSendError::StaleCapability)?;
        if endpoint.state != IpcEndpointState::Active || endpoint.generation != endpoint_generation
        {
            return Err(IpcSendError::StaleCapability);
        }
        if endpoint.kind != IpcEndpointKind::ConsoleSink {
            return Err(IpcSendError::NotConsoleSink);
        }
        self.deliver(endpoint_slot, message)
    }

    /// Syscall 3. The endpoint the handle names must be a live console sink before the
    /// sender's capability is looked at, so a handle of any other kind is `NotConsoleSink`
    /// whoever holds it.
    pub(super) fn send_console_message(
        &mut self,
        sender_pid: u64,
        raw_handle: u64,
        message: &[u8],
    ) -> Result<usize, IpcSendError> {
        if message.is_empty() || message.len() > IPC_MAX_MESSAGE_BYTES {
            return Err(IpcSendError::InvalidMessageLength);
        }
        let Some(handle) = EndpointCapabilityHandleParts::decode(raw_handle) else {
            return Err(IpcSendError::NotConsoleSink);
        };
        if !self.is_live_console_sink(
            usize::from(handle.endpoint_slot),
            handle.endpoint_generation,
        ) {
            return Err(IpcSendError::NotConsoleSink);
        }
        let endpoint_slot = self.lookup_send_capability(sender_pid, raw_handle)?;
        self.deliver(endpoint_slot, message)
    }

    /// Kernel-side delivery to an endpoint of any kind; no syscall reaches it.
    #[cfg(any(
        feature = "m3-resources-self-test",
        feature = "m4-crash-service-self-test",
        test
    ))]
    pub(super) fn send_message(
        &mut self,
        sender_pid: u64,
        raw_handle: u64,
        message: &[u8],
    ) -> Result<usize, IpcSendError> {
        if message.is_empty() || message.len() > IPC_MAX_MESSAGE_BYTES {
            return Err(IpcSendError::InvalidMessageLength);
        }
        let endpoint_slot = self.lookup_send_capability(sender_pid, raw_handle)?;
        self.deliver(endpoint_slot, message)
    }

    pub(crate) fn resources_for_pid(&self, pid: u64) -> IpcProcessResources {
        let owned_endpoints = self
            .endpoints
            .iter()
            .filter(|endpoint| {
                endpoint.state == IpcEndpointState::Active && endpoint.owner_pid == pid
            })
            .count();
        let held_capabilities = self
            .capabilities
            .iter()
            .filter(|capability| capability.active && capability.holder_pid == pid)
            .count();
        IpcProcessResources {
            owned_endpoints,
            held_capabilities,
        }
    }

    #[cfg(any(
        feature = "m3-resources-self-test",
        feature = "m8-linux-dispatch-self-test"
    ))]
    pub(crate) fn active_resources(&self) -> IpcProcessResources {
        IpcProcessResources {
            owned_endpoints: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.state == IpcEndpointState::Active)
                .count(),
            held_capabilities: self
                .capabilities
                .iter()
                .filter(|capability| capability.active)
                .count(),
        }
    }

    pub(crate) fn revoke_capabilities_held_by(&mut self, holder_pid: u64) -> usize {
        let mut revoked = 0;
        for capability in &mut self.capabilities {
            if capability.active && capability.holder_pid == holder_pid {
                Self::retire_capability(capability);
                revoked += 1;
            }
        }
        revoked
    }

    pub(crate) fn teardown_resources_for_pid(
        &mut self,
        pid: u64,
    ) -> Result<IpcProcessResources, &'static str> {
        let revoked = self.revoke_capabilities_held_by(pid);
        let mut owned_slots = [usize::MAX; IPC_ENDPOINT_CAPACITY];
        let mut owned_count = 0;
        for (slot, endpoint) in self.endpoints.iter().enumerate() {
            if endpoint.state == IpcEndpointState::Active && endpoint.owner_pid == pid {
                owned_slots[owned_count] = slot;
                owned_count += 1;
            }
        }
        for slot in owned_slots.into_iter().take(owned_count) {
            self.teardown_endpoint(slot)?;
        }
        Ok(IpcProcessResources {
            owned_endpoints: owned_count,
            held_capabilities: revoked,
        })
    }

    pub(super) fn teardown_endpoint(&mut self, endpoint_slot: usize) -> Result<(), &'static str> {
        let endpoint = self
            .endpoints
            .get_mut(endpoint_slot)
            .ok_or("ipc endpoint slot was out of range during teardown")?;
        if endpoint.state != IpcEndpointState::Active {
            return Err("ipc endpoint was not active during teardown");
        }
        let retired_generation = endpoint.generation;
        endpoint.state = match Self::next_generation(endpoint.generation) {
            Some(next_generation) => {
                endpoint.generation = next_generation;
                IpcEndpointState::Vacant
            }
            None => IpcEndpointState::Retired,
        };
        endpoint.owner_pid = 0;
        endpoint.last_message_len = 0;
        endpoint.last_message = [0; IPC_MAX_MESSAGE_BYTES];
        let endpoint_slot_u16 = u16::try_from(endpoint_slot)
            .map_err(|_| "ipc endpoint slot exceeded u16 handle field")?;
        for capability in &mut self.capabilities {
            if capability.active
                && capability.endpoint_slot == endpoint_slot_u16
                && capability.endpoint_generation == retired_generation
            {
                Self::retire_capability(capability);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn endpoint_message(&self, endpoint_slot: usize) -> Option<&[u8]> {
        let endpoint = self.endpoints.get(endpoint_slot)?;
        if endpoint.state != IpcEndpointState::Active {
            return None;
        }
        Some(&endpoint.last_message[..usize::from(endpoint.last_message_len)])
    }
}

static IPC_ENDPOINT_TABLE: GlobalCell<IpcEndpointTable> = GlobalCell::new(IpcEndpointTable::new());

/// Returns the IPC endpoint table for call sites that hold the reference across other calls.
///
/// # Safety
/// The caller must ensure no other live reference to the IPC endpoint table exists for the
/// lifetime of the returned borrow.
pub(crate) unsafe fn endpoint_table_mut() -> &'static mut IpcEndpointTable {
    unsafe { &mut *IPC_ENDPOINT_TABLE.get() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::KERNEL_PROCESS_ID;

    #[test]
    fn ipc_capability_authorizes_only_granted_process() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");

        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, handle, b"hi"),
            Ok(2)
        );
        assert_eq!(table.endpoint_message(endpoint_slot), Some(&b"hi"[..]));
        assert_eq!(
            table.send_message(USERSPACE_IPC_UNAUTHORIZED_TEST_PID, handle, b"hi"),
            Err(IpcSendError::Unauthorized)
        );
    }

    #[test]
    fn ipc_console_sink_reports_console_delivery_for_authorized_process() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_console_sink(KERNEL_PROCESS_ID)
            .expect("create console sink");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");

        assert_eq!(
            table.send_console_message(USERSPACE_IPC_TEST_PID, handle, b"hello from pid 1"),
            Ok(16)
        );
        assert_eq!(
            table.endpoint_message(endpoint_slot),
            Some(&b"hello from pid 1"[..])
        );
    }

    #[test]
    fn console_send_refuses_a_mailbox_handle_even_from_its_holder() {
        let mut table = IpcEndpointTable::new();
        let mailbox_slot = table
            .create_endpoint(USERSPACE_IPC_TEST_PID)
            .expect("create mailbox");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, mailbox_slot)
            .expect("grant capability");

        assert_eq!(
            table.send_console_message(USERSPACE_IPC_TEST_PID, handle, b"hello"),
            Err(IpcSendError::NotConsoleSink)
        );
        assert_eq!(
            table.send_console_message_to_endpoint(mailbox_slot, 1, b"hello"),
            Err(IpcSendError::NotConsoleSink)
        );
        assert_eq!(table.endpoint_message(mailbox_slot), Some(&b""[..]));
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
            Ok(1)
        );
    }

    #[test]
    fn console_send_refuses_handles_that_name_no_console_sink() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_console_sink(KERNEL_PROCESS_ID)
            .expect("create console sink");
        let console_handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        let lifecycle_style_handle = console_handle & 0xffff_ffff;
        for handle in [0, u64::MAX, lifecycle_style_handle] {
            assert_eq!(
                table.send_console_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
                Err(IpcSendError::NotConsoleSink),
                "handle {handle:#x}"
            );
        }
        assert_eq!(
            table.send_console_message(USERSPACE_IPC_TEST_PID, console_handle, b"x"),
            Ok(1)
        );
    }

    /// #288: the console handle's fields, re-tagged as another family or with the tag
    /// stripped, are refused before any field is looked at, and the real handle still works.
    #[test]
    fn console_send_refuses_the_console_handle_under_another_family_tag() {
        use crate::capability::handle_family::{HandleFamily, SlotGenerationHandle};

        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_console_sink(KERNEL_PROCESS_ID)
            .expect("create console sink");
        let console_handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        let parts = EndpointCapabilityHandleParts::decode(console_handle).expect("tagged");
        assert_eq!(console_handle >> 56, HandleFamily::IpcSend as u64);
        let payload = console_handle & 0x00ff_ffff_ffff_ffff;
        let slot_generation = SlotGenerationHandle {
            capability_slot: parts.capability_slot,
            capability_generation: parts.capability_generation,
        };
        for handle in [
            payload,
            HandleFamily::LifecycleControl.tag(payload),
            HandleFamily::BlockDevice.tag(payload),
            slot_generation.encode(HandleFamily::LifecycleControl),
            slot_generation.encode(HandleFamily::BlockDevice),
        ] {
            assert_eq!(EndpointCapabilityHandleParts::decode(handle), None);
            assert_eq!(
                table.send_console_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
                Err(IpcSendError::NotConsoleSink),
                "handle {handle:#x}"
            );
            assert_eq!(
                table.send_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
                Err(IpcSendError::InvalidCapability),
                "handle {handle:#x}"
            );
        }
        assert_eq!(
            table.send_console_message(USERSPACE_IPC_TEST_PID, console_handle, b"x"),
            Ok(1)
        );
    }

    #[test]
    fn ipc_handle_fields_round_trip_below_the_tag() {
        let parts = EndpointCapabilityHandleParts {
            capability_slot: 0xfedc,
            capability_generation: 0xba98,
            endpoint_slot: (IPC_ENDPOINT_CAPACITY - 1) as u16,
            endpoint_generation: 0xffff,
        };
        assert_eq!(
            EndpointCapabilityHandleParts::decode(parts.encode()),
            Some(parts)
        );
    }

    #[test]
    fn console_send_refuses_a_console_sink_after_teardown() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_console_sink(KERNEL_PROCESS_ID)
            .expect("create console sink");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        table
            .teardown_endpoint(endpoint_slot)
            .expect("teardown console sink");

        assert_eq!(
            table.send_console_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
            Err(IpcSendError::NotConsoleSink)
        );
    }

    #[test]
    fn ipc_console_sink_denies_process_without_capability() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_console_sink(KERNEL_PROCESS_ID)
            .expect("create console sink");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");

        assert_eq!(
            table.send_console_message(USERSPACE_IPC_UNAUTHORIZED_TEST_PID, handle, b"hello"),
            Err(IpcSendError::Unauthorized)
        );
        assert_eq!(table.endpoint_message(endpoint_slot), Some(&b""[..]));
    }

    #[test]
    fn ipc_lookup_rejects_invalid_capability_handle() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        let _handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        let invalid_handle = EndpointCapabilityHandleParts {
            capability_slot: IPC_CAPABILITY_CAPACITY as u16,
            capability_generation: 1,
            endpoint_slot: 0,
            endpoint_generation: 1,
        }
        .encode();

        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, invalid_handle, b"x"),
            Err(IpcSendError::InvalidCapability)
        );
    }

    #[test]
    fn ipc_teardown_makes_stale_handles_fail_after_slot_reuse() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        let stale_handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        table
            .teardown_endpoint(endpoint_slot)
            .expect("teardown endpoint");
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, stale_handle, b"x"),
            Err(IpcSendError::StaleCapability)
        );

        let reused_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("reuse endpoint slot");
        assert_eq!(reused_slot, endpoint_slot);
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, stale_handle, b"x"),
            Err(IpcSendError::StaleCapability)
        );
    }

    #[test]
    fn ipc_send_rejects_empty_or_oversized_messages() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");

        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, handle, b""),
            Err(IpcSendError::InvalidMessageLength)
        );
        let oversized = [0u8; IPC_MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, handle, &oversized),
            Err(IpcSendError::InvalidMessageLength)
        );
    }

    #[test]
    fn ipc_endpoint_generation_near_wrap_never_aliases_stale_handles() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        table.endpoints[endpoint_slot].generation = u16::MAX - 1;
        let stale_handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant near-wrap capability");

        table
            .teardown_endpoint(endpoint_slot)
            .expect("teardown at max-1");
        let reused_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("reuse endpoint slot at max generation");
        assert_eq!(reused_slot, endpoint_slot);
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, stale_handle, b"x"),
            Err(IpcSendError::StaleCapability)
        );

        table
            .teardown_endpoint(endpoint_slot)
            .expect("teardown at max generation retires slot");
        assert_eq!(
            table.endpoints[endpoint_slot].state,
            IpcEndpointState::Retired
        );
    }

    #[test]
    fn ipc_capability_generation_exhaustion_retires_slot() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(KERNEL_PROCESS_ID)
            .expect("create endpoint");
        table.capabilities[0].generation = u16::MAX;
        for capability in table.capabilities.iter_mut().skip(1) {
            capability.retired = true;
        }

        assert!(table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .is_err());
        assert!(table.capabilities[0].retired);
    }

    #[test]
    fn ipc_process_helpers_count_and_revoke_owned_resources() {
        let mut table = IpcEndpointTable::new();
        let endpoint_slot = table
            .create_endpoint(USERSPACE_IPC_TEST_PID)
            .expect("create endpoint");
        let handle = table
            .grant_send_capability(USERSPACE_IPC_TEST_PID, endpoint_slot)
            .expect("grant capability");
        let other_handle = table
            .grant_send_capability(USERSPACE_IPC_UNAUTHORIZED_TEST_PID, endpoint_slot)
            .expect("grant other capability");

        assert_eq!(
            table.resources_for_pid(USERSPACE_IPC_TEST_PID),
            IpcProcessResources {
                owned_endpoints: 1,
                held_capabilities: 1,
            }
        );
        assert_eq!(table.revoke_capabilities_held_by(USERSPACE_IPC_TEST_PID), 1);
        assert_eq!(
            table.send_message(USERSPACE_IPC_TEST_PID, handle, b"x"),
            Err(IpcSendError::StaleCapability)
        );
        assert_eq!(
            table
                .teardown_resources_for_pid(USERSPACE_IPC_TEST_PID)
                .expect("teardown pid resources"),
            IpcProcessResources {
                owned_endpoints: 1,
                held_capabilities: 0,
            }
        );
        assert_eq!(
            table.send_message(USERSPACE_IPC_UNAUTHORIZED_TEST_PID, other_handle, b"x"),
            Err(IpcSendError::StaleCapability)
        );
    }
}
