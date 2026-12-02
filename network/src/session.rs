//! Socket/session identity separate from process identity.

use core::fmt;

/// Network-service instance epoch. A replaced service must bump this value so
/// stale [`SessionId`] values from a prior instance are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionGeneration(pub u64);

impl SessionGeneration {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Session handle scoped to one network-service instance generation.
///
/// The trusted caller identity (holder, domain, instance generation) is supplied
/// externally by the kernel/service and must never be taken from client request fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(u64);

impl SessionId {
    /// Pack a generation and per-generation index. Only the low 32 bits of the
    /// generation are representable; callers must not exceed `u32::MAX` generations.
    pub const fn new(generation: SessionGeneration, index: u32) -> Self {
        debug_assert!(generation.get() <= u32::MAX as u64);
        let packed = ((generation.get() & 0xFFFF_FFFF) << 32) | (index as u64);
        Self(packed)
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn generation(self) -> SessionGeneration {
        SessionGeneration(self.0 >> 32)
    }

    pub const fn index(self) -> u32 {
        self.0 as u32
    }

    pub const fn matches_generation(self, expected: SessionGeneration) -> bool {
        self.generation().get() == expected.get()
    }

    pub fn write_to(self, f: &mut impl fmt::Write) -> fmt::Result {
        write!(
            f,
            "session(gen={}, idx={})",
            self.generation().get(),
            self.index()
        )
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(f)
    }
}

/// What a session carries, as `NetworkRequest::Open` names it. The values are wire values,
/// shared with the native ABI's `NET_SOCKET_*` constants (`native-abi/src/net.rs`), and never
/// change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SocketKind {
    /// A UDP session served by the service's own request path: the M7 clients and the kernel
    /// self-tests open it.
    Udp = 1,
    /// One TLS request and response (`NET_SOCKET_TLS_EXCHANGE`).
    Tcp = 2,
    /// A UDP socket connected to one peer (`NET_SOCKET_DATAGRAM`): native programs open it
    /// through the runtime, and the Linux personality's UDP sockets use it too.
    Datagram = 3,
    /// A plain TCP stream, connected or listening (`NET_SOCKET_STREAM`): native programs open
    /// it through the runtime, and the Linux personality's TCP sockets use it too.
    Stream = 4,
}

impl SocketKind {
    pub const fn from_repr(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Udp),
            2 => Some(Self::Tcp),
            3 => Some(Self::Datagram),
            4 => Some(Self::Stream),
            _ => None,
        }
    }

    pub const fn is_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Datagram)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SessionState {
    Opening = 1,
    Open = 2,
    Closing = 3,
    Closed = 4,
    Failed = 5,
}

impl SessionState {
    pub const fn from_repr(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Opening),
            2 => Some(Self::Open),
            3 => Some(Self::Closing),
            4 => Some(Self::Closed),
            5 => Some(Self::Failed),
            _ => None,
        }
    }
}
