//! Native syscall statuses for every native subsystem.
//!
//! A native call returns either a value or a status. Statuses occupy the top of the `u64` range,
//! from [`STATUS_RANGE_START`] (`u64::MAX - 4095`) to `u64::MAX`, so [`is_status`] tells them
//! apart from values with one comparison.
//!
//! # Numbering
//!
//! This module allocates every native status. [`Status`] lists them, each with a native name,
//! its wire value and a short message. A wire value never changes once allocated, and a new
//! status takes a value in the range that no [`Status`] variant uses yet. The values are part of
//! the native ABI and nothing else defines them: a compatibility personality that needs another
//! numbering (the Linux personality's errno values, for example) translates on its own side.
//!
//! # Legacy names
//!
//! The `STATUS_E*` constants are the older names of the same values. They stay so existing code
//! keeps compiling; new code names a [`Status`] variant.

/// Every native status, with its wire value as the discriminant.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The named object, file or entry does not exist.
    NotFound = u64::MAX - 1,
    /// The device or storage below the service failed to read or write.
    IoFailed = u64::MAX - 4,
    /// The handle does not name an open object of the right kind.
    BadHandle = u64::MAX - 8,
    /// Nothing is ready yet; a non-blocking call would have had to wait.
    WouldBlock = u64::MAX - 10,
    /// Not enough memory for the request.
    OutOfMemory = u64::MAX - 11,
    /// The caller lacks the right or grant the call needs.
    AccessDenied = u64::MAX - 12,
    /// A network request has been accepted and has not finished.
    Pending = u64::MAX - 15,
    /// An object with that name already exists.
    AlreadyExists = u64::MAX - 16,
    /// The object named as a folder is a file (#509).
    NotAFolder = u64::MAX - 20,
    /// An argument is malformed or out of range.
    InvalidArgument = u64::MAX - 21,
    /// The object named as a file is a folder (#509).
    IsAFolder = u64::MAX - 24,
    /// The data is larger than the object allows.
    TooLarge = u64::MAX - 26,
    /// A fixed table, quota or store has no room left.
    OutOfSpace = u64::MAX - 28,
    /// The peer closed its end of the connection.
    PeerClosed = u64::MAX - 31,
    /// A name is longer than its field allows.
    NameTooLong = u64::MAX - 35,
    /// The call or operation is not implemented.
    NotSupported = u64::MAX - 37,
    /// Only an empty folder is removed (#509).
    FolderNotEmpty = u64::MAX - 39,
    /// The source has no data to give.
    NoData = u64::MAX - 60,
    /// A peer broke the protocol.
    ProtocolError = u64::MAX - 70,
    /// The address or port is already bound.
    AddressInUse = u64::MAX - 97,
    /// The peer reset the connection.
    ConnectionReset = u64::MAX - 103,
    /// The service has no buffer free for the request.
    NoBuffers = u64::MAX - 104,
    /// A deadline passed first.
    TimedOut = u64::MAX - 109,
    /// Nothing accepted the connection.
    ConnectionRefused = u64::MAX - 110,
    /// No route reaches the host.
    HostUnreachable = u64::MAX - 112,
    /// The handle, epoch or generation refers to something that has since ended.
    Stale = u64::MAX - 116,
}

impl Status {
    /// Every status, in wire-value order from the top of the range down.
    pub const ALL: [Self; 26] = [
        Self::NotFound,
        Self::IoFailed,
        Self::BadHandle,
        Self::WouldBlock,
        Self::OutOfMemory,
        Self::AccessDenied,
        Self::Pending,
        Self::AlreadyExists,
        Self::NotAFolder,
        Self::InvalidArgument,
        Self::IsAFolder,
        Self::TooLarge,
        Self::OutOfSpace,
        Self::PeerClosed,
        Self::NameTooLong,
        Self::NotSupported,
        Self::FolderNotEmpty,
        Self::NoData,
        Self::ProtocolError,
        Self::AddressInUse,
        Self::ConnectionReset,
        Self::NoBuffers,
        Self::TimedOut,
        Self::ConnectionRefused,
        Self::HostUnreachable,
        Self::Stale,
    ];

    /// The wire value.
    pub const fn raw(self) -> u64 {
        self as u64
    }

    /// The status a wire value names, or `None` for a value no status uses.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        let mut index = 0;
        while index < Self::ALL.len() {
            if Self::ALL[index] as u64 == raw {
                return Some(Self::ALL[index]);
            }
            index += 1;
        }
        None
    }

    /// A short lower-case token for console lines (`not-found`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotFound => "not-found",
            Self::IoFailed => "io-failed",
            Self::BadHandle => "bad-handle",
            Self::WouldBlock => "would-block",
            Self::OutOfMemory => "out-of-memory",
            Self::AccessDenied => "access-denied",
            Self::Pending => "pending",
            Self::AlreadyExists => "already-exists",
            Self::NotAFolder => "not-a-folder",
            Self::IsAFolder => "is-a-folder",
            Self::FolderNotEmpty => "folder-not-empty",
            Self::InvalidArgument => "invalid-argument",
            Self::TooLarge => "too-large",
            Self::OutOfSpace => "out-of-space",
            Self::PeerClosed => "peer-closed",
            Self::NameTooLong => "name-too-long",
            Self::NotSupported => "not-supported",
            Self::NoData => "no-data",
            Self::ProtocolError => "protocol-error",
            Self::AddressInUse => "address-in-use",
            Self::ConnectionReset => "connection-reset",
            Self::NoBuffers => "no-buffers",
            Self::TimedOut => "timed-out",
            Self::ConnectionRefused => "connection-refused",
            Self::HostUnreachable => "host-unreachable",
            Self::Stale => "stale",
        }
    }

    /// A short message for a person.
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::IoFailed => "input/output failed",
            Self::BadHandle => "bad handle",
            Self::WouldBlock => "not ready yet",
            Self::OutOfMemory => "out of memory",
            Self::AccessDenied => "access denied",
            Self::Pending => "still in progress",
            Self::AlreadyExists => "already exists",
            Self::NotAFolder => "not a folder",
            Self::IsAFolder => "is a folder",
            Self::FolderNotEmpty => "folder not empty",
            Self::InvalidArgument => "invalid argument",
            Self::TooLarge => "too large",
            Self::OutOfSpace => "out of space",
            Self::PeerClosed => "the other end closed",
            Self::NameTooLong => "name too long",
            Self::NotSupported => "not supported",
            Self::NoData => "no data",
            Self::ProtocolError => "protocol error",
            Self::AddressInUse => "address in use",
            Self::ConnectionReset => "connection reset",
            Self::NoBuffers => "no buffers free",
            Self::TimedOut => "timed out",
            Self::ConnectionRefused => "connection refused",
            Self::HostUnreachable => "host unreachable",
            Self::Stale => "no longer valid",
        }
    }
}

impl From<Status> for u64 {
    fn from(status: Status) -> Self {
        status.raw()
    }
}

impl TryFrom<u64> for Status {
    type Error = u64;

    /// The status, or the value back when no status uses it.
    fn try_from(raw: u64) -> Result<Self, u64> {
        Self::from_raw(raw).ok_or(raw)
    }
}

/// [`Status::Pending`]: a network request has been accepted and has not finished.
pub const NETWORK_STATUS_PENDING: u64 = Status::Pending.raw();

/// Legacy name for [`Status::AccessDenied`].
pub const STATUS_EACCES: u64 = Status::AccessDenied.raw();
/// Legacy name for [`Status::InvalidArgument`].
pub const STATUS_EINVAL: u64 = Status::InvalidArgument.raw();
/// Legacy name for [`Status::OutOfSpace`].
pub const STATUS_ENOSPC: u64 = Status::OutOfSpace.raw();
/// Legacy name for [`Status::NotSupported`].
pub const STATUS_ENOSYS: u64 = Status::NotSupported.raw();
/// Legacy name for [`Status::Stale`].
pub const STATUS_ESTALE: u64 = Status::Stale.raw();
/// Legacy name for [`Status::NotFound`].
pub const STATUS_ENOENT: u64 = Status::NotFound.raw();
/// Legacy name for [`Status::IoFailed`].
pub const STATUS_EIO: u64 = Status::IoFailed.raw();
/// Legacy name for [`Status::BadHandle`].
pub const STATUS_EBADF: u64 = Status::BadHandle.raw();
/// Legacy name for [`Status::WouldBlock`].
pub const STATUS_EAGAIN: u64 = Status::WouldBlock.raw();
/// Legacy name for [`Status::OutOfMemory`].
pub const STATUS_ENOMEM: u64 = Status::OutOfMemory.raw();
/// Legacy name for [`Status::AlreadyExists`].
pub const STATUS_EEXIST: u64 = Status::AlreadyExists.raw();
/// [`Status::NotAFolder`].
pub const STATUS_ENOTDIR: u64 = Status::NotAFolder.raw();
/// [`Status::IsAFolder`].
pub const STATUS_EISDIR: u64 = Status::IsAFolder.raw();
/// [`Status::FolderNotEmpty`].
pub const STATUS_ENOTEMPTY: u64 = Status::FolderNotEmpty.raw();
/// Legacy name for [`Status::TooLarge`].
pub const STATUS_EFBIG: u64 = Status::TooLarge.raw();
/// Legacy name for [`Status::NameTooLong`].
pub const STATUS_ENAMETOOLONG: u64 = Status::NameTooLong.raw();
/// Legacy name for [`Status::NoData`].
pub const STATUS_ENODATA: u64 = Status::NoData.raw();
/// Legacy name for [`Status::PeerClosed`].
pub const STATUS_EPIPE: u64 = Status::PeerClosed.raw();
/// Legacy name for [`Status::TimedOut`].
pub const STATUS_ETIMEDOUT: u64 = Status::TimedOut.raw();
/// Legacy name for [`Status::ConnectionRefused`].
pub const STATUS_ECONNREFUSED: u64 = Status::ConnectionRefused.raw();
/// Legacy name for [`Status::ProtocolError`].
pub const STATUS_EPROTO: u64 = Status::ProtocolError.raw();
/// Legacy name for [`Status::ConnectionReset`].
pub const STATUS_ECONNRESET: u64 = Status::ConnectionReset.raw();
/// Legacy name for [`Status::NoBuffers`].
pub const STATUS_ENOBUFS: u64 = Status::NoBuffers.raw();
/// Legacy name for [`Status::HostUnreachable`].
pub const STATUS_EHOSTUNREACH: u64 = Status::HostUnreachable.raw();
/// Legacy name for [`Status::AddressInUse`].
pub const STATUS_EADDRINUSE: u64 = Status::AddressInUse.raw();

/// The lowest status value; everything from here to `u64::MAX` is a status.
pub const STATUS_RANGE_START: u64 = u64::MAX - 4095;

pub const fn is_status(value: u64) -> bool {
    value >= STATUS_RANGE_START
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_capability::syscall_abi::{
        SYSCALL_EACCES, SYSCALL_EINVAL, SYSCALL_ENOSPC, SYSCALL_ENOSYS, SYSCALL_ESTALE,
    };
    use clean_slate_graphics::abi::status::{
        STATUS_EACCES as GFX_EACCES, STATUS_EAGAIN as GFX_EAGAIN, STATUS_EBADF as GFX_EBADF,
        STATUS_EINVAL as GFX_EINVAL, STATUS_ENOSPC as GFX_ENOSPC, STATUS_ENOSYS as GFX_ENOSYS,
        STATUS_ESTALE as GFX_ESTALE, STATUS_RANGE_START as GFX_RANGE_START,
    };

    /// Each status's wire value, written out. A change here is an ABI break.
    const WIRE: [(Status, u64); 26] = [
        (Status::NotFound, 0xFFFF_FFFF_FFFF_FFFE),
        (Status::IoFailed, 0xFFFF_FFFF_FFFF_FFFB),
        (Status::BadHandle, 0xFFFF_FFFF_FFFF_FFF7),
        (Status::WouldBlock, 0xFFFF_FFFF_FFFF_FFF5),
        (Status::OutOfMemory, 0xFFFF_FFFF_FFFF_FFF4),
        (Status::AccessDenied, 0xFFFF_FFFF_FFFF_FFF3),
        (Status::Pending, 0xFFFF_FFFF_FFFF_FFF0),
        (Status::AlreadyExists, 0xFFFF_FFFF_FFFF_FFEF),
        (Status::NotAFolder, 0xFFFF_FFFF_FFFF_FFEB),
        (Status::InvalidArgument, 0xFFFF_FFFF_FFFF_FFEA),
        (Status::IsAFolder, 0xFFFF_FFFF_FFFF_FFE7),
        (Status::TooLarge, 0xFFFF_FFFF_FFFF_FFE5),
        (Status::OutOfSpace, 0xFFFF_FFFF_FFFF_FFE3),
        (Status::PeerClosed, 0xFFFF_FFFF_FFFF_FFE0),
        (Status::NameTooLong, 0xFFFF_FFFF_FFFF_FFDC),
        (Status::NotSupported, 0xFFFF_FFFF_FFFF_FFDA),
        (Status::FolderNotEmpty, 0xFFFF_FFFF_FFFF_FFD8),
        (Status::NoData, 0xFFFF_FFFF_FFFF_FFC3),
        (Status::ProtocolError, 0xFFFF_FFFF_FFFF_FFB9),
        (Status::AddressInUse, 0xFFFF_FFFF_FFFF_FF9E),
        (Status::ConnectionReset, 0xFFFF_FFFF_FFFF_FF98),
        (Status::NoBuffers, 0xFFFF_FFFF_FFFF_FF97),
        (Status::TimedOut, 0xFFFF_FFFF_FFFF_FF92),
        (Status::ConnectionRefused, 0xFFFF_FFFF_FFFF_FF91),
        (Status::HostUnreachable, 0xFFFF_FFFF_FFFF_FF8F),
        (Status::Stale, 0xFFFF_FFFF_FFFF_FF8B),
    ];

    #[test]
    fn wire_values_are_pinned() {
        assert_eq!(WIRE.len(), Status::ALL.len());
        for (index, (status, raw)) in WIRE.iter().enumerate() {
            assert_eq!(Status::ALL[index], *status);
            assert_eq!(status.raw(), *raw, "{status:?}");
            assert_eq!(u64::from(*status), *raw);
            assert_eq!(Status::from_raw(*raw), Some(*status));
            assert_eq!(Status::try_from(*raw), Ok(*status));
        }
        assert_eq!(NETWORK_STATUS_PENDING, 0xFFFF_FFFF_FFFF_FFF0);
        assert_eq!(STATUS_RANGE_START, 0xFFFF_FFFF_FFFF_F000);
    }

    #[test]
    fn legacy_names_alias_the_native_statuses() {
        let cases = [
            (STATUS_ENOENT, Status::NotFound),
            (STATUS_EIO, Status::IoFailed),
            (STATUS_EBADF, Status::BadHandle),
            (STATUS_EAGAIN, Status::WouldBlock),
            (STATUS_ENOMEM, Status::OutOfMemory),
            (STATUS_EACCES, Status::AccessDenied),
            (STATUS_EEXIST, Status::AlreadyExists),
            (STATUS_EINVAL, Status::InvalidArgument),
            (STATUS_EFBIG, Status::TooLarge),
            (STATUS_ENOSPC, Status::OutOfSpace),
            (STATUS_EPIPE, Status::PeerClosed),
            (STATUS_ENAMETOOLONG, Status::NameTooLong),
            (STATUS_ENOSYS, Status::NotSupported),
            (STATUS_ENODATA, Status::NoData),
            (STATUS_EPROTO, Status::ProtocolError),
            (STATUS_EADDRINUSE, Status::AddressInUse),
            (STATUS_ECONNRESET, Status::ConnectionReset),
            (STATUS_ENOBUFS, Status::NoBuffers),
            (STATUS_ETIMEDOUT, Status::TimedOut),
            (STATUS_ECONNREFUSED, Status::ConnectionRefused),
            (STATUS_EHOSTUNREACH, Status::HostUnreachable),
            (STATUS_ESTALE, Status::Stale),
        ];
        for (legacy, status) in cases {
            assert_eq!(legacy, status.raw(), "{status:?}");
        }
    }

    #[test]
    fn statuses_are_distinct_and_in_range() {
        for (i, a) in Status::ALL.iter().enumerate() {
            assert!(is_status(a.raw()));
            for b in Status::ALL.iter().skip(i + 1) {
                assert_ne!(a.raw(), b.raw(), "{a:?} vs {b:?}");
                assert_ne!(a.name(), b.name());
            }
        }
        assert!(is_status(STATUS_RANGE_START));
        assert_eq!(Status::from_raw(STATUS_RANGE_START), None);
        assert_eq!(Status::from_raw(0), None);
        assert_eq!(Status::try_from(7), Err(7));
    }

    #[test]
    fn names_and_messages_are_native_words() {
        for status in Status::ALL {
            for text in [status.name(), status.message()] {
                assert!(!text.is_empty());
                assert!(
                    !text.starts_with('E'),
                    "{status:?}: {text} reads like an errno name"
                );
                assert!(text.bytes().all(|b| !b.is_ascii_uppercase()), "{text}");
            }
            assert!(status
                .name()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-'));
        }
    }

    #[test]
    fn is_status_rejects_values_below_range() {
        assert!(!is_status(STATUS_RANGE_START - 1));
        assert!(!is_status(0));
        assert!(!is_status(1u64 << 48));
    }

    #[test]
    fn statuses_match_capability_and_graphics_abi() {
        assert_eq!(STATUS_EACCES, SYSCALL_EACCES);
        assert_eq!(STATUS_EINVAL, SYSCALL_EINVAL);
        assert_eq!(STATUS_ENOSPC, SYSCALL_ENOSPC);
        assert_eq!(STATUS_ENOSYS, SYSCALL_ENOSYS);
        assert_eq!(STATUS_ESTALE, SYSCALL_ESTALE);
        assert_eq!(STATUS_EAGAIN, GFX_EAGAIN);
        assert_eq!(STATUS_EBADF, GFX_EBADF);
        assert_eq!(STATUS_EACCES, GFX_EACCES);
        assert_eq!(STATUS_EINVAL, GFX_EINVAL);
        assert_eq!(STATUS_ENOSPC, GFX_ENOSPC);
        assert_eq!(STATUS_ENOSYS, GFX_ENOSYS);
        assert_eq!(STATUS_ESTALE, GFX_ESTALE);
        assert_eq!(STATUS_RANGE_START, GFX_RANGE_START);
    }
}
