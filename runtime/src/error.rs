//! The one error mapping every native client shares.
//!
//! **Stable:** [`Error`] and its variants. The raw value inside [`Error::Failed`] is a native
//! status (`clean_slate_native_abi::status`); name it with [`Error::status`] rather than compare
//! numbers.

use clean_slate_native_abi::status::{is_status, Status};

/// Why a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The peer or server has ended: a port connection whose server exited or disconnected
    /// ([`Status::Stale`], [`Status::PeerClosed`]), or a handle to something that no longer
    /// exists. Nothing on the same object can succeed again; reconnect or exit.
    Gone,
    /// A deadline passed first ([`Status::TimedOut`]).
    TimedOut,
    /// A non-blocking call found nothing ready ([`Status::WouldBlock`]).
    WouldBlock,
    /// Any other refusal, with its raw status.
    Failed(u64),
}

impl Error {
    /// The error for a status. The only place [`Status::Stale`] and [`Status::PeerClosed`] are
    /// told apart from other failures.
    pub const fn from_status(raw: u64) -> Self {
        match Status::from_raw(raw) {
            Some(Status::Stale | Status::PeerClosed) => Self::Gone,
            Some(Status::TimedOut) => Self::TimedOut,
            Some(Status::WouldBlock) => Self::WouldBlock,
            _ => Self::Failed(raw),
        }
    }

    /// The native status behind the error, for its message. [`Error::Gone`] reports
    /// [`Status::Stale`] whichever of the two ended statuses produced it; [`Error::Failed`] has
    /// none when its value is not one `native-abi` allocates.
    pub const fn status(self) -> Option<Status> {
        match self {
            Self::Failed(raw) => Status::from_raw(raw),
            Self::Gone => Some(Status::Stale),
            Self::TimedOut => Some(Status::TimedOut),
            Self::WouldBlock => Some(Status::WouldBlock),
        }
    }

    /// A syscall result: the value, or the error its status names.
    pub const fn check(raw: u64) -> Result<u64, Self> {
        if is_status(raw) {
            Err(Self::from_status(raw))
        } else {
            Ok(raw)
        }
    }

    /// Whether the peer or server has ended ([`Error::Gone`]).
    pub const fn is_gone(self) -> bool {
        matches!(self, Self::Gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_that_has_ended_is_gone() {
        assert_eq!(Error::from_status(Status::Stale.raw()), Error::Gone);
        assert_eq!(Error::from_status(Status::PeerClosed.raw()), Error::Gone);
        assert!(Error::check(Status::PeerClosed.raw())
            .unwrap_err()
            .is_gone());
    }

    #[test]
    fn other_statuses_keep_their_value() {
        for status in [
            Status::InvalidArgument,
            Status::AccessDenied,
            Status::OutOfSpace,
        ] {
            assert_eq!(
                Error::from_status(status.raw()),
                Error::Failed(status.raw())
            );
            assert_eq!(Error::from_status(status.raw()).status(), Some(status));
        }
        assert_eq!(Error::from_status(Status::TimedOut.raw()), Error::TimedOut);
        assert_eq!(
            Error::from_status(Status::WouldBlock.raw()),
            Error::WouldBlock
        );
        let unallocated = u64::MAX - 4000;
        assert_eq!(Error::from_status(unallocated), Error::Failed(unallocated));
        assert_eq!(Error::Failed(unallocated).status(), None);
    }

    #[test]
    fn values_pass_through() {
        assert_eq!(Error::check(0), Ok(0));
        assert_eq!(Error::check(0x6000_0000_0000), Ok(0x6000_0000_0000));
    }
}
