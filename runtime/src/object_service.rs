//! The storage service's next piece of work (syscall 8 `SERVICE_NEXT`), with a deadline (#550).
//!
//! **Unstable**, behind the `unstable` feature: the call needs the object service role, which the
//! system manifest gives to one row, so only the storage service makes it.
//!
//! Deadlines are on the [`port::now`](crate::port::now) clock, as every [`Deadline`] is. The
//! kernel answers work first, then a stop notice, then a timeout.

use clean_slate_native_abi::object::{OBJECT_SUBOP_SERVICE_NEXT, SYSCALL_NR_CAP_OBJECT};
use clean_slate_native_abi::storage_session::{
    ServiceNextArgs, OBJECT_SERVICE_FRAME_BYTES, OBJECT_SERVICE_NEXT_GOT_SESSION_END,
    OBJECT_SERVICE_NEXT_TIMED_OUT,
};

use crate::port::{Deadline, Wait};
use crate::{Error, Syscalls};

/// What the kernel handed the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceNext {
    /// Init asked this instance to stop, and nothing is queued: finish and exit.
    Stop,
    /// A request is in the frame, and its staged input, if any, in the staging area.
    Request,
    /// A session end is in the frame. Only a caller that takes session ends is handed one.
    SessionEnd,
    /// The deadline passed, or the call was not to wait, with nothing to hand.
    TimedOut,
}

/// Asks for the next work of the service holding `role`: `frame` gets the request or the
/// session end, `staging` a request's staged input. An instance keeps the `takes_session_ends`
/// of its first call that is not refused; `wait` may differ from call to call. With [`Wait::No`]
/// the call returns [`ServiceNext::TimedOut`] at once when there is nothing to hand.
pub fn service_next<S: Syscalls>(
    sys: &mut S,
    role: u64,
    frame: &mut [u8; OBJECT_SERVICE_FRAME_BYTES],
    staging: &mut [u8],
    takes_session_ends: bool,
    wait: Wait,
) -> Result<ServiceNext, Error> {
    let deadline_us = match wait {
        Wait::Until(Deadline::NEVER) => None,
        // Rounded up, so the service never wakes before its deadline.
        Wait::Until(deadline) => Some(deadline.raw().div_ceil(1_000)),
        Wait::No => Some(0),
    };
    let args = ServiceNextArgs {
        takes_session_ends,
        deadline_us,
    };
    let answer = sys.call(
        SYSCALL_NR_CAP_OBJECT,
        [
            OBJECT_SUBOP_SERVICE_NEXT,
            role,
            frame.as_mut_ptr() as u64,
            staging.as_mut_ptr() as u64,
            staging.len() as u64,
            args.encode(),
        ],
    )?;
    match answer {
        0 => Ok(ServiceNext::Stop),
        1 => Ok(ServiceNext::Request),
        OBJECT_SERVICE_NEXT_GOT_SESSION_END => Ok(ServiceNext::SessionEnd),
        OBJECT_SERVICE_NEXT_TIMED_OUT => Ok(ServiceNext::TimedOut),
        other => Err(Error::Failed(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeKernel;
    use clean_slate_native_abi::status::{STATUS_EINVAL, STATUS_ENODATA};

    const ROLE: u64 = 0x77;

    /// Makes one call the kernel answers with `answer`: the result, and the `r9` it sent.
    fn next(answer: u64, ends: bool, wait: Wait) -> (Result<ServiceNext, Error>, u64) {
        let mut sys = FakeKernel::new();
        sys.answer_next(SYSCALL_NR_CAP_OBJECT, answer);
        let mut frame = [0u8; OBJECT_SERVICE_FRAME_BYTES];
        let mut staging = [0u8; 32];
        let result = service_next(&mut sys, ROLE, &mut frame, &mut staging, ends, wait);
        let (nr, args) = sys.last_call();
        assert_eq!(nr, SYSCALL_NR_CAP_OBJECT);
        assert_eq!(
            args[..5],
            [
                OBJECT_SUBOP_SERVICE_NEXT,
                ROLE,
                frame.as_ptr() as u64,
                staging.as_ptr() as u64,
                32
            ]
        );
        (result, args[5])
    }

    #[test]
    fn a_wait_becomes_the_mode_and_an_absolute_deadline() {
        let sent = |ends, wait| next(1, ends, wait).1;
        assert_eq!(sent(false, Wait::FOREVER), 0);
        assert_eq!(sent(true, Wait::FOREVER), 1);
        // Not waiting is a time already past, never "no deadline".
        assert_eq!(sent(false, Wait::No), 1 << 8);
        assert_eq!(sent(true, Wait::No), 1 << 8 | 1);
        let at = |ns| Wait::Until(Deadline::at(ns));
        assert_eq!(sent(true, at(5_000)), 5 << 8 | 1);
        assert_eq!(sent(true, at(5_001)), 6 << 8 | 1);
        assert_eq!(sent(true, at(0)), 1 << 8 | 1);
        assert_eq!(
            sent(false, at(u64::MAX)),
            u64::MAX.div_ceil(1_000) << 8,
            "the furthest deadline fits"
        );
    }

    #[test]
    fn every_answer_is_told_apart() {
        for (answer, expected) in [
            (0, Ok(ServiceNext::Stop)),
            (1, Ok(ServiceNext::Request)),
            (2, Ok(ServiceNext::SessionEnd)),
            (3, Ok(ServiceNext::TimedOut)),
            (4, Err(Error::Failed(4))),
            (STATUS_ENODATA, Err(Error::Failed(STATUS_ENODATA))),
            (STATUS_EINVAL, Err(Error::Failed(STATUS_EINVAL))),
        ] {
            assert_eq!(next(answer, true, Wait::No).0, expected);
        }
    }
}
