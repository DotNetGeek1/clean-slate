//! Linux fds on a console stream (#310): the native stream in
//! [`crate::service::console_stream`] answers native statuses and wait keys, and this layer
//! turns them into errnos, blocks and restarts (#439).

use clean_slate_linux_abi::{LinuxErrno, LinuxSyscallRequest, LinuxSyscallResult, EAGAIN, EIO};
use clean_slate_native_abi::status::STATUS_EAGAIN;

use super::block::{block_linux_syscall, LinuxTimeoutResult};
use super::table::LinuxSyscallContext;
use crate::service::console_stream::{self, StreamRead};

/// The errno for a status the console stream answers.
const fn errno_from_status(status: u64) -> LinuxErrno {
    match status {
        STATUS_EAGAIN => EAGAIN,
        _ => EIO,
    }
}

/// [`console_stream::write`] with its status as an errno: `EAGAIN` when the stream's queue is
/// full and nothing was sent.
pub(crate) fn write(pid: u64, bytes: &[u8]) -> Result<usize, LinuxErrno> {
    console_stream::write(pid, bytes).map_err(errno_from_status)
}

/// Turns `write(2)`'s `EAGAIN` from a full stream into a wait for room and a restart. Any other
/// result is returned as it is.
pub(crate) fn block_if_full(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    result: LinuxSyscallResult,
) -> LinuxSyscallResult {
    if result != Err(EAGAIN) {
        return result;
    }
    match console_stream::full_key(ctx.pid) {
        Some(key) => block_linux_syscall(request, ctx, key, None, LinuxTimeoutResult::Zero),
        None => result,
    }
}

/// `read(2)` on console input (fd 0) for a process whose console fds go through the service.
/// `None` when the service cannot be reached; the caller then reads the line discipline.
pub(crate) fn read_input(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
    nonblock: bool,
    out: &mut [u8],
) -> Option<LinuxSyscallResult> {
    let pid = ctx.pid;
    match console_stream::read_input(pid, out)? {
        StreamRead::Bytes(count) => Some(Ok(count as u64)),
        StreamRead::End => Some(Ok(0)),
        StreamRead::Wait(_) if nonblock => Some(Err(EAGAIN)),
        StreamRead::Wait(key) => {
            crate::service::system_shell::on_console_input_wait(pid);
            Some(block_linux_syscall(
                request,
                ctx,
                key,
                None,
                LinuxTimeoutResult::Zero,
            ))
        }
    }
}

/// Holds `exit(2)` and `exit_group(2)` until the service has received everything the process
/// wrote ([`console_stream::drain_before_exit`]). Returns the blocked result to hand back, or
/// `None` when the exit can go ahead.
pub(crate) fn drain_before_exit(
    request: &LinuxSyscallRequest,
    ctx: &mut LinuxSyscallContext<'_>,
) -> Option<LinuxSyscallResult> {
    let key = console_stream::drain_before_exit(ctx.pid)?;
    Some(block_linux_syscall(
        request,
        ctx,
        key,
        None,
        LinuxTimeoutResult::Zero,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_stream_reads_as_eagain() {
        assert_eq!(errno_from_status(STATUS_EAGAIN), EAGAIN);
    }
}
