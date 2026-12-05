use clean_slate_block::queue::{BlockQueue, BlockRequest, Completion, Outcome, RequestId};
use clean_slate_block::{BlockIoError, BlockTransportError};

use crate::arch::x86_64::cpu::{disable_interrupts, enable_interrupts_and_halt};
use crate::device::virtio::block::{
    block_interrupt_stats, DmaBuffer, VirtioBlockDevice, BLOCK_COMPLETION_TIMEOUT_NS,
};
use crate::device::virtio::block_queue::{DeviceBlockQueue, VirtioBlockHardware};
use crate::interrupt::timer::initialize_timer;
use crate::time::monotonic_ns;
use crate::{serial_write_fmt, serial_write_line};

const MAX_TEST_IO_BYTES: usize = 8192;
/// The lane runs in boot context without a scheduler thread; the queue
/// interrupt (or the periodic timer, for the deadline) ends each `hlt`.
fn ignore_completion() {}

pub(crate) fn run_m5_block_self_test() -> Result<(), &'static str> {
    initialize_timer();
    let mut device = VirtioBlockDevice::discover(ignore_completion)?;
    serial_write_line("[VIRT] block device found");

    let geometry = device.geometry();
    serial_write_fmt(format_args!(
        "[BLK ] virtio-block ready blocks={} block-size={}\n",
        geometry.block_count(),
        geometry.logical_block_size()
    ));

    let transfer_blocks = if geometry.max_transfer_blocks() >= 2 && geometry.block_count() >= 3 {
        2
    } else {
        1
    };
    let start_lba = if geometry.block_count() > u64::from(transfer_blocks) {
        1
    } else {
        0
    };

    let transfer_bytes = usize::try_from(geometry.logical_block_size())
        .map_err(|_| "logical block size does not fit into usize")?
        .checked_mul(usize::try_from(transfer_blocks).map_err(|_| "transfer block count overflow")?)
        .ok_or("transfer length overflow")?;
    if transfer_bytes > MAX_TEST_IO_BYTES {
        return Err("self-test transfer exceeds static I/O buffers");
    }

    let mut write_buffer = [0u8; MAX_TEST_IO_BYTES];
    let mut read_buffer = [0u8; MAX_TEST_IO_BYTES];
    for (index, slot) in write_buffer[..transfer_bytes].iter_mut().enumerate() {
        *slot = ((index * 37 + 11) & 0xff) as u8;
    }

    device
        .submit_write(start_lba, transfer_blocks, &write_buffer[..transfer_bytes])
        .map_err(map_block_io_error)?;
    await_completion(&mut device, None).map_err(map_block_io_error)?;
    serial_write_fmt(format_args!(
        "[BLK ] write lba={} blocks={} OK\n",
        start_lba, transfer_blocks
    ));

    device.submit_flush().map_err(map_block_io_error)?;
    await_completion(&mut device, None).map_err(map_block_io_error)?;
    serial_write_line("[BLK ] flush complete");

    device
        .submit_read(start_lba, transfer_blocks, transfer_bytes)
        .map_err(map_block_io_error)?;
    await_completion(&mut device, Some(&mut read_buffer[..transfer_bytes]))
        .map_err(map_block_io_error)?;
    serial_write_fmt(format_args!(
        "[BLK ] read lba={} blocks={} OK\n",
        start_lba, transfer_blocks
    ));

    if read_buffer[..transfer_bytes] != write_buffer[..transfer_bytes] {
        return Err("virtio block readback mismatch");
    }

    let stats = block_interrupt_stats();
    serial_write_fmt(format_args!(
        "[BLK ] completion interrupts={} spurious={}\n",
        stats.queue, stats.spurious
    ));
    // A completion harvested before the first `hlt` leaves its MSI pending, and
    // the next one coalesces with it, so the count is not one per request.
    if stats.queue == 0 {
        return Err("virtio block completions did not raise queue interrupts");
    }

    run_dropped_completion_recovery(
        device,
        start_lba,
        transfer_blocks,
        &mut write_buffer[..transfer_bytes],
    )?;

    serial_write_line("[M5.2] PASS");
    Ok(())
}

type SelfTestQueue = DeviceBlockQueue<VirtioBlockHardware, 1>;

/// #199 through the queued interface (#539): a read whose completion is
/// dropped ends `TimedOut` after the device reset, its DMA buffer cannot be
/// leased again before that completion, and a write, flush and read through
/// the queue after the reset succeed.
fn run_dropped_completion_recovery(
    device: VirtioBlockDevice,
    lba: u64,
    blocks: u32,
    pattern: &mut [u8],
) -> Result<(), &'static str> {
    let len = pattern.len();
    let mut queue: SelfTestQueue = DeviceBlockQueue::new(
        VirtioBlockHardware::new(device),
        BLOCK_COMPLETION_TIMEOUT_NS,
    );
    queue.hardware_mut().device_mut().drop_next_completion();
    let buffer = queue
        .lease_buffer(len)
        .ok_or("virtio block DMA buffer unavailable")?;
    let dropped = submit(
        &mut queue,
        BlockRequest::Read {
            lba,
            blocks,
            buffer,
        },
    )?;
    if queue.lease_buffer(len).is_some() {
        return Err("virtio block DMA buffer lent while the device owns it");
    }
    let completion = await_queue_completion(&mut queue);
    let device = queue.hardware().device();
    if completion.id != dropped || completion.outcome != Outcome::TimedOut {
        return Err("dropped virtio block completion did not time out");
    }
    if !device.is_ready() || device.reset_count() != 1 {
        return Err("virtio block timeout did not reset the device");
    }
    serial_write_fmt(format_args!(
        "[BLK ] fault dropped-completion timed out; resets={}\n",
        device.reset_count()
    ));
    drop(completion);

    for (index, slot) in pattern.iter_mut().enumerate() {
        *slot = ((index * 53 + 7) & 0xff) as u8;
    }
    let mut buffer = queue
        .lease_buffer(len)
        .ok_or("virtio block DMA buffer not returned")?;
    buffer.as_mut().copy_from_slice(pattern);
    run_to_completion(
        &mut queue,
        BlockRequest::Write {
            lba,
            blocks,
            buffer,
        },
    )?;
    run_to_completion(&mut queue, BlockRequest::Flush)?;
    let buffer = queue
        .lease_buffer(len)
        .ok_or("virtio block DMA buffer not returned")?;
    let read_back = run_to_completion(
        &mut queue,
        BlockRequest::Read {
            lba,
            blocks,
            buffer,
        },
    )?
    .ok_or("virtio block read returned no buffer")?;
    if read_back.as_ref() != &pattern[..] {
        return Err("virtio block readback mismatch after reset");
    }
    serial_write_fmt(format_args!(
        "[BLK ] after reset write+flush+read lba={lba} blocks={blocks} OK\n"
    ));
    Ok(())
}

fn submit(
    queue: &mut SelfTestQueue,
    request: BlockRequest<DmaBuffer>,
) -> Result<RequestId, &'static str> {
    queue
        .submit(request)
        .map_err(|_| "virtio block queue rejected a request")
}

/// Submit `request`, wait for it, and hand back its buffer if it completed.
fn run_to_completion(
    queue: &mut SelfTestQueue,
    request: BlockRequest<DmaBuffer>,
) -> Result<Option<DmaBuffer>, &'static str> {
    let id = submit(queue, request)?;
    let completion = await_queue_completion(queue);
    if completion.id != id {
        return Err("virtio block queue completed another request");
    }
    match completion.outcome {
        Outcome::Completed => Ok(completion.buffer),
        Outcome::TimedOut => Err("virtio block completion timed out"),
        _ => Err("virtio block request failed after reset"),
    }
}

/// Halt until the queue has a completion. The queue checks its deadline on
/// every call, and the periodic timer ends a `hlt` that no completion does.
fn await_queue_completion(queue: &mut SelfTestQueue) -> Completion<DmaBuffer> {
    loop {
        disable_interrupts();
        if let Some(completion) = queue.take_completion() {
            return completion;
        }
        enable_interrupts_and_halt();
    }
}
/// Halt until the in-flight request completes or its TSC deadline passes.
/// The check runs with interrupts masked and `sti; hlt` re-enables them
/// atomically, so a completion interrupt cannot land between check and halt.
fn await_completion(
    device: &mut VirtioBlockDevice,
    mut read_into: Option<&mut [u8]>,
) -> Result<(), BlockIoError> {
    let deadline_ns = monotonic_ns().saturating_add(BLOCK_COMPLETION_TIMEOUT_NS);
    loop {
        disable_interrupts();
        if let Some(result) = device.take_completion(read_into.as_deref_mut()) {
            return result;
        }
        if monotonic_ns() >= deadline_ns {
            // A failed reset leaves the device failed closed; every later
            // submission then reports reset-required.
            let _ = device.abandon_in_flight();
            return Err(BlockIoError::Transport(BlockTransportError::Timeout));
        }
        enable_interrupts_and_halt();
    }
}

fn map_block_io_error(error: BlockIoError) -> &'static str {
    match error {
        BlockIoError::InvalidRequest(_) => "virtio block request was invalid",
        BlockIoError::Unsupported(_) => "virtio block operation unsupported",
        BlockIoError::Transport(BlockTransportError::Timeout) => {
            "virtio block completion timed out"
        }
        BlockIoError::Transport(_) => "virtio block transport failed",
    }
}
