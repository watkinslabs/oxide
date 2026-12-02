// Virtqueue interrupt callbacks: the only owners of eventq retirement and
// statusq reclaim. Each used event buffer is copied, reposted and kicked under
// `CTXS`, then reported to the input core after the lock drops, so a device
// output handler reached from delivery can take `CTXS` itself. Every lock on
// that delivery path is IRQ-saving: input device state and hooks, evdev client
// rings and endpoint slots, wait lists, poll and epoll subscriber lists, the
// native input queue, one-shot timers, the heap, and timekeeper reads.

use super::queue::lock_contexts;
use super::{ring, status};

/// Eventq completion callback.
/// # Ctx: hard IRQ, local IRQs disabled.
/// # Sleeps: no
/// # C: O(n_used × n_devices)
pub fn recv_events() {
    for slot in 0..crate::MAX_INPUT_DEVICES { recv_events_slot(slot, ring::deliver_event); }
}

/// Statusq completion callback: reclaim device-consumed buffers and submit
/// output that waited for one.
/// # Ctx: hard IRQ, local IRQs disabled.
/// # Sleeps: no
/// # C: O((n_used + n_pending) × n_devices)
pub fn recv_status() {
    let mut contexts = lock_contexts();
    for ctx in contexts.iter_mut().flatten() { let _ = status::flush_pending(ctx); }
}

/// One installation's receive pass. A callback that finds the batch storage
/// already in delivery on another CPU records `poll_again`; the delivering
/// callback retires that work itself before it returns, preserving device order.
pub(super) fn recv_events_slot(
    slot: usize, mut deliver: impl FnMut(&input::DeviceHandle, crate::VirtioInputEvent) -> bool,
) {
    loop {
        let (input, mut batch) = {
            let mut contexts = lock_contexts();
            let Some(ctx) = contexts[slot].as_mut() else { return; };
            let Some(mut batch) = ctx.event_batch.take() else {
                ctx.poll_again = true;
                return;
            };
            ring::retire(ctx, &mut batch);
            if batch.is_empty() {
                ctx.event_batch = Some(batch);
                return;
            }
            (ctx.input.clone(), batch)
        };
        for event in batch.drain(..) { deliver(&input, event); }

        let mut contexts = lock_contexts();
        let Some(ctx) = contexts[slot].as_mut().filter(|ctx| ctx.input.input_id == input.input_id)
            else { return; };
        ctx.event_batch = Some(batch);
        if !core::mem::take(&mut ctx.poll_again) { return; }
    }
}
