// Linux evdev client queues. Each open file description owns one queue; an
// endpoint generation fans input values to every live client, or only its grab.

#![cfg(any(target_os = "oxide-kernel", test))]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

#[cfg(target_os = "oxide-kernel")]
use sched::live::wait_list::WaitList;
use crate::devfs::locking::EvdevLock;
use vfs::{PollSubscribers, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};

use crate::evdev_mask::admit_values;
use crate::{
    EVDEV_CLOCK_BOOTTIME as CLOCK_BOOTTIME,
    EVDEV_CLOCK_MONOTONIC as CLOCK_MONOTONIC,
    EVDEV_CLOCK_REALTIME as CLOCK_REALTIME,
    EV_SYN,
    SYN_DROPPED,
    SYN_REPORT,
};

#[cfg(test)]
pub(crate) struct WaitList;
#[cfg(test)]
impl WaitList {
    pub(crate) const fn new() -> Self { Self }
    pub(crate) fn wake_one(&self) {}
    pub(crate) fn wake_all(&self) {}
    pub(crate) unsafe fn park(&self) {}
    pub(crate) unsafe fn prepare_to_wait_interruptible(&self) {}
    pub(crate) fn cancel_current_park(&self) {}
}

/// One 64-bit Linux `struct input_event`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InputEvent {
    pub tv_sec:  u64,
    pub tv_usec: u64,
    pub ev_type: u16,
    pub code:    u16,
    pub value:   i32,
}

pub const INPUT_EVENT_BYTES: usize = core::mem::size_of::<InputEvent>();
pub const MAX_EVDEV: usize = crate::MAX_INPUT_DEVICES;
/// Client ring floor and frames-per-ring multiplier.
const EVDEV_MIN_BUFFER_SIZE: usize = 64;
const EVDEV_BUF_PACKETS: usize = 8;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const NSEC_PER_USEC: u64 = 1_000;
const TV_SEC_OFF: usize = 0;
const TV_USEC_OFF: usize = TV_SEC_OFF + core::mem::size_of::<u64>();
const EVENT_TYPE_OFF: usize = TV_USEC_OFF + core::mem::size_of::<u64>();
const EVENT_CODE_OFF: usize = EVENT_TYPE_OFF + core::mem::size_of::<u16>();
const EVENT_VALUE_OFF: usize = EVENT_CODE_OFF + core::mem::size_of::<u16>();

/// Ring slots for one client: eight device frames, at least the floor,
/// rounded to a power of two. One slot stays empty, as in a head/tail ring.
/// # C: O(1)
pub(crate) fn client_buffer_size(hint_events_per_packet: usize) -> usize {
    hint_events_per_packet.saturating_mul(EVDEV_BUF_PACKETS)
        .max(EVDEV_MIN_BUFFER_SIZE).next_power_of_two()
}

struct ClientBuffer {
    events: VecDeque<InputEvent>,
    bufsize: usize,
    ready: usize,
    masks: crate::evdev_mask::EvdevMasks,
}

/// Queue and wait sources owned by one evdev open file description.
pub(crate) struct EvdevClientQueue {
    buf: EvdevLock<ClientBuffer>,
    revoked: AtomicBool,
    disconnected: AtomicBool,
    clock_id: AtomicI32,
    pub(crate) waiters: WaitList,
    poll_subs: Arc<PollSubscribers>,
}

impl EvdevClientQueue {
    /// # C: O(1)
    pub(crate) fn new(bufsize: usize) -> Arc<Self> {
        Arc::new(Self {
            buf: EvdevLock::new(ClientBuffer {
                events: VecDeque::with_capacity(bufsize),
                bufsize,
                ready: 0,
                masks: crate::evdev_mask::EvdevMasks::new(),
            }),
            revoked: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
            clock_id: AtomicI32::new(CLOCK_REALTIME),
            waiters: WaitList::new(),
            poll_subs: Arc::new(PollSubscribers::new()),
        })
    }

    /// # C: O(1)
    pub(crate) fn poll_subscribers(&self) -> Arc<PollSubscribers> {
        Arc::clone(&self.poll_subs)
    }

    /// # C: O(1)
    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// # C: O(1)
    pub(crate) fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }

    /// # C: O(1)
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.lock().ready == 0
    }

    /// Append one completed synchronization packet under one queue lock and
    /// one client-selected timestamp.
    /// # C: O(packet values)
    pub(crate) fn push_packet(&self, values: &[input::InputValue], times: EventTimes) {
        if values.len() < 2 || !values.last().is_some_and(|value| {
            value.ev_type == EV_SYN && value.code == SYN_REPORT
        }) {
            return;
        }
        let mut g = self.buf.lock();
        if self.revoked.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
        {
            return;
        }
        let ClientBuffer { events, bufsize, ready, masks } = &mut *g;
        let ns = match self.clock_id.load(Ordering::Acquire) {
            CLOCK_MONOTONIC => times.monotonic,
            CLOCK_BOOTTIME => times.boottime,
            _ => times.realtime,
        };
        let (tv_sec, tv_usec) = (
            ns / NSEC_PER_SEC,
            (ns % NSEC_PER_SEC) / NSEC_PER_USEC,
        );
        let mut reported = false;
        for value in admit_values(masks, values) {
            let ev = InputEvent { tv_sec, tv_usec, ev_type: value.ev_type, code: value.code, value: value.value };
            events.push_back(ev);
            if events.len() == *bufsize {
                // Ring full: discard every unread event, leaving a drop marker
                // and the newest event; nothing is readable until a report.
                events.clear();
                events.push_back(InputEvent { tv_sec, tv_usec, ev_type: EV_SYN, code: SYN_DROPPED, value: 0 });
                events.push_back(ev);
                *ready = 0;
            }
            if ev.ev_type == EV_SYN && ev.code == SYN_REPORT {
                *ready = events.len();
                reported = true;
            }
        }
        if !reported { return; }
        drop(g);
        self.waiters.wake_all();
        self.poll_subs.notify_mask(POLL_IN | POLL_OUT);
    }

    /// # C: O(min(queued, dst / INPUT_EVENT_BYTES))
    pub(crate) fn try_pop_bytes(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < INPUT_EVENT_BYTES { return None; }
        let mut g = self.buf.lock();
        if self.revoked.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
        {
            return None;
        }
        let count = (dst.len() / INPUT_EVENT_BYTES).min(g.ready);
        if count == 0 { return None; }
        for index in 0..count {
            let ev = g.events.pop_front().expect("count bounded by queue length");
            let start = index * INPUT_EVENT_BYTES;
            dst[start..start + INPUT_EVENT_BYTES].copy_from_slice(&ev_to_bytes(&ev));
        }
        g.ready -= count;
        Some(count * INPUT_EVENT_BYTES)
    }

    /// Copy canonical state and reconcile only this client's pending events.
    /// Caller holds the canonical input event/state lock before entering, so
    /// this queue lock gives Linux's event_lock -> client buffer_lock order.
    /// # C: O(bits + queued)
    pub(crate) fn copy_state_and_flush(
        &self,
        ev_type: u16,
        bits: &[u8],
        out: &mut [u8],
    ) -> usize {
        let mut g = self.buf.lock();
        let len = bits.len().min(out.len());
        out[..len].copy_from_slice(&bits[..len]);
        flush_type_locked(&mut g, ev_type);
        len
    }

    /// Set this client's timestamp clock and apply Linux's queue discontinuity.
    /// # C: O(queued)
    pub(crate) fn set_clock(&self, clock_id: i32) -> bool {
        if !matches!(clock_id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
            return false;
        }
        let times = event_times();
        let now_ns = match clock_id {
            CLOCK_MONOTONIC => times.monotonic,
            CLOCK_BOOTTIME => times.boottime,
            _ => times.realtime,
        };
        let mut g = self.buf.lock();
        if self.clock_id.load(Ordering::Acquire) == clock_id { return true; }
        self.clock_id.store(clock_id, Ordering::Release);
        if !g.events.is_empty() {
            g.events.clear();
            g.ready = 0;
            g.events.push_back(InputEvent {
                tv_sec: now_ns / NSEC_PER_SEC,
                tv_usec: (now_ns % NSEC_PER_SEC) / NSEC_PER_USEC,
                ev_type: EV_SYN,
                code: SYN_DROPPED,
                value: 0,
            });
        }
        true
    }

    /// Copy this client's mask for `ev_type` into `out`, truncating to the
    /// shorter of the two. `None` means no mask is installed for that type.
    /// # C: O(out)
    pub(crate) fn mask_get(&self, ev_type: u32, out: &mut [u8]) -> Option<usize> {
        let g = self.buf.lock();
        let mask = g.masks.get(ev_type)?;
        let n = mask.len().min(out.len());
        out[..n].copy_from_slice(&mask[..n]);
        Some(n)
    }

    /// Install this client's mask for `ev_type`.
    /// # C: O(mask bytes)
    pub(crate) fn mask_set(&self, ev_type: u32, bytes: &[u8]) -> bool {
        let mut g = self.buf.lock();
        g.masks.set(ev_type, bytes)
    }

    /// # C: O(queued)
    pub(crate) fn revoke(&self) {
        {
            let _g = self.buf.lock();
            self.revoked.store(true, Ordering::Release);
        }
        self.waiters.wake_all();
        self.poll_subs.notify_mask(POLL_HUP | POLL_ERR);
    }

    /// Stop a retained delivery snapshot from enqueueing after final close.
    /// # C: O(1)
    pub(crate) fn detach(&self) {
        let _g = self.buf.lock();
        self.disconnected.store(true, Ordering::Release);
    }

    /// # C: O(waiters)
    pub(crate) fn disconnect(&self) {
        self.detach();
        self.waiters.wake_all();
        self.poll_subs.notify_mask(POLL_HUP | POLL_ERR);
    }

}

fn flush_type_locked(buf: &mut ClientBuffer, ev_type: u16) {
    if ev_type == EV_SYN { return; }
    // Preserve packet framing, but remove a report that becomes empty after
    // all pending values of the selected type are reconciled.
    // Start at one: the reader may already hold the front of the first
    // frame, so its report survives even when nothing of it remains queued.
    let mut values_in_report = 1usize;
    buf.events.retain(|ev| {
        let is_report = ev.ev_type == EV_SYN && ev.code == SYN_REPORT;
        let keep = ev.ev_type != ev_type && !(is_report && values_in_report == 0);
        if keep {
            if is_report {
                values_in_report = 0;
            } else {
                values_in_report += 1;
            }
        }
        keep
    });
    buf.ready = buf.events.iter().rposition(|ev| {
        ev.ev_type == EV_SYN && ev.code == SYN_REPORT
    }).map_or(0, |index| index + 1);
}

fn ev_to_bytes(ev: &InputEvent) -> [u8; INPUT_EVENT_BYTES] {
    let mut b = [0u8; INPUT_EVENT_BYTES];
    b[TV_SEC_OFF..TV_USEC_OFF].copy_from_slice(&ev.tv_sec.to_le_bytes());
    b[TV_USEC_OFF..EVENT_TYPE_OFF].copy_from_slice(&ev.tv_usec.to_le_bytes());
    b[EVENT_TYPE_OFF..EVENT_CODE_OFF].copy_from_slice(&ev.ev_type.to_le_bytes());
    b[EVENT_CODE_OFF..EVENT_VALUE_OFF].copy_from_slice(&ev.code.to_le_bytes());
    b[EVENT_VALUE_OFF..INPUT_EVENT_BYTES].copy_from_slice(&ev.value.to_le_bytes());
    b
}

pub(crate) fn output_value_from_bytes(record: &[u8]) -> Option<input::OutputEvent> {
    if record.len() != INPUT_EVENT_BYTES {
        return None;
    }
    Some(input::OutputEvent {
        ev_type: u16::from_le_bytes(
            record[EVENT_TYPE_OFF..EVENT_CODE_OFF].try_into().ok()?,
        ),
        code: u16::from_le_bytes(
            record[EVENT_CODE_OFF..EVENT_VALUE_OFF].try_into().ok()?,
        ),
        value: i32::from_le_bytes(
            record[EVENT_VALUE_OFF..INPUT_EVENT_BYTES].try_into().ok()?,
        ),
    })
}

#[derive(Copy, Clone)]
pub(crate) struct EventTimes {
    pub monotonic: u64,
    pub realtime: u64,
    pub boottime: u64,
}

fn event_times() -> EventTimes {
    use hal::TimerOps;
    #[cfg(target_arch = "x86_64")]
    let monotonic = hal_x86_64::X86TimerOps::monotonic_ns().0;
    #[cfg(target_arch = "aarch64")]
    let monotonic = hal_aarch64::ArmTimerOps::monotonic_ns().0;
    EventTimes {
        monotonic,
        realtime: timekeeper::realtime_ns(),
        boottime: timekeeper::boottime_ns(),
    }
}

/// Dispatch one canonical synchronization packet to clients of the current
/// endpoint generation.
/// # C: O(open clients × packet values)
pub fn push_packet(id: u32, values: &[input::InputValue]) {
    let times = event_times();
    if let Some(endpoint) = crate::devfs::current_endpoint(id) {
        endpoint.push_packet(values, times);
    }
}

#[cfg(test)]
mod tests;
