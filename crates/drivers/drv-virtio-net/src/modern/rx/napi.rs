// Per-device NAPI instance for the RX queue.
//
// The queue interrupt reaches the driver as a context-free `fn()` shared by
// every virtio-net device, so the handler schedules each attached instance —
// the shape of one shared interrupt line serving several queues. An instance
// with nothing on its used ring completes on its first poll. NET_RX polls only
// what an interrupt (or a registration/resume kick) scheduled.

use core::sync::atomic::{AtomicU64, Ordering};

use net::backlog::Napi;

use super::super::DeviceKey;

/// Virtio-net devices that may hold an RX instance at once.
pub(crate) const MAX_RX_NAPI: usize = 8;
/// Slot key meaning "free"; occupied slots store `device_key.raw() + 1`.
const FREE: u64 = 0;

static NAPIS: [Napi; MAX_RX_NAPI] = [const { Napi::new() }; MAX_RX_NAPI];
static KEYS: [AtomicU64; MAX_RX_NAPI] = [const { AtomicU64::new(FREE) }; MAX_RX_NAPI];

fn tag(key: DeviceKey) -> u64 { key.raw() as u64 + 1 }

fn slot_of(key: DeviceKey) -> Option<usize> {
    KEYS.iter().position(|k| k.load(Ordering::Acquire) == tag(key))
}

/// Give `key` an enabled instance. Idempotent. False when every slot is
/// taken. # Ctx: process # C: O(MAX_RX_NAPI)
pub(crate) fn attach(key: DeviceKey) -> bool {
    if slot_of(key).is_some() { return true; }
    for (slot, k) in KEYS.iter().enumerate() {
        if k.compare_exchange(FREE, tag(key), Ordering::AcqRel, Ordering::Acquire).is_ok() {
            net::backlog::netif_napi_add(&NAPIS[slot], poll, slot);
            net::backlog::napi_enable(&NAPIS[slot]);
            return true;
        }
    }
    false
}

/// Disable and release `key`'s instance, waiting out a queued or running
/// poll. Call after the RX runtime is gone, so that poll completes empty.
/// # Ctx: process, BH enabled # C: O(MAX_RX_NAPI + outstanding poll)
pub(crate) fn detach(key: DeviceKey) -> bool {
    let Some(slot) = slot_of(key) else { return false };
    net::backlog::napi_disable(&NAPIS[slot]);
    net::backlog::netif_napi_del(&NAPIS[slot]);
    KEYS[slot].store(FREE, Ordering::Release);
    true
}

/// `key` holds an instance. # C: O(MAX_RX_NAPI)
pub(crate) fn attached(key: DeviceKey) -> bool { slot_of(key).is_some() }

/// No instance is attached. # C: O(MAX_RX_NAPI)
pub(crate) fn none_attached() -> bool { KEYS.iter().all(|k| k.load(Ordering::Acquire) == FREE) }

/// Queue interrupt: schedule every attached instance. Hosted builds have no
/// NET_RX pass to run a scheduled poll, so they only exercise attach/detach.
/// # Ctx: hard IRQ or process # C: O(MAX_RX_NAPI)
pub(crate) fn schedule_all() {
    #[cfg(target_os = "oxide-kernel")]
    for (slot, k) in KEYS.iter().enumerate() {
        if k.load(Ordering::Acquire) != FREE { net::backlog::napi_schedule(&NAPIS[slot]); }
    }
}

/// NAPI poll for slot `napi.ctx()`. Under budget the instance completes; the
/// queue interrupt was never suppressed, so a buffer used after the drain
/// raises it again and schedules (or marks MISSED) the instance.
/// # Ctx: NET_RX bottom half # C: O(budget frames)
fn poll(napi: &'static Napi, budget: usize) -> usize {
    let raw = KEYS[napi.ctx()].load(Ordering::Acquire);
    let work = if raw == FREE { 0 } else { drain(DeviceKey::from_raw((raw - 1) as u32), budget) };
    if work >= budget { return budget; }
    net::backlog::napi_complete_done(napi, work);
    work
}

#[cfg(target_os = "oxide-kernel")]
fn drain(key: DeviceKey, budget: usize) -> usize {
    let Some(rt) = super::runtime::runtime_for(key) else { return 0 };
    super::poll_into_stack_for(rt.device_key, rt.iface, &rt.owner, rt.generation, budget)
}

#[cfg(not(target_os = "oxide-kernel"))]
fn drain(_key: DeviceKey, _budget: usize) -> usize { 0 }
