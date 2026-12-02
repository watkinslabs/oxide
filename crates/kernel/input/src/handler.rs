// Input handlers: consumers attached by the core to every device they match.
// Each flushed packet is offered to every matching handler after the evdev
// endpoint, with the device event lock held and local IRQs off, exactly where
// the reference passes values to its open handles. A handler must only
// enqueue: no sleeping, no device state lock, no process-context work.

use crate::locking::InputLock;
use crate::packet::InputValue;
use crate::registry::InputMetadata;

/// Upper bound on concurrently registered handlers.
pub const MAX_INPUT_HANDLERS: usize = 4;

/// One input-core consumer. `matches` sees immutable device capabilities;
/// `event` receives each value of a flushed packet in device order.
pub struct InputHandler {
    pub name: &'static str,
    pub matches: fn(&InputMetadata) -> bool,
    pub event: fn(u16, u16, i32),
}

static HANDLERS: InputLock<[Option<&'static InputHandler>; MAX_INPUT_HANDLERS]> =
    InputLock::new([None; MAX_INPUT_HANDLERS]);

/// Attach `handler` to every present and future matching device. Idempotent.
/// # C: O(MAX_INPUT_HANDLERS)
pub fn register_handler(handler: &'static InputHandler) -> bool {
    let mut slots = HANDLERS.lock();
    if slots.iter().flatten().any(|h| core::ptr::eq(*h, handler)) { return true; }
    let Some(slot) = slots.iter_mut().find(|slot| slot.is_none()) else { return false; };
    *slot = Some(handler);
    true
}

/// Detach `handler`; later packets no longer reach it.
/// # C: O(MAX_INPUT_HANDLERS)
pub fn unregister_handler(handler: &'static InputHandler) -> bool {
    let mut slots = HANDLERS.lock();
    let Some(slot) = slots.iter_mut().find(|slot| slot.is_some_and(|h| core::ptr::eq(h, handler)))
        else { return false; };
    *slot = None;
    true
}

/// Offer one flushed packet to every handler matching `dev`.
/// # C: O(MAX_INPUT_HANDLERS × (match + values))
/// # Ctx: device event lock held, local IRQs off
pub(crate) fn pass_values(dev: &InputMetadata, values: &[InputValue]) {
    let slots = *HANDLERS.lock();
    for handler in slots.iter().flatten() {
        if !(handler.matches)(dev) { continue; }
        for value in values { (handler.event)(value.ev_type, value.code, value.value); }
    }
}
