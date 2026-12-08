//! PM1 fixed events: one handler owner per event, enable after the SCI is
//! live, and SCI dispatch.
//!
//! Event ids are PM1 status/enable bit positions. PM1 status and enable are
//! the two equal halves of each PM1 event block; the A and B blocks act as one
//! logical register (reads OR both, writes go to both).

use core::sync::atomic::{AtomicUsize, Ordering};

use super::{read_pm1, runtime, write_pm1, EventRegisters, Gas, FADT_HW_REDUCED};
use crate::acpi::fadt::{FADT_POWER_BUTTON, FADT_SLEEP_BUTTON};

const FIXED_EVENT_COUNT: usize = 16;
/// PM1 bit of the fixed power button (`PWRBTN_STS`/`PWRBTN_EN`).
pub const PM1_POWER_BUTTON: u8 = 8;
/// PM1 bit of the fixed sleep button (`SLPBTN_STS`/`SLPBTN_EN`).
pub const PM1_SLEEP_BUTTON: u8 = 9;

/// One owner for a PM1 fixed event. The callback runs in SCI hard-IRQ context
/// and must only acknowledge/queue work; process-context policy belongs to the
/// registered subsystem.
pub type FixedEventHandler = fn();
static FIXED_HANDLERS: [AtomicUsize; FIXED_EVENT_COUNT] =
    [const { AtomicUsize::new(0) }; FIXED_EVENT_COUNT];

/// PM1 status and enable are each one register of half the event block,
/// accessed at full register width: a byte access to the upper half of a
/// 16-bit PM1 register is not a defined access, and chipsets drop it.
pub(super) const PM1_REGISTER_BITS: u8 = 16;
const PM1_REGISTER_BYTES: u8 = PM1_REGISTER_BITS / 8;

/// One PM1 status or enable register value.
pub(super) type Pm1Value = u16;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct FixedSlot { pub(super) status: u8, pub(super) enable: u8, pub(super) bit: Pm1Value }

/// Status/enable register offsets and bit of `event` inside a PM1 block of
/// `pm1_len` bytes. # C: O(1)
pub(super) fn fixed_slot(event: u8, pm1_len: u8) -> Option<FixedSlot> {
    let enable = pm1_enable_offset(pm1_len)?;
    if usize::from(event) >= FIXED_EVENT_COUNT { return None; }
    Some(FixedSlot { status: 0, enable, bit: 1 << event })
}

/// Byte offset of the PM1 enable register: the second half of the block.
/// A half narrower than one PM1 register describes no usable block. # C: O(1)
pub(super) fn pm1_enable_offset(bytes: u8) -> Option<u8> {
    let half = bytes / 2;
    (half >= PM1_REGISTER_BYTES).then_some(half)
}

/// Whether the FADT declares `event` as PM1 fixed hardware. A button the FADT
/// marks as a control-method device has no fixed source. # C: O(1)
pub fn fixed_event_present(flags: u32, event: u8) -> bool {
    if flags & FADT_HW_REDUCED != 0 { return false; }
    match event {
        PM1_POWER_BUTTON => flags & FADT_POWER_BUTTON == 0,
        PM1_SLEEP_BUTTON => flags & FADT_SLEEP_BUTTON == 0,
        _ => usize::from(event) < FIXED_EVENT_COUNT,
    }
}

/// Whether the published FADT has `event` as fixed hardware. # C: O(1)
pub fn fixed_event_published(event: u8) -> bool {
    crate::acpi::fadt::event_registers_published()
        .is_some_and(|registers| fixed_event_present(registers.flags, event))
}

/// Install the sole owner of one PM1 fixed event. Once the SCI is live the
/// event is cleared and enabled at once; before that, [`super::init`] enables
/// it after installing the SCI. A failed enable removes the owner.
/// # C: O(1)
pub fn register_fixed_event(event: u8, handler: FixedEventHandler) -> bool {
    let Some(slot) = FIXED_HANDLERS.get(usize::from(event)) else { return false; };
    if slot.compare_exchange(0, handler as usize, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    if runtime().is_none() { return true; }
    let Some(registers) = crate::acpi::fadt::event_registers_published() else { return true; };
    if enable_event(registers, event, read_pm1, write_pm1) { return true; }
    slot.store(0, Ordering::Release);
    false
}

fn fixed_handler(event: u8) -> Option<FixedEventHandler> {
    let raw = FIXED_HANDLERS.get(usize::from(event))?.load(Ordering::Acquire);
    // SAFETY: register_fixed_event stores only a `fn()` pointer cast to usize.
    (raw != 0).then(|| unsafe { core::mem::transmute::<usize, FixedEventHandler>(raw) })
}

static ENABLED_AT_INIT: AtomicUsize = AtomicUsize::new(0);

/// Fixed events [`super::init`] enabled; zero when init stopped before the
/// SCI was installed. Boot diagnostics only. # C: O(1)
pub fn fixed_events_enabled() -> usize { ENABLED_AT_INIT.load(Ordering::Acquire) }

/// Enable every fixed event that already has an owner. Runs after the SCI
/// handler is installed. Returns the number enabled. # C: O(events)
pub(super) fn enable_registered(registers: EventRegisters) -> usize {
    let mut enabled = 0;
    for (event, slot) in FIXED_HANDLERS.iter().enumerate() {
        let Ok(event) = u8::try_from(event) else { continue; };
        if fixed_handler(event).is_none() { continue; }
        if enable_event(registers, event, read_pm1, write_pm1) { enabled += 1; }
        else { slot.store(0, Ordering::Release); }
    }
    ENABLED_AT_INIT.store(enabled, Ordering::Release);
    enabled
}

fn blocks(registers: EventRegisters) -> impl Iterator<Item = Gas> {
    [registers.pm1a_event, registers.pm1b_event].into_iter().filter(|gas| gas.address != 0)
}

fn read_both(registers: EventRegisters, offset: u8,
    read: &mut impl FnMut(Gas, u8, u8) -> Option<Pm1Value>) -> Option<Pm1Value> {
    let mut value = 0;
    for gas in blocks(registers) { value |= read(gas, offset, PM1_REGISTER_BITS)?; }
    Some(value)
}

fn write_both(registers: EventRegisters, offset: u8, value: Pm1Value,
    write: &mut impl FnMut(Gas, u8, u8, Pm1Value) -> Option<()>) -> Option<()> {
    for gas in blocks(registers) { write(gas, offset, PM1_REGISTER_BITS, value)?; }
    Some(())
}

/// Clear a stale latched status, set the enable bit, then confirm the
/// hardware kept it. # C: O(1)
pub(super) fn enable_event(
    registers: EventRegisters,
    event: u8,
    mut read: impl FnMut(Gas, u8, u8) -> Option<Pm1Value>,
    mut write: impl FnMut(Gas, u8, u8, Pm1Value) -> Option<()>,
) -> bool {
    if !fixed_event_present(registers.flags, event) { return false; }
    let Some(slot) = fixed_slot(event, registers.pm1_event_len) else { return false; };
    if blocks(registers).next().is_none() { return false; }
    if write_both(registers, slot.status, slot.bit, &mut write).is_none() { return false; }
    let Some(current) = read_both(registers, slot.enable, &mut read) else { return false; };
    if write_both(registers, slot.enable, current | slot.bit, &mut write).is_none() { return false; }
    read_both(registers, slot.enable, &mut read).is_some_and(|value| value & slot.bit != 0)
}

/// Disable every PM1 fixed source until an owner enables it. Disabled
/// sources cannot hold the shared SCI asserted. # C: O(1)
pub(super) fn disable_fixed_events(
    gas: Gas,
    bytes: u8,
    mut write: impl FnMut(Gas, u8, u8, Pm1Value) -> Option<()>,
) -> bool {
    if gas.address == 0 { return true; }
    let Some(enable) = pm1_enable_offset(bytes) else { return false; };
    write(gas, enable, PM1_REGISTER_BITS, 0).is_some()
}

/// SCI fixed-event detect. Each event active in both status and enable has
/// its write-one-to-clear status bit cleared BEFORE its owner runs, so a
/// press during the handler latches again. An active event without an owner
/// is cleared and disabled and does not count as handled.
/// # C: O(PM1 bits) # Ctx: hard IRQ
pub(super) fn dispatch(
    registers: EventRegisters,
    mut read: impl FnMut(Gas, u8, u8) -> Option<Pm1Value>,
    mut write: impl FnMut(Gas, u8, u8, Pm1Value) -> Option<()>,
    mut call: impl FnMut(u8) -> bool,
) -> bool {
    let Some(enable_offset) = pm1_enable_offset(registers.pm1_event_len) else { return false; };
    let Some(status) = read_both(registers, 0, &mut read) else { return false; };
    let Some(mut enable) = read_both(registers, enable_offset, &mut read) else { return false; };
    let active = status & enable;
    let mut handled = false;
    for event in 0..PM1_REGISTER_BITS {
        let bit: Pm1Value = 1 << event;
        if active & bit == 0 { continue; }
        let _ = write_both(registers, 0, bit, &mut write);
        if call(event) { handled = true; continue; }
        enable &= !bit;
        let _ = write_both(registers, enable_offset, enable, &mut write);
    }
    handled
}

/// Production owner lookup for [`dispatch`]. # Ctx: hard IRQ
pub(super) fn call_owner(event: u8) -> bool {
    let Some(handler) = fixed_handler(event) else { return false; };
    handler();
    true
}

#[cfg(test)]
#[path = "fixed/tests.rs"]
mod tests;
