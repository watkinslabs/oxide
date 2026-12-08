//! PM1 fixed events: one handler owner per event, enable after the SCI is
//! live, and SCI dispatch.
//!
//! Event ids are PM1 status/enable bit positions. PM1 status and enable are
//! the two equal halves of each PM1 event block; the A and B blocks act as one
//! logical register (reads OR both, writes go to both).

use core::sync::atomic::{AtomicUsize, Ordering};

use super::{read8, runtime, write8, EventRegisters, Gas, FADT_HW_REDUCED};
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

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct FixedSlot { pub(super) status: u8, pub(super) enable: u8, pub(super) bit: u8 }

/// Status/enable byte offsets and bit of `event` inside a PM1 block of
/// `pm1_len` bytes. # C: O(1)
pub(super) fn fixed_slot(event: u8, pm1_len: u8) -> Option<FixedSlot> {
    let (enable_base, count) = fixed_enable_half(pm1_len)?;
    let offset = event / 8;
    if offset >= count { return None; }
    Some(FixedSlot { status: offset, enable: enable_base + offset, bit: 1 << (event % 8) })
}

pub(super) fn fixed_enable_half(bytes: u8) -> Option<(u8, u8)> {
    let registers = bytes / 2;
    if registers == 0 { return None; }
    Some((registers, registers))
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
    if enable_event(registers, event, read8, write8) { return true; }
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
        if enable_event(registers, event, read8, write8) { enabled += 1; }
        else { slot.store(0, Ordering::Release); }
    }
    ENABLED_AT_INIT.store(enabled, Ordering::Release);
    enabled
}

fn blocks(registers: EventRegisters) -> impl Iterator<Item = Gas> {
    [registers.pm1a_event, registers.pm1b_event].into_iter().filter(|gas| gas.address != 0)
}

fn read_both(registers: EventRegisters, offset: u8,
    read: &mut impl FnMut(Gas, u8) -> Option<u8>) -> Option<u8> {
    let mut value = 0;
    for gas in blocks(registers) { value |= read(gas, offset)?; }
    Some(value)
}

fn write_both(registers: EventRegisters, offset: u8, value: u8,
    write: &mut impl FnMut(Gas, u8, u8) -> Option<()>) -> Option<()> {
    for gas in blocks(registers) { write(gas, offset, value)?; }
    Some(())
}

/// Clear a stale latched status, set the enable bit, then confirm the
/// hardware kept it. # C: O(1)
pub(super) fn enable_event(
    registers: EventRegisters,
    event: u8,
    mut read: impl FnMut(Gas, u8) -> Option<u8>,
    mut write: impl FnMut(Gas, u8, u8) -> Option<()>,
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
/// sources cannot hold the shared SCI asserted. # C: O(PM1 bytes)
pub(super) fn disable_fixed_events(gas: Gas, bytes: u8) -> bool {
    if gas.address == 0 { return true; }
    let Some((enable, registers)) = fixed_enable_half(bytes) else { return false; };
    for index in 0..registers {
        if write8(gas, enable + index, 0).is_none() { return false; }
    }
    true
}

/// SCI fixed-event detect. Each event active in both status and enable has
/// its write-one-to-clear status bit cleared BEFORE its owner runs, so a
/// press during the handler latches again. An active event without an owner
/// is cleared and disabled and does not count as handled.
/// # C: O(PM1 bytes) # Ctx: hard IRQ
pub(super) fn dispatch(
    registers: EventRegisters,
    mut read: impl FnMut(Gas, u8) -> Option<u8>,
    mut write: impl FnMut(Gas, u8, u8) -> Option<()>,
    mut call: impl FnMut(u8) -> bool,
) -> bool {
    let Some((enable_base, count)) = fixed_enable_half(registers.pm1_event_len) else { return false; };
    let mut handled = false;
    for offset in 0..count {
        let Some(status) = read_both(registers, offset, &mut read) else { continue; };
        let Some(mut enable) = read_both(registers, enable_base + offset, &mut read) else { continue; };
        let active = status & enable;
        for bit_index in 0..8u8 {
            let bit = 1u8 << bit_index;
            if active & bit == 0 { continue; }
            let _ = write_both(registers, offset, bit, &mut write);
            if call(offset * 8 + bit_index) { handled = true; continue; }
            enable &= !bit;
            let _ = write_both(registers, enable_base + offset, enable, &mut write);
        }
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
