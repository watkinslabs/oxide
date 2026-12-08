use super::*;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;
use crate::acpi::fadt::SPACE_SYSTEM_IO;

const PM1A: u64 = 0x600;
const PM1B: u64 = 0x640;
const PM1_LEN: u8 = 4;

fn port(address: u64) -> Gas {
    Gas { space_id: SPACE_SYSTEM_IO, bit_width: 32, bit_offset: 0, access_width: 1, address }
}

fn registers(pm1b: bool) -> EventRegisters {
    EventRegisters { pm1a_event: port(PM1A), pm1b_event: if pm1b { port(PM1B) } else { port(0) },
        pm1_event_len: PM1_LEN, ..EventRegisters::default() }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Op { Write(u64, u8, u8), Call(u8) }

/// PM1 event block model: status bytes are write-one-to-clear, enable bytes
/// hold what is written.
#[derive(Default)]
struct Pm1 { bytes: RefCell<BTreeMap<(u64, u8), u8>>, ops: RefCell<Vec<Op>> }

impl Pm1 {
    fn set(&self, base: u64, offset: u8, value: u8) { self.bytes.borrow_mut().insert((base, offset), value); }
    fn get(&self, base: u64, offset: u8) -> u8 { *self.bytes.borrow().get(&(base, offset)).unwrap_or(&0) }
    fn read(&self) -> impl FnMut(Gas, u8) -> Option<u8> + '_ { |gas, offset| Some(self.get(gas.address, offset)) }
    fn write(&self) -> impl FnMut(Gas, u8, u8) -> Option<()> + '_ {
        |gas, offset, value| {
            self.ops.borrow_mut().push(Op::Write(gas.address, offset, value));
            let status_half = offset < PM1_LEN / 2;
            let next = if status_half { self.get(gas.address, offset) & !value } else { value };
            self.set(gas.address, offset, next);
            Some(())
        }
    }
    fn ops(&self) -> Vec<Op> { self.ops.borrow().clone() }
}

#[test]
fn power_and_sleep_buttons_occupy_bits_8_and_9_of_the_second_pm1_byte() {
    assert_eq!(fixed_slot(PM1_POWER_BUTTON, PM1_LEN), Some(FixedSlot { status: 1, enable: 3, bit: 0x01 }));
    assert_eq!(fixed_slot(PM1_SLEEP_BUTTON, PM1_LEN), Some(FixedSlot { status: 1, enable: 3, bit: 0x02 }));
    assert_eq!(fixed_slot(0, PM1_LEN), Some(FixedSlot { status: 0, enable: 2, bit: 0x01 }));
    assert_eq!(fixed_slot(PM1_POWER_BUTTON, 2), None, "a one-byte status half has no bit 8");
}

#[test]
fn fadt_control_method_flags_remove_the_fixed_buttons() {
    assert!(fixed_event_present(0, PM1_POWER_BUTTON));
    assert!(fixed_event_present(0, PM1_SLEEP_BUTTON));
    assert!(!fixed_event_present(FADT_POWER_BUTTON, PM1_POWER_BUTTON));
    assert!(fixed_event_present(FADT_POWER_BUTTON, PM1_SLEEP_BUTTON));
    assert!(!fixed_event_present(FADT_SLEEP_BUTTON, PM1_SLEEP_BUTTON));
    assert!(!fixed_event_present(FADT_HW_REDUCED, PM1_POWER_BUTTON), "reduced hardware has no PM1");
}

#[test]
fn enable_clears_a_stale_status_then_sets_the_enable_bit_on_both_blocks() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, 1, 0x01);
    pm1.set(PM1A, 3, 0x04);
    assert!(enable_event(registers(true), PM1_POWER_BUTTON, pm1.read(), pm1.write()));
    assert_eq!(pm1.ops(), [
        Op::Write(PM1A, 1, 0x01), Op::Write(PM1B, 1, 0x01),
        Op::Write(PM1A, 3, 0x05), Op::Write(PM1B, 3, 0x05),
    ], "status clear precedes enable; the enable write keeps the other owned bits");
    assert_eq!(pm1.get(PM1A, 1), 0, "a press latched before the owner existed is discarded");
    assert_eq!(pm1.get(PM1A, 3) & 0x01, 0x01);
}

#[test]
fn enable_fails_when_hardware_drops_the_bit_or_the_fadt_says_control_method() {
    let pm1 = Pm1::default();
    let sticky_zero = |gas: Gas, offset: u8, value: u8| {
        if offset < PM1_LEN / 2 { pm1.set(gas.address, offset, 0); } else { let _ = value; }
        Some(())
    };
    assert!(!enable_event(registers(false), PM1_POWER_BUTTON, pm1.read(), sticky_zero),
        "the enable read-back must confirm the bit");
    let mut regs = registers(false);
    regs.flags = FADT_POWER_BUTTON;
    let pm1 = Pm1::default();
    assert!(!enable_event(regs, PM1_POWER_BUTTON, pm1.read(), pm1.write()));
    assert!(pm1.ops().is_empty());
}

#[test]
fn dispatch_clears_status_before_the_owner_runs() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, 1, 0x01);
    pm1.set(PM1A, 3, 0x01);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |event| {
        assert_eq!(pm1.get(PM1A, 1) & 0x01, 0, "owner must run with its status already clear");
        pm1.ops.borrow_mut().push(Op::Call(event));
        true
    });
    assert!(handled);
    assert_eq!(pm1.ops(), [Op::Write(PM1A, 1, 0x01), Op::Call(PM1_POWER_BUTTON)]);
    assert_eq!(pm1.get(PM1A, 3), 0x01, "an owned event stays enabled");
}

#[test]
fn dispatch_ignores_a_status_whose_enable_bit_is_clear() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, 1, 0x01);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |_| true);
    assert!(!handled);
    assert!(pm1.ops().is_empty());
}

#[test]
fn dispatch_disables_an_unowned_active_event_and_reports_it_unhandled() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, 1, 0x03);
    pm1.set(PM1A, 3, 0x03);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |event| event == PM1_POWER_BUTTON);
    assert!(handled, "the owned power button was handled");
    assert_eq!(pm1.get(PM1A, 1), 0);
    assert_eq!(pm1.get(PM1A, 3), 0x01, "only the unowned sleep button is disabled");
    let pm1 = Pm1::default();
    pm1.set(PM1A, 1, 0x02);
    pm1.set(PM1A, 3, 0x02);
    assert!(!dispatch(registers(false), pm1.read(), pm1.write(), |_| false));
    assert_eq!((pm1.get(PM1A, 1), pm1.get(PM1A, 3)), (0, 0));
}
