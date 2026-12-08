use super::*;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;
use crate::acpi::fadt::SPACE_SYSTEM_IO;

const PM1A: u64 = 0x600;
const PM1B: u64 = 0x640;
const PM1_LEN: u8 = 4;
const STATUS: u8 = 0;
const ENABLE: u8 = 2;
const POWER: u16 = 1 << PM1_POWER_BUTTON;
const SLEEP: u16 = 1 << PM1_SLEEP_BUTTON;

fn port(address: u64) -> Gas {
    Gas { space_id: SPACE_SYSTEM_IO, bit_width: 32, bit_offset: 0, access_width: 1, address }
}

fn registers(pm1b: bool) -> EventRegisters {
    EventRegisters { pm1a_event: port(PM1A), pm1b_event: if pm1b { port(PM1B) } else { port(0) },
        pm1_event_len: PM1_LEN, ..EventRegisters::default() }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Op { Write(u64, u8, u16), Call(u8) }

/// PM1 event block model with the chipset access rule measured on the q35
/// ICH9 PM block: only full-width 16-bit accesses at a register offset reach
/// the status/enable registers; any other access writes nothing and reads 0.
/// Status is write-one-to-clear; enable holds what is written.
#[derive(Default)]
struct Pm1 { regs: RefCell<BTreeMap<(u64, u8), u16>>, ops: RefCell<Vec<Op>> }

impl Pm1 {
    fn set(&self, base: u64, offset: u8, value: u16) { self.regs.borrow_mut().insert((base, offset), value); }
    fn get(&self, base: u64, offset: u8) -> u16 { *self.regs.borrow().get(&(base, offset)).unwrap_or(&0) }
    fn decoded(offset: u8, bits: u8) -> bool { bits == 16 && (offset == STATUS || offset == ENABLE) }
    fn read(&self) -> impl FnMut(Gas, u8, u8) -> Option<u16> + '_ {
        |gas, offset, bits| Some(if Self::decoded(offset, bits) { self.get(gas.address, offset) } else { 0 })
    }
    fn write(&self) -> impl FnMut(Gas, u8, u8, u16) -> Option<()> + '_ {
        |gas, offset, bits, value| {
            if !Self::decoded(offset, bits) { return Some(()); }
            self.ops.borrow_mut().push(Op::Write(gas.address, offset, value));
            let next = if offset == STATUS { self.get(gas.address, offset) & !value } else { value };
            self.set(gas.address, offset, next);
            Some(())
        }
    }
    fn ops(&self) -> Vec<Op> { self.ops.borrow().clone() }
}

#[test]
fn power_and_sleep_buttons_are_bits_8_and_9_of_the_16_bit_registers() {
    assert_eq!(fixed_slot(PM1_POWER_BUTTON, PM1_LEN), Some(FixedSlot { status: STATUS, enable: ENABLE, bit: POWER }));
    assert_eq!(fixed_slot(PM1_SLEEP_BUTTON, PM1_LEN), Some(FixedSlot { status: STATUS, enable: ENABLE, bit: SLEEP }));
    assert_eq!(fixed_slot(0, PM1_LEN), Some(FixedSlot { status: STATUS, enable: ENABLE, bit: 1 }));
    assert_eq!(fixed_slot(16, PM1_LEN), None);
    assert_eq!(fixed_slot(PM1_POWER_BUTTON, 2), None, "a one-byte half is no PM1 register");
}

#[test]
fn enable_register_is_the_second_half_of_the_event_block() {
    assert_eq!(pm1_enable_offset(4), Some(2));
    assert_eq!(pm1_enable_offset(8), Some(4));
    assert_eq!(pm1_enable_offset(5), Some(2), "an unmatched trailing byte is ignored");
    assert_eq!(pm1_enable_offset(3), None);
    assert_eq!(pm1_enable_offset(0), None);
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
fn enable_reaches_a_word_only_pm1_block() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, POWER);
    pm1.set(PM1A, ENABLE, 0x0020);
    assert!(enable_event(registers(false), PM1_POWER_BUTTON, pm1.read(), pm1.write()),
        "PWRBTN_EN must be set by a 16-bit write and confirmed by a 16-bit read");
    assert_eq!(pm1.get(PM1A, STATUS), 0, "a press latched before the owner existed is discarded");
    assert_eq!(pm1.get(PM1A, ENABLE), 0x0020 | POWER, "the enable write keeps the other owned bits");
}

#[test]
fn enable_clears_a_stale_status_then_sets_the_enable_bit_on_both_blocks() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, POWER);
    pm1.set(PM1A, ENABLE, 0x0400);
    assert!(enable_event(registers(true), PM1_POWER_BUTTON, pm1.read(), pm1.write()));
    assert_eq!(pm1.ops(), [
        Op::Write(PM1A, STATUS, POWER), Op::Write(PM1B, STATUS, POWER),
        Op::Write(PM1A, ENABLE, 0x0400 | POWER), Op::Write(PM1B, ENABLE, 0x0400 | POWER),
    ], "status clear precedes enable; A and B act as one register");
}

#[test]
fn enable_fails_when_hardware_drops_the_bit_or_the_fadt_says_control_method() {
    let pm1 = Pm1::default();
    let dropped = |_: Gas, _: u8, _: u8, _: u16| Some(());
    assert!(!enable_event(registers(false), PM1_POWER_BUTTON, pm1.read(), dropped),
        "the enable read-back must confirm the bit");
    let mut regs = registers(false);
    regs.flags = FADT_POWER_BUTTON;
    let pm1 = Pm1::default();
    assert!(!enable_event(regs, PM1_POWER_BUTTON, pm1.read(), pm1.write()));
    assert!(pm1.ops().is_empty());
}

#[test]
fn disable_writes_the_whole_enable_register() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, ENABLE, POWER | 0x0021);
    assert!(disable_fixed_events(port(PM1A), PM1_LEN, pm1.write()));
    assert_eq!(pm1.get(PM1A, ENABLE), 0, "every fixed source, including bits 8-15, is disabled");
    assert!(disable_fixed_events(port(0), PM1_LEN, pm1.write()), "an absent B block is not a failure");
    assert!(!disable_fixed_events(port(PM1A), 2, pm1.write()));
}

#[test]
fn dispatch_sees_a_power_button_press_on_a_word_only_block() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, POWER);
    pm1.set(PM1A, ENABLE, POWER);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |event| {
        assert_eq!(pm1.get(PM1A, STATUS) & POWER, 0, "owner must run with its status already clear");
        pm1.ops.borrow_mut().push(Op::Call(event));
        true
    });
    assert!(handled, "PWRBTN_STS read at 16 bits reaches its owner");
    assert_eq!(pm1.ops(), [Op::Write(PM1A, STATUS, POWER), Op::Call(PM1_POWER_BUTTON)]);
    assert_eq!(pm1.get(PM1A, ENABLE), POWER, "an owned event stays enabled");
}

#[test]
fn dispatch_ignores_a_status_whose_enable_bit_is_clear() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, POWER);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |_| true);
    assert!(!handled);
    assert!(pm1.ops().is_empty());
}

#[test]
fn dispatch_disables_an_unowned_active_event_and_reports_it_unhandled() {
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, POWER | SLEEP);
    pm1.set(PM1A, ENABLE, POWER | SLEEP);
    let handled = dispatch(registers(false), pm1.read(), pm1.write(), |event| event == PM1_POWER_BUTTON);
    assert!(handled, "the owned power button was handled");
    assert_eq!(pm1.get(PM1A, STATUS), 0);
    assert_eq!(pm1.get(PM1A, ENABLE), POWER, "only the unowned sleep button is disabled");
    let pm1 = Pm1::default();
    pm1.set(PM1A, STATUS, SLEEP);
    pm1.set(PM1A, ENABLE, SLEEP);
    assert!(!dispatch(registers(false), pm1.read(), pm1.write(), |_| false));
    assert_eq!((pm1.get(PM1A, STATUS), pm1.get(PM1A, ENABLE)), (0, 0));
}
