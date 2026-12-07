use super::*;
use super::super::{STATUS_ACCESS_VIOLATION, STATUS_PRIVILEGED_INSTRUCTION};

const PC: u64 = 0x0000_7fd4_13b1_002d;

fn regs(rax: u64) -> Interrupted { Interrupted { pc: PC, rax, rcx: 0x1234, cs64: true } }
/// The `#GP` error code of `int vector` through a gate user mode may not use.
fn idt(vector: u64) -> u64 { (vector << 3) | 2 }

/// `int 0x2d` with a breaking service code: a breakpoint naming the PC three
/// bytes past the opcode, one parameter (`Rax`), the live PC moved to match.
#[test]
fn debug_service_raises_a_breakpoint_past_the_interrupt() {
    for rax in [0, 2, 6, 0xb8b8_b8b8] {
        let Protection::Raise { raised, advance, first_chance } = decode(idt(VEC_DEBUG_SERVICE), regs(rax), &[0xcd, 0x2d]) else { panic!("raise") };
        assert_eq!(raised.code, STATUS_BREAKPOINT);
        assert_eq!(raised.address, PC + 3);
        assert_eq!(raised.count, 1);
        assert_eq!(raised.parameters[0], rax);
        assert_eq!(advance, 3);
        assert!(first_chance);
    }
}

/// Print, load/unload symbols and command string complete without an
/// exception in a 64-bit code segment.
#[test]
fn silent_debug_services_resume_three_bytes_on() {
    for rax in [1, 3, 4, 5] {
        assert_eq!(decode(idt(VEC_DEBUG_SERVICE), regs(rax), &[]), Protection::Resume { advance: 3 });
    }
    let compat = Interrupted { cs64: false, ..regs(1) };
    assert!(matches!(decode(idt(VEC_DEBUG_SERVICE), compat, &[]), Protection::Raise { .. }));
}

#[test]
fn assertion_and_fast_fail_interrupts() {
    let Protection::Raise { raised, advance, first_chance } = decode(idt(VEC_ASSERTION), regs(0), &[]) else { panic!() };
    assert_eq!((raised.code, raised.address, raised.count, advance, first_chance), (STATUS_ASSERTION_FAILURE, PC, 0, 0, true));
    let Protection::Raise { raised, first_chance, .. } = decode(idt(VEC_FAST_FAIL), regs(0), &[]) else { panic!() };
    assert_eq!((raised.code, raised.flags, raised.count, raised.parameters[0]), (STATUS_STACK_BUFFER_OVERRUN, EXCEPTION_NONCONTINUABLE, 1, 0x1234));
    assert!(!first_chance, "a fast-fail is never offered to the thread's handlers");
}

#[test]
fn other_interrupts_and_selectors_are_access_violations() {
    let av = |err| match decode(err, regs(0), &[0xcd, 0x80]) { Protection::Raise { raised, .. } => raised, other => panic!("{other:?}") };
    let other = av(idt(0x80));
    assert_eq!((other.code, other.count, other.parameters[0], other.parameters[1]), (STATUS_ACCESS_VIOLATION, 2, READ_FAULT, NO_FAULT_ADDRESS));
    assert_eq!(av(0x0b0 | ERR_LDT).parameters[1], 0x0b0, "an LDT selector, table bits cleared, is the fault address");
    assert_eq!(av(0x0b0).parameters[1], NO_FAULT_ADDRESS, "a GDT selector names no address");
}

/// A zero error code reports a privileged instruction at the PC.
#[test]
fn privileged_instructions_are_named() {
    for insn in [&[0xfa][..], &[0xfb], &[0xf4], &[0xe4, 0x10], &[0xee], &[0x66, 0xef], &[0x0f, 0x20, 0xc0],
                 &[0x0f, 0x09], &[0x48, 0x0f, 0x22, 0xd8], &[0xcd, 0x80], &[0x6c]] {
        let Protection::Raise { raised, .. } = decode(0, regs(0), insn) else { panic!() };
        assert_eq!((raised.code, raised.address, raised.count), (STATUS_PRIVILEGED_INSTRUCTION, PC, 0), "{insn:02x?}");
    }
}

#[test]
fn unprivileged_or_unreadable_bytes_fall_back_to_an_access_violation() {
    for insn in [&[][..], &[0x0f], &[0x0f, 0x05], &[0x8e, 0xd8], &[0x48, 0x8b, 0x00]] {
        assert_eq!(privileged(insn), None, "{insn:02x?}");
        let Protection::Raise { raised, .. } = decode(0, regs(0), insn) else { panic!() };
        assert_eq!(raised.code, STATUS_ACCESS_VIOLATION);
    }
}

#[test]
fn fifteen_prefixes_are_an_illegal_instruction() {
    assert_eq!(privileged(&[0x66; 15]), Some(STATUS_ILLEGAL_INSTRUCTION));
    let mut fourteen = [0x66u8; 15];
    fourteen[14] = 0xfa;
    assert_eq!(privileged(&fourteen), Some(STATUS_PRIVILEGED_INSTRUCTION));
}
