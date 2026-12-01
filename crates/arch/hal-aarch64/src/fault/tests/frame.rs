use crate::{install_fault_handler, SvcFrame};
use super::oxide_fault_print_rust;

fn registers(pc: u64, sp: u64) -> SvcFrame {
    SvcFrame {
        gp: [0; 18], x18_x29: [0; 2], x30: 0, _pad_x30: 0,
        elr_el1: pc, spsr_el1: 0, sp_el0: sp, retval: 0, x19_x28: [0; 10],
    }
}

#[test]
fn nested_faults_deliver_each_interrupted_frame_and_address() {
    const OUTER: u64 = 0x1234;
    const INNER: u64 = 0x5678;
    fn resolver(esr: u64, far: u64, regs: &SvcFrame) -> bool {
        assert_eq!(esr, (super::EC_DATA_ABORT_LOWER as u64) << 26);
        match far {
            OUTER => {
                assert_eq!((regs.elr_el1, regs.sp_el0), (10, 20));
                let mut nested = registers(30, 40);
                // SAFETY: nested is a complete saved frame exclusively owned by this exception.
                assert!(unsafe { oxide_fault_print_rust(esr, INNER, &mut nested) });
                assert_eq!((regs.elr_el1, regs.sp_el0), (10, 20));
            }
            INNER => assert_eq!((regs.elr_el1, regs.sp_el0), (30, 40)),
            _ => return false,
        }
        true
    }
    let mut outer = registers(10, 20);
    // SAFETY: this test exclusively installs the hosted ARM exception hook and
    // restores it after dispatch against locally owned complete saved frames.
    unsafe {
        let previous = install_fault_handler(resolver);
        let handled = oxide_fault_print_rust((super::EC_DATA_ABORT_LOWER as u64) << 26, OUTER, &mut outer);
        install_fault_handler(previous);
        assert!(handled);
    }
}

#[test]
fn task_registers_follow_the_owner_through_switches() {
    let mut a = registers(100, 101);
    let mut b = registers(200, 201);
    let a_frame = core::ptr::from_mut(&mut a);
    let b_frame = core::ptr::from_mut(&mut b);
    let a_top = a_frame.wrapping_add(1).cast();
    let b_top = b_frame.wrapping_add(1).cast();
    for top in [a_top, b_top, a_top] {
        let expected = if top == a_top { a_frame } else { b_frame };
        assert_eq!(SvcFrame::at_stack_top(top), Some(expected));
    }
    assert!(SvcFrame::at_stack_top(core::ptr::null_mut()).is_none());
}
