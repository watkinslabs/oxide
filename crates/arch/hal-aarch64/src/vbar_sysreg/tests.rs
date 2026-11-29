use super::*;


#[test]
fn sysreg_iss_decodes_cntvct_el0() {
    let esr = (ESR_EC_SYSREG_TRAP << ESR_EC_SHIFT) | 0x34f841;
    assert_eq!(sysreg_ec(esr), ESR_EC_SYSREG_TRAP);
    assert!(sysreg_iss_is_read(esr));
    assert_eq!(sysreg_iss_rt(esr), 2);
    assert!(sysreg_iss_reg(esr) == SYSREG_CNTVCT_EL0);
}

#[test]
fn trapped_write_decodes_cache_operations_only() {
    use crate::user_cache::UserCacheOp::*;
    let cvau_x2 = 0x6212_dc56; // DC CVAU, X2
    assert_eq!(cache_op(cvau_x2), Some(CleanInvalidate));
    assert_eq!(sysreg_iss_rt(cvau_x2), 2);
    let base = cvau_x2 & !(SYSREG_CR_MASK << SYSREG_ISS_CRM_SHIFT);
    for (crm, op) in [(5, InvalidateInstruction), (10, CleanInvalidate), (11, CleanInvalidate),
                      (12, CleanPersist), (13, CleanDeepPersist), (14, CleanInvalidate)] {
        assert_eq!(cache_op(base | crm << SYSREG_ISS_CRM_SHIFT), Some(op));
    }
    for invalid in [base, cvau_x2 | 1, cvau_x2 ^ (1 << SYSREG_ISS_OP1_SHIFT),
                    cvau_x2 ^ (1 << ESR_EC_SHIFT)] { assert_eq!(cache_op(invalid), None); }
}

#[test]
fn sysreg_operands_use_saved_gp_regs_and_xzr() {
    let mut frame = crate::SvcFrame { gp: core::array::from_fn(|i| i as u64), x18_x29: [18, 29],
        x19_x28: core::array::from_fn(|i| 19 + i as u64), x30: 30, _pad_x30: 0, retval: 0,
        elr_el1: 0x1000, spsr_el1: 0, sp_el0: 0x4000 };
    for reg in 0..31 { assert_eq!(saved_rt(&mut frame, reg).copied(), Some(reg)); }
    assert_eq!(saved_rt(&mut frame, 31), None);
}

#[test]
fn successful_emulation_advances_pc_and_finishes_the_step() {
    use hal::uregs::aarch64::{PSR_BTYPE_MASK, PSR_SS_BIT};
    let mut frame = crate::SvcFrame { gp: [5; 18], x18_x29: [0; 2], x19_x28: [0; 10], x30: 0,
        _pad_x30: 0, retval: 0, elr_el1: 0x1000, spsr_el1: PSR_BTYPE_MASK | PSR_SS_BIT | 0xf000_0000,
        sp_el0: 0x4000 };
    advance(&mut frame);
    assert_eq!((frame.elr_el1, frame.spsr_el1, frame.gp[0]), (0x1004, 0xf000_0000, 5));
}
