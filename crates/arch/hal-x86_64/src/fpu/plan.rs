#![cfg_attr(not(all(target_arch = "x86_64", target_os = "oxide-kernel")), allow(dead_code))]
// XCR0 + standard-format XSAVE area selection, per `20§9.1`. Pure: the
// CPUID.0Dh enumeration is a parameter, so hosted tests drive real layouts.

use crate::signal::xstate::{MIN_XSTATE_SIZE, XFEATURE_MASK_FPSSE, XFEATURE_MASK_YMM, XFEATURE_PKRU};

/// AVX-512 state: opmask, ZMM_Hi256, Hi16_ZMM. XCR0 accepts all or none,
/// and only alongside YMM.
pub const XFEATURE_MASK_AVX512: u64 = 0b1110_0000;
/// AMX: TILECFG + TILEDATA. Dynamic, permission-gated (`20§9.1`).
pub const XFEATURE_MASK_AMX: u64 = 0b11 << 17;

/// Chosen XSAVE configuration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XstatePlan {
    /// XCR0 to program on every CPU.
    pub xcr0: u64,
    /// Standard-format area bytes for `xcr0`.
    pub area: usize,
    /// PKRU component offset, or 0 when PKRU is not enabled.
    pub pkru_off: usize,
}

/// Components that must be enabled or dropped together with component `i`.
const fn group(i: u32) -> u64 {
    let b = 1u64 << i;
    if b & XFEATURE_MASK_AVX512 != 0 { XFEATURE_MASK_AVX512 }
    else if b & XFEATURE_MASK_AMX != 0 { XFEATURE_MASK_AMX }
    else if b == XFEATURE_MASK_YMM { XFEATURE_MASK_YMM | XFEATURE_MASK_AVX512 }
    else { b }
}

/// End of component `i`, or `None` when its enumeration is unusable.
fn end(xcomp: &[(u32, u32)], i: usize) -> Option<usize> {
    let (size, off) = *xcomp.get(i)?;
    if size == 0 || (off as usize) < MIN_XSTATE_SIZE { return None; }
    (off as usize).checked_add(size as usize)
}

/// Pick XCR0 = supported ∩ `want`, drop components with an unusable
/// enumeration, then drop the component group reaching furthest until the
/// area fits `cap`. # C: O(n²) over components
pub fn plan(xfeatures: u64, xcomp: &[(u32, u32)], want: u64, cap: usize) -> XstatePlan {
    let mut xcr0 = (xfeatures & want) | XFEATURE_MASK_FPSSE;
    for i in 2..64u32 {
        if xcr0 & (1 << i) != 0 && end(xcomp, i as usize).is_none() { xcr0 &= !group(i); }
    }
    // A partial AVX-512 set, or AVX-512 without YMM, is rejected by XSETBV.
    if xcr0 & XFEATURE_MASK_AVX512 != XFEATURE_MASK_AVX512 || xcr0 & XFEATURE_MASK_YMM == 0 {
        xcr0 &= !XFEATURE_MASK_AVX512;
    }
    if xcr0 & XFEATURE_MASK_AMX != XFEATURE_MASK_AMX { xcr0 &= !XFEATURE_MASK_AMX; }
    loop {
        let far = (2..64u32).filter(|i| xcr0 & (1 << i) != 0)
            .filter_map(|i| end(xcomp, i as usize).map(|e| (e, i))).max();
        match far {
            Some((e, i)) if e > cap => xcr0 &= !group(i),
            Some((e, _)) => {
                let pkru_off = if xcr0 & XFEATURE_PKRU != 0 { xcomp[XFEATURE_PKRU.trailing_zeros() as usize].1 as usize } else { 0 };
                return XstatePlan { xcr0, area: e.max(MIN_XSTATE_SIZE), pkru_off };
            }
            None => return XstatePlan { xcr0, area: MIN_XSTATE_SIZE, pkru_off: 0 },
        }
    }
}
