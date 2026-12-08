use super::models::*;
use crate::fpu::plan::plan;
use syscall::xfeature::{XFEATURE_MASK_AMX, XFEATURE_MASK_AVX512};
use crate::fpu::XSAVE_MAX_BYTES;

/// x87|SSE|YMM|opmask|ZMM_Hi256|Hi16_ZMM|PKRU — the kernel's XCR0 request.
const WANT: u64 = 0b10_1110_0111;

fn plan_for(m: &Model, cap: usize) -> crate::fpu::plan::XstatePlan {
    let c = m.decode();
    plan(c.id.xfeatures, &c.id.xcomp, WANT, cap)
}

#[test]
fn want_matches_the_fpu_owner_request() { assert_eq!(WANT, crate::fpu::xcr0_want_for_test()); }

#[test]
fn haswell_enables_ymm_and_sizes_to_its_end() {
    let p = plan_for(&HASWELL, XSAVE_MAX_BYTES);
    assert_eq!((p.xcr0, p.area, p.pkru_off), (0x7, 832, 0));
}

#[test]
fn intel_avx512_layout_fits_with_pkru() {
    let p = plan_for(&ICELAKE, XSAVE_MAX_BYTES);
    assert_eq!((p.xcr0, p.area, p.pkru_off), (0x2e7, 2696, 2688));
}

#[test]
fn amd_avx512_layout_uses_its_own_offsets() {
    let p = plan_for(&GENOA, XSAVE_MAX_BYTES);
    assert_eq!((p.xcr0, p.area, p.pkru_off), (0x2e7, 2440, 2432));
}

#[test]
fn amx_is_never_in_the_default_xcr0() {
    let p = plan_for(&SPR_AMX, XSAVE_MAX_BYTES);
    assert_eq!(p.xcr0 & XFEATURE_MASK_AMX, 0);
    assert_eq!(p.area, 2696);
}

#[test]
fn qemu64_has_no_xsave_components() {
    let p = plan_for(&QEMU64, XSAVE_MAX_BYTES);
    assert_eq!((p.xcr0, p.area), (0x3, 576));
}

#[test]
fn an_area_beyond_the_buffer_drops_the_furthest_group_whole() {
    let p = plan_for(&ICELAKE, 2048);
    assert_eq!(p.xcr0, 0x7, "AVX-512 and PKRU end past 2048; YMM stays");
    assert_eq!((p.area, p.pkru_off), (832, 0));
}

#[test]
fn a_partial_avx512_enumeration_drops_all_three_components() {
    let mut c = ICELAKE.decode();
    c.id.xfeatures &= !(1 << 7);
    let p = plan(c.id.xfeatures, &c.id.xcomp, WANT, XSAVE_MAX_BYTES);
    assert_eq!(p.xcr0 & XFEATURE_MASK_AVX512, 0);
    assert_eq!(p.xcr0, 0x207);
}

#[test]
fn a_component_with_an_empty_enumeration_is_dropped() {
    let mut c = HASWELL.decode();
    c.id.xcomp[2] = (0, 0);
    let p = plan(c.id.xfeatures, &c.id.xcomp, WANT, XSAVE_MAX_BYTES);
    assert_eq!((p.xcr0, p.area), (0x3, 576));
}
