// x86 xstate component numbering (XSAVE layout, `sw_reserved.xfeatures`,
// `ARCH_*_XCOMP_*` indices). The one table every xstate user reads.

/// Component numbers.
pub const XFEATURE_FP: u64 = 0;
pub const XFEATURE_SSE: u64 = 1;
pub const XFEATURE_YMM: u64 = 2;
pub const XFEATURE_OPMASK: u64 = 5;
pub const XFEATURE_ZMM_HI256: u64 = 6;
pub const XFEATURE_HI16_ZMM: u64 = 7;
pub const XFEATURE_PKRU: u64 = 9;
pub const XFEATURE_XTILE_CFG: u64 = 17;
pub const XFEATURE_XTILE_DATA: u64 = 18;
pub const XFEATURE_APX: u64 = 19;
/// One past the highest named component; `ARCH_REQ_XCOMP_PERM` answers
/// EINVAL at or above it.
pub const XFEATURE_MAX: u64 = 20;

/// x87 | SSE: forced into every frame's XSTATE_BV and the whole user set
/// on an FXSAVE-only kernel.
pub const XFEATURE_MASK_FPSSE: u64 = (1 << XFEATURE_FP) | (1 << XFEATURE_SSE);
pub const XFEATURE_MASK_YMM: u64 = 1 << XFEATURE_YMM;
/// Opmask, ZMM_Hi256, Hi16_ZMM: XCR0 accepts all or none, only with YMM.
pub const XFEATURE_MASK_AVX512: u64 = (1 << XFEATURE_OPMASK) | (1 << XFEATURE_ZMM_HI256) | (1 << XFEATURE_HI16_ZMM);
pub const XFEATURE_MASK_PKRU: u64 = 1 << XFEATURE_PKRU;
pub const XFEATURE_MASK_XTILE_DATA: u64 = 1 << XFEATURE_XTILE_DATA;
/// TILECFG + TILEDATA: dynamic, permission-gated (`20§9.1`).
pub const XFEATURE_MASK_AMX: u64 = (1 << XFEATURE_XTILE_CFG) | XFEATURE_MASK_XTILE_DATA;
/// Every user component the kernel can save, restore and lay out in a
/// signal frame; PT, PASID, CET, LBR and reserved slots are supervisor or
/// unimplemented.
pub const XFEATURE_MASK_USER_SUPPORTED: u64 =
    XFEATURE_MASK_FPSSE | XFEATURE_MASK_YMM | (1 << 3) | (1 << 4) | XFEATURE_MASK_AVX512
    | XFEATURE_MASK_PKRU | XFEATURE_MASK_AMX | (1 << XFEATURE_APX);
/// Components a thread group must request before use (kept behind XFD).
pub const XFEATURE_MASK_USER_DYNAMIC: u64 = XFEATURE_MASK_XTILE_DATA;

/// User xstate features (`ARCH_GET_XCOMP_SUPP`, signal-frame `xfeatures`)
/// for an XCR0: the user-supported part, or x87|SSE on an FXSAVE-only
/// kernel. XCR0 holds only user components; supervisor state is `IA32_XSS`.
/// # C: O(1)
pub const fn user_xfeatures(xsave_active: bool, xcr0: u64) -> u64 {
    if !xsave_active { return XFEATURE_MASK_FPSSE; }
    (xcr0 & XFEATURE_MASK_USER_SUPPORTED) | XFEATURE_MASK_FPSSE
}
