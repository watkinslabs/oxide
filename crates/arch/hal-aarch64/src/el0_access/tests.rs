use super::*;

#[test]
fn promote_clean_on_a53_r0p0_through_r0p2_only() {
    for rev in 0..=15 {
        assert_eq!(cpu_cache(MIDR_A53_R0 | rev, CTR_RES1) & TRAP_CLEAN != 0, rev <= 2);
    }
    for midr in [0x410f_d080, 0x411f_d030, 0x420f_d030, 0x410e_d030] {
        assert_eq!(cpu_cache(midr, CTR_RES1) & TRAP_CLEAN, 0);
    }
}

#[test]
fn all_pes_share_safe_strides_and_coherency_after_migration() {
    let boot = CTR_RES1 | CTR_IDC | CTR_DIC | 0x0355_c004;
    let ap = CTR_RES1 | 0x0044_8003;
    let system = AtomicU64::new(0);
    assert!(register(&system, cpu_cache(0x410f_d080, boot)));
    assert!(register(&system, cpu_cache(MIDR_A53_R0, ap)));
    let aggregate = system.fetch_or(FINAL, Ordering::AcqRel);
    assert_eq!(aggregate, TRAP_CLEAN | CTR_RES1 | 0x0054_8003);
    let unrelated = 0x3050_1805;
    for local in [boot, ap] {
        assert_eq!(controls(unrelated | SCTLR_UCT | SCTLR_UCI, aggregate, local), unrelated);
    }
    assert!(register(&system, cpu_cache(MIDR_A53_R0, ap)));
    assert!(!register(&system, cpu_cache(MIDR_A53_R0, ap & !0xf)));
    assert_eq!(system.load(Ordering::Acquire), aggregate | FINAL);
    assert_eq!(controls(unrelated, boot, boot), unrelated | SCTLR_UCT | SCTLR_UCI);
}
