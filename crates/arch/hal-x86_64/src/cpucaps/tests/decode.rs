use super::models::*;
use crate::cpucaps::feature::*;
use crate::cpucaps::sanitize::{self, FLOOR};

fn sanitized(m: &Model) -> crate::cpucaps::CpuCaps { let mut c = m.decode(); sanitize::sanitize(&mut c); c }

/// Decode, sanitize and run the vendor pipeline with no MSRs.
fn identified(m: &Model) -> crate::cpucaps::CpuCaps {
    let mut c = sanitized(m);
    crate::cpucaps::identify::identify(&mut c, &mut super::NoMsr, true, false);
    c
}

#[test]
fn feature_numbers_follow_the_capability_word_abi() {
    assert_eq!(GBPAGES.0, 32 + 26);
    assert_eq!(CONSTANT_TSC.0, 3 * 32 + 8);
    assert_eq!(XMM3.0, 4 * 32);
    assert_eq!(X2APIC.0, 4 * 32 + 21);
    assert_eq!(INVPCID.0, 9 * 32 + 10);
    assert_eq!(ARAT.0, 14 * 32 + 2);
    assert_eq!(AMX_TILE.0, 18 * 32 + 24);
}

#[test]
fn flag_names_are_unique() {
    for (i, (fa, na)) in FLAGS.iter().enumerate() {
        for (fb, nb) in &FLAGS[i + 1..] { assert!(fa != fb && (na.is_empty() || na != nb), "duplicate flag {na}"); }
    }
    // `/proc/cpuinfo` prints in feature-number order.
    for w in FLAGS.windows(2) { assert!(w[0].0 .0 < w[1].0 .0, "FLAGS out of feature order at {}", w[1].0 .0); }
}

#[test]
fn qemu64_meets_the_floor_with_no_optional_layers() {
    let c = sanitized(&QEMU64);
    assert_eq!(c.id.vendor, Vendor::Amd);
    assert_eq!((c.id.family, c.id.model, c.id.stepping), (0xf, 0x6b, 1));
    assert_eq!(sanitize::missing_floor(&c), 0);
    for f in [XSAVE, AVX, AVX2, GBPAGES, TSC_DEADLINE_TIMER, PCID, RDRAND, SMEP, SMAP] {
        assert!(!c.has(f), "qemu64 must not report {:?}", f);
    }
    assert!(!identified(&QEMU64).has(CONSTANT_TSC));
    assert!(c.has(X2APIC) && c.has(CX16) && c.has(HYPERVISOR));
    assert_eq!(c.id.xfeatures, 0);
}

#[test]
fn intel_and_amd_models_decode_their_optional_layers() {
    let h = identified(&HASWELL);
    assert_eq!(h.id.vendor, Vendor::Intel);
    assert_eq!((h.id.family, h.id.model), (6, 0x3c));
    for f in [XSAVE, AVX, AVX2, TSC_DEADLINE_TIMER, PCID, INVPCID, SMEP, GBPAGES, CONSTANT_TSC, NONSTOP_TSC] {
        assert!(h.has(f), "Haswell lacks {:?}", f);
    }
    assert!(!h.has(AVX512F));
    let g = identified(&GENOA);
    assert_eq!(g.id.vendor, Vendor::Amd);
    assert_eq!((g.id.family, g.id.model), (0x19, 0x11));
    for f in [AVX512F, AVX512VL, AVX512_BF16, PKU, SMAP, UMIP, CONSTANT_TSC] { assert!(g.has(f), "Genoa lacks {:?}", f); }
    assert!(!g.has(TSC_DEADLINE_TIMER));
    assert_eq!(g.id.xcomp[9], (8, 2432));
}

#[test]
fn floor_reports_exactly_the_missing_feature() {
    let mut c = QEMU64.decode();
    c.words[NX.word()] &= !NX.mask();
    let m = sanitize::missing_floor(&c);
    let nx = FLOOR.iter().position(|f| *f == NX).unwrap();
    assert_eq!(m, 1 << nx);
}

#[test]
fn clearing_xsave_withdraws_every_dependent() {
    let mut c = sanitized(&ICELAKE);
    sanitize::clear(&mut c, XSAVE);
    for f in [XSAVE, XSAVEOPT, XSAVEC, AVX, AVX2, FMA, AVX512F, AVX512VL, AVX512_VBMI2, PKU, VAES] {
        assert!(!c.has(f), "{:?} survived without XSAVE", f);
    }
    assert!(c.has(XMM2) && c.has(AES));
}

#[test]
fn xsave_without_x87_sse_state_is_cleared() {
    let mut c = HASWELL.decode();
    c.id.xfeatures = 0x4;
    sanitize::sanitize(&mut c);
    assert!(!c.has(XSAVE) && !c.has(AVX2));
}

#[test]
fn ospke_is_os_state_and_passes_through_secondary_intersection() {
    let mut c = GENOA.decode();
    c.set(OSPKE);
    sanitize::sanitize(&mut c);
    assert!(!c.has(OSPKE));
    assert_ne!(sanitize::secondary_words(&c)[OSPKE.word()] & OSPKE.mask(), 0);
}

#[test]
fn invariant_tsc_is_derived_only_for_known_vendors() {
    assert!(identified(&GENOA).has(NONSTOP_TSC));
    assert!(!sanitized(&GENOA).has(NONSTOP_TSC), "decode alone derives no vendor property");
    let mut unknown = crate::cpucaps::decode::decode(|l, s| if l == 0 { (0xd, 0, 0, 0) } else { HASWELL.leaf(l, s) });
    assert_eq!(unknown.id.vendor, Vendor::Unknown);
    crate::cpucaps::identify::identify(&mut unknown, &mut super::NoMsr, true, false);
    assert!(!unknown.has(CONSTANT_TSC) && unknown.has(AVX2));
}

#[test]
fn rdrand_self_test_requires_changing_successful_samples() {
    let good: [Option<u64>; 8] = core::array::from_fn(|i| Some(i as u64 * 7919));
    assert!(sanitize::rdrand_samples_sane(&good));
    assert!(!sanitize::rdrand_samples_sane(&[Some(u64::MAX); 8]));
    let mut failed = good; failed[3] = None;
    assert!(!sanitize::rdrand_samples_sane(&failed));
    let few = [Some(1), Some(1), Some(2), Some(2), Some(3), Some(3), Some(4), Some(5)];
    assert!(!sanitize::rdrand_samples_sane(&few));
}

#[test]
fn secondary_cpu_intersection_narrows_the_record() {
    let bsp = sanitized(&ICELAKE);
    crate::cpucaps::live::install_for_test(&bsp);
    assert!(crate::cpucaps::has(AVX512F));
    crate::cpucaps::live::intersect_for_test(&sanitize::secondary_words(&sanitized(&HASWELL)));
    assert!(!crate::cpucaps::has(AVX512F) && crate::cpucaps::has(AVX2));
    crate::cpucaps::clear(AVX);
    assert!(!crate::cpucaps::has(AVX2) && crate::cpucaps::has(XSAVE));
    assert_eq!(crate::cpucaps::ident().vendor, Vendor::Intel);
}
