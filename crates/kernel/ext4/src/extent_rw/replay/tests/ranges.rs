use super::*;

#[test]
fn repeated_range_records_retain_holes_and_extent_state_across_overlaps() {
    let mut tree = BTreeMap::new();
    let mut expected = [None; 64];
    let mut obsolete = Vec::new();
    for step in 0..400u32 {
        let first = step.wrapping_mul(31) % 61;
        let count = (1 + step.wrapping_mul(3) % 23).min(64 - first);
        let mapping = (step % 5 != 0).then_some((u64::from(step) * 103 + 300, step & 1 != 0));
        let rec = LoggedExtent { logical: first, count, mapping };
        rec.replace(&mut tree, &mut obsolete).unwrap();
        assert!(!rec.replace(&mut tree, &mut obsolete).unwrap());
        for delta in 0..count {
            expected[(first + delta) as usize] = mapping.map(|(p,u)| (p + u64::from(delta),u));
        }
        let mut observed = [None; 64];
        for extent in tree.values() {
            for delta in 0..extent.real_len() {
                let slot = &mut observed[(extent.block + delta) as usize];
                assert!(slot.is_none());
                *slot = Some((extent.start_lba() + u64::from(delta), extent.is_unwritten()));
            }
        }
        assert_eq!(observed,expected);
    }
    let edge = LoggedExtent { logical: u32::MAX, count: 1, mapping: Some((1u64 << 36, false)) };
    assert!(edge.replace(&mut tree,&mut obsolete).unwrap());
    assert!(!edge.replace(&mut tree,&mut obsolete).unwrap());
    let invalid = LoggedExtent { logical: u32::MAX, count: 2, mapping: None };
    assert!(matches!(invalid.replace(&mut tree,&mut obsolete), Err(MountError::BadBlock)));
}
