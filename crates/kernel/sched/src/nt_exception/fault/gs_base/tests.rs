use super::*;

const TEB: u64 = 0x0000_7ff0_0000_0000;
/// `movq %gs:0x30,%rax`.
const TEB_LOAD: [u8; 9] = [0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00];

#[test]
fn a_gs_relative_read_with_a_lost_base_is_retried() {
    assert!(repairs(0x4, true, 0, TEB, &TEB_LOAD));
    assert!(repairs(0x6, true, 0x1234, TEB, &[0x66, 0x65, 0x89, 0x00]), "a write after another prefix");
}

#[test]
fn every_other_fault_is_raised() {
    assert!(!repairs(0x4, true, TEB, TEB, &TEB_LOAD), "the base is intact: a real fault");
    assert!(!repairs(0x14, true, 0, TEB, &TEB_LOAD), "an instruction fetch");
    assert!(!repairs(0x4, false, 0, TEB, &TEB_LOAD), "not a 64-bit code segment");
    assert!(!repairs(0x4, true, 0, 0, &TEB_LOAD), "no TEB");
    assert!(!repairs(0x4, true, 0, TEB, &[0x48, 0x8b, 0x04, 0x25]), "no GS override");
    assert!(!repairs(0x4, true, 0, TEB, &[]), "unreadable bytes");
    assert!(!gs_prefixed(&[0x66; 16]), "fifteen prefixes end the scan");
}
