use super::*;

    use boot_info::BootMemKind;

    #[test]
    fn stub_boot_info_is_empty() {
        // SAFETY: stub_boot_info returns a value owned by the caller;
        // pointed-to slice is &'static empty.
        let info = unsafe { stub_boot_info() };
        assert_eq!(info.memmap_count, 0);
        let _ = BootMemKind::Usable;
    }

#[test]
fn usable_ram_is_clipped_to_the_direct_map_window() {
    use crate::hhdm_window::usable_len;
    const GIB: u64 = 1 << 30;
    assert_eq!(usable_len(GIB, GIB, 64 * GIB), GIB);
    assert_eq!(usable_len(63 * GIB, 4 * GIB, 64 * GIB), GIB);
    assert_eq!(usable_len(64 * GIB, GIB, 64 * GIB), 0);
    assert_eq!(usable_len(100 * GIB, GIB, 512 * GIB), GIB);
    assert_eq!(usable_len(5 * GIB, GIB, 0), GIB, "unset window leaves the map untouched");
}
