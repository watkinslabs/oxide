//! Functional mapping of Linux fs/ext4/block_validity-test.c,
//! test_sb_block_valid_bounds. Its fixture has no system-zone tree.

const HIGH: u64 = 1 << 33;

#[test]
fn test_sb_block_valid_bounds() {
    // (first data block, total blocks, 64-bit feature, first block, count, valid).
    // Use the filesystem parser to interpret the high count word, as a real
    // 32-bit-feature filesystem ignores it even when the disk field is set.
    let cases = [
        (1, 4097, true, 0, 1, false),
        (1, 4097, true, 1, 1, false),
        (1, 4097, true, 2, 1, true),
        (0, 4096, true, 0, 1, false),
        (0, 4096, true, 1, 1, true),
        (1, 4097, true, 4096, 1, true),
        (1, 4097, true, 4093, 4, true),
        (1, 4097, true, 4093, 5, false),
        (1, 4097, true, 4097, 1, false),
        (1, 4097, true, u64::MAX - 3, 10, false),
        (1, 4097, true, u64::MAX, 1, false),
        (0, HIGH + 64, true, HIGH + 60, 4, true),
        (0, HIGH + 4096, false, HIGH + 10, 1, false),
    ];
    for (first, total, wide, start, count, valid) in cases {
        let decoded = if wide { total } else { u64::from(total as u32) };
        assert_eq!(crate::mount::validity::range_allowed(&[], first, decoded, start, count), valid,
            "first_data={first} total={total} 64bit={wide} start={start} count={count}");
    }
}
