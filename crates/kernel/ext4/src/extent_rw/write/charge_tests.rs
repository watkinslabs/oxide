use super::allocation_charges;

#[test]
fn charges_each_physical_cluster_once() {
    assert_eq!(allocation_charges(8, &(82..91).collect::<alloc::vec::Vec<_>>()),
        alloc::vec![8, 0, 0, 0, 0, 0, 8, 0, 0]);
}

#[test]
fn ordinary_ext4_charges_each_block() {
    assert_eq!(allocation_charges(1, &[82, 83, 84]), alloc::vec![1, 1, 1]);
}
