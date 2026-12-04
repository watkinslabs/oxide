use super::{BlockError, QueueLimits};

#[test]
fn limits_are_one_validated_submission_contract() {
    let limits = QueueLimits::for_logical_block_size(512).unwrap()
        .with_atomic_writes(512, 4096, 4096).unwrap();
    assert_eq!((limits.atomic_write_unit_min(), limits.atomic_write_unit_max(),
        limits.atomic_write_boundary()), (512, 4096, 4096));
    assert!(limits.admits_atomic_write(0, 8));
    assert!(limits.admits_atomic_write(8, 1));
    assert!(limits.admits_atomic_write(1, 1), "a request may begin within one hardware boundary");
    assert!(!limits.admits_atomic_write(7, 2), "an atomic request may not cross the boundary");
    assert!(!limits.admits_atomic_write(0, 9), "the unit maximum is enforced");
    assert_eq!(QueueLimits::for_logical_block_size(512).unwrap()
        .with_atomic_writes(1024, 512, 0), Err(BlockError::Einval));
    assert_eq!(QueueLimits::for_logical_block_size(512).unwrap()
        .with_atomic_writes(512, 4096, 2048), Err(BlockError::Einval));
    assert_eq!(limits.without_atomic_writes().atomic_write_unit_min(), 0);
}
