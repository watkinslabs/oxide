use super::task_index::TaskIndex;

const BUCKETS: u64 = 1024;

#[test]
fn set_get_update_remove_round_trip() {
    let ix = TaskIndex::new();
    assert_eq!(ix.get(7), None);
    ix.set(7, 3);
    assert_eq!(ix.get(7), Some(3));
    ix.set(7, 5);
    assert_eq!(ix.get(7), Some(5), "set on a tracked tid moves it, never duplicates");
    ix.remove(7);
    assert_eq!(ix.get(7), None);
    ix.remove(7);
}

#[test]
fn colliding_tids_keep_separate_entries() {
    let ix = TaskIndex::new();
    let tids = [9, 9 + BUCKETS, 9 + 2 * BUCKETS];
    for (i, &tid) in tids.iter().enumerate() { ix.set(tid, 10 + i as u64); }
    ix.remove(tids[1]);
    assert_eq!(ix.get(tids[0]), Some(10));
    assert_eq!(ix.get(tids[1]), None);
    assert_eq!(ix.get(tids[2]), Some(12));
    ix.remove(tids[2]);
    ix.remove(tids[0]);
    assert!(tids.iter().all(|&tid| ix.get(tid).is_none()));
}
