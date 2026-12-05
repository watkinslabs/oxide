use super::*;

#[test]
fn completions_ride_one_queued_work_item_until_it_runs() {
    release();
    assert!(claim(), "the first completion queues the work");
    assert!(!claim(), "later completions ride the queued item");
    release();
    assert!(claim(), "a completion after the work started queues it again");
    release();
}
