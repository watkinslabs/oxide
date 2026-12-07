use super::*;
use sync::rwsem_owner::READER_OWNED;

const KEY: usize = 0xffff_8000_1234_5670;

#[test]
fn a_writer_wait_on_a_reader_owned_lock_round_trips() {
    let b = RwsemBlocker::new();
    assert_eq!(b.get(), None);
    b.set(KEY, true, 4242 | READER_OWNED);
    assert_eq!(b.get(), Some(BlockedOn { key: KEY, as_writer: true, owner: Some((4242, true)) }));
    b.clear();
    assert_eq!(b.get(), None);
}

#[test]
fn a_reader_wait_with_no_recorded_owner_says_so() {
    let b = RwsemBlocker::new();
    b.set(KEY, false, 0);
    assert_eq!(b.get(), Some(BlockedOn { key: KEY, as_writer: false, owner: None }));
}
