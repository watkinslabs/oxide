use super::*;

const TID: u32 = 4242;

fn tid() -> u32 { TID }

#[test]
fn writer_owns_until_release_and_reader_is_flagged() {
    let _serial = crate::test_serial::gate();
    set_current_id_hook(tid);
    let owner = RwsemOwner::new();
    assert_eq!(decode(owner.word()), None);
    owner.set_writer();
    assert_eq!(decode(owner.word()), Some((TID, false)));
    owner.clear();
    assert_eq!(decode(owner.word()), None);
    owner.set_reader();
    assert_eq!(decode(owner.word()), Some((TID, true)));
    clear_current_id_hook();
}

#[test]
fn no_id_source_records_no_owner() {
    let _serial = crate::test_serial::gate();
    clear_current_id_hook();
    let owner = RwsemOwner::new();
    owner.set_reader();
    assert_eq!(decode(owner.word()), None);
    owner.set_writer();
    assert_eq!(decode(owner.word()), None);
}
