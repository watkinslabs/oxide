use super::*;

const FIRST_DEVICE_KEY_RAW: u32 = 0x0010_0000;
const SECOND_DEVICE_KEY_RAW: u32 = 0x0020_0000;

#[test]
fn removing_one_eventq_keeps_other_device_queue() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    reset();
    {
        let first = ctx(key(FIRST_DEVICE_KEY_RAW));
        let second = ctx(key(SECOND_DEVICE_KEY_RAW));
        let mut ctxs = CTXS.lock();
        ctxs[0] = Some(first);
        ctxs[1] = Some(second);
    }

    let removed = take_eventq(key(FIRST_DEVICE_KEY_RAW)).expect("expected first input queue");
    assert_eq!(removed.input.device_key(), key(FIRST_DEVICE_KEY_RAW).into());
    assert!(CTXS.lock()[0].is_none());
    assert!(CTXS.lock()[1].is_some());
    reset();
}

#[test]
fn missing_eventq_key_does_not_remove_another_device_queue() {
    let _devices = crate::registry::own_device_table();
    let _guard = TEST_LOCK.lock();
    reset();
    CTXS.lock()[1] = Some(ctx(key(SECOND_DEVICE_KEY_RAW)));

    assert!(take_eventq(key(FIRST_DEVICE_KEY_RAW)).is_none());
    assert!(CTXS.lock()[1].is_some());
    reset();
}
