// A NAPI poll retires at most its budget of used-ring entries and leaves the
// rest for the requeued poll; the consumed count, not the delivered count, is
// the work reported, so dropped entries cannot strand a non-empty ring.

use super::super::rx::napi;
use super::{clear_test_state, ensure_net_runtime, install_rx_runtime, key, state,
    VirtioNetDev, MODERN_DEVS, TEST_STATE_LOCK};

#[test]
fn rx_poll_stops_at_its_budget_and_resumes_where_it_stopped() {
    const USED: usize = 0x100;
    const AVAIL: usize = 0x200;
    const NOTIFY: usize = 0x300;
    const BUFFER: usize = 0x400;
    const FRAME_TOTAL: u32 = 12 + 14;
    const RING: u16 = 4;
    const COMPLETED: u16 = 3;
    const BUDGET: usize = 2;
    let _guard = TEST_STATE_LOCK.lock();
    clear_test_state();
    let mut memory = alloc::vec![0u8; 0x1000];
    let base = memory.as_mut_ptr() as u64;
    let mut device = state(9);
    device.hhdm = base;
    device.rxq.size = RING;
    device.rxq.desc_pa = 0x80;
    device.rxq.driver_pa = AVAIL as u64;
    device.rxq.device_pa = USED as u64;
    device.rxq.notify_va = base + NOTIFY as u64;
    device.rx_bufs[0].pa = BUFFER as u64;
    device.rx_bufs[0].len = 512;
    MODERN_DEVS.lock().push(device);
    let dev = VirtioNetDev::new_for(key(9)).unwrap();
    let runtime = ensure_net_runtime(key(9));
    let generation = runtime.rx_assignments.current();
    let owner = dev as alloc::sync::Arc<dyn net::NetDev>;
    assert!(install_rx_runtime(key(9), net::NetIfaceId::from_raw(29), owner.clone(), generation, runtime));
    assert!(napi::attached(key(9)), "installing the RX runtime gives the device its NAPI instance");
    for entry in 0..COMPLETED as usize {
        let off = USED + 4 + entry * 8;
        memory[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
        memory[off + 4..off + 8].copy_from_slice(&FRAME_TOTAL.to_le_bytes());
    }
    memory[USED + 2..USED + 4].copy_from_slice(&COMPLETED.to_le_bytes());

    let first = super::super::rx_poll_for(key(9), &owner, generation, BUDGET, |_, _| {});
    assert_eq!(first.consumed, BUDGET, "a poll must not retire more than its budget");
    assert_eq!(super::modern_state_for(key(9)).unwrap().rx_last_used, BUDGET as u16);
    let second = super::super::rx_poll_for(key(9), &owner, generation, BUDGET, |_, _| {});
    assert_eq!(second.consumed, COMPLETED as usize - BUDGET, "the remainder is taken by the next poll");
    assert_eq!(super::modern_state_for(key(9)).unwrap().rx_last_used, COMPLETED);
    assert_eq!(super::super::rx_poll_for(key(9), &owner, generation, BUDGET, |_, _| {}), Default::default());
    clear_test_state();
    assert!(!napi::attached(key(9)), "teardown releases the instance");
}
