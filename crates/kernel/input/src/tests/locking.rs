use core::cell::Cell;
use sync::IrqGate;

std::thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(true) };
    static PENDING: Cell<Option<fn()>> = const { Cell::new(None) };
}

pub(crate) struct TestIrq;

impl IrqGate for TestIrq {
    // SAFETY: hosted thread-local state models this CPU's saved IRQ mask.
    unsafe fn save_disable() -> u64 { ENABLED.with(|state| u64::from(state.replace(false))) }
    // SAFETY: hosted thread-local state models this CPU's saved IRQ mask.
    unsafe fn save_enable() -> u64 { ENABLED.with(|state| u64::from(state.replace(true))) }
    // SAFETY: restore consumes the state saved by this thread's matching gate.
    unsafe fn restore(flags: u64) {
        ENABLED.with(|state| state.set(flags != 0));
        if flags != 0 {
            let pending = PENDING.with(Cell::take);
            if let Some(handler) = pending { handler(); }
        }
    }
}

fn enabled() -> bool { ENABLED.with(Cell::get) }

fn pending_key() {
    assert!(enabled());
    assert!(crate::push_evdev_event(0, crate::EV_KEY, super::TEST_KEY_CODE, 1));
    assert!(crate::push_evdev_event(0, crate::EV_SYN, crate::SYN_REPORT, 0));
}

#[test]
fn task_snapshot_defers_interrupt_producer_until_registry_unlock() {
    let _serial = super::TEST_MUTEX.lock().unwrap();
    crate::clear_devices_for_tests();
    let mut dev = super::test_dev(super::key(0x1234));
    super::advertise(&mut dev.ev_bits, crate::EV_KEY);
    let key = dev.device_key;
    let (input_id, evdev_id) = crate::install(dev).unwrap();
    assert_eq!(evdev_id, 0);
    crate::set_evdev_hooks(crate::EvdevHooks {
        register: None, unregister: None, push_packet: Some(super::record_packet),
    });
    crate::with_state_bits_by_identity(key, input_id, evdev_id, crate::EV_KEY, |bits| {
        assert!(!enabled(), "interrupt must not reenter the held input registry");
        assert_eq!(bits[super::TEST_KEY_CODE as usize / 8], 0);
        PENDING.with(|pending| pending.set(Some(pending_key)));
    }).unwrap();
    assert!(enabled());
    assert!(PENDING.with(|pending| pending.get().is_none()));
    crate::with_state_bits_by_identity(key, input_id, evdev_id, crate::EV_KEY, |bits| {
        assert_ne!(bits[super::TEST_KEY_CODE as usize / 8] & (1 << (super::TEST_KEY_CODE % 8)), 0);
    }).unwrap();
    crate::clear_devices_for_tests();
}

#[test]
fn nested_input_locks_preserve_irq_entry_mask() {
    let outer = crate::locking::InputLock::new(0);
    let inner = crate::locking::InputLock::new(0);
    assert!(enabled());
    let a = outer.lock();
    assert!(!enabled());
    { let _b = inner.lock(); assert!(!enabled()); }
    assert!(!enabled());
    drop(a);
    assert!(enabled());
    // SAFETY: this hosted test restores the saved mask after the IRQ-entry check.
    let flags = unsafe { TestIrq::save_disable() };
    { let _guard = outer.lock(); }
    assert!(!enabled(), "IRQ-origin acquisition must not enable interrupts");
    // SAFETY: pairs the save_disable immediately before the IRQ-entry check.
    unsafe { TestIrq::restore(flags); }
}

fn reentrant_output(_dev: &crate::DeviceHandle, _batch: &crate::OutputBatch) -> bool {
    assert!(!enabled(), "device transport output is serialized with event processing");
    crate::set_output_hook(reentrant_output);
    assert_eq!(crate::count(), 1);
    true
}

#[test]
fn inhibit_output_callback_reenters_after_hook_unlock() {
    let _serial = super::TEST_MUTEX.lock().unwrap();
    crate::clear_devices_for_tests();
    let dev = super::test_dev(super::key(0x1235));
    let key = dev.device_key;
    let (input_id, evdev_id) = crate::install(dev).unwrap();
    crate::set_output_hook(reentrant_output);
    assert!(crate::set_inhibited_by_identity(key, input_id, evdev_id, true).is_some());
    crate::clear_devices_for_tests();
}

#[test]
fn retained_transport_cannot_report_or_remove_a_reused_minor() {
    let _serial = super::TEST_MUTEX.lock().unwrap();
    crate::clear_devices_for_tests();
    let make = || {
        let mut dev = super::test_dev(super::key(0x1236));
        super::advertise(&mut dev.ev_bits, crate::EV_KEY);
        crate::install_handle(dev).unwrap()
    };
    let old = make();
    assert_eq!(old.remove(), Some(old.evdev_id));
    let replacement = make();
    assert_eq!(old.evdev_id, replacement.evdev_id);
    assert_ne!(old.input_id, replacement.input_id);
    assert!(!old.report(crate::EV_KEY, super::TEST_KEY_CODE, 1));
    assert_eq!(old.remove(), None);
    assert!(replacement.report(crate::EV_KEY, super::TEST_KEY_CODE, 1));
    assert_eq!(replacement.remove(), Some(old.evdev_id));
}

#[test]
fn queued_output_rejection_preserves_device_state() {
    let _serial = super::TEST_MUTEX.lock().unwrap();
    crate::clear_devices_for_tests();
    let mut dev = super::test_dev(super::key(0x1237));
    super::advertise(&mut dev.ev_bits, crate::EV_REP);
    let handle = crate::install_handle(dev).unwrap();
    crate::set_output_hook(|_, _| false);
    let batch = crate::OutputBatch { events: alloc::vec![crate::OutputEvent {
        ev_type: crate::EV_REP, code: crate::REP_PERIOD, value: 150,
    }] };
    assert!(crate::apply_output_by_identity(handle.device_key, handle.input_id,
        handle.evdev_id, &batch).is_none());
    assert_eq!(handle.state().repeat, crate::DEFAULT_REPEAT);
    crate::clear_devices_for_tests();
}

#[test]
fn accepted_key_and_synthetic_release_enter_the_native_queue_under_event_exclusion() {
    fn enqueue(_code: u16, _pressed: bool, _repeat: bool) -> bool {
        assert!(!enabled(), "native enqueue must remain ordered with device state");
        COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        true
    }
    static COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    let _serial = super::TEST_MUTEX.lock().unwrap();
    crate::clear_devices_for_tests();
    let mut dev = super::test_dev(super::key(0x1238));
    super::advertise(&mut dev.ev_bits, crate::EV_KEY);
    let handle = crate::install_handle(dev).unwrap();
    crate::set_native_key_hook(Some(enqueue));
    assert!(handle.report(crate::EV_KEY, super::TEST_KEY_CODE, 1));
    handle.disconnect();
    crate::set_native_key_hook(None);
    assert_eq!(COUNT.load(core::sync::atomic::Ordering::Relaxed), 2);
    assert!(enabled());
    crate::clear_devices_for_tests();
}
