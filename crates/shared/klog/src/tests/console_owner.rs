// Console ownership is a trylock and printing is decoupled from storing
// (KI-2078): an emitter never waits for the console, the owner prints with
// local interrupts masked, NMI records wait for the deferred pass, and a
// restricted pass leaves auxiliary consoles to a later one.

extern crate alloc;

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::test_claim::claim_console;

static PRIMARY: Mutex<alloc::vec::Vec<u8>> = Mutex::new(alloc::vec::Vec::new());
static AUX: Mutex<alloc::vec::Vec<u8>> = Mutex::new(alloc::vec::Vec::new());

fn primary_sink(b: &[u8]) { PRIMARY.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(b); }
fn aux_sink(b: &[u8]) { AUX.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(b); }

fn has(buf: &Mutex<alloc::vec::Vec<u8>>, needle: &[u8]) -> bool {
    buf.lock().unwrap_or_else(|e| e.into_inner()).windows(needle.len()).any(|w| w == needle)
}

fn setup() {
    PRIMARY.lock().unwrap_or_else(|e| e.into_inner()).clear();
    AUX.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::set_byte_sink_no_replay(primary_sink);
}

fn teardown() {
    crate::clear_aux_sink();
    crate::clear_byte_sink();
    crate::flush::reset();
}

/// The KI-2078 wedge: the console owner is a task that cannot run (preempted
/// on another CPU). An emitter must store its line and return, not spin on
/// the owner; the owner's next pass prints it.
#[test]
fn descheduled_owner_does_not_block_an_emitter() {
    let _g = claim_console();
    setup();
    let _irq = crate::irq::disable();
    let owner = crate::lock::try_acquire().expect("console free at test start");
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let _w = crate::test_claim::worker();
            crate::write_raw(b"stored while owned\n");
            done.store(true, Ordering::Release);
        });
        let start = Instant::now();
        while !done.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(2) {
            std::thread::yield_now();
        }
        let returned = done.load(Ordering::Acquire);
        if !returned { crate::lock::release(crate::lock::Owner::stolen_for_test()); }
        assert!(returned, "an emitter waited for a console owner that was not running");
    });
    assert!(!has(&PRIMARY, b"stored while owned"), "printed without console ownership");
    crate::lock::release(owner);
    crate::flush::console_flush(false);
    assert!(has(&PRIMARY, b"stored while owned\n"), "the owner's next pass prints the stored line");
    teardown();
}

std::thread_local! { static IRQS_ON: Cell<bool> = const { Cell::new(true) }; }
fn fake_save() -> u64 { IRQS_ON.with(|c| u64::from(c.replace(false))) }
fn fake_restore(f: u64) { IRQS_ON.with(|c| c.set(f != 0)); }
static UNMASKED_SINK: AtomicBool = AtomicBool::new(false);
static UNMASKED_STORE: AtomicBool = AtomicBool::new(false);
fn masked_sink(_b: &[u8]) { if IRQS_ON.with(|c| c.get()) { UNMASKED_SINK.store(true, Ordering::Relaxed); } }
fn masked_clock() -> u64 { if IRQS_ON.with(|c| c.get()) { UNMASKED_STORE.store(true, Ordering::Relaxed); } 0 }

/// Both critical sections run with local interrupts masked: the record store
/// (observed through the clock thunk it calls) and every console write.
#[test]
fn store_and_console_run_with_interrupts_masked() {
    let _g = claim_console();
    setup();
    UNMASKED_SINK.store(false, Ordering::Relaxed);
    UNMASKED_STORE.store(false, Ordering::Relaxed);
    crate::set_irq_fns(fake_save, fake_restore);
    crate::set_byte_sink_no_replay(masked_sink);
    crate::set_aux_sink(masked_sink);
    crate::set_clock_fn(masked_clock);
    crate::write_raw(b"masked\n");
    crate::write_primary_raw(b"emergency\n");
    crate::clear_irq_fns();
    assert!(IRQS_ON.with(|c| c.get()), "interrupt state restored after the emit");
    assert!(!UNMASKED_STORE.load(Ordering::Relaxed), "record stored with interrupts enabled");
    assert!(!UNMASKED_SINK.load(Ordering::Relaxed), "console written with interrupts enabled");
    teardown();
}

/// An NMI emitter must not print: the interrupted code may hold a console
/// driver's port lock on this CPU (KI-2039). Its record waits for the tick.
#[test]
fn nmi_records_wait_for_the_deferred_pass() {
    let _g = claim_console();
    setup();
    crate::printk_nmi_enter();
    crate::write_primary_raw(b"from nmi\n");
    assert!(!has(&PRIMARY, b"from nmi"), "NMI context printed to a console");
    crate::printk_nmi_exit();
    assert!(!has(&PRIMARY, b"from nmi"), "NMI exit is not a print point");
    crate::flush_deferred();
    assert!(has(&PRIMARY, b"from nmi\n"), "the deferred pass prints the NMI record");
    teardown();
}

/// A restricted pass (`write_primary_raw`, caller may hold a leaf allocator
/// lock) prints the primary consoles only; the auxiliary consoles receive the
/// fan-out record from the next unrestricted pass.
#[test]
fn restricted_pass_leaves_aux_consoles_to_the_deferred_pass() {
    let _g = claim_console();
    setup();
    crate::set_aux_sink(aux_sink);
    {
        let _irq = crate::irq::disable();
        let owner = crate::lock::try_acquire().expect("console free at test start");
        crate::write_raw(b"fanout line\n");
        crate::lock::release(owner);
    }
    crate::write_primary_raw(b"primary line\n");
    assert!(has(&PRIMARY, b"fanout line\n") && has(&PRIMARY, b"primary line\n"));
    assert!(!has(&AUX, b"fanout line"), "restricted pass reached an allocating console");
    crate::flush_deferred();
    assert!(has(&AUX, b"fanout line\n"), "auxiliary console caught up by the deferred pass");
    assert!(!has(&AUX, b"primary line"), "primary-route record reached an auxiliary console");
    teardown();
}
