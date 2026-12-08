use super::*;
use pe::nt_context::{CTX_RCX, CTX_RDX, CTX_RIP, CTX_RSP, CONTEXT_BYTES};

const RUNTIME: RuntimeThreadStart = RuntimeThreadStart { init_thunk: 0x6fff_f000_1000, start_routine: 0x6fff_f000_2000 };
const START: u64 = 0x1_4000_1230;
const PARAMETER: u64 = 0x5555_aaaa;
const TOP: u64 = 0x7ff0_0000_0000;

fn field(image: &[u8; CONTEXT_BYTES], at: usize) -> u64 { u64::from_le_bytes(image[at..at + 8].try_into().unwrap()) }

fn started(size: u64) -> ThreadEntry {
    entry(Some(RUNTIME), START, PARAMETER, TOP - size, TOP).expect("an admitted stack starts a thread")
}

#[test]
fn a_created_thread_enters_the_initialization_thunk_never_its_start_routine() {
    let started = started(1 << 20);
    assert_eq!(started.pc, RUNTIME.init_thunk);
    assert_ne!(started.pc, START);
    // The record sits on the thread's own stack, one word above the entry
    // stack pointer, and the first argument register carries its address.
    assert_eq!(started.stack_pointer + 8, started.context);
    assert!(started.context + CONTEXT_BYTES as u64 <= TOP && started.context > TOP - (1 << 20));
}

#[test]
fn a_returning_start_routine_returns_into_the_runtime_thread_start_routine() {
    // The resume point is the runtime's thread-start routine, which calls the
    // start routine and exits the thread with its return value as the exit
    // code. Nothing places a return address under the start routine itself.
    let started = started(1 << 20);
    assert_eq!(field(&started.image, CTX_RIP), RUNTIME.start_routine);
    assert_eq!(field(&started.image, CTX_RCX), START);
    assert_eq!(field(&started.image, CTX_RDX), PARAMETER);
    assert_eq!(field(&started.image, CTX_RSP), TOP - startup_stack::START_STACK_GAP);
}

#[test]
fn a_process_without_recorded_runtime_entries_starts_no_thread() {
    // No direct-start fallback: without the runtime's entries there is no
    // reference-shaped start, so creation is refused.
    assert_eq!(entry(None, START, PARAMETER, TOP - (1 << 20), TOP), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(decide(Some(RUNTIME), None, START, PARAMETER, TOP - (1 << 20), TOP), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(entry(Some(RUNTIME), 0, PARAMETER, TOP - (1 << 20), TOP), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn every_admitted_stack_size_carries_the_startup_record() {
    for requested in [0u64, 0x1000, 0x1_0000, 0x10_0000, 0x40_0000] {
        let size = crate::nt_process_policy::thread_stack_size(requested, 0, crate::nt_process_policy::ImageStack::default()).expect("admitted");
        let started = started(size);
        assert_eq!(field(&started.image, CTX_RIP), RUNTIME.start_routine);
    }
}

#[test]
fn the_entry_carries_its_record_off_the_kernel_stack() {
    // Thread creation runs deep in the service dispatcher on a fixed kernel
    // stack. Carrying the record by value put its size into every frame it
    // passed through (spawn, the dispatcher, the native factory's ENTER) and
    // overflowed that stack; the entry holds a pointer to a heap record.
    assert!(core::mem::size_of::<ThreadEntry>() <= 64);
    assert!(core::mem::size_of::<Result<ThreadEntry, u64>>() <= 64);
    assert!(CONTEXT_BYTES > 1024);
}
