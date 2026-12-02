use super::*;

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

#[test]
fn the_record_is_aligned_and_the_entry_pointer_is_one_word_below_it() {
    let top = 0x7fff_0000_0000u64;
    let placed = place(top - (8 << 20), top).expect("an eight-megabyte stack carries the record");
    assert_eq!(placed.context % RECORD_ALIGN, 0);
    assert_eq!(placed.context, ((top - START_STACK_GAP) & !(RECORD_ALIGN - 1)) - CONTEXT_BYTES as u64);
    assert_eq!(placed.stack_pointer, placed.context - START_RETURN_SLOT);
    assert_eq!(placed.context_bytes(), CONTEXT_BYTES as u64);
}

#[test]
fn the_whole_scrubbed_extent_lies_inside_the_stack_mapping() {
    let top = 0x7fff_0000_0000u64;
    let base = top - (1 << 20);
    let placed = place(base, top).expect("a one-megabyte stack carries the record");
    // The runtime zeroes from the floor up to the page the record starts in.
    assert_eq!(placed.scrub_floor, (placed.context & !(PAGE - 1)) - START_SCRUB_BYTES);
    assert!(placed.scrub_floor >= base, "the scrub must not run below the mapping");
    assert!(placed.context + CONTEXT_BYTES as u64 <= top, "the record must not run past the base");
    // The entry stack pointer is above the scrub floor: the scrub lowers the
    // stack pointer itself before it writes, and never crosses the record.
    assert!(placed.stack_pointer > placed.scrub_floor);
}

#[test]
fn a_stack_shorter_than_the_scrubbed_extent_is_refused() {
    let top = 0x7fff_0000_0000u64;
    assert_eq!(place(top - 0x1000, top), None);
    assert_eq!(place(top - START_SCRUB_BYTES, top), None);
    assert_eq!(place(top, top), None);
    assert_eq!(place(top + 1, top), None);
}

#[test]
fn the_documented_minimum_is_admitted_at_every_stack_alignment() {
    // The record plus its gap never spans more than two pages, so the floor
    // never sits more than two pages plus the scrub below the stack base.
    for offset in [0u64, 8, 0x28, 0x501, 0xfff] {
        let top = 0x7fff_0000_0000u64 - offset;
        assert!(place(top - MIN_START_STACK_BYTES, top).is_some(),
            "the documented minimum must be admitted at every alignment");
    }
    // A stack only as large as the scrubbed extent cannot carry the record.
    let top = 0x7fff_0000_0000u64;
    assert!(place(top - START_SCRUB_BYTES, top).is_none());
    assert!(place(top - (START_SCRUB_BYTES + PAGE - 1), top).is_none());
}

#[test]
fn placement_never_wraps_on_a_low_stack() {
    assert_eq!(place(0, 0x1000), None);
    assert_eq!(place(0, START_STACK_GAP), None);
}

const RUNTIME: RuntimeThreadStart = RuntimeThreadStart { init_thunk: 0x7ffb_0000_1000, start_routine: 0x7ffb_0000_2000 };
const SELECTORS: UserSelectors = UserSelectors { cs: 0x33, ss: 0x2b };

fn field(image: &[u8; CONTEXT_BYTES], at: usize) -> u64 { u64::from_le_bytes(image[at..at + 8].try_into().unwrap()) }

#[test]
fn a_thread_enters_the_initialization_thunk_with_the_record_in_the_first_argument() {
    let top = 0x7fff_0000_0000u64;
    let base = top - (1 << 20);
    let started = thread_entry(RUNTIME, 0x1400_1234, 0xdead_beef, base, top, SELECTORS).expect("a one-megabyte stack starts a thread");
    let placed = place(base, top).unwrap();
    // Never the start routine itself: the thunk runs the loader's thread
    // initialization before anything of the caller's runs.
    assert_eq!(started.pc, RUNTIME.init_thunk);
    assert_ne!(started.pc, 0x1400_1234);
    assert_eq!(started.context, placed.context);
    assert_eq!(started.stack_pointer, placed.stack_pointer);
    assert_eq!(started.stack_pointer, started.context - START_RETURN_SLOT);
}

#[test]
fn the_record_resumes_the_thread_start_routine_with_entry_and_argument() {
    let top = 0x7fff_0000_0000u64;
    let started = thread_entry(RUNTIME, 0x1400_1234, 0xdead_beef, top - (1 << 20), top, SELECTORS).unwrap();
    assert_eq!(field(&started.image, nt_context::CTX_RIP), RUNTIME.start_routine);
    assert_eq!(field(&started.image, nt_context::CTX_RCX), 0x1400_1234);
    assert_eq!(field(&started.image, nt_context::CTX_RDX), 0xdead_beef);
    // The routine is entered as if called: the stack pointer it resumes on is
    // one word off sixteen-byte alignment, a fixed gap below the stack base,
    // and above the record so resuming cannot overwrite what it reads.
    let rsp = field(&started.image, nt_context::CTX_RSP);
    assert_eq!(rsp, top - START_STACK_GAP);
    assert_eq!(rsp % 16, 8);
    assert!(rsp >= started.context + CONTEXT_BYTES as u64);
    assert_eq!(started.image[nt_context::CTX_SEG_CS], SELECTORS.cs as u8);
}

#[test]
fn a_thread_on_a_stack_without_the_scrubbed_extent_is_refused() {
    let top = 0x7fff_0000_0000u64;
    assert_eq!(thread_entry(RUNTIME, 0x1000, 0, top - START_SCRUB_BYTES, top, SELECTORS), None);
    assert!(thread_entry(RUNTIME, 0x1000, 0, top - MIN_START_STACK_BYTES, top, SELECTORS).is_some());
}
