//! Thread creation reads eleven arguments at their declared positions.

use super::*;

const REGISTERS: [u64; 6] = [0x1000, 0x001f_03ff, 0x2000, 0xffff_ffff_ffff_ffff, 0x3000, 0x4000];
const FRAME: [u64; 5] = [1, 0, 0x1_0000, 0x10_0000, 0x5000];

#[test]
fn every_argument_is_read_at_its_declared_position() {
    let a = args(REGISTERS, FRAME);
    assert_eq!(a.handle, 0x1000);
    assert_eq!(a.desired_access, 0x001f_03ff);
    assert_eq!(a.attributes, 0x2000);
    assert_eq!(a.process, u64::MAX);
    assert_eq!(a.start, 0x3000);
    assert_eq!(a.parameter, 0x4000);
    assert_eq!(a.flags, 1);
    assert_eq!(a.zero_bits, 0);
    assert_eq!(a.stack_commit, 0x1_0000);
    assert_eq!(a.stack_reserve, 0x10_0000);
    assert_eq!(a.attribute_list, 0x5000);
}

#[test]
fn the_start_routine_is_not_the_argument_that_precedes_it() {
    // Reading only six words made the fifth argument the stack size and the
    // fourth the start routine; both are two positions from where they are
    // declared.
    let a = args(REGISTERS, FRAME);
    assert_ne!(a.start, REGISTERS[2]);
    assert_eq!(a.start, REGISTERS[4]);
    assert_eq!(a.process, REGISTERS[3]);
}

#[test]
fn the_flags_word_is_the_low_half_of_its_frame_slot() {
    let a = args(REGISTERS, [0x7fff_dead_0000_0001, 0, 0, 0, 0]);
    assert_eq!(a.flags, 1);
    assert!(starts_suspended(a.flags));
}

#[test]
fn the_access_mask_is_the_low_half_of_its_slot() {
    let a = args([0, 0x1234_5678_001f_03ff, 0, 0, 0, 0], FRAME);
    assert_eq!(a.desired_access, 0x001f_03ff);
}

#[test]
fn the_stack_sizes_keep_their_whole_slots() {
    let a = args(REGISTERS, [0, 0, 0x1_0000_0000, 0x2_0000_0000, 0]);
    assert_eq!(a.stack_commit, 0x1_0000_0000);
    assert_eq!(a.stack_reserve, 0x2_0000_0000);
}

#[test]
fn flags_this_kernel_does_not_act_on_are_not_a_refusal() {
    let asked = THREAD_CREATE_FLAGS_CREATE_SUSPENDED | THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH
        | THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER | THREAD_CREATE_FLAGS_SKIP_LOADER_INIT
        | THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE;
    assert!(starts_suspended(asked));
    assert!(!starts_suspended(asked & !THREAD_CREATE_FLAGS_CREATE_SUSPENDED));
}

#[test]
fn only_the_freeze_bypass_flag_exempts_the_thread_from_process_suspension() {
    assert!(bypasses_process_freeze(THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE));
    assert!(!bypasses_process_freeze(THREAD_CREATE_FLAGS_CREATE_SUSPENDED | THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
        | THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH | THREAD_CREATE_FLAGS_SKIP_LOADER_INIT | THREAD_CREATE_FLAGS_LOADER_WORKER));
}

#[test]
fn a_reservation_wider_than_an_address_but_short_of_a_mask_is_refused() {
    assert!(!zero_bits_refused(0));
    assert!(!zero_bits_refused(21));
    assert!(zero_bits_refused(22));
    assert!(zero_bits_refused(31));
    assert!(!zero_bits_refused(32));
    assert!(!zero_bits_refused(0x7fff_ffff_0000));
}

#[test]
fn the_win32_creation_shape_names_the_current_process_not_its_access_mask() {
    // The boot record: access 0x1fffff in the second slot; the process handle
    // is the fourth slot, the current-process pseudo handle.
    let a = args([0x7ffe_0a08_66e8, 0x001f_ffff, 0x7ffe_0a08_6700, u64::MAX, 0x1_4000_1000, 0x55],
        [THREAD_CREATE_FLAGS_CREATE_SUSPENDED as u64, 0, 0, 0, 0x7ffe_0a08_6800]);
    assert_eq!(a.process, u64::MAX);
    assert_eq!(a.desired_access, THREAD_ALL_ACCESS);
    assert_eq!((a.start, a.parameter), (0x1_4000_1000, 0x55));
    assert!(starts_suspended(a.flags));
    assert_eq!(a.attribute_list, 0x7ffe_0a08_6800);
}

#[test]
fn loader_flags_carry_their_declared_bits() {
    assert_eq!(THREAD_CREATE_FLAGS_LOADER_WORKER, 0x10);
    assert_eq!(THREAD_CREATE_FLAGS_SKIP_LOADER_INIT, 0x20);
}

#[test]
fn the_handle_is_granted_what_was_asked_with_generic_rights_mapped() {
    assert_eq!(granted_access(0), 0x001f_ffff);
    assert_eq!(granted_access(THREAD_ALL_ACCESS), 0x001f_ffff);
    assert_eq!(granted_access(GENERIC_ALL), 0x001f_ffff);
    // Generic read: read control, query, get context, and the limited query
    // the full query carries.
    assert_eq!(granted_access(GENERIC_READ), 0x0002_0848);
    assert_eq!(granted_access(GENERIC_EXECUTE), 0x0012_1800);
    assert_eq!(granted_access(GENERIC_WRITE), 0x0002_0437);
    assert_eq!(granted_access(0x0040), 0x0840);
    assert_eq!(granted_access(0x0001), 0x0001);
}

#[test]
fn the_stack_is_the_larger_of_reservation_and_commit() {
    let a = args(REGISTERS, [0, 0, 0x30_0000, 0x10_0000, 0]);
    assert_eq!(stack_request(&a), 0x30_0000);
    let a = args(REGISTERS, [0, 0, 0, 0, 0]);
    assert_eq!(stack_request(&a), 0);
}

#[test]
fn the_attribute_list_answers_client_id_and_environment_block() {
    // Two records, the shape the Win32 creation wrapper passes.
    let total = ATTRIBUTE_LIST_HEADER_BYTES + 2 * ATTRIBUTE_BYTES;
    assert_eq!(attribute_count(total), 2);
    assert_eq!(attribute_count(0), 0);
    assert_eq!(attribute_count(ATTRIBUTE_LIST_HEADER_BYTES + ATTRIBUTE_BYTES - 1), 0);
    assert_eq!(attribute_address(0x1000, 0), Some(0x1008));
    assert_eq!(attribute_address(0x1000, 1), Some(0x1028));
    assert_eq!(attribute_address(u64::MAX, 0), None);
    let record = |attribute, size| Attribute { attribute, size, value: 0x2000, return_length: 0 };
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_CLIENT_ID, 16)), AttributeAction::ClientId { bytes: 16 });
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_CLIENT_ID, 64)), AttributeAction::ClientId { bytes: 16 });
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_CLIENT_ID, 8)), AttributeAction::ClientId { bytes: 8 });
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_TEB_ADDRESS, 8)), AttributeAction::TebAddress { bytes: 8 });
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_TEB_ADDRESS, 4)), AttributeAction::TebAddress { bytes: 4 });
    assert_eq!(attribute_action(record(PS_ATTRIBUTE_GROUP_AFFINITY, 16)), AttributeAction::GroupAffinity);
    assert_eq!(attribute_action(record(0x0002_0005, 8)), AttributeAction::Ignore);
    let id = client_id_bytes(0x1234, 0x5678);
    assert_eq!(&id[..8], &0x1234u64.to_le_bytes());
    assert_eq!(&id[8..], &0x5678u64.to_le_bytes());
}

#[test]
fn skip_flags_set_their_environment_block_loader_bits_and_nothing_else_does() {
    assert_eq!(teb_loader_flags(0), 0);
    assert_eq!(teb_loader_flags(THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH), 0x0008);
    assert_eq!(teb_loader_flags(THREAD_CREATE_FLAGS_SKIP_LOADER_INIT), 0x4000);
    assert_eq!(teb_loader_flags(THREAD_CREATE_FLAGS_CREATE_SUSPENDED | THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
        | THREAD_CREATE_FLAGS_LOADER_WORKER | THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE), 0);
    assert_eq!(TEB_SAME_FLAGS_OFFSET, 0x17ee);
}

/// A thread created for another process is made by that process with every
/// thread right and handed back; nothing of the caller's memory travels.
#[test]
fn a_remote_creation_runs_the_same_start_with_every_right_and_no_caller_memory() {
    let caller = args([0x10, 0x0004_0000, 0x20, 0x44, 0x7000, 0x8000], [1, 0, 0x2000, 0x10_0000, 0x30]);
    let run = on_behalf(&caller);
    assert_eq!((run.start, run.parameter, run.flags, run.stack_commit, run.stack_reserve), (caller.start, caller.parameter, caller.flags, caller.stack_commit, caller.stack_reserve));
    assert_eq!((run.handle, run.attributes, run.attribute_list), (0, 0, 0));
    assert_eq!(run.desired_access, THREAD_ALL_ACCESS);
    assert_eq!(run.process, CURRENT_PROCESS);
}

#[test]
fn the_hide_flag_alone_starts_a_thread_hidden_from_debuggers() {
    assert!(hidden_from_debugger(THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER));
    assert!(hidden_from_debugger(THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER | THREAD_CREATE_FLAGS_CREATE_SUSPENDED));
    assert!(!hidden_from_debugger(THREAD_CREATE_FLAGS_CREATE_SUSPENDED | THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH
        | THREAD_CREATE_FLAGS_SKIP_LOADER_INIT | THREAD_CREATE_FLAGS_LOADER_WORKER | THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE));
}
