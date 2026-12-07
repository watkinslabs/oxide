use super::*;
use sched::nt_object::NtObjectType;

/// Types 0 and 1 are the two reserve object types; any other is refused.
#[test]
fn only_the_two_reserve_types_are_allocated() {
    assert_eq!(reserve_kind(MEMORY_RESERVE_USER_APC), Some(NtObjectType::UserApcReserve));
    assert_eq!(reserve_kind(MEMORY_RESERVE_IO_COMPLETION), Some(NtObjectType::IoCompletionReserve));
    assert_eq!(reserve_kind(2), None);
    assert_eq!(NtObjectType::UserApcReserve.type_name(), "UserApcReserve");
    assert_eq!(NtObjectType::IoCompletionReserve.type_name(), "IoCompletionReserve");
}

/// A name is refused before the type is read.
#[test]
fn a_named_reserve_is_refused_before_its_type() {
    assert_eq!(allocate_refusal(true, 7), Some(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(allocate_refusal(false, 7), Some(STATUS_INVALID_PARAMETER));
    assert_eq!(allocate_refusal(false, MEMORY_RESERVE_USER_APC), None);
    assert_eq!(RESERVE_HANDLE_ACCESS, 0x000f_0003);
}

/// The Ex form's two low reserve bits are the APC flags.
#[test]
fn the_ex_reserve_word_carries_the_flags_in_its_low_bits() {
    assert_eq!(split_ex(0x1_0000), (0x1_0000, 0), "the callback-data flag value is a handle there");
    assert_eq!(split_ex(1), (0, 1), "the special-APC flag alone names no reserve");
    assert_eq!(split_ex(u64::MAX - 1), (u64::MAX - 3, 2), "the current-thread pseudo handle");
    assert_eq!(split_ex(0x48 | 1), (0x48, 1));
}

/// Pseudo handles name objects that are no reserve; a value outside the
/// sign-extended 32-bit range names nothing.
#[test]
fn reserve_handle_values_classify_before_the_table() {
    assert_eq!(reserve_ref(0), ReserveRef::None);
    assert_eq!(reserve_ref(u64::MAX - 3), ReserveRef::Pseudo, "current process token");
    assert_eq!(reserve_ref(u64::MAX - 1), ReserveRef::Pseudo, "current thread");
    assert_eq!(reserve_ref(u64::MAX), ReserveRef::Pseudo, "current process");
    assert_eq!(reserve_ref(0x1_0000), ReserveRef::Handle(0x1_0000));
    assert_eq!(reserve_ref(u64::MAX - 2), ReserveRef::Handle(0xffff_fffd), "not a pseudo handle");
    assert_eq!(reserve_ref(0x1_0000_0000), ReserveRef::Invalid);
}
