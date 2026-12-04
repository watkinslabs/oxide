use crate::nt_user_callback::unix_admit::admit;
use syscall::nt_native_callback as abi;

/// A PE-entered thread runs the callback with its whole block; a thread not
/// yet in PE, or a system thread, has no dispatcher; an oversized block
/// cannot be laid on the stack.
#[test]
fn unix_callback_admission() {
    assert_eq!(admit(0, true, false), Ok(0));
    assert_eq!(admit(abi::MAX_ARGS, true, false), Ok(abi::MAX_ARGS as usize));
    assert_eq!(admit(abi::MAX_ARGS + 1, true, false), Err(abi::STATUS_STACK_OVERFLOW));
    assert_eq!(admit(16, false, false), Err(abi::STATUS_INVALID_PARAMETER));
    assert_eq!(admit(16, true, true), Err(abi::STATUS_INVALID_PARAMETER));
    assert_eq!(admit(abi::MAX_ARGS + 1, true, true), Err(abi::STATUS_INVALID_PARAMETER));
}
