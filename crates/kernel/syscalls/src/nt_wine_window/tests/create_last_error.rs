//! Every NULL creation reject arm names its LastError exactly once; success
//! and a lifecycle veto leave the caller's LastError untouched.
use super::*;
use ipc::win32_window::WindowError;
const CHILD: u64 = 0x4000_0000;
const POPUP: u64 = 0x8000_0000;

fn errors() -> Vec<u32> { STATE.with(|s| s.borrow().last_errors.clone()) }

#[test]
fn child_without_parent_is_tlw_with_wschild_before_any_window_exists() {
    let mut args = input(); args.a4 = CHILD;
    assert_eq!(create_window(args), 0);
    assert_eq!(errors(), [create_error::ERROR_TLW_WITH_WSCHILD]);
    STATE.with(|s| { let s = s.borrow(); assert!(s.class.is_none()); assert_eq!(s.destroyed, 0); });
    // A popup needs no parent.
    let mut args = input(); args.a4 = CHILD | POPUP;
    assert_eq!(create_window(args), 42);
    assert!(errors().is_empty());
}

#[test]
fn canonical_owner_rejections_name_handle_class_or_memory() {
    for (error, expected) in [
        (WindowError::InvalidParent, create_error::ERROR_INVALID_WINDOW_HANDLE),
        (WindowError::NoSuchClass, create_error::ERROR_CANNOT_FIND_WND_CLASS),
        (WindowError::NoMemory, create_error::ERROR_NOT_ENOUGH_MEMORY),
    ] {
        let args = input(); STATE.with(|s| s.borrow_mut().class_error = Some(error));
        assert_eq!(create_window(args), 0, "{error:?}");
        assert_eq!(errors(), [expected], "{error:?}");
        STATE.with(|s| assert_eq!(s.borrow().destroyed, 0, "{error:?}"));
    }
}

#[test]
fn a_top_level_owner_reaches_the_canonical_creation_for_validation() {
    let mut args = input(); args.a4 = POPUP;
    STATE.with(|s| s.borrow_mut().stack[9] = 9);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| { let s = s.borrow(); assert_eq!(s.class, Some((21, 0))); assert_eq!(s.class_owner, Some(9)); });
    let mut args = input(); args.a4 = CHILD;
    STATE.with(|s| s.borrow_mut().stack[9] = 9);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| { let s = s.borrow(); assert_eq!(s.class, Some((21, 9))); assert_eq!(s.class_owner, Some(0)); });
}

#[test]
fn unreadable_arguments_and_strings_are_noaccess() {
    for index in [6, 7, 8, 9, 10, 11, 12, 14, 15] {
        let args = input(); STATE.with(|s| s.borrow_mut().fault = Some(index));
        assert_eq!(create_window(args), 0, "slot {index}");
        assert_eq!(errors(), [create_error::ERROR_NOACCESS], "slot {index}");
    }
    let mut args = input(); args.a3 = 0x100000001;
    assert_eq!(create_window(args), 0);
    assert_eq!(errors(), [create_error::ERROR_NOACCESS]);
    let mut args = input(); args.a1 = 0x7ffe4ba0a000;
    assert_eq!(create_window(args), 0);
    assert_eq!(errors(), [create_error::ERROR_NOACCESS]);
    STATE.with(|s| assert!(s.borrow().class.is_none()));
}

#[test]
fn post_creation_rejects_destroy_the_window_and_name_their_reason() {
    for phase in 0..4 {
        let args = input(); STATE.with(|s| { let mut s = s.borrow_mut(); match phase {
            0 => s.fail_metadata = true, 1 => { s.fail_menu = true; s.stack[10] = 1; },
            2 => s.fail_title = true, _ => s.fail_rect = true,
        } });
        assert_eq!(create_window(args), 0, "phase {phase}");
        let expected = [create_error::ERROR_INVALID_WINDOW_HANDLE, create_error::ERROR_INVALID_MENU_HANDLE,
            create_error::ERROR_NOT_ENOUGH_MEMORY, create_error::ERROR_INVALID_PARAMETER][phase];
        assert_eq!(errors(), [expected], "phase {phase}");
        STATE.with(|s| assert_eq!(s.borrow().destroyed, 1, "phase {phase}"));
    }
    // A full-width menu word is no menu handle either.
    let args = input(); STATE.with(|s| s.borrow_mut().stack[10] = 0x1_0000_0001);
    assert_eq!(create_window(args), 0);
    assert_eq!(errors(), [create_error::ERROR_INVALID_MENU_HANDLE]);
}

#[test]
fn success_and_lifecycle_veto_keep_the_callers_last_error() {
    let args = input();
    assert_eq!(create_window(args), 42);
    assert!(errors().is_empty());
    let args = input(); STATE.with(|s| s.borrow_mut().lifecycle_result = Some(0));
    assert_eq!(create_window(args), 0);
    assert!(errors().is_empty());
}
