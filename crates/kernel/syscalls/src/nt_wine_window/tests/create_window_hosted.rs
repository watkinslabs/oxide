//! Standalone hosted execution of the production raw window adapter.
//! Signature verified against Fedora-prepared Wine 10.20 include/ntuser.h;
//! DWORD/INT padding and NULL HWND failures are independent of NTSTATUS.
#![allow(dead_code)]
extern crate alloc;

use std::cell::RefCell;
#[path = "../geometry.rs"] mod geometry;
#[path = "../metrics.rs"] mod metrics;
#[path = "../create_context.rs"] mod create_context_contract;
#[path = "../../nt_window/create_lifecycle.rs"] mod create_lifecycle;
const STATUS_INVALID_PARAMETER: u64 = 0xc000000d;
const STATUS_SUCCESS: u64 = 0;
#[derive(Clone, Copy, Default)]
struct SyscallArgs { a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64 }
enum NtService { SetWindowRectValues, DestroyWindow }
struct NtCall { service: NtService, args: SyscallArgs }
#[derive(Default)]
struct State {
    stack: [u64; 17], fault: Option<usize>, reads: Vec<usize>, rect: Option<[i32; 4]>,
    class: Option<(u16, u64)>, menu: Option<u32>, destroyed: usize,
    fail_class: bool, fail_title: bool, fail_menu: bool, fail_rect: bool,
    hwnd: u64,
    placement: geometry::Defaults,
    creation: Option<create_lifecycle::CreateStructArgs>,
    lifecycle_result: Option<u64>,
    lifecycle_enabled: bool,
    lifecycle_calls: usize,
    metadata: Option<(u64, u32, u32, u64)>, control_id: Option<(u64, u64)>,
    registered: Option<(Vec<u16>, u64, i32)>, wndclass: u64, extra: i32,
    registered_unicode: Option<bool>, instance: Option<u64>, creation_ansi: Option<bool>,
    class_style: u32, class_extra: i32, class_module: u64, class_icon: u64, class_icon_sm: u64,
    class_cursor: u64, class_background: u64, registered_style: Option<u32>, registered_background: Option<u64>,
    /// Every remaining WNDCLASSEXW field the registration entry hands over.
    registered_class_extra: Option<i32>, registered_icons: Option<(u64, u64)>,
    registered_cursor: Option<u64>, registered_module: Option<u64>, registered_builtin: Option<bool>,
    user_reads: Vec<u64>,
    ensured_builtins: usize,
    last_error: Option<u32>,
    /// Canonical-owner rejection the class creation answers, and the owner it was handed.
    class_error: Option<ipc::win32_window::WindowError>, class_owner: Option<u64>,
    /// Every LastError the creation path wrote, in order.
    last_errors: Vec<u32>,
    fail_metadata: bool,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
mod create_context {
    pub fn defaults() -> super::geometry::Defaults { super::STATE.with(|s| s.borrow().placement) }
}
/// Console bytes the creation path wrote: what the serial console charges for.
mod klog {
    use std::cell::Cell;
    thread_local! { pub static BYTES: Cell<usize> = const { Cell::new(0) }; }
    pub fn write_raw(bytes: &[u8]) { BYTES.with(|n| n.set(n.get() + bytes.len())); }
    pub fn write_hex_u64(_: u64) { BYTES.with(|n| n.set(n.get() + 16)); }
}
mod uaccess {
    use ipc::win32_window::class_info_abi as abi;
    /// The caller's WNDCLASSEXW, assembled from the fields the test set.
    pub fn copy_from_user(destination: &mut [u8], address: u64) -> Result<(), ()> {
        super::STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.user_reads.push(address);
            if address != s.wndclass || destination.len() != abi::BYTES { return Err(()); }
            let mut raw = [0u8; abi::BYTES];
            let mut word = |offset: usize, value: u32| raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            word(abi::SIZE, abi::BYTES as u32);
            word(abi::STYLE, s.class_style);
            word(abi::CLS_EXTRA, s.class_extra as u32);
            word(abi::WND_EXTRA, s.extra as u32);
            let mut quad = |offset: usize, value: u64| raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            quad(abi::WNDPROC, 0x1400042c0);
            quad(abi::INSTANCE, s.class_module);
            quad(abi::ICON, s.class_icon);
            quad(abi::CURSOR, s.class_cursor);
            quad(abi::BACKGROUND, s.class_background);
            quad(abi::ICON_SM, s.class_icon_sm);
            destination.copy_from_slice(&raw);
            Ok(())
        })
    }
    pub fn get_user_u64(_: u64) -> Result<u64, ()> { Ok(0x1400042c0) }
}
/// The one status this fixture's rect step answers.
mod nt_status_dos {
    pub fn nt_status_to_dos_error(status: u32) -> u32 { assert_eq!(status as u64, super::STATUS_INVALID_PARAMETER); 87 }
}
mod nt_dispatch {
    pub fn stack_argument(index: usize) -> Option<u64> {
        super::STATE.with(|s| { let mut s = s.borrow_mut(); s.reads.push(index);
            if s.fault == Some(index) { None } else { Some(s.stack[index]) } })
    }
}
fn read_unicode_string(pointer: u64) -> Option<Vec<u16>> {
    (pointer == 0x7ffe4ba0a3d0).then_some(vec![78])
}
fn read_counted_length(_pointer: u64) -> Option<usize> { None }
fn read_optional_unicode_string(pointer: u64) -> Option<Vec<u16>> {
    (pointer == 0x7ffe4ba0a3f0 || pointer == 0).then_some(vec![78])
}
mod builtin_classes {
    pub mod kernel {
        /// The registration the creation path triggers; counted, not performed.
        pub fn ensure_registered() { super::super::STATE.with(|s| s.borrow_mut().ensured_builtins += 1); }
    }
}
mod nt_window {
    use super::*;
    // No message-only creation in these cases: the root is absent and
    // marking a window message-only is never reached.
    pub mod desktop { pub fn message_root_for_current() -> Option<u32> { None } }
    pub fn set_message_only_current(_: u64) -> Result<(), ()> { panic!("message-only creation not covered by this fixture") }
    pub(crate) use create_lifecycle::CreateStructArgs;
    pub enum CreateReturnConvention { RawHandle }
    /// The error the caller reads back from its thread environment block.
    pub fn report_last_error(error: u32) { STATE.with(|s| { let mut s = s.borrow_mut(); s.last_error = Some(error); s.last_errors.push(error); }); }
    pub fn create_window_for_current(hwnd: u64, params: CreateStructArgs, _: CreateReturnConvention, _show: u32) -> u64 {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.lifecycle_calls += 1;
            if !s.lifecycle_enabled { return hwnd; }
            assert_eq!(s.instance, Some(params.instance));
            s.creation = Some(params);
            let result = s.lifecycle_result.unwrap_or(hwnd);
            if result == 0 { s.destroyed += 1; }
            result
        })
    }
    /// The whole registration the entry hands to the canonical class owner.
    pub fn register_class_desc_for_current(desc: ipc::win32_window::ClassRegistration<'_>) -> Result<u64, ipc::win32_window::WindowError> {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.registered = Some((desc.name.to_vec(), desc.wndproc, desc.cb_wnd_extra));
            s.registered_unicode = Some(desc.unicode);
            s.registered_style = Some(desc.style);
            s.registered_background = Some(desc.background);
            s.registered_class_extra = Some(desc.cb_cls_extra);
            s.registered_icons = Some((desc.icon, desc.icon_sm));
            s.registered_cursor = Some(desc.cursor);
            s.registered_module = Some(desc.module);
            s.registered_builtin = Some(desc.builtin);
        });
        Ok(21)
    }
    pub fn set_creation_metadata_current(hwnd: u64, style: u32, ex_style: u32, owner: u64, instance: u64, ansi: bool) -> Result<(), ()> {
        STATE.with(|s| s.borrow_mut().instance = Some(instance));
        STATE.with(|s| s.borrow_mut().creation_ansi = Some(ansi));
        STATE.with(|s| s.borrow_mut().metadata = Some((hwnd, style, ex_style, owner)));
        STATE.with(|s| if s.borrow().fail_metadata { Err(()) } else { Ok(()) })
    }
    pub fn set_control_id_for_current(hwnd: u64, id: u64) -> Result<(), ()> {
        STATE.with(|s| s.borrow_mut().control_id = Some((hwnd, id))); Ok(())
    }
    pub fn create_class_window_by_atom_for_current(atom: u16, parent: u64, owner: u64) -> Result<u64, ipc::win32_window::WindowError> {
        STATE.with(|s| { let mut s = s.borrow_mut(); s.class = Some((atom, parent)); s.class_owner = Some(owner);
            match s.class_error { Some(error) => Err(error), None if s.fail_class => Err(ipc::win32_window::WindowError::NoSuchClass), None => Ok(s.hwnd) } })
    }
    pub fn create_class_window_for_current(_: &[u16], parent: u64, owner: u64) -> Result<u64, ipc::win32_window::WindowError> {
        create_class_window_by_atom_for_current(21, parent, owner)
    }
    pub fn set_window_menu_for_current(_: u64, menu: Option<u32>) -> Result<(), ()> {
        STATE.with(|s| { let mut s = s.borrow_mut(); s.menu = menu;
            if s.fail_menu { Err(()) } else { Ok(()) } })
    }
    pub fn set_window_text_for_current(_: u64, _: &[u16]) -> Result<(), ()> {
        STATE.with(|s| if s.borrow().fail_title { Err(()) } else { Ok(()) })
    }
    pub fn dispatch(call: NtCall) -> Option<u64> {
        STATE.with(|s| { let mut s = s.borrow_mut(); match call.service {
            NtService::DestroyWindow => { s.destroyed += 1; Some(0) }
            NtService::SetWindowRectValues => {
                s.rect = Some([call.args.a1 as i32, call.args.a2 as i32, call.args.a3 as i32, call.args.a4 as i32]);
                Some(if s.fail_rect { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS })
            }
        } })
    }
}
#[path = "../create_menu.rs"] mod create_menu;
#[path = "../create_error.rs"] mod create_error;
#[path = "../raw_class.rs"] mod raw_class;

/// Drive the production creation decision the way the dispatcher does: the
/// first six values from the syscall registers, the tail from the stack, any
/// of which can fault.
fn create_window(args: SyscallArgs) -> u64 {
    raw_class::create_window_with(args, |index| match index {
        0 => Some(args.a0), 1 => Some(args.a1), 2 => Some(args.a2),
        3 => Some(args.a3), 4 => Some(args.a4), 5 => Some(args.a5),
        _ => nt_dispatch::stack_argument(index),
    })
}
#[path = "../create_abi.rs"] mod create_abi;

fn input() -> SyscallArgs {
    STATE.with(|s| { let mut s = s.borrow_mut(); *s = State::default();
        s.lifecycle_enabled = true;
        s.hwnd = 42; s.stack[6] = 20; s.stack[7] = 640; s.stack[8] = 480; });
    SyscallArgs { a1: 0x7ffe4ba0a3d0, a3: 0x7ffe4ba0a3f0, a4: 0xcf0000, a5: 10, ..Default::default() }
}

#[test]
fn production_create_enters_lifecycle_with_windows_payload_and_preserves_pending() {
    let args = input();
    STATE.with(|s| { let mut s = s.borrow_mut();
        s.stack[11] = 0x140000000; s.stack[12] = 0x7ffe12340000;
        s.stack[14] = 0x180000000; s.stack[15] = 0x140008840;
        s.lifecycle_result = Some(0x103);
    });
    assert_eq!(create_window(args), 0x103);
    STATE.with(|s| {
        let s = s.borrow();
        let created = s.creation.expect("canonical create lifecycle must be called");
        assert_eq!(created.instance, 0x180000000);
        assert_eq!(created.lp_create_params, 0x7ffe12340000);
        assert_eq!(created.class, 0x140008840);
        assert_eq!(created.name, 0x1400042c0);
        assert_ne!(created.name, args.a3, "CREATESTRUCT name is the string buffer, not its descriptor");
        assert_eq!((created.x, created.y, created.cx, created.cy), (10, 20, 640, 480));
        // Slot 13 is the creation flags word, which no decision here consumes.
        assert!((6..=12).chain(14..=16).all(|index| s.reads.contains(&index)), "production hook must consume every stack-backed tail slot it decides on");
    });
}

#[test]
fn zero_child_status_bar_style_is_accepted_by_raw_create_path() {
    let mut args = input();
    args.a4 = 0x4000_0000; // WS_CHILD; zero coordinates are valid for the child path.
    STATE.with(|s| s.borrow_mut().stack[9] = 7);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.class, Some((21, 7)));
        assert_eq!(s.rect, Some([10, 20, 650, 500]));
        assert_eq!(s.lifecycle_calls, 1);
    });
}

/// A child naming no parent is refused with the top-level-child error before
/// any window, coordinate fix or title read: nothing reaches the display, so
/// no create can be refused there.
#[test]
fn a_child_without_a_parent_creates_nothing_and_reports_tlw_with_wschild() {
    for style in [0x4000_0000u64, 0x5000_0000] { // WS_CHILD, WS_CHILD | WS_VISIBLE
        let mut args = input(); args.a4 = style;
        STATE.with(|s| s.borrow_mut().stack[9] = 0);
        assert_eq!(create_window(args), 0, "style {style:#x}");
        STATE.with(|s| { let s = s.borrow();
            assert_eq!(s.last_error, Some(create_menu::ERROR_TLW_WITH_WSCHILD));
            assert!(s.class.is_none(), "no window may be allocated");
            assert_eq!((s.lifecycle_calls, s.destroyed), (0, 0));
            assert!(s.rect.is_none() && s.metadata.is_none());
        });
    }
    // A popup child and a parented child are unaffected.
    for (style, parent) in [(0xc000_0000u64, 0u64), (0x4000_0000, 7)] {
        let mut args = input(); args.a4 = style;
        STATE.with(|s| s.borrow_mut().stack[9] = parent);
        assert_eq!(create_window(args), 42, "style {style:#x}");
        STATE.with(|s| assert_eq!(s.borrow().last_error, None));
    }
}

#[test]
fn raw_lifecycle_failure_returns_null_and_rolls_back_created_window() {
    let args = input();
    STATE.with(|s| s.borrow_mut().lifecycle_result = Some(0));
    assert_eq!(create_window(args), 0);
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.lifecycle_calls, 1);
        assert!(s.creation.is_some());
        assert_eq!(s.destroyed, 1);
    });
}

#[test]
fn negative_control_without_lifecycle_hook_is_not_an_accepted_create() {
    let args = input();
    STATE.with(|s| s.borrow_mut().lifecycle_enabled = false);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.lifecycle_calls, 1);
        assert!(s.creation.is_none(), "removing the production hook must remove lifecycle acceptance");
    });
}

#[test]
fn null_instance_uses_class_instance_for_create_callback() {
    let args = input();
    STATE.with(|s| s.borrow_mut().stack[11] = 0x140000000);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| assert_eq!(s.borrow().creation.unwrap().instance, 0x140000000));
}

#[test]
fn unreadable_create_payload_does_not_allocate_a_window() {
    for index in [11, 12, 14, 15] {
        let args = input();
        STATE.with(|s| s.borrow_mut().fault = Some(index));
        assert_eq!(create_window(args), 0);
        STATE.with(|s| { let s = s.borrow(); assert!(s.class.is_none()); assert!(s.creation.is_none()); });
    }
}

#[test]
fn descriptor_create_uses_the_same_lifecycle_without_reading_raw_stack() {
    let args = input();
    let mut values = STATE.with(|s| s.borrow().stack);
    values[..6].copy_from_slice(&[args.a0, args.a1, args.a2, args.a3, args.a4, args.a5]);
    values[12] = 0x123456789abcdef0;
    STATE.with(|s| s.borrow_mut().fault = Some(6));
    assert_eq!(raw_class::create_window_descriptor(&values), 42);
    STATE.with(|s| {
        let s = s.borrow();
        assert!(s.reads.is_empty());
        assert_eq!(s.creation.unwrap().lp_create_params, values[12]);
        assert_eq!(s.rect, Some([10, 20, 650, 500]));
    });
}

#[test]
fn scalar_slots_ignore_padding_but_pointers_and_handles_do_not() {
    for index in 0..17 {
        let raw = 0x7fa680000000;
        let expected = match index { 0 | 4 | 13 => 0x80000000,
            5..=8 | 16 => 0xffffffff80000000, _ => raw };
        assert_eq!(create_abi::argument(index, raw), expected, "slot {index}");
    }
}

#[test]
fn production_adapter_preserves_negative_coordinates_and_ignores_upper_padding() {
    let mut args = input();
    args.a5 = 0x7fa6fffffff6;
    args.a4 |= 0x7fa600000000;
    STATE.with(|s| { let mut s = s.borrow_mut(); for i in 6..=8 { s.stack[i] |= 0x7fa600000000; } });
    assert_eq!(create_window(args), 42);
    STATE.with(|s| assert_eq!(s.borrow().rect, Some([-10, 20, 630, 500])));
}

#[test]
fn atom_and_full_width_parent_reach_the_canonical_owner() {
    let mut args = input(); args.a1 = 21;
    STATE.with(|s| s.borrow_mut().stack[9] = 0xffffffffffffffff);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| { let s = s.borrow();
        assert_eq!(s.class, Some((21, 0)));
        // WS_OVERLAPPEDWINDOW: the fitted exstyle carries the window edge.
        assert_eq!(s.metadata, Some((42, args.a4 as u32, 0x100, u64::MAX)));
        assert_eq!(s.creation.unwrap().parent, u64::MAX);
        assert_eq!(s.creation_ansi, Some(false));
    });
}

#[test]
fn the_creating_calls_flavour_reaches_the_creation_metadata() {
    // The last argument says whether the call came through the ANSI entry; a
    // window of a builtin class takes that flavour from it.
    let args = input(); STATE.with(|s| s.borrow_mut().stack[16] = 1);
    assert_eq!(create_window(args), 42);
    STATE.with(|s| assert_eq!(s.borrow().creation_ansi, Some(true)));
}

#[test]
fn full_width_menu_is_not_silently_truncated() {
    let args = input(); STATE.with(|s| s.borrow_mut().stack[10] = 0x100000001);
    assert_eq!(create_window(args), 0);
    STATE.with(|s| assert_eq!(s.borrow().destroyed, 1));
}

#[test]
fn backend_failures_return_null_and_destroy_only_created_windows() {
    for phase in 0..4 {
        let args = input(); STATE.with(|s| { let mut s = s.borrow_mut(); match phase {
            0 => s.fail_class = true, 1 => s.fail_title = true,
            2 => { s.fail_menu = true; s.stack[10] = 1; }, _ => s.fail_rect = true,
        } });
        assert_eq!(create_window(args), 0, "phase {phase}");
        STATE.with(|s| assert_eq!(s.borrow().destroyed, usize::from(phase != 0)));
    }
}

#[test]
fn required_stack_faults_return_null_before_window_creation() {
    for index in 6..=10 {
        let args = input(); STATE.with(|s| s.borrow_mut().fault = Some(index));
        assert_eq!(create_window(args), 0);
        STATE.with(|s| assert!(s.borrow().class.is_none()));
    }
}

#[test]
fn malformed_title_returns_null_before_window_creation() {
    let mut args = input(); args.a3 = 0x100000001;
    assert_eq!(create_window(args), 0);
    STATE.with(|s| assert!(s.borrow().class.is_none()));
}

#[test]
fn canonical_u32_handle_is_not_reinterpreted_as_ntstatus() {
    let args = input(); STATE.with(|s| s.borrow_mut().hwnd = STATUS_INVALID_PARAMETER);
    assert_eq!(create_window(args), STATUS_INVALID_PARAMETER);
    STATE.with(|s| assert_eq!(s.borrow().rect, Some([10, 20, 650, 500])));
}

#[test]
fn creating_a_window_registers_the_builtin_classes_first() {
    STATE.with(|s| s.borrow_mut().ensured_builtins = 0);
    let args = input();
    assert_ne!(create_window(args), 0);
    STATE.with(|s| assert_eq!(s.borrow().ensured_builtins, 1));
    // A creation that answers NULL still resolved the desktop window, so the
    // classes are registered before anything can fail.
    let args = input();
    STATE.with(|s| s.borrow_mut().fail_class = true);
    assert_eq!(create_window(args), 0);
    STATE.with(|s| assert_eq!(s.borrow().ensured_builtins, 1));
}

/// A successful creation costs the console nothing unless `debug-wintrace` is
/// built in. Measured on the serial console: about 20 us of guest CPU per byte,
/// and the per-creation trace was about 1.2 KB, so the Open dialog's fifty-odd
/// controls spent over a second in it before its first frame.
#[test]
fn successful_creation_writes_no_console_text_without_the_trace_feature() {
    let args = input();
    klog::BYTES.with(|n| n.set(0));
    assert_ne!(create_window(args), 0);
    let bytes = klog::BYTES.with(|n| n.get());
    if cfg!(feature = "debug-wintrace") { assert!(bytes > 1000, "trace build lost the creation trace: {bytes}"); }
    else { assert_eq!(bytes, 0, "a default build wrote {bytes} console bytes for one successful creation"); }
}

#[path = "create_geometry.rs"] mod create_geometry;
#[path = "create_metadata_hosted.rs"] mod create_metadata_hosted;
#[path = "create_last_error.rs"] mod create_last_error;

/// The CREATESTRUCT and the window record take the creation's fitted extended
/// style: a dialog or thick frame without a static edge gains the window
/// edge, any other frame loses it.
#[test]
fn creation_fits_the_window_edge_before_the_record_and_createstruct() {
    const WS_EX_WINDOWEDGE: u32 = 0x100;
    const WS_EX_STATICEDGE: u32 = 0x2_0000;
    for (style, ex, parent, fitted) in [
        (0x00cf_0000u64, 0u64, 0u64, WS_EX_WINDOWEDGE),              // WS_OVERLAPPEDWINDOW
        (0x00cf_0000, WS_EX_STATICEDGE as u64, 0, WS_EX_STATICEDGE), // static edge suppresses it
        (0x5000_0000, WS_EX_WINDOWEDGE as u64, 7, 0),                // frameless child drops it
    ] {
        let mut args = input(); args.a4 = style; args.a0 = ex;
        STATE.with(|s| s.borrow_mut().stack[9] = parent);
        assert_eq!(create_window(args), 42, "style {style:#x}");
        STATE.with(|s| { let s = s.borrow();
            assert_eq!(s.metadata.map(|m| m.2), Some(fitted), "record exstyle for {style:#x}/{ex:#x}");
            assert_eq!(s.creation.map(|c| c.ex_style), Some(fitted), "CREATESTRUCT exstyle for {style:#x}/{ex:#x}");
        });
    }
}
