//! Raw Wine class and window entry points.

use super::*;
use super::create_abi;

macro_rules! wine_window_diag {
    ($($body:tt)*) => {
        { $($body)* }
    };
}

#[path = "raw_class/register.rs"]
mod register;
pub(super) use register::register_class;

/// Both ordinal entries reach this with the same normalized argument array.
/// # C: O(N_process_gui_states + N_classes + N_windows) plus bounded usercopy
pub(super) fn create_window_descriptor(values: &[u64; 17]) -> u64 {
    let args = SyscallArgs { a0: values[0], a1: values[1], a2: values[2], a3: values[3], a4: values[4], a5: values[5] };
    create_window_with(args, |index| values.get(index).copied().map(|value| create_abi::argument(index, value)))
}

/// The whole creation decision, over an argument reader so a hosted harness
/// can drive it with the same faulting slots the dispatcher sees. A NULL
/// answer from a reject arm names its reason in the thread's LastError; a
/// creation lifecycle that answers NULL (hook or WM_NCCREATE veto) keeps the
/// error its own path left.
/// # C: O(N_process_gui_states + N_classes + N_windows) plus bounded usercopy
pub(super) fn create_window_with(args: SyscallArgs, read_arg: impl Fn(usize) -> Option<u64>) -> u64 {
    match create_or_reject(args, read_arg) {
        Ok(hwnd) => hwnd,
        Err(error) => { crate::nt_window::report_last_error(error); 0 }
    }
}

fn create_or_reject(args: SyscallArgs, read_arg: impl Fn(usize) -> Option<u64>) -> Result<u64, u32> {
    use super::create_error::*;
    // Creating a window resolves the desktop window first, and that is where
    // the reference registers the builtin classes; a control class named by
    // this very creation must already exist.
    super::builtin_classes::kernel::ensure_registered();
    // HWND failures are NULL; backend statuses never share the handle channel.
    // Per-creation argument trace: about 1.2 KB of console text per window,
    // which a dialog of fifty controls paid for in seconds (`04§4.0`).
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-PE-WINE-CREATE] a0="); klog::write_hex_u64(args.a0);
        klog::write_raw(b" a1="); klog::write_hex_u64(args.a1);
        klog::write_raw(b" a2="); klog::write_hex_u64(args.a2);
        klog::write_raw(b" a3="); klog::write_hex_u64(args.a3);
        klog::write_raw(b" a4="); klog::write_hex_u64(args.a4);
        klog::write_raw(b" a5="); klog::write_hex_u64(args.a5); klog::write_raw(b"\n");
        for index in 4..17 {
            klog::write_raw(b"[WINDOWS-PE-WINE-CREATE-ARG] i=");
            klog::write_hex_u64(index as u64); klog::write_raw(b" v=");
            match read_arg(index) {
                Some(value) => klog::write_hex_u64(value),
                None => klog::write_raw(b"<fault>"),
            }
            klog::write_raw(b"\n");
        }
    }
    let reject = |what: &'static [u8]| { klog::write_raw(b"[WINDOWS-PE-WINE-CREATE] reject="); klog::write_raw(what); klog::write_raw(b"\n"); ERROR_NOACCESS };
    let _version = read_arg(2).ok_or_else(|| reject(b"version"))?;
    let title_pointer = read_arg(3).ok_or_else(|| reject(b"title-arg"))?;
    let style = read_arg(4).ok_or_else(|| reject(b"style"))?;
    let x = read_arg(5).ok_or_else(|| reject(b"x"))?;
    let y = read_arg(6).ok_or_else(|| reject(b"y"))?;
    let width = read_arg(7).ok_or_else(|| reject(b"width"))?;
    let height = read_arg(8).ok_or_else(|| reject(b"height"))?;
    let parent = read_arg(9).ok_or_else(|| reject(b"parent"))?;
    let menu = read_arg(10).ok_or_else(|| reject(b"menu"))?;
    let (Some(class_instance), Some(create_params), Some(instance), Some(class_pointer)) =
        (read_arg(11), read_arg(12), read_arg(14), read_arg(15)) else { return Err(ERROR_NOACCESS); };
    // The parent is settled before the title is read, the coordinates are
    // fixed and any window exists: a child that names no parent creates nothing.
    let message_root = crate::nt_window::desktop::message_root_for_current().map(u64::from);
    let placement = super::create_menu::classify_parent(style as u32, parent, message_root);
    let (child_parent, owner) = match placement {
        super::create_menu::CreateParent::Child(parent) => (parent, 0),
        super::create_menu::CreateParent::TopLevel { owner } => (0, owner),
        super::create_menu::CreateParent::MessageOnly => (0, 0),
        super::create_menu::CreateParent::ChildWithoutParent => return Err(super::create_menu::ERROR_TLW_WITH_WSCHILD),
    };
    let Some(title) = read_optional_unicode_string(title_pointer) else {
        klog::write_raw(b"[WINDOWS-PE-WINE-CREATE] reject-title-pointer ptr=");
        klog::write_hex_u64(title_pointer); klog::write_raw(b"\n");
        return Err(ERROR_NOACCESS);
    };
    let title_buffer = if title_pointer == 0 { 0 } else {
        let address = title_pointer.checked_add(8).ok_or(ERROR_NOACCESS)?;
        uaccess::get_user_u64(address).map_err(|_| ERROR_NOACCESS)?
    };
    let coordinates = geometry::Coordinates { x: x as i32, y: y as i32,
        width: width as i32, height: height as i32 };
    // Neither placement failure exists in the reference, whose default
    // placement always answers; the creation still answers NULL with a reason.
    let (coordinates, show_command) = geometry::fix(style as u32, coordinates, create_context::defaults).map_err(|error| {
        klog::write_raw(match error {
            geometry::Error::MissingWorkArea => b"[WINDOWS-PE-WINE-CREATE] reject=missing-work-area\n",
            geometry::Error::Arithmetic => b"[WINDOWS-PE-WINE-CREATE] reject=default-arithmetic\n",
        });
        ERROR_INVALID_PARAMETER
    })?;
    let hwnd = if args.a1 <= u16::MAX as u64 {
        crate::nt_window::create_class_window_by_atom_for_current(args.a1 as u16, child_parent, owner)
    } else {
        let Some(class) = read_unicode_string(args.a1) else {
            klog::write_raw(b"[WINDOWS-PE-WINE-CREATE] reject=class-pointer ptr=");
            klog::write_hex_u64(args.a1); klog::write_raw(b"\n");
            return Err(ERROR_NOACCESS);
        };
        crate::nt_window::create_class_window_for_current(&class, child_parent, owner)
    }.map_err(|error| {
        wine_window_diag! { klog::write_raw(b"[WINDOWS-PE-WINE-WINDOW] reject-class class="); klog::write_hex_u64(args.a1); klog::write_raw(b" parent="); klog::write_hex_u64(parent); klog::write_raw(b"\n"); }
        window_error(error)
    })?;
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-PE-WINE-CREATE] class-result="); klog::write_hex_u64(hwnd); klog::write_raw(b"\n");
        // Who made which window: creating process, styles, parent/owner, class and placement.
        klog::write_raw(b"[WINDOWS-CREATE-WHO] hwnd="); klog::write_hex_u64(hwnd);
        klog::write_raw(b" pid="); klog::write_hex_u64(sched::live::current().map_or(0, |task| u64::from(task.tgid.load(core::sync::atomic::Ordering::Acquire))));
        klog::write_raw(b" style="); klog::write_hex_u64(style); klog::write_raw(b" ex="); klog::write_hex_u64(args.a0);
        klog::write_raw(b" parent="); klog::write_hex_u64(parent); klog::write_raw(b" owner="); klog::write_hex_u64(owner);
        klog::write_raw(b" rect="); for value in [x, y, width, height] { klog::write_hex_u64(value as u32 as u64); klog::write_raw(b","); }
        klog::write_raw(b" class=");
        if args.a1 <= u16::MAX as u64 { klog::write_raw(b"#"); klog::write_hex_u64(args.a1); }
        else if let Some(name) = read_unicode_string(args.a1) {
            let mut ascii = [0u8; 48];
            let len = name.len().min(ascii.len());
            for (slot, unit) in ascii.iter_mut().zip(&name[..len]) { *slot = if (0x20..0x7f).contains(unit) { *unit as u8 } else { b'?' }; }
            klog::write_raw(&ascii[..len]);
        }
        klog::write_raw(b"\n");
    }
    let ansi = read_arg(16).unwrap_or(0) as u32 != 0;
    // The CREATESTRUCT and the record both carry the fitted window edge.
    let ex_style = ipc::win32_window::fix_ex_style(style as u32, args.a0 as u32);
    if crate::nt_window::set_creation_metadata_current(hwnd, style as u32, ex_style, owner, if instance != 0 { instance } else { class_instance }, ansi).is_err()
        || placement == super::create_menu::CreateParent::MessageOnly && crate::nt_window::set_message_only_current(hwnd).is_err() {
        // Parent, owner and class were validated by the creation itself, so
        // what is left is the new window itself having gone.
        klog::write_raw(b"[WINDOWS-PE-WINE-WINDOW] reject-metadata hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" style=");
        klog::write_hex_u64(style);
        klog::write_raw(b" parent=");
        klog::write_hex_u64(parent);
        klog::write_raw(b"\n");
        let _ = destroy_window(hwnd); return Err(ERROR_INVALID_WINDOW_HANDLE);
    }
    // The style, not the value, decides what this argument is: a child's is
    // its control identifier and is never looked up as a menu handle.
    let menu_failure = match super::create_menu::classify_create_menu(style as u32, menu) {
        super::create_menu::CreateMenuValue::None => None,
        super::create_menu::CreateMenuValue::ChildControlId(id) =>
            crate::nt_window::set_control_id_for_current(hwnd, id).is_err().then_some(ERROR_INVALID_WINDOW_HANDLE),
        super::create_menu::CreateMenuValue::MenuHandle(handle) => u32::try_from(handle)
            .map_or(true, |handle| crate::nt_window::set_window_menu_for_current(hwnd, Some(handle)).is_err())
            .then_some(ERROR_INVALID_MENU_HANDLE),
    };
    if let Some(error) = menu_failure {
        let _ = destroy_window(hwnd);
        wine_window_diag! { klog::write_raw(b"[WINDOWS-PE-WINE-WINDOW] reject-menu hwnd="); klog::write_hex_u64(hwnd); klog::write_raw(b" menu="); klog::write_hex_u64(menu); klog::write_raw(b"\n"); }
        return Err(error);
    }
    if crate::nt_window::set_window_text_for_current(hwnd, &title).is_err() {
        let _ = destroy_window(hwnd);
        wine_window_diag! { klog::write_raw(b"[WINDOWS-PE-WINE-WINDOW] reject-title hwnd="); klog::write_hex_u64(hwnd); klog::write_raw(b"\n"); }
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    }
    let rect = geometry::rect(coordinates);
    let status = crate::nt_window::dispatch(NtCall { service: NtService::SetWindowRectValues,
        args: SyscallArgs { a0: hwnd, a1: rect.left as u64, a2: rect.top as u64,
            a3: rect.right as u64, a4: rect.bottom as u64, a5: 0 } }).unwrap_or(STATUS_INVALID_PARAMETER);
    if status != STATUS_SUCCESS {
        let _ = destroy_window(hwnd);
        wine_window_diag! { klog::write_raw(b"[WINDOWS-PE-WINE-WINDOW] reject-rect hwnd="); klog::write_hex_u64(hwnd); klog::write_raw(b" status="); klog::write_hex_u64(status); klog::write_raw(b"\n"); }
        return Err(crate::nt_status_dos::nt_status_to_dos_error(status as u32));
    }
    Ok(crate::nt_window::create_window_for_current(hwnd, crate::nt_window::CreateStructArgs {
        lp_create_params: create_params, instance: if instance != 0 { instance } else { class_instance },
        menu, parent, cy: coordinates.height, cx: coordinates.width, y: coordinates.y, x: coordinates.x,
        style: style as i32, name: title_buffer, class: class_pointer, ex_style,
    }, crate::nt_window::CreateReturnConvention::RawHandle, show_command as u32))
}

fn destroy_window(hwnd: u64) -> u64 {
    crate::nt_window::dispatch(NtCall { service: NtService::DestroyWindow, args: SyscallArgs { a0: hwnd, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 } }).unwrap_or(STATUS_INVALID_PARAMETER)
}
