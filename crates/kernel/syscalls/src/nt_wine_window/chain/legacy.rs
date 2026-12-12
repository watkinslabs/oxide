//! The code-selected tail of the chain: ordinals whose work is written here
//! rather than owned by a family router. One body per ordinal, shared by both
//! entries; the two entries previously carried separate, divergent copies.
use super::super::super::*;
use super::Args;

/// # C: O(1) dispatch plus the selected ordinal's own cost
pub(super) fn route(ordinal: u64, a: &Args) -> Option<u64> {
    use super::super::tail::Legacy;
    let native = |service: NtService, args: SyscallArgs| crate::nt_window::dispatch(NtCall { service, args }).unwrap_or(STATUS_INVALID_PARAMETER);
    let gdi = |service: NtService, args: SyscallArgs| crate::nt_gdi::dispatch(NtCall { service, args }).unwrap_or(STATUS_INVALID_PARAMETER);
    let registers = SyscallArgs { a0: a[0], a1: a[1], a2: a[2], a3: a[3], a4: a[4], a5: a[5] };
    Some(match Legacy::decode(ordinal)? {
        Legacy::DispatchMessage => raw_callback::dispatch_message(a[0]),
        Legacy::TranslateMessage => translate_raw_message(a[0]),
        Legacy::MessageCall => raw_callback::message_call(a),
        Legacy::GetClassName => get_class_name(a),
        Legacy::GetClassInfoEx => {
            let result = get_class_info_ex(a);
            #[cfg(feature = "debug-wintrace")] {
                klog::write_raw(b"[WINDOWS-PE-WINE-CLASS-INFO] result=");
                klog::write_hex_u64(result); klog::write_raw(b" instance=");
                klog::write_hex_u64(a[0]); klog::write_raw(b" name=");
                klog::write_hex_u64(a[1]); klog::write_raw(b" out=");
                klog::write_hex_u64(a[2]); klog::write_raw(b" menu-name=");
                klog::write_hex_u64(if a[2] == 0 { 0 } else { uaccess::get_user_u64(a[2] + 56).unwrap_or(u64::MAX) });
                klog::write_raw(b"\n");
            }
            result
        }
        Legacy::RegisterClassExWOW => raw_class::register_class(registers),
        Legacy::CreateWindowEx => raw_class::create_window_descriptor(a),
        Legacy::UnregisterClass => {
            let Some(name) = read_unicode_string(a[0]) else { return Some(0); };
            // The call hands back the client's own menu-name handle so the
            // caller can free it, and only once the class is gone: a refused
            // removal leaves the class holding the handle it was registered
            // with, and a caller that freed it would leave that dangling.
            let handed = class_menu_name(&name, a[1]);
            // A class another module registered is not this caller's to
            // remove, and the module argument is what says so.
            if let Err(error) = crate::nt_window::unregister_class_for_current(&name, a[1]) {
                crate::nt_window::report_last_error(crate::nt_wine_window::create_error::class_error(error));
                return Some(0);
            }
            if a[2] != 0 && uaccess::put_user_u64(a[2], handed).is_err() { return Some(0); }
            win_bool(STATUS_SUCCESS)
        }
        Legacy::RegisterWindowMessage => {
            let Some(name) = read_unicode_string(a[0]) else { return Some(0); };
            crate::nt_window::register_window_message_for_current(&name).map(u64::from).unwrap_or(0)
        }
        Legacy::OpenClipboard => crate::nt_window::open_clipboard_for_current(a[0]) as u64,
        Legacy::CloseClipboard => crate::nt_window::close_clipboard_for_current() as u64,
        Legacy::PostMessage => win_bool(native(NtService::PostMessage, SyscallArgs { a0: a[0], a1: a[1], a2: a[2], a3: a[3], a4: 0, a5: 0 })),
        Legacy::DestroyWindow => win_bool(native(NtService::DestroyWindow, SyscallArgs { a0: a[0], a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 })),
        Legacy::PeekMessage => crate::nt_window::retrieve_raw(NtCall { service: NtService::PeekMessage, args: registers }),
        Legacy::GetMessage => crate::nt_window::retrieve_raw(NtCall { service: NtService::GetMessage, args: registers }),
        Legacy::ShowWindow => crate::nt_window::show_window::show_for_current(a[0], a[1] as u32),
        Legacy::SetWindowPlacement => placement::set(a[0], a[1]),
        Legacy::GetWindowPlacement => placement::get(a[0], a[1]),
        Legacy::SetWindowPos => position::set(&[a[0], a[1], a[2], a[3], a[4], a[5], a[6]]),
        Legacy::MoveWindow => position::set(&position::move_window_args(&[a[0], a[1], a[2], a[3], a[4], a[5]])),
        Legacy::BeginPaint => begin_paint(a, native, gdi),
        Legacy::EndPaint => end_paint(a, native, gdi),
        Legacy::SetActiveWindow => crate::nt_window::activation::set_active_window_for_current(a[0]),
        Legacy::SetFocus => native(NtService::SetFocusWindow, SyscallArgs { a0: a[0], a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 }),
        Legacy::CreateMenu => crate::nt_window::create_menu_for_current(false),
        Legacy::CreatePopupMenu => crate::nt_window::create_menu_for_current(true),
        Legacy::DrawMenuBar => crate::nt_window::draw_menu_bar_for_current(a[0]),
        Legacy::DrawMenuBarTemp => draw_menu_bar_temp(a),
        Legacy::DeleteMenu => win_bool(crate::nt_window::delete_menu_item_for_current(a[0], a[1], a[2])),
        Legacy::RemoveMenu => win_bool(crate::nt_window::remove_menu_item_for_current(a[0], a[1], a[2])),
        Legacy::DestroyMenu => win_bool(crate::nt_window::destroy_menu_for_current(a[0])),
        Legacy::CheckMenuItem => crate::nt_window::check_menu_item_for_current(a[0], a[1], a[2]),
        Legacy::EnableMenuItem => crate::nt_window::enable_menu_item_for_current(a[0], a[1], a[2]),
        Legacy::SetMenu => win_bool(crate::nt_window::set_window_menu_for_current(a[0], (a[1] != 0).then_some(a[1] as u32)).map(|_| STATUS_SUCCESS).unwrap_or(STATUS_INVALID_PARAMETER)),
        Legacy::ThunkedMenuItemInfo => crate::nt_window::thunked_menu_item_info(a[0], a[1], a[2], a[3], a[4]),
        Legacy::GetMenuItemRect => menu_item_rect(a),
        Legacy::GetMenuBarInfo => menu_bar_info(a),
        Legacy::GetSystemDpiForProcess => {
            let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
            if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
            drm::primary_system_dpi() as u64
        }
        Legacy::InitializeClientPfnArrays => return Some(initialize_client_pfn_arrays(a)),
    })
}

/// # C: O(N_menu_items) plus bounded usercopy
fn menu_item_rect(a: &Args) -> u64 {
    let Some(rect) = crate::nt_window::menu_item_rect_for_current(a[0], a[1], a[2]) else { return 0; };
    let bytes = [rect.left.to_le_bytes(), rect.top.to_le_bytes(), rect.right.to_le_bytes(), rect.bottom.to_le_bytes()];
    let mut raw = [0u8; 16];
    for (index, field) in bytes.iter().enumerate() { raw[index * 4..index * 4 + 4].copy_from_slice(field); }
    if uaccess::copy_to_user(a[3], &raw).is_ok() { 1 } else { 0 }
}

/// `MENUBARINFO` for the window's own bar or one of its items.
/// # C: O(N_menu_items) plus bounded usercopy
fn menu_bar_info(a: &Args) -> u64 {
    const OBJID_MENU: u64 = 0xffff_ffff_ffff_fffd;
    const MENUBARINFO_BYTES: u32 = 48;
    if a[1] != OBJID_MENU || a[3] == 0 || uaccess::get_user_u32(a[3]).ok() != Some(MENUBARINFO_BYTES) { return 0; }
    let Some(menu) = crate::nt_window::window_menu_for_current(a[0]) else { return 0; };
    let Some(rect) = (if a[2] == 0 { crate::nt_window::menu_bar_rect_for_current(a[0]) }
        else { crate::nt_window::menu_item_rect_for_current(a[0], menu, a[2] - 1) }) else { return 0; };
    let mut raw = [0u8; MENUBARINFO_BYTES as usize];
    raw[0..4].copy_from_slice(&MENUBARINFO_BYTES.to_le_bytes());
    raw[8..12].copy_from_slice(&rect.left.to_le_bytes()); raw[12..16].copy_from_slice(&rect.top.to_le_bytes());
    raw[16..20].copy_from_slice(&rect.right.to_le_bytes()); raw[20..24].copy_from_slice(&rect.bottom.to_le_bytes());
    raw[24..32].copy_from_slice(&menu.to_le_bytes());
    if uaccess::copy_to_user(a[3], &raw).is_ok() { 1 } else { 0 }
}

/// Publish the client procedure tables and bind the GDI client.
/// # C: O(NTUSER_NB_PROCS + NTUSER_NB_WORKERS)
fn initialize_client_pfn_arrays(a: &Args) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    klog::write_raw(b"[WINDOWS-USER32-INIT] pfn-arrays a=");
    klog::write_hex_u64(a[0]); klog::write_raw(b" w=");
    klog::write_hex_u64(a[1]); klog::write_raw(b" workers=");
    klog::write_hex_u64(a[2]); klog::write_raw(b" module=");
    klog::write_hex_u64(a[3]); klog::write_raw(b"\n");
    if !cur.is_nt_personality() || a[0] == 0 || a[1] == 0 || a[2] == 0 || a[3] == 0 {
        klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=shape\n");
        return STATUS_INVALID_PARAMETER;
    }
    if !crate::nt_rtl::validate_nt_user_pfn_tables(a[0], a[1], a[2]) {
        klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=table\n");
        return STATUS_INVALID_PARAMETER;
    }
    // The builtin class procedures occupy the first window-procedure slots, so
    // a builtin handle resolves before the client allocates anything of its own.
    if !crate::nt_window::publish_builtin_winprocs_for_current(a[0], a[1]) {
        klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=winproc-table\n");
        return STATUS_INVALID_PARAMETER;
    }
    if crate::nt_gdi::initialize_client_for_current().is_err() {
        klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=gdi-client\n");
        return STATUS_INVALID_PARAMETER;
    }
    let mut module = cur.thread_group.nt_user_module.lock();
    if module.is_some() { klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=duplicate\n"); return STATUS_INVALID_PARAMETER; }
    *module = Some(a[3]);
    drop(module);
    // The reference registers the desktop and message-only window classes
    // when the procedure arrays are published and the rest when the thread's
    // desktop window comes up; retain the W array for that trigger.
    if !crate::nt_window::publish_client_procs_for_current(a[1]) {
        klog::write_raw(b"[WINDOWS-USER32-INIT] rejected=client-procs\n");
        return STATUS_INVALID_PARAMETER;
    }
    crate::nt_wine_window::builtin_classes::kernel::register_desktop_classes();
    STATUS_SUCCESS
}
