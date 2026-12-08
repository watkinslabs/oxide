//! Kernel binding: procedures come from the published W array in user memory;
//! classes enter the canonical per-process class owner.
use super::*;
extern crate alloc;

/// Register the builtins `which` names from the published W array.
/// # C: O(builtins) plus bounded usercopy
pub(crate) fn register_for_current(which: u32, procs_w: u64) -> usize {
    // The builtin classes belong to the window-manager module, as GCLP_HMODULE
    // of every builtin window reports.
    let module = sched::live::current().and_then(|cur| *cur.thread_group.nt_user_module.lock()).unwrap_or(0);
    register_reporting(which,
        &mut |index| procs_w.checked_add(index as u64 * PROC_ENTRY_BYTES).and_then(|address| uaccess::get_user_u64(address).ok()),
        &mut crate::nt_window::shared_oem_cursor_for_current,
        &mut |builtin, wndproc, cursor| {
            let name: alloc::vec::Vec<u16> = builtin.name.encode_utf16().collect();
            crate::nt_window::register_class_desc_for_current(ipc::win32_window::ClassRegistration {
                cb_wnd_extra: builtin.extra, style: builtin.style, background: builtin.brush, cursor, builtin: true, module,
                ..ipc::win32_window::ClassRegistration::new(&name, wndproc) }).is_ok()
        },
        &mut |name| {
            klog::write_raw(b"[WINDOWS-BUILTIN-CLASSES] skipped=");
            klog::write_raw(name.as_bytes());
            klog::write_raw(b"\n");
        })
}

/// Register the desktop and message-only window classes of this process,
/// as the reference does when user32 publishes its procedure arrays: a
/// process can then look up and create either before resolving its desktop
/// window. # C: O(builtins) plus bounded usercopy
pub(crate) fn register_desktop_classes() {
    let Some((procs_w, which)) = crate::nt_window::claim_builtins_for_current(desktop_builtins()) else { return; };
    let _ = register_for_current(which, procs_w);
}

/// Register the builtin classes of this process not registered yet. The
/// reference reaches this from every path that resolves the desktop window,
/// window creation included, so a process that never asks for the desktop
/// window by name still gets its controls.
/// # C: O(builtins) plus bounded usercopy
pub(crate) fn ensure_registered() {
    let Some((procs_w, which)) = crate::nt_window::claim_builtins_for_current(ALL_BUILTINS) else { return; };
    let registered = register_for_current(which, procs_w);
    klog::write_raw(b"[WINDOWS-BUILTIN-CLASSES] registered=");
    klog::write_hex_u64(registered as u64);
    klog::write_raw(b"\n");
}

/// NtUserGetDesktopWindow. The reference registers the builtin classes here,
/// once per process, and then calls back into the client so it can finish its
/// own class-time initialisation; the answer is the desktop window either way.
/// # C: O(builtins) plus bounded usercopy
pub(crate) fn get_desktop_window() -> u64 {
    let desktop = crate::nt_window::desktop::window_for_current();
    ensure_registered();
    if !crate::nt_window::claim_init_builtin_classes_callback_for_current() { return desktop; }
    // The client's status is discarded, as the reference does: the caller asked
    // for the desktop window.
    let _ = crate::nt_user_callback::sync::call(crate::nt_user_callback::sync::Entry::Dispatcher {
        id: crate::nt_user_callback::NT_USER_INIT_BUILTIN_CLASSES }, &[]);
    desktop
}
