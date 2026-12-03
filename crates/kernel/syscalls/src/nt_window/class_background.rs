//! Per-process class and DPI state: class background brush recorded at
//! registration and read by the default erase; the process DPI context.
use super::*;

/// Admit a whole WNDCLASSEXW, cursor included, into the canonical class owner.
/// # C: O(processes + classes)
/// A string name takes its atom from the user atom table, the one owner
/// `NtUserGetAtomName` reads, before the class record exists; a refused
/// registration gives the reference back. # C: O(processes + classes + N_atoms)
pub(crate) fn register_class_desc_for_current(desc: ipc::win32_window::ClassRegistration<'_>) -> Option<u64> {
    let atom = if ipc::win32_window::integral_atom(desc.name).is_some() { 0 } else { USER_ATOMS.lock().add_class_atom(desc.name)? };
    let result = with_entry(|entry| entry.state.register_class_desc(ipc::win32_window::ClassRegistration { atom, ..desc }).ok()).flatten();
    if result.is_none() && atom != 0 { USER_ATOMS.lock().release_class_atom(atom); }
    result.map(u64::from)
}

/// Release the class atoms of a process at its final exit: its classes go
/// with it, and each string class name drops the reference its registration
/// took in the user atom table, so the name leaves once nothing else holds it.
/// # C: O(processes + classes); # Ctx: process exit, no GUI lock held
pub(crate) fn release_process_classes(group: &Arc<sched::thread_group::ThreadGroup>) {
    let classes = {
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(group))) else { return; };
        entry.state.take_classes()
    };
    let mut atoms = USER_ATOMS.lock();
    for class in classes { atoms.release_class_atom(class.atom); }
}

/// Raw class background, class style and client rectangle of a window the
/// calling process owns. # C: O(processes + windows + classes)
pub(crate) fn class_background_for_current(hwnd: u64) -> Option<(u64, u32, Option<ipc::win32_window::WindowRect>)> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let id = valid_window(hwnd)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    Some((entry.state.class_background(id)?, entry.state.position_class_style(id).unwrap_or(0), entry.state.client_rect(id)))
}

/// WNDCLASSEXW-shaped description of one registered class atom, for the
/// class-information query. # C: O(processes + classes)
pub(crate) fn class_description_by_atom_for_current(atom: u16) -> Option<ipc::win32_window::ClassDescription> {
    with_entry(|entry| entry.state.class_description_by_atom(atom)).flatten()
}

fn with_entry<T>(f: impl FnOnce(&mut GuiEntry) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))
        .unwrap_or_else(|| { entries.push(new_entry(&group)); entries.len() - 1 });
    Some(f(&mut entries[index]))
}

/// Stored process DPI context; zero when never set. # C: O(processes)
pub(crate) fn dpi_context_for_current() -> Option<u32> { with_entry(|entry| entry.dpi_context) }

/// # C: O(processes)
pub(crate) fn set_dpi_context_for_current(ctx: u32, system_dpi: u32) -> Result<(), u32> {
    with_entry(|entry| crate::nt_wine_window::dpi_context::set(&mut entry.dpi_context, ctx, system_dpi))
        .unwrap_or(Err(crate::nt_wine_window::dpi_context::ERROR_INVALID_PARAMETER))
}

/// Retain the caller's 16-bit thunk-lock callback. # C: O(processes)
pub(crate) fn set_thunk_lock_for_current(callback: u64) { with_entry(|entry| entry.thunk_lock = callback); }

/// The calling thread's client-info DPI word (user32 reads and writes it
/// directly; it is the one owner of the thread override). # C: O(1)
fn thread_dpi_slot(task: &sched::Task) -> Option<u64> {
    let teb = task.nt_teb();
    if teb == 0 { return None; }
    teb.checked_add(super::winproc::uapi::TEB_CLIENT_INFO)?.checked_add(crate::nt_wine_window::dpi_context::THREAD_INFO_DPI_CONTEXT)
}

/// The awareness context the calling thread runs under, as a new top-level
/// window takes it. # C: O(processes); # Sleeps: usercopy
fn thread_dpi_context_for_current() -> u32 {
    use crate::nt_wine_window::dpi_context::{thread_context, UNAWARE};
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return UNAWARE; };
    let thread = thread_dpi_slot(&cur).and_then(|slot| uaccess::get_user_u32(slot).ok()).unwrap_or(0);
    thread_context(thread, with_entry(|entry| entry.dpi_context).unwrap_or(0))
}

/// The context a top-level window the calling thread creates is given.
/// # C: O(processes + threads)
pub(crate) fn creation_dpi_context_for_current() -> u32 {
    crate::nt_wine_window::dpi_context::creation_context(thread_dpi_context_for_current())
}

/// Install the calling thread's awareness context in its client-info word,
/// answering the one it replaced; an invalid context sets
/// ERROR_INVALID_PARAMETER and answers zero. # C: O(processes); # Sleeps: usercopy
pub(crate) fn set_thread_dpi_context_for_current(ctx: u32) -> u32 {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return 0; };
    let Some(slot) = thread_dpi_slot(&cur) else { return 0; };
    let Ok(thread) = uaccess::get_user_u32(slot) else { return 0; };
    let process = with_entry(|entry| entry.dpi_context).unwrap_or(0);
    match crate::nt_wine_window::dpi_context::set_thread(thread, process, ctx, drm::primary_system_dpi()) {
        Ok((word, previous)) => if uaccess::put_user_u32(slot, word).is_ok() { previous } else { 0 },
        Err(error) => { crate::nt_rtl::set_last_win32_error(u64::from(error)); 0 }
    }
}
