//! Per-process class and DPI state: class background brush recorded at
//! registration and read by the default erase; the process DPI context.
use super::*;

/// Admit a whole WNDCLASSEXW, cursor included, into the canonical class owner.
/// # C: O(processes + classes)
/// A string name takes its atom from the user atom table, the one owner
/// `NtUserGetAtomName` reads, before the class record exists; a refused
/// registration gives the reference back. # C: O(processes + classes + N_atoms)
pub(crate) fn register_class_desc_for_current(desc: ipc::win32_window::ClassRegistration<'_>) -> Result<u64, ipc::win32_window::WindowError> {
    // An application registration first brings up the desktop window, which
    // registers the builtin classes, so a global class can never take a
    // builtin's name; and no application class may claim the window-manager
    // module itself.
    if !desc.builtin {
        let _ = crate::nt_wine_window::builtin_classes::kernel::get_desktop_window();
        let user_module = sched::live::current().and_then(|cur| *cur.thread_group.nt_user_module.lock());
        if !ipc::win32_window::module_may_register(desc.builtin, desc.module, user_module) { return Err(ipc::win32_window::WindowError::InvalidParameter); }
    }
    // A class registered with a large icon and no small one derives its own
    // small icon first; a refused registration destroys it again.
    let icon_internal = crate::nt_window::user_input::derive_small_icon_for_current(ipc::win32_window::small_icon_source(desc.icon, desc.icon_sm));
    let result = register_class_with_icon(ipc::win32_window::ClassRegistration { icon_internal, ..desc });
    if result.is_err() && icon_internal != 0 { let _ = crate::nt_window::user_input::destroy_cursor_for_current(icon_internal); }
    result
}

/// # C: O(processes + classes + N_atoms)
fn register_class_with_icon(desc: ipc::win32_window::ClassRegistration<'_>) -> Result<u64, ipc::win32_window::WindowError> {
    use ipc::win32_window::WindowError;
    // An application class registered with no module belongs to the process
    // image; builtin classes are global and keep the module they name.
    let module = if desc.module != 0 || desc.builtin { desc.module } else { process_image_base().unwrap_or(0) };
    let atom = if ipc::win32_window::integral_atom(desc.name).is_some() { 0 } else { USER_ATOMS.lock().add_class_atom(desc.name).ok_or(WindowError::InvalidParameter)? };
    // A versioned name also takes a reference on the unprefixed name, which
    // is the atom the class reports; an integral base name ("#1234") is its
    // own atom and takes no table reference.
    let versioned = desc.name_offset != 0 && desc.name_offset < desc.name.len() && atom != 0;
    let base = &desc.name[if versioned { desc.name_offset } else { 0 }..];
    let info_atom = if !versioned { 0 } else {
        let added = ipc::win32_window::base_atom(base, |name| USER_ATOMS.lock().add_class_atom(name));
        match added { Some(info_atom) => info_atom, None => { USER_ATOMS.lock().release_class_atom(atom); return Err(WindowError::InvalidParameter); } }
    };
    let result = with_entry(|entry| entry.windows.lock().register_class_desc(ipc::win32_window::ClassRegistration {
        atom, module, info_atom, name_offset: if versioned { desc.name_offset } else { 0 }, ..desc })).unwrap_or(Err(WindowError::NoSuchWindow));
    if result.is_err() {
        let mut atoms = USER_ATOMS.lock();
        if atom != 0 { atoms.release_class_atom(atom); }
        if info_atom != 0 { atoms.release_class_atom(info_atom); }
    }
    result.map(u64::from)
}

/// `ImageBaseAddress` of the calling process's PEB. # C: O(1); # Sleeps: usercopy
fn process_image_base() -> Option<u64> {
    const PEB_IMAGE_BASE_ADDRESS: u64 = 0x10;
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let peb = cur.nt_peb();
    if peb == 0 { return None; }
    uaccess::get_user_u64(peb.checked_add(PEB_IMAGE_BASE_ADDRESS)?).ok()
}

/// The user-atom-table references one removed class held: its own name's,
/// and the unprefixed name's when the class is versioned. # C: O(1)
pub(crate) fn release_class_atoms(class: &ipc::win32_window::WindowClass) {
    let mut atoms = USER_ATOMS.lock();
    atoms.release_class_atom(class.atom);
    if class.info_atom != class.atom { atoms.release_class_atom(class.info_atom); }
}

/// Release the class atoms of a process at its final exit: its classes go
/// with it, and each string class name drops the reference its registration
/// took in the user atom table, so the name leaves once nothing else holds it.
/// # C: O(processes + classes); # Ctx: process exit, no GUI lock held
pub(crate) fn release_process_classes(group: &Arc<sched::thread_group::ThreadGroup>) {
    let classes = {
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(group))) else { return; };
        let value = entry.windows.lock().take_classes();
        value
    };
    for class in &classes { release_class_atoms(class); }
}

/// Raw class background, class style and client rectangle of a window the
/// calling process owns. # C: O(processes + windows + classes)
pub(crate) fn class_background_for_current(hwnd: u64) -> Option<(u64, u32, Option<ipc::win32_window::WindowRect>)> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let id = valid_window(hwnd)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let state = entry.windows.lock();
    let found = (state.class_background(id)?, state.position_class_style(id).unwrap_or(0), state.client_rect(id));
    Some(found)
}

/// WNDCLASSEXW-shaped description of one registered class atom, for the
/// class-information query. # C: O(processes + classes)
pub(crate) fn class_description_by_atom_for_current(atom: u16) -> Option<ipc::win32_window::ClassDescription> {
    let value = with_entry(|entry| entry.windows.lock().class_description_by_atom(atom)).flatten();
    value
}

fn with_entry<T>(f: impl FnOnce(&mut GuiEntry) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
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
