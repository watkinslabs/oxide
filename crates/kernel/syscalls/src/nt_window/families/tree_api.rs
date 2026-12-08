//! Window tree access for the calling process. Every walk lives in the window
//! owner; this module resolves the caller and converts handles.
use super::super::*;
use alloc::vec::Vec;
use ipc::win32_window::{HwndListFilter, WindowError, WindowId};

fn id(hwnd: u64) -> Option<WindowId> { valid_window(hwnd) }

fn raw(window: Option<WindowId>) -> u64 { window.map_or(0, |window| window.raw() as u64) }

/// Whether `hwnd` is the calling thread's desktop window, the root whose
/// children are the desktop's top-level windows. # C: O(1)
fn is_desktop(hwnd: u64) -> bool { crate::nt_window::desktop::is_desktop_window_for_current(u32::try_from(hwnd).unwrap_or(0)) }

/// The tree parent one handle operand names: the desktop window is the root,
/// which the window state spells as no parent. # C: O(1)
pub(crate) fn tree_parent(hwnd: u64) -> Option<Option<WindowId>> {
    if hwnd == 0 || is_desktop(hwnd) { return Some(None); }
    id(hwnd).map(Some)
}

/// GetAncestor for the calling process. # C: O(N_processes + N_windows²)
pub(crate) fn ancestor_for_current(hwnd: u64, kind: u32) -> u64 {
    let Some(window) = id(hwnd) else { return 0; };
    // The window state answers a parentless window's root itself; only a
    // state that holds no desktop window falls back to resolving it.
    let Some((found, root, message_only)) = access::with_state(|state| {
        let record = state.get(window);
        (state.ancestor(window, kind), record.is_some_and(|r| r.is_root()), record.is_some_and(|r| r.message_only))
    }) else { return 0; };
    if found.is_none() && kind == ipc::win32_window::GA_PARENT && !root && !message_only {
        return crate::nt_window::desktop::resolve_for_current().map_or(0, u64::from);
    }
    raw(found)
}

/// ChildWindowFromPointEx. # C: O(N_processes + N_windows²)
pub(crate) fn child_from_point_for_current(parent: u64, x: i32, y: i32, flags: u32) -> u64 {
    let Some(parent) = id(parent) else { return 0; };
    raw(access::with_state(|state| state.child_from_point(parent, x, y, flags)).flatten())
}

/// WindowFromPoint, with its hit-test answer. # C: O(N_processes + N_windows²)
pub(crate) fn window_from_point_for_current(x: i32, y: i32) -> (u64, i32) {
    let found = access::with_state(|state| state.window_from_point(None, x, y));
    let (window, hittest) = found.unwrap_or((None, ipc::win32_window::HTNOWHERE));
    (raw(window), hittest)
}

/// FindWindowEx, resolving the class name to its atom first: an integral
/// name is its own atom, any other the user atom table's atom for that exact
/// name, which a window matches through its class's base atom; a versioned
/// spelling therefore matches no window. A name the table does not hold
/// matches nothing. # C: O(N_processes + N_windows² + N_user_atoms)
pub(crate) fn find_window_for_current(parent: u64, after: u64, class: Option<&[u16]>, title: Option<&[u16]>) -> u64 {
    let named = class.map(|name| ipc::win32_window::search_atom(name, crate::nt_window::user_atom_find));
    let message = parent == crate::nt_wine_window::HWND_MESSAGE
        || parent != 0 && crate::nt_window::desktop::message_root_for_current().map(u64::from) == Some(parent);
    // No parent searches the desktop's top-level windows, then its
    // message-only windows; the desktop window names its top-level set.
    let both = parent == 0;
    let Some(parent) = tree_parent(parent) else { return 0; };
    let after = (after != 0).then(|| id(after)).flatten();
    raw(access::with_state(|state| {
        let atom = match named {
            None => 0,
            Some(Some(atom)) => atom,
            Some(None) => return None,
        };
        if message { return state.find_message_window(after, atom, title); }
        if !both { return state.find_child(parent, after, atom, title); }
        let after_message = after.is_some_and(|after| state.get(after).is_some_and(|record| record.message_only));
        if after_message { return state.find_message_window(after, atom, title); }
        state.find_child(None, after, atom, title).or_else(|| state.find_message_window(None, atom, title))
    }).flatten())
}

/// The status a handle-list request is refused with: a named window or
/// thread that does not exist is an invalid handle, the window checked
/// first. # C: O(1)
pub(crate) fn hwnd_list_refusal(window_live: bool, thread_live: bool) -> Option<u64> {
    (!window_live || !thread_live).then_some(syscall::nt_native_loader::STATUS_INVALID_HANDLE)
}

/// Build one handle list. # C: O(N_processes + N_windows²)
pub(crate) fn hwnd_list_for_current(filter: HwndListFilter) -> Vec<u32> {
    let desktop = filter.window.filter(|window| is_desktop(u64::from(window.raw())));
    if let Some(desktop) = desktop.filter(|_| !filter.children) {
        // The desktop window's siblings: itself, then the message-only root.
        let mut list = alloc::vec![desktop.raw()];
        if let Some(message) = crate::nt_window::desktop::message_root_for_current() { list.push(message); }
        return list;
    }
    access::with_state(|state| {
        let found = if desktop.is_some() { state.top_level_list(true, filter.thread) } else { state.hwnd_list(filter) };
        found.iter().map(|id| id.raw()).collect()
    }).unwrap_or_default()
}

/// One window's text, without entering its window procedure. # C: O(N_processes + N_windows + N_text)
pub(crate) fn internal_window_text_for_current(hwnd: u64, out: &mut Vec<u16>) -> Option<()> {
    let window = id(hwnd)?;
    access::with_state(|state| {
        let text = state.text(window)?;
        out.try_reserve_exact(text.len()).ok()?;
        out.extend_from_slice(text);
        Some(())
    })?
}

/// SetParent, answering the parent the window left. HWND_MESSAGE names the
/// message-only top window. # C: O(N_processes + N_windows²)
pub(crate) fn set_parent_for_current(hwnd: u64, parent: u64) -> Result<u64, WindowError> {
    // The desktop window itself has no parent to change.
    if is_desktop(hwnd) { return Err(WindowError::InvalidParameter); }
    let window = id(hwnd).ok_or(WindowError::NoSuchWindow)?;
    let parent = if parent == crate::nt_wine_window::HWND_MESSAGE {
        u64::from(crate::nt_window::desktop::message_root_for_current().ok_or(WindowError::InvalidParent)?)
    } else { parent };
    let parent = tree_parent(parent).ok_or(WindowError::InvalidParent)?;
    let tid = sched::live::current().map_or(0, |task| task.tid as u64);
    // Moved when the tree parent or the root it falls under changed.
    let (old, moved)=access::with_state_mut(|state| {
        let place=|state:&ipc::win32_window::WindowManager| state.get(window).map(|r| (r.parent, r.message_only));
        let before=place(state);
        state.set_parent(tid, window, parent).map(|old| (old, place(state)!=before))
    }).unwrap_or(Err(WindowError::NoSuchWindow))?;
    if moved{bridge::publish_reparent_current(hwnd).map_err(|_|WindowError::InvalidParameter)?;}
    // A top-level window's parent was the desktop window.
    Ok(match old { Some(old) => raw(Some(old)), None => crate::nt_window::desktop::existing_root_for_current() })
}

/// Window one device context draws into. # C: O(N_processes + N_dcs)
pub(crate) fn window_from_dc_for_current(dc: u64) -> u64 {
    let Ok(dc) = u32::try_from(dc) else { return 0; };
    crate::nt_gdi::lease_window_for_current(dc).unwrap_or(0) as u64
}

/// The minimized children an arrange request repositions, in sibling order.
/// # C: O(N_processes + N_windows²)
pub(crate) fn iconic_children_for_current(parent: u64) -> Vec<u32> {
    let parent = (parent != 0).then(|| id(parent)).flatten();
    access::with_state(|state| {
        let mut children = state.siblings_top_first(parent);
        children.reverse();
        children.into_iter()
            .filter(|child| state.get(*child).is_some_and(|record| record.style & ipc::win32_window::styles::WS_MINIMIZE != 0))
            .map(|id| id.raw()).collect()
    }).unwrap_or_default()
}

/// Properties one window carries, as value, atom and whether the atom came
/// from a string. # C: O(N_processes + N_windows + N_properties)
pub(crate) fn property_list_for_current(hwnd: u64) -> Option<Vec<(u64, u16, bool)>> {
    let window = id(hwnd)?;
    access::with_state(|state| state.property_list(window))?
}
