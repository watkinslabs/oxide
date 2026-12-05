//! The session desktop (`31e§6`): the interactive station and default desktop
//! of the session, one named object pair. Every parentless start and the
//! session's display owner join it by name; a child joins its creator's
//! desktop at creation. A display connection bound by any member serves every
//! process on the desktop (`nt_compositor::membership`), so the session's
//! owner binds the display once and no process binds its own. Joining reads
//! no environment: how a start was launched cannot change its desktop. The
//! owner also publishes where its display is reached (`DISPLAY_VARIABLES`) on
//! the session desktop; a process joining it is given exactly those, never
//! the launcher's.

use alloc::vec::Vec;
use syscall::nt_compositor::{DISPLAY_VARIABLES, MAX_DISPLAY_ADDRESS};

/// One environment variable as bytes.
pub(crate) type Variable = (Vec<u8>, Vec<u8>);

/// Make `task`'s station and default desktop the session's, creating them on
/// first use. A process already on a station keeps it. Answers whether the
/// task ends attached to the session desktop.
/// # C: O(namespace path)
pub(crate) fn join(task: &sched::Task) -> bool {
    if task.thread_group.nt_window_station.lock().is_some() {
        let desktop = task.thread_group.nt_default_desktop.lock().object();
        return desktop.zip(session_desktop()).is_some_and(|(desktop, session)| alloc::sync::Arc::ptr_eq(&desktop, &session));
    }
    let table = task.thread_group.nt_handles();
    let Ok(bootstrap) = sched::nt_object::bootstrap_desktop(&table,
        crate::nt_desktop_names::INTERACTIVE_STATION, crate::nt_desktop_names::DEFAULT_DESKTOP,
        crate::nt_desktop_names::STATION_ACCESS, crate::nt_desktop_names::DESKTOP_ACCESS) else { return false; };
    {
        let mut selected = task.nt_desktop.lock();
        if bootstrap.attach(&mut selected).is_err() { return false; }
    }
    *task.thread_group.nt_window_station.lock() = Some(alloc::sync::Arc::clone(&bootstrap.station));
    let selected = task.nt_desktop.lock().clone();
    task.thread_group.nt_default_desktop.lock().inherit_default(&selected);
    bootstrap.commit();
    true
}

/// The session desktop object, while it exists. # C: O(namespace path)
fn session_desktop() -> Option<alloc::sync::Arc<sched::nt_object::NtObject>> {
    let mut path = alloc::string::String::from(crate::nt_desktop_names::INTERACTIVE_STATION);
    path.push('\\'); path.push_str(crate::nt_desktop_names::DEFAULT_DESKTOP);
    sched::nt_object::lookup_object(&path, sched::nt_object::NtObjectType::Desktop)
}

/// The published display address of the session desktop; none while the
/// desktop does not exist or no owner has bound. # C: O(namespace path)
#[cfg_attr(not(any(test, target_arch = "x86_64")), allow(dead_code))]
pub(crate) fn display() -> Vec<Variable> {
    session_desktop().and_then(|object| object.desktop()).map_or_else(Vec::new, |desktop| display_of(&desktop))
}

/// The display address `desktop` carries. # C: O(variables)
#[cfg_attr(not(any(test, target_arch = "x86_64")), allow(dead_code))]
pub(crate) fn display_of(desktop: &sched::nt_object::NtDesktop) -> Vec<Variable> {
    desktop.display().map_or_else(Vec::new, |address| address.to_vec())
}

/// The address block a bind publishes: `NAME=value` strings, each
/// NUL-terminated, names from `DISPLAY_VARIABLES` at most once, values
/// non-empty. `None` refuses the block. # C: O(block)
pub(crate) fn parse_address(block: &[u8]) -> Option<Vec<Variable>> {
    if block.len() > MAX_DISPLAY_ADDRESS || block.last().is_some_and(|byte| *byte != 0) { return None; }
    let mut out: Vec<Variable> = Vec::new();
    for entry in block.split(|byte| *byte == 0) {
        if entry.is_empty() { continue; }
        let eq = entry.iter().position(|byte| *byte == b'=')?;
        let (name, value) = (&entry[..eq], &entry[eq + 1..]);
        if value.is_empty() || !DISPLAY_VARIABLES.iter().any(|known| known.as_bytes() == name) { return None; }
        if out.iter().any(|(seen, _)| seen.as_slice() == name) { return None; }
        out.push((name.to_vec(), value.to_vec()));
    }
    Some(out)
}

/// A start's Unix environment with its display variables taken from the
/// session desktop: the launcher's are removed, the published ones added.
/// # C: O(environment × variables)
#[cfg_attr(not(any(test, target_arch = "x86_64")), allow(dead_code))]
pub(crate) fn with_display(mut unix: Vec<Variable>, display: &[Variable]) -> Vec<Variable> {
    unix.retain(|(name, _)| !DISPLAY_VARIABLES.iter().any(|known| known.as_bytes() == name.as_slice()));
    unix.extend(display.iter().cloned());
    unix
}

#[cfg(test)]
#[path = "tests/nt_session_desktop.rs"]
mod tests;
