//! The session desktop (`31e§6`): the interactive station and default desktop
//! of the session, one named object pair. Every parentless start and the
//! session's display owner join it by name; a child joins its creator's
//! desktop at creation. A display connection bound by any member serves every
//! process on the desktop (`nt_compositor::membership`), so the session's
//! owner binds the display once and no process binds its own. Joining reads
//! no environment: how a start was launched cannot change its desktop.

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

#[cfg(test)]
#[path = "tests/nt_session_desktop.rs"]
mod tests;
