//! Native Windows input handoff and foreground message delivery.
use super::{GuiEntry, GUI};
use ipc::win32_window::WindowError;

#[path = "native_queue.rs"]
mod queue;
use queue::Event;

pub(super) fn install() {
    input::set_native_key_hook(Some(queue::key));
    input::set_native_mouse_hook(Some(queue::mouse));
}

/// The native input owner: the live foreground process with no compositor
/// binding. A bound process takes its input from the desktop instead.
/// # C: O(processes)
fn foreground(entries: &[GuiEntry]) -> Option<usize> {
    entries.iter().position(|entry| entry.foreground && entry.native && entry.group.strong_count() > 0)
}

/// Key presses route to NT only while the native owner has a focused window;
/// otherwise the Linux keyboard and controlling terminal receive them (`31fn`§1).
/// # C: O(processes)
pub(super) fn key_owner(entries: &[GuiEntry]) -> Option<usize> {
    let value = foreground(entries).filter(|&index| entries[index].windows.lock().focused().is_some());
    value
}

/// Publish the key routing decision for the IRQ-time keyboard handlers. The GUI
/// guard calls this on every release, so each focus, foreground, binding or
/// process-lifetime change is visible before the lock is dropped.
/// # C: O(processes) # Lk: GUI held
pub(super) fn publish(entries: &[GuiEntry]) { input::set_native_key_focus(key_owner(entries).is_some()); }

/// The compositor binding and GUI message queues are consulted in kworker context.
fn deliver(event: Event) {
    let waits = {
        let mut entries = GUI.lock();
        let Some(index) = foreground(&entries) else { return; };
        let entry = &mut entries[index];
        let result = match event {
            Event::Key { code, pressed, repeat } => entry.windows.lock().post_focused_key(code, pressed, repeat).map(|()| None),
            Event::Mouse { ty, code, value } => entry.windows.lock().post_hardware_mouse(ty, code, value),
        };
        let wait = alloc::sync::Arc::clone(&entry.wait);
        match result {
            Ok(raw) => {
                let mut waits = alloc::vec![wait];
                if let Some(mouse) = raw { waits.extend(super::raw_dispatch::mouse(&mut entries, index, mouse)); }
                waits
            }
            Err(WindowError::QueueFull) => { klog::kwarn!("nt input: foreground window queue full"); alloc::vec::Vec::new() }
            Err(_) => alloc::vec::Vec::new(),
        }
    };
    for wait in waits { wait.wake_all(); }
}
