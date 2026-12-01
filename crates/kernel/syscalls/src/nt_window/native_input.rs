//! Native Windows input handoff and foreground message delivery.
use super::GUI;
use ipc::win32_window::WindowError;

#[path = "native_queue.rs"]
mod queue;
use queue::Event;

pub(super) fn install() {
    input::set_native_key_hook(Some(queue::key));
    input::set_native_mouse_hook(Some(queue::mouse));
}

/// The compositor binding and GUI message queues are consulted in kworker context.
fn deliver(event: Event) {
    let group = {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        entries.iter().find(|entry| entry.foreground).and_then(|entry| entry.group.upgrade())
    };
    let Some(group) = group else { return; };
    if crate::nt_compositor::monitors(&group).is_some() { return; }
    let wait = {
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|entry| entry.foreground) else { return; };
        if !entry.group.ptr_eq(&alloc::sync::Arc::downgrade(&group)) { return; }
        let result = match event {
            Event::Key { code, pressed, repeat } => entry.state.post_focused_key(code, pressed, repeat),
            Event::Mouse { ty, code, value } => entry.state.post_hardware_mouse(ty, code, value),
        };
        match result {
            Ok(()) => Some(alloc::sync::Arc::clone(&entry.wait)),
            Err(WindowError::QueueFull) => { klog::kwarn!("nt input: foreground window queue full"); None }
            Err(_) => None,
        }
    };
    if let Some(wait) = wait { wait.wake_all(); }
}
