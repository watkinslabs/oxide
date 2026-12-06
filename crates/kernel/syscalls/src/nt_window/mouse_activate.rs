//! Default mouse activation: parent response precedes caption/client policy.
use super::super::*;
use ipc::win32_window::hardware::{WM_MOUSEACTIVATE, default_mouse_activation};

/// # C: O(processes + windows + sends); # Sleeps: yes
pub(super) fn for_current(hwnd:u64,wparam:u64,lparam:i64)->u64 {
    let fallback=default_mouse_activation(lparam as u64);
    let Some(cur)=sched::live::current()else{return 0;};
    let Some(window)=valid_window(hwnd)else{return 0;};
    let parent={
        let entries=GUI.lock();
        let Some(entry)=entries.iter().find(|entry|entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return 0;};
        let Some(record)=entry.windows.lock().get(window)else{return 0;};
        if record.style & ipc::win32_window::styles::WS_CHILD != 0 {entry.windows.lock().relative_parent(window)}else{None}
    };
    let Some(parent)=parent else{return fallback;};
    send::send_current(parent.raw() as u64,WM_MOUSEACTIVATE,wparam,lparam as u64)
        .ok().filter(|value|*value!=0).unwrap_or(fallback)
}
