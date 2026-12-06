//! Canonical caret pattern snapshots enter the existing compositor connection.
use alloc::sync::Arc;
use super::CaretRenderSink;
use super::super::{GUI, valid_window};
use syscall::nt_compositor::{caret::Snapshot, Rect};
use ipc::win32_window::CaretPattern;

pub(crate) struct Current;
impl Current {
    fn publish(tid: u64, hwnd: u64, rect: (i32, i32, i32, i32), generation: u64, visible: bool, pattern:CaretPattern) -> bool {
        let Some(current) = sched::live::current().filter(|current| current.is_nt_personality() && current.tid as u64 == tid) else { return false; };
        let Some(window) = valid_window(hwnd) else { return false; };
        let (offset, image) = {
            let entries = GUI.lock();
            let Some(entry) = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))) else { return false; };
            let state = entry.windows.lock();
            let Some(record) = state.get(window).filter(|record| record.owner_tid == tid) else { return false; };
            let Some(bounds) = state.rect(window) else { return false; };
            let client = record.client_rect.unwrap_or(bounds);
            // A bitmap caret paints from the queue's copy; a replaced copy refuses the stale paint.
            let image = match pattern { CaretPattern::Bitmap { serial } if visible => { let Some(image) = state.caret_image(tid, serial) else { return false; }; Some(image.clone()) } _ => None };
            let found = ((client.left.checked_sub(bounds.left), client.top.checked_sub(bounds.top)), image);
            found
        };
        let (Some(dx), Some(dy)) = offset else { return false; };
        let (Some(x), Some(y), Some(width), Some(height)) = (rect.0.checked_add(dx), rect.1.checked_add(dy), rect.2.checked_sub(rect.0), rect.3.checked_sub(rect.1)) else { return false; };
        // Equal signed source/destination extents crop a negative axis at bitmap origin to one pixel.
        let width=if width<0{1}else{width as u32};let height=if height<0{1}else{height as u32};
        let Ok(mut snapshot) = Snapshot::solid(generation, Rect { x, y, width, height }, visible) else { return false; };
        // SRCINVERT of the caret bitmap at bitmap origin: the mask is the bitmap's XRGB.
        for (index, pixel) in snapshot.mask.iter_mut().enumerate() {
            let (px, py) = ((index % width as usize) as i32, (index / width as usize) as i32);
            let Some(value) = pattern.xor_at(image.as_ref(), px, py) else { return false; };
            *pixel = value;
        }
        crate::nt_compositor::caret::publish_current(hwnd, &snapshot)
    }
}
impl CaretRenderSink for Current {
    fn erase_caret_pixels(&mut self, tid: u64, hwnd: u64, rect: (i32,i32,i32,i32), generation: u64) -> bool {
        Self::publish(tid, hwnd, rect, generation, false, CaretPattern::Solid)
    }
    fn paint_caret_pixels(&mut self, tid: u64, hwnd: u64, rect: (i32,i32,i32,i32), generation: u64, pattern:CaretPattern) -> bool {
        Self::publish(tid, hwnd, rect, generation, true, pattern)
    }
}
