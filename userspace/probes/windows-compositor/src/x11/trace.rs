//! Presentation trace: one stderr line per X request or structure notification
//! that decides where an HWND's XID is, whether it is mapped, and who frames it.
//!
//! These lines name the X side of a window that looks wrong on screen: a
//! frame lost is a reparent to root, a ghost is a map with no unmap, a move is
//! a configure from the manager or from the window owner. Map, unmap,
//! reparent and destroy are rare and always written; configure lines repeat per
//! drag step, so they share a bounded budget, as the kernel's bridge trace does.
use core::sync::atomic::{AtomicU32, Ordering};
use std::fmt;
use crate::ffi;
use super::Backend;

/// Configure lines (sent and notified together) written per process.
const CONFIGURE_BUDGET: u32 = 512;

fn configure_allowed() -> bool {
    static SPENT: AtomicU32 = AtomicU32::new(0);
    SPENT.fetch_add(1, Ordering::Relaxed) < CONFIGURE_BUDGET
}

/// A request this backend sends for one window. # C: O(1)
pub(crate) fn request(hwnd: u32, xid: u32, op: &str, detail: fmt::Arguments) {
    if op == "configure" && !configure_allowed() { return; }
    eprintln!("windows-compositor: present op={op} hwnd={hwnd:#x} xid={xid:#x} {detail}");
}

fn word(raw: &[u8], at: usize) -> u32 { u32::from_ne_bytes(raw[at..at + 4].try_into().unwrap()) }
fn half(raw: &[u8], at: usize) -> i16 { i16::from_ne_bytes([raw[at], raw[at + 1]]) }

/// The structure notification one 32-byte event carries, as its trace line,
/// or `None` for any other event. `hwnd_of` names the HWND an XID presents.
/// # C: O(1)
pub(crate) fn describe(raw: &[u8], root: u32, hwnd_of: impl Fn(u32) -> Option<u32>) -> Option<String> {
    if raw.len() < 32 { return None; }
    let synthetic = raw[0] & 0x80 != 0;
    let kind = raw[0] & 0x7f;
    let xid = word(raw, 8);
    let hwnd = hwnd_of(xid).unwrap_or(0);
    let detail = match kind {
        ffi::MAP_NOTIFY => format!("op=map-notify override={}", raw[12]),
        ffi::UNMAP_NOTIFY => format!("op=unmap-notify from_configure={}", raw[12]),
        ffi::DESTROY_NOTIFY => "op=destroy-notify".to_string(),
        ffi::REPARENT_NOTIFY => {
            let parent = word(raw, 12);
            format!("op=reparent-notify parent={parent:#x} to_root={} at={},{} override={}", u8::from(parent == root), half(raw, 16), half(raw, 18), raw[20])
        }
        ffi::CONFIGURE_NOTIFY => {
            if !configure_allowed() { return None; }
            format!("op=configure-notify above={:#x} at={},{} size={}x{} override={} synthetic={}", word(raw, 12), half(raw, 16), half(raw, 18),
                half(raw, 20) as u16, half(raw, 22) as u16, raw[26], u8::from(synthetic))
        }
        _ => return None,
    };
    Some(format!("windows-compositor: present {detail} hwnd={hwnd:#x} xid={xid:#x}"))
}

/// One core pointer event as the server sent it: kind, button, server time,
/// event window, position and the modifier/button state that precedes the
/// event's own transition; `None` for any other event. With the pointer record
/// the bridge then sends (`windows-compositor: event`), this separates a
/// transition the server reported from one the mapping made. # C: O(1)
pub(crate) fn describe_input(raw: &[u8]) -> Option<String> {
    if raw.len() < 32 { return None; }
    let op = match raw[0] & 0x7f { ffi::BUTTON_PRESS => "press", ffi::BUTTON_RELEASE => "release", ffi::MOTION_NOTIFY => "motion", _ => return None };
    Some(format!("windows-compositor: input op={op} detail={} time={} xid={:#x} at={},{} state={:#06x} synthetic={}",
        raw[1], word(raw, 4), word(raw, 12), half(raw, 24), half(raw, 26), u16::from_ne_bytes([raw[28], raw[29]]), u8::from(raw[0] & 0x80 != 0)))
}

impl Backend {
    /// Write the trace line of one server event, if it is a structure
    /// notification. A reparent away from root names the decorating frame's
    /// own geometry, so pixels around a window on screen can be attributed to
    /// the frame window rather than to the XID this backend paints.
    /// # C: O(1) plus one round trip per reparent
    pub(super) fn trace_server_event(&self, raw: &[u8]) {
        if crate::trace_events() { if let Some(line) = describe_input(raw) { eprintln!("{line}"); } }
        let Some(line) = describe(raw, self.root, |xid| self.xid_to_hwnd.get(&xid).copied()) else { return; };
        let reparented = raw[0] & 0x7f == ffi::REPARENT_NOTIFY && word(raw, 12) != self.root;
        let frame = if reparented { self.geometry(word(raw, 12)) } else { None };
        match frame {
            Some((x, y, w, h)) => eprintln!("{line} frame-geometry={x},{y} {w}x{h}"),
            None => eprintln!("{line}"),
        }
    }

    fn geometry(&self, xid: u32) -> Option<(i16, i16, u16, u16)> {
        let mut error = core::ptr::null_mut();
        // SAFETY: backend owns the live connection; the reply is released once below.
        let reply = unsafe { ffi::xcb_get_geometry_reply(self.conn, ffi::xcb_get_geometry(self.conn, xid), &mut error) };
        // SAFETY: xcb allocated the error record for this caller to free.
        if !error.is_null() { unsafe { libc::free(error); } }
        if reply.is_null() { return None; }
        // SAFETY: non-null reply is a complete GetGeometry reply owned here.
        let geometry = unsafe { ((*reply).x, (*reply).y, (*reply).width, (*reply).height) };
        // SAFETY: xcb hands the reply to the caller to release exactly once.
        unsafe { libc::free(reply.cast()); }
        Some(geometry)
    }
}

#[cfg(test)]
#[path = "../tests/present_trace.rs"]
mod tests;
