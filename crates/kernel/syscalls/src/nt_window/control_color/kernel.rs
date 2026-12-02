use super::*;
#[cfg(feature = "debug-wintrace")]
use core::sync::atomic::{AtomicU32, Ordering};

/// Control-colour answers a boot may report: enough for every control of the
/// first dialogs, silent afterwards.
#[cfg(feature = "debug-wintrace")]
const TRACE_BUDGET: u32 = 48;
#[cfg(feature = "debug-wintrace")]
static TRACED: AtomicU32 = AtomicU32::new(0);

/// One line per answered WM_CTLCOLOR*: the parent, the control's DC and the
/// brush handed back. A zero brush or one that differs between siblings names
/// the background a control filled with. # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn trace(hwnd: u64, message: u32, dc: u64, brush: u64) {
    #[cfg(feature = "debug-wintrace")] {
        if TRACED.fetch_add(1, Ordering::Relaxed) >= TRACE_BUDGET { return; }
        klog::write_raw(b"[WINDOWS-CTLCOLOR] hwnd="); klog::write_hex_u64(hwnd);
        klog::write_raw(b" msg="); klog::write_hex_u64(u64::from(message));
        klog::write_raw(b" dc="); klog::write_hex_u64(dc);
        klog::write_raw(b" brush="); klog::write_hex_u64(brush); klog::write_raw(b"\n");
    }
}

/// Called by default-procedure dispatch outside GUI/GDI locks. # C: O(processes + objects)
pub(crate) fn for_current(hwnd: u64, message: u32, dc: u64) -> Option<u64> {
    if role(message).is_some() { crate::nt_gdi::load_system_colors_for_current(); }
    let brush = apply(message, |attribute, color| crate::nt_gdi::set_text_attribute_for_current(dc, attribute, color),
        crate::nt_gdi::system_color_value, |role| crate::nt_gdi::system_color_brush_for_current(role))?;
    trace(hwnd, message, dc, brush);
    Some(brush)
}
