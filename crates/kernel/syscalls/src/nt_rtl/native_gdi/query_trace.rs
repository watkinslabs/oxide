//! Bounded refusal trace for native font queries: a query that answers its
//! failure value is indistinguishable above the call (GDI_ERROR, last error
//! untouched), so one line per refusal names the step that refused it.
use core::sync::atomic::{AtomicU32, Ordering};
use syscall::nt_native_gdi as abi;

/// Lines the trace may emit before it goes quiet.
const BUDGET: u32 = 48;

static REFUSED: AtomicU32 = AtomicU32::new(0);

/// The step that refused `request`. # C: O(1)
pub(crate) fn refused(request: &abi::QueryRequest, step: &'static [u8]) {
    if REFUSED.fetch_add(1, Ordering::Relaxed) >= BUDGET { return; }
    klog::write_raw(b"[WINDOWS-FONTQUERY-DROP] dc="); klog::write_hex_u64(request.dc);
    klog::write_raw(b" kind="); klog::write_hex_u64(u64::from(request.kind));
    klog::write_raw(b" flags="); klog::write_hex_u64(u64::from(request.flags));
    klog::write_raw(b" height="); klog::write_hex_u64(request.height as i64 as u64);
    klog::write_raw(b" width="); klog::write_hex_u64(request.width as i64 as u64);
    klog::write_raw(b" step="); klog::write_raw(step); klog::write_raw(b"\n");
}

/// The answer record a refused query carried. # C: O(1)
pub(crate) fn answer(result: u32, length: u32) {
    if REFUSED.load(Ordering::Relaxed) > BUDGET { return; }
    klog::write_raw(b"[WINDOWS-FONTQUERY-DROP] answer result="); klog::write_hex_u64(u64::from(result));
    klog::write_raw(b" length="); klog::write_hex_u64(u64::from(length)); klog::write_raw(b"\n");
}

/// A device context whose font could not be snapshot for a query. # C: O(1)
pub(crate) fn snapshot_refused(dc: u64, status: u64) {
    if REFUSED.fetch_add(1, Ordering::Relaxed) >= BUDGET { return; }
    klog::write_raw(b"[WINDOWS-FONTQUERY-DROP] dc="); klog::write_hex_u64(dc);
    klog::write_raw(b" step=snapshot status="); klog::write_hex_u64(status); klog::write_raw(b"\n");
}
