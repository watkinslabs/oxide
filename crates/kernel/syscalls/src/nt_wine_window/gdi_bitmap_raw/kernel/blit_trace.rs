//! Bounded `debug-wintrace` record of the calls a double-buffered paint makes
//! off screen: a bitmap shaped after a window DC, its selection into a memory
//! DC and the blit back. A buffer that never reaches the window and a window
//! that never painted leave the same black client; these lines separate them.
use super::super::Operation;

/// Lines before the record goes quiet.
#[cfg(feature = "debug-wintrace")]
const BUDGET: u32 = 160;

/// One call and the value it answered. # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
pub(super) fn record(operation: &Operation, result: u64) {
    #[cfg(feature = "debug-wintrace")] {
        use core::sync::atomic::{AtomicU32, Ordering};
        static SPENT: AtomicU32 = AtomicU32::new(0);
        let words: (&'static [u8], [u64; 4]) = match *operation {
            Operation::CreateCompatibleBitmap { dc, width, height } => (b"compat", [dc, width as i64 as u64, height as i64 as u64, 0]),
            Operation::SelectBitmap { dc, bitmap } => (b"select", [dc, bitmap, 0, 0]),
            Operation::BitBlt { dst, dst_rect, src, code, .. } => (b"bitblt", [dst, src,
                (dst_rect.width as u32 as u64) << 32 | dst_rect.height as u32 as u64, code as u64]),
            _ => return,
        };
        if SPENT.fetch_add(1, Ordering::Relaxed) >= BUDGET { return; }
        klog::write_raw(b"[WINDOWS-BLIT] op="); klog::write_raw(words.0);
        for value in words.1 { klog::write_raw(b" "); klog::write_hex_u64(value); }
        klog::write_raw(b" result="); klog::write_hex_u64(result); klog::write_raw(b"\n");
    }
}
