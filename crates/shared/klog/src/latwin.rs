// Present-latency trace window. A key event opens it for `WINDOW_NS`; each
// trace point emits one `[PL]` line only while it is open, so a boot pays for
// the trace only around the key presses a measurement makes. Call sites are
// compiled only under their crates' `debug-present-lat` feature.

use core::sync::atomic::{AtomicU64, Ordering};

/// Window length after the latest key event.
pub const WINDOW_NS: u64 = 4_000_000_000;
/// Longest emitted line: tag, comm and three decimal fields.
pub const LINE_BYTES: usize = 128;
const COMM_BYTES: usize = 16;

static END_NS: AtomicU64 = AtomicU64::new(0);

/// Open (or extend) the window from now. # C: O(1)
pub fn open() {
    if let Some(now) = crate::monotonic_ns() { END_NS.store(now.saturating_add(WINDOW_NS), Ordering::Release); }
}

/// Monotonic ns when the window is open, else `None`. # C: O(1)
pub fn active() -> Option<u64> {
    let now = crate::monotonic_ns()?;
    (now <= END_NS.load(Ordering::Acquire)).then_some(now)
}

/// Format one line: `[PL] <tag> t=<ns> c=<comm> a=<a> b=<b>`. # C: O(LINE_BYTES)
pub fn format(out: &mut [u8; LINE_BYTES], tag: &[u8], now: u64, comm: &[u8], a: u64, b: u64) -> usize {
    let mut n = 0usize;
    let mut put = |s: &[u8], n: &mut usize| {
        let k = s.len().min(LINE_BYTES - *n);
        out[*n..*n + k].copy_from_slice(&s[..k]);
        *n += k;
    };
    let mut dec = [0u8; crate::U64_DECIMAL_BYTES];
    put(b"[PL] ", &mut n); put(tag, &mut n);
    put(b" t=", &mut n); let k = crate::write_dec(&mut dec, now, false); put(&dec[..k], &mut n);
    let comm = &comm[..comm.iter().position(|&c| c == 0).unwrap_or(comm.len()).min(COMM_BYTES)];
    put(b" c=", &mut n); put(comm, &mut n);
    put(b" a=", &mut n); let k = crate::write_dec(&mut dec, a, false); put(&dec[..k], &mut n);
    put(b" b=", &mut n); let k = crate::write_dec(&mut dec, b, false); put(&dec[..k], &mut n);
    put(b"\n", &mut n);
    n
}

/// Accumulator slots a trace point sums into while the window is open and a
/// later trace point drains (per-frame cost splits).
pub const ACC_SLOTS: usize = 9;
pub const ACC_TX_COPY: usize = 0;
pub const ACC_TX_WRITE: usize = 1;
pub const ACC_TX_WAIT: usize = 2;
pub const ACC_TX_RECORDS: usize = 3;
pub const ACC_TX_WAITS: usize = 4;
pub const ACC_RX_CALL: usize = 5;
pub const ACC_RX_USERCOPY: usize = 6;
pub const ACC_RX_READS: usize = 7;
pub const ACC_RX_BYTES: usize = 8;
static ACC: [AtomicU64; ACC_SLOTS] = [const { AtomicU64::new(0) }; ACC_SLOTS];

/// Add `v` to accumulator `slot`. # C: O(1)
pub fn acc_add(slot: usize, v: u64) { if let Some(a) = ACC.get(slot) { a.fetch_add(v, Ordering::Relaxed); } }

/// Read and clear accumulator `slot`. # C: O(1)
pub fn acc_take(slot: usize) -> u64 { ACC.get(slot).map_or(0, |a| a.swap(0, Ordering::Relaxed)) }

/// Emit one line when the window is open. # C: O(LINE_BYTES)
pub fn emit(tag: &[u8], comm: &[u8], a: u64, b: u64) {
    let Some(now) = active() else { return };
    let mut line = [0u8; LINE_BYTES];
    let n = format(&mut line, tag, now, comm, a, b);
    crate::write_raw(&line[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_carries_every_field_and_stops_comm_at_nul() {
        let mut out = [0u8; LINE_BYTES];
        let n = format(&mut out, b"KMS", 1234, b"gnome-shell\0\0\0\0\0", 7, 0);
        assert_eq!(&out[..n], b"[PL] KMS t=1234 c=gnome-shell a=7 b=0\n");
    }

    #[test]
    fn overlong_fields_are_truncated_not_overrun() {
        let mut out = [0u8; LINE_BYTES];
        let tag = [b'x'; 200];
        let n = format(&mut out, &tag, u64::MAX, b"c", u64::MAX, u64::MAX);
        assert_eq!(n, LINE_BYTES);
    }
}
