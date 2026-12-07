use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "debug-taskdump")]
use core::sync::atomic::AtomicU32;

use crate::Task;

#[cfg(any(feature = "debug-taskdump", feature = "debug-polktrace"))]
use super::current_task;
#[cfg(feature = "debug-taskdump")]
use super::format::emit_syscall;

static SWITCHES: AtomicU64 = AtomicU64::new(0);

pub fn note_switch() {
    SWITCHES.fetch_add(1, Ordering::Relaxed);
}

pub fn switches() -> u64 {
    SWITCHES.load(Ordering::Relaxed)
}

#[cfg(feature = "debug-taskdump")]
const RING_N: usize = 512;
#[cfg(feature = "debug-taskdump")]
static RING_TID: [AtomicU32; RING_N] = [const { AtomicU32::new(0) }; RING_N];
#[cfg(feature = "debug-taskdump")]
static RING_NR: [AtomicU32; RING_N] = [const { AtomicU32::new(u32::MAX) }; RING_N];
#[cfg(feature = "debug-taskdump")]
static RING_RET: [core::sync::atomic::AtomicI64; RING_N] =
    [const { core::sync::atomic::AtomicI64::new(0) }; RING_N];
#[cfg(feature = "debug-taskdump")]
static RING_POS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(any(feature = "debug-taskdump", feature = "debug-polktrace"))]
pub fn record_syscall(nr: u32, ret: i64) {
    let t = match current_task() {
        Some(t) => t,
        None => return,
    };
    let tid = t.tid;
    #[cfg(feature = "debug-taskdump")]
    {
        let i = RING_POS.fetch_add(1, Ordering::Relaxed) % RING_N;
        RING_TID[i].store(tid, Ordering::Relaxed);
        RING_NR[i].store(nr, Ordering::Relaxed);
        RING_RET[i].store(ret, Ordering::Relaxed);
    }
    // debug-polktrace: live per-syscall stream for polkitd only, to locate the
    // authority-init stall (never reaches RequestName). exe-filtered so overhead
    // is bounded to one process. # nr/ret only; args live in per-handler traces.
    #[cfg(feature = "debug-polktrace")]
    {
        let is_pol = t.with_exe_path(|p| p.map(|s| s.contains("polkit")).unwrap_or(false));
        if is_pol {
            klog::write_raw(b"[POL tid="); klog::write_dec_u64(tid as u64);
            klog::write_raw(b" nr="); klog::write_dec_u64(nr as u64);
            klog::write_raw(b" ret="); if ret < 0 { klog::write_raw(b"-"); klog::write_dec_u64((-ret) as u64); } else { klog::write_dec_u64(ret as u64); }
            klog::write_raw(b"]\n");
        }
    }
}

// Gated to match its ONLY caller, `dump_exit_recent` — the opt-in
// `debug-taskdump`, not the default-on `debug-watchdog` that implies it.
#[cfg(feature = "debug-taskdump")]
pub(super) fn dump_recent_for(tid: u32) {
    klog::write_raw(b"  recent syscalls (newest first):\n");
    let pos = RING_POS.load(Ordering::Relaxed);
    let mut shown = 0u32;
    let mut k = 0usize;
    while k < RING_N && shown < 40 {
        let i = (pos + RING_N - 1 - k) % RING_N;
        k += 1;
        if RING_NR[i].load(Ordering::Relaxed) == u32::MAX {
            continue;
        }
        if RING_TID[i].load(Ordering::Relaxed) != tid {
            continue;
        }
        klog::write_raw(b"    ");
        emit_syscall(RING_NR[i].load(Ordering::Relaxed));
        klog::write_raw(b" = ");
        let r = RING_RET[i].load(Ordering::Relaxed);
        if r < 0 {
            klog::write_raw(b"-");
            klog::write_dec_u64((-r) as u64);
        } else {
            klog::write_dec_u64(r as u64);
        }
        klog::write_raw(b"\n");
        shown += 1;
    }
    if shown == 0 {
        klog::write_raw(b"    <none recorded>\n");
    }
}

// Per-exit syscall-ring dump: gated on the OPT-IN `debug-taskdump`, NOT the
// default-on `debug-watchdog`. It fires on EVERY non-zero process exit (every
// /bin/false, probe, failed exec), each dumping ~30 lines to the slow serial
// console — steady-state noise that has no place in a normal boot (the
// soft-lockup watchdog, the actually-wanted default-on part, lives elsewhere).
#[cfg(feature = "debug-taskdump")]
pub fn dump_exit_recent(name: &str, code: u64) {
    if code == 0 {
        return;
    }
    klog::write_raw(b"[EXIT] name=");
    klog::write_raw(name.as_bytes());
    if let Some(t) = current_task() {
        t.with_exe_path(|p| if let Some(p) = p {
            klog::write_raw(b" exe=");
            klog::write_raw(p.as_bytes());
        });
    }
    klog::write_raw(b" code=");
    klog::write_dec_u64(code);
    klog::write_raw(b"\n");
    if let Some(t) = current_task() {
        dump_recent_for(t.tid);
    }
}

#[cfg(not(feature = "debug-taskdump"))]
pub fn dump_exit_recent(_name: &str, _code: u64) {}

impl Task {
    #[inline]
    pub fn note_syscall(&self, nr: u32) {
        self.last_syscall_nr.store(nr, Ordering::Relaxed);
        // Only the current task writes its count; diagnostic paths only take
        // atomic snapshots.  Keep those snapshots safe without a locked RMW
        // on every syscall entry.
        let count = self.nsyscalls.load(Ordering::Relaxed);
        self.nsyscalls.store(count.wrapping_add(1), Ordering::Relaxed);
    }
}
