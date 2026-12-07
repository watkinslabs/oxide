// --- double-free diagnostic (temporary) --------------------------------
//
// A lock-free ring of (pfn → caller `Location`) for every order-0 frame
// free. `free()` and the free primitives are `#[track_caller]`, so the
// recorded `Location` is the ORIGINAL freeing call-site (teardown leaf vs
// COW dec_ref vs munmap, …), not the buddy method. On a bitmap-detected
// double free we dump the prior free's site(s) for that pfn + the current
// site, so the panic line names BOTH paths that freed the same frame.
// Remove once the teardown double-free is root-caused.

// Real implementation under `debug-pmm`; no-op stubs otherwise (so the
// `free()` call sites stay cfg-free and `loc` is always "used"). Enable with
// `make qemu-x86 FEATURES=debug-pmm` to capture the double-free culprit.

#[cfg(feature = "debug-pmm")]
mod df {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    /// Free-history ring capacity (recent order-0 frees). # C: const.
    const DF_CAP: usize = 1024;
    static DF_PFN: [AtomicU64; DF_CAP] = [const { AtomicU64::new(u64::MAX) }; DF_CAP];
    static DF_LOC: [AtomicUsize; DF_CAP] = [const { AtomicUsize::new(0) }; DF_CAP];
    static DF_HEAD: AtomicUsize = AtomicUsize::new(0);

    /// PER-PFN last-freer table (unlike the 1024-entry ring, this NEVER loses a
    /// frame's freer to churn — the free-while-mapped double free's original
    /// free is usually >>1024 frees old). Indexed directly by pfn; sized for 8 GB
    /// (2M frames) so it covers the 6 GB VM. ~16 MB .bss, debug-pmm only.
    const PER_PFN_MAX: usize = 1 << 21;
    static PER_PFN_LOC: [AtomicUsize; PER_PFN_MAX] = [const { AtomicUsize::new(0) }; PER_PFN_MAX];

    /// Reference-release ring: every mapping, object or table release of a
    /// frame, by entry call site, whether or not it frees. A double free
    /// names the two releases that both took the count to zero.
    const RR_CAP: usize = 4096;
    static RR_PFN: [AtomicU64; RR_CAP] = [const { AtomicU64::new(u64::MAX) }; RR_CAP];
    static RR_LOC: [AtomicUsize; RR_CAP] = [const { AtomicUsize::new(0) }; RR_CAP];
    static RR_HEAD: AtomicUsize = AtomicUsize::new(0);

    /// Record one reference release of `pfn` entered at `loc`. # C: O(1).
    pub fn note_release(pfn: u64, loc: &'static core::panic::Location<'static>) {
        let i = RR_HEAD.fetch_add(1, Ordering::Relaxed) % RR_CAP;
        RR_PFN[i].store(pfn, Ordering::Relaxed);
        RR_LOC[i].store(loc as *const _ as usize, Ordering::Relaxed);
    }

    fn dump_releases(pfn: u64) {
        let head = RR_HEAD.load(Ordering::Relaxed);
        klog::write_raw(b"[PMM-DF]   reference acquisitions (refs.rs inc_ref) and releases of this pfn (oldest first):\n");
        for n in 0..RR_CAP {
            let i = (head + n) % RR_CAP;
            if RR_PFN[i].load(Ordering::Relaxed) == pfn {
                klog::write_raw(b"[PMM-DF]     ~ ");
                print_loc(RR_LOC[i].load(Ordering::Relaxed));
                klog::write_raw(b"\n");
            }
        }
    }

    /// Record a frame free: `pfn` freed at `loc` (original caller). # C: O(1).
    pub fn note(pfn: u64, loc: &'static core::panic::Location<'static>) {
        let i = DF_HEAD.fetch_add(1, Ordering::Relaxed) % DF_CAP;
        DF_PFN[i].store(pfn, Ordering::Relaxed);
        DF_LOC[i].store(loc as *const _ as usize, Ordering::Relaxed);
        if (pfn as usize) < PER_PFN_MAX {
            PER_PFN_LOC[pfn as usize].store(loc as *const _ as usize, Ordering::Relaxed);
        }
    }

    /// The last recorded freer of `pfn` (0 = never freed / out of range). Never
    /// lost to ring churn. # C: O(1).
    pub fn last_freer(pfn: u64) -> usize {
        if (pfn as usize) < PER_PFN_MAX { PER_PFN_LOC[pfn as usize].load(Ordering::Relaxed) } else { 0 }
    }

    /// Print one stored `Location` (file:line). # C: O(len).
    fn print_loc(raw: usize) {
        if raw == 0 { klog::write_raw(b"<?>"); return; }
        // SAFETY: raw was stored from a `&'static Location` in note(); the
        // ring only holds 'static Location pointers, valid for the kernel life.
        let loc: &'static core::panic::Location = unsafe { &*(raw as *const core::panic::Location) };
        klog::write_raw(loc.file().as_bytes());
        klog::write_raw(b":");
        klog::write_dec_u64(loc.line() as u64);
    }

    /// Dump every prior recorded free of `pfn` when a double free is caught:
    /// names the FIRST freer (the path that left the frame inconsistent).
    /// # C: O(DF_CAP).
    pub fn dump(pfn: u64, cur: &'static core::panic::Location<'static>) {
        klog::write_raw(b"\n[PMM-DF] DOUBLE FREE of pfn=");
        klog::write_hex_u64(pfn);
        klog::write_raw(b"\n[PMM-DF]   this (2nd) free at: ");
        print_loc(cur as *const _ as usize);
        klog::write_raw(b"\n[PMM-DF]   prior free(s) of this pfn:\n");
        let mut found = false;
        for i in 0..DF_CAP {
            if DF_PFN[i].load(Ordering::Relaxed) == pfn {
                klog::write_raw(b"[PMM-DF]     - ");
                print_loc(DF_LOC[i].load(Ordering::Relaxed));
                klog::write_raw(b"\n");
                found = true;
            }
        }
        if !found { klog::write_raw(b"[PMM-DF]     (none in ring - freed >1024 frees ago)\n"); }
        // PER-PFN table: the last freer of this exact frame, retained regardless
        // of how old the free is — THE premature-free call-site we need.
        dump_releases(pfn);
        let lf = last_freer(pfn);
        if lf != 0 {
            klog::write_raw(b"[PMM-DF]   >>> LAST FREER (per-pfn, never lost): ");
            print_loc(lf);
            klog::write_raw(b"\n");
        } else {
            klog::write_raw(b"[PMM-DF]   >>> per-pfn table: pfn never recorded (order>0 free?)\n");
        }
    }
}

/// Record an order-0 frame free into the diagnostic ring (no-op without
/// `debug-pmm`). # C: O(1).
#[inline]
pub(super) fn df_note(pfn: u64, loc: &'static core::panic::Location<'static>) {
    #[cfg(feature = "debug-pmm")]
    df::note(pfn, loc);
    #[cfg(not(feature = "debug-pmm"))]
    { let _ = (pfn, loc); }
}

/// Dump the double-free culprit chain (no-op without `debug-pmm`). # C: O(N).
#[inline]
pub(super) fn df_dump(pfn: u64, cur: &'static core::panic::Location<'static>) {
    #[cfg(feature = "debug-pmm")]
    df::dump(pfn, cur);
    #[cfg(not(feature = "debug-pmm"))]
    { let _ = (pfn, cur); }
}

/// Record one reference release (no-op without `debug-pmm`). # C: O(1).
#[inline]
#[track_caller]
pub(crate) fn note_release(pa: u64) {
    #[cfg(feature = "debug-pmm")]
    df::note_release(pa / hal::PAGE_SIZE_BYTES, core::panic::Location::caller());
    #[cfg(not(feature = "debug-pmm"))]
    { let _ = pa; }
}
