use hal::{MmuOps, Pa, PageSize, UserVirtAddr, Va, PAGE_SIZE_BYTES};

use crate::vma::{VmaBacking, VmaFlags, VmaProt};
use crate::{Error, KResult};

use super::super::AddressSpace;

impl AddressSpace {
    /// Resolve writable protection faults: Linux-style anonymous COW,
    /// shmem write-enable, and stale-leaf retry handling.
    /// # SAFETY: caller supplies the live MMU implementation and valid PMM/rmap callbacks.
    /// # C: O(log N_vmas) + O(page) on COW-copy.
    pub(super) unsafe fn handle_write_protection<M, A, RC, DR, IR, SR, XR, CA, UA>(
        &self,
        va: UserVirtAddr,
        hhdm_offset: u64,
        alloc_frame: &mut A,
        frame_refcount: &mut RC,
        dec_ref: &mut DR,
        inc_ref: &mut IR,
        set_rmap: &mut SR,
        reuse_ok: &mut XR,
        charge_anon: &mut CA,
        uncharge_anon: &mut UA,
    ) -> KResult<()>
    where
        M:  MmuOps,
        A:  FnMut() -> Option<u64>,
        RC: FnMut(u64) -> u32,
        DR: FnMut(u64),
        IR: FnMut(u64),
        SR: FnMut(u64, &alloc::sync::Arc<crate::AnonVma>, u32),
        XR: FnMut(u64) -> bool,
        CA: FnMut() -> KResult<()>,
        UA: FnMut(),
    {
            let _ = &frame_refcount; // read only by the debug-mount / debug-cow probes below
            let vma = match self.vmas.read().find_containing(va) {
                Some(v) => v.clone(),
                None    => return Err(Error::Inval),
            };
            if !vma.prot.contains(VmaProt::WRITE) {
                return Err(Error::Inval);
            }
            // A huge mapping's leaf covers a whole huge page, so every branch
            // below — which re-installs at the base granule — would replace it
            // with a 4 KiB leaf over memory the mapping owns as one page.
            // Re-install the SAME huge page with the VMA's protection: these
            // frames ARE the file, so a write must reach them in place and can
            // never be resolved by copying.
            if let VmaBacking::File { backing, off } = &vma.backing {
                let huge_bytes = backing.huge_page_size();
                if huge_bytes != 0 {
                    // SAFETY: forwards the live MMU; no page-table lock is held here.
                    return unsafe { self.rewrite_huge_leaf::<M>(va, &vma, backing, *off, huge_bytes) };
                }
            }
            let va_page = va.as_u64() & !(PAGE_SIZE_BYTES - 1);
            // va_page is in user-half; M::translate reads the active PT for the running task's CR3 / TTBR0; vma is the live snapshot for `va`.
            let cur = M::translate(Va(va_page));
            // DIAG (debug-mount): trace COW write to the libc lock page. If a
            // fork-shared lock page takes the fast path (refcount<=1 → flip W
            // in place) while a peer still maps it, the write corrupts the
            // peer's lock → the wedge. Logs the refcount + fast/slow decision.
            #[cfg(feature = "debug-mount")]
            {
                if let VmaBacking::File { backing, off } = &vma.backing {
                    let snapshot = crate::file_rmap::FileFaultSnapshot::new(&**backing);
                    let foff = off.wrapping_add(va_page - vma.start.as_u64());
                    if foff == 0x1e7000 && backing.ino() == 0x6e54000000062076 {
                        let srcpa = cur.map(|(p, _)| p.0 & !(PAGE_SIZE_BYTES - 1)).unwrap_or(0);
                        let rc = if srcpa != 0 { frame_refcount(srcpa) } else { 0 };
                        // Read the actual stuck lock word (glibc .bss `lock`,
                        // page offset 0xb68 — uaddr 0x..db68) from the old COW
                        // frame. Non-zero ⇒ the page holds stale FILE bytes
                        // (ld.so's .bss memset was reverted) → glibc sees the
                        // lock held → futex_wait forever, no waker.
                        let lockw = if srcpa != 0 {
                            // SAFETY: srcpa names the old mapped frame; 0xb68 is within the page.
                            unsafe { core::ptr::read_volatile((hhdm_offset + srcpa + 0xb68) as *const u32) }
                        } else { 0 };
                        klog::write_raw(b"[mnt] COW-LOCK va="); klog::write_hex_u64(va_page);
                        klog::write_raw(b" srcpa=");             klog::write_hex_u64(srcpa);
                        klog::write_raw(b" rc=");                klog::write_dec_u64(rc as u64);
                        klog::write_raw(b" lockw=");             klog::write_hex_u64(lockw as u64);
                        klog::write_raw(if rc <= 1 { b" FAST\n" } else { b" slow\n" });
                    }
                }
            }
            // COW fast path: reuse the frame in place (flip W, no copy) ONLY
            // for an exclusively-owned ANONYMOUS page — Linux `wp_page_reuse`
            // requires `PageAnonExclusive`. A private File/KernelBytes page is
            // NEVER reused in place: it must COW-copy, because the frame can be
            // aliased through the page cache or a fork peer in ways the bare
            // struct-page refcount doesn't capture. Reusing a file page in
            // place let one process's loader-scratch write land in a fork
            // peer's still-shared libc page (the .bss lock → glibc deadlock).
            // A3 (re-enabled, Linux `wp_page_reuse`): reuse the frame in
            // place — flip W, no alloc/copy/refcount-change — iff `reuse_ok`
            // proves the page is exclusively owned. The kernel adapter
            // computes that from `PageMeta` as `is_anon && PageAnonExclusive
            // && mapcount==1`, the reliable replacement for the old
            // `frame_refcount<=1` proxy that under-counted and corrupted a
            // fork peer (random glibc-.data byte flips / "Failed to spawn
            // executor" storm / futex wedge). The exclusive bit is CLEARED on
            // every fork-share (`pmm::setup::inc_ref`), so a still-shared frame
            // never satisfies `reuse_ok` and always COW-copies below. Gated on
            // an Anonymous backing: File/KernelBytes private pages can alias
            // the page cache / fork peers in ways struct-page state misses, so
            // they must always copy.
            if matches!(vma.backing, VmaBacking::Anonymous) {
                if let Some((src_pa, _)) = cur {
                    let cur_pa = src_pa.0 & !(PAGE_SIZE_BYTES - 1);
                    if reuse_ok(cur_pa) {
                        let pte_flags = vma.page_flags();
                        let restored = {
                            let _pt = self.lock_page_table();
                            let still_current = M::translate(Va(va_page))
                                .map(|(pa, _)| pa.0 & !(PAGE_SIZE_BYTES - 1)) == Some(cur_pa);
                            if still_current {
                                // SAFETY: the held per-mm PTE lock validates and rewrites
                                // the same leaf without admitting a peer replacement.
                                unsafe { M::map(Va(va_page), Pa(cur_pa), pte_flags, PageSize::P4K); }
                            }
                            still_current
                        };
                        if !restored { return Ok(()); }
                        // debug-cow: the frame is now writable + exclusively
                        // owned (Linux wp_page_reuse) — it will legitimately be
                        // mutated, so drop any RO-shared snapshot to avoid a
                        // false [COW-CORRUPT] at free. No-op when feature off.
                        crate::debug_cow::forget(cur_pa);
                        return Ok(());
                    }
                }
            }
            // MAP_SHARED of a page-frame-backed file (memfd/tmpfs): a write
            // fault must make the SHARED frame itself writable in place (Linux
            // shmem dirty path) — never COW-copy, or this write diverges from
            // the file + every peer mapper (lost-write corruption). The page is
            // RO here only because a prior fork W-stripped it (or mprotect did);
            // re-install the SAME inode frame writable. No alloc, no copy, no
            // refcount change (we keep our existing reference to `cur`).
            if vma.flags.contains(VmaFlags::SHARED) && !cfg!(feature = "debug-no-shmem") {
                if let (VmaBacking::File { backing, off }, Some((src_pa, _))) = (&vma.backing, cur) {
                    let cur_pa = src_pa.0 & !(PAGE_SIZE_BYTES - 1);
                    let snapshot = crate::file_rmap::FileFaultSnapshot::new(&**backing);
                    let foff = off.wrapping_add(va_page - vma.start.as_u64());
                    // Linux `wp_page_shared` calls `page_mkwrite` before it
                    // makes the leaf writable, for the same reasons the
                    // not-present arm does: the block behind a hole is reserved
                    // here, the page is dirtied here, and a refusal is still
                    // reportable here. `Io` becomes SIGBUS and `NoMem` re-takes
                    // the fault after the out-of-memory selector runs, which is
                    // what the reference's own fault-error fold does with a
                    // filesystem error from this call.
                    match backing.page_mkwrite(foff) {
                        Ok(()) => {}
                        Err(crate::vma::FileBackingError::NoMem) => return Err(Error::NoMem),
                        Err(crate::vma::FileBackingError::Again) => return Err(Error::Again),
                        Err(_) => return Err(Error::Io),
                    }
                    let shared = match backing.dax_frame(foff) {
                        Some(pa) => Ok(Some(crate::vma::SharedFrame { pa, map_ref_held: false })),
                        None => backing.shared_frame(foff),
                    };
                    let shared = match shared {
                        Ok(shared) => shared,
                        Err(crate::vma::FileBackingError::NoMem) => return Err(Error::NoMem),
                        Err(crate::vma::FileBackingError::Again) => return Err(Error::Again),
                        Err(_) => return Err(Error::Io),
                    };
                    if let Some(frame) = shared {
                        // A DAX write can allocate storage where a read previously
                        // mapped a hole. Retain the new frame across the PTE swap.
                        let replace = frame.pa != cur_pa;
                        if replace && !frame.map_ref_held { inc_ref(frame.pa); }
                        let installed = {
                            let _pt = self.lock_page_table();
                            let still_current = snapshot.current() && M::translate(Va(va_page))
                                .map(|(pa, _)| pa.0 & !(PAGE_SIZE_BYTES - 1)) == Some(cur_pa);
                            if still_current {
                                // SAFETY: this PTE still owns cur_pa and the backing
                                // frame remains referenced throughout the replacement.
                                unsafe { M::map(Va(va_page), Pa(frame.pa), vma.page_flags(), PageSize::P4K); }
                            }
                            still_current
                        };
                        if replace && installed {
                            hal::tlb::shootdown_others_va(va_page, self.cpumask_full().as_words());
                            dec_ref(cur_pa);
                        } else if replace || frame.map_ref_held {
                            dec_ref(frame.pa);
                        }
                        return Ok(());
                    }
                }
            }
            // debug-cow: we are about to COW-copy this anon frame, i.e. we
            // treat it as still RO-shared (reuse_ok was false). If the
            // struct-page refcount says it is exclusively owned (rc<=1) the
            // accounting under-counted a live PTE — the residual-bug signature
            // (a peer still maps a frame we believe nobody else holds). Cheap
            // O(1) read; no walk. Anonymous-only: File/KernelBytes private
            // pages legitimately copy while rc==1.
            #[cfg(feature = "debug-cow")]
            if matches!(vma.backing, VmaBacking::Anonymous) {
                if let Some((src_pa, _)) = cur {
                    let cur_pa = src_pa.0 & !(PAGE_SIZE_BYTES - 1);
                    let rc = frame_refcount(cur_pa);
                    if rc <= 1 {
                        klog::write_raw(b"[COW-RC] under-count frame="); klog::write_hex_u64(cur_pa);
                        klog::write_raw(b" va="); klog::write_hex_u64(va_page);
                        klog::write_raw(b" rc="); klog::write_dec_u64(rc as u64);
                        klog::write_raw(b"\n");
                    }
                }
            }
            // A write-protection fault with NO present leaf is not a real CoW —
            // there is nothing to copy. Post-normalization (line ~997) it means
            // the leaf was zapped by a peer CPU of the SAME mm between the
            // normalization `translate` and the re-read `cur` above — an SMP
            // TOCTOU the single-`translate` normalization can't see. The old
            // code fell through and alloc+ZERO-filled a fresh frame, installing
            // zeros over File / KernelBytes content (the EOF-straddling
            // .data/.dynamic tail of a freshly-mapped shared library) → ld.so
            // silently skipped DT_NEEDED deps and tripped dl-version.c's
            // `needed != NULL` assert. Mirror the read/exec Protection arm
            // below: flush and let the refault take the NotPresent path, which
            // reads the correct backing bytes. NEVER zero over backing content.
            let (src_pa, _) = match cur {
                Some(c) => c,
                None => {
                    let va_page = va.as_u64() & !(PAGE_SIZE_BYTES - 1);
                    // SAFETY: privileged TLB invalidation legal at CPL=0/EL1;
                    // drops any stale entry so the refault re-reads the backing.
                    unsafe { M::flush_va(Va(va_page)); }
                    return Ok(());
                }
            };
            // Shared frame (refcount > 1): alloc fresh + copy the current bytes
            // + install writable + dec_ref the shared source below.
            charge_anon()?;
            let new_pa = match alloc_frame() {
                Some(pa) => pa,
                None => {
                    uncharge_anon();
                    return Err(Error::NoMem);
                }
            };
            let pte_flags = vma.page_flags();
            #[cfg(feature = "debug-atexit")]
            if let VmaBacking::File { backing, off } = &vma.backing {
                let foff = off.wrapping_add(va_page - vma.start.as_u64());
                crate::tailwatch::log_install(b"cowcopy", backing.ino(), foff, va_page, new_pa, 0);
            }
            let source_pa = src_pa.0 & !(PAGE_SIZE_BYTES - 1);
            // The source PTE is our only ownership proof for this raw HHDM
            // copy.  Revalidate it and perform the copy while holding the
            // per-mm PTE lock; otherwise a peer may retire/reuse source_pa
            // between the lockless `cur` read and the copy, or get replaced by
            // this stale COW result.  Allocation and all backing work happened
            // before this short non-sleeping critical section.
            let displaced = {
                let _pt = self.lock_page_table();
                let still_current = M::translate(Va(va_page))
                    .map(|(pa, _)| pa.0 & !(PAGE_SIZE_BYTES - 1)) == Some(source_pa);
                if !still_current {
                    None
                } else {
                    // SAFETY: source_pa remains PTE-owned until this lock is
                    // released; new_pa is private to this fault and both HHDM
                    // ranges are one page, non-overlapping mappings.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (hhdm_offset + source_pa) as *const u8,
                            (hhdm_offset + new_pa) as *mut u8,
                            PAGE_SIZE_BYTES as usize,
                        );
                        Some(M::map(Va(va_page), Pa(new_pa), pte_flags, PageSize::P4K))
                    }
                }
            };
            let Some(displaced) = displaced else {
                dec_ref(new_pa);
                uncharge_anon();
                return Ok(());
            };
            // F156-rmap: bind new private page to the VMA's anon_vma
            // family with the page-offset index per Linux
            // `page_add_anon_rmap`. Caller's `set_rmap` is the kernel
            // adapter that bumps the Arc and stashes it in PageMeta.
            if vma.flags.contains(VmaFlags::PRIVATE) {
                let av = self.prepare_anon_vma(va)?;
                let idx = ((va_page - vma.start.as_u64()) / PAGE_SIZE_BYTES) as u32;
                set_rmap(new_pa, &av, idx);
                self.mark_anon_page(va)?;
            }
            // SMP TLB coherence (`20§5`): this COW split rewrote the shared
            // page-table entry `va_page -> new_pa` (writable). Peer threads of
            // the SAME mm on other CPUs still cache `va_page -> old` (the
            // shared frame) and must invalidate it BEFORE we drop our
            // reference below — otherwise `old` can be freed + realloc'd while
            // a peer still reads/writes it through the stale entry. Local
            // flush already happened in `M::map`; broadcast to the others.
            // No-op on UP / aarch64 / hosted. Target only the CPUs that
            // have this mm loaded (self.cpumask), per flush_tlb_others.
            hal::tlb::shootdown_others_va(va_page, self.cpumask_full().as_words());
            // F157-A1: drop our reference to the displaced (formerly
            // W-stripped shared) frame. `M::map` above tore the old leaf down
            // and returned its PA; `dec_ref` chains into
            // pmm::setup::dec_and_maybe_free, freeing the frame iff no peer AS
            // still maps it. This REPLACES the previous manual `dec_ref(cur)`:
            // the displaced return is the authoritative torn-down PA (== `cur`
            // on UP), so accounting it here — and ONLY here — keeps refcount ==
            // live-PTE count. (Keeping both would double-dec → free-while-
            // mapped, the inverse RANK-1 corruption.)
            if let Some(old) = displaced {
                dec_ref(old.0 & !(PAGE_SIZE_BYTES - 1));
            }
            return Ok(());
    }
}
