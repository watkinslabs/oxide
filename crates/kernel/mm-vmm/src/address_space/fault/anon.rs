use alloc::sync::Arc;

use hal::{MmuOps, Pa, PageSize, UserVirtAddr, Va, PAGE_SIZE_BYTES};

use crate::vma::Vma;
use crate::{AnonVma, Error, KResult};

use super::super::AddressSpace;

impl AddressSpace {
    /// Install a zeroed anonymous page and bind its rmap owner.
    /// # SAFETY: caller supplies the live MMU and valid PMM callbacks.
    /// # C: O(page)
    pub(super) unsafe fn handle_anonymous_not_present<M, A, DR, SR, CA, UA>(
        &self,
        va: UserVirtAddr,
        vma: &Vma,
        hhdm_offset: u64,
        uffd_wp: hal::PageFlags,
        alloc_frame: &mut A,
        dec_ref: &mut DR,
        set_rmap: &mut SR,
        charge_anon: &mut CA,
        uncharge_anon: &mut UA,
    ) -> KResult<()>
    where
        M: MmuOps,
        A: FnMut() -> Option<u64>,
        DR: FnMut(u64),
        SR: FnMut(u64, &Arc<AnonVma>, u64),
        CA: FnMut() -> KResult<()>,
        UA: FnMut(),
    {
        let av = vma.anon_vma.as_ref().ok_or(Error::Inval)?;
        charge_anon()?;
        let pa = match alloc_frame() {
            Some(pa) => pa,
            None => { uncharge_anon(); return Err(Error::NoMem); }
        };
        // SAFETY: pa is a fresh frame whose writable HHDM mirror spans one page.
        unsafe {
            let dst = (hhdm_offset + pa) as *mut u8;
            hal::zerotrap::trap(dst as *const u8, PAGE_SIZE_BYTES as usize);
            core::ptr::write_bytes(dst, 0, PAGE_SIZE_BYTES as usize);
        }
        let va_page = va.as_u64() & !(PAGE_SIZE_BYTES - 1);
        let pte_flags = vma.page_flags() | uffd_wp;
        #[cfg(feature = "debug-atexit")]
        if (0x7ffff6000000..0x7ffff8000000).contains(&va_page) {
            crate::tailwatch::log_install(b"anon", 0, 0, va_page, pa, self.root_pa);
        }
        // A sibling can win the same first-touch while this task allocates and
        // zeroes its frame.  Preserve that page; a zero-fill must never replace
        // a live anonymous write.
        // SAFETY: `va_page` is page-aligned by the mask above and `pa` is the fresh
        // 4 KiB frame this task still holds the only reference to, so it owns `pa`
        // until the install wins; on a false return it drops that reference below.
        let installed = unsafe {
            self.commit_fault_leaf::<M>(vma, Va(va_page), Pa(pa), pte_flags, PageSize::P4K,
                || true, |live| {
                    let idx = live.anon_page_index(va).expect("covered fault address");
                    set_rmap(pa, av, idx);
                    live.anon_pages.store(true, core::sync::atomic::Ordering::Release);
                })
        };
        if installed != Ok(true) {
            dec_ref(pa);
            uncharge_anon();
            return installed.map(|_| ());
        }
        Ok(())
    }
}
