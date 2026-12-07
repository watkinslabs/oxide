//! One authoritative restoration path for faulted and swapoff-migrated PTEs.

use super::*;

const PAGE_MASK: u64 = hal::PAGE_SIZE_BYTES - 1;
const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;

/// Restore `entry` into a fresh RAM frame at `uva`. A fault passes its access
/// mode for VMA permission enforcement; swapoff passes `None` because an
/// existing swap PTE is migrated without a user access attempt.
/// Returns true when the PTE was restored or a concurrent winner made the
/// request stale; the caller can then continue normally.
/// # C: O(page I/O + walk depth)
pub(super) fn restore_swap_entry(
    as_: &AddressSpace, uva: UserVirtAddr, entry: hal::pt_walker::SwapEntry,
    access: Option<FaultAccess>, hhdm: u64,
) -> Result<bool, vmm::Error> {
    let va_page = uva.as_u64() & !PAGE_MASK;
    #[cfg(target_arch = "x86_64")]
    type Walker = hal_x86_64::vmm::PtWalkerX86;
    #[cfg(target_arch = "aarch64")]
    type Walker = hal_aarch64::vmm::PtWalkerArm;
    let pin = as_.with_mapping_pte(uva, |vma| {
        // SAFETY: the mapping and page table are stable for this exact-entry comparison.
        let current = unsafe { hal::pt_walker::swap_entry_4k_at_root::<Walker>(as_.root_pa(), va_page, hhdm) };
        if current != Some(entry) { return Ok(None); }
        if !matches!(vma.backing, VmaBacking::Anonymous) || vma.anon_vma.is_none()
            || access.is_some_and(|a| !vma.permits(a)) { return Err(vmm::Error::Inval); }
        crate::swap::pin_swap_read(entry).map(Some).map_err(|_| vmm::Error::Io)
    });
    let Some(pin) = pin.transpose()?.flatten() else { return Ok(true); };
    let memcg = pin.memcg;
    if !cgroup::try_charge_memcg(memcg, PAGE_BYTES) { return Err(vmm::Error::NoMem); }
    let pa = match crate::setup::alloc_one_frame() {
        Some(pa) => pa,
        None => {
            cgroup::uncharge_memcg(memcg, PAGE_BYTES);
            return Err(vmm::Error::NoMem);
        }
    };
    // SAFETY: `pa` is a fresh full page and HHDM maps physical memory writable.
    let page = unsafe {
        core::slice::from_raw_parts_mut((hhdm + pa) as *mut u8, PAGE_BYTES as usize)
    };
    if crate::swap::load_page(entry, page).is_err() {
        // SAFETY: allocation is not visible in any PTE after failed I/O.
        unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
        cgroup::uncharge_memcg(memcg, PAGE_BYTES);
        return Err(vmm::Error::Io);
    }
    let installed = as_.with_mapping_pte(uva, |live| {
        let Some(anon) = live.anon_vma.as_ref() else { return false; };
        if !matches!(live.backing, VmaBacking::Anonymous) || access.is_some_and(|a| !live.permits(a)) {
            return false;
        }
        // SAFETY: the slot read pin prevents identity reuse; both mapping and PTE locks
        // stabilize this exact swap replacement and its associated accounting.
        if !unsafe { hal::pt_walker::replace_swap_4k_with_present_at_root::<Walker>(
            as_.root_pa(), va_page, entry, pa, live.page_flags(), hhdm) } { return false; }
        let index = live.anon_page_index(uva).expect("covered swap address");
        // SAFETY: the installed frame and canonical anon owner are stable until the guards drop.
        unsafe { crate::setup::set_anon_rmap_for_pa(pa, anon, index); }
        crate::setup::set_memcg_for_pa(pa, memcg);
        as_.account_swap_to_present(live);
        kassert!(crate::setup::admit_anon_lru(pa).is_ok(), "swapin anon lru admission invariant");
        // Linux `mlock_vma_folio` at rmap add: a frame entering a VM_LOCKED
        // VMA joins the unevictable LRU under the same PTE lock.
        if live.flags.contains(VmaFlags::LOCKED) { let _ = crate::setup::set_lru_unevictable(pa, true); }
        true
    }).unwrap_or(false);
    if !installed {
        // SAFETY: no PTE references `pa`; drop the provisional rmap and frame.
        unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
        // The provisional RAM charge was acquired before I/O. A stale
        // compare-and-replace owns no present PTE, so it must roll that charge
        // back with the provisional frame instead of leaking it into memcg.
        cgroup::uncharge_memcg(memcg, PAGE_BYTES);
        return Ok(true);
    }
    hal::tlb::shootdown_others_va(va_page, as_.cpumask_full().as_words());
    // The present PTE is durable before releasing its old swap slot.
    let _ = crate::swap::free_page(entry);
    Ok(true)
}

/// Restore one exact parent swap leaf after fork observes its area draining.
/// The checked replacement makes a concurrent fault/unmap harmless: stale
/// work is success because no child reference was admitted for this entry.
/// # C: O(page I/O + walk depth)
pub fn restore_swap_for_fork(
    as_: &AddressSpace, va: u64, entry: hal::pt_walker::SwapEntry,
) -> Result<(), vmm::Error> {
    let uva = UserVirtAddr::new(va).ok_or(vmm::Error::Inval)?;
    let _ = restore_swap_entry(as_, uva, entry, None, hhdm_offset())?;
    Ok(())
}
