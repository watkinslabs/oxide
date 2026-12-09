//! aarch64 EFI runtime services: the runtime page table built from the
//! retained memory map's installed virtual addresses, and serialized calls.
//!
//! Enabled only when every runtime region carries a virtual address (the boot
//! stub installed one with SetVirtualAddressMap, or the firmware lacks it and
//! the addresses are physical); otherwise runtime services stay off.

use super::memmap::{prot, runtime_regions, virt_to_phys, virtmap_complete, Prot};
use super::uapi::*;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use hal::{MmuOps, Pa, PageFlags, PageSize, Va};
use hal_aarch64::mmu_ops::ArmMmu;
use sync::{Spinlock, TaskList};

/// Runtime page-table root (TTBR0 image); 0 = runtime services unavailable.
static RT_ROOT: AtomicU64 = AtomicU64::new(0);
/// Firmware virtual address of `EFI_RUNTIME_SERVICES`.
static RT_TABLE_VA: AtomicU64 = AtomicU64::new(0);
/// `EFI_RT_SUPPORTED_*` mask.
static RT_SUPPORTED: AtomicU32 = AtomicU32::new(0);
static ENABLED: AtomicBool = AtomicBool::new(false);
/// Firmware runtime services are not reentrant: one call at a time.
static RT_LOCK: Spinlock<(), TaskList> = Spinlock::new(());

fn flags(p: Prot) -> PageFlags {
    match p {
        Prot::Device => PageFlags::READ | PageFlags::WRITE | PageFlags::NO_CACHE,
        Prot::Ro => PageFlags::READ,
        Prot::Rox => PageFlags::READ | PageFlags::EXEC,
        Prot::Rw => PageFlags::READ | PageFlags::WRITE,
        Prot::Rwx => PageFlags::READ | PageFlags::WRITE | PageFlags::EXEC,
    }
}

/// HHDM view of `len` bytes at `pa`. # C: O(1)
fn phys_slice(pa: u64, len: usize) -> Option<&'static [u8]> {
    let hhdm = hal_aarch64::mmu_ops::hhdm_offset();
    if hhdm == 0 || pa == 0 { return None; }
    // SAFETY: firmware tables, the retained map and runtime data are reserved,
    // cacheable RAM covered by the linear map for kernel life.
    Some(unsafe { core::slice::from_raw_parts(hhdm.checked_add(pa)? as *const u8, len) })
}

fn read_u32(pa: u64) -> Option<u32> { Some(u32::from_le_bytes(phys_slice(pa, 4)?.try_into().ok()?)) }

/// Map every runtime region of `map` into a fresh runtime root. # C: O(runtime pages)
fn build_root(map: &[u8], stride: usize) -> Option<u64> {
    // SAFETY: boot CPU; HHDM and the page-table frame owner are installed.
    let root = unsafe { hal_aarch64::mmu_ops::new_user_l0()? };
    let mut misaligned_code = false;
    for d in runtime_regions(map, stride) {
        let f = flags(prot(&d, &mut misaligned_code));
        let (pa0, va0) = (d.pa & !(EFI_PAGE_BYTES - 1), d.va & !(EFI_PAGE_BYTES - 1));
        for page in 0..d.pages {
            let off = page.checked_mul(EFI_PAGE_BYTES)?;
            let (va, pa) = (Va(va0.checked_add(off)?), Pa(pa0.checked_add(off)?));
            // SAFETY: `root` is this function's unpublished table; frames come
            // from the page-table owner charged to it.
            hal::table_frames::with_spare(root, |spare| unsafe { ArmMmu::map_at(root, va, pa, f, PageSize::P4K, spare) }).ok()?;
        }
    }
    Some(root)
}

/// Enable runtime services from the boot handoff. Idempotent.
/// # C: O(map descriptors + runtime pages)
/// # Ctx: boot CPU, after PMM/HHDM and the page-table frame owner
pub fn init(fw: &::fdt::EfiFirmware) -> bool {
    if ENABLED.load(Ordering::Acquire) { return true; }
    let stride = fw.desc_size as usize;
    let Some(map) = phys_slice(fw.mmap_pa, fw.mmap_size as usize) else { return false };
    if !virtmap_complete(map, stride) {
        klog::kwarn!("efi: UEFI virtual mapping missing or invalid -- runtime services will not be available");
        return false;
    }
    let Some(systab) = phys_slice(fw.systab_pa, SYSTAB_BYTES) else { return false };
    let field = |off: usize| u64::from_le_bytes(systab[off..off + 8].try_into().unwrap_or([0; 8]));
    let (rt_va, nr, tables_va) = (field(SYSTAB_RUNTIME), field(SYSTAB_NR_TABLES), field(SYSTAB_TABLES));
    let entries = virt_to_phys(map, stride, tables_va).unwrap_or(tables_va);
    let entries = usize::try_from(nr).ok().and_then(|n| n.checked_mul(CONFIG_ENTRY_BYTES))
        .and_then(|len| phys_slice(entries, len)).unwrap_or(&[]);
    let supported = super::config::runtime_supported(entries, read_u32);
    let Some(root) = build_root(map, stride) else {
        klog::kwarn!("efi: runtime services remap failed");
        return false;
    };
    RT_ROOT.store(root, Ordering::Release);
    RT_TABLE_VA.store(rt_va, Ordering::Release);
    RT_SUPPORTED.store(supported, Ordering::Release);
    ENABLED.store(true, Ordering::Release);
    klog::kinfo!("efi: runtime services enabled");
    true
}

/// Enable runtime services from the retained tree's `/chosen` EFI handoff.
/// # C: O(struct_block_size) + `init`
/// # Ctx: boot CPU, after PMM/HHDM and the page-table frame owner
pub fn init_from_fdt() -> bool {
    crate::fdt::blob().and_then(::fdt::efi_firmware).is_some_and(|fw| init(&fw))
}

/// Whether runtime services are on and every service in `mask` is supported.
/// # C: O(1)
pub fn supported(mask: u32) -> bool {
    ENABLED.load(Ordering::Acquire) && RT_SUPPORTED.load(Ordering::Acquire) & mask == mask
}

/// `GetTime()`; `None` when unavailable or the firmware reports an error.
/// # C: O(firmware)
/// # Ctx: task context; masks IRQs for the call
pub fn get_time() -> Option<(EfiTime, EfiTimeCap)> {
    if !supported(RT_SUPPORTED_GET_TIME) { return None; }
    let (root, rt) = (RT_ROOT.load(Ordering::Acquire), RT_TABLE_VA.load(Ordering::Acquire));
    let mut t = EfiTime::default();
    let mut cap = EfiTimeCap::default();
    let _serial = RT_LOCK.lock();
    type GetTimeFn = unsafe extern "C" fn(*mut EfiTime, *mut EfiTimeCap) -> u64;
    // SAFETY: `root` maps every runtime region including the services table at
    // `rt`; the GetTime slot holds an AAPCS64 entry point valid under it, and
    // the out-pointers are live kernel-stack records in TTBR1.
    let status = unsafe {
        hal_aarch64::efi_rt::call(root, || {
            let entry = core::ptr::read_volatile((rt + RT_GET_TIME as u64) as *const u64);
            let get_time: GetTimeFn = core::mem::transmute(entry);
            get_time(&mut t, &mut cap)
        })
    };
    (status == EFI_SUCCESS).then_some((t, cap))
}

/// `SetTime()`; the firmware status, `None` when the service is unavailable.
/// # C: O(firmware)
/// # Ctx: task context; masks IRQs for the call
pub fn set_time(t: &EfiTime) -> Option<u64> {
    if !supported(RT_SUPPORTED_SET_TIME) { return None; }
    let (root, rt) = (RT_ROOT.load(Ordering::Acquire), RT_TABLE_VA.load(Ordering::Acquire));
    let time = *t;
    let _serial = RT_LOCK.lock();
    type SetTimeFn = unsafe extern "C" fn(*const EfiTime) -> u64;
    // SAFETY: `root` maps every runtime region including the services table at
    // `rt`; the SetTime slot holds an AAPCS64 entry point valid under it, and
    // the in-pointer is a live kernel-stack record in TTBR1.
    let status = unsafe {
        hal_aarch64::efi_rt::call(root, || {
            let entry = core::ptr::read_volatile((rt + RT_SET_TIME as u64) as *const u64);
            let set_time: SetTimeFn = core::mem::transmute(entry);
            set_time(&time)
        })
    };
    Some(status)
}
