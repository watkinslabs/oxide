//! The page-table half of the mapping-locked protection transaction.
use core::ops::Range;
use hal::pt_walker::PtWalker;
use vmm::{AddressSpace, MprotectBackend, MprotectStep};
#[cfg(target_arch = "x86_64")]
use hal_x86_64::vmm::PtWalkerX86 as Walker;
#[cfg(target_arch = "aarch64")]
use hal_aarch64::vmm::PtWalkerArm as Walker;
#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
use crate::arm_mprotect_trace::{self, ArmMprotectProgress};
#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
const PAGE_ALIGN_MASK: u64 = !(hal::PAGE_SIZE_BYTES - 1);

pub(super) static BACKEND: MprotectBackend = MprotectBackend { change, flush: super::flush_user_range };

fn change(mm: &AddressSpace, step: &MprotectStep) -> Option<Range<u64>> {
    let root = mm.root_pa();
    let mut va = step.start.as_u64();
    let end = va + step.len as u64;
    let flags = step.prot.to_page_flags().with_pkey(step.pkey);
    let hhdm = super::hhdm_offset();
    let mut changed: Option<Range<u64>> = None;
    #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
    let mut trace = ArmMprotectProgress::default();
    #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect-detail"))]
    arm_mprotect_begin(root, va, step.len, step.len as u64 / hal::PAGE_SIZE_BYTES);
    let _pt = mm.lock_page_table();
    while va < end {
        // SAFETY: the VMM holds this mm's mapping write guard, validated the
        // huge-page alignment, and the page-table guard pins each walked entry.
        let entry = unsafe { hal::pt_walker::protect_leaf_at_root::<Walker>(root, va, end, hhdm, flags, |raw, level| {
            if level == 3 && step.private_anon_reuse {
                return crate::setup::can_reuse_anon_exclusive(raw & Walker::PHYS_MASK);
            }
            #[cfg(target_arch = "x86_64")]
            if step.shared_dirty_reuse { return Walker::leaf_is_dirty(raw); }
            false
        }) };
        #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
        {
            trace.scan();
            if let Some(raw) = entry.old {
                trace.present();
                if flags.contains(hal::PageFlags::WRITE) && !entry.changed && Walker::leaf_wrprotect(raw) == raw { trace.cow_write_held(); }
                if entry.changed { trace.replaced(); }
                #[cfg(feature = "debug-arm-mprotect-detail")]
                arm_mprotect_page(va, raw & Walker::PHYS_MASK, raw);
            }
        }
        if entry.partial {
            #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
            arm_mprotect_fail(root, va, 0, entry.old.unwrap_or(0), &trace);
            hal::kassert!(false, "misaligned resident huge mapping");
        }
        if entry.changed {
            match &mut changed {
                Some(range) => range.end = entry.next_va,
                None => changed = Some(va..entry.next_va),
            }
        }
        va = entry.next_va;
    }
    #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
    arm_mprotect_trace::record(&trace);
    #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect-detail"))]
    arm_mprotect_end(root, &trace);
    changed
}


#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect-detail"))]
fn arm_mprotect_begin(root: u64, va: u64, len: usize, pages: u64) {
    klog::write_raw(b"[ARM-MPROTECT] operation begin root="); klog::write_hex_u64(root);
    klog::write_raw(b" ttbr0="); klog::write_hex_u64(hal_aarch64::read_ttbr0_el1() & PAGE_ALIGN_MASK);
    klog::write_raw(b" va="); klog::write_hex_u64(va);
    klog::write_raw(b" len="); klog::write_hex_u64(len as u64);
    klog::write_raw(b" pages="); klog::write_dec_u64(pages);
    klog::write_raw(b"\n");
}

#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect-detail"))]
fn arm_mprotect_end(root: u64, trace: &ArmMprotectProgress) {
    klog::write_raw(b"[ARM-MPROTECT] operation end root="); klog::write_hex_u64(root);
    klog::write_raw(b" ttbr0="); klog::write_hex_u64(hal_aarch64::read_ttbr0_el1() & PAGE_ALIGN_MASK);
    klog::write_raw(b" scanned="); klog::write_dec_u64(trace.scanned as u64);
    klog::write_raw(b" present="); klog::write_dec_u64(trace.present as u64);
    klog::write_raw(b" replaced="); klog::write_dec_u64(trace.replaced as u64);
    klog::write_raw(b" cow-write-held="); klog::write_dec_u64(trace.cow_write_held as u64);
    klog::write_raw(b" absent="); klog::write_dec_u64(trace.absent() as u64);
    klog::write_raw(b"\n");
}

#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
fn arm_mprotect_fail(root: u64, va: u64, pa: u64, leaf: u64, trace: &ArmMprotectProgress) {
    let totals = arm_mprotect_trace::totals_with(trace);
    klog::write_raw(b"[ARM-MPROTECT] failure root="); klog::write_hex_u64(root);
    klog::write_raw(b" ttbr0="); klog::write_hex_u64(hal_aarch64::read_ttbr0_el1() & PAGE_ALIGN_MASK);
    klog::write_raw(b" va="); klog::write_hex_u64(va);
    klog::write_raw(b" pa="); klog::write_hex_u64(pa);
    klog::write_raw(b" old="); klog::write_hex_u64(leaf);
    klog::write_raw(b" calls="); klog::write_dec_u64(totals.calls);
    klog::write_raw(b" scanned="); klog::write_dec_u64(totals.scanned);
    klog::write_raw(b" present="); klog::write_dec_u64(totals.present);
    klog::write_raw(b" replaced="); klog::write_dec_u64(totals.replaced);
    klog::write_raw(b" cow-write-held="); klog::write_dec_u64(totals.cow_write_held);
    klog::write_raw(b" absent="); klog::write_dec_u64(totals.absent());
    klog::write_raw(b"\n");
}

#[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect-detail"))]
fn arm_mprotect_page(va: u64, pa: u64, leaf: u64) {
    klog::write_raw(b"[ARM-MPROTECT] page va="); klog::write_hex_u64(va);
    klog::write_raw(b" pa="); klog::write_hex_u64(pa);
    klog::write_raw(b" old="); klog::write_hex_u64(leaf);
    klog::write_raw(b"\n");
}

