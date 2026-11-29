//! Transfer raw leaves between disjoint ranges while the VMA writer is held.
use hal::{MmuOps, Va};
use vmm::{AddressSpace, Error};

#[cfg(target_arch = "x86_64")]
use hal_x86_64::mmu_ops::X86Mmu as Mmu;
#[cfg(target_arch = "aarch64")]
use hal_aarch64::mmu_ops::ArmMmu as Mmu;

/// Move the populated leaves and preserve holes. Only the completed prefix
/// can contain destination entries on rollback. The original intermediate
/// tables stay allocated throughout, so rollback requires no new frames.
/// # C: O(pages + TLB completion)
pub fn move_pages(mm: &AddressSpace, old: u64, new: u64, len: u64) -> Result<(), Error> {
    let page = hal::PAGE_SIZE_BYTES;
    let old_end = old.checked_add(len).ok_or(Error::Inval)?;
    let new_end = new.checked_add(len).ok_or(Error::Inval)?;
    if old % page != 0 || new % page != 0 || len % page != 0 || (old < new_end && new < old_end) {
        return Err(Error::Inval);
    }
    let root = mm.root_pa();
    let mut off = 0;
    let mut changed = false;
    let pt = mm.lock_page_table();
    let result = loop {
        if off == len { break Ok(()); }
        // SAFETY: the target mmap writer and PTE lock stabilize both roots of this move.
        match unsafe { Mmu::move_leaf_at(root, Va(old + off), Va(new + off)) } {
            Ok(Some(size)) => {
                changed = true;
                off += size.bytes();
                if off > len { break Err(Error::Inval); }
            }
            Ok(None) => off += page,
            Err(hal::pt_walker::WalkErr::HitHugeOrBlock) => break Err(Error::Inval),
            Err(_) => break Err(Error::NoMem),
        }
    };
    if changed && result.is_err() {
        let mut at = 0;
        while at < off {
            // SAFETY: this writer owns the previously cleared source slots and the moved leaves.
            let restored = unsafe { Mmu::move_leaf_at(root, Va(new + at), Va(old + at)) };
            match restored {
                Ok(size) => at += size.map_or(page, |s| s.bytes()),
                Err(_) => { hal::kassert!(false, "mremap rollback lost source table"); break; }
            }
        }
    }
    drop(pt);
    if changed {
        super::flush_user_range(mm, old..old + off);
        super::flush_user_range(mm, new..new + off);
    }
    result
}
