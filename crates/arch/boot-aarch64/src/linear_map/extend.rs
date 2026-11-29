//! Replace temporary block mappings with page-granular mappings of discovered RAM.

use super::*;
use boot_info::{BootMemKind, BootMemRegion};

fn bootstrap(slot: usize) -> bool { l1_slot_kind(slot) == L1Slot::PageTable }

fn intersects(ram: &[(u64, u64)], start: u64, size: u64) -> bool {
    ram.iter().any(|&(lo, hi)| lo < start + size && hi > start)
}

/// Page-table bytes needed outside the static bootstrap map.
pub(crate) fn table_bytes(ram: &[(u64, u64)]) -> Option<u64> {
    let limit = L1_ENTRIES as u64 * L1_SPAN_BYTES;
    if ram.iter().any(|&(lo, hi)| lo >= hi || hi > limit || (lo | hi) & (PAGE_BYTES - 1) != 0) {
        return None;
    }
    let mut pages = 0;
    for slot in 0..L1_ENTRIES {
        let base = slot as u64 * L1_SPAN_BYTES;
        if bootstrap(slot) || !intersects(ram, base, L1_SPAN_BYTES) { continue; }
        pages += 1;
        for middle in 0..ENTRIES_PER_TABLE {
            if intersects(ram, base + middle as u64 * L2_SPAN_BYTES, L2_SPAN_BYTES) { pages += 1; }
        }
    }
    Some(pages * PAGE_BYTES)
}

/// Carve the new tables only from usable pages already accessible through the bootstrap map.
pub(crate) fn table_pool(map: &[BootMemRegion], bytes: u64) -> Option<u64> {
    let upper = DEVICE_FIRST_L1_SLOT as u64 * L1_SPAN_BYTES;
    map.iter().filter(|r| r.kind == BootMemKind::Usable).find_map(|r| {
        let base = r.base_pa.max(RAM_BASE_PA).checked_add(PAGE_BYTES - 1)? & !(PAGE_BYTES - 1);
        let end = r.base_pa.checked_add(r.len)?.min(upper);
        (base.checked_add(bytes)? <= end).then_some(base)
    })
}

/// Build a full slot off-line. Device holes keep device attributes at both lower levels.
fn build_slot(slot: usize, ram: &[(u64, u64)], pool: u64, tables: &mut [u64]) -> usize {
    let base = slot as u64 * L1_SPAN_BYTES;
    let mut used = ENTRIES_PER_TABLE;
    for mid in 0..ENTRIES_PER_TABLE {
        let start = base + mid as u64 * L2_SPAN_BYTES;
        if !intersects(ram, start, L2_SPAN_BYTES) {
            tables[mid] = start | DEVICE_BLOCK_BITS;
            continue;
        }
        tables[mid] = table_desc(pool + used as u64 * 8);
        let leaves = &mut tables[used..used + ENTRIES_PER_TABLE];
        for (i, leaf) in leaves.iter_mut().enumerate() {
            *leaf = (start + i as u64 * PAGE_BYTES) | DEVICE_BLOCK_BITS | TABLE_BITS;
        }
        for &(lo, hi) in ram {
            let first = lo.max(start);
            let end = hi.min(start + L2_SPAN_BYTES);
            if first >= end { continue; }
            for pa in (first..end).step_by(PAGE_BYTES as usize) {
                leaves[((pa - start) / PAGE_BYTES) as usize] = pa | NORMAL_PAGE_BITS;
            }
        }
        used += ENTRIES_PER_TABLE;
    }
    used
}

/// # Safety
/// BSP only, before PMM startup. The caller owns and reserves the entire pool.
/// The executing image and stack use a separate TTBR1 mapping.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn install(ram: &[(u64, u64)], mut pool: u64, bytes: u64) {
    extern "C" { static _sb_l1_ident: u64; }
    let root = core::ptr::addr_of!(_sb_l1_ident) as *mut u64;
    let mut remaining = bytes / 8;
    for slot in 0..L1_ENTRIES {
        if bootstrap(slot) || !intersects(ram, slot as u64 * L1_SPAN_BYTES, L1_SPAN_BYTES) { continue; }
        // SAFETY: exclusive boot table pool is within the existing normal-memory mapping.
        let tables = unsafe { core::slice::from_raw_parts_mut(
            (crate::selfboot::ARM_SELFBOOT_HHDM + pool) as *mut u64, remaining as usize) };
        let used = build_slot(slot, ram, pool, tables);
        // SAFETY: shared identity/HHDM L1 is owned by the boot CPU. Break the live block,
        // invalidate its translations, and publish the fully initialized table before use.
        unsafe {
            let entry = root.add(slot);
            entry.write_volatile(0);
            core::arch::asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack, preserves_flags));
            entry.write_volatile(table_desc(pool));
            core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        }
        pool += used as u64 * 8;
        remaining -= used as u64;
    }
    assert_eq!(remaining, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_ram_crosses_four_gib_without_turning_device_holes_into_normal_memory() {
        let high = 4 * L1_SPAN_BYTES;
        let small = [(RAM_BASE_PA, high), (high + PAGE_BYTES, high + 3 * PAGE_BYTES)];
        assert_eq!(table_bytes(&small), Some(2 * PAGE_BYTES));
        let mut tables = [0; 2 * ENTRIES_PER_TABLE];
        assert_eq!(build_slot(4, &small, RAM_BASE_PA, &mut tables), tables.len());
        assert_eq!(tables[ENTRIES_PER_TABLE], high | DEVICE_BLOCK_BITS | TABLE_BITS);
        assert_eq!(tables[ENTRIES_PER_TABLE + 1], (high + PAGE_BYTES) | NORMAL_PAGE_BITS);
        assert_eq!(tables[1], (high + L2_SPAN_BYTES) | DEVICE_BLOCK_BITS);
        assert_eq!(table_bytes(&[(RAM_BASE_PA, 5 * L1_SPAN_BYTES)]), Some(513 * PAGE_BYTES));
    }
}
