// Making a retained EFI memory map honest about what this boot installed.
//
// Ungated on purpose. Every decision here is pure — a stride, an offset and a
// bit — and it is decided ONCE for a map that the next kernel walks blind:
// there is nothing downstream that can notice a wrong answer, so the answer
// has to be checkable without a machine.

/// Offset of `VirtualStart` in an EFI memory descriptor.
const OFF_VIRT_ADDR: usize = 16;
/// Offset of `Attribute` in an EFI memory descriptor.
const OFF_ATTRIBUTE: usize = 32;
/// Smallest descriptor this can decode: through `Attribute`.
pub const MIN_DESC_SIZE: usize = OFF_ATTRIBUTE + 8;
/// `EFI_MEMORY_RUNTIME` — the region must be mapped for runtime services.
pub const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

/// The value a `VirtualStart` carries when NO virtual translation was
/// installed for it.
///
/// A reader treats it as the signal to give up on runtime services rather than
/// as an address, which is the only safe reading: a descriptor left at
/// whatever the firmware happened to have there names a virtual address
/// nothing chose, and a kernel that believes it builds page tables for it.
pub const NO_VIRT_MAPPING: u64 = u64::MAX;

/// Stamp every runtime region in `map` as having no virtual translation.
///
/// THE BOOT THAT DOES NOT INSTALL ONE MUST SAY SO. `VirtualStart` is defined
/// by the firmware interface only after a virtual map has been installed;
/// before that it holds whatever the firmware left, and a later kernel handed
/// the map has no way to tell the difference between a real address and a
/// leftover. Measured: a relocated kernel took a leftover for an address and
/// died building page tables for it, having otherwise brought the whole
/// machine up.
///
/// Descriptors shorter than [`MIN_DESC_SIZE`], or a stride that does not
/// divide the map into whole descriptors, leave the map untouched — editing a
/// layout this cannot decode would write the field of some other descriptor.
/// # C: O(map_len / desc_size)
pub fn mark_no_virtual_mapping(map: &mut [u8], desc_size: usize) {
    if desc_size < MIN_DESC_SIZE { return; }
    let mut off = 0usize;
    while off + desc_size <= map.len() {
        let d = &mut map[off..off + desc_size];
        let attr = u64::from_le_bytes(
            d[OFF_ATTRIBUTE..OFF_ATTRIBUTE + 8].try_into().unwrap_or([0; 8]));
        if attr & EFI_MEMORY_RUNTIME != 0 {
            d[OFF_VIRT_ADDR..OFF_VIRT_ADDR + 8]
                .copy_from_slice(&NO_VIRT_MAPPING.to_le_bytes());
        }
        off += desc_size;
    }
}

/// Base of the runtime-services virtual window the boot assigns. Below every
/// user mapping a runtime call can see: the window lives only in the runtime
/// page table, never in a task's address space.
pub const RT_VIRTUAL_BASE: u64 = 512 << 20;
/// Runtime regions start on this boundary, so a 4 KiB and a 64 KiB page kernel
/// can each map the same assignment.
const RT_VIRTUAL_ALIGN: u64 = 64 << 10;
/// Section size: a region that can use section mappings gets a section-aligned
/// virtual base.
const RT_SECTION: u64 = 2 << 20;
/// Offset of `PhysicalStart` / `NumberOfPages` in a descriptor.
const OFF_PHYS_ADDR: usize = 8;
const OFF_PAGES: usize = 24;
const EFI_PAGE_BYTES: u64 = 4096;

fn field(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap_or([0; 8]))
}

/// Assign every runtime region in `map` its runtime virtual address and copy
/// those descriptors into `out` (the SetVirtualAddressMap argument); returns
/// the descriptor count, or `None` when `out` is too small.
///
/// Regions are packed upward from [`RT_VIRTUAL_BASE`]: each physical start is
/// rounded down to 64 KiB, and the virtual base rounded up to 2 MiB when the
/// region is 2 MiB-aligned and at least that large, else to 64 KiB, keeping the
/// physical offset within the rounded block. `novamap` (the firmware cannot
/// change its address map) assigns virtual = physical and copies nothing.
/// # C: O(map_len / desc_size)
pub fn assign_virtmap(map: &mut [u8], desc_size: usize, novamap: bool, out: &mut [u8]) -> Option<usize> {
    if desc_size < MIN_DESC_SIZE { return Some(0); }
    let (mut base, mut count) = (RT_VIRTUAL_BASE, 0usize);
    for d in map.chunks_exact_mut(desc_size) {
        if field(d, OFF_ATTRIBUTE) & EFI_MEMORY_RUNTIME == 0 { continue; }
        let phys = field(d, OFF_PHYS_ADDR);
        let mut virt = phys;
        if !novamap {
            let size = field(d, OFF_PAGES).checked_mul(EFI_PAGE_BYTES)?;
            let block = phys & !(RT_VIRTUAL_ALIGN - 1);
            let size = size.checked_add(phys - block)?;
            let align = if phys % RT_SECTION == 0 && size >= RT_SECTION { RT_SECTION } else { RT_VIRTUAL_ALIGN };
            base = base.checked_add(align - 1)? & !(align - 1);
            virt = base.checked_add(phys - block)?;
            base = base.checked_add(size)?;
        }
        d[OFF_VIRT_ADDR..OFF_VIRT_ADDR + 8].copy_from_slice(&virt.to_le_bytes());
        if novamap { continue; }
        out.get_mut(count * desc_size..(count + 1) * desc_size)?.copy_from_slice(d);
        count += 1;
    }
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Descriptors as the firmware writes them, at a stride WIDER than the
    /// fields — which is what real firmware reports, and what a walker using
    /// `size_of` instead of the reported stride would get wrong.
    const STRIDE: usize = 48;

    fn desc(ty: u32, phys: u64, virt: u64, pages: u64, attr: u64) -> Vec<u8> {
        let mut d = alloc::vec![0u8; STRIDE];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[OFF_VIRT_ADDR..OFF_VIRT_ADDR + 8].copy_from_slice(&virt.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[OFF_ATTRIBUTE..OFF_ATTRIBUTE + 8].copy_from_slice(&attr.to_le_bytes());
        d
    }

    fn virt_of(map: &[u8], i: usize) -> u64 {
        let o = i * STRIDE + OFF_VIRT_ADDR;
        u64::from_le_bytes(map[o..o + 8].try_into().unwrap())
    }
    fn phys_of(map: &[u8], i: usize) -> u64 {
        let o = i * STRIDE + 8;
        u64::from_le_bytes(map[o..o + 8].try_into().unwrap())
    }

    /// A leftover in a runtime region becomes the no-mapping signal; a
    /// non-runtime region is not touched, because nothing will map it and
    /// rewriting it would be a change with no reader.
    #[test]
    fn every_runtime_region_is_stamped_and_nothing_else_is() {
        let mut m: Vec<u8> = Vec::new();
        // Runtime, carrying a leftover that looks exactly like an address.
        m.extend(desc(5, 0xbee9_0000, 0xffff_ffff_fe43_2000, 4, EFI_MEMORY_RUNTIME | 0xf));
        // Ordinary RAM, virt left at zero.
        m.extend(desc(7, 0x4000_0000, 0, 0x1000, 0xf));
        // Runtime again, further down the map: a walker that stopped at the
        // first non-runtime entry would leave this one lying.
        m.extend(desc(6, 0xbef0_0000, 0x1234_5678, 2, EFI_MEMORY_RUNTIME));
        mark_no_virtual_mapping(&mut m, STRIDE);
        assert_eq!(virt_of(&m, 0), NO_VIRT_MAPPING);
        assert_eq!(virt_of(&m, 1), 0, "not a runtime region, not stamped");
        assert_eq!(virt_of(&m, 2), NO_VIRT_MAPPING);
        // …and nothing else moved: the physical addresses are the map.
        assert_eq!(phys_of(&m, 0), 0xbee9_0000);
        assert_eq!(phys_of(&m, 1), 0x4000_0000);
        assert_eq!(phys_of(&m, 2), 0xbef0_0000);
    }

    /// A stride this cannot decode leaves the map exactly as it was. Writing
    /// at a guessed offset would land in the middle of some other
    /// descriptor's fields — a corrupted memory map that still parses.
    #[test]
    fn an_undecodable_stride_changes_nothing() {
        let one = desc(5, 0xbee9_0000, 7, 4, EFI_MEMORY_RUNTIME);
        for stride in [0usize, 1, MIN_DESC_SIZE - 1] {
            let mut m = one.clone();
            mark_no_virtual_mapping(&mut m, stride);
            assert_eq!(m, one, "stride {stride}");
        }
        // A trailing partial descriptor is left alone rather than half-written.
        let mut m = one.clone();
        m.truncate(STRIDE - 1);
        let before = m.clone();
        mark_no_virtual_mapping(&mut m, STRIDE);
        assert_eq!(m, before);
    }

    /// Runtime regions are packed from the window base: 64 KiB-rounded, a
    /// 2 MiB-aligned 2 MiB region on a section boundary, the in-block offset
    /// preserved, non-runtime regions neither assigned nor copied.
    #[test]
    fn runtime_regions_get_packed_window_addresses_and_only_they_are_copied() {
        let mut m: Vec<u8> = Vec::new();
        m.extend(desc(5, 0xbe41_3000, 0, 3, EFI_MEMORY_RUNTIME));      // 12 KiB, off 0x3000
        m.extend(desc(7, 0x4000_0000, 0, 0x1000, 0xf));                // RAM
        m.extend(desc(6, 0xbe60_0000, 0, 512, EFI_MEMORY_RUNTIME));    // 2 MiB at a 2 MiB boundary
        m.extend(desc(11, 0x0901_0000, 0, 1, EFI_MEMORY_RUNTIME));     // MMIO page
        let mut out = alloc::vec![0u8; m.len()];
        assert_eq!(assign_virtmap(&mut m, STRIDE, false, &mut out), Some(3));
        assert_eq!(virt_of(&m, 0), RT_VIRTUAL_BASE + 0x3000);
        assert_eq!(virt_of(&m, 1), 0, "RAM untouched");
        // First block is 64 KiB-rounded 0x3000+12 KiB = 0x6000 bytes; the
        // section-aligned region then starts on the next 2 MiB boundary.
        assert_eq!(virt_of(&m, 2), RT_VIRTUAL_BASE + RT_SECTION);
        assert_eq!(virt_of(&m, 3), RT_VIRTUAL_BASE + 2 * RT_SECTION);
        assert_eq!(phys_of(&out, 0), 0xbe41_3000);
        assert_eq!(phys_of(&out, 1), 0xbe60_0000);
        assert_eq!(phys_of(&out, 2), 0x0901_0000);
        assert_eq!(virt_of(&out, 2), virt_of(&m, 3), "copy carries the assignment");
    }

    /// Without SetVirtualAddressMap support the runtime regions keep physical
    /// addresses, and there is nothing to hand the firmware.
    #[test]
    fn novamap_keeps_physical_addresses() {
        let mut m = desc(5, 0xbe41_3000, 0xdead, 3, EFI_MEMORY_RUNTIME);
        let mut out = alloc::vec![0u8; 0];
        assert_eq!(assign_virtmap(&mut m, STRIDE, true, &mut out), Some(0));
        assert_eq!(virt_of(&m, 0), 0xbe41_3000);
    }

    /// An output buffer that cannot hold every runtime descriptor is refused.
    #[test]
    fn a_short_virtmap_buffer_is_refused() {
        let mut m = desc(5, 0xbe41_3000, 0, 3, EFI_MEMORY_RUNTIME);
        let mut out = alloc::vec![0u8; STRIDE - 1];
        assert_eq!(assign_virtmap(&mut m, STRIDE, false, &mut out), None);
    }
}
