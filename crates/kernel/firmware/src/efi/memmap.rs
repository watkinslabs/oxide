//! EFI memory-map decode for runtime services: which regions the runtime page
//! table maps, at which virtual address, with which protection.

use super::uapi::*;

/// One decoded memory descriptor.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Desc { pub ty: u32, pub pa: u64, pub va: u64, pub pages: u64, pub attr: u64 }

impl Desc {
    /// Region length in bytes; `None` on overflow. # C: O(1)
    pub fn bytes(&self) -> Option<u64> { self.pages.checked_mul(EFI_PAGE_BYTES) }
    /// # C: O(1)
    pub fn is_runtime(&self) -> bool { self.attr & EFI_MEMORY_RUNTIME != 0 }
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> { Some(u32::from_le_bytes(d.get(off..off + 4)?.try_into().ok()?)) }
fn u64_at(d: &[u8], off: usize) -> Option<u64> { Some(u64::from_le_bytes(d.get(off..off + 8)?.try_into().ok()?)) }

/// Descriptors of `map` at the firmware-reported `stride`; empty when the
/// stride cannot carry `Attribute`. # C: O(1) per item
pub fn descs(map: &[u8], stride: usize) -> impl Iterator<Item = Desc> + '_ {
    let stride = if stride < DESC_MIN { map.len() + 1 } else { stride };
    map.chunks_exact(stride).filter_map(|d| Some(Desc {
        ty: u32_at(d, DESC_TYPE)?, pa: u64_at(d, DESC_PHYS)?, va: u64_at(d, DESC_VIRT)?,
        pages: u64_at(d, DESC_PAGES)?, attr: u64_at(d, DESC_ATTR)?,
    }))
}

/// Runtime regions of `map`. # C: O(1) per item
pub fn runtime_regions(map: &[u8], stride: usize) -> impl Iterator<Item = Desc> + '_ {
    descs(map, stride).filter(Desc::is_runtime)
}

/// Whether every runtime region carries an installed virtual address: one
/// stamped "no mapping" means runtime services are unavailable. # C: O(n)
pub fn virtmap_complete(map: &[u8], stride: usize) -> bool {
    let mut any = false;
    for d in runtime_regions(map, stride) {
        if d.va == NO_VIRT_MAPPING { return false; }
        any = true;
    }
    any
}

/// Physical address behind firmware virtual address `va`. # C: O(n)
pub fn virt_to_phys(map: &[u8], stride: usize, va: u64) -> Option<u64> {
    runtime_regions(map, stride).find_map(|d| {
        let off = va.checked_sub(d.va)?;
        (d.va != NO_VIRT_MAPPING && off < d.bytes()?).then(|| d.pa + off)
    })
}

/// Page protection of one runtime-region mapping.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Prot { Device, Ro, Rox, Rw, Rwx }

/// Protection for runtime region `d`: device memory for MMIO; otherwise the
/// firmware's RO/XP attributes, executable only for runtime code. `misaligned_code`
/// records that an earlier runtime-code region was not page-aligned, after
/// which every misaligned region must stay executable. # C: O(1)
pub fn prot(d: &Desc, misaligned_code: &mut bool) -> Prot {
    if d.ty == EFI_MEMORY_MAPPED_IO { return Prot::Device; }
    let misaligned = d.pa % EFI_PAGE_BYTES != 0;
    if misaligned {
        *misaligned_code |= d.ty == EFI_RUNTIME_SERVICES_CODE;
        return if *misaligned_code { Prot::Rwx } else { Prot::Rw };
    }
    if d.attr & (EFI_MEMORY_XP | EFI_MEMORY_RO) == EFI_MEMORY_XP | EFI_MEMORY_RO { return Prot::Ro; }
    if d.attr & EFI_MEMORY_RO != 0 { return Prot::Rox; }
    if d.attr & (EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_XP) == EFI_MEMORY_XP
        || d.ty != EFI_RUNTIME_SERVICES_CODE { return Prot::Rw; }
    Prot::Rwx
}
