// Runtime-region decode: completeness, translation, protections, and the
// properties-table mask.

use alloc::vec::Vec;
use crate::efi::config::runtime_supported;
use crate::efi::memmap::*;
use crate::efi::uapi::*;

const STRIDE: usize = 48;

fn desc(ty: u32, pa: u64, va: u64, pages: u64, attr: u64) -> Vec<u8> {
    let mut d = alloc::vec![0u8; STRIDE];
    d[DESC_TYPE..4].copy_from_slice(&ty.to_le_bytes());
    d[DESC_PHYS..DESC_PHYS + 8].copy_from_slice(&pa.to_le_bytes());
    d[DESC_VIRT..DESC_VIRT + 8].copy_from_slice(&va.to_le_bytes());
    d[DESC_PAGES..DESC_PAGES + 8].copy_from_slice(&pages.to_le_bytes());
    d[DESC_ATTR..DESC_ATTR + 8].copy_from_slice(&attr.to_le_bytes());
    d
}

fn map(parts: &[Vec<u8>]) -> Vec<u8> { parts.concat() }

const RT: u64 = EFI_MEMORY_RUNTIME | EFI_MEMORY_WB;

#[test]
fn a_stamped_runtime_region_disables_runtime_services() {
    let good = map(&[desc(5, 0xbe00_0000, 0x2000_0000, 4, RT), desc(7, 0x4000_0000, 0, 16, EFI_MEMORY_WB)]);
    assert!(virtmap_complete(&good, STRIDE));
    let stamped = map(&[desc(5, 0xbe00_0000, 0x2000_0000, 4, RT), desc(6, 0xbf00_0000, NO_VIRT_MAPPING, 1, RT)]);
    assert!(!virtmap_complete(&stamped, STRIDE));
    let none = map(&[desc(7, 0x4000_0000, 0, 16, EFI_MEMORY_WB)]);
    assert!(!virtmap_complete(&none, STRIDE), "no runtime region, nothing to call");
    assert!(!virtmap_complete(&good, 8), "undecodable stride");
}

#[test]
fn virtual_addresses_translate_inside_runtime_regions_only() {
    let m = map(&[desc(6, 0xbf00_0000, 0x2010_0000, 2, RT), desc(7, 0x4000_0000, 0x4000_0000, 16, EFI_MEMORY_WB)]);
    assert_eq!(virt_to_phys(&m, STRIDE, 0x2010_0018), Some(0xbf00_0018));
    assert_eq!(virt_to_phys(&m, STRIDE, 0x2010_1fff), Some(0xbf00_1fff));
    assert_eq!(virt_to_phys(&m, STRIDE, 0x2010_2000), None, "one past the end");
    assert_eq!(virt_to_phys(&m, STRIDE, 0x4000_0010), None, "not a runtime region");
}

#[test]
fn protections_follow_type_and_attributes() {
    let mut mis = false;
    let p = |ty, attr, mis: &mut bool| prot(&Desc { ty, pa: 0x1000, va: 0x1000, pages: 1, attr: attr | RT }, mis);
    assert_eq!(p(EFI_MEMORY_MAPPED_IO, 0, &mut mis), Prot::Device);
    assert_eq!(p(EFI_RUNTIME_SERVICES_CODE, 0, &mut mis), Prot::Rwx);
    assert_eq!(p(EFI_RUNTIME_SERVICES_DATA, 0, &mut mis), Prot::Rw);
    assert_eq!(p(EFI_RUNTIME_SERVICES_CODE, EFI_MEMORY_RO, &mut mis), Prot::Rox);
    assert_eq!(p(EFI_RUNTIME_SERVICES_CODE, EFI_MEMORY_RO | EFI_MEMORY_XP, &mut mis), Prot::Ro);
    assert_eq!(p(EFI_RUNTIME_SERVICES_CODE, EFI_MEMORY_XP, &mut mis), Prot::Rw);
    assert!(!mis);
    let odd = |ty, mis: &mut bool| prot(&Desc { ty, pa: 0x1800, va: 0x1800, pages: 1, attr: RT }, mis);
    assert_eq!(odd(EFI_RUNTIME_SERVICES_DATA, &mut mis), Prot::Rw);
    assert_eq!(odd(EFI_RUNTIME_SERVICES_CODE, &mut mis), Prot::Rwx);
    assert_eq!(odd(EFI_RUNTIME_SERVICES_DATA, &mut mis), Prot::Rwx, "after misaligned code");
}

#[test]
fn properties_table_masks_runtime_services() {
    let mut entries = alloc::vec![0u8; CONFIG_ENTRY_BYTES * 2];
    entries[CONFIG_ENTRY_BYTES..CONFIG_ENTRY_BYTES + 16].copy_from_slice(&RT_PROPERTIES_TABLE_GUID);
    entries[CONFIG_ENTRY_BYTES + CONFIG_ENTRY_TABLE..].copy_from_slice(&0xbf00_0000u64.to_le_bytes());
    let read = |pa| (pa == 0xbf00_0004).then_some(RT_SUPPORTED_GET_TIME | RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP);
    let mask = runtime_supported(&entries, read);
    assert_eq!(mask & RT_SUPPORTED_TIME_SERVICES, RT_SUPPORTED_GET_TIME);
    assert_eq!(runtime_supported(&entries[..CONFIG_ENTRY_BYTES], read), RT_SUPPORTED_ALL, "no table");
    assert_eq!(runtime_supported(&entries, |_| None), RT_SUPPORTED_ALL, "unreadable table");
}
