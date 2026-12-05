use super::*;
use alloc::{sync::Arc, vec};
use pe::{image_section as build, ImageSection};
use vmm::{MmapPlacement, VmaBacking, VmaFlags};

const OPT: usize = 0x98;
const SEC: usize = 0x188;
const SEC2: usize = SEC + 40;
const DYNAMIC_BASE: u16 = 0x0040;

/// `.text` (R+X, 0x200 file bytes claiming 0x1800 of address space) followed by
/// `.data` (R+W, no file bytes at all).
fn image(preferred: u64) -> alloc::vec::Vec<u8> {
    let mut b = vec![0u8; 0x800];
    b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[OPT + 16..OPT + 20].copy_from_slice(&0x1010u32.to_le_bytes());
    b[OPT + 24..OPT + 32].copy_from_slice(&preferred.to_le_bytes());
    b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[OPT + 56..OPT + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    b[OPT + 60..OPT + 64].copy_from_slice(&0x400u32.to_le_bytes());
    b[OPT + 70..OPT + 72].copy_from_slice(&DYNAMIC_BASE.to_le_bytes());
    b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    b[SEC..SEC + 8].copy_from_slice(b".text\0\0\0");
    b[SEC + 8..SEC + 12].copy_from_slice(&0x1800u32.to_le_bytes());
    b[SEC + 12..SEC + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[SEC + 16..SEC + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[SEC + 20..SEC + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[SEC + 36..SEC + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b[SEC2..SEC2 + 8].copy_from_slice(b".data\0\0\0");
    b[SEC2 + 8..SEC2 + 12].copy_from_slice(&0x800u32.to_le_bytes());
    b[SEC2 + 12..SEC2 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
    b[SEC2 + 36..SEC2 + 40].copy_from_slice(&0xc000_0040u32.to_le_bytes());
    b[0x410] = 0xcc; b[0x7ff] = 0xa5;
    b
}

fn mapped(as_: &AddressSpace, section: &ImageSection, base: UserVirtAddr) -> UserVirtAddr {
    let placed = as_.mmap_with_may_at(MmapPlacement::FixedNoReplace(base), section.size(),
        VmaProt::READ, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, VmaFlags::PRIVATE,
        VmaBacking::KernelBytes { data: Arc::clone(&section.bytes), off: 0 }).unwrap();
    protect_view(as_, placed, &section.spans).unwrap();
    placed
}

#[test]
fn an_image_section_is_the_image_extent_not_the_file_extent() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    assert_eq!(section.size(), 0x4000, "the section spans SizeOfImage, not the 0x800-byte file");
    assert_eq!(section.preferred_base, 0x1000_0000);
    assert_eq!(section.information.file_size, 0x800);
}

#[test]
fn each_section_lands_at_its_own_relative_address_with_its_own_protection() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let base = mapped(&as_, &section, UserVirtAddr::new(0x2000_0000).unwrap());
    let at = |offset: u64| as_.find_vma(UserVirtAddr::new(base.as_u64() + offset).unwrap()).unwrap().prot;
    assert_eq!(at(0), VmaProt::READ, "the headers stay read-only");
    assert_eq!(at(0x1000), VmaProt::READ | VmaProt::EXEC);
    assert_eq!(at(0x2000), VmaProt::READ | VmaProt::EXEC, "the zero tail belongs to its own section");
    assert_eq!(at(0x3000), VmaProt::READ | VmaProt::WRITE);
    // A flat data view would carry one protection across the whole mapping.
    assert_ne!(at(0x1000), at(0x3000));
}

#[test]
fn a_section_tail_past_its_file_bytes_is_readable_zero_filled_address_space() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    assert_eq!(section.bytes[0x1010], 0xcc, "file bytes land at the section's relative address");
    assert!(section.bytes[0x1200..0x3000].iter().all(|byte| *byte == 0));
    assert!(section.bytes[0x3000..0x4000].iter().all(|byte| *byte == 0));
    // The file's own trailing byte is outside every section and must not leak
    // into the view the way a flat mapping of the file would place it.
    assert!(!section.bytes.contains(&0xa5));
}

#[test]
fn a_view_reports_whether_it_reached_the_preferred_base() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    assert!(section.at_preferred_base(0x1000_0000));
    assert!(!section.at_preferred_base(0x2000_0000));
    assert!(section.information.dynamically_relocated(), "so the loader may relocate it");
    let moved = section.information_at(0x2000_0000);
    assert_eq!(moved.transfer_address, 0x2000_0000 + 0x1010);
    assert_eq!(section.information_at(0x1000_0000).transfer_address, 0x1000_0000 + 0x1010);
}

#[test]
fn a_relocated_view_is_what_the_shared_relocation_owner_consumes() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    let mut copy = section.bytes.to_vec();
    let parsed = pe::parse(&blob).unwrap();
    assert_eq!(pe::apply_relocations(&mut copy, &parsed, 0x2000_0000), Ok(()));
}

#[test]
fn a_file_that_is_not_an_image_builds_no_image_section() {
    assert!(build(b"not a pe file at all, just bytes", 32).is_err());
}

/// Two views of one image in one address space: the first reaches the
/// preferred base, the second cannot and is placed elsewhere. Nothing in the
/// not-at-base report is exercised unless a second view actually moves, and
/// most of the staged catalog shares a preferred base with something else.
#[test]
fn a_second_view_of_the_same_image_is_placed_away_from_the_preferred_base() {
    let blob = image(0x2000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let preferred = UserVirtAddr::new(section.preferred_base).unwrap();
    let first = as_.mmap_with_may_at(MmapPlacement::Advisory(Some(preferred)), section.size(),
        VmaProt::READ, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, VmaFlags::PRIVATE,
        VmaBacking::KernelBytes { data: Arc::clone(&section.bytes), off: 0 }).unwrap();
    assert!(section.at_preferred_base(first.as_u64()), "an empty hole must take the hint");
    let second = as_.mmap_with_may_at(MmapPlacement::Advisory(Some(preferred)), section.size(),
        VmaProt::READ, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, VmaFlags::PRIVATE,
        VmaBacking::KernelBytes { data: Arc::clone(&section.bytes), off: 0 }).unwrap();
    assert_ne!(second.as_u64(), first.as_u64(), "the occupied hint must fall back");
    assert!(!section.at_preferred_base(second.as_u64()));
    // The moved view is still a complete image view: every span keeps its own
    // protection, which is what makes it relocatable rather than merely mapped.
    protect_view(&as_, second, &section.spans).unwrap();
    let at = |offset: u64| as_.find_vma(UserVirtAddr::new(second.as_u64() + offset).unwrap()).unwrap().prot;
    assert_eq!(at(0x1000), VmaProt::READ | VmaProt::EXEC);
    assert_eq!(at(0x3000), VmaProt::READ | VmaProt::WRITE);
}

/// The modules the image stages, which are the only images the guest maps.
fn staged(name: &str) -> Option<alloc::vec::Vec<u8>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
        .join("target/artifacts/wine/x86_64/x86_64-windows").join(name);
    if path.is_file() { std::fs::read(path).ok() } else { None }
}

/// A view of a real module, then the exact reprotect sequence a loader that
/// relocates itself performs: every section made writable at its own relative
/// address for its own raw extent, the whole view written, and every section
/// restored. A view whose spans a reprotect cannot cover leaves the loader
/// writing relocations into read-only pages.
#[test]
fn the_reprotect_sequence_a_relocating_loader_performs_covers_every_section() {
    let mut checked = 0usize;
    for name in ["ntdll.dll", "kernel32.dll", "notepad.exe"] {
        let Some(blob) = staged(name) else { std::eprintln!("{name} absent, skipped"); continue };
        let section = build(&blob, blob.len() as u64).expect("a staged module must build an image section");
        let parsed = pe::parse(&blob).unwrap();
        let as_ = AddressSpace::new(0x400_000).unwrap();
        let base = as_.mmap_with_may_at(MmapPlacement::AdvisoryAligned { hint: None, align: crate::nt_memory::ALLOCATION_GRANULARITY },
            section.size(), VmaProt::READ, span_protection(section.max_prot()) | VmaProt::WRITE,
            VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW | VmaFlags::NT_IMAGE_VIEW,
            VmaBacking::KernelBytes { data: Arc::clone(&section.bytes), off: 0 }).unwrap();
        assert!(as_.set_mapping_origin(base));
        protect_view(&as_, base, &section.spans).expect("every span installs its own protection");
        // A query of any address in the view names the view, and names it an
        // image: native code walking modules selects on exactly that.
        let interior = UserVirtAddr::new(base.as_u64() + section.size() as u64 / 2).unwrap();
        let info = crate::nt_memory::query(&as_, interior).unwrap();
        assert_eq!(info.allocation_base, base, "{name}: an interior address names the view's own base");
        assert!(info.image_view, "{name}: a view of an image is an image region");
        assert_eq!(u32::from_le_bytes(crate::nt_memory::encode_basic_information(&info)[40..44].try_into().unwrap()),
            0x0100_0000, "{name}");
        let mut restored = 0usize;
        for header in &parsed.sections {
            if header.raw_size == 0 { continue; }
            let at = UserVirtAddr::new(base.as_u64() + header.virtual_address as u64).unwrap();
            let size = (header.raw_size as usize + 0xfff) & !0xfff;
            let old = crate::nt_memory::protect(&as_, at, size, VmaProt::READ | VmaProt::WRITE)
                .unwrap_or_else(|error| panic!("{name}: section at {:#x} cannot be made writable to relocate: {error:?}",
                    header.virtual_address));
            crate::nt_memory::protect(&as_, at, size, old).expect("the section's protection is restored");
            restored += 1;
        }
        assert!(restored > 2, "{name}: the module carries sections to relocate");
        checked += 1;
        // The restore put every executable section back: a relocation that
        // leaves .text writable is a relocation that never restored.
        let text = parsed.sections.iter().find(|s| s.characteristics.contains(pe::SectionFlags::MEM_EXECUTE))
            .expect("a module carries executable code");
        let at = UserVirtAddr::new(base.as_u64() + text.virtual_address as u64).unwrap();
        assert!(!as_.find_vma(at).unwrap().prot.contains(VmaProt::WRITE), "{name}: executable code stayed writable");
    }
    assert_eq!(checked, 3, "the staged catalog must supply the three modules this covers");
}

fn backing(as_: &AddressSpace, at: UserVirtAddr) -> Arc<[u8]> {
    match as_.find_vma(at).unwrap().backing { VmaBacking::KernelBytes { data, .. } => data, _ => panic!("image view is kernel bytes") }
}

/// One mapping path: a process's own view shares the section's bytes; a start
/// view gets its own copy with the slot written, whole-image one allocation.
#[test]
fn a_start_view_is_the_section_view_with_its_own_fixed_up_copy() {
    let blob = image(0x1000_0000);
    let section = build(&blob, blob.len() as u64).unwrap();
    let as_ = AddressSpace::new(0x21_000).unwrap();
    let shared = map_view(&as_, &section, MmapPlacement::FixedNoReplace(UserVirtAddr::new(0x2000_0000).unwrap()), None, None).unwrap();
    assert!(Arc::ptr_eq(&backing(&as_, shared), &section.bytes), "a process's view shares the section");
    let parsed = pe::parse(&blob).unwrap();
    let slots = [(0x3008u32, 0x1122_3344_5566_7788u64)];
    let start = map_view(&as_, &section, MmapPlacement::Advisory(UserVirtAddr::new(0x1000_0000)), None,
        Some(ViewFixups { parsed: &parsed, slots: &slots })).unwrap();
    let copy = backing(&as_, start);
    assert!(!Arc::ptr_eq(&copy, &section.bytes));
    assert_eq!(&copy[0x3008..0x3010], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(section.bytes[0x3008], 0, "the section itself is untouched");
    assert_eq!(crate::nt_memory::query(&as_, UserVirtAddr::new(start.as_u64() + 0x3000).unwrap()).unwrap().allocation_base, start);
    // A slot past the image is the image's layout refused, and leaves no view.
    let wild = [(0x4000u32, 1u64)];
    let taken = as_.snapshot_vmas().len();
    assert_eq!(map_view(&as_, &section, MmapPlacement::Advisory(None), None, Some(ViewFixups { parsed: &parsed, slots: &wild })), Err(ViewError::Layout));
    assert_eq!(as_.snapshot_vmas().len(), taken);
}

/// Every staged runtime executable maps as a start image (`map_start_image`).
#[test]
fn every_staged_executable_maps_as_a_start_image() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/artifacts/wine/x86_64/x86_64-windows");
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    let mut failed = alloc::vec::Vec::new();
    let mut count = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".exe") { continue; }
        let blob = std::fs::read(entry.path()).unwrap();
        let as_ = AddressSpace::new(0x30_000 + count).unwrap();
        count += 1;
        if let Err(error) = map_start_image(&blob, &as_, &[], None) { failed.push((name, error)); }
    }
    assert!(failed.is_empty(), "{failed:?}");
}
