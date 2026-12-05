// Image views map the file's cached pages: shared by every view until written,
// private where a fixup or a write changed them.

use super::*;
use super::frames::{cache_bytes, frame_at, read_view, store, writable_at, CacheFile, PG};
use pe::fixture::{paged_image, PAGED_BOUNDARY_RVA, PAGED_DATA_RVA, PAGED_POINTER_RVA};

const PREFERRED: u64 = 0x1000_0000;

fn at(base: UserVirtAddr, rva: u32) -> u64 { base.as_u64() + rva as u64 }

/// Two processes' views of one image share the file's cached frame for every
/// unrelocated page the file supplies whole, read-only; the private pages are
/// each view's own.
#[test]
fn two_views_share_the_file_frames_of_unrelocated_pages() {
    let blob = paged_image(PREFERRED, true);
    let section = build(&blob, blob.len() as u64).unwrap();
    let cache = CacheFile::shared(&blob);
    let file: Arc<dyn vmm::FileBacking> = cache.clone();
    let (one, two) = (AddressSpace::new(0x50_000).unwrap(), AddressSpace::new(0x51_000).unwrap());
    let a = map_view(&one, &section, MmapPlacement::Advisory(UserVirtAddr::new(PREFERRED)), Some(&file), None, None).unwrap();
    let b = map_view(&two, &section, MmapPlacement::Advisory(UserVirtAddr::new(0x3000_0000)), Some(&file), None, None).unwrap();
    for (rva, off) in [(0u32, 0u64), (0x1000, 0x1000), (0x2000, 0x2000), (PAGED_DATA_RVA, 0x3000), (0x6000, 0x5000)] {
        let frame = cache.frame(off);
        assert_eq!(frame_at(&one, at(a, rva)), frame, "{rva:#x}: view one maps the cache frame");
        assert_eq!(frame_at(&two, at(b, rva)), frame, "{rva:#x}: view two maps the same frame");
        assert!(!writable_at(&one, at(a, rva)), "{rva:#x}: a shared file page is installed read-only");
    }
    for rva in [PAGED_BOUNDARY_RVA, 0x5000] {
        assert_ne!(frame_at(&one, at(a, rva)), frame_at(&two, at(b, rva)), "{rva:#x}: a private page is each view's own");
    }
    let laid_out = pe::materialize_view(&pe::parse(&blob).unwrap()).unwrap();
    assert_eq!(read_view(&one, a, section.size()), laid_out);
    assert_eq!(read_view(&two, b, section.size()), laid_out);
}

/// A start view away from the preferred base relocates into a private page;
/// the file, its cached page and another view of the image keep the
/// unrelocated pointer, and the unrelocated pages are still shared.
#[test]
fn a_relocated_page_is_private_and_leaves_the_file_and_other_views_alone() {
    let blob = paged_image(PREFERRED, true);
    let section = build(&blob, blob.len() as u64).unwrap();
    let parsed = pe::parse(&blob).unwrap();
    let cache = CacheFile::shared(&blob);
    let file: Arc<dyn vmm::FileBacking> = cache.clone();
    let (one, two) = (AddressSpace::new(0x52_000).unwrap(), AddressSpace::new(0x53_000).unwrap());
    let moved = UserVirtAddr::new(0x4000_0000).unwrap();
    let a = map_view(&one, &section, MmapPlacement::FixedNoReplace(moved), Some(&file), None,
        Some(ViewFixups { raw: &blob, parsed: &parsed, slots: &[] })).unwrap();
    let b = map_view(&two, &section, MmapPlacement::Advisory(UserVirtAddr::new(PREFERRED)), Some(&file), None, None).unwrap();
    let pointer = |bytes: &[u8]| u64::from_le_bytes(bytes[PAGED_POINTER_RVA as usize..][..8].try_into().unwrap());
    assert_eq!(pointer(&read_view(&one, a, section.size())), moved.as_u64() + PAGED_DATA_RVA as u64, "the start view is relocated");
    assert_ne!(frame_at(&one, at(a, 0x1000)), cache.frame(0x1000), "the relocated page is private");
    assert_eq!(frame_at(&one, at(a, 0x2000)), cache.frame(0x2000), "its unrelocated neighbour is the file's");
    let original = PREFERRED + PAGED_DATA_RVA as u64;
    assert_eq!(pointer(&read_view(&two, b, section.size())), original, "another view is unrelocated");
    assert_eq!(frame_at(&two, at(b, 0x1000)), cache.frame(0x1000));
    assert_eq!(u64::from_le_bytes(cache_bytes(cache.frame(0x1000))[0x10..0x18].try_into().unwrap()), original, "the cached page is untouched");
    assert_eq!(u64::from_le_bytes(cache.bytes()[0x1010..0x1018].try_into().unwrap()), original, "the file is untouched");
}

/// A write to a writable section copies its page: the writer sees its store,
/// the file's cached page and every other view do not.
#[test]
fn a_write_to_a_writable_section_is_private() {
    let blob = paged_image(PREFERRED, true);
    let section = build(&blob, blob.len() as u64).unwrap();
    let cache = CacheFile::shared(&blob);
    let file: Arc<dyn vmm::FileBacking> = cache.clone();
    let (one, two) = (AddressSpace::new(0x54_000).unwrap(), AddressSpace::new(0x55_000).unwrap());
    let a = map_view(&one, &section, MmapPlacement::Advisory(None), Some(&file), None, None).unwrap();
    let b = map_view(&two, &section, MmapPlacement::Advisory(None), Some(&file), None, None).unwrap();
    assert_eq!(frame_at(&one, at(a, PAGED_DATA_RVA)), cache.frame(0x3000), "read first: the shared frame");
    store(&one, at(a, PAGED_DATA_RVA) + 8, b"WRITTEN!");
    assert_ne!(frame_at(&one, at(a, PAGED_DATA_RVA)), cache.frame(0x3000), "the write took a private copy");
    assert_eq!(&read_view(&one, a, section.size())[PAGED_DATA_RVA as usize + 8..][..8], b"WRITTEN!");
    assert_eq!(&read_view(&one, a, section.size())[PAGED_DATA_RVA as usize..][..8], &[0x5a; 8], "the copy keeps the file bytes");
    assert_eq!(&cache_bytes(cache.frame(0x3000))[8..16], &[0x5a; 8], "the cached page is untouched");
    assert_eq!(frame_at(&two, at(b, PAGED_DATA_RVA)), cache.frame(0x3000), "another view still maps the file page");
    assert_eq!(&read_view(&two, b, section.size())[PAGED_DATA_RVA as usize + 8..][..8], &[0x5a; 8]);
}

/// FileAlignment below the page size: every section is a private copy, and
/// the view still reads exactly as the image lays it out.
#[test]
fn a_misaligned_image_maps_correctly() {
    let blob = paged_image(PREFERRED, false);
    let section = build(&blob, blob.len() as u64).unwrap();
    let cache = CacheFile::shared(&blob);
    let file: Arc<dyn vmm::FileBacking> = cache.clone();
    let as_ = AddressSpace::new(0x56_000).unwrap();
    let base = map_view(&as_, &section, MmapPlacement::Advisory(None), Some(&file), None, None).unwrap();
    assert_eq!(read_view(&as_, base, section.size()), pe::materialize_view(&pe::parse(&blob).unwrap()).unwrap());
    for rva in [0x1000u32, 0x2000, PAGED_DATA_RVA] {
        assert!((0..blob.len() as u64).step_by(PG as usize).all(|off| frame_at(&as_, at(base, rva)) != cache.frame(off)),
            "{rva:#x}: no misaligned page maps a file frame");
    }
}

/// Every view holds the file it maps; unmapping the view releases it.
#[test]
fn unmapping_a_view_releases_the_file() {
    let blob = paged_image(PREFERRED, true);
    let section = build(&blob, blob.len() as u64).unwrap();
    let file: Arc<dyn vmm::FileBacking> = CacheFile::new(&blob);
    let as_ = AddressSpace::new(0x57_000).unwrap();
    let base = map_view(&as_, &section, MmapPlacement::Advisory(None), Some(&file), None, None).unwrap();
    let _ = read_view(&as_, base, section.size());
    assert!(Arc::strong_count(&file) > 1, "the view holds the file");
    crate::nt_unmap::unmap_range(&as_, base, section.size()).unwrap();
    assert_eq!(Arc::strong_count(&file), 1, "unmapping released every hold");
}
