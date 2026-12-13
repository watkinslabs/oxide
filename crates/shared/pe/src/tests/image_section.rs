//! Image-shaped view layout and the record a section query returns.

use super::super::*;
use super::{image, OPT, SEC};
use alloc::vec::Vec;
use std::{eprintln, format, path::PathBuf, string::{String, ToString}};

const SEC2: usize = SEC + 40;

/// Two-section image: an executable `.text` whose virtual size exceeds its raw
/// size, and a writable `.data` that supplies no file bytes at all.
fn two_section_image() -> Vec<u8> {
    let mut b = image();
    b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    b[OPT + 56..OPT + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    // .text keeps 0x200 file bytes but claims 0x1800 of address space.
    b[SEC + 8..SEC + 12].copy_from_slice(&0x1800u32.to_le_bytes());
    b[SEC2..SEC2 + 8].copy_from_slice(b".data\0\0\0");
    b[SEC2 + 8..SEC2 + 12].copy_from_slice(&0x800u32.to_le_bytes());
    b[SEC2 + 12..SEC2 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
    b[SEC2 + 16..SEC2 + 20].copy_from_slice(&0u32.to_le_bytes());
    b[SEC2 + 20..SEC2 + 24].copy_from_slice(&0u32.to_le_bytes());
    b[SEC2 + 36..SEC2 + 40].copy_from_slice(&(SectionFlags::MEM_READ | SectionFlags::MEM_WRITE).to_le_bytes());
    b
}

#[test]
fn every_section_is_placed_at_its_own_relative_address_with_its_own_protection() {
    let b = two_section_image();
    let parsed = parse(&b).unwrap();
    let spans = view_layout(&parsed).unwrap();
    assert_eq!(spans.len(), 3, "headers plus one span per section");
    assert_eq!(spans[0].rva, 0);
    assert_eq!(spans[0].prot, SpanProt { read: true, write: false, exec: false });
    assert_eq!(spans[1].rva, 0x1000);
    assert_eq!(spans[1].size, 0x2000, "the span rounds to the section alignment");
    assert_eq!(spans[1].prot, SpanProt { read: true, write: false, exec: true });
    assert_eq!(spans[2].rva, 0x3000);
    assert_eq!(spans[2].size, 0x1000);
    assert_eq!(spans[2].prot, SpanProt { read: true, write: true, exec: false });
    // A flat data view would put .data's bytes at its file offset, not 0x3000.
    assert!(spans.iter().all(|span| span.rva != span.file_offset || span.rva == 0));
}

#[test]
fn a_section_tail_past_its_file_bytes_is_zero_filled_address_space() {
    let b = two_section_image();
    let parsed = parse(&b).unwrap();
    let spans = view_layout(&parsed).unwrap();
    assert_eq!(spans[1].file_bytes, 0x200);
    assert_eq!(spans[1].zero_fill(), 0x1e00);
    assert_eq!(spans[2].file_bytes, 0);
    assert_eq!(spans[2].zero_fill(), 0x1000);
    let view = materialize_view(&parsed).unwrap();
    assert_eq!(view.len(), 0x4000);
    assert_eq!(view[0x1010], 0xcc);
    // The tail is legitimate address space: readable, and zero.
    assert!(view[0x1200..0x3000].iter().all(|byte| *byte == 0));
    assert!(view[0x3000..0x4000].iter().all(|byte| *byte == 0));
}

/// A resource-only PE emitted by Wine can declare SizeOfHeaders through the
/// optional header but still carry the complete section table in the file.
#[test]
fn a_section_table_present_past_declared_headers_is_mapped_with_the_headers() {
    let mut blob = image();
    blob[OPT + 60..OPT + 64].copy_from_slice(&(SEC as u32).to_le_bytes());
    let parsed = parse(&blob).expect("the present section table is usable");
    assert_eq!(parsed.header_end, (SEC + 40) as u32);
    let spans = view_layout(&parsed).unwrap();
    assert_eq!(spans[0].file_bytes, (SEC + 40) as u32);
}

/// Every field the record carries set to its own distinct value, so a field
/// written into a neighbour's slot cannot read back as correct.
fn populated_image() -> Vec<u8> {
    let mut b = two_section_image();
    b[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes());
    b[OPT + 40..OPT + 42].copy_from_slice(&10u16.to_le_bytes());
    b[OPT + 42..OPT + 44].copy_from_slice(&2u16.to_le_bytes());
    b[OPT + 48..OPT + 50].copy_from_slice(&6u16.to_le_bytes());
    b[OPT + 50..OPT + 52].copy_from_slice(&1u16.to_le_bytes());
    b[OPT + 64..OPT + 68].copy_from_slice(&0xabcd_1234u32.to_le_bytes());
    b[OPT + 68..OPT + 70].copy_from_slice(&3u16.to_le_bytes());
    b[OPT + 70..OPT + 72].copy_from_slice(&0x0160u16.to_le_bytes());
    b[OPT + 72..OPT + 80].copy_from_slice(&0x10_0000u64.to_le_bytes());
    b[OPT + 80..OPT + 88].copy_from_slice(&0x1000u64.to_le_bytes());
    b
}

#[test]
fn image_information_reports_the_headers_the_loader_reads() {
    let b = populated_image();
    let parsed = parse(&b).unwrap();
    let info = image_information(&parsed, 0x800).unwrap();
    assert_eq!(info.transfer_address, 0x1000_0000 + 0x1010);
    assert_eq!(info.maximum_stack_size, 0x10_0000);
    assert_eq!(info.committed_stack_size, 0x1000);
    assert_eq!(info.subsystem, 3);
    assert_eq!(info.subsystem_major, 6);
    assert_eq!(info.subsystem_minor, 1);
    assert_eq!(info.os_major, 10);
    assert_eq!(info.os_minor, 2);
    assert_eq!(info.image_characteristics, 0x2022);
    assert_eq!(info.dll_characteristics, 0x0160);
    assert_eq!(info.machine, IMAGE_FILE_MACHINE_AMD64);
    assert_eq!(info.checksum, 0xabcd_1234);
    assert_eq!(info.file_size, 0x800);
    assert!(info.contains_code, "an executable section is code");
    assert!(info.dynamically_relocated(), "a dynamic-base image with code relocates");
}

#[test]
fn the_encoded_record_places_every_field_where_a_64_bit_query_reads_it() {
    let b = populated_image();
    let parsed = parse(&b).unwrap();
    let info = image_information(&parsed, 0x800).unwrap();
    let bytes = info.encode();
    assert_eq!(bytes.len(), SECTION_IMAGE_INFORMATION_BYTES);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), info.transfer_address);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), info.maximum_stack_size);
    assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), info.committed_stack_size);
    assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), info.subsystem);
    assert_eq!(u16::from_le_bytes(bytes[36..38].try_into().unwrap()), info.subsystem_minor);
    assert_eq!(u16::from_le_bytes(bytes[38..40].try_into().unwrap()), info.subsystem_major);
    assert_eq!(u16::from_le_bytes(bytes[40..42].try_into().unwrap()), info.os_major);
    assert_eq!(u16::from_le_bytes(bytes[42..44].try_into().unwrap()), info.os_minor);
    assert_eq!(u16::from_le_bytes(bytes[44..46].try_into().unwrap()), info.image_characteristics);
    assert_eq!(u16::from_le_bytes(bytes[46..48].try_into().unwrap()), info.dll_characteristics);
    assert_eq!(u16::from_le_bytes(bytes[48..50].try_into().unwrap()), info.machine);
    assert_eq!(bytes[50], 1);
    assert_eq!(bytes[51], info.image_flags);
    assert_eq!(u32::from_le_bytes(bytes[52..56].try_into().unwrap()), info.loader_flags);
    // No field may read back correct because it and its neighbour agree.
    let values = [info.subsystem_minor, info.subsystem_major, info.os_major, info.os_minor,
        info.image_characteristics, info.dll_characteristics, info.machine];
    for pair in values.windows(2) { assert_ne!(pair[0], pair[1], "neighbouring fields must differ: {values:?}"); }
    assert_ne!(info.maximum_stack_size, info.committed_stack_size);
    assert_ne!(info.file_size, info.checksum);
    assert_eq!(u32::from_le_bytes(bytes[56..60].try_into().unwrap()), info.file_size);
    assert_eq!(u32::from_le_bytes(bytes[60..64].try_into().unwrap()), info.checksum);
}

#[test]
fn a_view_at_another_address_reports_its_own_transfer_address() {
    let b = populated_image();
    let parsed = parse(&b).unwrap();
    let info = image_information(&parsed, 0x800).unwrap();
    let moved = info.at_base(0x7fff_0000_0000, parsed.entry_rva);
    assert_eq!(moved.transfer_address, 0x7fff_0000_0000 + 0x1010);
    assert_eq!(moved.encode()[8..], info.encode()[8..], "only the transfer address moves");
}

#[test]
fn an_image_without_a_dynamic_base_is_not_reported_relocatable() {
    let mut b = two_section_image();
    b[OPT + 70..OPT + 72].copy_from_slice(&0u16.to_le_bytes());
    let parsed = parse(&b).unwrap();
    assert!(!image_information(&parsed, 0x800).unwrap().dynamically_relocated());
}

fn catalog() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
        .join("target/artifacts/wine/x86_64/x86_64-windows");
    if root.join("ntdll.dll").is_file() { Some(root) } else { None }
}

/// Every module the guest stages must lay out, and the layout must cover the
/// image without overlap: a span that overlaps its neighbour would have one
/// section's protection silently win over another's.
#[test]
fn every_shipped_module_lays_out_a_disjoint_covering_view() {
    let Some(root) = catalog() else { eprintln!("pe: shipped catalog absent, skipped"); return };
    let mut count = 0usize;
    let mut tails = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
        let path = entry.path();
        let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("");
        if extension != "dll" && extension != "exe" { continue; }
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("").to_string();
        let Ok(blob) = std::fs::read(&path) else { continue };
        count += 1;
        // A module skipped because it would not parse is a module the loader
        // cannot map, so the audit must fail on it rather than pass over it.
        let parsed = match parse(&blob) { Ok(parsed) => parsed, Err(error) => { failures.push(format!("{name}: {error:?}")); continue } };
        let Ok(spans) = view_layout(&parsed) else { failures.push(format!("{name}: no layout")); continue };
        let mut previous_end = 0u32;
        for span in &spans {
            if span.rva < previous_end { failures.push(format!("{name}: span at {:#x} overlaps {:#x}", span.rva, previous_end)); }
            if span.rva + span.size > parsed.size_of_image { failures.push(format!("{name}: span at {:#x} leaves the image", span.rva)); }
            if span.zero_fill() != 0 { tails += 1; }
            previous_end = span.rva + span.size;
        }
        if image_information(&parsed, blob.len() as u64).is_err() { failures.push(format!("{name}: no image information")); }
    }
    assert!(count > 20, "the catalog must carry the module set, found {count}");
    assert!(failures.is_empty(), "{failures:?}");
    assert!(tails > 0, "shipped modules do place exports in a zero-filled tail");
}

/// A section that every view shares writes to needs one backing store shared
/// between those views. An image view here is private, so each process would
/// silently get its own copy. No module the guest stages carries such a
/// section — this fails the day one does, rather than diverging quietly.
#[test]
fn no_shipped_module_needs_a_shared_writable_section() {
    let Some(root) = catalog() else { eprintln!("pe: shipped catalog absent, skipped"); return };
    let mut count = 0usize;
    let mut carriers: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
        let path = entry.path();
        let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("");
        if extension != "dll" && extension != "exe" { continue; }
        let Ok(blob) = std::fs::read(&path) else { continue };
        let Ok(parsed) = parse(&blob) else { continue };
        count += 1;
        let shared = shared_writable_sections(&parsed);
        if shared != 0 {
            carriers.push(format!("{}: {shared}", path.file_name().and_then(|v| v.to_str()).unwrap_or("")));
        }
    }
    assert!(count > 20, "the catalog must carry the module set, found {count}");
    assert!(carriers.is_empty(), "shared writable sections are not backed by a shared store yet: {carriers:?}");
}

/// The predicate itself must be able to see one.
#[test]
fn a_shared_writable_section_is_recognised() {
    let mut b = two_section_image();
    b[SEC2 + 36..SEC2 + 40].copy_from_slice(
        &(SectionFlags::MEM_READ | SectionFlags::MEM_WRITE | SectionFlags::MEM_SHARED).to_le_bytes());
    let parsed = parse(&b).unwrap();
    assert_eq!(shared_writable_sections(&parsed), 1);
    let plain = two_section_image();
    assert_eq!(shared_writable_sections(&parse(&plain).unwrap()), 0);
}


mod pages {
    use super::super::super::*;
    use crate::fixture::{paged_image, PAGED_BOUNDARY_RVA, PAGED_DATA_RVA, PAGED_POINTER_RVA};

    fn runs(blob: &[u8]) -> alloc::vec::Vec<ViewRun> { image_section(blob, blob.len() as u64).unwrap().runs }
    fn source_at(runs: &[ViewRun], rva: u32) -> PageSource {
        let run = runs.iter().find(|run| rva >= run.rva && rva < run.rva + run.len).unwrap();
        match run.source { PageSource::File(off) => PageSource::File(off + (rva - run.rva) as u64), private => private }
    }

    /// A page-aligned image maps every page whose bytes are the file's own
    /// from the file; the rest of the view is private.
    #[test]
    fn an_aligned_image_maps_its_whole_file_pages_from_the_file() {
        let runs = runs(&paged_image(0x1000_0000, true));
        assert_eq!(source_at(&runs, 0), PageSource::File(0), "headers whose page tail is zero in the file");
        assert_eq!(source_at(&runs, 0x1000), PageSource::File(0x1000));
        assert_eq!(source_at(&runs, 0x2000), PageSource::File(0x2000));
        assert_eq!(source_at(&runs, PAGED_DATA_RVA), PageSource::File(0x3000), "a whole writable file page");
        assert_eq!(source_at(&runs, PAGED_BOUNDARY_RVA), PageSource::Private, "foreign file bytes after .data's raw end");
        assert_eq!(source_at(&runs, 0x5000), PageSource::Private, "zero tail past the file bytes");
        assert_eq!(source_at(&runs, 0x6000), PageSource::File(0x5000), ".reloc at its own file page");
        assert_eq!(runs.iter().map(|run| run.len).sum::<u32>(), 0x7000, "runs tile the view");
        let text = runs.iter().find(|run| run.rva == 0x1000).unwrap();
        assert_eq!((text.len, text.prot), (0x2000, SpanProt { read: true, write: false, exec: true }), "one run per source and protection");
    }

    /// FileAlignment below the page: no section's raw offset is congruent with
    /// its address, so those spans are private copies.
    #[test]
    fn a_misaligned_image_keeps_its_unalignable_spans_private() {
        let runs = runs(&paged_image(0x1000_0000, false));
        for rva in [0x1000, 0x2000, PAGED_DATA_RVA, 0x6000] {
            assert_eq!(source_at(&runs, rva), PageSource::Private, "{rva:#x}");
        }
    }

    /// A page a fixup changed is private; its neighbours stay the file's.
    #[test]
    fn a_relocated_page_is_private_and_only_that_page() {
        let blob = paged_image(0x1000_0000, true);
        let parsed = parse(&blob).unwrap();
        let mut view = materialize_view(&parsed).unwrap();
        let spans = view_layout(&parsed).unwrap();
        apply_relocations(&mut view, &parsed, 0x2000_0000).unwrap();
        assert_eq!(u64::from_le_bytes(view[PAGED_POINTER_RVA as usize..][..8].try_into().unwrap()), 0x2000_0000 + PAGED_DATA_RVA as u64);
        let runs = view_runs(&view, &spans, &blob).unwrap();
        assert_eq!(source_at(&runs, 0x1000), PageSource::Private);
        assert_eq!(source_at(&runs, 0x2000), PageSource::File(0x2000));
        // Positive control: the unrelocated view leaves that page the file's.
        let plain = materialize_view(&parsed).unwrap();
        assert_eq!(source_at(&view_runs(&plain, &spans, &blob).unwrap(), 0x1000), PageSource::File(0x1000));
    }

    /// Any window of the view reads back exactly as the whole view lays it out.
    #[test]
    fn fill_view_reads_any_window_as_the_view_lays_it_out() {
        for aligned in [true, false] {
            let blob = paged_image(0x1000_0000, aligned);
            let parsed = parse(&blob).unwrap();
            let view = materialize_view(&parsed).unwrap();
            let spans = view_layout(&parsed).unwrap();
            for (rva, len) in [(0u32, 0x7000usize), (0x3000, 0x1000), (0x2000, 0x3000)] {
                let mut dst = alloc::vec![0xeeu8; len];
                fill_view(&spans, rva, &mut dst, |off, buf| { buf.copy_from_slice(&blob[off as usize..off as usize + buf.len()]); Ok(()) }).unwrap();
                assert_eq!(dst, view[rva as usize..rva as usize + len], "aligned={aligned} {rva:#x}");
            }
        }
    }
}

mod server_record {
    use super::super::super::*;
    use crate::fixture::{paged_image, OPT};
    use crate::server_image::{server_image, DirReader, PE_IMAGE_INFO_BYTES};

    #[test]
    fn a_directory_that_fills_its_section_extent_is_readable() {
        let bytes = paged_image(0x1_8000_0000, true);
        let image = parse(&bytes).unwrap();
        let reader = DirReader::of(&image);
        assert_eq!(reader.load(0x6000, 0x1000, 0x1000).map(<[u8]>::len), Some(0x1000));
    }

    /// `paged_image` with a version resource in `.data`: type 16 -> name 1 ->
    /// en-US leaf -> six bytes at RVA 0x3080.
    fn versioned() -> alloc::vec::Vec<u8> {
        let mut b = paged_image(0x1_8000_0000, true);
        let dir = OPT + 112 + 2 * 8;
        b[dir..dir + 4].copy_from_slice(&0x3000u32.to_le_bytes()); b[dir + 4..dir + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        let res = 0x3000usize;
        b[res..res + 0x100].fill(0);
        for (at, id, target) in [(0usize, 16u32, 0x8000_0018u32), (0x18, 1, 0x8000_0030), (0x30, 0x409, 0x48)] {
            b[res + at + 14..res + at + 16].copy_from_slice(&1u16.to_le_bytes());
            b[res + at + 16..res + at + 20].copy_from_slice(&id.to_le_bytes());
            b[res + at + 20..res + at + 24].copy_from_slice(&target.to_le_bytes());
        }
        b[res + 0x48..res + 0x4c].copy_from_slice(&0x3080u32.to_le_bytes()); b[res + 0x4c..res + 0x50].copy_from_slice(&6u32.to_le_bytes());
        b[res + 0x80..res + 0x86].copy_from_slice(b"VERSIO");
        b
    }

    /// Every record field lands at its offset in the 64-bit layout.
    #[test]
    fn the_record_carries_each_field_at_its_offset() {
        let b = versioned();
        let image = server_image(&parse(&b).unwrap(), b.len() as u64).unwrap();
        let rec = image.encode(0x7000_1234_0000);
        assert_eq!(rec.len(), PE_IMAGE_INFO_BYTES);
        let u32_at = |at: usize| u32::from_le_bytes(rec[at..at + 4].try_into().unwrap());
        assert_eq!(u64::from_le_bytes(rec[0..8].try_into().unwrap()), 0x1_8000_0000, "base");
        assert_eq!(u64::from_le_bytes(rec[8..16].try_into().unwrap()), 0x7000_1234_0000, "map_addr");
        assert_eq!(u32_at(32), 0x1000, "entry_point");
        assert_eq!(u32_at(36), 0x7000, "map_size");
        assert_eq!(u32_at(40), 0x1000, "alignment");
        assert_eq!(u16::from_le_bytes(rec[64..66].try_into().unwrap()), 0x8664, "machine");
        assert_eq!(rec[66] & 1, 1, "contains_code");
        assert_eq!(rec[67], 0x04, "dynamically relocated");
        assert_eq!(u32_at(72), 0x400, "header_size");
        assert_eq!(u32_at(76), 0x1000, "header_map_size: the lowest section");
        assert_eq!(u32_at(80), b.len() as u32, "file_size");
        assert_eq!(image.version, b"VERSIO\0\0", "the version resource, padded to four bytes");
        assert!(image.export_name.is_empty(), "a native image reports no export name");
        assert!(image.takes_map_address() && !image.is_dll());
    }

    /// A runtime module is a builtin: it reports its export name, not a version.
    #[test]
    fn a_staged_builtin_reports_its_export_name() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/artifacts/wine/x86_64/x86_64-windows/kernel32.dll");
        let Ok(b) = std::fs::read(path) else { std::eprintln!("kernel32.dll absent, skipped"); return };
        let image = server_image(&parse(&b).unwrap(), b.len() as u64).unwrap();
        assert!(image.wine_builtin && !image.wine_fakedll);
        assert_eq!(image.export_name, b"KERNEL32.dll", "as the export directory names it");
        assert!(image.version.is_empty());
        assert!(image.is_dll() && image.takes_map_address());
    }
}
