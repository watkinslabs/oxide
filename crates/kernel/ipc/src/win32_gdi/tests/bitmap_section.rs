//! DIB section storage shared with the creating process, alpha storage, and
//! release of the process's mapping with the object.
use super::super::*;
use super::super::super::{GdiManager, Rect, SharedDcColors, BltCoords, SRCCOPY, DibHeader, BI_RGB, BI_BITFIELDS, DIB_RGB_COLORS};

fn header(width: i32, height: i32, bit_count: u16, compression: u32) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

#[test]
fn a_plan_covers_every_byte_with_the_smallest_power_of_two_run() {
    assert_eq!(section_plan(0, 4096), None);
    assert_eq!(section_plan(1, 4096), Some((1, 0)));
    assert_eq!(section_plan(4096, 4096), Some((1, 0)));
    assert_eq!(section_plan(4097, 4096), Some((2, 1)));
    assert_eq!(section_plan(3 * 4096, 4096), Some((3, 2)));
    assert_eq!(section_plan(usize::MAX, 4096), None);
}

/// The page vector a user mapping installs names the very bytes GDI reads:
/// a write through it, as the process writes through its bits pointer, is
/// what a blit from the section copies.
#[test]
fn a_write_through_the_mapped_pages_is_what_a_blit_from_the_section_reads() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(2, -2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let (pages, len) = gdi.unmapped_section(section).unwrap();
    assert_eq!((pages.len(), len), (1, SECTION_PAGE_BYTES as u64));
    // Top-down rows: pixel (1, 1) is the fourth word.
    // SAFETY: pages[0] addresses the live run the section owns; the write stays inside its first 16 bytes.
    unsafe { core::ptr::write_unaligned((pages[0] as *mut u32).add(3), 0x8012_3456); }
    let mem = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(mem, section).unwrap();
    let dst = gdi.create_dc(2, 2).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 2, mem, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0, 0, 0, 0x8012_3456]);
    // And GDI drawing into the section lands where the process reads.
    gdi.fill_rect(mem, Rect { left: 0, top: 0, right: 1, bottom: 1 }, 0x00ab_cdef).unwrap();
    // SAFETY: same live run; the first word is inside it.
    assert_eq!(unsafe { core::ptr::read_unaligned(pages[0] as *const u32) }, 0x00ab_cdef);
}

/// A8R8G8B8 storage keeps the alpha byte through a caller transfer in, a
/// context-to-context copy, and a transfer back out.
#[test]
fn thirty_two_bit_rgb_storage_keeps_the_alpha_byte_end_to_end() {
    let mut gdi = GdiManager::new();
    let image = header(2, -1, 32, BI_RGB);
    let bgra = [0x10, 0x20, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00];
    let source = gdi.create_dib_section(image, DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.put_dib_rows(source, &image, &[], [0; 3], &bgra, 0, 1).unwrap();
    assert_eq!(gdi.bitmap(source).unwrap().pixel(0, 0), Some(0x8030_2010));
    let target = gdi.create_bitmap(2, 1, 1, 32, None).unwrap();
    let (src_dc, dst_dc) = (gdi.create_dc(1, 1).unwrap(), gdi.create_dc(1, 1).unwrap());
    gdi.select_bitmap(src_dc, source).unwrap();
    gdi.select_bitmap(dst_dc, target).unwrap();
    gdi.bit_blt(dst_dc, 0, 0, 2, 1, src_dc, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    let mut out = [0u8; 8];
    gdi.take_dib_rows(target, &image, &[], [0; 3], &mut out, 0, 1).unwrap();
    assert_eq!(out, bgra);
    // A bitfield section with other masks has no alpha byte to keep.
    let masked = header(1, 1, 32, BI_BITFIELDS);
    let other = gdi.create_dib_section(masked, DIB_RGB_COLORS, &[], [0x3ff0_0000, 0x000f_fc00, 0x0000_03ff]).unwrap();
    assert!(!gdi.bitmap(other).unwrap().stores_alpha());
    assert!(gdi.bitmap(source).unwrap().is_argb_image());
}

#[test]
fn a_freed_section_hands_its_mapping_back_once_no_context_selects_it() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(4, 4, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let view = SectionView { va: 0x7000_0000, len: SECTION_PAGE_BYTES as u64 };
    assert_eq!(gdi.set_section_view(section, view), Ok(view.va));
    assert!(gdi.unmapped_section(section).is_none());
    assert_eq!(gdi.set_section_view(section, SectionView { va: 0x7100_0000, len: view.len }), Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.bitmap(section).unwrap().user_bits(), view.va);
    let mem = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(mem, section).unwrap();
    gdi.delete_object(section).unwrap();
    assert!(gdi.take_retired_views().is_empty());
    // Deleting the context that kept the deleted section alive frees it.
    gdi.delete_object(mem).unwrap();
    assert_eq!(gdi.take_retired_views(), alloc::vec![view]);
    assert!(gdi.bitmap(section).is_err());
    // A device-dependent bitmap has no section to map.
    let ddb = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    assert!(gdi.unmapped_section(ddb).is_none());
}

/// The theme-part path: a premultiplied A8R8G8B8 section selected into a
/// memory context, alpha-blended per pixel over a background.
#[test]
fn a_premultiplied_section_blends_per_pixel_and_only_an_argb_source_may_ask_to() {
    use super::super::super::{BlendFunction, AC_SRC_ALPHA, AC_SRC_OVER, GdiError};
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(3, -1, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let (pages, _) = gdi.unmapped_section(section).unwrap();
    // Half-covered red, fully transparent, fully opaque blue.
    for (index, pixel) in [0x8040_0000u32, 0, 0xff00_00ff].iter().enumerate() {
        // SAFETY: pages[0] addresses the section's live run; three words fit in its first page.
        unsafe { core::ptr::write_unaligned((pages[0] as *mut u32).add(index), *pixel); }
    }
    let mem = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(mem, section).unwrap();
    let dst = gdi.create_dc(3, 1).unwrap();
    gdi.fill_rect(dst, Rect { left: 0, top: 0, right: 3, bottom: 1 }, 0x0000_ff00).unwrap();
    let whole = BltCoords { x: 0, y: 0, width: 3, height: 1 };
    let per_pixel = BlendFunction { op: AC_SRC_OVER, flags: 0, source_constant_alpha: 255, alpha_format: AC_SRC_ALPHA };
    gdi.alpha_blend(dst, whole, mem, whole, per_pixel).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0x8040_7f00, 0x0000_ff00, 0xff00_00ff]);
    // A 24-bit source has no
    // A8R8G8B8 image to blend per pixel; constant alpha still blends it.
    let rgb = gdi.create_dib_section(header(3, 1, 24, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.select_bitmap(mem, rgb).unwrap();
    assert_eq!(gdi.alpha_blend(dst, whole, mem, whole, per_pixel), Err(GdiError::InvalidDimensions));
    let constant = BlendFunction { alpha_format: 0, ..per_pixel };
    assert_eq!(gdi.alpha_blend(dst, whole, mem, whole, constant), Ok(()));
    let fields = gdi.create_dib_section(header(3, 1, 32, BI_BITFIELDS), DIB_RGB_COLORS, &[], [0xff_0000, 0xff00, 0xff]).unwrap();
    gdi.select_bitmap(mem, fields).unwrap();
    gdi.bitmap_mut(fields).unwrap().put_pixel(1,0,0xff12_3456).unwrap();
    let one = BltCoords { x: 1, width: 1, ..whole };
    gdi.alpha_blend(dst, whole, mem, one, per_pixel).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0xff12_3456;3]);
    let swapped = gdi.create_dib_section(header(3, 1, 32, BI_BITFIELDS), DIB_RGB_COLORS, &[], [0xff,0xff00,0xff_0000]).unwrap();
    gdi.select_bitmap(mem, swapped).unwrap();
    assert_eq!(gdi.alpha_blend(dst, whole, mem, whole, per_pixel), Err(GdiError::InvalidDimensions));
}

/// A DIB over a caller section is a window of that section's own run: bytes
/// the process writes through a view of the section are what a blit reads,
/// GDI drawing lands where the view reads, the bits pointer is the view plus
/// the offset, and the object reports the caller's handle and offset.
#[test]
fn a_dib_over_a_caller_section_shares_the_sections_own_pages_from_its_offset() {
    use super::super::super::DIBSECTION_BYTES;
    let mut gdi = GdiManager::new();
    let run = SectionRun::alloc(3 * SECTION_PAGE_BYTES).unwrap();
    let base = run.pages()[0] as *mut u8;
    // Two rows of two 32-bit pixels, top-down, starting four words past the
    // second page's first byte.
    let offset = (SECTION_PAGE_BYTES + 16) as u32;
    let section = gdi.create_dib_section_over(header(2, -2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3],
        alloc::sync::Arc::clone(&run), 0x2c, offset).unwrap();
    // The view spans only the page the window touches, and it is the run's.
    let (pages, len) = gdi.unmapped_section(section).unwrap();
    assert_eq!((&pages[..], len), (&run.pages()[1..2], SECTION_PAGE_BYTES as u64));
    // SAFETY: base addresses the live run; offset + 16 bytes stays inside its second page.
    unsafe { core::ptr::write_unaligned(base.add(offset as usize + 12) as *mut u32, 0x0012_3456); }
    let mem = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(mem, section).unwrap();
    let dst = gdi.create_dc(2, 2).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 2, mem, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0, 0, 0, 0x0012_3456]);
    gdi.fill_rect(mem, Rect { left: 0, top: 0, right: 1, bottom: 1 }, 0x00ab_cdef).unwrap();
    // SAFETY: same live run; the window's first word.
    assert_eq!(unsafe { core::ptr::read_unaligned(base.add(offset as usize) as *const u32) }, 0x00ab_cdef);
    // SAFETY: same live run; the word before the window is not the DIB's.
    assert_eq!(unsafe { core::ptr::read_unaligned(base.add(offset as usize - 4) as *const u32) }, 0);
    let view = SectionView { va: 0x7000_0000, len };
    assert_eq!(gdi.set_section_view(section, view), Ok(0x7000_0010));
    assert_eq!(gdi.bitmap(section).unwrap().user_bits(), 0x7000_0010);
    let record = gdi.query_object(section, DIBSECTION_BYTES as i32, true).unwrap();
    let record = record.record();
    assert_eq!(u64::from_le_bytes(record[24..32].try_into().unwrap()), 0x7000_0010);
    assert_eq!(u64::from_le_bytes(record[88..96].try_into().unwrap()), 0x2c);
    assert_eq!(u32::from_le_bytes(record[96..100].try_into().unwrap()), offset);
    // A window that leaves the section is refused; one ending on its last byte is not.
    let last = (3 * SECTION_PAGE_BYTES - 16) as u32;
    assert_eq!(gdi.create_dib_section_over(header(2, -2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3],
        alloc::sync::Arc::clone(&run), 0x2c, last + 4), Err(GdiError::InvalidDimensions));
    assert!(gdi.create_dib_section_over(header(2, -2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3], run, 0x2c, last).is_ok());
}

fn gray_steps(gdi: &mut GdiManager, depth: u16, width: i32) -> (u32, u32) {
    let table = [0, 4, 7, 12].map(|c| Rgb { red: c, green: c, blue: c });
    let bitmap = gdi.create_dib_section(header(width, -1, depth, BI_RGB), DIB_RGB_COLORS, &table, [0;3]).unwrap();
    let dc = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    (dc, bitmap)
}

#[test]
fn direct_copy_uses_palette_cells_but_setpixel_and_matching_indices_stay_exact() {
    let mut gdi = GdiManager::new();
    let (dst, bitmap) = gray_steps(&mut gdi, 8, 4);
    let src = gdi.create_dc(4, 1).unwrap();
    gdi.blit_pixels(src, 0, 0, 4, 1, 4, &[0, 0x070707, 0x080808, 0x0f0f0f]).unwrap();
    gdi.bit_blt(dst, 0, 0, 4, 1, src, 0, 0, SRCCOPY, colors(), 0).unwrap();
    assert_eq!(&gdi.bitmap(bitmap).unwrap().bits()[..4], &[1,1,3,3]);
    gdi.set_pixel(dst, 0, 0, 0x070707).unwrap();
    gdi.bit_blt(dst, 1, 0, 1, 1, dst, 0, 0, SRCCOPY, colors(), 0).unwrap();
    assert_eq!(&gdi.bitmap(bitmap).unwrap().bits()[..4], &[2,2,3,3]);
}

#[test]
fn blend_quantizes_only_after_compositing_into_the_palette() {
    use crate::win32_gdi::BlendFunction;
    let mut gdi = GdiManager::new();
    let src = gdi.create_dc(2, 1).unwrap();
    gdi.blit_pixels(src, 0, 0, 2, 1, 2, &[0x0e0e0e, 0x101010]).unwrap();
    let span = BltCoords { x: 0, y: 0, width: 2, height: 1 };
    for depth in [4, 8] {
        let (dst, _) = gray_steps(&mut gdi, depth, 2);
        gdi.alpha_blend(dst, span, src, span, BlendFunction::from_dword(0x0080_0000)).unwrap();
        assert_eq!(gdi.get_pixel(dst, 0, 0), Ok(0x040404));
        assert_eq!(gdi.get_pixel(dst, 1, 0), Ok(0x0c0c0c));
    }
}

#[test]
fn gradient_preserves_argb_only_without_explicit_bitfields() {
    use crate::win32_gdi::{TriVertex, GRADIENT_FILL_RECT_V};
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let start = TriVertex { x: 0, y: 0, red: 0xaa00, green: 0xbb00, blue: 0xcc00, alpha: 0xdd00 };
    let end = TriVertex { x: 1, y: 1, ..start };
    for (compression, expected) in [(BI_RGB, 0xddaabbccu32), (BI_BITFIELDS, 0x00aabbcc)] {
        let bitmap = gdi.create_dib_section(header(1, -1, 32, compression), DIB_RGB_COLORS,
            &[], [0xff0000,0xff00,0xff]).unwrap();
        gdi.select_bitmap(dc, bitmap).unwrap();
        gdi.gradient_fill(dc, &[start, end], &[1,0], GRADIENT_FILL_RECT_V).unwrap();
        assert_eq!(&gdi.bitmap(bitmap).unwrap().bits()[..4], &expected.to_le_bytes());
    }
}

#[test]
fn palette_cache_separates_channels_and_expires_with_the_draw() {
    let mut gdi = GdiManager::new();
    let (dc, bitmap) = gray_steps(&mut gdi, 8, 1024);
    let source = gdi.create_dc(1024, 1).unwrap();
    let mut palette = [Rgb { red: 4, green: 4, blue: 4 }, Rgb { red: 12, green: 4, blue: 4 },
        Rgb { red: 4, green: 12, blue: 4 }, Rgb { red: 4, green: 4, blue: 12 }];
    let pixels = [0, 0x080000, 0x000800, 0x000008].repeat(256);
    gdi.blit_pixels(source, 0, 0, 1024, 1, 1024, &pixels).unwrap();
    for indices in [[0,1,2,3], [3,2,1,0]] {
        assert_eq!(gdi.set_dib_color_table(dc, 0, 4, &palette), 4);
        gdi.bit_blt(dc, 0, 0, 1024, 1, source, 0, 0, SRCCOPY, colors(), 0).unwrap();
        assert!(gdi.bitmap(bitmap).unwrap().bits().chunks_exact(4).all(|s| s == indices));
        palette.reverse();
    }
}
