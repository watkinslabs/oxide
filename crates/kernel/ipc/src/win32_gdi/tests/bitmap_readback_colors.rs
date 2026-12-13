//! Read-back colour information: which table or masks convert the rows and
//! reach the caller, whatever colour words the caller's block held.
use super::*;
use crate::win32_gdi::{GdiManager, BI_BITFIELDS, BI_RGB, DIB_PAL_COLORS};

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

fn black_white() -> Vec<Rgb> { alloc::vec![Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }] }

#[test]
fn a_monochrome_mask_reads_back_through_its_own_table_not_the_callers() {
    // An image-list mask read: a zeroed caller block, a 1-bpp object whose
    // rows alternate set and clear bits.
    let mut gdi = GdiManager::new();
    let rows = [0b1010_0000u8, 0, 0b0101_0000, 0];
    let mask = gdi.create_bitmap(4, 2, 1, 1, Some(&rows)).unwrap();
    let head = header(4, -2, 1, BI_RGB);
    let colors = gdi.dib_readback_colors(mask, &head, DIB_RGB_COLORS, 0).unwrap();
    assert_eq!(colors, ReadbackColors { table: Some(black_white()), masks: None });
    let mut out = [0u8; 8];
    let table = colors.table.unwrap();
    assert_eq!(gdi.take_dib_rows(mask, &head, &table, [0; 3], &mut out, 0, 2), Ok(2));
    assert_eq!([out[0], out[4]], [0b1010_0000, 0b0101_0000], "set mask bits survive the round trip");
}

#[test]
fn an_indexed_section_hands_back_its_own_table_at_its_own_depth() {
    let own = alloc::vec![Rgb { red: 1, green: 2, blue: 3 }, Rgb { red: 4, green: 5, blue: 6 }];
    let colors = readback_colors((1, &own, [0; 3]), &header(8, 8, 1, BI_RGB), DIB_RGB_COLORS).unwrap();
    assert_eq!(colors.table, Some(own));
    // A table-less indexed object answers its depth's default table.
    assert_eq!(readback_colors((1, &[], [0; 3]), &header(8, 8, 1, BI_RGB), DIB_RGB_COLORS).unwrap().table, Some(black_white()));
}

#[test]
fn another_indexed_depth_receives_its_default_table() {
    let colors = readback_colors((32, &[], [0xff_0000, 0xff00, 0xff]), &header(8, 8, 4, BI_RGB), DIB_RGB_COLORS).unwrap();
    assert_eq!(colors.table.as_ref().map(Vec::len), Some(16));
    assert_eq!(colors.masks, None);
    assert_eq!(readback_colors((32, &[], [0; 3]), &header(8, 8, 1, BI_RGB), DIB_RGB_COLORS).unwrap().table, Some(black_white()));
}

#[test]
fn a_direct_depth_of_its_own_kind_hands_back_the_objects_masks() {
    let masks = [0xf800, 0x07e0, 0x001f];
    assert_eq!(readback_colors((16, &[], masks), &header(8, 8, 16, BI_BITFIELDS), DIB_RGB_COLORS).unwrap(),
        ReadbackColors { table: None, masks: Some(masks) });
    let rgb = [0xff_0000, 0xff00, 0xff];
    assert_eq!(readback_colors((32, &[], rgb), &header(8, 8, 32, BI_BITFIELDS), DIB_RGB_COLORS).unwrap().masks, Some(rgb));
    assert_eq!(readback_colors((32, &[], rgb), &header(8, 8, 24, BI_RGB), DIB_RGB_COLORS).unwrap(), ReadbackColors::default());
    assert_eq!(readback_colors((32, &[], rgb), &header(8, 8, 16, BI_RGB), DIB_RGB_COLORS).unwrap(), ReadbackColors::default());
}

#[test]
fn palette_indices_take_no_rgb_table() {
    assert_eq!(readback_colors((1, &black_white(), [0; 3]), &header(8, 8, 1, BI_RGB), DIB_PAL_COLORS).unwrap(), ReadbackColors::default());
}

/// A direct-colour request without bitfields gets no colour words back: the
/// caller's BITMAPINFO may hold a single RGBQUAD, and three masks written
/// there land on whatever the caller keeps after it (KI-2080).
#[test]
fn a_direct_depth_requested_without_bitfields_receives_no_masks() {
    let rgb = [0xff_0000, 0xff00, 0xff];
    assert_eq!(readback_colors((32, &[], rgb), &header(1, 1, 32, BI_RGB), DIB_RGB_COLORS).unwrap(), ReadbackColors::default());
    assert_eq!(readback_colors((16, &[], [0xf800, 0x07e0, 0x001f]), &header(8, 8, 16, BI_RGB), DIB_RGB_COLORS).unwrap(),
        ReadbackColors::default());
}

#[test]
fn ddb_queries_allow_shape_but_only_device_or_monochrome_pixels() {
    let mut gdi = GdiManager::new();
    for depth in [1,4,8,16,24,32] {
        let bitmap = gdi.create_bitmap(4, 2, 1, depth, None).unwrap();
        let head = header(4,2,depth as u16,BI_RGB);
        assert_eq!(gdi.dib_query_header(bitmap).unwrap().bit_count, depth as u16);
        assert_eq!(gdi.dib_readback_colors(bitmap,&head,DIB_RGB_COLORS,0).is_ok(),matches!(depth,1|32));
        let section = gdi.create_dib_section(head,DIB_RGB_COLORS,&[],[0;3]).unwrap();
        assert!(gdi.dib_readback_colors(section,&head,DIB_RGB_COLORS,0).is_ok());
    }
}

#[test]
fn palette_readback_uses_selected_colors_and_pads_missing_entries() {
    use crate::win32_gdi::PaletteEntry;
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(4,2,1,32,None).unwrap();
    let dc = gdi.create_dc(4,2).unwrap();
    let entry = PaletteEntry { red: 12, green: 34, blue: 56, flags: 0 };
    let palette = gdi.create_palette(0x300,&[entry]).unwrap();
    gdi.select_palette(dc,palette,false).unwrap();
    let head = header(4,2,4,BI_RGB);
    let colors = gdi.dib_readback_colors(bitmap,&head,DIB_PAL_COLORS,gdi.dc_palette(dc).unwrap()).unwrap();
    let table = colors.table.unwrap();
    assert_eq!(table.len(),16);
    assert_eq!(table[0],Rgb { red:12, green:34, blue:56 });
    assert!(table[1..].iter().all(|c| *c == Rgb { red:0, green:0, blue:0 }));
}
