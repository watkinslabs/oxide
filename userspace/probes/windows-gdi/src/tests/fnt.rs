use super::*;

/// A version 3 `FNT` record: `widths` for `first..` plus the absolute
/// space, each glyph one column whose rows are `0x80 >> row % 8`.
pub(crate) fn fnt(face: &str, height: u16, ascent: u16, leading: u16, weight: u16, first: u8, widths: &[u16]) -> Vec<u8> {
    let entries = widths.len() + 1;
    let table = HEADER_3_BYTES;
    let bits = table + entries * 6;
    let mut bytes = vec![0u8; bits];
    let put16 = |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut bytes, 0, VERSION_3);
    for (at, v) in [(68, 10), (70, 96), (72, 96), (74, ascent), (76, leading), (78, 0), (83, weight), (86, 0), (88, height), (91, 7), (93, 15)] { put16(&mut bytes, at, v); }
    bytes[85] = 0; bytes[90] = 0x21;
    bytes[95] = first; bytes[96] = first + widths.len() as u8 - 1; bytes[97] = 0; bytes[98] = 0;
    for (index, width) in widths.iter().copied().chain([8]).enumerate() {
        let offset = bytes.len();
        put16(&mut bytes, table + index * 6, width);
        put32(&mut bytes, table + index * 6 + 2, offset as u32);
        for _column in 0..usize::from(width).div_ceil(8) { for row in 0..height { bytes.push(0x80 >> (row % 8)); } }
    }
    let face_at = bytes.len();
    put32(&mut bytes, 105, face_at as u32);
    bytes.extend_from_slice(face.as_bytes()); bytes.push(0);
    bytes
}

/// A minimal NE executable carrying `fonts` as `RT_FONT` resources.
pub(crate) fn fon(fonts: &[Vec<u8>]) -> Vec<u8> {
    let ne = 0x40usize;
    let table = ne + 0x40;
    let mut bytes = vec![0u8; table];
    bytes[..2].copy_from_slice(MZ);
    bytes[DOS_NEW_HEADER..DOS_NEW_HEADER + 4].copy_from_slice(&(ne as u32).to_le_bytes());
    bytes[ne..ne + 2].copy_from_slice(NE);
    bytes[ne + NE_RESOURCE_TABLE..ne + NE_RESOURCE_TABLE + 2].copy_from_slice(&((table - ne) as u16).to_le_bytes());
    let shift = 4u16;
    let entries = 2 + NE_TYPE_INFO_BYTES + fonts.len() * NE_NAME_INFO_BYTES + 2;
    let mut data = (table + entries).next_multiple_of(1 << shift);
    let mut resource = Vec::new();
    resource.extend_from_slice(&shift.to_le_bytes());
    resource.extend_from_slice(&NE_RT_FONT.to_le_bytes());
    resource.extend_from_slice(&(fonts.len() as u16).to_le_bytes());
    resource.extend_from_slice(&[0; 4]);
    let mut blobs = Vec::new();
    for (index, font) in fonts.iter().enumerate() {
        let length = font.len().next_multiple_of(1 << shift);
        resource.extend_from_slice(&((data >> shift) as u16).to_le_bytes());
        resource.extend_from_slice(&((length >> shift) as u16).to_le_bytes());
        resource.extend_from_slice(&[0, 0]);
        resource.extend_from_slice(&(0x8001 + index as u16).to_le_bytes());
        resource.extend_from_slice(&[0; 4]);
        blobs.push((data, font));
        data += length;
    }
    resource.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&resource);
    for (at, font) in blobs {
        if bytes.len() < at + font.len().next_multiple_of(1 << shift) { bytes.resize(at + font.len().next_multiple_of(1 << shift), 0); }
        bytes[at..at + font.len()].copy_from_slice(font);
    }
    bytes
}

#[test]
fn a_fon_executable_yields_each_font_resource_and_a_bare_fnt_itself() {
    let small = fnt("Sys", 16, 13, 3, 700, 32, &[7, 8, 9]);
    let large = fnt("Sys", 20, 16, 4, 700, 32, &[9, 10, 11]);
    let file = fon(&[small.clone(), large.clone()]);
    let resources = font_resources(&file);
    assert_eq!(resources.len(), 2);
    assert_eq!(FntHeader::parse(resources[0]).unwrap().pixel_height, 16);
    assert_eq!(FntHeader::parse(resources[1]).unwrap().pixel_height, 20);
    assert_eq!(font_resources(&small).len(), 1);
    assert!(font_resources(b"\0\x01\0\0OTTO").is_empty());
}

#[test]
fn header_fields_and_glyph_columns_come_from_their_record_offsets() {
    let face = BitmapFace::parse(&fnt("System", 16, 13, 3, 700, 32, &[7, 8, 10])).unwrap();
    let header = &face.header;
    assert_eq!((header.ascent, header.internal_leading, header.weight, header.pitch_and_family), (13, 3, 700, 0x21));
    assert_eq!((header.first_char, header.last_char, header.avg_width, header.max_width), (32, 34, 7, 15));
    assert_eq!(String::from_utf16(&header.face).unwrap(), "System");
    assert_eq!(header.style_name(), "Regular", "weight 700 is below the bitmap bold style");
    assert_eq!(face.glyphs.len(), 4, "three characters and the absolute space");
    let wide = &face.glyphs[2];
    assert_eq!((wide.width, wide.pixels.len()), (10, 160));
    // Row 1: bit 6 of each column byte, so pixels 1 and 9 are lit.
    assert_eq!(&wide.pixels[10..20], &[0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!((face.glyph_index(32), face.glyph_index(34), face.glyph_index(35), face.glyph_index(31)), (1, 3, 0, 0));
    assert_eq!(face.glyph(0).unwrap().width, 7, "index 0 draws the default character");
}

#[test]
fn vector_and_truncated_records_are_refused() {
    let mut vector = fnt("V", 16, 13, 3, 400, 32, &[7]);
    vector[66] = 1;
    assert!(FntHeader::parse(&vector).is_none());
    let whole = fnt("T", 16, 13, 3, 400, 32, &[7, 8]);
    assert!(BitmapFace::parse(&whole[..whole.len() - 20]).is_none());
}
