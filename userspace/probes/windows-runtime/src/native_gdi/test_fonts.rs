//! Synthetic font files for hosted selection tests: an SFNT outline file
//! carrying only the tables the font list reads, and a bitmap `FNT` record.

fn be16(out: &mut Vec<u8>, value: u16) { out.extend_from_slice(&value.to_be_bytes()); }
fn be32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_be_bytes()); }

/// The selection-visible fields of one outline face.
pub(super) struct Outline<'a> { pub family: &'a str, pub style: &'a str, pub weight: u16, pub selection: u16, pub csb0: u32, pub fixed: bool, pub panose: [u8; 10] }

impl Default for Outline<'_> {
    fn default() -> Self { Self { family: "Test Sans", style: "Regular", weight: 400, selection: 0x40, csb0: 1, fixed: false, panose: [2, 11, 6, 4, 2, 2, 2, 2, 2, 4] } }
}

fn name_table(names: &[(u16, &str)]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut table = Vec::new();
    be16(&mut table, 0); be16(&mut table, names.len() as u16); be16(&mut table, (6 + names.len() * 12) as u16);
    for (id, text) in names {
        let encoded: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for value in [3, 1, 0x409, *id, encoded.len() as u16, strings.len() as u16] { be16(&mut table, value); }
        strings.extend_from_slice(&encoded);
    }
    table.extend_from_slice(&strings);
    table
}

/// An SFNT file with `head`, `name`, `OS/2` (version 1) and `post`. # C: O(names)
pub(super) fn sfnt(face: &Outline) -> Vec<u8> {
    let mut head = vec![0u8; 54];
    head[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    head[18..20].copy_from_slice(&2048u16.to_be_bytes());
    let full = format!("{} {}", face.family, face.style);
    let name = name_table(&[(1, face.family), (2, face.style), (4, &full)]);
    let mut os2 = vec![0u8; 86];
    os2[0..2].copy_from_slice(&1u16.to_be_bytes());
    os2[4..6].copy_from_slice(&face.weight.to_be_bytes());
    os2[32..42].copy_from_slice(&face.panose);
    os2[62..64].copy_from_slice(&face.selection.to_be_bytes());
    os2[64..66].copy_from_slice(&0x20u16.to_be_bytes());
    os2[78..82].copy_from_slice(&face.csb0.to_be_bytes());
    let mut post = vec![0u8; 32];
    post[12..16].copy_from_slice(&u32::from(face.fixed).to_be_bytes());
    let tables: [(&[u8; 4], Vec<u8>); 4] = [(b"OS/2", os2), (b"head", head), (b"name", name), (b"post", post)];
    let mut out = Vec::new();
    be32(&mut out, 0x0001_0000); be16(&mut out, tables.len() as u16); be16(&mut out, 0); be16(&mut out, 0); be16(&mut out, 0);
    let mut offset = 12 + tables.len() * 16;
    let mut body = Vec::new();
    for (tag, data) in &tables {
        out.extend_from_slice(*tag); be32(&mut out, 0); be32(&mut out, offset as u32); be32(&mut out, data.len() as u32);
        body.extend_from_slice(data);
        while body.len() % 4 != 0 { body.push(0); }
        offset = 12 + tables.len() * 16 + body.len();
    }
    out.extend_from_slice(&body);
    out
}

/// A version 3 `FNT` record: `widths` for characters from `first`, then
/// the absolute space; every glyph one lit column per row.
pub(super) fn fnt(face: &str, height: u16, ascent: u16, leading: u16, weight: u16, charset: u8, first: u8, widths: &[u16]) -> Vec<u8> {
    const HEADER: usize = 148;
    let entries = widths.len() + 1;
    let mut bytes = vec![0u8; HEADER + entries * 6];
    let put16 = |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut bytes, 0, 0x300);
    for (at, v) in [(68, 10), (70, 96), (72, 96), (74, ascent), (76, leading), (83, weight), (88, height), (91, widths[0]), (93, *widths.iter().max().unwrap())] {
        put16(&mut bytes, at, v);
    }
    bytes[85] = charset; bytes[90] = 0x21;
    bytes[95] = first; bytes[96] = first + widths.len() as u8 - 1;
    for (index, width) in widths.iter().copied().chain([8]).enumerate() {
        let offset = bytes.len() as u32;
        put16(&mut bytes, HEADER + index * 6, width);
        put32(&mut bytes, HEADER + index * 6 + 2, offset);
        for _ in 0..usize::from(width).div_ceil(8) { for _ in 0..height { bytes.push(0x80); } }
    }
    let face_at = bytes.len() as u32;
    put32(&mut bytes, 105, face_at);
    bytes.extend_from_slice(face.as_bytes()); bytes.push(0);
    bytes
}
