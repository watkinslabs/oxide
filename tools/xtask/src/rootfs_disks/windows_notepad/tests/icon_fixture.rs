//! Synthetic PE32+ images with icon resources, and a reader for the PNGs
//! staging writes, shared by the icon and staging tests.

/// Resource type ids of an icon image and an icon group.
pub(crate) const RT_ICON: u32 = 3;
pub(crate) const RT_GROUP_ICON: u32 = 14;
const RSRC_RVA: u32 = 0x1000;
const RSRC_FILE: usize = 0x200;
const LANG_EN_US: u32 = 0x409;
/// `(type id, [(name id, bytes)])` per resource type, ids ascending.
pub(crate) type Resources = [(u32, Vec<(u32, Vec<u8>)>)];

fn put16(b: &mut Vec<u8>, v: u16) { b.extend_from_slice(&v.to_le_bytes()); }
fn put32(b: &mut Vec<u8>, v: u32) { b.extend_from_slice(&v.to_le_bytes()); }
fn dir(b: &mut Vec<u8>, entries: &[(u32, u32)]) {
    b.extend_from_slice(&[0; 12]);
    put16(b, 0);
    put16(b, entries.len() as u16);
    for &(name, off) in entries { put32(b, name); put32(b, off); }
}

/// A resource section at `RSRC_RVA` holding `types`.
fn rsrc(types: &Resources) -> Vec<u8> {
    let sub = 0x8000_0000u32;
    let count: usize = types.iter().map(|(_, names)| names.len()).sum();
    let root_len = 16 + 8 * types.len();
    let type_lens: Vec<usize> = types.iter().map(|(_, names)| 16 + 8 * names.len()).collect();
    let langs_at = root_len + type_lens.iter().sum::<usize>();
    let entries_at = langs_at + count * 24;
    let mut blob_at = entries_at + count * 16;
    let mut out = Vec::new();
    let mut type_at = root_len;
    dir(&mut out, &types.iter().zip(&type_lens).map(|((id, _), len)| { let at = type_at; type_at += len; (*id, sub | at as u32) }).collect::<Vec<_>>());
    let mut index = 0;
    for (_, names) in types {
        dir(&mut out, &names.iter().enumerate().map(|(i, (id, _))| (*id, sub | (langs_at + (index + i) * 24) as u32)).collect::<Vec<_>>());
        index += names.len();
    }
    for i in 0..count { dir(&mut out, &[(LANG_EN_US, (entries_at + i * 16) as u32)]); }
    let mut blobs = Vec::new();
    for (_, names) in types {
        for (_, data) in names {
            put32(&mut out, RSRC_RVA + blob_at as u32);
            put32(&mut out, data.len() as u32);
            put32(&mut out, 0);
            put32(&mut out, 0);
            blobs.extend_from_slice(data);
            while blobs.len() % 4 != 0 { blobs.push(0); }
            blob_at = entries_at + count * 16 + blobs.len();
        }
    }
    out.extend_from_slice(&blobs);
    out
}

/// A PE32+ image with one `.rsrc` section holding `types`.
pub(crate) fn pe(types: &Resources) -> Vec<u8> {
    let section = rsrc(types);
    let mut b = vec![0u8; 0x40];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b.extend_from_slice(b"PE\0\0");
    // COFF: x86-64, one section, a PE32+ optional header with 16 directories.
    put16(&mut b, 0x8664); put16(&mut b, 1); put32(&mut b, 0); put32(&mut b, 0); put32(&mut b, 0); put16(&mut b, 240); put16(&mut b, 0x22);
    let opt = b.len();
    b.resize(opt + 240, 0);
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    b[opt + 128..opt + 132].copy_from_slice(&RSRC_RVA.to_le_bytes());
    b[opt + 132..opt + 136].copy_from_slice(&(section.len() as u32).to_le_bytes());
    b.extend_from_slice(b".rsrc\0\0\0");
    let raw = section.len().div_ceil(0x200) * 0x200;
    put32(&mut b, section.len() as u32); put32(&mut b, RSRC_RVA); put32(&mut b, raw as u32); put32(&mut b, RSRC_FILE as u32);
    b.extend_from_slice(&[0; 16]);
    b.resize(RSRC_FILE, 0);
    b.extend_from_slice(&section);
    b.resize(RSRC_FILE + raw, 0);
    b
}

/// A `GRPICONDIR` of `(width byte, bits, icon id)` entries.
pub(crate) fn group(entries: &[(u8, u16, u16)]) -> Vec<u8> {
    let mut b = Vec::new();
    put16(&mut b, 0); put16(&mut b, 1); put16(&mut b, entries.len() as u16);
    for &(w, bits, id) in entries { b.extend_from_slice(&[w, w, 0, 0]); put16(&mut b, 1); put16(&mut b, bits); put32(&mut b, 0); put16(&mut b, id); }
    b
}

/// A bottom-up bitmap icon image of `side` pixels at `bits` per pixel:
/// `pixel(x, y)` gives a 32-bpp BGRA value or a palette index, `masked(x, y)` the AND bit.
pub(crate) fn dib(side: u32, bits: u16, palette: &[[u8; 4]], pixel: impl Fn(u32, u32) -> u32, masked: impl Fn(u32, u32) -> bool) -> Vec<u8> {
    let mut b = Vec::new();
    put32(&mut b, 40); put32(&mut b, side); put32(&mut b, side * 2); put16(&mut b, 1); put16(&mut b, bits);
    put32(&mut b, 0); put32(&mut b, 0); put32(&mut b, 0); put32(&mut b, 0); put32(&mut b, palette.len() as u32); put32(&mut b, 0);
    for entry in palette { b.extend_from_slice(entry); }
    let stride = (side as usize * bits as usize).div_ceil(32) * 4;
    for y in (0..side).rev() {
        let mut line = vec![0u8; stride];
        for x in 0..side {
            let v = pixel(x, y);
            match bits {
                32 => line[x as usize * 4..x as usize * 4 + 4].copy_from_slice(&v.to_le_bytes()),
                _ => { let at = x as usize * bits as usize; line[at / 8] |= (v as u8) << (8 - bits as usize - at % 8); }
            }
        }
        b.extend_from_slice(&line);
    }
    let and_stride = (side as usize).div_ceil(32) * 4;
    for y in (0..side).rev() {
        let mut line = vec![0u8; and_stride];
        for x in 0..side { if masked(x, y) { line[x as usize / 8] |= 0x80 >> (x % 8); } }
        b.extend_from_slice(&line);
    }
    b
}

/// `(width, height, rgba)` of an 8-bit RGBA PNG with unfiltered rows; every
/// chunk CRC must hold.
pub(crate) fn decode(png: &[u8]) -> (u32, u32, Vec<u8>) {
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    let (mut at, mut idat, mut size) = (8, Vec::new(), (0, 0));
    while at < png.len() {
        let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        let kind = &png[at + 4..at + 8];
        let body = &png[at + 8..at + 8 + len];
        assert_eq!(u32::from_be_bytes(png[at + 8 + len..at + 12 + len].try_into().unwrap()), crc::crc32(&png[at + 4..at + 8 + len]), "chunk CRC");
        match kind {
            b"IHDR" => { size = (u32::from_be_bytes(body[..4].try_into().unwrap()), u32::from_be_bytes(body[4..8].try_into().unwrap())); assert_eq!(&body[8..10], &[8, 6], "8-bit RGBA"); }
            b"IDAT" => idat.extend_from_slice(body),
            _ => {}
        }
        at += 12 + len;
    }
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&idat).unwrap();
    let stride = size.0 as usize * 4;
    let mut rgba = Vec::new();
    for line in raw.chunks_exact(stride + 1) { assert_eq!(line[0], 0, "unfiltered row"); rgba.extend_from_slice(&line[1..]); }
    assert_eq!(rgba.len(), stride * size.1 as usize);
    (size.0, size.1, rgba)
}
