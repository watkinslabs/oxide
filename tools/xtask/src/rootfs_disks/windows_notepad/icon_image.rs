//! One icon image as a desktop theme stores it: a PNG. An icon image is
//! either a PNG stream (kept byte for byte) or a device-independent bitmap
//! (an XOR colour image of twice the icon height followed by a 1-bpp AND
//! mask). A 32-bpp bitmap keeps its own alpha unless every pixel's alpha is
//! zero; otherwise the AND mask sets each pixel opaque, or transparent black
//! where the mask bit is set.

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
/// `IHDR` follows the signature: length, type, then width and height.
const PNG_WIDTH_AT: usize = 16;
const PNG_HEIGHT_AT: usize = 20;
const PNG_COLOR_RGBA: u8 = 6;
const PNG_DEPTH_8: u8 = 8;
const PNG_FILTER_NONE: u8 = 0;
const ZLIB_LEVEL: u8 = 9;
/// `BITMAPINFOHEADER` fields; a later header version only appends fields.
const BIH_MIN_LEN: usize = 40;
const BI_RGB: u32 = 0;
const PALETTE_ENTRY_LEN: usize = 4;
/// Bound on a bitmap side this reads; icon directory entries declare at most 256.
const MAX_DIB_SIDE: u32 = 1024;
const OPAQUE: u8 = 0xff;

/// A decoded image: its dimensions and PNG bytes.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Png { pub width: u32, pub height: u32, pub bytes: Vec<u8> }

fn u16_at(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?)) }
fn u32_at(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?)) }
fn be32_at(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?)) }

/// The icon image as a PNG, or `None` for an encoding this does not read.
/// # C: O(pixels)
pub(super) fn to_png(data: &[u8]) -> Option<Png> {
    if data.starts_with(PNG_SIGNATURE) {
        let (width, height) = (be32_at(data, PNG_WIDTH_AT)?, be32_at(data, PNG_HEIGHT_AT)?);
        return (width > 0 && height > 0).then(|| Png { width, height, bytes: data.to_vec() });
    }
    let (width, height, rgba) = dib_rgba(data)?;
    Some(Png { width, height, bytes: encode_rgba(width, height, &rgba) })
}

/// Offset of display row `y` of a bitmap at `base` with `stride`-byte rows
/// (a positive height is stored bottom-up).
fn row(base: usize, stride: usize, y: usize, height: usize, top_down: bool) -> usize { base + stride * if top_down { y } else { height - 1 - y } }

/// RGBA pixels of a bitmap icon image, top row first. # C: O(pixels)
pub(super) fn dib_rgba(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let header = u32_at(data, 0)? as usize;
    if header < BIH_MIN_LEN { return None; }
    let width = u32_at(data, 4)? as i32;
    let stored = u32_at(data, 8)? as i32;
    let bits = u16_at(data, 14)? as usize;
    if u32_at(data, 16)? != BI_RGB || width <= 0 || stored == 0 || !matches!(bits, 1 | 4 | 8 | 16 | 24 | 32) { return None; }
    let (w, h) = (width as u32, stored.unsigned_abs() / 2);
    if h == 0 || w > MAX_DIB_SIDE || h > MAX_DIB_SIDE { return None; }
    let top_down = stored < 0;
    // A deeper image may still carry a colour table of `biClrUsed` entries before its pixels.
    let colors = match u32_at(data, 32)? as usize { 0 if bits <= 8 => 1usize << bits, n => n };
    let palette = header;
    let xor = palette + colors * PALETTE_ENTRY_LEN;
    let (wu, hu) = (w as usize, h as usize);
    let xor_stride = (wu * bits).div_ceil(32) * 4;
    let and = xor + xor_stride * hu;
    let and_stride = wu.div_ceil(32) * 4;
    let mut rgba = vec![0u8; wu * hu * 4];
    for y in 0..hu {
        let r = row(xor, xor_stride, y, hu, top_down);
        for x in 0..wu {
            let px = match bits {
                32 => { let p = data.get(r + x * 4..r + x * 4 + 4)?; [p[2], p[1], p[0], p[3]] }
                24 => { let p = data.get(r + x * 3..r + x * 3 + 3)?; [p[2], p[1], p[0], OPAQUE] }
                16 => {
                    let v = u16_at(data, r + x * 2)?;
                    let scale = |c: u16| ((c & 0x1f) as u32 * 255 / 31) as u8;
                    [scale(v >> 10), scale(v >> 5), scale(v), OPAQUE]
                }
                _ => {
                    let bitpos = x * bits;
                    let byte = *data.get(r + bitpos / 8)?;
                    let index = (byte >> (8 - bits - bitpos % 8)) as usize & ((1 << bits) - 1);
                    if index >= colors { return None; }
                    let p = data.get(palette + index * PALETTE_ENTRY_LEN..palette + index * PALETTE_ENTRY_LEN + 3)?;
                    [p[2], p[1], p[0], OPAQUE]
                }
            };
            rgba[(y * wu + x) * 4..(y * wu + x) * 4 + 4].copy_from_slice(&px);
        }
    }
    // Only a 32-bpp image carries alpha, and only when some pixel's alpha is not zero.
    let own_alpha = bits == 32 && rgba.chunks_exact(4).any(|p| p[3] != 0);
    if !own_alpha {
        for y in 0..hu {
            let r = row(and, and_stride, y, hu, top_down);
            for x in 0..wu {
                // A bitmap whose AND mask is absent stays opaque.
                let masked = data.get(r + x / 8).is_some_and(|byte| byte >> (7 - x % 8) & 1 == 1);
                let p = &mut rgba[(y * wu + x) * 4..(y * wu + x) * 4 + 4];
                if masked { p.copy_from_slice(&[0, 0, 0, 0]); } else { p[3] = OPAQUE; }
            }
        }
    }
    Some((w, h, rgba))
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let crc = crc::crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// An 8-bit RGBA PNG of `rgba` (top row first), every row unfiltered.
/// # C: O(pixels)
pub(super) fn encode_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let stride = width as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    for line in rgba.chunks_exact(stride) { raw.push(PNG_FILTER_NONE); raw.extend_from_slice(line); }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    // Depth, colour type, then compression, filter and interlace methods 0.
    ihdr.extend_from_slice(&[PNG_DEPTH_8, PNG_COLOR_RGBA, 0, 0, 0]);
    let mut out = PNG_SIGNATURE.to_vec();
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &miniz_oxide::deflate::compress_to_vec_zlib(&raw, ZLIB_LEVEL));
    chunk(&mut out, b"IEND", &[]);
    out
}
