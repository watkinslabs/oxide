//! Run-length-compressed images expanded to stored rows; 31fk§4.
//! A BI_RLE8 or BI_RLE4 image is a byte-pair stream decoded bottom row first:
//! - `n, v` with n > 0 paints n pixels of v (RLE4 alternates v's high and low
//!   nibble, high first), cut at the right edge;
//! - `0, 0` ends the line, `0, 1` ends the image, `0, 2, dx, dy` moves right
//!   dx and up dy rows; a move or line end below the image ends it;
//! - `0, n` with n > 2 copies n literal pixels, padded to an even byte count.
//! Pixels the stream never reaches stay index 0 and are reported unwritten:
//! an unstretched SRCCOPY from the image origin leaves them untouched.
use alloc::vec::Vec;
use super::{DibHeader, BI_RGB, BI_RLE4, BI_RLE8, pixels};

/// One expanded image: an uncompressed bottom-up header, its stored rows, and
/// which display pixels (row 0 at the top, rows first) the stream wrote.
pub struct RleImage { pub header: DibHeader, pub bits: Vec<u8>, pub written: Vec<bool> }

const RLE8_BITS: u16 = 8;
const RLE4_BITS: u16 = 4;
const END_OF_LINE: u8 = 0;
const END_OF_IMAGE: u8 = 1;
const DELTA: u8 = 2;

/// Expand a run-length stream of `header.size_image` bytes. None for a header
/// that names no run-length depth. # C: O(width * height + input)
pub fn expand_rle(header: &DibHeader, input: &[u8]) -> Option<RleImage> {
    let bpp = match (header.compression, header.bit_count) { (BI_RLE8, RLE8_BITS) => 8u32, (BI_RLE4, RLE4_BITS) => 4, _ => return None };
    if header.width <= 0 || header.height <= 0 { return None; }
    let count = (header.width as usize).checked_mul(header.height as usize)?;
    if count > super::MAX_SURFACE_PIXELS { return None; }
    let mut out = DibHeader { compression: BI_RGB, ..*header };
    out.size_image = out.image_size()?;
    let rows = out.rows()?;
    let (width, height) = (header.width, header.height);
    let mut bits = Vec::new();
    bits.try_reserve_exact(out.size_image as usize).ok()?;
    bits.resize(out.size_image as usize, 0);
    let mut written = Vec::new();
    written.try_reserve_exact(count).ok()?;
    written.resize(count, false);
    let size = (header.size_image as usize).min(input.len());
    let mut put = |bits: &mut [u8], x: i32, y: i32, value: u32| {
        pixels::put_raw_pixel(bits, rows, bpp, x, y, value);
        written[y as usize * width as usize + x as usize] = true;
    };
    let nibble = |byte: u8, k: i32| u32::from(if k % 2 == 0 { byte >> 4 } else { byte & 0x0f });
    let (mut x, mut y, mut i) = (0i32, height - 1, 0usize);
    while i + 1 < size {
        let (num, data) = (input[i], input[i + 1]);
        i += 2;
        if num != 0 {
            let num = i32::from(num).min(width - x);
            for k in 0..num { put(&mut bits, x + k, y, if bpp == 8 { u32::from(data) } else { nibble(data, k) }); }
            x += num;
            continue;
        }
        match data {
            END_OF_LINE => { x = 0; y -= 1; if y < 0 { break; } }
            END_OF_IMAGE => break,
            DELTA => {
                if i + 1 >= size { break; }
                x = (x + i32::from(input[i])).min(width);
                y -= i32::from(input[i + 1]);
                if y < 0 { break; }
                i += 2;
            }
            literal => {
                let skip = (usize::from(literal) * bpp as usize).div_ceil(8);
                if skip > size - i { break; }
                let num = i32::from(literal).min(width - x);
                for k in 0..num {
                    let value = if bpp == 8 { u32::from(input[i + k as usize]) } else { nibble(input[i + (k / 2) as usize], k) };
                    put(&mut bits, x + k, y, value);
                }
                x += num;
                i += (skip + 1) & !1;
            }
        }
    }
    Some(RleImage { header: out, bits, written })
}

#[cfg(test)]
#[path = "../tests/bitmap_rle.rs"]
mod tests;
