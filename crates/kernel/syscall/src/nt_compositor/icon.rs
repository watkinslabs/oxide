//! Window icon images in the layout `_NET_WM_ICON` carries: per image u32
//! width, u32 height, then width*height u32 ARGB pixels, rows top down, alpha
//! in the top byte. Images follow one another; an empty payload says the
//! window has no icon.
use super::{u32_at, Error};
use alloc::vec::Vec;

/// Largest icon edge the wire carries; the largest Windows icon size.
pub const MAX_DIMENSION: u32 = 256;
/// The large and the small icon, each possibly with one alternate size.
pub const MAX_IMAGES: usize = 4;
/// Width and height words before one image's pixels.
pub const IMAGE_HEADER_BYTES: usize = 8;
pub const MAX_BYTES: usize = MAX_IMAGES * (IMAGE_HEADER_BYTES + (MAX_DIMENSION * MAX_DIMENSION * 4) as usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image { pub width: u32, pub height: u32, pub argb: Vec<u32> }

impl Image {
    /// # C: O(1)
    fn pixel_count(width: u32, height: u32) -> Result<usize, Error> {
        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION { return Err(Error::Payload); }
        Ok((width * height) as usize)
    }
}

/// The images a display is handed for one window: the large icon, then the
/// small one only when its size differs, since one size is one image.
/// # C: O(1)
pub fn window_images(big: Image, small: Option<Image>) -> Vec<Image> {
    let mut out = Vec::new();
    let small = small.filter(|small| (small.width, small.height) != (big.width, big.height));
    out.push(big);
    out.extend(small);
    out
}

/// Walk the image headers, answering each image's extent and pixel offset.
/// # C: O(images)
fn walk(p: &[u8], mut each: impl FnMut(u32, u32, usize) -> Result<(), Error>) -> Result<(), Error> {
    if p.len() > MAX_BYTES { return Err(Error::Length); }
    let (mut at, mut images) = (0, 0);
    while at < p.len() {
        images += 1;
        if images > MAX_IMAGES { return Err(Error::Payload); }
        let (width, height) = (u32_at(p, at)?, u32_at(p, at + 4)?);
        let n = Image::pixel_count(width, height)?;
        let start = at + IMAGE_HEADER_BYTES;
        let end = start.checked_add(n * 4).ok_or(Error::Overflow)?;
        if end > p.len() { return Err(Error::Length); }
        each(width, height, start)?;
        at = end;
    }
    Ok(())
}

/// Validate before allocating any image. # C: O(images)
pub fn validate_payload(p: &[u8]) -> Result<(), Error> { walk(p, |_, _, _| Ok(())) }

/// # C: O(payload bytes)
pub fn decode(p: &[u8]) -> Result<Vec<Image>, Error> {
    validate_payload(p)?;
    let mut out = Vec::new();
    walk(p, |width, height, start| {
        let n = (width * height) as usize;
        let mut argb = Vec::new();
        argb.try_reserve_exact(n).map_err(|_| Error::Allocation)?;
        for bytes in p[start..start + n * 4].chunks_exact(4) { argb.push(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])); }
        out.try_reserve(1).map_err(|_| Error::Allocation)?;
        out.push(Image { width, height, argb });
        Ok(())
    })?;
    Ok(out)
}

/// # C: O(payload bytes)
pub fn encode(images: &[Image]) -> Result<Vec<u8>, Error> {
    if images.len() > MAX_IMAGES { return Err(Error::Payload); }
    let mut len = 0usize;
    for image in images {
        if image.argb.len() != Image::pixel_count(image.width, image.height)? { return Err(Error::Length); }
        len += IMAGE_HEADER_BYTES + image.argb.len() * 4;
    }
    let mut p = Vec::new();
    p.try_reserve_exact(len).map_err(|_| Error::Allocation)?;
    for image in images {
        p.extend_from_slice(&image.width.to_le_bytes()); p.extend_from_slice(&image.height.to_le_bytes());
        for pixel in &image.argb { p.extend_from_slice(&pixel.to_le_bytes()); }
    }
    Ok(p)
}

#[cfg(test)]
#[path = "tests/icon.rs"]
mod tests;
