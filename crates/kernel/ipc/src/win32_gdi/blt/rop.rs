//! Ternary raster truth table and stretch sampling; 31fk§4.

/// Stretch modes, by the values the shared device-context attribute holds.
pub type StretchMode = u32;
pub const BLACKONWHITE: StretchMode = 1;
pub const WHITEONBLACK: StretchMode = 2;
pub const COLORONCOLOR: StretchMode = 3;
pub const HALFTONE: StretchMode = 4;
/// A code whose source rows differ from its no-source rows reads its source.
const SOURCE_PAIR_MASK: u8 = 0x33;

/// Apply one ternary truth table bitwise across three whole pixel words, the
/// alpha byte included, as a 32-bit target combines them; a target without
/// alpha storage drops the top byte when it stores the result. The table's bit
/// index is the pattern, source and destination bits in that order, most
/// significant first. # C: O(1)
pub fn rop3(table: u8, pattern: u32, source: u32, destination: u32) -> u32 {
    let mut out = 0;
    for index in 0..8u32 {
        if table & (1 << index) == 0 { continue; }
        let operand = |value: u32, set: bool| if set { value } else { !value };
        out |= operand(pattern, index & 4 != 0) & operand(source, index & 2 != 0) & operand(destination, index & 1 != 0);
    }
    out
}

/// Apply one binary raster mode (R2_BLACK = 1 .. R2_WHITE = 16) across two
/// whole stored words, pen first. # C: O(1)
pub fn rop2(mode: u16, source: u32, destination: u32) -> u32 {
    let table = mode.wrapping_sub(1);
    let mut result = 0;
    for index in 0..4 { if table & (1 << index) != 0 {
        result |= if index & 2 != 0 { source } else { !source } & if index & 1 != 0 { destination } else { !destination };
    } }
    result
}

/// A code reads its source when its truth table distinguishes the two source
/// values. # C: O(1)
pub fn rop_uses_source(code: u32) -> bool {
    let table = (code >> 16) as u8;
    (table >> 2) & SOURCE_PAIR_MASK != table & SOURCE_PAIR_MASK
}

/// Clamp one signed extent to a bound, taking a negative size as an extent
/// running back from the origin. # C: O(1)
pub fn signed_span(origin: i32, size: i32, low: i32, high: i32) -> (i32, i32) {
    let start = i64::from(origin);
    let end = start + i64::from(size);
    let (start, end) = if size < 0 { (end + 1, start + 1) } else { (start, end) };
    (start.clamp(i64::from(low), i64::from(high)) as i32, end.clamp(i64::from(low), i64::from(high)) as i32)
}

/// A flipped source which is clipped to its device keeps the destination
/// coverage on the original side. Reflect the mapped visible interval
/// around the destination midpoint once, before sampling. # C: O(1)
pub(super) fn mirrored_origin(dst: i32, extent: i32, src: i32, size: i32, bound: i32) -> i32 {
    if size == 0 || extent == 0 || size.signum() == extent.signum() { return dst; }
    let (low,high) = signed_span(src,size,0,bound);
    if low >= high { return dst; }
    let origin = i64::from(src) + i64::from(size < 0);
    let end = origin + i64::from(size);
    let clipped = if size < 0 { end < i64::from(low) || src > high }
        else { src < low || end > i64::from(high) };
    if !clipped { return dst; }
    let map = |edge: i32| (i64::from(edge) - origin) * i64::from(extent) / i64::from(size);
    let moved = i64::from(dst) + i64::from(extent) - map(low) - map(high);
    moved.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// One immutable source raster and the rule for reducing several source pixels
/// to one destination pixel. `written`, when present, marks the source pixels
/// an image actually supplies; the others are clipped out of the copy.
pub struct Sampler<'a> { pub pixels: &'a [u32], pub width: i32, pub height: i32, pub mode: StretchMode,
    pub written: Option<&'a [bool]> }

impl Sampler<'_> {
    fn pixel(&self, x: i32, y: i32) -> Option<u32> {
        if x < 0 || y < 0 || x >= self.width || y >= self.height { return None; }
        let index = y as usize * self.width as usize + x as usize;
        if self.written.is_some_and(|written| !written.get(index).copied().unwrap_or(false)) { return None; }
        self.pixels.get(index).copied()
    }

    /// Source range one destination column or row maps to, in source units.
    /// A destination extent never maps to an empty source range. # C: O(1)
    fn span(destination: i32, origin: i32, extent: i32, source_origin: i32, source_extent: i32) -> (i32, i32) {
        // Negative extents include the origin and advance toward lower
        // coordinates. Scale the pixel index before applying source direction.
        let offset = (i64::from(destination) - i64::from(origin)) * i64::from(extent.signum());
        let scale = |index: i64| index * i64::from(source_extent).abs() / i64::from(extent).abs();
        let first = scale(offset);
        let end = scale(offset + 1).max(first + 1);
        let base = i64::from(source_origin);
        let (low, high) = if source_extent < 0 { (base + 1 - end, base + 1 - first) } else { (base + first, base + end) };
        let bound = |value: i64| value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        (bound(low), bound(high))
    }

    /// Sample the source rectangle covering one destination pixel. Equal
    /// signed extents are no stretch at all: the stretch mode is not consulted
    /// and the whole source word, alpha byte included, is copied. Otherwise
    /// the covered source pixels merge the way the destination's stretch mode
    /// asks: keeping dark pixels, keeping light ones, taking the first, or
    /// averaging the colour channels. # C: O(covered source pixels)
    pub fn at(&self, dst: super::BltCoords, src: super::BltCoords, x: i32, y: i32) -> Option<u32> {
        if dst.width == 0 || dst.height == 0 { return None; }
        let (left, right) = Self::span(x, dst.x, dst.width, src.x, src.width);
        let (top, bottom) = Self::span(y, dst.y, dst.height, src.y, src.height);
        let unstretched = dst.width == src.width && dst.height == src.height;
        if self.mode == COLORONCOLOR || unstretched { return self.pixel(left, top); }
        let mut merged: Option<u32> = None;
        let (mut sum, mut count) = ([0u64; 3], 0u64);
        for row in top.max(0)..bottom.min(self.height) { for column in left.max(0)..right.min(self.width) {
            let Some(pixel) = self.pixel(column, row) else { continue; };
            count += 1;
            sum[0] += u64::from((pixel >> 16) & 0xff); sum[1] += u64::from((pixel >> 8) & 0xff); sum[2] += u64::from(pixel & 0xff);
            merged = Some(match (merged, self.mode) {
                (None, _) => pixel,
                (Some(previous), BLACKONWHITE) => previous & pixel,
                (Some(previous), WHITEONBLACK) => previous | pixel,
                (Some(previous), _) => previous,
            });
        } }
        if self.mode == HALFTONE && count > 0 {
            let channel = |index: usize| ((sum[index] / count) & 0xff) as u32;
            return Some((channel(0) << 16) | (channel(1) << 8) | channel(2));
        }
        merged
    }
}

#[cfg(test)]
#[path = "../tests/blt_rop.rs"]
mod tests;
