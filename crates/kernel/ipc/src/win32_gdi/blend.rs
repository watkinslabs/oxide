//! Source-over glyph coverage into the canonical XRGB DC surface.
use super::*;
use syscall::nt_native_gdi::{GlyphPaint, MONO_THRESHOLD, gray_level, NONANTIALIASED_QUALITY, ANTIALIASED_QUALITY};

impl GdiManager {
    /// Composite a tightly packed glyph mask in logical coordinates. Resolve the
    /// destination format under the same raster lease as the write.
    /// # C: O(visible pixels * clip rectangles + palette size)
    pub fn draw_glyph_mask(&mut self, dc: u32, x: i32, y: i32, width: u32, height: u32,
        mask: &[u8], paint: GlyphPaint) -> Result<(), GdiError> {
        if mask.is_empty() || mask.len() > MAX_SURFACE_PIXELS
            || (width as usize).checked_mul(height as usize) != Some(mask.len()) {
            return Err(GdiError::InvalidDimensions);
        }
        let mut target = self.raster_dc(dc)?;
        let mono = paint.quality == NONANTIALIASED_QUALITY || target.index_depth().is_some();
        let bounds = target.bounds();
        let left = x.max(bounds.left);
        let top = y.max(bounds.top);
        let right = i64::from(bounds.right).min(i64::from(x) + i64::from(width)) as i32;
        let bottom = i64::from(bounds.bottom).min(i64::from(y) + i64::from(height)) as i32;
        if left >= right || top >= bottom { return Ok(()); }
        let ink = target.pixel_value(paint.foreground);
        let paper = paint.background.map(|color| target.pixel_value(color));
        let gray = !mono && paint.quality == ANTIALIASED_QUALITY;
        // Opaque runs have one background. Encode each intermediate shade once.
        let mut shades = [0; 17];
        if let Some(bg) = paint.background.filter(|_| gray) {
            for level in 2..16 {
                shades[level] = target.pixel_value(gray_color(paint.foreground, bg, level));
            }
        }
        for dy in top..bottom {
            let start = (dy - y) as usize * width as usize + (left - x) as usize;
            for (dx, &coverage) in (left..right).zip(&mask[start..]) {
                let alpha = if mono { if coverage >= MONO_THRESHOLD { 255 } else { 0 } }
                    else if gray { gray_level(coverage, 16) } else { coverage };
                let raw = match alpha {
                    0 => paper,
                    1 if gray => paper,
                    255 => Some(ink),
                    16 if gray => Some(ink),
                    _ if gray => match paper {
                        Some(_) => Some(shades[alpha as usize]),
                        None => {
                            target.update(dx, dy, |old| gray_color(paint.foreground, old, alpha as usize));
                            None
                        }
                    },
                    _ => {
                        let source = (u32::from(alpha) << 24) | paint.foreground;
                        target.update(dx, dy, |old| source_over(source, paint.background.unwrap_or(old)));
                        None
                    }
                };
                if let Some(value) = raw { target.update_raw(dx, dy, value); }
            }
        }
        Ok(())
    }
}

// GDI's 17 gray levels use complementary light and dark transfer curves.
// Interpolate each channel between the ink and its black or white endpoint.
fn gray_color(ink: u32, background: u32, level: usize) -> u32 {
    const RAMP: [u32; 17] = [0,77,104,124,140,154,167,178,189,199,208,217,225,233,240,248,255];
    let channel = |shift: u32| {
        let f = (ink >> shift) & 255;
        let d = (background >> shift) & 255;
        if d > f {
            let light = RAMP[16 - level];
            let high = light + (255 - light) * f / 255;
            f + (d - f) * (high - f) / (255 - f)
        } else if d < f {
            let low = RAMP[level] * f / 255;
            f - (f - d) * (f - low) / f
        } else { f }
    };
    channel(16) << 16 | channel(8) << 8 | channel(0)
}

impl GdiManager {
    /// Source is contiguous non-premultiplied ARGB; destination remains XRGB.
    /// All extent validation precedes writes. # C: O(DCs + source pixels)
    pub fn blend_pixels(&mut self, dc: u32, x: i32, y: i32, width: u32, height: u32, pixels: &[u32]) -> Result<(), GdiError> {
        let count = (width as usize).checked_mul(height as usize)
            .filter(|count| *count > 0 && *count <= MAX_SURFACE_PIXELS).ok_or(GdiError::InvalidDimensions)?;
        if pixels.len() != count { return Err(GdiError::InvalidDimensions); }
        let mut target = self.raster_dc(dc)?;
        for row in 0..height as usize {
            let dy = i64::from(y) + row as i64;
            let Ok(dy) = i32::try_from(dy) else { continue; };
            for column in 0..width as usize {
                let dx = i64::from(x) + column as i64;
                let Ok(dx) = i32::try_from(dx) else { continue; };
                target.update(dx, dy, |old| source_over(pixels[row * width as usize + column], old));
            }
        }
        Ok(())
    }
}

fn source_over(source: u32, destination: u32) -> u32 {
    let alpha = source >> 24;
    let mut color = 0;
    for shift in [0, 8, 16] {
        let channel = (((source >> shift) & 255) * alpha
            + ((destination >> shift) & 255) * (255 - alpha) + 127) / 255;
        color |= channel << shift;
    }
    color
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_preserves_background_and_blends_rgb_without_premultiplication() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(3, 1).unwrap();
        gdi.fill_rect(dc, Rect { left: 0, top: 0, right: 3, bottom: 1 }, 0x0000ff).unwrap();
        gdi.blend_pixels(dc, 0, 0, 3, 1, &[0x00ff0000, 0x80ff0000, 0xffff0000]).unwrap();
        assert_eq!(gdi.pixels(dc).unwrap(), &[0x0000ff, 0x80007f, 0xff0000]);
    }

    #[test]
    fn clipping_and_bad_uploads_do_not_touch_unowned_pixels() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(2, 1).unwrap();
        gdi.blend_pixels(dc, -1, 0, 2, 1, &[0xffff0000, 0xff00ff00]).unwrap();
        assert_eq!(gdi.pixels(dc).unwrap(), &[0x00ff00, 0]);
        assert!(gdi.blend_pixels(dc, 0, 0, 2, 1, &[0]).is_err());
        assert!(gdi.blend_pixels(dc, 0, 0, u32::MAX, u32::MAX, &[]).is_err());
        assert_eq!(gdi.pixels(dc).unwrap(), &[0x00ff00, 0]);
    }
}

#[cfg(test)]
#[path = "tests/glyph_coverage.rs"]
mod glyph_coverage;
