//! Device-space gradient spans with exact incremental channel interpolation.
use super::{Rect, blend::*};
use super::super::{Bitmap, brush::bayer};
use alloc::vec::Vec;

/// One shape the caller asked to fill.
pub enum Shape { Rect { rect: Rect, vertical: bool, from: TriVertex, to: TriVertex },
    Triangle { points: [TriVertex; 3] } }

impl Shape {
    /// # C: O(1)
    pub fn bounds(&self) -> Rect {
        match self {
            Self::Rect { rect, .. } => *rect,
            Self::Triangle { points } => super::bounding(&[(points[0].x, points[0].y), (points[1].x, points[1].y), (points[2].x, points[2].y)]),
        }
    }

}

/// Build the shapes a request names. Every index must name a supplied vertex,
/// and a mode past the named ones is refused. # C: O(shapes)
pub fn gradient_shapes(vertices: &[TriVertex], indexes: &[u32], mode: GradientMode) -> Option<Vec<Shape>> {
    if vertices.is_empty() || indexes.is_empty() || mode > GRADIENT_FILL_TRIANGLE { return None; }
    let stride = if mode == GRADIENT_FILL_TRIANGLE { 3 } else { 2 };
    if indexes.len() % stride != 0 { return None; }
    if indexes.iter().any(|index| *index as usize >= vertices.len()) { return None; }
    let mut shapes = Vec::new();
    shapes.try_reserve_exact(indexes.len() / stride).ok()?;
    for group in indexes.chunks_exact(stride) {
        let at = |slot: usize| vertices[group[slot] as usize];
        if stride == 3 {
            let mut points = [at(0), at(1), at(2)];
            points.sort_unstable_by_key(|p| p.y);
            shapes.push(Shape::Triangle { points });
            continue;
        }
        let (mut from, mut to) = (at(0), at(1));
        let vertical = mode == GRADIENT_FILL_RECT_V;
        let reversed = if vertical { from.y > to.y } else { from.x > to.x };
        if reversed { core::mem::swap(&mut from, &mut to); }
        shapes.push(Shape::Rect { rect: Rect { left: from.x.min(to.x), top: from.y.min(to.y), right: from.x.max(to.x), bottom: from.y.max(to.y) },
            vertical, from, to });
    }
    Some(shapes)
}

#[derive(Clone, Copy)]
pub(super) enum Format { Argb, Rgb, HighColor, Indexed }

impl Format {
    pub(super) fn for_bitmap(bitmap: Option<&Bitmap>) -> Self {
        match bitmap {
            Some(b) if b.bpp <= 8 => Self::Indexed,
            Some(b) if b.bpp == 16 => Self::HighColor,
            Some(b) if !b.is_argb_image() => Self::Rgb,
            _ => Self::Argb,
        }
    }

    // Retain all 16 bits through interpolation. Low-depth targets use ordered
    // dithering anchored in device space, independent of clipping and winding.
    fn color(self, [r, g, b, a]: [i64; 4], x: i32, y: i32) -> u32 {
        match self {
            Self::Argb | Self::Rgb => {
                let alpha = if matches!(self, Self::Argb) { (a >> 8) << 24 } else { 0 };
                (alpha | ((r >> 8) << 16) | ((g >> 8) << 8) | (b >> 8)) as u32
            }
            Self::HighColor => {
                let threshold = bayer(2, x, y);
                let channel = |v: i64| {
                    let five = (((v as u32 >> 7) + threshold) >> 4).min(31);
                    (five << 3) | (five >> 2)
                };
                channel(r) << 16 | channel(g) << 8 | channel(b)
            }
            Self::Indexed => {
                let threshold = bayer(4, x, y);
                let channel = |v: i64| (((v as u32 >> 7) + threshold) >> 8) * 127;
                channel(r) << 16 | channel(g) << 8 | channel(b)
            }
        }
    }
}

fn channels(v: TriVertex) -> [i128; 4] {
    [v.red, v.green, v.blue, v.alpha].map(i128::from)
}

// A determinant of signed 32-bit coordinates fits an unsigned 64-bit
// magnitude. Weighted channels and intermediate products need more width.
struct Plane {
    origin: TriVertex,
    denominator: i128,
    dx: [i128; 4],
    dy: [i128; 4],
}

impl Plane {
    fn new(shape: &Shape) -> Option<Self> {
        match *shape {
            Shape::Rect { from, to, vertical, .. } => {
                let delta = core::array::from_fn(|i| channels(to)[i] - channels(from)[i]);
                let (start, end, dx, dy) = if vertical { (from.y, to.y, [0;4], delta) }
                    else { (from.x, to.x, delta, [0;4]) };
                let denominator = i128::from(end) - i128::from(start);
                (denominator > 0).then_some(Self { origin: from, denominator, dx, dy })
            }
            Shape::Triangle { points: [a, b, c] } => {
                let offset = |v: TriVertex| (i128::from(v.x) - i128::from(a.x), i128::from(v.y) - i128::from(a.y));
                let ((bx, by), (cx, cy)) = (offset(b), offset(c));
                let det = bx * cy - by * cx;
                if det == 0 { return None; }
                let slopes = |u, v| core::array::from_fn(|i| {
                    let base = channels(a)[i];
                    ((channels(b)[i] - base) * u + (channels(c)[i] - base) * v) * det.signum()
                });
                Some(Self { origin: a, denominator: det.abs(), dx: slopes(cy, -by), dy: slopes(-cx, bx) })
            }
        }
    }

    fn at(&self, x: i32, y: i32) -> Components {
        let x = i128::from(x) - i128::from(self.origin.x);
        let y = i128::from(y) - i128::from(self.origin.y);
        let base = channels(self.origin);
        Components::split(core::array::from_fn(|i| base[i] * self.denominator + self.dx[i] * x + self.dy[i] * y),
            self.denominator)
    }
}

#[derive(Clone, Copy)]
struct Components { whole: [i64; 4], remainder: [u64; 4] }

impl Components {
    fn split(values: [i128; 4], denominator: i128) -> Self {
        Self { whole: values.map(|v| v.div_euclid(denominator) as i64),
            remainder: values.map(|v| v.rem_euclid(denominator) as u64) }
    }

    // The residual is nonnegative even on a descending ramp. Comparing
    // against the distance to carry avoids overflow for very large triangles.
    fn advance(&mut self, step: &Self, denominator: u64) {
        for i in 0..4 {
            self.whole[i] += step.whole[i];
            let gap = denominator - step.remainder[i];
            if self.remainder[i] >= gap {
                self.remainder[i] -= gap;
                self.whole[i] += 1;
            } else {
                self.remainder[i] += step.remainder[i];
            }
        }
    }
}

// The left edge belongs to the triangle, the right edge to its neighbor.
// For ascending y, ceil both intersections before forming the half-open span.
fn edge_x(a: TriVertex, b: TriVertex, y: i32) -> i32 {
    let dy = i128::from(b.y) - i128::from(a.y);
    let distance = (i128::from(y) - i128::from(a.y)) * (i128::from(b.x) - i128::from(a.x));
    (i128::from(a.x) - (-distance).div_euclid(dy)) as i32
}

impl Shape {
    fn span(&self, y: i32) -> (i32, i32) {
        match *self {
            Self::Rect { rect, .. } => (rect.left, rect.right),
            Self::Triangle { points: [a, b, c] } => {
                let long = edge_x(a, c, y);
                let short = if y < b.y { edge_x(a, b, y) } else { edge_x(b, c, y) };
                (long.min(short), long.max(short))
            }
        }
    }

    /// Empty bounds are a no-op. A visible triangle with no interpolation
    /// plane fails the batch without suppressing its other shapes. # C: O(clipped pixels + rows)
    pub(super) fn draw(&self, clip: Rect, format: Format, mut write: impl FnMut(i32, i32, u32)) -> bool {
        let bounds = self.bounds();
        if bounds.left.max(clip.left) >= bounds.right.min(clip.right)
            || bounds.top.max(clip.top) >= bounds.bottom.min(clip.bottom) { return true; }
        let Some(plane) = Plane::new(self) else { return false; };
        let step = Components::split(plane.dx, plane.denominator);
        for y in bounds.top.max(clip.top)..bounds.bottom.min(clip.bottom) {
            let (left, right) = self.span(y);
            let (left, right) = (left.max(clip.left), right.min(clip.right));
            if left >= right { continue; }
            let mut color = plane.at(left, y);
            for x in left..right {
                write(x, y, format.color(color.whole, x, y));
                color.advance(&step, plane.denominator as u64);
            }
        }
        true
    }

    #[cfg(test)]
    pub(super) fn color_at(&self, x: i32, y: i32) -> Option<u32> {
        let mut result = None;
        self.draw(Rect { left: x, top: y, right: x + 1, bottom: y + 1 }, Format::Rgb, |_, _, c| result = Some(c));
        result
    }
}
