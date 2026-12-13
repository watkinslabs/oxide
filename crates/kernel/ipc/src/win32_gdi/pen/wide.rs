//! Wide pen strokes; 31fk§8. A pen wider than one device pixel strokes a run
//! by building one coverage region — each segment's body, the end caps of an
//! open run and the join at every interior vertex — and painting it once, so
//! overlapping pieces never paint a pixel twice under a mixing raster mode.
//! Pieces wholly outside the surface are left out of the region.
use alloc::vec::Vec;
use crate::win32_window::{PaintRegion, WindowRect};
use super::super::region::scan::{poly_polygon_region, Point, ALTERNATE};
use super::super::region::shapes::elliptic_region;
use super::super::GdiError;
use super::super::{DcAttr, GdiPath};
use super::ext::{PS_ENDCAP_MASK, PS_ENDCAP_ROUND, PS_ENDCAP_SQUARE, PS_ENDCAP_FLAT, PS_JOIN_MASK, PS_JOIN_ROUND,
    PS_JOIN_MITER, PS_JOIN_BEVEL, MAX_STYLE_ENTRIES, PS_TYPE_MASK, PS_GEOMETRIC, PS_USERSTYLE};
use super::{Pen, PS_NULL};

/// The dashed line styles a geometric pen scales by its width.
const PS_DASH: u32 = 1;
const PS_DASHDOTDOT: u32 = 4;

/// One wide stroke's shape: device width, join and end cap style bits, the
/// context's miter limit, and the dash pattern when the stroke is dashed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WideStroke { pub width: i32, pub join: u32, pub endcap: u32, pub miter_limit: f32, pub dashes: Option<WideDashes> }

/// Dash lengths in device pixels, alternating on and off; an odd count runs
/// twice per cycle with the roles swapped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WideDashes { dashes: [u32; MAX_STYLE_ENTRIES], count: usize, total: u32 }

/// Geometric dash tables in pen widths, per line style dash..dash-dot-dot.
pub(super) const GEOMETRIC_DASHES: [&[u32]; 4] = [&[3, 1], &[1, 1], &[3, 1, 1, 1], &[3, 1, 1, 1, 1, 1]];

impl WideDashes {
    /// Pattern from explicit entries; the cycle doubles for an odd count. # C: O(N_entries)
    pub fn new(entries: &[u32]) -> Self {
        let mut dashes = [0u32; MAX_STYLE_ENTRIES];
        let count = entries.len().min(MAX_STYLE_ENTRIES);
        dashes[..count].copy_from_slice(&entries[..count]);
        let mut total = dashes[..count].iter().fold(0u32, |sum, dash| sum.wrapping_add(*dash));
        if count % 2 == 1 { total = total.wrapping_mul(2); }
        WideDashes { dashes, count, total }
    }

    /// Geometric table of line style 1..=4 scaled to the pen width. Unless the
    /// caps are flat, each dash gives one width to the gap after it, leaving
    /// room for the caps the dash grows. # C: O(N_entries)
    pub fn geometric(style: u32, width: u32, endcap: u32) -> Option<Self> {
        let table = GEOMETRIC_DASHES.get(usize::try_from(style).ok()?.checked_sub(1)?)?;
        let mut pattern = Self::new(table);
        for dash in &mut pattern.dashes[..pattern.count] { *dash = dash.wrapping_mul(width); }
        pattern.total = pattern.total.wrapping_mul(width);
        if endcap != PS_ENDCAP_FLAT {
            for index in (0..pattern.count).step_by(2) {
                pattern.dashes[index] = pattern.dashes[index].wrapping_sub(width);
                pattern.dashes[index + 1] = pattern.dashes[index + 1].wrapping_add(width);
            }
        }
        Some(pattern)
    }
}

/// Position along the dash pattern: the current entry, what is left of it,
/// and whether it paints.
struct DashPos { cur: usize, left: u32, mark: bool }

impl DashPos {
    fn new(pattern: &WideDashes) -> Self { DashPos { cur: 0, left: pattern.dashes[0], mark: true } }
    fn skip(&mut self, pattern: &WideDashes, skip: u32) {
        if pattern.total == 0 || pattern.count == 0 { return; }
        let mut skip = skip % pattern.total;
        loop {
            if self.left > skip { self.left -= skip; return; }
            skip -= self.left;
            self.cur += 1;
            if self.cur == pattern.count { self.cur = 0; }
            self.left = pattern.dashes[self.cur];
            self.mark = !self.mark;
            if skip == 0 { return; }
        }
    }
}

/// One end of a widened segment: the edge across the stroke there, and the
/// segment's direction.
#[derive(Clone, Copy, Debug, Default)]
struct Face { start: Point, end: Point, dx: i32, dy: i32 }

/// Square root by Newton's method from an exponent-halved estimate.
/// # C: O(1)
fn sqrt(value: f64) -> f64 {
    if !(value > 0.0) { return 0.0; }
    let mut root = f64::from_bits((value.to_bits() >> 1) + (1023u64 << 51));
    for _ in 0..8 { root = 0.5 * (root + value / root); }
    root
}

/// Rounds half away from zero, then truncates toward zero. # C: O(1)
fn round(value: f64) -> i32 { (if value > 0.0 { value + 0.5 } else { value - 0.5 }) as i32 }

fn hypot(dx: i32, dy: i32) -> f64 { let (x, y) = (f64::from(dx), f64::from(dy)); sqrt(x * x + y * y) }

fn region_error<E>(_: E) -> GdiError { GdiError::HandleLimit }

struct Builder { stroke: WideStroke, clip: WindowRect, total: PaintRegion, round_cap: Option<PaintRegion> }

impl Builder {
    fn clip_rect(&self, rect: WindowRect) -> Option<WindowRect> {
        let clipped = WindowRect { left: rect.left.max(self.clip.left), top: rect.top.max(self.clip.top),
            right: rect.right.min(self.clip.right), bottom: rect.bottom.min(self.clip.bottom) };
        (clipped.left < clipped.right && clipped.top < clipped.bottom).then_some(clipped)
    }

    fn add(&mut self, piece: &PaintRegion) -> Result<(), GdiError> { self.total.union(piece).map_err(region_error) }

    fn add_polygon(&mut self, points: &[Point]) -> Result<(), GdiError> {
        let piece = poly_polygon_region(points, &[points.len()], ALTERNATE)?;
        self.add(&piece)
    }

    fn add_round_at(&mut self, at: Point) -> Result<(), GdiError> {
        let Some(round) = self.round_cap.as_ref() else { return Ok(()); };
        let piece = round.translated(at.x, at.y).map_err(region_error)?;
        self.add(&piece)
    }

    fn add_cap(&mut self, at: Point) -> Result<(), GdiError> {
        match self.stroke.endcap { PS_ENDCAP_SQUARE | PS_ENDCAP_FLAT => Ok(()), _ => self.add_round_at(at) }
    }

    fn miter(&self, at: Point, first: &Face, second: &Face) -> Option<[Point; 5]> {
        let (mut face_1, mut face_2) = (first, second);
        let mut det = face_1.dx * face_2.dy - face_1.dy * face_2.dx;
        if det == 0 { return None; }
        if det < 0 { core::mem::swap(&mut face_1, &mut face_2); det = -det; }
        let (pt_1, pt_2) = (face_1.start, face_2.end);
        let det = f64::from(det);
        let a = f64::from(pt_2.x * face_2.dy - pt_2.y * face_2.dx) / det;
        let b = f64::from(pt_1.x * face_1.dy - pt_1.y * face_1.dx) / det;
        let x = a * f64::from(face_1.dx) - b * f64::from(face_2.dx);
        let y = a * f64::from(face_1.dy) - b * f64::from(face_2.dy);
        let (ox, oy) = (x - f64::from(at.x), y - f64::from(at.y));
        let limit = f64::from(self.stroke.miter_limit);
        let width = f64::from(self.stroke.width);
        if (ox * ox + oy * oy) * 4.0 > limit * limit * width * width { return None; }
        Some([face_2.start, face_1.start, Point { x: round(x), y: round(y) }, face_2.end, face_1.end])
    }

    fn add_join(&mut self, at: Point, first: &Face, second: &Face) -> Result<(), GdiError> {
        let join = match self.stroke.join {
            PS_JOIN_MITER | PS_JOIN_BEVEL => {
                let mitre = if self.stroke.join == PS_JOIN_MITER { self.miter(at, first, second) } else { None };
                match mitre {
                    Some(points) => poly_polygon_region(&points, &[points.len()], ALTERNATE)?,
                    None => {
                        let points = [first.start, second.end, first.end, second.start];
                        poly_polygon_region(&points, &[points.len()], ALTERNATE)?
                    }
                }
            }
            _ => {
                let Some(bounds) = self.round_cap.as_ref().and_then(|round| round.bounds()) else { return Ok(()); };
                let moved = WindowRect { left: bounds.left + at.x, top: bounds.top + at.y, right: bounds.right + at.x, bottom: bounds.bottom + at.y };
                if self.clip_rect(moved).is_some() { self.add_round_at(at)?; }
                return Ok(());
            }
        };
        if join.bounds().and_then(|bounds| self.clip_rect(bounds)).is_some() { self.add(&join)?; }
        Ok(())
    }

    /// One segment's body from `pt_1` to `pt_2` running along (dx, dy), with a
    /// square cap grown on each end that asks for one. `None` for no direction.
    fn segment(&mut self, pt_1: Point, pt_2: Point, dx: i32, dy: i32, cap_1: bool, cap_2: bool) -> Result<Option<(Face, Face)>, GdiError> {
        let width = self.stroke.width;
        let sq_1 = cap_1 && self.stroke.endcap == PS_ENDCAP_SQUARE;
        let sq_2 = cap_2 && self.stroke.endcap == PS_ENDCAP_SQUARE;
        if dx == 0 && dy == 0 { return Ok(None); }
        let (mut face_1, mut face_2) = (Face::default(), Face::default());
        if dy == 0 {
            let mut rect = WindowRect { left: pt_1.x.min(pt_2.x), right: pt_1.x.max(pt_2.x), top: pt_1.y - width / 2, bottom: 0 };
            rect.bottom = rect.top + width;
            if (sq_1 && dx > 0) || (sq_2 && dx < 0) { rect.left -= width / 2; }
            if (sq_2 && dx > 0) || (sq_1 && dx < 0) { rect.right += width / 2; }
            if let Some(clipped) = self.clip_rect(rect) { self.add(&PaintRegion::from_rect(clipped).map_err(region_error)?)?; }
            if dx > 0 {
                face_1.start = Point { x: rect.left, y: rect.bottom }; face_1.end = Point { x: rect.left, y: rect.top };
                face_2.start = Point { x: rect.right - 1, y: rect.top }; face_2.end = Point { x: rect.right - 1, y: rect.bottom };
            } else {
                face_1.start = Point { x: rect.right, y: rect.top }; face_1.end = Point { x: rect.right, y: rect.bottom };
                face_2.start = Point { x: rect.left + 1, y: rect.bottom }; face_2.end = Point { x: rect.left + 1, y: rect.top };
            }
        } else if dx == 0 {
            let mut rect = WindowRect { top: pt_1.y.min(pt_2.y), bottom: pt_1.y.max(pt_2.y), left: pt_1.x - width / 2, right: 0 };
            rect.right = rect.left + width;
            if (sq_1 && dy > 0) || (sq_2 && dy < 0) { rect.top -= width / 2; }
            if (sq_2 && dy > 0) || (sq_1 && dy < 0) { rect.bottom += width / 2; }
            if let Some(clipped) = self.clip_rect(rect) { self.add(&PaintRegion::from_rect(clipped).map_err(region_error)?)?; }
            if dy > 0 {
                face_1.start = Point { x: rect.left, y: rect.top }; face_1.end = Point { x: rect.right, y: rect.top };
                face_2.start = Point { x: rect.right, y: rect.bottom - 1 }; face_2.end = Point { x: rect.left, y: rect.bottom - 1 };
            } else {
                face_1.start = Point { x: rect.right, y: rect.bottom }; face_1.end = Point { x: rect.left, y: rect.bottom };
                face_2.start = Point { x: rect.left, y: rect.top + 1 }; face_2.end = Point { x: rect.right, y: rect.top + 1 };
            }
        } else {
            let len = hypot(dx, dy);
            let width_x = f64::from(width) * f64::from(dy.abs()) / len;
            let width_y = f64::from(width) * f64::from(dx.abs()) / len;
            let mut narrow = Point { x: round(width_x / 2.0), y: round(width_y / 2.0) };
            let mut wide = Point { x: round((width_x + 1.0) / 2.0), y: round((width_y + 1.0) / 2.0) };
            if dx < 0 { wide.y = -wide.y; narrow.y = -narrow.y; }
            if dy < 0 { core::mem::swap(&mut narrow, &mut wide); wide.x = -wide.x; narrow.x = -narrow.x; }
            let mut seg = [Point { x: pt_1.x - narrow.x, y: pt_1.y + narrow.y }, Point { x: pt_1.x + wide.x, y: pt_1.y - wide.y },
                Point { x: pt_2.x + wide.x, y: pt_2.y - wide.y }, Point { x: pt_2.x - narrow.x, y: pt_2.y + narrow.y }];
            if sq_1 { for point in &mut seg[..2] { point.x -= narrow.y; point.y -= narrow.x; } }
            if sq_2 { for point in &mut seg[2..] { point.x += wide.y; point.y += wide.x; } }
            let bounds = if dx > 0 && dy > 0 { WindowRect { left: seg[0].x, top: seg[1].y, right: seg[2].x, bottom: seg[3].y } }
                else if dx > 0 { WindowRect { left: seg[1].x, top: seg[2].y, right: seg[3].x, bottom: seg[0].y } }
                else if dy > 0 { WindowRect { left: seg[3].x, top: seg[0].y, right: seg[1].x, bottom: seg[2].y } }
                else { WindowRect { left: seg[2].x, top: seg[3].y, right: seg[0].x, bottom: seg[1].y } };
            if self.clip_rect(bounds).is_some() { self.add_polygon(&seg)?; }
            face_1.start = seg[0]; face_1.end = seg[1]; face_2.start = seg[2]; face_2.end = seg[3];
        }
        face_1.dx = dx; face_2.dx = dx; face_1.dy = dy; face_2.dy = dy;
        Ok(Some((face_1, face_2)))
    }

    /// `count` segments of the run from `start`, beginning at `first` and
    /// ending at `last`, which a dash may place inside a segment. An open
    /// piece takes caps at both ends; a closed one joins its last segment
    /// back to its first.
    fn segments(&mut self, pts: &[Point], close: bool, start: usize, count: usize, first: Point, last: Point) -> Result<(), GdiError> {
        let num = pts.len();
        let at = |index: usize| pts[index % num];
        if !close { self.add_cap(first)?; self.add_cap(last)?; }
        let direction = |index: usize| { let (a, b) = (at(index), at(index + 1)); (b.x - a.x, b.y - a.y) };
        if count == 1 {
            let (dx, dy) = direction(start);
            self.segment(first, last, dx, dy, true, true)?;
            return Ok(());
        }
        let (mut face_1, mut face_2, mut prev, mut first_face) = (Face::default(), Face::default(), Face::default(), Face::default());
        let (dx, dy) = direction(start);
        if let Some((one, two)) = self.segment(first, at(start + 1), dx, dy, !close, false)? { first_face = one; prev = two; }
        for index in 1..count.saturating_sub(1) {
            let (dx, dy) = direction(start + index);
            if let Some((one, two)) = self.segment(at(start + index), at(start + index + 1), dx, dy, false, false)? {
                face_1 = one; face_2 = two;
                self.add_join(at(start + index), &prev, &face_1)?;
                prev = face_2;
            }
        }
        let pt_1 = at(start + count - 1);
        let (dx, dy) = direction(start + count - 1);
        if let Some((one, two)) = self.segment(pt_1, last, dx, dy, false, !close)? { face_1 = one; face_2 = two; }
        self.add_join(pt_1, &prev, &face_1)?;
        if close { self.add_join(last, &face_2, &first_face)?; }
        Ok(())
    }

    fn dashed(&mut self, pts: &[Point], close: bool, pattern: &WideDashes) -> Result<(), GdiError> {
        let num = pts.len();
        let mut pos = DashPos::new(pattern);
        let (mut start, mut cur_len, mut initial_num): (usize, i64, i64) = (0, 0, 0);
        let (mut initial_point, mut start_point) = (pts[0], pts[0]);
        let segments = if close { num } else { num - 1 };
        let mut index = 0usize;
        while index < segments {
            let pt_1 = pts[index];
            let pt_2 = pts[if close && index == num - 1 { 0 } else { index + 1 }];
            let (mut dx, mut dy) = (pt_2.x - pt_1.x, pt_2.y - pt_1.y);
            if dx == 0 && dy == 0 { index += 1; continue; }
            if dy == 0 || dx == 0 {
                let span = i64::from(if dy == 0 { dx.abs() } else { dy.abs() });
                if ((span - cur_len) as u32) < pos.left { pos.skip(pattern, (span - cur_len) as u32); cur_len = 0; index += 1; continue; }
                cur_len += i64::from(pos.left);
                if dy == 0 { dx = if dx > 0 { cur_len as i32 } else { -(cur_len as i32) }; }
                else { dy = if dy > 0 { cur_len as i32 } else { -(cur_len as i32) }; }
            } else {
                let len = hypot(dx, dy);
                if len - (cur_len as f64) < f64::from(pos.left) { pos.skip(pattern, (len - cur_len as f64) as u32); cur_len = 0; index += 1; continue; }
                cur_len += i64::from(pos.left);
                dx = (f64::from(dx) * cur_len as f64 / len) as i32;
                dy = (f64::from(dy) * cur_len as f64 / len) as i32;
            }
            let end_point = Point { x: pt_1.x + dx, y: pt_1.y + dy };
            if pos.mark {
                if initial_num == 0 && close { initial_num = (index - start + 1) as i64; initial_point = end_point; }
                else { self.segments(pts, false, start, index - start + 1, start_point, end_point)?; }
            }
            if initial_num == 0 { initial_num = -1; }
            let left = pos.left;
            pos.skip(pattern, left);
            start_point = end_point;
            start = index;
        }
        if pos.mark {
            let (count, end_point) = if initial_num > 0 { (num - start + initial_num as usize, initial_point) }
                else if close { (num - start, pts[0]) } else { (num - start - 1, pts[num - 1]) };
            self.segments(pts, false, start, count, start_point, end_point)?;
        } else if initial_num > 0 {
            self.segments(pts, false, 0, initial_num as usize, pts[0], initial_point)?;
        }
        Ok(())
    }
}

/// Coverage of one wide stroke along a run of device points, closed back to
/// its first point when asked, leaving out pieces outside `clip`.
/// # C: O(N_points * region rectangles)
pub fn wide_lines(stroke: WideStroke, points: &[(i32, i32)], close: bool, clip: WindowRect) -> Result<PaintRegion, GdiError> {
    if points.len() < 2 { return Ok(PaintRegion::default()); }
    let mut pts: Vec<Point> = Vec::new();
    pts.try_reserve_exact(points.len()).map_err(region_error)?;
    pts.extend(points.iter().map(|&(x, y)| Point { x, y }));
    let mut from = 0usize;
    let mut to = pts.len();
    while to - from > 2 && pts[from] == pts[from + 1] { from += 1; }
    while to - from > 2 && pts[to - 1] == pts[to - 2] { to -= 1; }
    let pts = &pts[from..to];
    let width = stroke.width;
    let round_cap = if stroke.join == PS_JOIN_ROUND || stroke.endcap == PS_ENDCAP_ROUND {
        Some(elliptic_region(-(width / 2), -(width / 2), (width + 1) / 2 + 1, (width + 1) / 2 + 1)?)
    } else { None };
    let mut builder = Builder { stroke, clip, total: PaintRegion::default(), round_cap };
    let num = pts.len();
    match stroke.dashes {
        Some(pattern) => builder.dashed(pts, close, &pattern)?,
        None if close => builder.segments(pts, true, 0, num, pts[0], pts[0])?,
        None => builder.segments(pts, false, 0, num - 1, pts[0], pts[num - 1])?,
    }
    Ok(builder.total)
}

/// The wide stroke a pen draws at `width` device pixels, `None` when it draws
/// thin or not at all. A geometric pen dashes by its scaled style table or its
/// own entries; a wide cosmetic pen of a dashed style strokes solid.
/// # C: O(N_style_entries)
pub fn plan(pen: &Pen, width: i32, miter_limit: f32) -> Option<WideStroke> {
    if pen.style == PS_NULL || width <= 1 { return None; }
    let (join, endcap) = (pen.log.style & PS_JOIN_MASK, pen.log.style & PS_ENDCAP_MASK);
    let geometric = pen.log.style & PS_TYPE_MASK == PS_GEOMETRIC;
    let dashes = match pen.style {
        PS_DASH..=PS_DASHDOTDOT if geometric => WideDashes::geometric(pen.style, width as u32, endcap),
        PS_USERSTYLE => Some(WideDashes::new(&pen.pattern.entries[..usize::from(pen.pattern.count)])),
        _ => None,
    };
    Some(WideStroke { width, join, endcap, miter_limit, dashes })
}

/// Device width of a pen `width` logical units wide: the length its width
/// vector maps to, rounded down, never under one pixel. # C: O(1)
pub fn device_width(attr: &crate::win32_gdi::DcAttr, width: u32) -> i32 {
    if width == 0 { return 1; }
    let width = i32::try_from(width).unwrap_or(i32::MAX);
    let origin = attr.lp_to_dp(crate::win32_gdi::Point { x: 0, y: 0 });
    let end = attr.lp_to_dp(crate::win32_gdi::Point { x: width, y: 0 });
    let (dx, dy) = (f64::from(end.x) - f64::from(origin.x), f64::from(end.y) - f64::from(origin.y));
    let length = sqrt(dx * dx + dy * dy);
    (if length >= f64::from(i32::MAX) { i32::MAX } else { length as i32 }).max(1)
}

fn offset(point: Point, dx: i32, dy: i32, radius: f64, side: f64) -> Point {
    let length = hypot(dx, dy);
    if length == 0.0 { return point; }
    let x = f64::from(point.x) - f64::from(dy) * radius * side / length;
    let y = f64::from(point.y) + f64::from(dx) * radius * side / length;
    Point { x: super::super::gdi_round(x), y: super::super::gdi_round(y) }
}

fn join_offset(points: &[Point], index: usize, close: bool, radius: f64, side: f64) -> Point {
    let count = points.len();
    let previous = if index == 0 { if close { count - 1 } else { 0 } } else { index - 1 };
    let next = if index + 1 == count { if close { 0 } else { count - 1 } } else { index + 1 };
    let first = offset(points[index], points[index].x - points[previous].x, points[index].y - points[previous].y, radius, side);
    let second = offset(points[index], points[next].x - points[index].x, points[next].y - points[index].y, radius, side);
    Point { x: super::super::gdi_round((f64::from(first.x) + f64::from(second.x)) / 2.0),
        y: super::super::gdi_round((f64::from(first.y) + f64::from(second.y)) / 2.0) }
}

/// Replace each flattened stroke with its two-sided pen outline. # C: O(N_points)
pub fn outline_path(path: &GdiPath, pen: &Pen, attr: &DcAttr) -> Result<GdiPath, GdiError> {
    if pen.style == PS_NULL { return Err(GdiError::InvalidDimensions); }
    let radius = f64::from(device_width(attr, pen.width)) / 2.0;
    let (points, flags) = (path.points(), path.flags());
    let mut out = GdiPath::open(path.position());
    let mut start = 0usize;
    for end in 1..=points.len() {
        if end != points.len() && flags[end] & !super::super::PT_CLOSEFIGURE != super::super::PT_MOVETO { continue; }
        let figure = &points[start..end];
        if figure.len() >= 2 {
            let close = flags[end - 1] & super::super::PT_CLOSEFIGURE != 0;
            let mut left = Vec::new();
            let mut right = Vec::new();
            left.try_reserve_exact(figure.len()).map_err(|_| GdiError::HandleLimit)?;
            right.try_reserve_exact(figure.len()).map_err(|_| GdiError::HandleLimit)?;
            for index in 0..figure.len() {
                left.push(join_offset(figure, index, close, radius, 1.0));
                right.push(join_offset(figure, index, close, radius, -1.0));
            }
            for (index, point) in left.iter().chain(right.iter().rev()).enumerate() {
                out.push_raw(*point, if index == 0 { super::super::PT_MOVETO } else { super::super::PT_LINETO })?;
            }
            if close { out.close_figure(); }
        }
        start = end;
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tests/wide.rs"]
mod tests;
