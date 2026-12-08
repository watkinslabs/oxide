//! Per-character advances and text metrics of one realized face, and the
//! synchronous text extent every kernel measurement of that face sums.
//!
//! The font itself lives in the graphics backend, which the kernel reaches
//! only through a callback. A face is realized once: the backend answers its
//! `TEXTMETRICW` prefix and the advances of the printable block into this
//! record, and every later kernel measurement reads it without leaving the
//! kernel - the same shape a realized font has, measured once and kept.
/// The block, the resolution and the wire size all belong to the query that
/// answers them, so the table the backend fills and the table this module
/// reads are one description.
pub const CELL_FIRST: u16 = syscall::nt_native_gdi::FACE_CELL_FIRST as u16;
pub const CELL_COUNT: usize = syscall::nt_native_gdi::FACE_CELL_COUNT as usize;
pub const CELL_SCALE: i32 = syscall::nt_native_gdi::FACE_CELL_SCALE;
pub const CELL_TABLE_BYTES: usize = CELL_COUNT * 2;
/// Bytes of face metrics ahead of the table: the `TEXTMETRICW` prefix.
const CELL_METRIC_BYTES: usize = syscall::nt_native_gdi::FACE_CELL_METRIC_BYTES as usize;
/// Bytes the answer carries: the face's metrics ahead of the table.
pub const CELL_ANSWER_BYTES: usize = CELL_METRIC_BYTES + CELL_TABLE_BYTES;
/// Divisor the reference quotes one face's character size over: the
/// fifty-two letter sample averaged two characters at a time.
const SAMPLE_DIVISOR: i32 = 26;

/// Text metrics one realized face reports: the `TEXTMETRICW` fields every
/// kernel reader of the face needs, as the backend measured them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaceMetrics { pub height: i32, pub ascent: i32, pub descent: i32, pub average_width: i32, pub max_width: i32 }

/// Advances of one face, in sub-pixel units, plus the metrics it reports. A
/// run is centred on that height and a prefix rule hangs one row under that
/// ascent, so both come from the face the glyphs are rasterized in and never
/// from a second estimate beside it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaceCells { advances: [u16; CELL_COUNT], other: u16, metrics: FaceMetrics }

impl FaceCells {
    /// A fixed-pitch face: one advance for every character, with the cell
    /// height and ascent the caller names. # C: O(N_cells)
    pub const fn uniform(advance: i32, height: i32, ascent: i32) -> Self {
        let scaled = scale(advance);
        Self { advances: [scaled; CELL_COUNT], other: scaled,
            metrics: FaceMetrics { height, ascent, descent: height - ascent, average_width: advance, max_width: advance } }
    }

    /// The table one face reports, as little-endian sub-pixel words in
    /// character order from `CELL_FIRST`, with the cell height and ascent the
    /// caller names; both widths are the table's own. A character outside the
    /// measured block is answered with the mean of the block, which is what an
    /// average advance is. # C: O(N_cells)
    pub fn from_words(words: &[u8], height: i32, ascent: i32) -> Option<Self> {
        let (advances, other, widest) = table(words)?;
        let average_width = (i32::from(other) + CELL_SCALE / 2) / CELL_SCALE;
        let max_width = (i32::from(widest) + CELL_SCALE - 1) / CELL_SCALE;
        Some(Self { advances, other, metrics: FaceMetrics { height, ascent, descent: height - ascent, average_width, max_width } })
    }

    /// The metrics the face reports. # C: O(1)
    pub fn metrics(&self) -> FaceMetrics { self.metrics }

    /// The cell height the face reports. # C: O(1)
    pub fn height(&self) -> i32 { self.metrics.height }

    /// Rows from the top of the face's cell to its baseline. # C: O(1)
    pub fn ascent(&self) -> i32 { self.metrics.ascent }

    /// The text metrics a device context with this face selected answers:
    /// the realized face's own, with the character size beside them.
    /// # C: O(1)
    pub fn text_metrics(&self) -> super::TextMetrics {
        let metrics = self.metrics;
        super::TextMetrics { height: metrics.height, ascent: metrics.ascent, descent: metrics.descent,
            average_width: metrics.average_width, max_width: metrics.max_width, character_width: self.char_size().0 }
    }

    /// One character's advance in sub-pixel units. # C: O(1)
    pub fn advance(&self, unit: u16) -> u16 {
        match unit.checked_sub(CELL_FIRST).map(usize::from) {
            Some(index) if index < CELL_COUNT => self.advances[index],
            _ => self.other,
        }
    }

    /// The pixel extent of one run: its advances summed at sub-pixel
    /// resolution and rounded up once, so a run and the sum of its parts
    /// cannot disagree by the rounding of every character. # C: O(N_units)
    pub fn extent(&self, units: &[u16]) -> i32 {
        let mut total: i64 = 0;
        for unit in units { total += i64::from(self.advance(*unit)); }
        let pixels = (total + i64::from(CELL_SCALE) - 1) / i64::from(CELL_SCALE);
        i32::try_from(pixels).unwrap_or(i32::MAX)
    }

    /// The character size every menu measurement pads by: the average advance
    /// of the fifty-two letters, quoted the way the reference quotes one, and
    /// the cell height beside it. # C: O(1)
    pub fn char_size(&self) -> (i32, i32) {
        let mut sample: i64 = 0;
        for unit in (b'a'..=b'z').chain(b'A'..=b'Z') { sample += i64::from(self.advance(u16::from(unit))); }
        let pixels = (sample + i64::from(CELL_SCALE) - 1) / i64::from(CELL_SCALE);
        let width = (i32::try_from(pixels).unwrap_or(i32::MAX) / SAMPLE_DIVISOR + 1) / 2;
        (width.max(1), self.metrics.height)
    }
}

/// Little-endian sub-pixel advances of the block, their mean, and the widest.
/// # C: O(N_cells)
fn table(words: &[u8]) -> Option<([u16; CELL_COUNT], u16, u16)> {
    if words.len() != CELL_TABLE_BYTES { return None; }
    let mut advances = [0u16; CELL_COUNT];
    let mut total = 0u32;
    for (index, slot) in advances.iter_mut().enumerate() {
        *slot = u16::from_le_bytes([words[index * 2], words[index * 2 + 1]]);
        total += u32::from(*slot);
    }
    let widest = advances.iter().copied().max().unwrap_or(0);
    Some((advances, (total / CELL_COUNT as u32) as u16, widest))
}

/// Byte offsets of the `TEXTMETRICW` fields the answer's metric prefix carries.
const TM_HEIGHT: usize = 0;
const TM_ASCENT: usize = 4;
const TM_DESCENT: usize = 8;
const TM_AVE_CHAR_WIDTH: usize = 20;
const TM_MAX_CHAR_WIDTH: usize = 24;

/// The record one answer from the font backend carries: the face's metric
/// prefix ahead of its advances. A face whose ascent lies outside its cell,
/// whose descent does not complete it, or whose widths are not positive is no
/// face's, and is refused rather than kept. # C: O(N_cells)
pub fn cells_from_answer(bytes: &[u8]) -> Option<FaceCells> {
    if bytes.len() != CELL_ANSWER_BYTES { return None; }
    let field = |at: usize| bytes[at..at + 4].try_into().ok().map(i32::from_le_bytes);
    let metrics = FaceMetrics { height: field(TM_HEIGHT)?, ascent: field(TM_ASCENT)?, descent: field(TM_DESCENT)?,
        average_width: field(TM_AVE_CHAR_WIDTH)?, max_width: field(TM_MAX_CHAR_WIDTH)? };
    if metrics.height <= 0 || metrics.ascent <= 0 || metrics.ascent > metrics.height
        || metrics.ascent.checked_add(metrics.descent) != Some(metrics.height)
        || metrics.average_width <= 0 || metrics.max_width < metrics.average_width { return None; }
    let (advances, other, _) = table(&bytes[CELL_METRIC_BYTES..])?;
    Some(FaceCells { advances, other, metrics })
}

/// Sub-pixel form of one whole-pixel advance. # C: O(1)
const fn scale(advance: i32) -> u16 {
    let scaled = if advance < 0 { 0 } else { advance.saturating_mul(CELL_SCALE) };
    if scaled > u16::MAX as i32 { u16::MAX } else { scaled as u16 }
}

#[cfg(test)]
#[path = "tests/face_cells.rs"]
mod tests;
