//! Saved DC_ATTR fields outside PageAttr. Only the save stack owns a copy.
//! The live values belong to the client, including during metafile recording.
use syscall::nt_gdi_client::{dc, DC_ATTR_SIZE};

// Each entry is one independently writable field. Exclude HDC, visibility,
// EMF bounds, client pointers and padding even if the client changes them.
const FIELDS: [(usize, usize); 13] = [
    (dc::BACKGROUND_COLOR, 4), (dc::BRUSH_COLOR, 4), (dc::PEN_COLOR, 4),
    (dc::TEXT_COLOR, 4), (dc::CUR_POS, 8), (dc::TEXT_ALIGN, 2),
    (dc::BACKGROUND_MODE, 2), (dc::POLY_FILL_MODE, 2), (dc::REL_ABS_MODE, 2),
    (dc::STRETCH_BLT_MODE, 2), (dc::CHAR_EXTRA, 4), (dc::MAPPER_FLAGS, 4),
    (dc::BRUSH_ORG, 8),
];

const SIZE: usize = {
    let mut size = 0;
    let mut i = 0;
    while i < FIELDS.len() {
        size += FIELDS[i].1;
        i += 1;
    }
    size
};

#[derive(Clone, Debug, PartialEq)]
pub struct SavedDrawing([u8; SIZE]);

impl SavedDrawing {
    /// Capture only the drawing fields. # C: O(1)
    pub fn capture(record: &[u8; DC_ATTR_SIZE]) -> Self {
        let mut saved = Self([0; SIZE]);
        let mut start = 0;
        for (offset, len) in FIELDS {
            saved.0[start..start + len].copy_from_slice(&record[offset..offset + len]);
            start += len;
        }
        saved
    }

    /// Borrow changed fields directly from the saved level. # C: O(1)
    pub fn changes<'a>(&'a self, record: &'a [u8; DC_ATTR_SIZE]) -> impl Iterator<Item = (usize, &'a [u8])> {
        let mut start = 0;
        FIELDS.into_iter().filter_map(move |(offset, len)| {
            let bytes = &self.0[start..start + len];
            start += len;
            (record[offset..offset + len] != *bytes).then_some((offset, bytes))
        })
    }
}
