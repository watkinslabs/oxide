//! The colour information one bitmap read-back converts with and hands back.
//!
//! The caller's own colour table never takes part in a read-back: an image of
//! the bitmap's own depth receives the bitmap's table, or, when the caller asked
//! for bitfields, the channel masks it decodes with; any other indexed depth
//! receives that depth's default table. Both reach the caller's header block on
//! every admitted read-back with a depth, with or without a destination for the
//! rows. A direct-colour request without bitfields has no colour words behind
//! its header, so nothing is written there: a one-entry info block on the stack
//! must not take three masks.
use alloc::vec::Vec;
use super::{DibHeader, GdiError, GdiManager, Rgb, BI_BITFIELDS, DIB_RGB_COLORS, pixels};

/// What a read-back resolves rows with and writes back. `table` is written at
/// the header's colour-table offset; `masks` at the info header's end. Neither
/// present: the caller's block keeps its colour words. # C: n/a
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReadbackColors { pub table: Option<Vec<Rgb>>, pub masks: Option<[u32; 3]> }

/// The decision on the depths and tables alone: `bitmap` is the object's depth,
/// its table and its masks. # C: O(table)
pub fn readback_colors(bitmap: (u32, &[Rgb], [u32; 3]), header: &DibHeader, usage: u32) -> Result<ReadbackColors, GdiError> {
    let (depth, table, masks) = bitmap;
    let requested = u32::from(header.bit_count);
    if requested == depth && usage == DIB_RGB_COLORS {
        return Ok(match depth {
            d if pixels::is_indexed(d) => {
                let own = if table.is_empty() { pixels::default_table(d).ok_or(GdiError::HandleLimit)? } else { table.to_vec() };
                ReadbackColors { table: Some(own), masks: None }
            }
            16 | 32 if header.compression == BI_BITFIELDS => ReadbackColors { table: None, masks: Some(masks) },
            _ => ReadbackColors::default(),
        });
    }
    if pixels::is_indexed(requested) && usage == DIB_RGB_COLORS {
        return Ok(ReadbackColors { table: Some(pixels::default_table(requested).ok_or(GdiError::HandleLimit)?), masks: None });
    }
    Ok(ReadbackColors::default())
}

impl GdiManager {
    /// The read-back colour information for one live bitmap. # C: O(bitmaps + table)
    pub fn dib_readback_colors(&self, handle: u32, header: &DibHeader, usage: u32) -> Result<ReadbackColors, GdiError> {
        let bitmap = self.bitmap(handle)?;
        readback_colors((bitmap.bpp, bitmap.color_table(), bitmap.masks()), header, usage)
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_readback_colors.rs"]
mod tests;
