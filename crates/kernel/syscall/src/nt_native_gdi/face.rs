//! Logical face request (`31ge§12`): the `LOGFONTW` fields a realization is
//! selected by, beside the size fields every request already carries. The
//! backend matches face name, charset, pitch and family against its font
//! list; the kernel only copies them from the canonical logical font.

/// `LF_FACESIZE`: face name units including the terminator.
pub const FACE_NAME_UNITS: usize = 32;
/// `LOGFONTW` byte offsets of the selection fields.
const LF_UNDERLINE: usize = 21;
const LF_STRIKE_OUT: usize = 22;
const LF_CHARSET: usize = 23;
const LF_OUT_PRECISION: usize = 24;
const LF_QUALITY: usize = 26;
const LF_PITCH_AND_FAMILY: usize = 27;
const LF_FACE_NAME: usize = 28;
/// `sizeof(LOGFONTW)`.
pub const LOGFONTW_RECORD_BYTES: usize = LF_FACE_NAME + FACE_NAME_UNITS * 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct LogicalFace {
    /// `lfFaceName`, NUL-terminated or full.
    pub name: [u16; FACE_NAME_UNITS],
    pub charset: u8, pub out_precision: u8, pub quality: u8, pub pitch_and_family: u8,
    pub underline: u8, pub strike_out: u8,
    /// Explicit tail padding: every record carrying the face stays free of
    /// implicit padding, so its bytes copy whole. Zero.
    pub reserved: [u8; 2],
}

impl LogicalFace {
    /// A request naming no face: zero charset, default pitch and family.
    pub const NONE: Self = Self { name: [0; FACE_NAME_UNITS], charset: 0, out_precision: 0, quality: 0,
        pitch_and_family: 0, underline: 0, strike_out: 0, reserved: [0; 2] };

    /// Face name units before the first terminator. # C: O(FACE_NAME_UNITS)
    pub fn face_name(&self) -> &[u16] {
        let end = self.name.iter().position(|unit| *unit == 0).unwrap_or(FACE_NAME_UNITS);
        &self.name[..end]
    }

    /// Face from a name, truncated to `LF_FACESIZE - 1` units. # C: O(name)
    pub fn named(name: &str, charset: u8, pitch_and_family: u8) -> Self {
        let mut face = Self { charset, pitch_and_family, ..Self::NONE };
        for (slot, unit) in face.name.iter_mut().zip(name.encode_utf16().take(FACE_NAME_UNITS - 1)) { *slot = unit; }
        face
    }
}

impl LogicalFace {
    /// The selection fields of one `LOGFONTW` record; `None` for a short
    /// record. # C: O(FACE_NAME_UNITS)
    pub fn from_logfont(record: &[u8]) -> Option<Self> {
        let record = record.get(..LOGFONTW_RECORD_BYTES)?;
        let mut face = Self { underline: record[LF_UNDERLINE], strike_out: record[LF_STRIKE_OUT], charset: record[LF_CHARSET],
            out_precision: record[LF_OUT_PRECISION], quality: record[LF_QUALITY], pitch_and_family: record[LF_PITCH_AND_FAMILY],
            ..Self::NONE };
        for (index, slot) in face.name.iter_mut().enumerate() {
            *slot = u16::from_le_bytes([record[LF_FACE_NAME + index * 2], record[LF_FACE_NAME + index * 2 + 1]]);
        }
        Some(face)
    }

    /// Write the selection fields into one `LOGFONTW` record, the name
    /// truncated to `LF_FACESIZE - 1` units and terminated. # C: O(FACE_NAME_UNITS)
    pub fn write_logfont(&self, record: &mut [u8]) -> Option<()> {
        let record = record.get_mut(..LOGFONTW_RECORD_BYTES)?;
        (record[LF_UNDERLINE], record[LF_STRIKE_OUT], record[LF_CHARSET]) = (self.underline, self.strike_out, self.charset);
        (record[LF_OUT_PRECISION], record[LF_QUALITY], record[LF_PITCH_AND_FAMILY]) = (self.out_precision, self.quality, self.pitch_and_family);
        for index in 0..FACE_NAME_UNITS {
            let unit = if index < FACE_NAME_UNITS - 1 { self.name[index] } else { 0 };
            record[LF_FACE_NAME + index * 2..LF_FACE_NAME + index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        Some(())
    }
}

impl Default for LogicalFace { fn default() -> Self { Self::NONE } }

#[cfg(test)]
#[path = "tests/face.rs"]
mod tests;
