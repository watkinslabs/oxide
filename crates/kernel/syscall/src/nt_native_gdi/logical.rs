//! Device-unit answers returned to logical units. A font on a transformed
//! device context realizes at its device size; the widths it answers are
//! scaled back by the context's horizontal device-to-logical magnitude.
use super::{QueryRequest, QUERY_ABC, QUERY_CHAR_WIDTH, QUERY_WIDTH_INFO, ABC_INTEGER};

/// `QUERY_CHAR_WIDTH` flags: integer widths, and glyph-index input (which
/// answers integers too).
pub const CHAR_WIDTH_INTEGER: u32 = 0x02;
pub const CHAR_WIDTH_INDICES: u32 = 0x08;

/// Kinds whose answer is scaled back to logical units; every other kind on
/// a transformed context has no device-space answer. # C: O(1)
pub fn scales_to_logical(kind: u32) -> bool { matches!(kind, QUERY_ABC | QUERY_CHAR_WIDTH | QUERY_WIDTH_INFO) }

/// Rewrite one accepted answer body in place: integer widths through
/// `width` (the rounded device-to-logical width), float widths multiplied
/// by `factor`. # C: O(body)
pub fn to_logical(request: &QueryRequest, body: &mut [u8], width: impl Fn(i32) -> i32, factor: f32) {
    let integer = match request.kind {
        QUERY_ABC => request.flags & ABC_INTEGER != 0,
        QUERY_CHAR_WIDTH => request.flags & (CHAR_WIDTH_INTEGER | CHAR_WIDTH_INDICES) != 0,
        // lsb and rsb; the third word is not a width.
        QUERY_WIDTH_INFO => {
            for at in [0, 4] { if let Some(word) = body.get_mut(at..at + 4) { rescale_int(word, &width); } }
            return;
        }
        _ => return,
    };
    for word in body.chunks_exact_mut(4) {
        if integer { rescale_int(word, &width); }
        else {
            let value = f32::from_le_bytes([word[0], word[1], word[2], word[3]]) * factor;
            word.copy_from_slice(&value.to_le_bytes());
        }
    }
}

fn rescale_int(word: &mut [u8], width: &impl Fn(i32) -> i32) {
    let value = width(i32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    word.copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
#[path = "tests/logical.rs"]
mod tests;
