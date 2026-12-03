//! The one conversion between the Win32 wide string every kernel-side record
//! keeps and the byte string an ANSI entry point hands its caller. The native
//! ANSI code page of this personality encodes every code point as UTF-8, so
//! one character can occupy up to four bytes and a length in characters is
//! never a length in bytes.
//!
//! A lone surrogate carries no pair to complete it and still has to survive
//! the round trip a caller may perform, so it encodes as its own scalar value
//! rather than being replaced or dropped.
//!
//! Decoding is strict: an overlong form, an encoded surrogate, a value past
//! the last scalar, a stray continuation or a truncated sequence each decode
//! as one replacement character, so a byte string never reaches a wide record
//! as raw bytes.
use alloc::vec::Vec;

/// First and last unit of the high half of a surrogate pair.
const HIGH_SURROGATE_FIRST: u16 = 0xd800;
const HIGH_SURROGATE_LAST: u16 = 0xdbff;
/// First and last unit of the low half of a surrogate pair.
const LOW_SURROGATE_FIRST: u16 = 0xdc00;
const LOW_SURROGATE_LAST: u16 = 0xdfff;
/// What a completed surrogate pair adds to its assembled ten-bit halves.
const SUPPLEMENTARY_BASE: u32 = 0x1_0000;
const SURROGATE_HALF_BITS: u32 = 10;

/// Largest scalar each encoded length can carry.
const ONE_BYTE_MAX: u32 = 0x7f;
const TWO_BYTE_MAX: u32 = 0x7ff;
const THREE_BYTE_MAX: u32 = 0xffff;
/// Lead-byte tags and the continuation-byte tag with its payload mask.
const TWO_BYTE_LEAD: u8 = 0xc0;
const THREE_BYTE_LEAD: u8 = 0xe0;
const FOUR_BYTE_LEAD: u8 = 0xf0;
const CONTINUATION_LEAD: u8 = 0x80;
const CONTINUATION_MASK: u32 = 0x3f;
const CONTINUATION_BITS: u32 = 6;

/// Encode one scalar value into the native ANSI code page.
/// # C: O(1)
pub fn push_ansi(output: &mut Vec<u8>, value: u32) {
    let tail = |shift: u32| CONTINUATION_LEAD | ((value >> shift) & CONTINUATION_MASK) as u8;
    if value <= ONE_BYTE_MAX { output.push(value as u8); }
    else if value <= TWO_BYTE_MAX { output.extend_from_slice(&[TWO_BYTE_LEAD | (value >> CONTINUATION_BITS) as u8, tail(0)]); }
    else if value <= THREE_BYTE_MAX { output.extend_from_slice(&[THREE_BYTE_LEAD | (value >> (CONTINUATION_BITS * 2)) as u8, tail(CONTINUATION_BITS), tail(0)]); }
    else { output.extend_from_slice(&[FOUR_BYTE_LEAD | (value >> (CONTINUATION_BITS * 3)) as u8, tail(CONTINUATION_BITS * 2), tail(CONTINUATION_BITS), tail(0)]); }
}

/// Next scalar of a wide string and how many units it takes, joining a
/// complete surrogate pair into the one scalar it names.
/// # C: O(1)
fn next_scalar(units: &[u16], index: usize) -> (u32, usize) {
    let unit = units[index];
    if (HIGH_SURROGATE_FIRST..=HIGH_SURROGATE_LAST).contains(&unit) && index + 1 < units.len() {
        let next = units[index + 1];
        if (LOW_SURROGATE_FIRST..=LOW_SURROGATE_LAST).contains(&next) {
            return (SUPPLEMENTARY_BASE + (((unit - HIGH_SURROGATE_FIRST) as u32) << SURROGATE_HALF_BITS) + (next - LOW_SURROGATE_FIRST) as u32, 2);
        }
    }
    (unit as u32, 1)
}

/// Convert a wide string into the native ANSI code page.
/// # C: O(units)
pub fn utf16_to_ansi(units: &[u16]) -> Vec<u8> { utf16_to_ansi_within(units, usize::MAX) }

/// Convert as many whole characters as fit in `capacity` bytes; a character
/// that would not fit ends the conversion rather than being split.
/// # C: O(units)
pub fn utf16_to_ansi_within(units: &[u16], capacity: usize) -> Vec<u8> {
    let mut output = Vec::new();
    let mut index = 0usize;
    while index < units.len() {
        let (value, used) = next_scalar(units, index);
        let mark = output.len();
        push_ansi(&mut output, value);
        if output.len() > capacity { output.truncate(mark); break; }
        index += used;
    }
    output
}

/// Character substituted for a byte sequence the code page cannot decode.
pub const REPLACEMENT: u16 = 0xfffd;
/// Continuation bytes each lead byte announces; zero for a byte that cannot
/// begin a sequence.
const fn trailing(lead: u8) -> usize {
    match lead { 0xc2..=0xdf => 1, 0xe0..=0xef => 2, 0xf0..=0xf4 => 3, _ => 0 }
}
/// Payload bits a lead byte keeps, by its continuation count.
const LEAD_MASK: [u8; 4] = [0x7f, 0x1f, 0x0f, 0x07];
/// Smallest value after the first continuation of a four-byte sequence, and
/// after the second-to-last continuation of a three-byte one: anything less
/// is an overlong form.
const FOUR_BYTE_PREFIX_MIN: u32 = 0x10;
const THREE_BYTE_PREFIX_MIN: u32 = 0x20;
/// Largest scalar a decoded sequence may name.
const SCALAR_LIMIT: u32 = 0x11_0000;

/// Decode one multi-byte sequence whose lead byte has been consumed.
/// Answers the scalar, or `None` for a malformed sequence, and the bytes of
/// `rest` taken: a malformed sequence takes the continuations read before the
/// fault, and a truncated one takes everything left.
/// # C: O(1)
fn decode_sequence(lead: u8, rest: &[u8]) -> (Option<u32>, usize) {
    let len = trailing(lead);
    if len > rest.len() { return (None, rest.len()); }
    let continuation = |byte: u8| { let value = byte ^ CONTINUATION_LEAD; (value < 0x40).then_some(value as u32) };
    let mut value = (lead & LEAD_MASK[len]) as u32;
    let mut taken = 0usize;
    if len == 3 {
        let Some(bits) = continuation(rest[0]) else { return (None, taken); };
        value = (value << CONTINUATION_BITS) | bits; taken += 1;
        if value < FOUR_BYTE_PREFIX_MIN { return (None, taken); }
    }
    if len >= 2 {
        let Some(bits) = continuation(rest[len - 2]) else { return (None, taken); };
        value = (value << CONTINUATION_BITS) | bits;
        if value >= SCALAR_LIMIT >> CONTINUATION_BITS { return (None, taken); }
        taken += 1;
        if value < THREE_BYTE_PREFIX_MIN { return (None, taken); }
        if (HIGH_SURROGATE_FIRST as u32 >> CONTINUATION_BITS..=LOW_SURROGATE_LAST as u32 >> CONTINUATION_BITS).contains(&value) { return (None, taken); }
    }
    if len >= 1 {
        let Some(bits) = continuation(rest[len - 1]) else { return (None, taken); };
        value = (value << CONTINUATION_BITS) | bits; taken += 1;
        if value <= ONE_BYTE_MAX { return (None, taken); }
        return (Some(value), taken);
    }
    (None, taken)
}

/// Convert a byte string of the native ANSI code page into a wide string.
/// Each malformed or truncated sequence becomes one `REPLACEMENT`; a
/// supplementary scalar becomes its surrogate pair.
/// # C: O(bytes)
pub fn ansi_to_utf16(bytes: &[u8]) -> Vec<u16> {
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let lead = bytes[index];
        index += 1;
        if lead as u32 <= ONE_BYTE_MAX { output.push(lead as u16); continue; }
        let (value, taken) = decode_sequence(lead, &bytes[index..]);
        index += taken;
        match value {
            Some(value) if value >= SUPPLEMENTARY_BASE => {
                let value = value - SUPPLEMENTARY_BASE;
                output.push(HIGH_SURROGATE_FIRST | (value >> SURROGATE_HALF_BITS) as u16);
                output.push(LOW_SURROGATE_FIRST | (value & ((1 << SURROGATE_HALF_BITS) - 1)) as u16);
            }
            Some(value) => output.push(value as u16),
            None => output.push(REPLACEMENT),
        }
    }
    output
}

#[cfg(test)]
#[path = "win32_text/tests.rs"]
mod tests;
