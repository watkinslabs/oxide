//! Lossless registry name text: WTF-8, which is UTF-8 that also encodes an
//! unpaired surrogate as its own three-byte sequence. Every UTF-16 unit
//! sequence has exactly one encoding (a paired lead and trail are always one
//! four-byte sequence), so equal names have equal bytes and every UTF-8
//! string is already a name. Separators and NUL are single ASCII bytes and
//! never occur inside a multi-byte sequence.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::{borrow::Borrow, fmt, ops::Deref};

const SEPARATOR: u8 = b'\\';
const NUL: u8 = 0;
const LEAD_FIRST: u16 = 0xd800;
const TRAIL_FIRST: u16 = 0xdc00;
const SURROGATE_END: u16 = 0xe000;
const REPLACEMENT: char = '\u{fffd}';

/// Borrowed name text; always well-formed WTF-8.
#[repr(transparent)]
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameStr([u8]);

/// Owned name text; always well-formed WTF-8.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Vec<u8>);

impl NameStr {
    /// A UTF-8 string as a name. # C: O(1)
    pub fn new(text: &str) -> &Self { Self::from_valid(text.as_bytes()) }

    /// Bytes as a name when they are well-formed WTF-8. # C: O(bytes)
    pub fn from_wtf8(bytes: &[u8]) -> Option<&Self> { valid(bytes).then(|| Self::from_valid(bytes)) }

    fn from_valid(bytes: &[u8]) -> &Self {
        // SAFETY: NameStr is repr(transparent) over [u8], so the fat pointer
        // from_valid casts names the same bytes with the same length metadata.
        unsafe { &*(bytes as *const [u8] as *const Self) }
    }

    /// # C: O(1)
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    /// Length in WTF-8 bytes. # C: O(1)
    pub fn len(&self) -> usize { self.0.len() }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    /// The UTF-8 string, unless the name holds an unpaired surrogate. # C: O(bytes)
    pub fn as_str(&self) -> Option<&str> { core::str::from_utf8(&self.0).ok() }

    /// UTF-16 units of the name. # C: O(1)
    pub fn units(&self) -> Units<'_> { Units { bytes: &self.0, trail: None } }
    /// Length in UTF-16 units. # C: O(bytes)
    pub fn unit_count(&self) -> usize { self.units().count() }
    /// # C: O(bytes)
    pub fn to_utf16(&self) -> Vec<u16> { self.units().collect() }

    /// The name with every unit lowered by the registry's per-unit map: the
    /// identity names compare equal by. # C: O(bytes)
    pub fn fold(&self) -> Name { Name::from_utf16(&self.units().map(super::fold_unit).collect::<Vec<_>>()) }
    /// Folded units, the key names sort by: unit by unit, a prefix first. # C: O(bytes)
    pub fn folded_units(&self) -> Vec<u16> { self.units().map(super::fold_unit).collect() }
    /// Equal to ASCII `text` without regard to ASCII case. # C: O(bytes)
    pub fn eq_ignore_ascii_case(&self, text: &str) -> bool { self.0.eq_ignore_ascii_case(text.as_bytes()) }

    /// # C: O(bytes)
    pub fn contains_separator(&self) -> bool { self.0.contains(&SEPARATOR) }
    /// # C: O(bytes)
    pub fn contains_nul(&self) -> bool { self.0.contains(&NUL) }
    /// # C: O(1)
    pub fn starts_with_separator(&self) -> bool { self.0.first() == Some(&SEPARATOR) }
    /// Byte-wise prefix test. # C: O(prefix)
    pub fn starts_with(&self, prefix: &NameStr) -> bool { self.0.starts_with(&prefix.0) }
    /// The rest after a byte-wise `prefix`. # C: O(prefix)
    pub fn strip_prefix(&self, prefix: &NameStr) -> Option<&NameStr> { self.0.strip_prefix(&prefix.0).map(Self::from_valid) }
    /// The bytes from `at`, a boundary this name's own prefix ended on. # C: O(1)
    pub fn tail(&self, at: usize) -> &NameStr { Self::from_valid(&self.0[at..]) }

    /// Elements between separators, empty ones included. # C: O(1)
    pub fn split_separator(&self) -> impl DoubleEndedIterator<Item = &NameStr> + '_ { self.0.split(|byte| *byte == SEPARATOR).map(Self::from_valid) }
    /// Text before and after the first separator. # C: O(bytes)
    pub fn split_once_separator(&self) -> Option<(&NameStr, &NameStr)> {
        let at = self.0.iter().position(|byte| *byte == SEPARATOR)?;
        Some((Self::from_valid(&self.0[..at]), Self::from_valid(&self.0[at + 1..])))
    }
    /// Text before and after the last separator. # C: O(bytes)
    pub fn rsplit_once_separator(&self) -> Option<(&NameStr, &NameStr)> {
        let at = self.0.iter().rposition(|byte| *byte == SEPARATOR)?;
        Some((Self::from_valid(&self.0[..at]), Self::from_valid(&self.0[at + 1..])))
    }

    /// Lossy UTF-8 text: an unpaired surrogate reads as U+FFFD. # C: O(bytes)
    pub fn to_string_lossy(&self) -> String { char::decode_utf16(self.units()).map(|unit| unit.unwrap_or(REPLACEMENT)).collect() }
}

impl Name {
    /// # C: O(1)
    pub const fn new() -> Self { Self(Vec::new()) }
    /// Name of a UTF-16 unit sequence, lossless. # C: O(units)
    pub fn from_utf16(units: &[u16]) -> Self { let mut name = Self::new(); name.extend_units(units.iter().copied()); name }
    /// Owned name from WTF-8 bytes when well-formed. # C: O(bytes)
    pub fn from_wtf8(bytes: Vec<u8>) -> Option<Self> { valid(&bytes).then_some(Self(bytes)) }
    /// # C: O(1)
    pub fn into_bytes(self) -> Vec<u8> { self.0 }
    /// # C: O(1)
    pub fn as_name(&self) -> &NameStr { NameStr::from_valid(&self.0) }

    /// Append `more`; a lead surrogate ending this name and a trail starting
    /// `more` join into one supplementary character. # C: O(more)
    pub fn push(&mut self, more: &NameStr) {
        if ends_with_lead(&self.0) && starts_with_trail(&more.0) {
            let lead = surrogate_of(&self.0[self.0.len() - 3..]);
            self.0.truncate(self.0.len() - 3);
            let trail = surrogate_of(&more.0[..3]);
            self.extend_units([lead, trail]);
            self.0.extend_from_slice(&more.0[3..]);
        } else { self.0.extend_from_slice(&more.0); }
    }
    /// # C: O(more)
    pub fn push_str(&mut self, more: &str) { self.push(NameStr::new(more)) }
    /// # C: O(1)
    pub fn push_separator(&mut self) { self.0.push(SEPARATOR) }
    /// Drop everything from byte `at`, a boundary this name's own prefix ended on. # C: O(1)
    pub fn truncate(&mut self, at: usize) { self.0.truncate(at) }

    fn extend_units(&mut self, units: impl IntoIterator<Item = u16>) {
        let mut units = units.into_iter().peekable();
        while let Some(unit) = units.next() {
            let code = if is_lead(unit) && units.peek().is_some_and(|next| is_trail(*next)) {
                let trail = units.next().unwrap_or(TRAIL_FIRST);
                0x10000 + ((u32::from(unit - LEAD_FIRST) << 10) | u32::from(trail - TRAIL_FIRST))
            } else if ends_with_lead(&self.0) && is_trail(unit) {
                // Joins a lead surrogate an earlier push left unpaired.
                let lead = surrogate_of(&self.0[self.0.len() - 3..]);
                self.0.truncate(self.0.len() - 3);
                0x10000 + ((u32::from(lead - LEAD_FIRST) << 10) | u32::from(unit - TRAIL_FIRST))
            } else { u32::from(unit) };
            encode_code(&mut self.0, code);
        }
    }
}

/// UTF-16 units of a name.
pub struct Units<'a> { bytes: &'a [u8], trail: Option<u16> }

impl Iterator for Units<'_> {
    type Item = u16;
    fn next(&mut self) -> Option<u16> {
        if let Some(trail) = self.trail.take() { return Some(trail); }
        let (code, length) = decode_code(self.bytes)?;
        self.bytes = &self.bytes[length..];
        if code < 0x10000 { return Some(code as u16); }
        let code = code - 0x10000;
        self.trail = Some(TRAIL_FIRST | (code & 0x3ff) as u16);
        Some(LEAD_FIRST | (code >> 10) as u16)
    }
}

const fn is_lead(unit: u16) -> bool { unit >= LEAD_FIRST && unit < TRAIL_FIRST }
const fn is_trail(unit: u16) -> bool { unit >= TRAIL_FIRST && unit < SURROGATE_END }
fn ends_with_lead(bytes: &[u8]) -> bool { bytes.len() >= 3 && bytes[bytes.len() - 3] == 0xed && (0xa0..0xb0).contains(&bytes[bytes.len() - 2]) }
fn starts_with_trail(bytes: &[u8]) -> bool { bytes.len() >= 3 && bytes[0] == 0xed && (0xb0..0xc0).contains(&bytes[1]) }
fn surrogate_of(bytes: &[u8]) -> u16 { decode_code(bytes).map_or(0, |(code, _)| code as u16) }

fn encode_code(out: &mut Vec<u8>, code: u32) {
    match code {
        0..=0x7f => out.push(code as u8),
        0x80..=0x7ff => out.extend_from_slice(&[0xc0 | (code >> 6) as u8, 0x80 | (code & 0x3f) as u8]),
        0x800..=0xffff => out.extend_from_slice(&[0xe0 | (code >> 12) as u8, 0x80 | ((code >> 6) & 0x3f) as u8, 0x80 | (code & 0x3f) as u8]),
        _ => out.extend_from_slice(&[0xf0 | (code >> 18) as u8, 0x80 | ((code >> 12) & 0x3f) as u8, 0x80 | ((code >> 6) & 0x3f) as u8, 0x80 | (code & 0x3f) as u8]),
    }
}

/// One code point (or surrogate) and its encoded length, from WTF-8 that
/// may be malformed: `None` for a malformed sequence. # C: O(1)
fn decode_code(bytes: &[u8]) -> Option<(u32, usize)> {
    let first = *bytes.first()?;
    let (length, initial, minimum) = match first {
        0x00..=0x7f => return Some((u32::from(first), 1)),
        0xc2..=0xdf => (2, u32::from(first & 0x1f), 0x80),
        0xe0..=0xef => (3, u32::from(first & 0x0f), 0x800),
        0xf0..=0xf4 => (4, u32::from(first & 0x07), 0x10000),
        _ => return None,
    };
    let mut code = initial;
    for byte in bytes.get(1..length)? {
        if byte & 0xc0 != 0x80 { return None; }
        code = (code << 6) | u32::from(byte & 0x3f);
    }
    (code >= minimum && code <= 0x10ffff).then_some((code, length))
}

/// Well-formed WTF-8: well-formed sequences, and no lead surrogate encoded
/// straight before a trail surrogate (that pair has its four-byte form).
/// # C: O(bytes)
fn valid(mut bytes: &[u8]) -> bool {
    let mut after_lead = false;
    while !bytes.is_empty() {
        let Some((code, length)) = decode_code(bytes) else { return false; };
        let unit = u16::try_from(code).ok();
        if after_lead && unit.is_some_and(is_trail) { return false; }
        after_lead = unit.is_some_and(is_lead);
        bytes = &bytes[length..];
    }
    true
}

impl Deref for Name { type Target = NameStr; fn deref(&self) -> &NameStr { self.as_name() } }
impl Borrow<NameStr> for Name { fn borrow(&self) -> &NameStr { self.as_name() } }
impl AsRef<NameStr> for Name { fn as_ref(&self) -> &NameStr { self.as_name() } }
impl AsRef<NameStr> for NameStr { fn as_ref(&self) -> &NameStr { self } }
impl AsRef<NameStr> for str { fn as_ref(&self) -> &NameStr { NameStr::new(self) } }
impl AsRef<NameStr> for String { fn as_ref(&self) -> &NameStr { NameStr::new(self) } }
impl ToOwned for NameStr { type Owned = Name; fn to_owned(&self) -> Name { Name(self.0.to_vec()) } }
impl From<&str> for Name { fn from(text: &str) -> Self { Self(text.as_bytes().to_vec()) } }
impl From<String> for Name { fn from(text: String) -> Self { Self(text.into_bytes()) } }
impl From<&NameStr> for Name { fn from(text: &NameStr) -> Self { text.to_owned() } }
impl PartialEq<str> for NameStr { fn eq(&self, other: &str) -> bool { self.0 == *other.as_bytes() } }
impl PartialEq<&str> for Name { fn eq(&self, other: &&str) -> bool { self.0 == *other.as_bytes() } }
impl PartialEq<str> for Name { fn eq(&self, other: &str) -> bool { self.0 == *other.as_bytes() } }
impl PartialEq<String> for Name { fn eq(&self, other: &String) -> bool { self.0 == *other.as_bytes() } }
impl fmt::Display for NameStr { fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { out.write_str(&self.to_string_lossy()) } }
impl fmt::Display for Name { fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self.as_name(), out) } }
impl fmt::Debug for NameStr { fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self.as_str() { Some(text) => fmt::Debug::fmt(text, out), None => write!(out, "Name{:04x?}", self.to_utf16()) }
} }
impl fmt::Debug for Name { fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Debug::fmt(self.as_name(), out) } }
