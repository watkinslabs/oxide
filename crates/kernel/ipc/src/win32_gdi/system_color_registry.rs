//! System-colour registry codec: the current user's per-role `"R G B"` string
//! values, read volatile key first, written to the volatile key by a set.
//! Transport stays with the registry owner; this module owns names, keys,
//! parsing and formatting.
use super::{SystemColor, SYSTEM_COLOR_COUNT};
use alloc::vec::Vec;

/// Persistent per-user colour key, relative to the current-user hive.
pub const COLORS_KEY: &str = "Control Panel\\Colors";
/// Session-lifetime key a colour set writes; read before the persistent key.
pub const VOLATILE_COLORS_KEY: &str = "Software\\Wine\\Temporary System Parameters\\Control Panel\\Colors";
/// String value type a set writes.
pub const REG_SZ: u32 = 1;
/// Largest component a colour string may name.
const CHANNEL_MAX: u64 = 255;

/// Registry value name per role, in index order.
const NAMES: [&str; SYSTEM_COLOR_COUNT] = [
    "Scrollbar", "Background", "ActiveTitle", "InactiveTitle", "Menu", "Window", "WindowFrame", "MenuText",
    "WindowText", "TitleText", "ActiveBorder", "InactiveBorder", "AppWorkSpace", "Hilight", "HilightText",
    "ButtonFace", "ButtonShadow", "GrayText", "ButtonText", "InactiveTitleText", "ButtonHilight",
    "ButtonDkShadow", "ButtonLight", "InfoText", "InfoWindow", "ButtonAlternateFace", "HotTrackingColor",
    "GradientActiveTitle", "GradientInactiveTitle", "MenuHilight", "MenuBar",
];

/// # C: O(1)
pub fn value_name(role: SystemColor) -> &'static str { NAMES[role as usize] }

/// One unsigned decimal field: leading white space, an optional sign, then
/// digits; a negative or overlong field saturates past every channel. The
/// answer is the value and the index after it, or `None` when no digit was
/// consumed. # C: O(len)
fn field(text: &[u16], start: usize) -> Option<(u64, usize)> {
    let mut at = start;
    while text.get(at).is_some_and(|unit| matches!(*unit, 0x20 | 0x09..=0x0d)) { at += 1; }
    let negative = match text.get(at) { Some(0x2d) => { at += 1; true } Some(0x2b) => { at += 1; false } _ => false };
    let digits = at;
    let mut value: u64 = 0;
    while let Some(digit) = text.get(at).filter(|unit| (0x30..=0x39).contains(*unit)) {
        value = value.saturating_mul(10).saturating_add(u64::from(*digit - 0x30)); at += 1;
    }
    if at == digits { return None; }
    Some((if negative && value != 0 { u64::MAX } else { value }, at))
}

/// Decode one stored colour string (UTF-16LE, NUL-terminated or not) to XRGB.
/// Three decimal fields, each separated by exactly one character; a missing
/// field or a channel above 255 leaves the role at its current value.
/// # C: O(len)
pub fn parse_rgb(bytes: &[u8]) -> Option<u32> {
    let mut text: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    if let Some(end) = text.iter().position(|unit| *unit == 0) { text.truncate(end); }
    let (red, end) = field(&text, 0)?;
    if end >= text.len() { return None; }
    let (green, end) = field(&text, end + 1)?;
    if end >= text.len() { return None; }
    let (blue, _) = field(&text, end + 1)?;
    if red > CHANNEL_MAX || green > CHANNEL_MAX || blue > CHANNEL_MAX { return None; }
    Some(((red as u32) << 16) | ((green as u32) << 8) | blue as u32)
}

/// The value a role loads: the volatile key's data when it holds any, else the
/// persistent key's; unparsable data loads nothing. # C: O(len)
pub fn load_value(volatile: Option<&[u8]>, persistent: Option<&[u8]>) -> Option<u32> {
    let data = volatile.filter(|data| !data.is_empty()).or(persistent)?;
    parse_rgb(data)
}

/// Encode XRGB as the NUL-terminated UTF-16LE `"R G B"` string a set stores.
/// # C: O(1)
pub fn format_rgb(xrgb: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, channel) in [(xrgb >> 16) & 0xff, (xrgb >> 8) & 0xff, xrgb & 0xff].into_iter().enumerate() {
        if index != 0 { out.extend_from_slice(&0x20u16.to_le_bytes()); }
        let digits = [channel / 100, channel / 10 % 10, channel % 10];
        let skip = if channel >= 100 { 0 } else if channel >= 10 { 1 } else { 2 };
        for digit in &digits[skip..] { out.extend_from_slice(&(0x30 + *digit as u16).to_le_bytes()); }
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
#[path = "tests/system_color_registry.rs"]
mod tests;
