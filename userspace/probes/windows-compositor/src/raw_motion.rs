//! Device motion as the input extension reports it while the cursor is
//! confined: which slave pointers move relatively, the axes one raw motion
//! event carries, and the whole-pixel deltas they add up to.
//!
//! Wire layouts (input extension 2.x, as the X library hands them over: the
//! 32-byte event, the library's 4-byte full sequence, then the extra data):
//! raw event `deviceid` u16 @10, `sourceid` u16 @20, `valuators_len` u16 @22,
//! mask words @36, then one FP3232 value per set bit, then the raw values.

use crate::ffi;

/// Bytes of a generic event before its extra data in the library's layout.
pub const GENERIC_EVENT_HEADER: usize = 36;
/// Bytes of a query-device reply before its device records.
const QUERY_DEVICE_HEADER: usize = 32;

/// One FP3232 value: integral part, then the fraction of 2^32.
fn fp3232(bytes: &[u8]) -> Option<f64> {
    let integral = i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    let fraction = u32::from_ne_bytes(bytes.get(4..8)?.try_into().ok()?);
    Some(integral as f64 + fraction as f64 / 4_294_967_296.0)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> { Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?)) }
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?)) }

/// The horizontal and vertical motion one raw event carries, each as the
/// accelerated value and the device's raw value; an axis the event does
/// not set is absent.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RawAxes { pub deviceid: u16, pub sourceid: u16, pub x: Option<(f64, f64)>, pub y: Option<(f64, f64)> }

/// Decode a raw motion event of the input extension whose major opcode is
/// `opcode`; any other generic event is not one. # C: O(valuators)
pub fn decode_raw_motion(bytes: &[u8], opcode: u8) -> Option<RawAxes> {
    if bytes.first()? & 0x7f != ffi::GENERIC_EVENT || *bytes.get(1)? != opcode || u16_at(bytes, 8)? != ffi::XI_RAW_MOTION { return None; }
    let deviceid = u16_at(bytes, 10)?;
    let sourceid = u16_at(bytes, 20)?;
    let mask_words = u16_at(bytes, 22)? as usize;
    let mut set = Vec::new();
    for word in 0..mask_words {
        let bits = u32_at(bytes, GENERIC_EVENT_HEADER + word * 4)?;
        for bit in 0..32 { if bits & (1 << bit) != 0 { set.push(word * 32 + bit); } }
    }
    let values = GENERIC_EVENT_HEADER + mask_words * 4;
    let raws = values + set.len() * 8;
    let mut axes = RawAxes { deviceid, sourceid, ..RawAxes::default() };
    for (index, axis) in set.iter().enumerate() {
        let value = fp3232(bytes.get(values + index * 8..)?)?;
        let raw = fp3232(bytes.get(raws + index * 8..)?)?;
        match axis { 0 => axes.x = Some((value, raw)), 1 => axes.y = Some((value, raw)), _ => {} }
    }
    Some(axes)
}

/// Slave pointers whose first two valuators move relatively: the devices a
/// confined cursor takes motion from. An absolute device reports positions,
/// which are not motion. `reply` is a whole query-device reply. # C: O(reply)
pub fn relative_pointers(reply: &[u8]) -> Vec<u16> {
    let mut found = Vec::new();
    let Some(count) = u16_at(reply, 8) else { return found; };
    let mut at = QUERY_DEVICE_HEADER;
    for _ in 0..count {
        let (Some(deviceid), Some(kind), Some(classes), Some(name_len)) = (u16_at(reply, at), u16_at(reply, at + 2), u16_at(reply, at + 6), u16_at(reply, at + 8)) else { break; };
        at += 12 + (name_len as usize).div_ceil(4) * 4;
        let mut relative = [false; 2];
        for _ in 0..classes {
            let (Some(class), Some(len)) = (u16_at(reply, at), u16_at(reply, at + 2)) else { return found; };
            if class == ffi::XI_VALUATOR_CLASS {
                // number @6, label @8, min @12, max @20, value @28, resolution @36, mode @40
                if let (Some(number), Some(mode)) = (u16_at(reply, at + 6), reply.get(at + 40)) {
                    if (number as usize) < 2 { relative[number as usize] = *mode == ffi::XI_MODE_RELATIVE; }
                }
            }
            at += len as usize * 4;
        }
        if kind == ffi::XI_SLAVE_POINTER && relative == [true, true] { found.push(deviceid); }
    }
    found
}

/// Whole-pixel motion out of fractional device motion. The fraction left
/// over from one event carries into the next, so slow motion is not lost.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MotionAccumulator { x: f64, y: f64, raw_x: f64, raw_y: f64 }

impl MotionAccumulator {
    /// Add one event; answers `(dx, dy, raw dx, raw dy)`. # C: O(1)
    pub fn feed(&mut self, axes: RawAxes) -> (i32, i32, i32, i32) {
        if let Some((value, raw)) = axes.x { self.x += value; self.raw_x += raw; }
        if let Some((value, raw)) = axes.y { self.y += value; self.raw_y += raw; }
        let take = |total: &mut f64| { let whole = total.round(); *total -= whole; whole as i32 };
        (take(&mut self.x), take(&mut self.y), take(&mut self.raw_x), take(&mut self.raw_y))
    }
}

#[cfg(test)]
#[path = "tests/raw_motion.rs"]
mod tests;
