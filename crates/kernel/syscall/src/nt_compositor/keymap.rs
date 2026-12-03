//! Display keymap record (`Opcode::Keymap`, desktop scoped): each layout of the
//! display's keymap stated as what every physical key types, so the kernel
//! layout owner can build the keyboard layout a window's thread translates
//! keys with. The display states characters per key; which virtual key a key
//! is, and which character a key message becomes, are decided by the owner.
//!
//! Payload, little endian: u32 active, u32 count; then `count`
//! layouts, each u32 name_len, name (ASCII `layout` or `layout:variant`),
//! u32 keys, keys x `KEY_BYTES` (u32 scan; u32 plain[LEVELS]; u32
//! caps[LEVELS]), u32 dead, dead x `DEAD_BYTES` (u32 accent, base, composed).
//! A character is a Unicode scalar, 0 for none, with `DEAD` set on a dead key
//! (the value is then the accent the key shows on its own).

use alloc::vec::Vec;
use super::{u32_at, Error};

/// Levels per key: plain, Shift, level three (AltGr), Shift + level three.
pub const LEVELS: usize = 4;
/// Character flag: the key is a dead key whose accent is the value.
pub const DEAD: u32 = 1 << 31;
/// Largest Unicode scalar a character may name.
pub const MAX_SCALAR: u32 = 0x10_ffff;
/// Scan-code prefix pages: E0 and E1 keys.
pub const SCAN_E0: u32 = 0x100;
pub const SCAN_E1: u32 = 0x200;
/// One past the last scan code a key may name.
pub const SCAN_LIMIT: u32 = 0x300;
/// Lock keys on at a key event, as a key record reports them (`Opcode::Key`).
pub const LOCK_CAPS: u32 = 1;
pub const LOCK_NUM: u32 = 2;
pub const LOCK_SCROLL: u32 = 4;
pub const LOCKS: u32 = LOCK_CAPS | LOCK_NUM | LOCK_SCROLL;
/// An XKB keymap carries at most four groups.
pub const MAX_LAYOUTS: usize = 4;
pub const MAX_NAME: usize = 64;
pub const MAX_KEYS: usize = SCAN_LIMIT as usize;
pub const MAX_DEAD: usize = 4096;
pub const KEY_BYTES: usize = 4 + 8 * LEVELS;
pub const DEAD_BYTES: usize = 12;
const HEAD_BYTES: usize = 8;
/// Largest payload a keymap record may carry.
pub const MAX_BYTES: usize = HEAD_BYTES + MAX_LAYOUTS * (12 + MAX_NAME + MAX_KEYS * KEY_BYTES + MAX_DEAD * DEAD_BYTES);

/// What one physical key types, with Caps Lock off and on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key { pub scan: u16, pub plain: [u32; LEVELS], pub caps: [u32; LEVELS] }

/// One dead-key composition: `accent` followed by `base` types `composed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeadTrans { pub accent: u32, pub base: u32, pub composed: u32 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Layout { pub name: Vec<u8>, pub keys: Vec<Key>, pub dead: Vec<DeadTrans> }

/// The display's keymap: its layouts and the one in effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Keymap { pub active: u32, pub layouts: Vec<Layout> }

/// # C: O(1)
const fn valid_char(value: u32) -> bool { value & !DEAD <= MAX_SCALAR }
/// # C: O(1)
const fn valid_scan(scan: u32) -> bool { scan < SCAN_LIMIT && scan & 0xff != 0 }
/// # C: O(N_name)
fn valid_name(name: &[u8]) -> bool { !name.is_empty() && name.len() <= MAX_NAME && name.iter().all(|byte| byte.is_ascii_graphic()) }

/// Bounded little-endian reader over one payload.
struct Reader<'a> { bytes: &'a [u8], at: usize }
impl Reader<'_> {
    /// # C: O(1)
    fn u32(&mut self) -> Result<u32, Error> { let value = u32_at(self.bytes, self.at)?; self.at += 4; Ok(value) }
    /// # C: O(N)
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Overflow)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Length)?; self.at = end; Ok(out)
    }
    /// # C: O(1)
    fn count(&mut self, max: usize) -> Result<usize, Error> {
        let n = self.u32()? as usize; if n > max { Err(Error::Length) } else { Ok(n) }
    }
}

/// # C: O(1)
fn reserve<T>(out: &mut Vec<T>, n: usize) -> Result<(), Error> { out.try_reserve_exact(n).map_err(|_| Error::Allocation) }

impl Keymap {
    /// # C: O(payload length)
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES { return Err(Error::Length); }
        let mut r = Reader { bytes, at: 0 };
        let (active, count) = (r.u32()?, r.count(MAX_LAYOUTS)?);
        if count == 0 || active as usize >= count { return Err(Error::Payload); }
        let mut layouts = Vec::new(); reserve(&mut layouts, count)?;
        for _ in 0..count {
            let n = r.count(MAX_NAME)?;
            let name = r.take(n)?;
            if !valid_name(name) { return Err(Error::Payload); }
            let mut owned = Vec::new(); reserve(&mut owned, n)?; owned.extend_from_slice(name);
            let n = r.count(MAX_KEYS)?;
            let mut keys = Vec::new(); reserve(&mut keys, n)?;
            for _ in 0..n {
                let scan = r.u32()?;
                if !valid_scan(scan) || keys.iter().any(|key: &Key| key.scan as u32 == scan) { return Err(Error::Payload); }
                let mut key = Key { scan: scan as u16, plain: [0; LEVELS], caps: [0; LEVELS] };
                for slot in key.plain.iter_mut().chain(key.caps.iter_mut()) { *slot = r.u32()?; if !valid_char(*slot) { return Err(Error::Payload); } }
                keys.push(key);
            }
            let n = r.count(MAX_DEAD)?;
            let mut dead = Vec::new(); reserve(&mut dead, n)?;
            for _ in 0..n {
                let entry = DeadTrans { accent: r.u32()?, base: r.u32()?, composed: r.u32()? };
                if [entry.accent, entry.base, entry.composed].iter().any(|value| *value == 0 || *value > MAX_SCALAR) { return Err(Error::Payload); }
                dead.push(entry);
            }
            layouts.push(Layout { name: owned, keys, dead });
        }
        if r.at != bytes.len() { return Err(Error::Length); }
        Ok(Self { active, layouts })
    }

    /// # C: O(payload length)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let put = |out: &mut Vec<u8>, value: u32| out.extend_from_slice(&value.to_le_bytes());
        put(&mut out, self.active); put(&mut out, self.layouts.len() as u32);
        for layout in &self.layouts {
            put(&mut out, layout.name.len() as u32); out.extend_from_slice(&layout.name);
            put(&mut out, layout.keys.len() as u32);
            for key in &layout.keys {
                put(&mut out, key.scan as u32);
                for value in key.plain.iter().chain(key.caps.iter()) { put(&mut out, *value); }
            }
            put(&mut out, layout.dead.len() as u32);
            for entry in &layout.dead { put(&mut out, entry.accent); put(&mut out, entry.base); put(&mut out, entry.composed); }
        }
        Self::decode(&out)?; Ok(out)
    }
}

#[cfg(test)]
#[path = "tests/keymap.rs"]
mod tests;
