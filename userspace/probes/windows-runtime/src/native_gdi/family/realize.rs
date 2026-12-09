//! Face identity and realization identity of the selected font.
use super::{put, put16};
use super::super::registry;
use super::super::select::Realized;
use syscall::nt_native_gdi as abi;

/// Every realization sets the first bit; a scalable one also the second.
const REALIZED: i32 = 0x1;
const REALIZED_SCALABLE: i32 = 0x2;
const FILE_COUNT: i32 = 1;

/// The name the realization reports (the requested face name when a
/// substitute answered it, else the family selected), truncated into the
/// caller's buffer and always NUL-terminated when anything is written. # C: O(name)
pub(super) fn text_face(name: &[u16], request: &abi::QueryRequest) -> Option<(u32, Vec<u8>)> {
    let units: Vec<u16> = name.iter().copied().take_while(|unit| *unit != 0).collect();
    let length = u32::try_from(units.len() + 1).ok()?;
    if request.output == 0 { return Some((length, Vec::new())); }
    let count = request.value as i64 as i32;
    if count <= 0 { return Some((count as u32, Vec::new())); }
    let written = (count as u32).min(length);
    let mut data = Vec::with_capacity(written as usize * 2);
    for unit in units.iter().take(written as usize - 1) { data.extend_from_slice(&unit.to_le_bytes()); }
    data.extend_from_slice(&0u16.to_le_bytes());
    Some((written, data))
}

/// Realization identity: an increasing cache number and the stable handle
/// that names this face to the font-file queries. # C: O(faces)
pub(super) fn realization(realized: &Realized, request: &abi::QueryRequest) -> Option<(u32, Vec<u8>)> {
    let face = &realized.face;
    let mut data = vec![0u8; request.capacity as usize];
    put(&mut data, 0, request.capacity as i32);
    put(&mut data, 4, REALIZED | if realized.font.scalable() { REALIZED_SCALABLE } else { 0 });
    put(&mut data, 8, registry::next_realization() as i32);
    put(&mut data, 12, face.handle as i32);
    if request.capacity == abi::REALIZATION_BYTES {
        put(&mut data, 16, FILE_COUNT);
        put16(&mut data, 20, 0);
        put16(&mut data, 22, 0);
    }
    Some((1, data))
}
