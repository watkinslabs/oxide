//! `ObjectTypeInformation` record of `NtQueryObject`: the x64
//! `OBJECT_TYPE_INFORMATION` header, whose first member is the `TypeName`
//! `UNICODE_STRING` (Length at 0, MaximumLength at 2, Buffer at 8), followed
//! by the NUL-terminated name. Ungated so the layout is hosted-tested.

use alloc::vec::Vec;

/// Bytes of the fixed x64 header before the name.
pub(crate) const OBJECT_TYPE_HEADER_BYTES: usize = 104;

/// The record for type `name` written at user address `output`; `None`
/// when the name cannot be described. # C: O(name)
pub(crate) fn encode(name: &str, output: u64) -> Option<Vec<u8>> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let bytes = units.len().checked_mul(2)?;
    let maximum = u16::try_from(bytes.checked_add(2)?).ok()?;
    let mut record = alloc::vec![0u8; OBJECT_TYPE_HEADER_BYTES.checked_add(maximum as usize)?];
    record[0..2].copy_from_slice(&(bytes as u16).to_le_bytes());
    record[2..4].copy_from_slice(&maximum.to_le_bytes());
    record[8..16].copy_from_slice(&output.checked_add(OBJECT_TYPE_HEADER_BYTES as u64)?.to_le_bytes());
    for (index, unit) in units.iter().enumerate() {
        let at = OBJECT_TYPE_HEADER_BYTES + index * 2;
        record[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
    Some(record)
}

#[cfg(test)]
#[path = "tests/nt_object_type_info.rs"]
mod tests;
