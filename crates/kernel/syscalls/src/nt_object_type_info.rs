//! `ObjectTypeInformation` and `ObjectTypesInformation` records of
//! `NtQueryObject`: the x64 `OBJECT_TYPE_INFORMATION` header (type name
//! `UNICODE_STRING`, live and high-water object and handle counts, generic
//! mapping, valid access mask, type index) followed by the NUL-terminated
//! name. Ungated so the layout is hosted-tested.

use alloc::vec::Vec;

/// Bytes of the fixed x64 header before the name.
pub(crate) const OBJECT_TYPE_HEADER_BYTES: usize = 104;
/// Records of the types list are each padded to pointer alignment.
const ALIGN: usize = 8;
/// A type's reported index is its table index plus this bias.
const TYPE_INDEX_BIAS: u32 = 2;
const TOTAL_OBJECTS: usize = 16;
const TOTAL_HANDLES: usize = 20;
const HIGH_WATER_OBJECTS: usize = 40;
const HIGH_WATER_HANDLES: usize = 44;
const GENERIC_MAPPING: usize = 68;
const VALID_ACCESS: usize = 84;
const TYPE_INDEX: usize = 90;

/// What one type record reports.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct TypeInfo<'a> {
    pub name: &'a str,
    /// Table index; `None` for an object of no named type.
    pub index: Option<u32>,
    pub stats: sched::nt_object::TypeStats,
    /// Generic read, write, execute, all; then the valid access mask.
    pub mapping: [u32; 4],
    pub valid: u32,
}

/// The type record of type `info` written at user address `output`; `None`
/// when the name cannot be described. # C: O(name)
pub(crate) fn encode(info: &TypeInfo, output: u64) -> Option<Vec<u8>> {
    let mut record = Vec::new();
    put(&mut record, info, output)?;
    Some(record)
}

/// Record for one type table entry. # C: O(1)
pub(crate) fn table_entry(index: usize) -> Option<TypeInfo<'static>> {
    let name = *sched::nt_object::TYPE_NAMES.get(index)?;
    let access = crate::nt_access::for_type_index(index)?;
    Some(TypeInfo { name, index: Some(index as u32), stats: sched::nt_object::type_stats(index),
        mapping: [access.read, access.write, access.exec, access.all], valid: access.valid })
}

/// Record of the type a handle to an object of `kind` reports. # C: O(1)
pub(crate) fn for_handle(kind: sched::nt_object::NtObjectType) -> TypeInfo<'static> {
    match kind.handle_type_index().and_then(|index| table_entry(index as usize)) {
        Some(info) => info,
        None => TypeInfo { name: kind.handle_type_name(), ..TypeInfo::default() },
    }
}

/// `ObjectTypesInformation` written at `output` for a buffer of `length`:
/// the type count, then every record padded to pointer alignment. Returns
/// the bytes that fit and the total the whole list needs. # C: O(types)
pub(crate) fn encode_all(output: u64, length: usize) -> Option<(Vec<u8>, usize)> {
    let count = sched::nt_object::TYPE_NAMES.len();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(count as u32).to_le_bytes());
    bytes.resize(ALIGN, 0);
    for index in 0..count {
        let info = table_entry(index)?;
        let mut record = Vec::new();
        put(&mut record, &info, output.checked_add(bytes.len() as u64)?)?;
        record.resize(record.len().next_multiple_of(ALIGN), 0);
        bytes.extend_from_slice(&record);
    }
    let total = bytes.len();
    // Only whole records that fit are written; the count always is.
    let mut fit = ALIGN.min(length);
    let mut at = ALIGN;
    while at < total {
        let name_bytes = u16::from_le_bytes([bytes[at + 2], bytes[at + 3]]) as usize;
        let end = at + OBJECT_TYPE_HEADER_BYTES + name_bytes.next_multiple_of(ALIGN);
        if end > length { break; }
        fit = end; at = end;
    }
    bytes.truncate(fit);
    Some((bytes, total))
}

fn put(out: &mut Vec<u8>, info: &TypeInfo, output: u64) -> Option<()> {
    let units: Vec<u16> = info.name.encode_utf16().collect();
    let bytes = units.len().checked_mul(2)?;
    let maximum = u16::try_from(bytes.checked_add(2)?).ok()?;
    let base = out.len();
    out.resize(base + OBJECT_TYPE_HEADER_BYTES, 0);
    let record = &mut out[base..];
    record[0..2].copy_from_slice(&(bytes as u16).to_le_bytes());
    record[2..4].copy_from_slice(&maximum.to_le_bytes());
    record[8..16].copy_from_slice(&output.checked_add(OBJECT_TYPE_HEADER_BYTES as u64)?.to_le_bytes());
    let word = |record: &mut [u8], at: usize, value: u32| record[at..at + 4].copy_from_slice(&value.to_le_bytes());
    word(record, TOTAL_OBJECTS, info.stats.objects);
    word(record, TOTAL_HANDLES, info.stats.handles);
    word(record, HIGH_WATER_OBJECTS, info.stats.objects_max);
    word(record, HIGH_WATER_HANDLES, info.stats.handles_max);
    for (slot, value) in info.mapping.iter().enumerate() { word(record, GENERIC_MAPPING + slot * 4, *value); }
    word(record, VALID_ACCESS, info.valid);
    if let Some(index) = info.index { record[TYPE_INDEX] = (index + TYPE_INDEX_BIAS) as u8; }
    for unit in units { out.extend_from_slice(&unit.to_le_bytes()); }
    out.extend_from_slice(&[0, 0]);
    Some(())
}

#[cfg(test)]
#[path = "tests/nt_object_type_info.rs"]
mod tests;
