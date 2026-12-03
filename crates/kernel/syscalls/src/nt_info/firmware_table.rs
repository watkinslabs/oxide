//! `SystemFirmwareTableInformation` (class 76): one provider, `RSMB`, whose
//! single table (id 0) is the firmware's raw SMBIOS data. The record is
//! `SYSTEM_FIRMWARE_TABLE_INFORMATION`: provider, action, table id, table
//! length, then the table bytes.

use alloc::vec::Vec;
use super::status::{BUFFER_TOO_SMALL, INFO_LENGTH_MISMATCH, NOT_IMPLEMENTED, SUCCESS};

/// Bytes before `TableBuffer`; the caller's buffer must hold at least these.
pub const HEADER_BYTES: u32 = 16;
/// Offset of `TableBufferLength`, which every answered request fills.
pub const TABLE_LENGTH_OFFSET: u64 = 12;
/// Provider signature `'RSMB'`.
pub const RSMB: u32 = 0x5253_4D42;
pub const ACTION_ENUMERATE: u32 = 0;
pub const ACTION_GET: u32 = 1;
/// Id of the one SMBIOS table the enumeration lists.
const SMBIOS_TABLE_ID: u32 = 0;

/// What one request writes and answers.
#[derive(Debug, Eq, PartialEq)]
pub struct Answer {
    /// Value for `TableBufferLength`, when the provider answered.
    pub table_length: Option<u32>,
    /// Bytes for `TableBuffer`, when they fit.
    pub table: Option<Vec<u8>>,
    pub status: u64,
    /// Return-length value.
    pub reported: u32,
}

const fn refuse(status: u64, reported: u32) -> Answer { Answer { table_length: None, table: None, status, reported } }

/// Decide one request: `length` the caller's buffer, `provider`/`action`
/// read from it, `rsmb` the raw SMBIOS data (`None`: no tables found, so no
/// provider answers). # C: O(table)
pub fn answer(length: u32, provider: u32, action: u32, rsmb: Option<&[u8]>) -> Answer {
    if length < HEADER_BYTES { return refuse(INFO_LENGTH_MISMATCH, HEADER_BYTES); }
    let Some(data) = rsmb.filter(|_| provider == RSMB) else { return refuse(NOT_IMPLEMENTED, 0); };
    let table = match action {
        ACTION_ENUMERATE => SMBIOS_TABLE_ID.to_le_bytes().to_vec(),
        ACTION_GET => data.to_vec(),
        _ => return refuse(NOT_IMPLEMENTED, 0),
    };
    let size = table.len() as u32;
    let required = HEADER_BYTES.saturating_add(size);
    if length < required { return Answer { table_length: Some(size), table: None, status: BUFFER_TOO_SMALL, reported: required }; }
    Answer { table_length: Some(size), table: Some(table), status: SUCCESS, reported: required }
}

#[cfg(test)]
#[path = "tests/firmware_table.rs"]
mod tests;
