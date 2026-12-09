//! Configuration-table walk after ExitBootServices.

use super::uapi::*;

/// Runtime services the firmware supports, from the `EFI_RT_PROPERTIES_TABLE`
/// among `entries` (count, `CONFIG_ENTRY_BYTES` each); every service when the
/// table is absent. `read_u32(pa)` reads the properties table. # C: O(n)
pub fn runtime_supported(entries: &[u8], read_u32: impl Fn(u64) -> Option<u32>) -> u32 {
    for e in entries.chunks_exact(CONFIG_ENTRY_BYTES) {
        if e[..16] != RT_PROPERTIES_TABLE_GUID { continue; }
        let Ok(raw) = e[CONFIG_ENTRY_TABLE..CONFIG_ENTRY_BYTES].try_into() else { continue };
        let pa = u64::from_le_bytes(raw);
        return read_u32(pa + RT_PROPERTIES_SUPPORTED as u64).map_or(RT_SUPPORTED_ALL, |m| RT_SUPPORTED_ALL & m);
    }
    RT_SUPPORTED_ALL
}
