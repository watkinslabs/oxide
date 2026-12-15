//! Which out-parameters the locale-mapping services require.
//!
//! Two services hand back the same mapping: the runtime library entry, which
//! caches it, and the initialisation entry beneath it. They differ only in
//! whether the caller must supply somewhere to put the mapped extent, so the
//! rule lives here rather than being written twice.

/// The locale the mapping describes. The runtime reads it back as the
/// system's own locale identifier.
pub const SYSTEM_LCID: u32 = 0x0409;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

/// Resolve the NLS normalization enum used by Wine's `NtGetNlsSectionPtr`.
/// The compatibility forms are 5 and 6; 3 and 4 are not normalization IDs.
pub fn normalization_file(id: u32) -> Option<&'static str> {
    Some(match id {
        1 => "normnfc",
        2 => "normnfd",
        5 => "normnfkc",
        6 => "normnfkd",
        13 => "normidna",
        _ => return None,
    })
}

/// Admit the three out-parameters, reporting where the extent goes. The
/// mapping address and the locale are always written, so neither may be null;
/// the extent is written only where the caller asked for it.
/// # C: O(1)
pub fn admit_arguments(pointer: u64, lcid: u64, size: u64) -> Result<Option<u64>, u64> {
    if pointer == 0 || lcid == 0 { return Err(STATUS_INVALID_PARAMETER); }
    Ok((size != 0).then_some(size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mapping_address_and_locale_are_never_optional() {
        assert_eq!(admit_arguments(0, 0x1000, 0x1008), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(admit_arguments(0x1000, 0, 0x1008), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn a_service_that_does_not_demand_the_extent_accepts_a_missing_one() {
        // The initialisation entry never dereferences the extent argument, so
        // a caller is entitled to omit it; refusing would fail a legal call.
        assert_eq!(admit_arguments(0x1000, 0x1008, 0), Ok(None));
    }

    #[test]
    fn a_supplied_extent_is_written() {
        assert_eq!(admit_arguments(0x1000, 0x1008, 0x1010), Ok(Some(0x1010)));
    }

    #[test]
    fn the_system_locale_is_the_one_the_runtime_reads_back() {
        assert_eq!(SYSTEM_LCID, 0x0409);
    }

    #[test]
    fn normalization_ids_match_the_windows_norm_form_enum() {
        assert_eq!(normalization_file(1), Some("normnfc"));
        assert_eq!(normalization_file(2), Some("normnfd"));
        assert_eq!(normalization_file(5), Some("normnfkc"));
        assert_eq!(normalization_file(6), Some("normnfkd"));
        assert_eq!(normalization_file(3), None);
        assert_eq!(normalization_file(4), None);
    }
}
