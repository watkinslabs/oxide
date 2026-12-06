//! Shared Windows time contract constants.

pub(crate) const NT_EPOCH_100NS: u64 = 116_444_736_000_000_000;

/// The wait timeout value meaning "never": the largest positive (absolute)
/// time.
pub(crate) const TIMEOUT_INFINITE: i64 = i64::MAX;
const NT_EPOCH_OFFSET_NS: u64 = NT_EPOCH_100NS * 100;

/// Monotonic deadline (0: none) of an NT wait timeout `raw`: negative or zero
/// is relative 100ns units, positive is absolute 100ns units since 1601, and
/// `TIMEOUT_INFINITE` never expires. A far deadline saturates rather than
/// failing; `None` only for a relative value with no magnitude (`i64::MIN`).
/// # C: O(1)
pub(crate) fn wait_deadline_ns(raw: i64, monotonic: u64, realtime: u64) -> Option<u64> {
    if raw == TIMEOUT_INFINITE { return Some(0); }
    if raw <= 0 {
        let ticks = raw.checked_neg()? as u64;
        return Some(monotonic.saturating_add(ticks.saturating_mul(100)));
    }
    let target = (raw as u64).saturating_mul(100);
    Some(match target.checked_sub(NT_EPOCH_OFFSET_NS) {
        Some(target) if target > realtime => monotonic.saturating_add(target - realtime),
        _ => monotonic,
    })
}

#[cfg(test)]
#[path = "tests/nt_time_common.rs"]
mod tests;
