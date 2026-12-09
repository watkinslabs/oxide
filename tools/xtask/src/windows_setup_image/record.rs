//! The installer's install record (`31x§2`): `.update-timestamp` in the
//! machine configuration directory holds the `wine.inf` mtime the last
//! completed install ran from. The installer reruns the install when the
//! record's leading decimal differs from the current mtime; a record starting
//! `disable` never reruns it; an absent record always does.

/// Record file name in the machine configuration directory.
pub(crate) const RECORD: &str = ".update-timestamp";
const DISABLED: &str = "disable";

/// Whether `record` (absent: `None`) holds the install of a `wine.inf` with
/// mtime `inf_mtime`, so the installer leaves the machine as it is. # C: O(record)
pub(crate) fn current(record: Option<&str>, inf_mtime: u64) -> bool {
    let Some(text) = record else { return false };
    if text.starts_with(DISABLED) { return true; }
    let digits: String = text.trim_start().chars().take_while(char::is_ascii_digit).collect();
    let value = if digits.is_empty() { 0 } else { digits.parse::<u64>().unwrap_or(u64::MAX) };
    value == inf_mtime
}

#[cfg(test)]
#[path = "tests/record.rs"]
mod tests;
