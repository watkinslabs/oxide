//! EFI map-key protocol. No firmware allocations are permitted after the first exit attempt.

pub(crate) const EFI_ERROR: u64 = 1 << 63;
pub(crate) const BUFFER_TOO_SMALL: u64 = EFI_ERROR | 5;
pub(crate) const INVALID_PARAMETER: u64 = EFI_ERROR | 2;
pub(crate) const LOAD_ERROR: u64 = EFI_ERROR | 1;
const SLACK_DESCRIPTORS: u64 = 32;
pub(crate) const DESC_MIN: u64 = 40;

pub(crate) fn map_capacity(status: u64, bytes: u64, stride: u64) -> Option<usize> {
    if status != BUFFER_TOO_SMALL || stride < DESC_MIN || bytes == 0 { return None; }
    usize::try_from(bytes.checked_add(stride.checked_mul(SLACK_DESCRIPTORS)?)?).ok()
}

pub(crate) fn exit_with_map(mut refresh: impl FnMut() -> Result<u64, u64>,
                            mut exit: impl FnMut(u64) -> u64) -> Result<(), (u64, bool)> {
    let key = refresh().map_err(|status| (status, false))?;
    let mut status = exit(key);
    if status == INVALID_PARAMETER {
        let key = refresh().map_err(|status| (status, true))?;
        status = exit(key);
    }
    if status == 0 { Ok(()) } else { Err((status, true)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_errors_have_the_status_high_bit_and_retry_uses_only_the_final_key() {
        assert_eq!(map_capacity(5, 480, 48), None);
        assert_eq!(map_capacity(0x8000_0000_0000_0005, 480, 48), Some(2016));
        let mut key = 0;
        assert_eq!(exit_with_map(|| { key += 1; Ok(key) }, |k| if k == 1 { INVALID_PARAMETER } else { 0 }), Ok(()));
        assert_eq!(key, 2);
        assert_eq!(exit_with_map(|| Ok(1), |_| LOAD_ERROR), Err((LOAD_ERROR, true)));
        assert_eq!(exit_with_map(|| Err(LOAD_ERROR), |_| unreachable!()), Err((LOAD_ERROR, false)));
        assert_eq!(exit_with_map(|| Ok(1), |_| INVALID_PARAMETER), Err((INVALID_PARAMETER, true)));
    }
}
