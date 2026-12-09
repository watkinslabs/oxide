// Error-only `debug-boot` traces for device-reported request failures.

use super::*;

/// Error-only request completion trace. Kept behind `debug-boot` so normal
/// block I/O remains silent while a device-reported failure remains diagnosable.
#[cfg(feature = "debug-boot")]
pub(super) fn log_status_error(type_: u32, sector: u64, data_len: u32, status: u8) {
    klog::write_raw(b"[VBLK-STATUS] type=");
    klog::write_hex_u64(type_ as u64);
    klog::write_raw(b" sector=");
    klog::write_hex_u64(sector);
    klog::write_raw(b" bytes=");
    klog::write_hex_u64(data_len as u64);
    klog::write_raw(b" status=");
    klog::write_hex_u64(status as u64);
    klog::write_raw(b"\n");
}

/// Error-only synchronous submission trace. `stage` tells whether the
/// transport was already invalid or the posted request itself failed.
#[cfg(feature = "debug-boot")]
pub(super) fn log_submit_failure(
    stage: &[u8], type_: u32, sector: u64, data_len: u32, error: BlockError,
) {
    klog::write_raw(b"[VBLK-FAIL] stage=");
    klog::write_raw(stage);
    klog::write_raw(b" type=");
    klog::write_hex_u64(type_ as u64);
    klog::write_raw(b" sector=");
    klog::write_hex_u64(sector);
    klog::write_raw(b" bytes=");
    klog::write_hex_u64(data_len as u64);
    klog::write_raw(b" error=");
    klog::write_dec_u64(error as i32 as u64);
    klog::write_raw(b"\n");
}
