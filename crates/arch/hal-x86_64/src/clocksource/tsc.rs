// TSC rate owner: the calibrated `tsc_khz` every TSC consumer reads, and the
// PIT gate that is the last early calibration method (`20§12`).

use core::sync::atomic::{AtomicU32, Ordering};

/// TSC frequency in kHz; 0 = not yet calibrated (`monotonic_ns` then reads
/// 0 rather than dividing by zero).
static TSC_KHZ: AtomicU32 = AtomicU32::new(0);

/// Install the calibrated rate (`boot::apply`, late reference calibration).
/// # C: O(1)
pub(crate) fn set_khz(khz: u32) { TSC_KHZ.store(khz, Ordering::Relaxed); }

/// Calibrated TSC frequency in kHz; zero before calibration. # C: O(1)
pub fn tsc_khz() -> u32 { TSC_KHZ.load(Ordering::Relaxed) }

/// PIT input clock and the full channel-2 count (~54.9 ms).
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_HZ: u64 = 1_193_182;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_COUNT: u16 = 0xFFFF;
/// Port B (speaker data bit 1, channel-2 gate bit 0, OUT2 bit 5), PIT
/// command and channel-2 data ports; mode 0, lobyte+hibyte, channel 2.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PORT_B: u64 = 0x61;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_CMD: u64 = 0x43;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_CH2: u64 = 0x42;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_CH2_MODE0: u64 = 0xB0;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PORT_B_SPEAKER: u64 = 1 << 1;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PORT_B_GATE2: u64 = 1 << 0;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PORT_B_OUT2: u64 = 1 << 5;
/// Spin bound so a non-counting PIT cannot hang boot.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
const PIT_SPIN_LIMIT: u64 = 1_000_000_000;

/// TSC kHz against PIT channel 2 in mode 0 over the full count, bracketed
/// by TSC reads: `kHz = delta * PIT_HZ / count / 1000`; 0 if the count never
/// elapses (the late HPET/PM-timer calibration then runs).
/// # C: O(1) — one ~55 ms PIT window, bounded spin
/// # Ctx: BSP boot, IRQs masked
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(super) fn pit_calibrate_khz() -> u32 {
    let io = |port: u64, v: Option<u64>| crate::io::operation_region_access(port, 8, v).unwrap_or(0);
    io(PORT_B, Some((io(PORT_B, None) & !PORT_B_SPEAKER) | PORT_B_GATE2));
    io(PIT_CMD, Some(PIT_CH2_MODE0));
    io(PIT_CH2, Some(u64::from(PIT_COUNT & 0xFF)));
    io(PIT_CH2, Some(u64::from(PIT_COUNT >> 8)));
    let start = super::hw::tsc();
    let mut guard: u64 = 0;
    while io(PORT_B, None) & PORT_B_OUT2 == 0 {
        guard += 1;
        if guard > PIT_SPIN_LIMIT { return 0; }
    }
    let delta = super::hw::tsc().wrapping_sub(start);
    (delta.saturating_mul(PIT_HZ) / PIT_COUNT as u64 / 1000) as u32
}
