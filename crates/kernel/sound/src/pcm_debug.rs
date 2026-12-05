//! `xrun_debug`: one diagnostic level per PCM stream, read and written
//! through `/proc/asound/cardN/pcmXY/xrun_debug`. Bit 0 reports every XRUN
//! and every implausible pointer update to the kernel log; bit 2 turns on the
//! elapsed-time position check. Bit 1 asks for a backtrace with each report,
//! which this kernel has no primitive to print.

use alloc::format;
use alloc::string::String;

use crate::pcm_hwptr::PtrError;

pub(crate) const BASIC: u32 = 1 << 0;
pub(crate) const JIFFIESCHECK: u32 = 1 << 2;

/// Kernel-log level of both reports (warning for XRUN, error for a pointer).
const LOG_WARNING: u32 = 4;
const LOG_ERR: u32 = 3;

/// Substream name the reports use: `pcmC<card>D<device><p|c>:<sub>`. # C: O(1)
pub(crate) fn name(card: u32, device: u32, capture: bool) -> String {
    format!("pcmC{}D{}{}:0", card, device, if capture { 'c' } else { 'p' })
}

/// Line logged when a substream enters XRUN under level bit 0. # C: O(1)
pub(crate) fn xrun_line(card: u32, device: u32, capture: bool) -> String {
    format!("ALSA: XRUN: {}\n", name(card, device, capture))
}

/// Line logged for a pointer diagnostic; `elapsed` marks a period-elapsed
/// update (`Q`) rather than a query (`P`). # C: O(1)
pub(crate) fn ptr_line(e: &PtrError, elapsed: bool, capture: bool) -> String {
    let ctx = if elapsed { 'Q' } else { 'P' };
    let stream = capture as u32;
    match *e {
        PtrError::Unexpected { pos, new, old } => format!(
            "ALSA: PCM: [{ctx}] Unexpected hw_ptr: (stream={stream}, pos={pos}, new_hw_ptr={new}, old_hw_ptr={old})\n"),
        PtrError::Lost { delta, new, old } => format!(
            "ALSA: PCM: [{ctx}] Lost interrupts?: (stream={stream}, delta={delta}, new_hw_ptr={new}, old_hw_ptr={old})\n"),
        PtrError::Skipping { pos, delta, period, jdelta_ms, delta_ms, periods, old, new } => format!(
            "ALSA: PCM: [{ctx}] hw_ptr skipping: (pos={pos}, delta={delta}, period={period}, jdelta={jdelta_ms}/{delta_ms}/{periods}, hw_ptr={old}/{new})\n"),
    }
}

/// Emit the reports `level` asks for after one pointer update. # C: O(1)
pub(crate) fn report(level: u32, card: u32, device: u32, capture: bool, elapsed: bool, err: Option<PtrError>, xrun: bool) {
    if level & BASIC == 0 { return; }
    if let Some(e) = err { klog::write_raw_at(ptr_line(&e, elapsed, capture).as_bytes(), LOG_ERR); }
    if xrun { klog::write_raw_at(xrun_line(card, device, capture).as_bytes(), LOG_WARNING); }
}

#[cfg(test)]
#[path = "tests/pcm_debug.rs"]
mod tests;
