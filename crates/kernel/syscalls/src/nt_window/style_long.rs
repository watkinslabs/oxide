//! SetWindowLong(GWL_STYLE / GWL_EXSTYLE / GWLP_HWNDPARENT): the owner
//! transaction around the record edit. A style sends WM_STYLECHANGING, applies
//! the fixups (`ipc::win32_window::style_long_value` / `ex_style_long_value`),
//! commits, republishes a visibility or layering change and sends
//! WM_STYLECHANGED; the parent slot names the owner of a top-level window and
//! the parent of any other.
//!
//! Module manifest:
//! - this file — the claimed offsets and the style transaction against `Host`.
//! - `kernel.rs` — the live host and the parent-slot branch (target-gated).
//! - `tests/style_long.rs` — message order, record contents, fixups.
use ipc::win32_window::{ex_style_long_value, style_long_value, LongPtrError, GWLP_HWNDPARENT, GWL_EXSTYLE, GWL_STYLE};
use ipc::win32_window::styles::{WS_EX_LAYERED, WS_VISIBLE};

/// `STYLESTRUCT { styleOld, styleNew }`.
pub(crate) const STYLE_RECORD_BYTES: usize = 8;

/// The offsets this owner, not the record's scalar setter, answers. # C: O(1)
pub(crate) const fn claims(offset: i32) -> bool { matches!(offset, GWL_STYLE | GWL_EXSTYLE | GWLP_HWNDPARENT) }

/// The two sends of one style change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase { Changing, Changed }

/// The window as the transaction reads it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Window { pub style: u32, pub ex_style: u32, pub top_level: bool }

/// The window's own thread: no lock is held across `send`.
pub(crate) trait Host {
    fn window(&mut self) -> Option<Window>;
    /// The procedure call; the record is copied back from it.
    fn send(&mut self, phase: Phase, wparam: u64, record: &mut [u8; STYLE_RECORD_BYTES]);
    /// Store the fixed value, answering the previous one.
    fn commit(&mut self, ex: bool, value: u32) -> Option<u32>;
    fn republish(&mut self);
}

fn record(old: u32, new: u32) -> [u8; STYLE_RECORD_BYTES] {
    let mut bytes = [0u8; STYLE_RECORD_BYTES];
    bytes[..4].copy_from_slice(&old.to_le_bytes());
    bytes[4..].copy_from_slice(&new.to_le_bytes());
    bytes
}

/// One GWL_STYLE / GWL_EXSTYLE set, answering the previous value. A window
/// destroyed by its WM_STYLECHANGING answers zero with no error.
/// # C: O(1) plus the host's two sends
pub(crate) fn set_style(host: &mut impl Host, offset: i32, value: u32) -> Result<u64, LongPtrError> {
    let ex = offset == GWL_EXSTYLE;
    let wparam = offset as i64 as u64;
    let before = host.window().ok_or(LongPtrError::InvalidWindow)?;
    let mut changing = record(if ex { before.ex_style } else { before.style }, value);
    host.send(Phase::Changing, wparam, &mut changing);
    let requested = u32::from_le_bytes([changing[4], changing[5], changing[6], changing[7]]);
    let Some(now) = host.window() else { return Ok(0); };
    let new = if ex { ex_style_long_value(requested, now.ex_style, now.style) } else { style_long_value(requested, now.style, now.top_level) };
    let old = host.commit(ex, new).ok_or(LongPtrError::InvalidWindow)?;
    let flip = if ex { WS_EX_LAYERED } else { WS_VISIBLE };
    if (old ^ new) & flip != 0 { host.republish(); }
    let mut changed = record(old, new);
    host.send(Phase::Changed, wparam, &mut changed);
    Ok(u64::from(old))
}

#[cfg(target_os = "oxide-kernel")]
#[path = "style_long/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::set_for_current;

#[cfg(test)]
#[path = "tests/style_long.rs"]
mod tests;
