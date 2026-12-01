//! System metrics: canonical nonclient defaults, native font normalization and live desktop geometry.
extern crate alloc;

const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
use syscall::nt_compositor::Monitor;

const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;
const SM_CMONITORS: i32 = 80;

const SM_CYCAPTION: i32 = 4;
const SM_CXMIN: i32 = 28;
const SM_CYMIN: i32 = 29;
const SM_CXFRAME: i32 = 32;
const SM_CYFRAME: i32 = 33;
const SM_CXMINTRACK: i32 = 34;
const SM_CYMINTRACK: i32 = 35;
const SM_CXMINSPACING: i32 = 47;
const SM_CYMINSPACING: i32 = 48;
const SM_ARRANGE: i32 = 56;
const SM_CXMINIMIZED: i32 = 57;
const SM_CYMINIMIZED: i32 = 58;
const SM_CXMAXTRACK: i32 = 59;
const SM_CYMAXTRACK: i32 = 60;
const SM_CXMAXIMIZED: i32 = 61;
const SM_CYMAXIMIZED: i32 = 62;
/// Extra width and height a minimized window has beyond its icon width or caption.
const MINIMIZED_PAD: i32 = 6;
/// Slack the maximum tracking size allows beyond the virtual screen and two frames.
const MAX_TRACK_PAD: i32 = 4;

/// Minimized-window settings in pixels, as the minimized-metrics parameter quotes them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Minimized { pub width: i32, pub horz_gap: i32, pub vert_gap: i32, pub arrange: i32 }

/// Settings and desktop geometry retain their separate canonical owners.
/// # C: O(bindings + monitors)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn get(index: u64) -> u64 {
    route(index, ipc::win32_gdi::system_metric_default, crate::nt_native_gdi::begin_system_metric,
        crate::nt_compositor::monitors_current, minimized)
}

/// The live minimized-metrics settings at the profile resolution. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn minimized() -> Minimized {
    use ipc::win32_sysparams::table::slot;
    const DPI: u32 = 96;
    let p = ipc::win32_sysparams::parameters().lock();
    Minimized { width: p.pixels(slot::MIN_WIDTH, DPI), horz_gap: p.pixels(slot::MIN_HORZ_GAP, DPI),
        vert_gap: p.pixels(slot::MIN_VERT_GAP, DPI), arrange: p.pixels(slot::MIN_ARRANGE, DPI) }
}

/// Preserve callback return registers; never require a monitor for non-display settings.
/// Composite metrics resolve their operands through this same route.
/// # C: O(monitors) plus at most four canonical owner queries
pub(crate) fn route(index: u64, defaults: impl Fn(i32) -> Option<i32>, mut native: impl FnMut(u32) -> u64,
    mut snapshot: impl FnMut() -> Option<alloc::vec::Vec<Monitor>>, minimized: impl Fn() -> Minimized) -> u64 {
    resolve(index as i32, &defaults, &mut native, &mut snapshot, &minimized)
}

fn resolve(index: i32, defaults: &dyn Fn(i32) -> Option<i32>, native: &mut dyn FnMut(u32) -> u64,
    snapshot: &mut dyn FnMut() -> Option<alloc::vec::Vec<Monitor>>, minimized: &dyn Fn() -> Minimized) -> u64 {
    if let Some(value) = defaults(index) { return value as i64 as u64; }
    if syscall::nt_native_gdi::system_metric_needs_font(index as u32) { return native(index as u32); }
    let mut operand = |i: i32| resolve(i, defaults, native, snapshot, minimized) as i32;
    if let Some(value) = derived(index, &mut operand, minimized) { return value as i64 as u64; }
    query(index as i64 as u64, || snapshot())
}

/// Metrics composed from other metrics and the minimized-window settings.
/// # C: O(1) plus the operand queries
pub(crate) fn derived(index: i32, metric: &mut dyn FnMut(i32) -> i32, minimized: &dyn Fn() -> Minimized) -> Option<i32> {
    let twice = |value: i32| value.saturating_mul(2);
    Some(match index {
        SM_CYMIN => metric(SM_CYCAPTION).saturating_add(twice(metric(SM_CYFRAME))),
        SM_CXMINTRACK => metric(SM_CXMIN),
        SM_CYMINTRACK => metric(SM_CYMIN),
        SM_CXMAXTRACK => metric(SM_CXVIRTUALSCREEN).saturating_add(MAX_TRACK_PAD).saturating_add(twice(metric(SM_CXFRAME))),
        SM_CYMAXTRACK => metric(SM_CYVIRTUALSCREEN).saturating_add(MAX_TRACK_PAD).saturating_add(twice(metric(SM_CYFRAME))),
        SM_CXMAXIMIZED => metric(SM_CXSCREEN).saturating_add(twice(metric(SM_CXFRAME))),
        SM_CYMAXIMIZED => metric(SM_CYSCREEN).saturating_add(twice(metric(SM_CYCAPTION))),
        SM_CXMINIMIZED => minimized().width.saturating_add(MINIMIZED_PAD),
        SM_CXMINSPACING => metric(SM_CXMINIMIZED).saturating_add(minimized().horz_gap),
        SM_CYMINSPACING => metric(SM_CYMINIMIZED).saturating_add(minimized().vert_gap),
        SM_ARRANGE => minimized().arrange,
        _ => return None,
    })
}

/// The current backend publishes one connected X screen. Multiple monitor
/// records need an explicit primary identity; enumeration order is not one.
/// # C: O(1)
pub(super) fn primary(monitors: &[Monitor]) -> Option<Monitor> {
    match monitors { [monitor] => Some(*monitor), _ => None }
}

/// Primary-monitor resolution, the screen a device context reports as its own
/// resolution. # C: O(monitors)
pub(crate) fn screen_size(snapshot: impl FnOnce() -> Option<alloc::vec::Vec<Monitor>>) -> Option<(i32, i32)> {
    let monitors = snapshot()?;
    let primary = primary(&monitors);
    let width = from_snapshot(SM_CXSCREEN as i64 as u64, primary, &monitors) as i32;
    let height = from_snapshot(SM_CYSCREEN as i64 as u64, primary, &monitors) as i32;
    (width > 0 && height > 0).then_some((width, height))
}

/// A display device context spans the whole virtual screen, which is the
/// desktop resolution the reference reports for one. # C: O(monitors)
pub(super) fn virtual_screen_size(snapshot: impl FnOnce() -> Option<alloc::vec::Vec<Monitor>>) -> Option<(i32, i32)> {
    let monitors = snapshot()?;
    let primary = primary(&monitors);
    let width = from_snapshot(SM_CXVIRTUALSCREEN as i64 as u64, primary, &monitors) as i32;
    let height = from_snapshot(SM_CYVIRTUALSCREEN as i64 as u64, primary, &monitors) as i32;
    (width > 0 && height > 0).then_some((width, height))
}

/// Fetch on every call, including after desktop changes and disconnection.
/// # C: O(monitors) plus one snapshot query
pub(crate) fn query(index: u64, snapshot: impl FnOnce() -> Option<alloc::vec::Vec<Monitor>>) -> u64 {
    let Some(monitors) = snapshot() else { return 0; };
    from_snapshot(index, primary(&monitors), &monitors)
}

/// Consume a single connection-scoped desktop snapshot. Primary identity is
/// supplied by the bridge contract, not inferred from monitor enumeration.
/// # C: O(monitors)
pub(super) fn from_snapshot(index: u64, primary: Option<Monitor>, monitors: &[Monitor]) -> u64 {
    let index = index as i32;
    if monitors.is_empty() { return 0; }
    if index == SM_CXSCREEN || index == SM_CYSCREEN {
        let Some(primary) = primary.filter(|m| monitors.contains(m)) else { return 0; };
        return if index == SM_CXSCREEN { primary.monitor.width as u64 } else { primary.monitor.height as u64 };
    }
    if index == SM_CMONITORS { return monitors.len() as u64; }
    let mut left = i64::MAX; let mut top = i64::MAX;
    let mut right = i64::MIN; let mut bottom = i64::MIN;
    for m in monitors {
        let r = m.monitor;
        if r.validate().is_err() { return 0; }
        left = left.min(i64::from(r.x)); top = top.min(i64::from(r.y));
        right = right.max(i64::from(r.x) + i64::from(r.width));
        bottom = bottom.max(i64::from(r.y) + i64::from(r.height));
    }
    let value = match index { SM_XVIRTUALSCREEN => left, SM_YVIRTUALSCREEN => top,
        SM_CXVIRTUALSCREEN => right - left, SM_CYVIRTUALSCREEN => bottom - top, _ => return 0 };
    i32::try_from(value).map(|v| v as i64 as u64).unwrap_or(0)
}

#[cfg(test)]
#[path = "tests/desktop_metrics.rs"]
mod tests;

/// Virtual screen rectangle: the union of every monitor, which bounds the
/// cursor and every clip request. # C: O(monitors)
pub(crate) fn virtual_screen_rect(snapshot: impl FnOnce() -> Option<alloc::vec::Vec<Monitor>>) -> Option<ipc::win32_window::WindowRect> {
    let monitors = snapshot()?;
    let primary = primary(&monitors);
    let read = |index: i32| from_snapshot(index as i64 as u64, primary, &monitors) as i32;
    let (left, top) = (read(SM_XVIRTUALSCREEN), read(SM_YVIRTUALSCREEN));
    let (width, height) = (read(SM_CXVIRTUALSCREEN), read(SM_CYVIRTUALSCREEN));
    (width > 0 && height > 0).then_some(ipc::win32_window::WindowRect {
        left, top, right: left.saturating_add(width), bottom: top.saturating_add(height) })
}
