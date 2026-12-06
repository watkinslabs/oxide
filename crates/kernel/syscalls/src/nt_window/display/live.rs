//! Live display and DPI routing over the primary display and the process's
//! DPI awareness context.
use super::devmode::*;
use super::devices;
use super::config;
use super::raw::*;
use crate::nt_window::{rect_query, GUI};
use alloc::sync::Arc;
use ipc::win32_window::{WindowId, WindowRect};

/// The one monitor handle the display owner reports.
const PRIMARY_MONITOR: u64 = 1;
/// Colour depth of the composed desktop surface.
const DESKTOP_BITS_PER_PEL: u32 = 32;
/// Right-to-left process layout is the only bit the layout query carries.
const LAYOUT_RTL: u32 = 0x0000_0001;

/// Route one display or DPI ordinal. # C: O(1) plus the arm's own cost
pub(crate) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    let arg = |index: usize| args.get(index).copied().unwrap_or(0);
    match ordinal {
        IS_CHILD_WINDOW_DPI_MESSAGE_ENABLED => Some(0),
        GET_PROCESS_DEFAULT_LAYOUT => Some(get_layout(arg(0))),
        SET_PROCESS_DEFAULT_LAYOUT => Some(set_layout(arg(0) as u32)),
        GET_DPI_FOR_MONITOR => Some(dpi_for_monitor(arg(0), arg(1) as u32, arg(2), arg(3))),
        LOGICAL_TO_PHYSICAL_POINT => Some(convert_point(arg(0), arg(1), true)),
        PHYSICAL_TO_LOGICAL_POINT => Some(convert_point(arg(0), arg(1), false)),
        ENUM_DISPLAY_DEVICES => Some(enum_devices(arg(0), arg(1) as u32, arg(2), arg(3) as u32)),
        ENUM_DISPLAY_SETTINGS => Some(enum_settings(arg(1) as u32, arg(2))),
        ENUM_DISPLAY_MONITORS => Some(enum_monitors(arg(0), arg(1), arg(2), arg(3))),
        CHANGE_DISPLAY_SETTINGS => Some(change_settings(arg(1), arg(3) as u32)),
        GET_DISPLAY_CONFIG_BUFFER_SIZES => Some(config_buffer_sizes(arg(0) as u32, arg(1), arg(2))),
        QUERY_DISPLAY_CONFIG => Some(query_config(arg(0) as u32, [arg(1), arg(2), arg(3), arg(4), arg(5)])),
        DISPLAY_CONFIG_GET_DEVICE_INFO => Some(config_device_info(arg(0))),
        SYSTEM_PARAMETERS_INFO_FOR_DPI => Some(parameters_for_dpi(arg(0) as u32, arg(1) as u32, arg(2), arg(4) as u32)),
        _ => None,
    }
}

/// The primary display's current mode. # C: O(1)
fn primary_mode() -> DisplayMode {
    let dpi = drm::primary_system_dpi();
    let (width, height) = screen_size();
    DisplayMode { width: width.max(0) as u32, height: height.max(0) as u32, bits: DESKTOP_BITS_PER_PEL, frequency: drm::primary_refresh_hz(), dpi }
}

fn with_entry<R>(f: impl FnOnce(&mut crate::nt_window::GuiEntry) -> R) -> Option<R> {
    let cur = sched::live::current().filter(|cur| cur.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
    Some(f(&mut entries[index]))
}

fn get_layout(output: u64) -> u64 {
    if output == 0 { crate::nt_rtl::set_last_win32_error(ERROR_NOACCESS as u64); return 0; }
    let layout = with_entry(|entry| entry.process_layout).unwrap_or(0);
    if uaccess::put_user_u32(output, layout).is_err() { crate::nt_rtl::set_last_win32_error(ERROR_NOACCESS as u64); return 0; }
    1
}

fn set_layout(layout: u32) -> u64 {
    let _ = with_entry(|entry| entry.process_layout = layout & LAYOUT_RTL);
    1
}

/// The process DPI awareness the caller's context names. # C: O(1)
fn awareness() -> u32 {
    let stored = with_entry(|entry| entry.dpi_context).unwrap_or(0);
    let context = crate::nt_wine_window::dpi_context::get(stored, 0);
    context & 0x0f
}

fn dpi_for_monitor(monitor: u64, kind: u32, x: u64, y: u64) -> u64 {
    if kind > MDT_MAXIMUM { crate::nt_rtl::set_last_win32_error(ERROR_BAD_ARGUMENTS as u64); return 0; }
    if x == 0 || y == 0 { crate::nt_rtl::set_last_win32_error(ERROR_INVALID_ADDRESS as u64); return 0; }
    let _ = monitor;
    let system = drm::primary_system_dpi();
    let value = monitor_dpi(awareness(), system, system);
    if uaccess::put_user_u32(x, value).is_err() || uaccess::put_user_u32(y, value).is_err() { return 0; }
    1
}

/// Convert a point between the window's own DPI and the thread's, refusing a
/// point outside the window. # C: O(N_windows)
fn convert_point(hwnd: u64, point: u64, to_physical: bool) -> u64 {
    let Some(window) = u32::try_from(hwnd).ok().and_then(WindowId::from_raw) else { return 0; };
    if point == 0 { return 0; }
    let (Ok(x), Ok(y)) = (uaccess::get_user_u32(point), uaccess::get_user_u32(point + 4)) else { return 0; };
    let (x, y) = (x as i32, y as i32);
    let system = drm::primary_system_dpi();
    let thread = if awareness() == 0 { USER_DEFAULT_SCREEN_DPI } else { system };
    let (source, target) = if to_physical { (thread, system) } else { (system, thread) };
    let Some(rect) = rect_query::query_current(window.raw(), rect_query::RectKind::Window, source) else { return 0; };
    if !point_inside((x, y), rect) { return 0; }
    let mapped = rect_query::map_rect(WindowRect { left: x, top: y, right: x, bottom: y }, source, target);
    if uaccess::put_user_u32(point, mapped.left as u32).is_err() { return 0; }
    if uaccess::put_user_u32(point + 4, mapped.top as u32).is_err() { return 0; }
    1
}

/// `NtUserEnumDisplayDevices(device, index, info, flags)`: an NTSTATUS, so a
/// walk over `index` ends at the first index that names no device.
/// # C: O(record); # Sleeps: usercopy only
fn enum_devices(device: u64, index: u32, output: u64, flags: u32) -> u64 {
    let Some(name) = device_name(device) else { return devices::STATUS_UNSUCCESSFUL; };
    if output == 0 { return devices::STATUS_UNSUCCESSFUL; }
    let Ok(cb) = uaccess::get_user_u32(output) else { return devices::STATUS_UNSUCCESSFUL; };
    if cb == 0 { return devices::STATUS_UNSUCCESSFUL; }
    let Some(found) = devices::find(&name, index) else { return devices::STATUS_UNSUCCESSFUL; };
    let bytes = devices::record(found, flags);
    for (offset, len) in devices::covered_fields(cb) {
        if uaccess::copy_to_user(output + offset as u64, &bytes[offset..offset + len]).is_err() { return devices::STATUS_UNSUCCESSFUL; }
    }
    devices::STATUS_SUCCESS
}

/// The UTF-16 text of an optional `UNICODE_STRING`; absent or empty is the
/// empty name. `None` for an unreadable or over-long name. # C: O(name)
fn device_name(string: u64) -> Option<alloc::vec::Vec<u16>> {
    if string == 0 { return Some(alloc::vec::Vec::new()); }
    let length = uaccess::get_user_u16(string).ok()? as usize / 2;
    if length == 0 { return Some(alloc::vec::Vec::new()); }
    if length > devices::MAX_DEVICE_NAME_CHARS { return None; }
    let buffer = uaccess::get_user_u64(string + 8).ok()?;
    (0..length).map(|i| uaccess::get_user_u16(buffer + 2 * i as u64).ok()).collect()
}

/// The display produces exactly its current mode. `ENUM_CURRENT_SETTINGS` and
/// `ENUM_REGISTRY_SETTINGS` both name that mode. # C: O(1)
fn enum_settings(index: u32, output: u64) -> u64 {
    const ENUM_CURRENT_SETTINGS: u32 = u32::MAX;
    const ENUM_REGISTRY_SETTINGS: u32 = u32::MAX - 1;
    if !matches!(index, 0 | ENUM_CURRENT_SETTINGS | ENUM_REGISTRY_SETTINGS) {
        crate::nt_rtl::set_last_win32_error(ERROR_NO_MORE_FILES as u64);
        return 0;
    }
    if output == 0 { return 0; }
    let Ok(size) = uaccess::get_user_u16(output + DEVMODE_SIZE as u64) else { return 0; };
    let mut bytes = [0u8; DEVMODE_BYTES];
    let name: alloc::vec::Vec<u16> = devices::SOURCE_NAME.encode_utf16().collect();
    encode_mode(&mut bytes, &name, primary_mode());
    let length = (size as usize).min(DEVMODE_BYTES);
    if length <= DEVMODE_FIELDS { return 0; }
    if uaccess::copy_to_user(output, &bytes[..length]).is_err() { return 0; }
    1
}

/// The monitor-enumeration callback record: proc, monitor, hdc, RECT, lparam.
const ENUM_MONITOR_PARAMS: usize = 48;

/// Call the caller's enumeration procedure for each monitor that meets the
/// limit, through the client's monitor-enumeration callback; the first FALSE
/// (or a failed call) stops the walk and is the answer. # C: O(monitors); # Sleeps: yes
fn enum_monitors(hdc: u64, rect: u64, proc: u64, lparam: u64) -> u64 {
    if proc == 0 { return 0; }
    let (width, height) = screen_size();
    let monitor = WindowRect { left: 0, top: 0, right: width, bottom: height };
    if let Some(limit) = read_rect(rect) {
        if limit.left.max(monitor.left) >= limit.right.min(monitor.right)
            || limit.top.max(monitor.top) >= limit.bottom.min(monitor.bottom) { return 1; }
    }
    // proc, monitor, hdc, the monitor's rectangle, lparam.
    let mut params = [0u8; ENUM_MONITOR_PARAMS];
    params[0..8].copy_from_slice(&proc.to_le_bytes());
    params[8..16].copy_from_slice(&PRIMARY_MONITOR.to_le_bytes());
    params[16..24].copy_from_slice(&hdc.to_le_bytes());
    for (index, value) in [monitor.left, monitor.top, monitor.right, monitor.bottom].into_iter().enumerate() {
        params[24 + index * 4..28 + index * 4].copy_from_slice(&value.to_le_bytes());
    }
    params[40..48].copy_from_slice(&lparam.to_le_bytes());
    use crate::nt_user_callback::sync::{self, Entry};
    let Ok(reply) = sync::call(Entry::Dispatcher { id: crate::nt_user_callback::NT_USER_CALL_ENUM_DISPLAY_MONITOR }, &params) else { return 0; };
    if reply.status != 0 || reply.ret_len != 4 { return 0; }
    sync::read_reply(&reply, 4).map_or(0, |bytes| u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0))
}

/// Primary-monitor resolution from the canonical monitor snapshot. # C: O(monitors)
fn screen_size() -> (i32, i32) {
    crate::nt_wine_window::metrics::screen_size(crate::nt_compositor::monitors_current).unwrap_or((0, 0))
}

fn read_rect(address: u64) -> Option<WindowRect> {
    if address == 0 { return None; }
    let mut bytes = [0u8; 16];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    let field = |index: usize| i32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    Some(WindowRect { left: field(0), top: field(1), right: field(2), bottom: field(3) })
}

/// The display produces one mode; a request naming it succeeds and any other
/// request names a mode the display cannot produce. # C: O(1)
fn change_settings(devmode: u64, flags: u32) -> u64 {
    let current = primary_mode();
    if devmode == 0 { return DISP_CHANGE_SUCCESSFUL; }
    let mut bytes = [0u8; DEVMODE_BYTES];
    if uaccess::copy_from_user(&mut bytes, devmode).is_err() { return DISP_CHANGE_BADPARAM; }
    let requested = decode_mode(&bytes);
    if !mode_matches(requested, (current.width, current.height, current.bits, current.frequency)) { return DISP_CHANGE_BADMODE; }
    let _ = applies_mode(flags);
    DISP_CHANGE_SUCCESSFUL
}

/// The active display the configuration describes: the current mode on the
/// adapter the D3DKMT queries name. None while no mode is set. # C: O(1)
fn active_display() -> Option<config::Active> {
    let mode = primary_mode();
    (mode.width != 0 && mode.height != 0).then(|| config::Active { mode, luid: drm::primary_adapter_luid() })
}

/// `NtUserGetDisplayConfigBufferSizes(flags, paths, modes)`. # C: O(1); # Sleeps: usercopy only
fn config_buffer_sizes(flags: u32, paths: u64, modes: u64) -> u64 {
    if paths == 0 || modes == 0 { return config::ERROR_INVALID_PARAMETER as u64; }
    if uaccess::put_user_u32(paths, 0).is_err() { return config::ERROR_INVALID_PARAMETER as u64; }
    let (path_count, mode_count) = match config::buffer_sizes(flags, active_display().is_some()) { Ok(counts) => counts, Err(code) => return code as u64 };
    if uaccess::put_user_u32(paths, path_count).is_err() || uaccess::put_user_u32(modes, mode_count).is_err() { return config::ERROR_INVALID_PARAMETER as u64; }
    config::ERROR_SUCCESS as u64
}

/// `NtUserQueryDisplayConfig(flags, paths_count, paths, modes_count, modes,
/// topology)`. Counts and records are written only on success.
/// # C: O(1); # Sleeps: usercopy only
fn query_config(flags: u32, [paths_count, paths, modes_count, modes, topology]: [u64; 5]) -> u64 {
    if paths_count == 0 || modes_count == 0 { return config::ERROR_INVALID_PARAMETER as u64; }
    let (Ok(path_cap), Ok(mode_cap)) = (uaccess::get_user_u32(paths_count), uaccess::get_user_u32(modes_count)) else { return config::ERROR_INVALID_PARAMETER as u64; };
    let answer = config::query(flags, path_cap, mode_cap, topology != 0, active_display());
    if let Some(value) = answer.topology { if uaccess::put_user_u32(topology, value).is_err() { return config::ERROR_INVALID_PARAMETER as u64; } }
    if answer.status != config::ERROR_SUCCESS { return answer.status as u64; }
    if uaccess::copy_to_user(paths, &answer.paths).is_err() || uaccess::copy_to_user(modes, &answer.modes).is_err() { return config::ERROR_INVALID_PARAMETER as u64; }
    let written = ((answer.paths.len() / config::PATH_BYTES) as u32, (answer.modes.len() / config::MODE_BYTES) as u32);
    if uaccess::put_user_u32(paths_count, written.0).is_err() || uaccess::put_user_u32(modes_count, written.1).is_err() { return config::ERROR_INVALID_PARAMETER as u64; }
    config::ERROR_SUCCESS as u64
}

/// `NtUserDisplayConfigGetDeviceInfo(packet)`: an NTSTATUS. The packet is
/// read up to the size its header names (bounded by the largest answered
/// type) and the answered bytes are copied back. # C: O(1); # Sleeps: usercopy only
fn config_device_info(packet: u64) -> u64 {
    if packet == 0 { return config::STATUS_UNSUCCESSFUL as u64; }
    let Ok(size) = uaccess::get_user_u32(packet + 4) else { return config::STATUS_UNSUCCESSFUL as u64; };
    let length = (size as usize).clamp(config::HEADER_BYTES, config::MAX_PACKET_BYTES);
    let mut bytes = [0u8; config::MAX_PACKET_BYTES];
    if uaccess::copy_from_user(&mut bytes[..length], packet).is_err() { return config::STATUS_UNSUCCESSFUL as u64; }
    let (status, written) = config::device_info(&mut bytes[..length], size, active_display());
    if written != 0 && uaccess::copy_to_user(packet, &bytes[..written]).is_err() { return config::STATUS_UNSUCCESSFUL as u64; }
    status as u64
}

/// The DPI-scaled system parameters share the unscaled owner; only the
/// nonclient metrics record is scaled, by the ratio the caller names.
/// # C: O(1)
fn parameters_for_dpi(action: u32, value: u32, ptr: u64, dpi: u32) -> u64 {
    crate::nt_nonclient_raw::kernel::route_for_dpi(action, value, ptr, 0, dpi)
}
