use alloc::vec::Vec;
use ipc::win32_window::{WindowPlacement, WindowRect};
use syscall::{nt::{NtCall, NtService}, nt_compositor::Monitor, SyscallArgs};
use super::{codec::Context, policy::{self, Owner}};

const ERROR_INVALID_PARAMETER: u64 = 87;

struct Current;
impl Owner for Current {
    fn context(&mut self, hwnd: u64) -> Option<Context> { crate::nt_window::placement_context_for_current(hwnd) }
    fn placement(&mut self, hwnd: u64) -> Option<WindowPlacement> { crate::nt_window::show_window::refreshed_placement(hwnd) }
    fn store(&mut self, hwnd: u64, min: Option<(i32, i32)>, max: Option<(i32, i32)>, normal: Option<WindowRect>) -> bool {
        crate::nt_window::show_window::store_placement_for_current(hwnd, min, max, normal)
    }
    fn desktop(&mut self) -> Option<Vec<Monitor>> { crate::nt_compositor::monitors_current() }
    fn set_window_pos(&mut self, hwnd: u64, r: WindowRect, flags: u32) {
        let _ = crate::nt_wine_window::position::set(&[hwnd, 0, r.left as u32 as u64, r.top as u32 as u64,
            r.right.wrapping_sub(r.left) as u32 as u64, r.bottom.wrapping_sub(r.top) as u32 as u64, flags as u64]);
    }
    fn show(&mut self, hwnd: u64, command: u32) { let _ = crate::nt_window::show_window::show_for_current(hwnd, command); }
    fn iconic(&mut self, hwnd: u64) -> bool { self.context(hwnd).is_some_and(|c| c.style & super::codec::WS_MINIMIZE != 0) }
    fn set_restore_max(&mut self, hwnd: u64) { crate::nt_window::show_window::set_restore_max_for_current(hwnd); }
    fn invalid_parameter(&mut self) {
        let _ = crate::nt_rtl::dispatch(NtCall { service: NtService::RtlSetLastWin32Error,
            args: SyscallArgs { a0: ERROR_INVALID_PARAMETER, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 } });
    }
}

/// Raw ordinal 0x15a6, argc=2; BOOL, never a native status word. # C: O(monitors + GUI operations)
pub(crate) fn set(hwnd: u64, pointer: u64) -> u64 {
    policy::read_apply(&mut Current, hwnd, pointer, |bytes, address| uaccess::copy_from_user(bytes, address).is_ok())
}

/// Raw ordinal 0x1463 writes exact layout and returns TRUE after successful copyout. # C: O(monitors)
pub(crate) fn get(hwnd: u64, pointer: u64) -> u64 {
    policy::read_query(&mut Current, hwnd, pointer,
        |bytes, address| uaccess::copy_from_user(bytes, address).is_ok(),
        |address, bytes| uaccess::copy_to_user(address, bytes).is_ok())
}

/// The placement behind the internal-position query, in screen coordinates:
/// it answers the show command and carries the normal rectangle and
/// minimized point. # C: O(monitors)
pub(crate) fn record(hwnd: u64) -> Option<super::codec::Placement> { policy::window_placement(&mut Current, hwnd) }

/// SetInternalWindowPos: the show command with an optional normal rectangle
/// and minimized point. # C: O(monitors + GUI operations)
pub(crate) fn apply_internal(hwnd: u64, command: u32, rect: Option<WindowRect>, min: Option<(i32, i32)>) {
    policy::set_internal(&mut Current, hwnd, command, rect, min)
}
