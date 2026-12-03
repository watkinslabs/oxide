//! One display key record into key messages. The record names a physical key
//! and the lock keys the display had on; the virtual key it is comes from the
//! keyboard layout of the thread the key reaches, which is also what turns
//! right Alt into Control+Alt on a layout with a level three. A lock key the
//! display toggled while the desktop did not see it is first brought in line
//! with a press and release of that key, as the display reported it.

use alloc::sync::Arc;
use ipc::win32_window::kbd_layout::{registry::resolve, KbdLayout, KeyStroke, Layouts};
use ipc::win32_window::{locale_layout, WindowId, WindowManager, WinMessage, DEFAULT_LOCALE};
use syscall::nt_compositor::{self as wire, keymap::{LOCKS, LOCK_CAPS, LOCK_NUM, LOCK_SCROLL}};
use super::super::key_message::{KEY_ALT, SysKeyLatch};
use super::{KEY_EXTENDED, KEY_PREVIOUS, KEY_RELEASE};

const VK_CAPITAL: u8 = 0x14;
const VK_NUMLOCK: u8 = 0x90;
const VK_SCROLL: u8 = 0x91;
const VK_LCONTROL: u8 = 0xa2;
const VK_RMENU: u8 = 0xa5;
/// Scan code of the left Control key the level-three key reports with.
const LCONTROL_SCAN: u16 = 0x1d;
/// Lock bit, its key, and the scan code that key reports.
const LOCK_KEYS: [(u32, u8, u16); 3] = [(LOCK_CAPS, VK_CAPITAL, 0x3a), (LOCK_NUM, VK_NUMLOCK, 0x145), (LOCK_SCROLL, VK_SCROLL, 0x46)];
const SCAN_EXTENDED: u16 = 0x100;

/// One decoded key record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct KeyRecord { pub scan: u32, pub pressed: bool, pub previous: bool, pub locks: u32 }

/// # C: O(1)
pub(super) fn decode(payload: &[u8]) -> Option<KeyRecord> {
    let scan = wire::u32_at(payload, 0).ok()?;
    let pressed = match wire::u32_at(payload, 4).ok()? { 0 => false, 1 => true, _ => return None };
    let modifiers = wire::u32_at(payload, 8).ok()?;
    let locks = wire::u32_at(payload, 12).ok()?;
    if scan >= wire::keymap::SCAN_LIMIT || scan & 0xff == 0 || modifiers & !KEY_PREVIOUS != 0 || locks & !LOCKS != 0 { return None; }
    Some(KeyRecord { scan, pressed, previous: modifiers & KEY_PREVIOUS != 0, locks })
}

/// The window a key from `id` reaches and the layout its thread types with:
/// the one it activated, else the display's, else the user locale's.
/// # C: O(N_windows + N_layouts)
pub(super) fn target_layout(state: &WindowManager, id: WindowId, layouts: Option<&Layouts>) -> (WindowId, Arc<KbdLayout>) {
    let target = state.keyboard_target(id);
    let default = layouts.map_or(locale_layout(DEFAULT_LOCALE), Layouts::active);
    let hkl = state.get(target).map_or(default, |record| state.keyboard_layout_or(record.owner_tid, default));
    (target, resolve(layouts, hkl))
}

/// The key one record names, as the receiving thread's layout sees it.
/// # C: O(N_windows + N_layouts)
pub(super) fn stroke(state: &WindowManager, id: WindowId, record: &KeyRecord, layouts: Option<&Layouts>) -> Option<KeyStroke> {
    target_layout(state, id, layouts).1.scan_to_key(record.scan, record.locks & LOCK_NUM != 0)
}

/// Queue one transition: the latch decides the message and the Alt context
/// bit. # C: O(N_windows + N_queues)
fn post(state: &mut WindowManager, keys: &mut SysKeyLatch, target: WindowId, key: KeyStroke, pressed: bool, previous: bool) -> bool {
    let decision = keys.key(key.vkey, pressed);
    let flags = 1 | (((key.scan & 0xff) as u32) << 16) | if key.scan & SCAN_EXTENDED != 0 { KEY_EXTENDED } else { 0 }
        | if previous { KEY_PREVIOUS } else { 0 } | if decision.alt_context { KEY_ALT } else { 0 }
        | if pressed { 0 } else { KEY_PREVIOUS | KEY_RELEASE };
    let posted = state.post_compositor_key(target, WinMessage { hwnd: Some(target), message: decision.message, wparam: key.vkey as u64, lparam: flags as i64 }).is_ok();
    super::super::position::dropdown_trace::key(target.raw() as u64, decision.message, key.vkey as u64, flags as u64, posted);
    posted
}

/// Every message one key record becomes, queued for the window its key
/// reaches. # C: O(N_windows + N_queues + N_layouts)
pub(super) fn apply(state: &mut WindowManager, keys: &mut SysKeyLatch, id: WindowId, record: &KeyRecord, layouts: Option<&Layouts>) -> bool {
    let (target, layout) = target_layout(state, id, layouts);
    let Some(key) = layout.scan_to_key(record.scan, record.locks & LOCK_NUM != 0) else { return false; };
    let toggles = state.async_keyboard_state();
    for (bit, vkey, scan) in LOCK_KEYS {
        if vkey == key.vkey || (toggles[vkey as usize] & 1 != 0) == (record.locks & bit != 0) { continue; }
        let lock = KeyStroke { vkey, scan };
        post(state, keys, target, lock, true, false);
        post(state, keys, target, lock, false, true);
    }
    if layout.altgr() && key.vkey == VK_RMENU {
        post(state, keys, target, KeyStroke { vkey: VK_LCONTROL, scan: LCONTROL_SCAN }, record.pressed, record.previous);
    }
    post(state, keys, target, key, record.pressed, record.previous)
}
