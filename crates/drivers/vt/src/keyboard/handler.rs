// The VT keyboard: one input-core handler attached to every keyboard-capable
// device (virtio-input, PS/2, USB HID, module-registered drivers alike). It
// runs from the core's packet flush with the device event lock held and IRQs
// off, so it only records state and enqueues: text goes to the foreground
// VT's flip buffer (cooked by a kworker), VT switch/scroll/unblank go to the
// console callback, and the Ctrl-Alt-Del restart goes to the workqueue.
//
// Foreground keyboard mode (`KDSKBMODE`) gates the output: `K_RAW` and
// `K_MEDIUMRAW` queue encoded transitions, `K_OFF` queues nothing, and all
// three keep only modifier tracking; `K_XLATE`/`K_UNICODE` run the controls
// and keymap translation.

use super::keymap::{self, Mods, Side};
use super::sink::{app_cursor, put_queue};
use super::{console, raw};
use crate::{K_MEDIUMRAW, K_OFF, K_RAW, K_XLATE};

const EV_KEY: u16 = input::EV_KEY;
const EV_SND: u16 = input::EV_SND;
const KEY_MAX: u16 = input::KEY_MAX;
const BTN_MISC: usize = 0x100;
const KEY_BRL_DOT1: usize = 0x1f1;
const KEY_BRL_DOT10: usize = 0x1fa;
const KEY_RELEASE: i32 = 0;
const KEY_AUTOREPEAT: i32 = 2;

// Modifier keycodes stay hard-wired so a broken keymap can never lock the
// user out of layout switching; the keymap file owns printable keycodes.
const KEY_LEFTCTRL:   u16 = 29;
const KEY_LEFTSHIFT:  u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_LEFTALT:    u16 = 56;
const KEY_CAPSLOCK:   u16 = 58;
const KEY_NUMLOCK:    u16 = 69;
const KEY_SCROLLLOCK: u16 = 70;
const KEY_RIGHTCTRL:  u16 = 97;
const KEY_RIGHTALT:   u16 = 100;
const KEY_LEFTMETA:   u16 = 125;
const KEY_RIGHTMETA:  u16 = 126;

const KEY_DELETE:   u16 = 111;
const KEY_PAGEUP:   u16 = 104;
const KEY_PAGEDOWN: u16 = 109;
const KEY_F1:       u16 = 59;
const KEY_F10:      u16 = 68;
const KEY_F11:      u16 = 87;
const KEY_F12:      u16 = 88;
const VT_F11: u8 = 11;
const VT_F12: u8 = 12;
const SCROLL_STEP: isize = 12;

/// The registered handler record.
pub static KBD_HANDLER: input::InputHandler =
    input::InputHandler { name: "kbd", matches: kbd_match, event: kbd_event };

/// Attach the VT keyboard to every matching input device. # C: O(1)
pub fn register() -> bool { input::register_handler(&KBD_HANDLER) }

fn bit(bits: &[u8], n: usize) -> bool { bits.get(n / 8).is_some_and(|b| b & (1 << (n % 8)) != 0) }

/// A device the VT keyboard attaches to: a sound-capable device, or one with
/// any keyboard key below `BTN_MISC` or a braille dot.
/// # C: O(BTN_MISC)
pub fn kbd_match(dev: &input::InputMetadata) -> bool {
    if bit(&dev.ev_bits, EV_SND as usize) { return true; }
    if !bit(&dev.ev_bits, EV_KEY as usize) { return false; }
    let keys = &dev.key_bits.bits;
    (0..BTN_MISC).any(|k| bit(keys, k)) || (KEY_BRL_DOT1..=KEY_BRL_DOT10).any(|k| bit(keys, k))
}

/// Input-core event entry. # C: O(1) # Ctx: hard IRQ or event lock, IRQs off # Sleeps: no
pub fn kbd_event(ev_type: u16, code: u16, value: i32) {
    if ev_type == EV_KEY && code <= KEY_MAX { kbd_keycode(code, value); }
    console::poke_blanked();
}

fn foreground() -> u8 { crate::active().max(1) }

/// One key transition through the foreground VT's keyboard mode.
/// # C: O(1)
pub fn kbd_keycode(keycode: u16, value: i32) {
    let down = value != KEY_RELEASE;
    let rep = value == KEY_AUTOREPEAT;
    let mode = crate::kb_mode(foreground()).unwrap_or(K_XLATE);
    if mode == K_RAW {
        let alt = keymap::mods().contains(Mods::ALT) || keymap::mods().contains(Mods::ALTGR);
        let _ = raw::emulate(keycode, down, alt, &mut put_queue);
    }
    if mode == K_MEDIUMRAW { raw::mediumraw(keycode, down, &mut put_queue); }
    if handle_modifier(keycode, down, rep) { return; }
    if matches!(mode, K_RAW | K_MEDIUMRAW | K_OFF) { return; }
    if handle_ctrl_alt_del(keycode, down)
        || handle_vt_switch(keycode, down)
        || handle_scroll(keycode, down)
        || !down
    { return; }
    // The NT desktop's sink owns text while installed; see `native_key_sink_installed`.
    if input::native_key_sink_installed() { return; }
    let out = keymap::translate_app(keycode, app_cursor());
    let out = if mode == K_XLATE { out.to_8bit() } else { out };
    out.for_each(put_queue);
}

/// Shift/Ctrl/Alt/Meta track every transition; lock keys toggle on a fresh
/// press only, never on autorepeat or release.
/// # C: O(1)
fn handle_modifier(keycode: u16, down: bool, rep: bool) -> bool {
    let toggle = |bit| { if down && !rep { keymap::toggle_lock(bit); } true };
    match keycode {
        KEY_LEFTSHIFT  => { keymap::set_side(Side::ShiftLeft,  down); true }
        KEY_RIGHTSHIFT => { keymap::set_side(Side::ShiftRight, down); true }
        KEY_LEFTCTRL   => { keymap::set_side(Side::CtrlLeft,   down); true }
        KEY_RIGHTCTRL  => { keymap::set_side(Side::CtrlRight,  down); true }
        KEY_LEFTALT    => { keymap::set_side(Side::AltLeft,    down); true }
        KEY_RIGHTALT   => { keymap::set_side(Side::AltRight,   down); true }
        KEY_LEFTMETA | KEY_RIGHTMETA => { keymap::set_mod(Mods::META, down); true }
        KEY_CAPSLOCK   => toggle(Mods::CAPS),
        KEY_NUMLOCK    => toggle(Mods::NUM),
        KEY_SCROLLLOCK => toggle(Mods::SCROLL),
        _ => false,
    }
}

fn ctrl_alt() -> bool { keymap::mods().contains(Mods::CTRL | Mods::ALT) }

/// Ctrl-Alt-F<n> requests VT n from the console callback. # C: O(1)
fn handle_vt_switch(keycode: u16, down: bool) -> bool {
    let vt = match keycode {
        KEY_F1..=KEY_F10 => (keycode - KEY_F1 + 1) as u8,
        KEY_F11 => VT_F11,
        KEY_F12 => VT_F12,
        _ => return false,
    };
    if !ctrl_alt() { return false; }
    if down { console::want_console(vt); }
    true
}

/// Ctrl-Alt-Delete follows the configured `C_A_D` policy: set -> deferred
/// restart on the workqueue; clear -> privileged SIGINT to init, which runs an
/// orderly shutdown. `reboot(2)` `CAD_ON`/`CAD_OFF` steer exactly this choice.
/// # C: O(N_tasks) to find init, else O(1).
fn handle_ctrl_alt_del(keycode: u16, down: bool) -> bool {
    if keycode != KEY_DELETE || !ctrl_alt() { return false; }
    // Consume the release too, so the keycode never reaches the ldisc.
    if down { ctrl_alt_del(); }
    true
}

#[cfg(target_os = "oxide-kernel")]
fn ctrl_alt_del() {
    match power::cad_action(power::cad_enabled()) {
        power::CadAction::Restart => { let _ = sched::live::workqueue::queue_work(deferred_cad, 0); }
        power::CadAction::SignalInit => {
            if let Some(init) = sched::live::initial_init_task() {
                // SEND_SIG_PRIV: init cannot ignore the Ctrl-Alt-Del request away.
                sched::live::send_sig_priv_group(&init, sched::Signum::Sigint as u32);
            }
        }
    }
}

#[cfg(not(target_os = "oxide-kernel"))]
fn ctrl_alt_del() {}

#[cfg(target_os = "oxide-kernel")]
fn deferred_cad(_arg: usize) {
    // SAFETY: deferred_cad runs on a kworker in process context, where the irreversible restart may quiesce devices.
    let _ = unsafe { power::terminal(power::TerminalCmd::Restart) };
}

/// Shift+PgUp / Shift+PgDn scroll the foreground VT scrollback. # C: O(1)
fn handle_scroll(keycode: u16, down: bool) -> bool {
    if keycode != KEY_PAGEUP && keycode != KEY_PAGEDOWN { return false; }
    if !keymap::mods().contains(Mods::SHIFT) { return false; }
    if down { console::scroll(if keycode == KEY_PAGEUP { SCROLL_STEP } else { -SCROLL_STEP }); }
    true
}
