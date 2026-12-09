// The VT keyboard: one input-core handler attached to every keyboard-capable
// device (virtio-input, PS/2, USB HID, module-registered drivers alike). It
// runs from the core's packet flush with the device event lock held and IRQs
// off, so it only records state and enqueues: text goes to the foreground
// VT's flip buffer (cooked by a kworker), VT switch/scroll/unblank go to the
// console callback, and the Ctrl-Alt-Del restart goes to the workqueue.
//
// Foreground keyboard mode (`KDSKBMODE`) and the keymap (`keymap`) decide
// every byte and console action; this file only gathers the per-event
// context and applies the action.

use super::keymap::{self, Action, Ctx};
use super::sink::{app_cursor, now_ms, put_queue};
use super::console;

const EV_KEY: u16 = input::EV_KEY;
const EV_SND: u16 = input::EV_SND;
const KEY_MAX: u16 = input::KEY_MAX;
const BTN_MISC: usize = 0x100;
const KEY_BRL_DOT1: usize = 0x1f1;
const KEY_BRL_DOT10: usize = 0x1fa;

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

/// One key transition through the foreground VT's keyboard mode and keymap;
/// a console action it produces runs after the keyboard lock is dropped.
/// # C: O(1)
pub fn kbd_keycode(keycode: u16, value: i32) {
    let Some(fg) = keymap::console_of(foreground()) else { return };
    let ctx = Ctx { fg, app_cursor: app_cursor(), native_focus: input::native_key_focus(), now_ms: now_ms() };
    if let Some(a) = keymap::event(&ctx, keycode, value, &mut put_queue) { action(a); }
}

fn action(a: Action) {
    match a {
        Action::Console(n) => console::want_console(n.saturating_add(1)),
        Action::LastConsole => console::want_console(crate::last_console()),
        Action::DecConsole => console::step_console(false),
        Action::IncConsole => console::step_console(true),
        Action::ScrollBack => console::scroll_half(true),
        Action::ScrollForw => console::scroll_half(false),
        Action::Boot => ctrl_alt_del(),
        Action::Break | Action::Hold | Action::Sak | Action::ShowRegs | Action::ShowMem
        | Action::ShowState | Action::SpawnCon => {}
    }
}

/// Ctrl-Alt-Delete follows the configured `C_A_D` policy: set -> deferred
/// restart on the workqueue; clear -> privileged SIGINT to init, which runs an
/// orderly shutdown. `reboot(2)` `CAD_ON`/`CAD_OFF` steer exactly this choice.
/// # C: O(N_tasks) to find init, else O(1).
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
