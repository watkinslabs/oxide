// Module manifest — the VT keyboard (an input-core handler):
// - `handler`: device match, event entry, keyboard-mode gating, system keys.
// - `keymap`: layout tables, modifier state, keycode -> byte translation.
// - `raw`: K_RAW / K_MEDIUMRAW encodings.
// - `console`: deferred VT switch, scrollback and unblank (process context).
// - `sink`: foreground-VT tty byte sink and DECCKM query.
// - `irq`: arch IRQ gate for state shared with the IRQ-context fan-out.

mod console;
mod handler;
mod irq;
pub mod keymap;
mod raw;
mod sink;

pub use handler::{kbd_event, kbd_keycode, kbd_match, register, KBD_HANDLER};

#[cfg(test)]
mod tests;
