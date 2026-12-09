// Module manifest — the console keymap and its single state owner:
// - `uapi`: keysym encoding, table sizes, modifier groups, kbd flag bits.
// - `defkeymap`: compiled-in US keymap, function strings, compose table.
// - `kbd`: keymap tables, per-console `kbd_struct`, global shift/dead state.
// - `translate`: one key transition -> keysym -> handler (`kbd_keycode`).
// - `handlers`: per-keysym-type and special-function handlers.
// - `ioctl`: KD* table/mode/LED operations with their permission ladders.
// - `state`: the one locked `KbdState` instance and its entry points.

mod defkeymap;
mod handlers;
pub mod ioctl;
pub mod kbd;
mod state;
pub mod translate;
pub mod uapi;

pub use ioctl::{Caps, KbdErr, KbdResult};
pub use kbd::Diacr;
pub use state::{
    compute_shiftstate, console_of, event, kbd_mode, kdgetled, kdgkbdiacr, kdgkbdiacruc,
    kdgkbent, kdgkbled, kdgkbmeta, kdgkbsent, kdsetled, kdskbdiacr, kdskbent, kdskbled,
    kdskbmeta, kdskbmode, kdskbsent, reset_console, shift_state,
};
pub use translate::{Action, Ctx};

#[cfg(test)]
pub(crate) use state::reset_for_tests;

#[cfg(test)]
mod tests;
