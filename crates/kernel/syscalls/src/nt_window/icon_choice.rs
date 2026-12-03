//! Which icon of one kind a display is handed (`31gd§Icons`): the icon given,
//! else the window's WM_GETICON answer, else its class icon; the large kind
//! finally the stock window logo, the small kind nothing. Each later source is
//! consulted only when every earlier one names no usable icon.

use ipc::win32_window::ICON_BIG;

/// # C: O(1) plus the sources consulted
pub(crate) fn resolve(kind: u64, own: u64, valid: impl Fn(u64) -> bool, answered: impl FnOnce() -> u64,
    class: impl FnOnce() -> u64, logo: impl FnOnce() -> u64) -> u64 {
    if valid(own) { return own; }
    let answered = answered();
    if valid(answered) { return answered; }
    let class = class();
    if valid(class) { return class; }
    if kind != ICON_BIG { return 0; }
    let logo = logo();
    if valid(logo) { logo } else { 0 }
}

#[cfg(test)]
#[path = "tests/icon_choice.rs"]
mod tests;
