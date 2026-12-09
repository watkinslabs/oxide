//! AT keyboard connect sequence over a PS/2 command channel. Pure decision +
//! sequencing; the i8042 port I/O is behind `Ps2Dev`, so the exact command
//! stream is host-testable.
//!
//! Order: reset+BAT, GETID (fallback SETLEDS), deactivate, select set,
//! LEDs off + typematic, enable. Translation (controller CTR XLATE) owns the
//! set-2 → set-1 conversion, so a translated keyboard is never sent a
//! scancode-set command and stays in its power-on set 2.

/// Keyboard device commands (written to port 0x60).
pub(crate) const KBD_CMD_RESET: u8 = 0xFF; // → ACK, then BAT result
pub(crate) const KBD_CMD_GETID: u8 = 0xF2; // → ACK, then 2 ID bytes
pub(crate) const KBD_CMD_RESET_DIS: u8 = 0xF5; // defaults + stop scanning
pub(crate) const KBD_CMD_ENABLE: u8 = 0xF4;
pub(crate) const KBD_CMD_SETLEDS: u8 = 0xED; // + LED mask
pub(crate) const KBD_CMD_SETREP: u8 = 0xF3; // + typematic rate/delay
pub(crate) const KBD_CMD_SSCANSET: u8 = 0xF0; // + set number
/// Device replies.
pub(crate) const KBD_RET_ACK: u8 = 0xFA;
pub(crate) const KBD_RET_BAT: u8 = 0xAA;
/// LED mask with every LED off.
const LEDS_OFF: u8 = 0;
/// Typematic byte: fastest rate, shortest delay.
const TYPEMATIC_FASTEST: u8 = 0;
/// GETID reply bytes are preloaded with this invalid value.
const ID_UNSET: u8 = 0xA5;
/// ID assumed when GETID fails but SETLEDS is accepted (old AT keyboard).
pub(crate) const ID_NO_GETID: u16 = 0xABBA;
/// NCD Sun keyboard: set 3 only, unusable behind a translating controller.
pub(crate) const ID_NCD_SUN: u16 = 0xACA1;
/// First ID bytes that identify a keyboard (rather than e.g. a mouse).
const KEYBOARD_ID_BYTES: [u8; 6] = [0xAB, 0xAC, 0x2B, 0x5D, 0x60, 0x47];
/// Keyboard power-on / default scancode set.
pub(crate) const SET_2: u8 = 2;
pub(crate) const SET_3: u8 = 3;

/// One PS/2 device command transaction: command byte, parameter bytes (each
/// ACKed), then `resp.len()` reply bytes. Returns false on missing ACK/reply.
pub(crate) trait Ps2Dev {
    fn command(&mut self, cmd: u8, param: &[u8], resp: &mut [u8]) -> bool;
}

/// Identity and scancode set chosen for a connected keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KbdInfo { pub(crate) id: u16, pub(crate) set: u8 }

/// True iff `b` is a known keyboard GETID first byte. # C: O(1)
pub(crate) fn is_keyboard_id(b: u8) -> bool { KEYBOARD_ID_BYTES.contains(&b) }

/// Reset, identify and deactivate the keyboard. `None` = not a usable keyboard.
/// # C: O(1) device transactions
fn probe<D: Ps2Dev>(dev: &mut D, translated: bool) -> Option<u16> {
    // A failed reset is not fatal: GETID / SETLEDS below decide presence.
    let _ = dev.command(KBD_CMD_RESET, &[], &mut [0u8; 1]);
    let mut param = [ID_UNSET; 2];
    if !dev.command(KBD_CMD_GETID, &[], &mut param) {
        // No GETID: SETLEDS works on every keyboard and turns LEDs off.
        // This path keeps scanning untouched (no deactivate).
        if !dev.command(KBD_CMD_SETLEDS, &[LEDS_OFF], &mut []) { return None; }
        return Some(ID_NO_GETID);
    }
    if !is_keyboard_id(param[0]) { return None; }
    let id = (u16::from(param[0]) << 8) | u16::from(param[1]);
    if id == ID_NCD_SUN && translated { return None; }
    // Stop scanning so no keystroke disturbs the remaining configuration.
    let _ = dev.command(KBD_CMD_RESET_DIS, &[], &mut []);
    Some(id)
}

/// Scancode set selection with default policy (target set 2, no extra keys,
/// no terminal mode). Translated keyboards are never switched. # C: O(1)
pub(crate) fn select_set<D: Ps2Dev>(dev: &mut D, translated: bool, id: u16) -> u8 {
    if translated { return SET_2; }
    if id == ID_NCD_SUN {
        let _ = dev.command(KBD_CMD_SSCANSET, &[SET_3], &mut []);
        return SET_3;
    }
    SET_2
}

/// Full connect: probe, select set, LEDs off + fastest typematic, enable.
/// `translated` is the controller's CTR XLATE bit.
/// # C: O(1) device transactions
pub(crate) fn connect<D: Ps2Dev>(dev: &mut D, translated: bool) -> Option<KbdInfo> {
    let id = probe(dev, translated)?;
    let set = select_set(dev, translated, id);
    // Reset-state failures are tolerated: the keyboard still scans.
    if dev.command(KBD_CMD_SETLEDS, &[LEDS_OFF], &mut []) {
        let _ = dev.command(KBD_CMD_SETREP, &[TYPEMATIC_FASTEST], &mut []);
    }
    let _ = dev.command(KBD_CMD_ENABLE, &[], &mut []);
    Some(KbdInfo { id, set })
}

#[cfg(test)]
#[path = "tests/atkbd.rs"]
mod tests;
