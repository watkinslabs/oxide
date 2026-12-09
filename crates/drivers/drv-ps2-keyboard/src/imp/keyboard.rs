//! i8042 keyboard publication through the canonical evdev input owner.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use super::state::{KBD_ID, TRANSLATED};
use crate::atkbd::SET_2;
use crate::scancode::Decoder;
use hal_x86_64::X86IrqGate;
use sync::{Spinlock, TaskList};

const PLATFORM_KEYBOARD_ID: u32 = 0x8042_0001;
const BUS_I8042: u16 = 0x11;
/// evdev `id.vendor` of an AT keyboard.
const ATKBD_VENDOR: u16 = 0x0001;
/// evdev `id.product` of a translated AT keyboard (raw: the scancode set).
const ATKBD_PRODUCT_TRANSLATED: u16 = 1;
const NAME_TRANSLATED: &[u8] = b"AT Translated Set 2 keyboard";
const NAME_RAW: &[u8] = b"AT Raw Set 2 keyboard";
/// evdev `phys` of the device on the i8042 keyboard port.
const KBD_PHYS: &[u8] = b"isa0060/serio0/input0";

pub(super) struct Keyboard {
    handle: input::DeviceHandle,
    decoder: Spinlock<Decoder, TaskList>,
}

static KEYBOARD: Spinlock<Option<Arc<Keyboard>>, TaskList> = Spinlock::new(None);

fn set_bit(bits: &mut [u8], bit: u16) {
    let byte = bit as usize / 8;
    if let Some(slot) = bits.get_mut(byte) { *slot |= 1 << (bit as usize % 8); }
}

/// Publish the first i8042 port as one canonical keyboard input device. # C: O(KEY_CNT)
pub(super) fn install_device() -> bool {
    let translated = TRANSLATED.load(Ordering::Acquire);
    let name = if translated { NAME_TRANSLATED } else { NAME_RAW };
    let mut dev = input::VirtioInputDev::empty_platform_boxed(PLATFORM_KEYBOARD_ID);
    dev.ids.bustype = BUS_I8042;
    dev.ids.vendor = ATKBD_VENDOR;
    dev.ids.product = if translated { ATKBD_PRODUCT_TRANSLATED } else { u16::from(SET_2) };
    dev.ids.version = KBD_ID.load(Ordering::Acquire);
    dev.name[..name.len()].copy_from_slice(name);
    dev.name_len = name.len();
    dev.name_present = true;
    dev.phys[..KBD_PHYS.len()].copy_from_slice(KBD_PHYS);
    dev.phys_len = KBD_PHYS.len();
    dev.phys_present = true;
    set_bit(&mut dev.ev_bits, input::EV_KEY);
    for key in 1..input::KEY_CNT as u16 { set_bit(&mut dev.key_bits.bits, key); }
    let Some(handle) = input::install_and_publish_handle(dev) else { return false; };
    let keyboard = Arc::new(Keyboard { handle, decoder: Spinlock::new(Decoder::new(translated)) });
    *KEYBOARD.lock_irqsave::<X86IrqGate>() = Some(keyboard);
    true
}

/// Withdraw the first i8042 port from evdev before controller teardown. # C: O(N_devices)
pub(super) fn remove_device() {
    let handle = KEYBOARD.lock_irqsave::<X86IrqGate>().take();
    if let Some(keyboard) = handle {
        let handle = &keyboard.handle;
        handle.disconnect();
        let _ = handle.unpublish_evdev();
        let _ = handle.remove();
    }
}

/// Retain the keyboard installation before the controller IRQ reads its bytes. # C: O(1)
pub(super) fn handle() -> Option<Arc<Keyboard>> { KEYBOARD.lock_irqsave::<X86IrqGate>().clone() }

/// Report a decoded scancode through evdev as one synchronized input frame. # C: O(1)
pub(super) fn handle_byte(keyboard: &Keyboard, byte: u8) {
    let event = keyboard.decoder.lock_irqsave::<X86IrqGate>().decode_byte(byte);
    let Some((key, pressed)) = event else { return; };
    let handle = &keyboard.handle;
    let _ = handle.report(input::EV_KEY, key, i32::from(pressed));
    let _ = handle.report(input::EV_SYN, input::SYN_REPORT, 0);
}
