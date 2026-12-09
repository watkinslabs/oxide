// PS/2 mouse packet decoding and input-core delivery. The i8042 controller
// routes auxiliary bytes here after status-byte classification; a vmmouse
// frame instead triggers the backdoor drain onto both devices.

use alloc::sync::Arc;
use hal_x86_64::X86IrqGate;

use sync::{Spinlock, TaskList as DriverLockClass};

use crate::ps2_mouse::{Assembler, Packet, PacketMode, AUX_PHYS, PSMOUSE_VENDOR};

const PLATFORM_MOUSE_ID: u32 = 0x8042_0002;
const BUS_I8042: u16 = 0x11;

pub(super) struct Mouse {
    handle: input::DeviceHandle,
    /// vmmouse absolute companion; its presence selects backdoor draining.
    abs: Option<input::DeviceHandle>,
    assembler: Spinlock<Assembler, DriverLockClass>,
}

static MOUSE: Spinlock<Option<Arc<Mouse>>, DriverLockClass> = Spinlock::new(None);

pub(super) fn set_bit(bits: &mut [u8], bit: u16) {
    let index = bit as usize / 8;
    if let Some(byte) = bits.get_mut(index) {
        *byte |= 1u8 << (bit as usize % 8);
    }
}

fn emit(packet: Packet, handle: &input::DeviceHandle) {
    let _ = handle.report(input::EV_REL, input::REL_X, i32::from(packet.dx));
    let _ = handle.report(input::EV_REL, input::REL_Y, i32::from(packet.dy));
    let _ = handle.report(input::EV_KEY, input::BTN_LEFT, i32::from(packet.left));
    let _ = handle.report(input::EV_KEY, input::BTN_RIGHT, i32::from(packet.right));
    let _ = handle.report(input::EV_KEY, input::BTN_MIDDLE, i32::from(packet.middle));
    if packet.wheel != 0 { let _ = handle.report(input::EV_REL, input::REL_WHEEL, i32::from(packet.wheel)); }
    if packet.hwheel != 0 { let _ = handle.report(input::EV_REL, REL_HWHEEL, i32::from(packet.hwheel)); }
    if let Some(side) = packet.side { let _ = handle.report(input::EV_KEY, BTN_SIDE, i32::from(side)); }
    if let Some(extra) = packet.extra { let _ = handle.report(input::EV_KEY, BTN_EXTRA, i32::from(extra)); }
    let _ = handle.report(input::EV_SYN, input::SYN_REPORT, 0);
}

/// Install the second i8042 port as one canonical relative input device, plus
/// the absolute companion when the vmmouse protocol was negotiated.
/// # C: O(KEY_CNT + ABS_CNT)
pub(super) fn install_device(mode: PacketMode, model: u32) -> bool {
    let mut dev = input::VirtioInputDev::empty_platform_boxed(PLATFORM_MOUSE_ID);
    let name = mode.name();
    dev.ids.bustype = BUS_I8042;
    dev.ids.vendor = PSMOUSE_VENDOR;
    dev.ids.product = mode.product();
    dev.ids.version = model as u16;
    dev.name[..name.len()].copy_from_slice(name);
    dev.name_len = name.len();
    dev.name_present = true;
    dev.phys[..AUX_PHYS.len()].copy_from_slice(AUX_PHYS);
    dev.phys_len = AUX_PHYS.len();
    dev.phys_present = true;
    set_bit(&mut dev.ev_bits, input::EV_KEY);
    set_bit(&mut dev.ev_bits, input::EV_REL);
    set_bit(&mut dev.key_bits.bits, input::BTN_LEFT);
    set_bit(&mut dev.key_bits.bits, input::BTN_RIGHT);
    // Bare-protocol detection assumes a third button; vmmouse reports
    // middle on its absolute device unless motion was relative.
    if mode != PacketMode::VmMouse { set_bit(&mut dev.key_bits.bits, input::BTN_MIDDLE); }
    set_bit(&mut dev.rel_bits.bits, input::REL_X);
    set_bit(&mut dev.rel_bits.bits, input::REL_Y);
    if mode != PacketMode::Bare { set_bit(&mut dev.rel_bits.bits, input::REL_WHEEL); }
    if mode == PacketMode::Explorer {
        set_bit(&mut dev.rel_bits.bits, REL_HWHEEL);
        set_bit(&mut dev.key_bits.bits, BTN_SIDE);
        set_bit(&mut dev.key_bits.bits, BTN_EXTRA);
    }
    let Some(handle) = input::install_and_publish_handle(dev) else { return false; };
    let abs = if mode == PacketMode::VmMouse {
        let Some(abs) = super::vmmouse::install_abs_device(model) else {
            withdraw(&handle);
            return false;
        };
        Some(abs)
    } else {
        None
    };
    let mouse = Arc::new(Mouse { handle, abs, assembler: Spinlock::new(Assembler::new(mode)) });
    *MOUSE.lock_irqsave::<X86IrqGate>() = Some(mouse);
    true
}

const REL_HWHEEL: u16 = 0x06;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;

/// Remove the canonical mouse object and invalidate IRQ delivery first.
/// # C: O(N_devices + KEY_CNT)
pub(super) fn remove_device() {
    let mouse = MOUSE.lock_irqsave::<X86IrqGate>().take();
    if let Some(mouse) = mouse {
        if let Some(abs) = &mouse.abs { withdraw(abs); }
        withdraw(&mouse.handle);
    }
}

fn withdraw(handle: &input::DeviceHandle) {
    handle.disconnect();
    let _ = handle.unpublish_evdev();
    let _ = handle.remove();
}

/// Retain the packet assembler and input installation for this IRQ drain. # C: O(1)
pub(super) fn handle() -> Option<Arc<Mouse>> { MOUSE.lock_irqsave::<X86IrqGate>().clone() }

/// Feed one status-classified auxiliary byte from either i8042 legacy IRQ.
/// # C: O(1)
pub(super) fn handle_aux_byte(mouse: &Mouse, byte: u8) {
    let packet = mouse.assembler.lock_irqsave::<X86IrqGate>().push(byte);
    let Some(packet) = packet else { return; };
    match &mouse.abs {
        Some(abs) => super::vmmouse::report_events(&mouse.handle, abs),
        None => emit(packet, &mouse.handle),
    }
}
