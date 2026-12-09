// vmmouse live glue: HAL backdoor transport, auxiliary-port init within the
// protocol probe, absolute-device installation and event reporting. Every
// protocol decision lives in `crate::vmmouse`.

use hal_x86_64::cpucaps::hypervisor::platform_type;
use hal_x86_64::vmware::{hypercall, HypercallRegs};

use super::ports::{aux_cmd, read_blocking};
use super::regs::AUX_RESET;
use crate::ps2_mouse::PSMOUSE_VENDOR;
use crate::vmmouse::{self, Backdoor, Event, Motion, Target};

/// Live backdoor port. Constructed only after `detect` proved the hypervisor
/// and the port answer, or by teardown of a device that did.
struct Port(());

impl Backdoor for Port {
    fn call(&mut self, cmd: u32, in1: u32) -> HypercallRegs {
        // SAFETY: `Port` exists only on a supported hypervisor (see `init`),
        // whose backdoor port answers this CPL=0 `in`.
        unsafe { hypercall(cmd, in1) }
    }
}

/// Detect the backdoor, reset the auxiliary device and switch it to absolute
/// mode. `None`: no vmmouse; the caller continues the standard PS/2 probe.
/// # SAFETY: caller exclusively owns the pre-IRQ i8042 auxiliary port.
/// # C: O(spin)
pub(super) unsafe fn init() -> Option<u32> {
    let hyper = platform_type();
    if !vmmouse::hypervisor_supported(hyper) { return None; }
    let model = vmmouse::detect(&mut Port(()), hyper)?;
    // SAFETY: caller owns the auxiliary port; reset reply is BAT then ID.
    unsafe {
        if aux_cmd(AUX_RESET) { let _ = read_blocking(); let _ = read_blocking(); }
    }
    vmmouse::enable(&mut Port(())).then_some(model)
}

/// Return the device to PS/2-only reporting. # C: O(1)
pub(super) fn disable() {
    let _ = vmmouse::disable(&mut Port(()));
}

const PLATFORM_ABS_ID: u32 = 0x8042_0003;
const BUS_I8042: u16 = 0x11;

/// Install the absolute companion device of the auxiliary port.
/// # C: O(KEY_CNT + ABS_CNT)
pub(super) fn install_abs_device(model: u32) -> Option<input::DeviceHandle> {
    let mut dev = input::VirtioInputDev::empty_platform_boxed(PLATFORM_ABS_ID);
    dev.ids.bustype = BUS_I8042;
    dev.ids.vendor = PSMOUSE_VENDOR;
    dev.ids.product = vmmouse::PRODUCT;
    dev.ids.version = model as u16;
    dev.name[..vmmouse::NAME.len()].copy_from_slice(vmmouse::NAME);
    dev.name_len = vmmouse::NAME.len();
    dev.name_present = true;
    dev.phys[..vmmouse::ABS_PHYS.len()].copy_from_slice(vmmouse::ABS_PHYS);
    dev.phys_len = vmmouse::ABS_PHYS.len();
    dev.phys_present = true;
    super::mouse::set_bit(&mut dev.ev_bits, input::EV_KEY);
    super::mouse::set_bit(&mut dev.ev_bits, input::EV_ABS);
    for code in [input::BTN_LEFT, input::BTN_RIGHT, input::BTN_MIDDLE] { super::mouse::set_bit(&mut dev.key_bits.bits, code); }
    for axis in [input::ABS_X, input::ABS_Y] {
        super::mouse::set_bit(&mut dev.abs_bits.bits, axis);
        dev.abs_info[usize::from(axis)] = Some(input::VirtioInputAbsInfo { min: 0, max: vmmouse::ABS_MAX, fuzz: 0, flat: 0, res: 0 });
    }
    input::install_and_publish_handle(dev)
}

fn report(rel: &input::DeviceHandle, abs: &input::DeviceHandle, event: Event) {
    match event.motion {
        Motion::Abs { x, y } => {
            let _ = abs.report(input::EV_ABS, input::ABS_X, x);
            let _ = abs.report(input::EV_ABS, input::ABS_Y, y);
        }
        Motion::Rel { dx, dy } => {
            let _ = rel.report(input::EV_REL, input::REL_X, dx);
            let _ = rel.report(input::EV_REL, input::REL_Y, dy);
        }
    }
    let _ = rel.report(input::EV_REL, input::REL_WHEEL, event.wheel);
    for (code, down) in [(input::BTN_LEFT, event.left), (input::BTN_RIGHT, event.right), (input::BTN_MIDDLE, event.middle)] {
        let dev = match vmmouse::button_target(abs.key_down(code), rel.key_down(code), event.motion) {
            Target::Abs => abs,
            Target::Rel => rel,
        };
        let _ = dev.report(input::EV_KEY, code, i32::from(down));
    }
    let _ = abs.report(input::EV_SYN, input::SYN_REPORT, 0);
    let _ = rel.report(input::EV_SYN, input::SYN_REPORT, 0);
}

/// Drain the backdoor queue announced by one completed PS/2 frame. A status
/// error or partial packet drops the frame; the next one retries.
/// # C: O(vmmouse::DRAIN_BUDGET)
pub(super) fn report_events(rel: &input::DeviceHandle, abs: &input::DeviceHandle) {
    let _ = vmmouse::drain(&mut Port(()), |event| report(rel, abs, event));
}
