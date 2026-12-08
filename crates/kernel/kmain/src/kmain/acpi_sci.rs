//! x86 FADT SCI interrupt bridge.

use hal_x86_64::X86IrqGate;
use sync::{Spinlock, TaskList};

/// Fixed-hardware ACPI buttons: one input device per button, as the ACPI
/// button driver publishes for `LNXPWRBN`/`LNXSLPBN`.
struct FixedButton { event: u8, key: u16, wakeup: bool, platform_id: u32, product: u16,
    name: &'static [u8], phys: &'static [u8], handler: fn() }

/// Button input `id.product`: the ACPI button type.
const BUTTON_TYPE_POWER: u16 = 1;
const BUTTON_TYPE_SLEEP: u16 = 3;
const POWER_PLATFORM_ID: u32 = 0xAC01_0001;
const SLEEP_PLATFORM_ID: u32 = 0xAC01_0003;
const POWER_SLOT: usize = 0;
const SLEEP_SLOT: usize = 1;
const BUTTON_SLOTS: usize = 2;

const BUTTONS: [FixedButton; BUTTON_SLOTS] = [
    FixedButton { event: firmware::acpi::events::PM1_POWER_BUTTON, key: input::KEY_POWER, wakeup: true,
        platform_id: POWER_PLATFORM_ID, product: BUTTON_TYPE_POWER, name: b"Power Button",
        phys: b"LNXPWRBN/button/input0", handler: power_button },
    FixedButton { event: firmware::acpi::events::PM1_SLEEP_BUTTON, key: input::KEY_SLEEP, wakeup: false,
        platform_id: SLEEP_PLATFORM_ID, product: BUTTON_TYPE_SLEEP, name: b"Sleep Button",
        phys: b"LNXSLPBN/button/input0", handler: sleep_button },
];

static FIXED_BUTTONS: Spinlock<[Option<input::DeviceHandle>; BUTTON_SLOTS], TaskList> =
    Spinlock::new([None, None]);

/// Publish an input device for each button the FADT declares as fixed
/// hardware and install it as that PM1 event's owner before the SCI enables
/// it. # C: O(buttons)
pub(crate) fn install_fixed_events() {
    for (slot, button) in BUTTONS.iter().enumerate() {
        if !firmware::acpi::events::fixed_event_published(button.event) { continue; }
        let mut dev = input::VirtioInputDev::empty_platform_boxed(button.platform_id);
        dev.name[..button.name.len()].copy_from_slice(button.name);
        dev.name_len = button.name.len();
        dev.name_present = true;
        dev.phys[..button.phys.len()].copy_from_slice(button.phys);
        dev.phys_len = button.phys.len();
        dev.phys_present = true;
        dev.ids.bustype = input::BUS_HOST;
        dev.ids.product = button.product;
        dev.ev_bits[input::EV_KEY as usize / 8] |= 1 << (input::EV_KEY % 8);
        dev.key_bits.bits[button.key as usize / 8] |= 1 << (button.key % 8);
        if button.wakeup { dev.key_bits.bits[input::KEY_WAKEUP as usize / 8] |= 1 << (input::KEY_WAKEUP % 8); }
        let Some(handle) = input::install_and_publish_handle(dev) else { continue; };
        FIXED_BUTTONS.lock_irqsave::<X86IrqGate>()[slot] = Some(handle);
        let _ = firmware::acpi::events::register_fixed_event(button.event, button.handler);
    }
}

fn power_button() { queue_button(POWER_SLOT); }
fn sleep_button() { queue_button(SLEEP_SLOT); }

/// SCI hard half: defer the key report to process context.
fn queue_button(slot: usize) {
    let _ = sched::live::workqueue::queue_work(emit_button, slot);
}

/// Report one press and release, as a fixed-button notification does.
fn emit_button(slot: usize) {
    let Some(button) = BUTTONS.get(slot) else { return; };
    let handle = FIXED_BUTTONS.lock_irqsave::<X86IrqGate>().get(slot).cloned().flatten();
    let Some(handle) = handle else { return; };
    for value in [1, 0] {
        let _ = handle.report(input::EV_KEY, button.key, value);
        let _ = handle.report(input::EV_SYN, input::SYN_REPORT, 0);
    }
}

/// Route the FADT SCI through its MADT override and the owning I/O APIC.
/// # C: O(1)
pub fn install(interrupt: u16) -> bool {
    let Some(vector) = arch_irq::alloc_x86_vector() else { return false; };
    if arch_irq::register_irq_line_handler(u32::from(vector), irq).is_err() {
        let _ = arch_irq::free_x86_vector(vector);
        return false;
    }
    let (gsi, level, active_low) = match u8::try_from(interrupt) {
        Ok(source) if source < 16 => {
            let gsi = firmware::legacy_irq_gsi(source).unwrap_or(u32::from(source));
            let flags = firmware::legacy_irq_flags(source).unwrap_or(0);
            let (level, active_low) = firmware::acpi_sci_characteristics(flags);
            (gsi, level, active_low)
        }
        _ => (u32::from(interrupt), true, true),
    };
    // SAFETY: PCI boot mapped every MADT I/O APIC before this provider phase;
    // the line handler owns `vector` before the level source is unmasked.
    if unsafe { arch_irq::program_x86_intx_gsi(gsi, vector,
        arch_irq::lapic::local_apic_id(), level, active_low) }
        && arch_irq::irq_set_irq_wake(u32::from(vector), true).is_ok() { return true; }
    let _ = arch_irq::free_irq_line_handler(u32::from(vector));
    let _ = arch_irq::free_x86_vector(vector);
    false
}

/// Dispatch one SCI delivery through the firmware event owner.
/// # C: O(GPE register bytes) # Ctx: hard IRQ
pub(crate) fn irq(_vector: u32) -> arch_irq::IrqReport {
    let ret = if firmware::acpi::events::handle_sci_irq() { arch_irq::IrqRet::Handled }
        else { arch_irq::IrqRet::NotMine };
    arch_irq::IrqReport::hard(ret)
}
