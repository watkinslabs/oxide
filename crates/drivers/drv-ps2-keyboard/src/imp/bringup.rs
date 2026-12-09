// Controller + keyboard bring-up, IRQ-bit policy, and the teardown/quiesce
// sequences that hand the i8042 back.

use core::sync::atomic::Ordering;

use super::ports::*;
use super::regs::*;
use super::state::*;
use crate::atkbd::{connect, Ps2Dev, KBD_CMD_RESET_DIS, SET_2};
use crate::ps2_mouse::PacketMode;

/// Inner bring-up. Returns true iff the keyboard answered the self-test
/// + reset handshake.
///
/// Sequence:
///   1. disable both ports (stop traffic during config)
///   2. flush the stale output buffer
///   3. read config byte; clear both port IRQs, keep firmware's XLATE bit
///      (on: keyboard set 2 arrives translated to set 1; off: raw set 2)
///   4. controller self-test (0xAA → 0x55)
///   5. enable keyboard port (0xAE) + port-1 interface test (0xAB → 0)
///   6. AT keyboard connect (`atkbd::connect`): reset, GETID, deactivate,
///      set selection (never under XLATE), LEDs/typematic, enable scanning
/// A non-responding controller (no QEMU PS/2, real serial-only box)
/// leaves PRESENT=false and the platform device unbound.
///
/// # SAFETY: post-LAPIC boot, single-CPU, IRQs masked. Performs CPL=0
/// port I/O to the i8042 controller; no other path touches 0x60/0x64.
/// # C: O(spin) bounded by the controller's response latency.
pub(super) unsafe fn bringup() -> bool {
    AUX_PRESENT.store(false, Ordering::Release);
    set_aux_mode(PacketMode::Bare);
    AUX_MODEL.store(0, Ordering::Release);
    AUX_IRQ_ENABLED.store(false, Ordering::Release);
    // SAFETY: bounded CPL=0 port I/O to the i8042 in the documented order; single-CPU boot, no concurrent accessor.
    unsafe {
        write_cmd(CMD_DISABLE_PORT1);
        write_cmd(CMD_DISABLE_PORT2);
        flush_output();

        // Config byte: keep port IRQs masked while command handshakes run.
        // XLATE stays as firmware left it and decides the decoder's stream.
        write_cmd(CMD_READ_CONFIG);
        let mut cfg = match read_blocking() {
            Some(c) => c,
            None => return false,
        };
        cfg &= !(CFG_PORT1_IRQ | CFG_PORT2_IRQ);
        let translated = cfg & CFG_PORT1_TRANSLATE != 0;
        write_cmd(CMD_WRITE_CONFIG);
        write_data(cfg);

        // Controller self-test.
        write_cmd(CMD_SELF_TEST);
        if read_blocking() != Some(SELF_TEST_PASS) {
            return false;
        }
        // Re-write the config byte: the self-test can reset it.
        write_cmd(CMD_WRITE_CONFIG);
        write_data(cfg);

        // Enable keyboard port + interface test.
        write_cmd(CMD_ENABLE_PORT1);
        write_cmd(CMD_TEST_PORT1);
        // A 0x00 = pass; tolerate a missing reply on lenient emulators.
        let _ = read_blocking();
        flush_output();

        // The auxiliary port is owned by this same controller, not by a
        // second independent driver. Verify it before enabling mouse traffic;
        // a missing port remains non-fatal for keyboard-only hardware.
        write_cmd(CMD_ENABLE_PORT2);
        write_cmd(CMD_TEST_PORT2);
        let aux_port_works = matches!(read_blocking(), Some(0));
        flush_output();

        // The decoder handles sets 1 (translated) and 2; a set-3 keyboard
        // is left unbound.
        let kbd = &mut KbdPort::new();
        let Some(info) = connect(kbd, translated) else { return false; };
        if info.set != SET_2 { return false; }
        TRANSLATED.store(translated, Ordering::Release);
        KBD_ID.store(info.id, Ordering::Release);
        if aux_port_works {
            if let Some(mode) = init_aux_mouse() {
                set_aux_mode(mode);
                AUX_PRESENT.store(true, Ordering::Release);
                if !aux_cmd(AUX_ENABLE_STREAM) { AUX_PRESENT.store(false, Ordering::Release); }
            }
        }
        flush_output();
        true
    }
}

/// Verify AUX reset/BAT before publication, then probe protocol extensions
/// in table order while IRQ delivery is masked: vmmouse first, then the
/// highest standard packet extension the device explicitly accepts. # SAFETY: caller exclusively owns the disabled auxiliary port
/// during controller bring-up. # C: O(spin)
unsafe fn init_aux_mouse() -> Option<PacketMode> {
    // SAFETY: caller owns the pre-IRQ i8042 auxiliary port exclusively.
    if !unsafe { aux_cmd(AUX_RESET) } { return None; }
    // Reset is the mouse-presence proof: a controller port-test only proves
    // the controller's second channel, not that a mouse is attached.
    // SAFETY: the reset response is owned by this command transaction.
    if unsafe { read_blocking() } != Some(AUX_BAT_OK) { return None; }
    // SAFETY: the reset device-ID is the next byte in the same transaction.
    match unsafe { read_blocking() } {
        Some(AUX_BARE_ID | AUX_WHEEL_ID | AUX_EXPLORER_ID) => {}
        _ => return None,
    }
    // SAFETY: the same pre-IRQ ownership covers the vmmouse reset/enable.
    if let Some(model) = unsafe { super::vmmouse::init() } {
        AUX_MODEL.store(model, Ordering::Release);
        return Some(PacketMode::VmMouse);
    }
    for rate in AUX_WHEEL_RATE_SEQUENCE {
        // SAFETY: caller owns the pre-IRQ i8042 auxiliary port exclusively.
        if !unsafe { aux_cmd(AUX_SET_SAMPLE_RATE) } || !unsafe { aux_cmd(rate) } { return Some(PacketMode::Bare); }
    }
    // SAFETY: the same pre-IRQ ownership serializes the device-ID reply.
    if !unsafe { aux_cmd(AUX_GET_ID) } || unsafe { read_blocking() } != Some(AUX_WHEEL_ID) {
        return Some(PacketMode::Bare);
    }
    for rate in AUX_EXPLORER_RATE_SEQUENCE {
        // SAFETY: caller owns the pre-IRQ i8042 auxiliary port exclusively.
        if !unsafe { aux_cmd(AUX_SET_SAMPLE_RATE) } || !unsafe { aux_cmd(rate) } { return Some(PacketMode::Wheel); }
    }
    // SAFETY: the same pre-IRQ ownership serializes the device-ID reply.
    if unsafe { aux_cmd(AUX_GET_ID) } && unsafe { read_blocking() } == Some(AUX_EXPLORER_ID) {
        Some(PacketMode::Explorer)
    } else {
        Some(PacketMode::Wheel)
    }
}

/// Enable or disable the controller's port-1 IRQ bit while preserving the
/// remaining command-byte bits (including XLATE). # C: O(spin)
pub(super) unsafe fn set_controller_irq(enable: bool) -> bool {
    // SAFETY: bounded CPL=0 i8042 command-byte read/modify/write.
    unsafe {
        write_cmd(CMD_READ_CONFIG);
        let mut cfg = match read_blocking() {
            Some(c) => c,
            None => return false,
        };
        if enable {
            cfg |= CFG_PORT1_IRQ;
        } else {
            cfg &= !CFG_PORT1_IRQ;
        }
        write_cmd(CMD_WRITE_CONFIG);
        write_data(cfg);
        true
    }
}

/// Enable or disable the controller's auxiliary-port IRQ bit independently
/// from keyboard delivery. The IRQ12 vector and input sink must already exist.
/// # C: O(spin)
pub(super) unsafe fn set_controller_aux_irq(enable: bool) -> bool {
    // SAFETY: bounded CPL=0 i8042 command-byte read/modify/write.
    unsafe {
        write_cmd(CMD_READ_CONFIG);
        let mut cfg = match read_blocking() {
            Some(c) => c,
            None => return false,
        };
        if enable {
            cfg |= CFG_PORT2_IRQ;
        } else {
            cfg &= !CFG_PORT2_IRQ;
        }
        write_cmd(CMD_WRITE_CONFIG);
        write_data(cfg);
        true
    }
}

/// Mask the owned I/O APIC pin, if one is still published. Idempotent: the
/// swap hands the pin to exactly one caller, so a concurrent teardown path
/// cannot mask a pin this driver no longer owns.
/// # C: O(1)
pub(super) fn take_and_mask_pin() {
    let pin = IRQ_PIN.swap(NO_IRQ_PIN, Ordering::AcqRel);
    if pin != NO_IRQ_PIN {
        // SAFETY: the I/O APIC was mapped and `set_base_va` published before
        // IRQ_PIN was stored, so a non-sentinel pin proves the register window
        // is live; the swap makes this caller the sole owner of that pin.
        unsafe { hal_x86_64::ioapic::mask(pin as u32); }
    }
}

/// Release the owned x86 vector, if one is still published. Idempotent for the
/// same reason as `take_and_mask_pin`. # C: O(1)
pub(super) fn take_and_free_vector() {
    let vec = IRQ_VEC.swap(NO_IRQ_VEC, Ordering::AcqRel);
    if vec != NO_IRQ_VEC {
        let _ = arch_irq::free_x86_vector(vec as u8);
    }
}

/// Mask the auxiliary I/O-APIC line once and surrender its published pin.
/// # C: O(1)
pub(super) fn take_and_mask_aux_pin() {
    let pin = AUX_IRQ_PIN.swap(NO_IRQ_PIN, Ordering::AcqRel);
    if pin != NO_IRQ_PIN {
        // SAFETY: a published pin follows I/O-APIC mapping and is exclusively
        // claimed by this swap before the redirection entry is masked.
        unsafe { hal_x86_64::ioapic::mask(pin as u32); }
    }
}

/// Free the auxiliary vector once after its I/O-APIC line is quiesced.
/// # C: O(1)
pub(super) fn take_and_free_aux_vector() {
    let vec = AUX_IRQ_VEC.swap(NO_IRQ_VEC, Ordering::AcqRel);
    if vec != NO_IRQ_VEC {
        let _ = arch_irq::free_x86_vector(vec as u8);
    }
}

/// Stop the keyboard and disable the controller port owned by this driver.
/// # SAFETY: CPL=0 i8042 port I/O; driver-core remove owns teardown.
/// # C: O(spin) bounded by controller response latency.
pub(super) unsafe fn bringdown() {
    IRQ_ENABLED.store(false, Ordering::Release);
    AUX_IRQ_ENABLED.store(false, Ordering::Release);
    // SAFETY: bounded CPL=0 port I/O to the i8042; no concurrent accessor.
    unsafe {
        let _ = set_controller_irq(false);
        let _ = set_controller_aux_irq(false);
        let _ = KbdPort::new().command(KBD_CMD_RESET_DIS, &[], &mut []);
        if AUX_PRESENT.load(Ordering::Acquire) {
            if aux_mode() == PacketMode::VmMouse { super::vmmouse::disable(); }
            let _ = aux_cmd(AUX_DISABLE_STREAM);
        }
        write_cmd(CMD_DISABLE_PORT1);
        write_cmd(CMD_DISABLE_PORT2);
        flush_output();
    }
    take_and_mask_pin();
    take_and_free_vector();
    take_and_mask_aux_pin();
    take_and_free_aux_vector();
    super::mouse::remove_device();
    super::keyboard::remove_device();
    AUX_PRESENT.store(false, Ordering::Release);
    set_aux_mode(PacketMode::Bare);
    AUX_MODEL.store(0, Ordering::Release);
    PRESENT.store(false, Ordering::Release);
}

/// Stop keyboard scan/IRQ delivery for terminal system shutdown while
/// keeping the bound platform device state intact.
/// # SAFETY: CPL=0 i8042 port I/O; driver-core shutdown owns quiesce.
/// # C: O(spin) bounded by controller response latency.
pub(super) unsafe fn shutdown_hw() {
    IRQ_ENABLED.store(false, Ordering::Release);
    AUX_IRQ_ENABLED.store(false, Ordering::Release);
    // SAFETY: bounded CPL=0 port I/O to the i8042; no concurrent accessor.
    unsafe {
        let _ = set_controller_irq(false);
        let _ = set_controller_aux_irq(false);
        let _ = KbdPort::new().command(KBD_CMD_RESET_DIS, &[], &mut []);
        if AUX_PRESENT.load(Ordering::Acquire) {
            if aux_mode() == PacketMode::VmMouse { super::vmmouse::disable(); }
            let _ = aux_cmd(AUX_DISABLE_STREAM);
        }
        flush_output();
    }
    // Shutdown keeps the device bound, so the pin stays owned and published —
    // mask in place rather than surrendering it like `bringdown` does.
    let pin = IRQ_PIN.load(Ordering::Acquire);
    if pin != NO_IRQ_PIN {
        // SAFETY: a non-sentinel IRQ_PIN is only ever published after the I/O
        // APIC window was mapped and its base VA installed, so the register
        // access below targets a live mapping.
        unsafe { hal_x86_64::ioapic::mask(pin as u32); }
    }
    let aux_pin = AUX_IRQ_PIN.load(Ordering::Acquire);
    if aux_pin != NO_IRQ_PIN {
        // SAFETY: auxiliary pin publication has the same mapped-I/O-APIC
        // ordering as IRQ1 and shutdown preserves the owned redirection.
        unsafe { hal_x86_64::ioapic::mask(aux_pin as u32); }
    }
}
