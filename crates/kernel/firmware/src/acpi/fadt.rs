// FADT (`FACP`) decode + the reset-register decision it exists to answer.
//
// The parse is a pure byte-slice function so the offsets, the version
// gating and the reset-register admission ladder are all hosted-testable;
// `decode_fadt` is the thin unsafe shim that copies the firmware table out
// of the HHDM and publishes the derived action. Only what a consumer reads
// is published — a stored-but-unconsumed register block is the defect class
// this project bans, so the pm/sleep blocks stay in the parsed value and
// nothing latches them until a caller exists.

use crate::acpi::log::{alog_dec, alog_hex, alog_raw};
use crate::acpi::read::read_u32_le;
use sync::{Devices, Spinlock};

pub mod rtc;

/// Generic Address Structure: the 12-byte descriptor ACPI uses wherever a
/// register may live in port, MMIO or PCI-config space.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Gas {
    pub space_id: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_width: u8,
    pub address: u64,
}

/// Address-space ids a reset register is permitted to name.
pub const SPACE_SYSTEM_MEMORY: u8 = 0;
pub const SPACE_SYSTEM_IO: u8 = 1;
pub const SPACE_PCI_CONFIG: u8 = 2;

/// FADT flag bit 10: the RESET_REG field is meaningful.
pub const FADT_RESET_REGISTER: u32 = 1 << 10;
/// FADT flag bit 0: writeback and invalidate is available for deep C states.
pub const FADT_WBINVD: u32 = 1;
/// FADT flag bit 4: the power button is a control-method device, not PM1 fixed hardware.
pub const FADT_POWER_BUTTON: u32 = 1 << 4;
/// FADT flag bit 5: the sleep button is a control-method device, not PM1 fixed hardware.
pub const FADT_SLEEP_BUTTON: u32 = 1 << 5;
/// FADT flag: platform implements the reduced-hardware sleep register pair.
pub const FADT_HW_REDUCED: u32 = 1 << 20;

/// Smallest FADT that carries `flags` — anything shorter predates the
/// reset register entirely.
pub const FADT_V1_LEN: usize = 116;
/// Smallest FADT that carries `reset_register` + `reset_value`.
pub const FADT_V2_LEN: usize = 132;

// Field offsets. The table is packed, so these are byte positions, not
// naturally-aligned ones (`boot_flags` at 109 is the tell).
const OFF_REVISION: usize = 8;
const OFF_FACS32: usize = 36;
const OFF_DSDT32: usize = 40;
const OFF_SCI_INT: usize = 46;
const OFF_SMI_CMD: usize = 48;
const OFF_ACPI_ENABLE: usize = 52;
const OFF_ACPI_DISABLE: usize = 53;
const OFF_PM1A_EVT32: usize = 56;
const OFF_PM1B_EVT32: usize = 60;
const OFF_PM2_CNT32: usize = 72;
const OFF_PM_TIMER32: usize = 76;
const OFF_DAY_ALRM: usize = 106;
const OFF_MON_ALRM: usize = 107;
const OFF_CENTURY: usize = 108;
const OFF_GPE0_BLK32: usize = 80;
const OFF_GPE1_BLK32: usize = 84;
const OFF_PM1_EVT_LEN: usize = 88;
const OFF_PM2_CNT_LEN: usize = 90;
const OFF_PM_TIMER_LEN: usize = 91;
const OFF_GPE0_LEN: usize = 92;
const OFF_GPE1_LEN: usize = 93;
const OFF_GPE1_BASE: usize = 94;
const OFF_XFACS: usize = 132;
const OFF_XPM1A_EVT: usize = 148;
const OFF_XPM1B_EVT: usize = 160;
const OFF_FLAGS: usize = 112;
const OFF_RESET_REG: usize = 116;
const OFF_RESET_VALUE: usize = 128;
const OFF_ARM_BOOT_FLAGS: usize = 129;
const OFF_MINOR_REVISION: usize = 131;
const OFF_XDSDT: usize = 140;
const OFF_XPM1A_CNT: usize = 172;
const OFF_XPM1B_CNT: usize = 184;
const OFF_XPM2_CNT: usize = 196;
const OFF_XPM_TIMER: usize = 208;
const OFF_XGPE0_BLK: usize = 220;
const OFF_XGPE1_BLK: usize = 232;
const OFF_SLEEP_CONTROL: usize = 244;
const OFF_SLEEP_STATUS: usize = 256;
const OFF_PM1A_CNT32: usize = 64;
const OFF_PM1B_CNT32: usize = 68;
const OFF_PM1_CNT_LEN: usize = 89;
const GAS_LEN: usize = 12;

/// Parsed FADT. `revision` is the table header's, which is what gates the
/// reset register — the reference reads the header revision, not a minor one.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Fadt {
    pub revision: u8,
    pub minor_revision: u8,
    pub arm_boot_flags: u16,
    pub flags: u32,
    pub reset_register: Gas,
    pub reset_value: u8,
    pub dsdt_pa: u64,
    /// FACS physical address. Zero on a hardware-reduced platform, which
    /// has no FACS at all — and therefore no firmware waking vector.
    pub facs_pa: u64,
    pub sci_interrupt: u16,
    pub smi_command: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_control: Gas,
    pub pm1b_control: Gas,
    /// PM1 event blocks: status half then enable half, `pm1_event_len`
    /// bytes total. The wake-status bit a sleep entry clears lives in the
    /// status half of `pm1a_event`.
    pub pm1a_event: Gas,
    pub pm1b_event: Gas,
    pub pm1_event_len: u8,
    pub pm2_control: Gas,
    pub pm2_control_len: u8,
    pub pm_timer: Gas,
    pub gpe0_block: Gas,
    pub gpe1_block: Gas,
    pub gpe0_block_len: u8,
    pub gpe1_block_len: u8,
    pub gpe1_base: u8,
    pub sleep_control: Gas,
    pub sleep_status: Gas,
    /// CMOS RAM indexes of the RTC day/month alarm and century registers
    /// (`DAY_ALRM`, `MON_ALRM`, `CENTURY`); 0 = absent.
    pub rtc: rtc::RtcRegisters,
}

/// FADT-owned event registers consumed by the SCI/GPE owner.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EventRegisters {
    pub flags: u32,
    pub sci_interrupt: u16,
    pub smi_command: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_control: Gas,
    pub pm1b_control: Gas,
    pub pm1a_event: Gas,
    pub pm1b_event: Gas,
    pub pm1_event_len: u8,
    pub gpe0_block: Gas,
    pub gpe1_block: Gas,
    pub gpe0_block_len: u8,
    pub gpe1_block_len: u8,
    pub gpe1_base: u8,
}

/// What a reset through the FADT register costs the caller.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ResetAction {
    /// Write `value` as a byte to x86 I/O port `port`.
    PortIo { port: u16, value: u8 },
    /// Write `value` as a byte to physical address `pa`.
    Mmio { pa: u64, value: u8 },
    /// Write `value` to bus-0 PCI config space at device/function/offset.
    PciConfig { device: u8, function: u8, offset: u16, value: u8 },
}

/// Firmware PM register ownership used to derive one S5 transition.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PowerRegisters {
    pub flags: u32,
    pub pm1a_control: Gas,
    pub pm1b_control: Gas,
    pub sleep_control: Gas,
    pub sleep_status: Gas,
}

/// The fixed register set the ACPI C-state driver owns. Keeping precisely
/// these values separate from S5 ownership prevents either path from
/// silently interpreting the other's register offsets.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CstateRegisters {
    pub flags: u32,
    pub pm1a_control: Gas,
    pub pm1b_control: Gas,
    pub pm1a_event: Gas,
    pub pm1b_event: Gas,
    pub pm1_event_len: u8,
    pub pm2_control: Gas,
    pub pm2_control_len: u8,
    pub pm_timer: Gas,
}

/// Firmware-authorised S5 write sequence.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PowerOffAction {
    Legacy { pm1a_control: Gas, pm1b_control: Option<Gas>, sleep_type_a: u8, sleep_type_b: u8 },
    Reduced { sleep_control: Gas, sleep_status: Gas, sleep_type: u8 },
}

/// Decode a GAS at `off`. Returns the default (all-zero, space 0) when the
/// table is too short to carry it, which reads as "absent" everywhere.
fn gas_at(t: &[u8], off: usize) -> Gas {
    if t.len() < off + GAS_LEN { return Gas::default(); }
    let mut address = 0u64;
    let mut i = 0usize;
    while i < 8 { address |= (t[off + 4 + i] as u64) << (i * 8); i += 1; }
    Gas { space_id: t[off], bit_width: t[off + 1], bit_offset: t[off + 2], access_width: t[off + 3], address }
}

fn u32_at(t: &[u8], off: usize) -> u32 {
    if t.len() < off + 4 { return 0; }
    (t[off] as u32) | ((t[off + 1] as u32) << 8) | ((t[off + 2] as u32) << 16) | ((t[off + 3] as u32) << 24)
}

fn u64_at(t: &[u8], off: usize) -> u64 {
    if t.len() < off + 8 { return 0; }
    let mut v = 0u64;
    let mut i = 0usize;
    while i < 8 { v |= (t[off + i] as u64) << (i * 8); i += 1; }
    v
}

/// Parse a FADT body. `None` when the table is too short to carry the
/// version-1 fields, which is the only length the reference trusts the
/// header revision about.
///
/// # C: O(1)
pub fn parse_fadt(t: &[u8]) -> Option<Fadt> {
    if t.len() < FADT_V1_LEN { return None; }
    // 64-bit DSDT pointer wins when present and non-zero; the reference
    // falls back to the 32-bit field, which is all a version-1 table has.
    let x = u64_at(t, OFF_XDSDT);
    let dsdt_pa = if x != 0 { x } else { u32_at(t, OFF_DSDT32) as u64 };
    // Same rule for the FACS pointer: a non-zero 64-bit field supersedes the
    // 32-bit one, and a zero one falls back to it. The two disagreeing is a
    // firmware defect the reference warns about and resolves the same way.
    let xfacs = u64_at(t, OFF_XFACS);
    let facs_pa = if xfacs != 0 { xfacs } else { u32_at(t, OFF_FACS32) as u64 };
    // Extended PM1 control blocks likewise supersede the 32-bit ports.
    let xa = gas_at(t, OFF_XPM1A_CNT);
    let xb = gas_at(t, OFF_XPM1B_CNT);
    let len32 = if t.len() > OFF_PM1_CNT_LEN { t[OFF_PM1_CNT_LEN] } else { 0 };
    let pm1a_control = if xa.address != 0 { xa } else { port_gas(u32_at(t, OFF_PM1A_CNT32) as u64, len32) };
    let pm1b_control = if xb.address != 0 { xb } else { port_gas(u32_at(t, OFF_PM1B_CNT32) as u64, len32) };
    let legacy_evt_len = if t.len() > OFF_PM1_EVT_LEN { t[OFF_PM1_EVT_LEN] } else { 0 };
    let xea = gas_at(t, OFF_XPM1A_EVT);
    let xeb = gas_at(t, OFF_XPM1B_EVT);
    let pm1a_event = if xea.address != 0 { xea } else { port_gas(u32_at(t, OFF_PM1A_EVT32) as u64, legacy_evt_len) };
    let pm1b_event = if xeb.address != 0 { xeb } else { port_gas(u32_at(t, OFF_PM1B_EVT32) as u64, legacy_evt_len) };
    let evt_len = if legacy_evt_len != 0 { legacy_evt_len } else { gas_bytes(pm1a_event) };
    let legacy_pm2_len = if t.len() > OFF_PM2_CNT_LEN { t[OFF_PM2_CNT_LEN] } else { 0 };
    let pm_timer_len = if t.len() > OFF_PM_TIMER_LEN { t[OFF_PM_TIMER_LEN] } else { 0 };
    let xpm2 = gas_at(t, OFF_XPM2_CNT);
    let xpm_timer = gas_at(t, OFF_XPM_TIMER);
    let pm2_control = if xpm2.address != 0 { xpm2 } else { port_gas(u32_at(t, OFF_PM2_CNT32) as u64, legacy_pm2_len) };
    let pm2_len = if legacy_pm2_len != 0 { legacy_pm2_len } else { gas_bytes(pm2_control) };
    let pm_timer = if xpm_timer.address != 0 { xpm_timer } else { port_gas(u32_at(t, OFF_PM_TIMER32) as u64, pm_timer_len) };
    let gpe0_len = if t.len() > OFF_GPE0_LEN { t[OFF_GPE0_LEN] } else { 0 };
    let gpe1_len = if t.len() > OFF_GPE1_LEN { t[OFF_GPE1_LEN] } else { 0 };
    let xgpe0 = gas_at(t, OFF_XGPE0_BLK);
    let xgpe1 = gas_at(t, OFF_XGPE1_BLK);
    let gpe0_block = if xgpe0.address != 0 { xgpe0 } else { port_gas(u32_at(t, OFF_GPE0_BLK32) as u64, gpe0_len) };
    let gpe1_block = if xgpe1.address != 0 { xgpe1 } else { port_gas(u32_at(t, OFF_GPE1_BLK32) as u64, gpe1_len) };
    Some(Fadt {
        revision: t[OFF_REVISION],
        minor_revision: if t.len() > OFF_MINOR_REVISION { t[OFF_MINOR_REVISION] } else { 0 },
        arm_boot_flags: if t.len() >= OFF_ARM_BOOT_FLAGS + 2 {
            u16::from_le_bytes([t[OFF_ARM_BOOT_FLAGS], t[OFF_ARM_BOOT_FLAGS + 1]])
        } else { 0 },
        flags: u32_at(t, OFF_FLAGS),
        reset_register: gas_at(t, OFF_RESET_REG),
        reset_value: if t.len() > OFF_RESET_VALUE { t[OFF_RESET_VALUE] } else { 0 },
        dsdt_pa,
        facs_pa,
        sci_interrupt: if t.len() >= OFF_SCI_INT + 2 { u16::from_le_bytes([t[OFF_SCI_INT], t[OFF_SCI_INT + 1]]) } else { 0 },
        smi_command: u32_at(t, OFF_SMI_CMD),
        acpi_enable: if t.len() > OFF_ACPI_ENABLE { t[OFF_ACPI_ENABLE] } else { 0 },
        acpi_disable: if t.len() > OFF_ACPI_DISABLE { t[OFF_ACPI_DISABLE] } else { 0 },
        pm1a_control,
        pm1b_control,
        pm1a_event,
        pm1b_event,
        pm1_event_len: evt_len,
        pm2_control,
        pm2_control_len: pm2_len,
        pm_timer,
        gpe0_block,
        gpe1_block,
        gpe0_block_len: gpe0_len,
        gpe1_block_len: gpe1_len,
        gpe1_base: if t.len() > OFF_GPE1_BASE { t[OFF_GPE1_BASE] } else { 0 },
        sleep_control: gas_at(t, OFF_SLEEP_CONTROL),
        sleep_status: gas_at(t, OFF_SLEEP_STATUS),
        rtc: rtc::RtcRegisters { revision: t[OFF_REVISION], day_alarm: t[OFF_DAY_ALRM],
            month_alarm: t[OFF_MON_ALRM], century: t[OFF_CENTURY] },
    })
}

/// Extract only the fixed event state consumed by SCI/GPE initialization.
/// # C: O(1)
pub fn event_registers(f: &Fadt) -> EventRegisters {
    EventRegisters {
        flags: f.flags,
        sci_interrupt: f.sci_interrupt, smi_command: f.smi_command,
        acpi_enable: f.acpi_enable, acpi_disable: f.acpi_disable,
        pm1a_control: f.pm1a_control, pm1b_control: f.pm1b_control,
        pm1a_event: f.pm1a_event, pm1b_event: f.pm1b_event,
        pm1_event_len: f.pm1_event_len,
        gpe0_block: f.gpe0_block, gpe1_block: f.gpe1_block,
        gpe0_block_len: f.gpe0_block_len, gpe1_block_len: f.gpe1_block_len,
        gpe1_base: f.gpe1_base,
    }
}

static EVENT_REGISTERS: Spinlock<Option<EventRegisters>, Devices> = Spinlock::new(None);

pub(crate) fn set_event_registers(registers: EventRegisters) {
    let mut present = EVENT_REGISTERS.lock();
    if present.is_none() { *present = Some(registers); }
}

pub(crate) fn event_registers_published() -> Option<EventRegisters> { *EVENT_REGISTERS.lock() }

/// Synthesise a port-space GAS for a legacy 32-bit PM block address.
fn port_gas(address: u64, byte_len: u8) -> Gas {
    if address == 0 { return Gas::default(); }
    Gas { space_id: SPACE_SYSTEM_IO, bit_width: byte_len.saturating_mul(8), bit_offset: 0, access_width: 0, address }
}

/// Width of an extended fixed register in bytes. A nonzero address with a
/// zero width still identifies the architecturally fixed one-byte PM2 block.
/// # C: O(1)
fn gas_bytes(gas: Gas) -> u8 {
    if gas.address == 0 { return 0; }
    gas.bit_width.saturating_add(7).saturating_div(8).max(1)
}

/// The reset-register admission ladder.
///
/// Three gates, in the reference's order: the reset register was introduced
/// with table revision 2, the flag bit must claim it, and the register must
/// name port, memory or bus-0 PCI-config space. The declared bit width and
/// offset are deliberately NOT consulted — firmware fills them wrongly often
/// enough that the reference ignores them too, and a kernel that honoured
/// them would refuse resets that hardware performs.
///
/// # C: O(1)
pub fn reset_action(f: &Fadt) -> Option<ResetAction> {
    if f.revision < 2 { return None; }
    if f.flags & FADT_RESET_REGISTER == 0 { return None; }
    let rr = f.reset_register;
    match rr.space_id {
        SPACE_SYSTEM_IO => {
            if rr.address == 0 || rr.address > u16::MAX as u64 { return None; }
            Some(ResetAction::PortIo { port: rr.address as u16, value: f.reset_value })
        }
        SPACE_SYSTEM_MEMORY => {
            if rr.address == 0 { return None; }
            Some(ResetAction::Mmio { pa: rr.address, value: f.reset_value })
        }
        SPACE_PCI_CONFIG => {
            let device = ((rr.address >> 32) & 0xffff) as u16;
            let function = ((rr.address >> 16) & 0xffff) as u16;
            let offset = (rr.address & 0xffff) as u16;
            if device > 31 || function > 7 { return None; }
            Some(ResetAction::PciConfig { device: device as u8, function: function as u8, offset, value: f.reset_value })
        }
        _ => None,
    }
}

/// Extract only the FADT state consumed by the S5 action builder. # C: O(1)
pub fn power_registers(f: &Fadt) -> PowerRegisters {
    PowerRegisters { flags: f.flags, pm1a_control: f.pm1a_control, pm1b_control: f.pm1b_control,
        sleep_control: f.sleep_control, sleep_status: f.sleep_status }
}

/// Extract the fixed registers the C-state provider consumes. # C: O(1)
pub fn cstate_registers(f: &Fadt) -> CstateRegisters {
    CstateRegisters {
        flags: f.flags, pm1a_control: f.pm1a_control, pm1b_control: f.pm1b_control,
        pm1a_event: f.pm1a_event, pm1b_event: f.pm1b_event, pm1_event_len: f.pm1_event_len,
        pm2_control: f.pm2_control, pm2_control_len: f.pm2_control_len, pm_timer: f.pm_timer,
    }
}

static CSTATE_REGISTERS: Spinlock<Option<CstateRegisters>, Devices> = Spinlock::new(None);

/// Retain the fixed register set once the trusted table walker decoded it.
/// # C: O(1)
pub(crate) fn set_cstate_registers(registers: CstateRegisters) {
    let mut present = CSTATE_REGISTERS.lock();
    if present.is_none() { *present = Some(registers); }
}

/// Fixed C-state registers published by the table walk. # C: O(1)
#[cfg_attr(not(all(target_arch = "x86_64", target_os = "oxide-kernel")), allow(dead_code))]
pub(crate) fn cstate_registers_published() -> Option<CstateRegisters> {
    *CSTATE_REGISTERS.lock()
}

/// ACPI PM timer I/O port: absent on hardware-reduced platforms; only an
/// I/O-space block is a usable PM timer. # C: O(1)
pub fn pm_timer_port_of(registers: &CstateRegisters) -> Option<u16> {
    if registers.flags & FADT_HW_REDUCED != 0 { return None; }
    let gas = registers.pm_timer;
    if gas.space_id != SPACE_SYSTEM_IO || gas.address == 0 { return None; }
    u16::try_from(gas.address).ok()
}

/// PM timer port of the published FADT. # C: O(1)
pub fn pm_timer_port() -> Option<u16> { cstate_registers_published().as_ref().and_then(pm_timer_port_of) }

fn system_register(gas: Gas) -> Option<Gas> {
    if gas.address == 0 { return None; }
    match gas.space_id {
        SPACE_SYSTEM_MEMORY => Some(gas),
        SPACE_SYSTEM_IO if gas.address <= u16::MAX as u64 => Some(gas),
        _ => None,
    }
}

/// Combine FADT register ownership with AML `_S5` types. # C: O(1)
pub fn poweroff_action(registers: PowerRegisters, sleep_type_a: u8, sleep_type_b: u8) -> Option<PowerOffAction> {
    if sleep_type_a > 7 || sleep_type_b > 7 { return None; }
    if registers.flags & FADT_HW_REDUCED != 0 {
        return Some(PowerOffAction::Reduced { sleep_control: system_register(registers.sleep_control)?,
            sleep_status: system_register(registers.sleep_status)?, sleep_type: sleep_type_a });
    }
    let pm1a_control = system_register(registers.pm1a_control)?;
    let pm1b_control = if registers.pm1b_control.address == 0 { None } else { Some(system_register(registers.pm1b_control)?) };
    Some(PowerOffAction::Legacy { pm1a_control, pm1b_control, sleep_type_a, sleep_type_b })
}

/// Copy the firmware FADT out of the HHDM, parse it, and publish the
/// derived reset action for the power subsystem.
///
/// # SAFETY: caller asserts `pa` is an XSDT-listed `FACP` table whose
/// declared length is readable at `hhdm_offset + pa`, per the same
/// bootloader-owned-ACPI-memory contract the rest of this walk relies on.
/// # C: O(1)
/// # Ctx: pre-init, single-CPU
pub unsafe fn decode_fadt(pa: u64, hhdm_offset: u64) {
    let p = (hhdm_offset.wrapping_add(pa)) as *const u8;
    // SAFETY: every XSDT entry points at an SDT with a ≥36-byte header; offset 4..8 is the declared length.
    let length = unsafe { read_u32_le(p.add(4)) } as usize;
    if length < FADT_V1_LEN || length > 4096 {
        alog_raw(b"[ERROR] fadt: implausible length\n");
        return;
    }
    let mut buf = [0u8; 512];
    let n = if length > buf.len() { buf.len() } else { length };
    let mut i = 0usize;
    while i < n {
        // SAFETY: i < n <= the table's own declared length, which the caller asserts is readable.
        buf[i] = unsafe { core::ptr::read_volatile(p.add(i)) };
        i += 1;
    }
    let Some(f) = parse_fadt(&buf[..n]) else {
        alog_raw(b"[ERROR] fadt: short table\n");
        return;
    };
    alog_raw(b"[INFO]  fadt: revision=");
    alog_dec(f.revision as u64);
    alog_raw(b" flags=");
    alog_hex(f.flags as u64);
    alog_raw(b" arm_boot_flags=");
    alog_hex(f.arm_boot_flags as u64);
    alog_raw(b" dsdt=");
    alog_hex(f.dsdt_pa);
    alog_raw(b"\n");
    // SAFETY: the FADT-derived DSDT address names an AML table retained by
    // firmware memory for this boot, under the same HHDM contract as FADT.
    unsafe { crate::acpi::install_dsdt(f.dsdt_pa, hhdm_offset); }
    crate::set_power_registers(power_registers(&f));
    crate::acpi::psci::publish(f.arm_boot_flags);
    set_cstate_registers(cstate_registers(&f));
    set_event_registers(event_registers(&f));
    rtc::publish(f.rtc);
    crate::acpi::sleep_types::set_sleep_registers(crate::acpi::sleep_types::sleep_registers(&f));
    // SAFETY: the FADT-derived FACS address names a firmware table retained
    // in firmware memory for this boot, under the same HHDM contract as FADT.
    unsafe { crate::acpi::facs::install_facs(f.facs_pa, hhdm_offset); }
    match reset_action(&f) {
        Some(a) => {
            crate::set_reset_action(a);
            alog_raw(b"[INFO]  fadt: reset register usable\n");
        }
        None => alog_raw(b"[INFO]  fadt: no usable reset register\n"),
    }
}

#[cfg(test)]
mod tests;
