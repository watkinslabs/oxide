// TSX control (`20§2.4`): the boot CPU decides once (default `auto`: off
// on TAA-affected parts, on otherwise; always-abort parts hide TSX) and
// every CPU applies the decision to its own `TSX_CTRL`. Pure over `Probe`;
// the decision is published for the APs.

use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

use super::bugs::{arch_cap as ac, BUG_TAA};
use super::decode::CpuCaps;
use super::feature::*;
use super::probe::{msr_set_bit, Probe};
use super::sanitize::clear;
use crate::msr as m;

/// Boot decision every CPU applies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TsxState { NotSupported = 0, Enable = 1, Disable = 2, RtmAlwaysAbort = 3 }

/// Selected mode (`tsx=`); `Auto` resolves against the TAA bug.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TsxMode { Auto, On, Off }

/// Build default mode.
pub const DEFAULT_MODE: TsxMode = TsxMode::Auto;

/// Published boot decision (`NotSupported` before boot).
static STATE: AtomicU8 = AtomicU8::new(TsxState::NotSupported as u8);
/// Published: TSX development mode is cleared on every CPU.
static DEV_MODE: AtomicU8 = AtomicU8::new(0);

/// Published boot decision. # C: O(1)
pub fn state() -> TsxState {
    match STATE.load(Relaxed) { 1 => TsxState::Enable, 2 => TsxState::Disable, 3 => TsxState::RtmAlwaysAbort, _ => TsxState::NotSupported }
}

/// `Auto` → off when the TAA bug is present, on otherwise. # C: O(1)
pub const fn resolve(mode: TsxMode, taa: bool) -> TsxState {
    match mode { TsxMode::On => TsxState::Enable, TsxMode::Off => TsxState::Disable,
                 TsxMode::Auto => if taa { TsxState::Disable } else { TsxState::Enable } }
}

/// Development mode (RTM allowed despite TAA) is cleared where the TAA bug,
/// `TSX_CTRL` and `MCU_OPT_CTRL` exist; clearing it forces always-abort.
/// # C: O(1)
fn dev_mode_disable(c: &mut CpuCaps, p: &mut dyn Probe, applies: bool) {
    if !applies { return; }
    let Some(v) = p.rdmsr(m::IA32_MCU_OPT_CTRL) else { return };
    if v & m::MCU_OPT_CTRL_RTM_ALLOW != 0 {
        p.wrmsr(m::IA32_MCU_OPT_CTRL, v & !m::MCU_OPT_CTRL_RTM_ALLOW);
        c.set(RTM_ALWAYS_ABORT);
    }
}

/// Write `TSX_CTRL` for `on`: RTM enabled and enumerated, or aborted and
/// hidden. # C: O(1)
fn set_ctrl(p: &mut dyn Probe, on: bool) {
    let Some(v) = p.rdmsr(m::IA32_TSX_CTRL) else { return };
    let bits = m::TSX_CTRL_RTM_DISABLE | m::TSX_CTRL_CPUID_CLEAR;
    p.wrmsr(m::IA32_TSX_CTRL, if on { v & !bits } else { v | bits });
}

/// Hide TSX from CPUID on always-abort parts: `TSX_FORCE_ABORT` when it
/// exists, else `TSX_CTRL`. # C: O(1)
fn clear_cpuid(c: &CpuCaps, p: &mut dyn Probe) {
    if c.has(RTM_ALWAYS_ABORT) && c.has(TSX_FORCE_ABORT) {
        msr_set_bit(p, m::TSX_FORCE_ABORT, m::TFA_TSX_CPUID_CLEAR.trailing_zeros());
    } else if c.has(MSR_TSX_CTRL) {
        msr_set_bit(p, m::IA32_TSX_CTRL, m::TSX_CTRL_CPUID_CLEAR.trailing_zeros());
    }
}

/// Boot CPU: decide, apply, publish. # C: O(1)
pub fn boot(c: &mut CpuCaps, p: &mut dyn Probe, mode: TsxMode) -> TsxState {
    // `MSR_TSX_CTRL` is not yet recorded here, so the boot CPU's own pass
    // is inert; secondaries see the recorded capability.
    dev_mode_disable(c, p, c.has(BUG_TAA) && c.has(MSR_TSX_CTRL) && c.has(SRBDS_CTRL));
    let dev = c.has(BUG_TAA) && c.id.arch_cap & ac::TSX_CTRL_MSR != 0 && c.has(SRBDS_CTRL);
    DEV_MODE.store(dev as u8, Relaxed);
    let st = if c.has(RTM_ALWAYS_ABORT) {
        clear_cpuid(c, p);
        clear(c, RTM); clear(c, HLE);
        TsxState::RtmAlwaysAbort
    } else if c.id.arch_cap & ac::TSX_CTRL_MSR == 0 {
        TsxState::NotSupported
    } else {
        c.set(MSR_TSX_CTRL);
        let st = resolve(mode, c.has(BUG_TAA));
        set_ctrl(p, st == TsxState::Enable);
        if st == TsxState::Enable { c.set(RTM); c.set(HLE); } else { clear(c, RTM); clear(c, HLE); }
        st
    };
    STATE.store(st as u8, Relaxed);
    st
}

/// Secondary CPU: apply the boot decision to this CPU's MSRs and carry the
/// boot CPU's forced capabilities into its record. # C: O(1)
pub fn ap(c: &mut CpuCaps, p: &mut dyn Probe, st: TsxState) {
    dev_mode_disable(c, p, DEV_MODE.load(Relaxed) != 0);
    if st == TsxState::Enable || st == TsxState::Disable { c.set(MSR_TSX_CTRL); }
    match st {
        TsxState::Enable => { set_ctrl(p, true); c.set(RTM); c.set(HLE); }
        TsxState::Disable => set_ctrl(p, false),
        TsxState::RtmAlwaysAbort => { c.set(RTM_ALWAYS_ABORT); clear_cpuid(c, p); }
        TsxState::NotSupported => {}
    }
}
