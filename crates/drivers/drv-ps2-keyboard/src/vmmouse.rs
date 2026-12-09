// VMware/QEMU virtual-mouse protocol extension of the PS/2 mouse: detection,
// enable/disable command sequences and absolute-packet decode over the
// backdoor hypercall. Pure over `Backdoor`, so the whole protocol is hosted-
// testable; the live transport is the HAL backdoor port.
//
// The PS/2 stream still frames 3-byte packets; each completed packet only
// signals that the backdoor queue holds data, which `drain` then pulls.

use hal_x86_64::cpucaps::hypervisor::HyperType;
use hal_x86_64::vmware::{HypercallRegs, CMD_GETVERSION, MAGIC};

/// Queue-length/status, data, and command-channel backdoor commands.
pub(crate) const CMD_ABSPOINTER_DATA: u32 = 39;
pub(crate) const CMD_ABSPOINTER_STATUS: u32 = 40;
pub(crate) const CMD_ABSPOINTER_COMMAND: u32 = 41;
pub(crate) const CMD_ABSPOINTER_RESTRICT: u32 = 86;

/// `CMD_ABSPOINTER_COMMAND` sub-commands.
pub(crate) const SUB_ENABLE: u32 = 0x4541_4552;
pub(crate) const SUB_DISABLE: u32 = 0x0000_00f5;
pub(crate) const SUB_REQUEST_ABSOLUTE: u32 = 0x5342_4152;
/// `CMD_ABSPOINTER_RESTRICT` argument: backdoor usable from CPL0 only.
pub(crate) const RESTRICT_CPL0: u32 = 0x01;

/// Status word whose high half is all-ones: channel error / device disabled.
pub(crate) const STATUS_ERROR: u32 = 0xffff_0000;
const STATUS_QUEUE_MASK: u32 = 0x0000_ffff;
/// Words per queued packet: status, x, y, z.
pub(crate) const PACKET_WORDS: u32 = 4;
/// Reply to a one-word DATA read right after enable.
pub(crate) const VERSION_ID: u32 = 0x3442_554a;
/// Packet-status flag: x/y are relative deltas, not absolute coordinates.
pub(crate) const RELATIVE_PACKET: u32 = 0x0001_0000;
const LEFT_BUTTON: u32 = 0x20;
const RIGHT_BUTTON: u32 = 0x10;
const MIDDLE_BUTTON: u32 = 0x08;
/// Packets drained per PS/2 notification before yielding.
pub(crate) const DRAIN_BUDGET: u32 = 255;
/// Absolute axis range reported on both axes.
pub(crate) const ABS_MAX: u32 = 0xffff;

/// evdev identity of both vmmouse devices.
pub(crate) const NAME: &[u8] = b"VirtualPS/2 VMware VMMouse";
/// Position in the PS/2 mouse protocol table; evdev `id.product`.
pub(crate) const PRODUCT: u16 = 19;
/// evdev `phys` of the absolute device on the auxiliary port.
pub(crate) const ABS_PHYS: &[u8] = b"isa0060/serio1/input1";

/// One backdoor transaction: command `cmd`, argument `in1`.
pub(crate) trait Backdoor {
    fn call(&mut self, cmd: u32, in1: u32) -> HypercallRegs;
}

/// Hypervisors that expose the backdoor port to guests. # C: O(1)
pub(crate) const fn hypervisor_supported(hyper: HyperType) -> bool {
    matches!(hyper, HyperType::Vmware | HyperType::Kvm)
}

/// Probe the backdoor; returns the device model (GETVERSION EAX). # C: O(1)
pub(crate) fn detect(bd: &mut impl Backdoor, hyper: HyperType) -> Option<u32> {
    if !hypervisor_supported(hyper) { return None; }
    let r = bd.call(CMD_GETVERSION, 0);
    if r.ebx != MAGIC || r.eax == u32::MAX { return None; }
    Some(r.eax)
}

/// Disable the device; true when status confirms it is off. # C: O(1)
pub(crate) fn disable(bd: &mut impl Backdoor) -> bool {
    bd.call(CMD_ABSPOINTER_COMMAND, SUB_DISABLE);
    bd.call(CMD_ABSPOINTER_STATUS, 0).eax & STATUS_ERROR == STATUS_ERROR
}

/// Enable, verify the version word, restrict to CPL0 and request absolute
/// mode. A wrong version disables again. # C: O(1)
pub(crate) fn enable(bd: &mut impl Backdoor) -> bool {
    bd.call(CMD_ABSPOINTER_COMMAND, SUB_ENABLE);
    if bd.call(CMD_ABSPOINTER_STATUS, 0).eax & STATUS_QUEUE_MASK == 0 { return false; }
    if bd.call(CMD_ABSPOINTER_DATA, 1).eax != VERSION_ID {
        disable(bd);
        return false;
    }
    bd.call(CMD_ABSPOINTER_RESTRICT, RESTRICT_CPL0);
    bd.call(CMD_ABSPOINTER_COMMAND, SUB_REQUEST_ABSOLUTE);
    true
}

/// Pointer motion of one queued packet.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Motion {
    Abs { x: i32, y: i32 },
    Rel { dx: i32, dy: i32 },
}

/// One decoded backdoor packet.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Event {
    pub(crate) motion: Motion,
    pub(crate) wheel: i32,
    pub(crate) left: bool,
    pub(crate) right: bool,
    pub(crate) middle: bool,
}

/// Decode a DATA reply: EAX status/buttons, EBX x, ECX y, EDX z (wheel byte). # C: O(1)
pub(crate) fn decode(r: HypercallRegs) -> Event {
    let motion = if r.eax & RELATIVE_PACKET != 0 {
        Motion::Rel { dx: r.ebx as i32, dy: -(r.ecx as i32) }
    } else {
        Motion::Abs { x: r.ebx as i32, y: r.ecx as i32 }
    };
    Event {
        motion,
        wheel: -i32::from(r.edx as u8 as i8),
        left: r.eax & LEFT_BUTTON != 0,
        right: r.eax & RIGHT_BUTTON != 0,
        middle: r.eax & MIDDLE_BUTTON != 0,
    }
}

/// Status error or a queue length that is not whole packets.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct BadData;

/// Pull queued packets until the queue is empty or the budget is spent. # C: O(DRAIN_BUDGET)
pub(crate) fn drain(bd: &mut impl Backdoor, mut sink: impl FnMut(Event)) -> Result<(), BadData> {
    for _ in 0..DRAIN_BUDGET {
        let status = bd.call(CMD_ABSPOINTER_STATUS, 0).eax;
        if status & STATUS_ERROR == STATUS_ERROR { return Err(BadData); }
        let queued = status & STATUS_QUEUE_MASK;
        if queued == 0 { break; }
        if queued % PACKET_WORDS != 0 { return Err(BadData); }
        sink(decode(bd.call(CMD_ABSPOINTER_DATA, PACKET_WORDS)));
    }
    Ok(())
}

/// Device a button transition is reported on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Target {
    Abs,
    Rel,
}

/// A button already held on one device is reported there, so its release
/// pairs with its press; otherwise it follows the packet's motion device. # C: O(1)
pub(crate) const fn button_target(held_on_abs: bool, held_on_rel: bool, motion: Motion) -> Target {
    if held_on_abs { return Target::Abs; }
    if held_on_rel { return Target::Rel; }
    match motion { Motion::Abs { .. } => Target::Abs, Motion::Rel { .. } => Target::Rel }
}

#[cfg(test)]
#[path = "tests/vmmouse.rs"]
mod tests;
