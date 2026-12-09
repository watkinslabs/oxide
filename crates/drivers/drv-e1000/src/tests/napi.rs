use super::{Napi, Step};
use core::cell::Cell;

const ICR_ASSERTED: u32 = 1 << 31;
const ICR_TXQ0: u32 = 1 << 22;
const PASSES: usize = 1000;

/// 82574 cause register in MSI-X mode as the device model implements it: a
/// read clears ICR only when IMS is zero or a pending cause is enabled in IMS.
struct Msix82574 { icr: Cell<u32>, ims: Cell<u32>, reads: Cell<usize> }
impl Msix82574 {
    fn read_icr(&self) -> u32 {
        self.reads.set(self.reads.get() + 1);
        let icr = self.icr.get();
        if self.ims.get() == 0 || icr & self.ims.get() != 0 { self.icr.set(0); }
        icr
    }
}

/// Loopback traffic raises NET_RX with the controller idle and unscheduled,
/// its queue causes latched outside IMS. No pass may touch it or ask for
/// another pass; the unscheduled completion spun NET_RX at 100% per CPU.
#[test]
fn an_unscheduled_controller_is_never_polled() {
    let dev = Msix82574 { icr: Cell::new(ICR_TXQ0 | ICR_ASSERTED), ims: Cell::new(crate::regs::IMS_DEFAULT), reads: Cell::new(0) };
    let napi = Napi::new();
    let drained = Cell::new(0usize);
    let mut again = 0usize;
    for _ in 0..PASSES {
        let step = napi.poll(|| { drained.set(drained.get() + 1); false }, || dev.read_icr());
        if step == Step::Again { again += 1; }
        assert_eq!(step, Step::Skip);
    }
    assert_eq!(again, 0, "loopback passes must not reschedule an idle controller");
    assert_eq!((drained.get(), dev.reads.get()), (0, 0), "an unscheduled poll touches neither ring nor ICR");
}

/// IRQ schedules, the handler masks (IMS=0), the poll drains, and a cause
/// that arrived while masked keeps ownership for exactly one more pass.
#[test]
fn a_scheduled_poll_completes_and_rearms() {
    let dev = Msix82574 { icr: Cell::new(0), ims: Cell::new(0), reads: Cell::new(0) };
    let napi = Napi::new();
    assert!(napi.schedule(ICR_TXQ0));
    assert!(!napi.schedule(ICR_TXQ0), "a second IRQ while scheduled does not double-schedule");
    assert!(!Napi::new().schedule(0), "a zero cause is not ours");
    assert_eq!(napi.poll(|| true, || dev.read_icr()), Step::Again, "ring not drained");
    dev.icr.set(ICR_TXQ0 | ICR_ASSERTED);
    assert_eq!(napi.poll(|| false, || dev.read_icr()), Step::Again, "masked cause owes one more poll");
    assert_eq!(napi.poll(|| false, || dev.read_icr()), Step::Rearm);
    assert!(!napi.owned());
    assert_eq!(napi.poll(|| false, || dev.read_icr()), Step::Skip);
    assert!(napi.schedule(ICR_TXQ0), "after rearm the IRQ owns scheduling again");
}
