//! PCI message ownership for E1000 controller probe and teardown.
//!
//! The controller runs in MSI mode: one message, legacy causes in IMS
//! (`RXT0`, `TXDW`, `LSC`, ...), and an ICR that clears on read. That is the
//! mode the hard handler and the poll completion are written for. An 82574
//! with MSI-X enabled reports per-queue causes (`RXQ0`, `TXQ0`, `OTHER`)
//! routed through IVAR across three vectors and keeps ICR across a read while
//! IMS is set; a single MSI-X vector programmed with legacy causes never
//! fires. Linux takes MSI-X on the 82574 only with all three vectors and
//! otherwise falls back to exactly this MSI mode.

use super::*;

fn hard_msi() { let _ = hard_irq(); }

pub(super) fn bind_pci_message(bdf: pci::Bdf, endpoint: usize) -> Option<pci_irq::Binding> {
    let binding = pci_irq::request_msi_only(bdf, arch_irq::DeviceAction::E1000, hard_msi)?;
    ENDPOINTS[endpoint].state.store(ENDPOINT_ACTIVE, Ordering::Release);
    Some(binding)
}

pub(super) fn release_irq(irq: pci_irq::Binding, endpoint: usize) {
    while ENDPOINTS[endpoint].in_handler.load(Ordering::Acquire) != 0 { core::hint::spin_loop(); }
    endpoint_release(endpoint);
    irq.release();
}
