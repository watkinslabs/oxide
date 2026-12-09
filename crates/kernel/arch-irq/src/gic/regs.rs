// GIC register state shared by both programming models (`22§5`, aarch64):
// the distributor VA (both) and the boot CPU's redistributor VA (redistributor
// model only). Selection and mapping live in `chip`.

#[cfg(target_arch = "aarch64")]
use core::sync::atomic::AtomicU64;

// Architectural offsets and INTID-count arithmetic live in `crate::gicdef`,
// ungated so the suspend/resume state machine can be tested on the host.
// Re-exported here under the names this module's callers already use.
#[cfg(target_arch = "aarch64")]
pub(super) use crate::gicdef::{
    CTLR_ARE_NS, CTLR_ENGRP0, CTLR_ENGRP1, GICD_ICENABLER,
    GICD_CTLR, GICD_ICFGR, GICD_IGROUPR, GICD_IIDR, GICD_IPRIORITYR, GICD_IROUTER,
    GICD_ISENABLER, GICD_ISPENDR, GICD_TYPER,
    GICR_CTLR, GICR_ICFGR1, GICR_IGROUPR0, GICR_IPRIORITYR, GICR_ISENABLER0,
    GICR_PENDBASER, GICR_PROPBASER, GICR_SGI_OFFSET, GICR_TYPER, GICR_WAKER,
    SPURIOUS_INTID, WAKER_CHILDREN_ASLEEP, WAKER_PROCESSOR_SLEEP,
};

/// Distributor VA (both models) and boot-CPU redistributor VA (redistributor model).
#[cfg(target_arch = "aarch64")]
pub(crate) static GICD_VA: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
pub(crate) static GICR_VA: AtomicU64 = AtomicU64::new(0);
