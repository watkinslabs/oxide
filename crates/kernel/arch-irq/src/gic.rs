// GIC interrupt-controller driver (`22§5`, aarch64): one model selected at boot.
//
// Module manifest:
// - `chip`:     firmware probe, window mapping, the selected model, per-CPU bring-up entry.
// - `v2`:       memory-mapped-CPU-interface model (distributor + banked GICC).
// - `bringup`:  redistributor-model distributor/redistributor/sysreg CPU-interface bring-up.
// - `dispatch`: IRQ acknowledge, dispatch and completion for both models.
// - `lines`:    per-INTID enable/disable/trigger for both models.
// - `sgi`:      SGI/IPI send and enable for both models.
// - `lpi`:      redistributor-model LPI tables.
// - `regs`:     distributor and boot-redistributor VAs.

mod bringup;
pub mod chip;
mod dispatch;
mod ids;
mod lines;
mod lpi;
pub(crate) mod regs;
mod sgi;
mod v2;

pub use bringup::{set_cpu_group1_enabled, GicStatus};
pub use chip::{dist_va, init, private_enables, secondary_cpu_init, version};
pub use dispatch::{LAST_INTID, TICK_COUNT, UART_IRQ_FIRES};
pub use lines::{disable_intid, enable_intid, enable_intid_level, ispendr_word};
pub use lpi::{lpi_set_config, lpis_enable, LpisStatus, LPI_BASE, LPI_PROP_DEFAULT,
              LPI_PROP_ENABLED};
pub use sgi::{install_diag_hooks, send_call_function_ipi, send_resched_ipi, send_sgi,
              CALL_FUNCTION_SGI, RESCHED_SGI};
