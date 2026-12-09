// Module manifest:
// - `log`: debug-gated ACPI logging helpers.
// - `read`: volatile little-endian reads from ACPI tables.
// - `rsdp`: RSDP parse flow, XSDT/RSDT walk, public entrypoints.
// - `tables`: per-table decoders and published ACPI-discovered state.
// - `madt_gic`: MADT GIC distributor/CPU-interface/redistributor inventory.
// - `fadt`: FADT decode and the reset-register admission ladder.
// - `psci`: FADT ARM boot flags and the retained PSCI conduit binding.
// - `facs`: FACS decode and the firmware-waking-vector write plan.
// - `sleep_types`: `_Sx` SLP_TYP ownership and the PM1 status register.
// - `iommu`: checksum-validated DMAR/IVRS inventory and boot publication.
// - `aml_handler`: canonical fallible OperationRegion backend boundary.
// - `aml_routes`: retained AML tables and PCI INTx route evaluation.
// - `pci_osc`: PCI root capability and ownership negotiation.
// - `power_action`: FADT and AML-derived terminal S5 action.
// - `aml_eval`: namespace read side for the ACPI device drivers below.
// - `device_model`: canonical ACPI device wake and power-resource ownership.
// - `events`: SCI/GPE detection, deferred AML dispatch, and notifications.
// - `battery`: control-method battery, published to the power-supply class.
// - `ac`: AC adapter, published to the power-supply class.
// - `thermal`: thermal zones, published to the thermal class.
// - `processor_thermal`: ACPI CPU cooling devices backed by cpufreq limits.
// - `video`: display brightness, published to the backlight class.
// - `cpufreq`: processor-performance descriptions and their platform driver.
// - `cpuidle`: processor C-state descriptions and their platform driver.

pub use aml::{AmlError, RegionAccess, RegionAccessDirection, value::RegionSpace};

mod log;
pub mod fadt;
pub mod psci;
pub mod facs;
pub mod sleep_types;
mod iommu;
mod aml_handler;
mod aml_routes;
mod pci_osc;
mod power_action;
pub mod ac;
pub mod aml_eval;
mod device_model;
pub mod events;
pub mod battery;
pub mod cpufreq;
pub mod cpuidle;
pub mod thermal;
pub mod processor_thermal;
pub mod video;
#[cfg(target_os = "oxide-kernel")]
mod iort;
mod read;
mod rsdp;
mod tables;
pub mod madt_gic;

pub use fadt::{CstateRegisters, EventRegisters, Fadt, Gas, PowerOffAction, PowerRegisters, ResetAction, SPACE_SYSTEM_IO, SPACE_SYSTEM_MEMORY, cstate_registers, decode_fadt, event_registers, parse_fadt, pm_timer_port, pm_timer_port_of, power_registers, poweroff_action as build_poweroff_action, reset_action};
pub use facs::{Facs, WakingVectorWrites, facs, facs_pa, parse_facs, waking_vector_writes};
pub use sleep_types::{SleepRegisters, SleepState, sleep_action, sleep_types, state_declared, wake_status_registers, PM1_WAKE_STATUS};
pub use aml_handler::{RegionBackend, install_region_backend, system_memory_location};
pub use iommu::{AmdIvhdAlias, AmdIvhdScope, AmdIvhdSpecial, AmdIvmd, AMD_SPECIAL_HPET, AMD_SPECIAL_IOAPIC, DMAR_RMRR_SCOPE_UNIT, DmarRmrr, DmarScope, IommuError, IommuKind, IommuUnit, MAX_DMAR_PATH_BYTES, MAX_DMAR_RMRR_SCOPES, amd_ivmd, amd_ivmd_count, amd_vi_alias, amd_vi_alias_count, amd_vi_alias_for_requester, amd_vi_special, amd_vi_special_count, amd_vi_unit_for_requester, decode_dmar, decode_ivrs, dmar_rmrr, dmar_rmrr_count, dmar_scope, dmar_scope_count, dmar_x2apic_opt_out, iommu_unit, iommu_unit_count, iommu_unit_for_segment, parse_dmar, parse_ivrs};
pub use aml_routes::{PciIntxRoute, install_dsdt, install_ssdt, pci_intx_route, pci_osc_control, prepare_pci_intx_routes};
pub use pci_osc::{PciOscControl, OSC_PCIE_AER_CONTROL};
pub use devices::init_devices;
pub use device_model::{WakeDeviceInfo, finish_wake_devices, prepare_wake_devices,
    set_wake_device_enabled, wake_device_count, wake_device_info};
pub use power_action::poweroff_action;
pub(crate) use power_action::set_power_registers;
pub use rsdp::{RsdpStatus, try_log_acpi, try_log_rsdp, try_log_xsdt};
pub use tables::{ECAM_BASE_PA, ECAM_BUS_END, ECAM_BUS_START, ECAM_SEGMENT, EcamWindow, GIC_MSI_FRAME_PA, GIC_ITS_PA, decode_gtdt, decode_hpet, decode_madt, decode_mcfg, decode_spcr, ecam_bus_cap, ecam_window, ecam_window_count};
pub use pci::MAX_ECAM_WINDOWS;
pub use madt_gic::{madt_gic, MadtGic, MadtGicd};
#[cfg(target_os = "oxide-kernel")]
pub use iort::{decode_iort, iort_msi_device_id};

mod devices;

#[cfg(test)]
mod tests;
