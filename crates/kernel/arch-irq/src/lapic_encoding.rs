// Pure local-APIC ICR and transport decisions. Register access stays in
// `lapic`; this owner is ungated under hosted tests.

/// Highest addressable xAPIC physical destination; 0xFF is broadcast.
pub(crate) const XAPIC_MAX_APIC_ID: u32 = 0xFE;
/// x2APIC without remapping: IO-APIC/MSI carry 8 destination bits.
pub(crate) const X2APIC_NOIR_MAX_APIC_ID: u32 = 255;
/// x2APIC without remapping when the hypervisor extends MSI destinations to 15 bits.
pub(crate) const X2APIC_EXT_DEST_MAX_APIC_ID: u32 = 32767;

/// Whether an APIC ID is addressable under the active ceiling. # C: O(1)
pub(crate) const fn icr_destination_fits(max_apic_id: u32, destination: u32) -> bool {
    destination <= max_apic_id
}

/// Inputs of the boot CPU's x2APIC selection.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct X2apicInputs {
    /// CPUID.1:ECX x2APIC.
    pub cpu_supports: bool,
    /// Firmware left IA32_APIC_BASE.EXTD set.
    pub firmware_x2apic: bool,
    /// Interrupt remapping is enabled in x2APIC mode.
    pub remap_x2apic: bool,
    /// Hypervisor guarantees x2APIC without remapping (KVM: paravirt leaves present).
    pub hyp_x2apic_available: bool,
    /// Hypervisor extends MSI destination IDs to 15 bits.
    pub hyp_msi_ext_dest_id: bool,
}

/// Boot x2APIC selection outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum X2apicMode {
    /// xAPIC MMIO, physical destinations up to `XAPIC_MAX_APIC_ID`.
    Xapic,
    /// x2APIC MSR transport; CPUs above `max_apic_id` are not brought up.
    X2apic { max_apic_id: u32 },
    /// Firmware enabled x2APIC but neither remapping nor the hypervisor
    /// permits it: the mode must be left for xAPIC.
    Disable,
}

/// x2APIC selection: remapped x2APIC allows every ID; without remapping only
/// a hypervisor that guarantees it may enable x2APIC, limited to IDs the
/// non-remapped interrupt path can address; otherwise xAPIC. # C: O(1)
pub(crate) const fn x2apic_mode(i: X2apicInputs) -> X2apicMode {
    if !i.cpu_supports && !i.firmware_x2apic { return X2apicMode::Xapic; }
    if i.remap_x2apic { return X2apicMode::X2apic { max_apic_id: u32::MAX }; }
    if i.hyp_x2apic_available {
        let max_apic_id = if i.hyp_msi_ext_dest_id { X2APIC_EXT_DEST_MAX_APIC_ID } else { X2APIC_NOIR_MAX_APIC_ID };
        return X2apicMode::X2apic { max_apic_id };
    }
    if i.firmware_x2apic { X2apicMode::Disable } else { X2apicMode::Xapic }
}

/// Build an ICR-low value per Intel SDM Vol 3 §10.6.1. # C: O(1)
pub fn build_icr_lo(vector: u8, delivery: u8, level_assert: bool, level_trigger: bool) -> u32 {
    let mut value = vector as u32 | ((delivery as u32) & 0x7) << 8;
    if level_assert { value |= 1 << 14; }
    if level_trigger { value |= 1 << 15; }
    value
}

/// Canonical level-triggered INIT assertion. # C: O(1)
pub fn icr_lo_init_assert() -> u32 { build_icr_lo(0, 0b101, true, true) }

/// Matching level-triggered INIT deassertion. # C: O(1)
pub fn icr_lo_init_deassert() -> u32 { build_icr_lo(0, 0b101, false, true) }

/// Startup IPI carrying the real-mode trampoline page. # C: O(1)
pub fn icr_lo_sipi(startup_page: u8) -> u32 {
    build_icr_lo(startup_page, 0b110, false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_fits_the_active_ceiling() {
        assert!(icr_destination_fits(XAPIC_MAX_APIC_ID, 0xfe));
        assert!(!icr_destination_fits(XAPIC_MAX_APIC_ID, 0xff));
        assert!(icr_destination_fits(u32::MAX, u32::MAX));
    }

    fn mode(cpu: bool, fw: bool, ir: bool, hyp: bool, ext: bool) -> X2apicMode {
        x2apic_mode(X2apicInputs { cpu_supports: cpu, firmware_x2apic: fw, remap_x2apic: ir,
            hyp_x2apic_available: hyp, hyp_msi_ext_dest_id: ext })
    }

    #[test]
    fn x2apic_selection_table() {
        use X2apicMode::*;
        // No CPU support: xAPIC whatever else is offered.
        assert_eq!(mode(false, false, true, true, true), Xapic);
        // Remapped x2APIC: every APIC ID.
        assert_eq!(mode(true, false, true, false, false), X2apic { max_apic_id: u32::MAX });
        assert_eq!(mode(true, true, true, false, false), X2apic { max_apic_id: u32::MAX });
        // Guest without remapping: hypervisor guarantee, 8- or 15-bit IDs.
        assert_eq!(mode(true, false, false, true, false), X2apic { max_apic_id: 255 });
        assert_eq!(mode(true, false, false, true, true), X2apic { max_apic_id: 32767 });
        // Extended destination alone grants nothing.
        assert_eq!(mode(true, false, false, false, true), Xapic);
        // Bare metal without remapping: xAPIC; firmware x2APIC must be left.
        assert_eq!(mode(true, false, false, false, false), Xapic);
        assert_eq!(mode(true, true, false, false, false), Disable);
    }

    #[test]
    fn init_ipi_value_matches_the_sdm() {
        assert_eq!(icr_lo_init_assert(), 0xc500);
        assert_eq!(icr_lo_init_deassert(), 0x8500);
    }

    #[test]
    fn sipi_value_carries_the_startup_page() {
        assert_eq!(icr_lo_sipi(0x08), 0x0608);
        assert_eq!(icr_lo_sipi(0), 0x0600);
    }

    #[test]
    fn icr_low_combines_each_field() {
        let value = build_icr_lo(0x42, 0b001, true, true);
        assert_eq!(value & 0xff, 0x42);
        assert_eq!((value >> 8) & 0x7, 0b001);
        assert_ne!(value & (1 << 14), 0);
        assert_ne!(value & (1 << 15), 0);
    }
}
