// MADT GIC inventory (ACPI 6.5 §5.2.12.14–17): the distributor, the CPU
// interfaces and the redistributors, collected during the MADT walk and read
// by the interrupt-controller probe. Pure over entry bytes; `decode_madt` owns
// the table walk and feeds each GIC subtable here.

use sync::{Devices, Spinlock};

/// MADT subtable types this inventory consumes.
pub const MADT_GICC: u8 = 11;
pub const MADT_GICD: u8 = 12;
pub const MADT_GICR: u8 = 14;

/// GICC `flags` bits.
pub const GICC_ENABLED: u32 = 1 << 0;

/// Field offsets within the GICC subtable.
const GICC_FLAGS: usize = 12;
const GICC_BASE: usize = 32;
const GICC_GICR_BASE: usize = 60;
/// Shortest GICC that carries the redistributor base (ACPI 5.1 layout).
const GICC_MIN_LEN: usize = 76;
/// Field offsets within the GICD subtable.
const GICD_BASE: usize = 8;
const GICD_VERSION: usize = 20;
const GICD_LEN: usize = 24;
/// Field offsets within the GICR subtable.
const GICR_BASE: usize = 4;
const GICR_LENGTH: usize = 12;
const GICR_LEN: usize = 16;

/// Redistributor regions retained from GICR subtables.
pub const MAX_MADT_GICR: usize = 8;
/// Per-CPU redistributor frames retained from GICC subtables.
pub const MAX_MADT_GICC_RDIST: usize = 64;

/// The first GICD subtable.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MadtGicd {
    pub pa: u64,
    /// ACPI GIC version: 0 none-stated, 1..4 = GICv1..GICv4.
    pub version: u8,
}

/// GIC description gathered from one MADT.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MadtGic {
    pub gicd: Option<MadtGicd>,
    /// GICC count seen, enabled or not.
    pub nr_gicc: u32,
    /// Memory-mapped CPU-interface base shared by every GICC.
    pub cpu_if_pa: u64,
    /// Two GICCs named different CPU-interface bases: no banked interface.
    pub cpu_if_conflict: bool,
    /// `(base, length)` per GICR subtable.
    pub gicr: [(u64, u32); MAX_MADT_GICR],
    pub nr_gicr: usize,
    /// Redistributor frame per enabled GICC with a nonzero base.
    pub gicc_rdist: [u64; MAX_MADT_GICC_RDIST],
    pub nr_gicc_rdist: usize,
}

impl MadtGic {
    pub const EMPTY: Self = Self { gicd: None, nr_gicc: 0, cpu_if_pa: 0, cpu_if_conflict: false,
        gicr: [(0, 0); MAX_MADT_GICR], nr_gicr: 0, gicc_rdist: [0; MAX_MADT_GICC_RDIST], nr_gicc_rdist: 0 };

    /// Account one MADT subtable (`entry[0]` = type, `entry[1]` = length).
    /// Non-GIC and short subtables are ignored. # C: O(1)
    pub fn note(&mut self, entry: &[u8]) {
        let (Some(&ty), true) = (entry.first(), entry.len() >= 2) else { return };
        match ty {
            MADT_GICC if entry.len() >= GICC_MIN_LEN => {
                let flags = le32(entry, GICC_FLAGS);
                let base = le64(entry, GICC_BASE);
                if self.nr_gicc != 0 && base != self.cpu_if_pa { self.cpu_if_conflict = true; }
                self.cpu_if_pa = base;
                self.nr_gicc += 1;
                let rd = le64(entry, GICC_GICR_BASE);
                if flags & GICC_ENABLED != 0 && rd != 0 && self.nr_gicc_rdist < MAX_MADT_GICC_RDIST {
                    self.gicc_rdist[self.nr_gicc_rdist] = rd;
                    self.nr_gicc_rdist += 1;
                }
            }
            MADT_GICD if entry.len() >= GICD_LEN && self.gicd.is_none() => {
                self.gicd = Some(MadtGicd { pa: le64(entry, GICD_BASE), version: entry[GICD_VERSION] });
            }
            MADT_GICR if entry.len() >= GICR_LEN && self.nr_gicr < MAX_MADT_GICR => {
                self.gicr[self.nr_gicr] = (le64(entry, GICR_BASE), le32(entry, GICR_LENGTH));
                self.nr_gicr += 1;
            }
            _ => {}
        }
    }
}

fn le32(b: &[u8], off: usize) -> u32 { u32::from_le_bytes(b[off..off + 4].try_into().unwrap_or([0; 4])) }
fn le64(b: &[u8], off: usize) -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap_or([0; 8])) }

static MADT_GIC: Spinlock<MadtGic, Devices> = Spinlock::new(MadtGic::EMPTY);

/// Account one subtable of the boot MADT. # C: O(1)
pub(crate) fn record(entry: &[u8]) { MADT_GIC.lock().note(entry); }

/// The boot MADT's GIC description; `None` when no GICD was declared.
/// # C: O(1)
pub fn madt_gic() -> Option<MadtGic> {
    let g = *MADT_GIC.lock();
    g.gicd.map(|_| g)
}

#[cfg(test)]
#[path = "madt_gic/tests.rs"]
mod tests;
