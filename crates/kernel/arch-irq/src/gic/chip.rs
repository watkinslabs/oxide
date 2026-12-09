// The one interrupt-controller probe and the model it selected (`22§5`).
//
// Boot discovers the GIC from firmware (`gic_platform::select`), maps exactly
// the windows firmware described, and records the programming model once.
// Every GIC operation (`lines`, `sgi`, `dispatch`, `bringup`) branches on that
// record; nothing else chooses a model or names a base address.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::gic_platform::{self, find_rdist, mpidr_to_rdist_aff, pidr2_is_v3_or_v4, single_rdist_bytes,
                          GicPlatform, GicVersion, Region, MAX_RDIST_REGIONS};
use crate::gicdef::{GICD_PIDR2, GICR_PIDR2, GICR_TYPER};

use super::bringup::GicStatus;

const CHIP_NONE: u8 = 0;
const CHIP_V2: u8 = 2;
const CHIP_V3: u8 = 3;
const PAGE: u64 = hal::PAGE_SIZE_BYTES;

static CHIP: AtomicU8 = AtomicU8::new(CHIP_NONE);
/// Mapped redistributor regions: VA and byte length.
static RDIST_VA: [AtomicU64; MAX_RDIST_REGIONS] = [const { AtomicU64::new(0) }; MAX_RDIST_REGIONS];
static RDIST_LEN: [AtomicU64; MAX_RDIST_REGIONS] = [const { AtomicU64::new(0) }; MAX_RDIST_REGIONS];
static NR_RDIST: AtomicUsize = AtomicUsize::new(0);
static SINGLE_RDIST: AtomicBool = AtomicBool::new(false);
static RDIST_STRIDE: AtomicU64 = AtomicU64::new(0);

/// The selected programming model; `None` before `init`. # C: O(1)
pub fn version() -> Option<GicVersion> {
    match CHIP.load(Ordering::Acquire) {
        CHIP_V2 => Some(GicVersion::V2),
        CHIP_V3 => Some(GicVersion::V3),
        _ => None,
    }
}

/// Whether the memory-mapped-CPU-interface model was selected. # C: O(1)
#[inline(always)]
pub fn is_v2() -> bool { CHIP.load(Ordering::Relaxed) == CHIP_V2 }

/// Map `len` bytes of device MMIO at `pa`; returns the VA of `pa`. # C: O(pages)
/// # SAFETY: firmware described `[pa, pa+len)` as this GIC's registers.
unsafe fn map(pa: u64, len: u64) -> u64 {
    let base = pa & !(PAGE - 1);
    let pages = (pa + len.max(1) - base).div_ceil(PAGE);
    // SAFETY: per fn contract; boot CPU with MmuOps initialised.
    unsafe { mmio_map::map_pages(base, pages) + (pa - base) }
}

fn read32(va: u64) -> u32 {
    // SAFETY: callers pass addresses inside a window `map` returned.
    unsafe { (va as *const u32).read_volatile() }
}

fn read64(va: u64) -> u64 {
    // SAFETY: as `read32`; GICR_TYPER is an aligned 64-bit register.
    unsafe { (va as *const u64).read_volatile() }
}

/// This CPU's redistributor RD-frame VA, found by matching its MPIDR affinity
/// against each frame's `GICR_TYPER`. `None` on the GICv2 model or when no
/// frame claims this CPU. # C: O(redistributor frames)
pub fn this_cpu_rdist() -> Option<u64> {
    let aff = mpidr_to_rdist_aff(hal_aarch64::cpuid::mpidr_el1());
    let single = SINGLE_RDIST.load(Ordering::Acquire);
    let stride = RDIST_STRIDE.load(Ordering::Acquire);
    for i in 0..NR_RDIST.load(Ordering::Acquire) {
        let va = RDIST_VA[i].load(Ordering::Acquire);
        let region = Region { pa: 0, len: RDIST_LEN[i].load(Ordering::Acquire) };
        if !pidr2_is_v3_or_v4(read32(va + GICR_PIDR2 as u64)) { break; }
        if let Some(off) = find_rdist(&region, single, stride, aff, |o| read64(va + o + GICR_TYPER as u64)) {
            return Some(va + off);
        }
    }
    None
}

/// Discover the GIC from firmware, map it, and bring up the distributor and
/// this (boot) CPU's interface. Panics when firmware describes no usable GIC:
/// the kernel cannot take an interrupt without one.
/// # SAFETY: boot CPU, IRQs masked, MmuOps initialised, called once.
/// # C: O(mapped pages + implemented INTIDs)
pub unsafe fn init() -> GicStatus {
    if version().is_some() { return GicStatus::AlreadyOn; }
    let madt = firmware::acpi::madt_gic();
    let dt = if madt.is_none() { firmware::fdt::gic() } else { None };
    let p = gic_platform::select(madt.as_ref(), dt.as_ref());
    assert!(p.is_some(), "No interrupt controller found");
    let Some(p) = p else { return GicStatus::AlreadyOn };
    // SAFETY: per fn contract; windows come from the firmware description.
    unsafe {
        match p.version {
            GicVersion::V2 => init_v2(&p),
            GicVersion::V3 => init_v3(&p),
        }
    }
}

unsafe fn init_v2(p: &GicPlatform) -> GicStatus {
    // SAFETY: firmware-described windows; boot CPU pre-init.
    unsafe {
        let gicd = map(p.dist.pa, p.dist.len);
        let gicc = map(p.cpu_if.pa, p.cpu_if.len);
        super::regs::GICD_VA.store(gicd, Ordering::Release);
        let (typer, gicd_iidr, gicc_iidr) = super::v2::init(gicd, gicc);
        CHIP.store(CHIP_V2, Ordering::Release);
        super::v2::cpu_init();
        super::sgi::enable_ipis_this_cpu();
        hal_aarch64::timer::timer_disarm();
        super::lines::enable_intid_level(crate::gicdef::CNTV_PPI);
        GicStatus::EnabledV2 { typer, gicd_iidr, gicc_iidr }
    }
}

unsafe fn init_v3(p: &GicPlatform) -> GicStatus {
    // SAFETY: firmware-described windows; boot CPU pre-init.
    unsafe {
        let gicd = map(p.dist.pa, p.dist.len);
        let pidr2 = read32(gicd + GICD_PIDR2 as u64);
        for (i, r) in p.rdist[..p.nr_rdist].iter().enumerate() {
            let len = if r.len == 0 { single_rdist_bytes(pidr2) } else { r.len };
            RDIST_VA[i].store(map(r.pa, len), Ordering::Release);
            RDIST_LEN[i].store(len, Ordering::Release);
        }
        SINGLE_RDIST.store(p.single_rdist, Ordering::Release);
        RDIST_STRIDE.store(p.rdist_stride, Ordering::Release);
        NR_RDIST.store(p.nr_rdist, Ordering::Release);
        let rd = this_cpu_rdist();
        assert!(rd.is_some(), "boot CPU has no GIC redistributor");
        let Some(rd) = rd else { return GicStatus::AlreadyOn };
        CHIP.store(CHIP_V3, Ordering::Release);
        super::bringup::enable(gicd, rd)
    }
}

/// Secondary-CPU half of the bring-up, run on the CPU itself: its CPU
/// interface, the IPI SGIs, and every PPI registered before it started.
/// # SAFETY: on the AP at EL1, IRQs masked, after `init` on the boot CPU.
/// # C: O(redistributor frames + 32)
pub unsafe fn secondary_cpu_init() {
    // SAFETY: per fn contract; each step touches only this CPU's interface.
    unsafe {
        if is_v2() {
            super::v2::cpu_init();
            super::sgi::enable_ipis_this_cpu();
            hal_aarch64::timer::timer_disarm();
            super::lines::enable_registered_ppis_this_cpu();
            return;
        }
        let Some(rd) = this_cpu_rdist() else { return };
        super::bringup::ap_cpu_interface_enable(rd);
        super::sgi::enable_sgi_on(rd, super::sgi::RESCHED_SGI);
        super::sgi::enable_sgi_on(rd, super::sgi::CALL_FUNCTION_SGI);
        hal_aarch64::timer::timer_disarm();
        super::lines::enable_registered_ppis_on(rd);
    }
}

/// This CPU's SGI/PPI enable word. # C: O(redistributor frames)
pub fn private_enables() -> u32 {
    use crate::gicdef::{GICR_ISENABLER0, GICR_SGI_OFFSET};
    // SAFETY: `init` mapped the distributor (banked word) or this CPU's
    // redistributor SGI frame.
    if is_v2() { return unsafe { super::v2::private_enables() }; }
    this_cpu_rdist().map(|rd| read32(rd + GICR_SGI_OFFSET + GICR_ISENABLER0 as u64)).unwrap_or(0)
}

/// Memory-mapped CPU-interface VA; 0 on the redistributor model. # C: O(1)
pub fn cpu_if_va() -> u64 { super::v2::GICC_VA.load(Ordering::Acquire) }

/// Distributor VA (diagnostics); 0 before `init`. # C: O(1)
pub fn dist_va() -> u64 { super::regs::GICD_VA.load(Ordering::Acquire) }
