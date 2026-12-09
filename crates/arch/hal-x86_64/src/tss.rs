// x86_64 64-bit TSS install per Intel SDM Vol. 3 §7.7.
//
// Single static TSS (BSS), referenced by a 16-byte system descriptor
// in the kernel-owned GDT at selector 0x48. `ltr 0x48` loads it.
//
// IST (SMP hardening): `setup_ist_stacks(cpu)` allocates per-CPU
// exception stacks for the fatal / nesting-prone vectors and publishes
// their tops into CPU `cpu`'s TSS IST slots. Linux-faithful assignment
// (`IST_INDEX_*` + 1 → gate field):
//   IST1 = #DF (double fault)   IST2 = NMI
//   IST3 = #DB (debug)          IST4 = #MC (machine check)
// #PF is DELIBERATELY left on RSP0 (Linux does the same): page faults
// nest legitimately (demand paging, copy-to-user fault, vmalloc fault),
// and a single per-CPU IST stack is NOT re-entrant — a nested #PF on its
// own IST would clobber the outer frame. The gate `ist` index is per-gate
// (shared IDT); the STACK it selects is per-CPU via the running CPU's TSS.
//
// Module manifest:
//   this file    — `Tss64` hardware header, the per-CPU `TssFull` statics,
//                  RSP0/IST publication, `ltr` install.
//   io_bitmap.rs — the appended I/O permission windows (`ioperm`/`iopl`
//                  enforcement), their offsets, the descriptor limit, and the
//                  per-CPU window programming used by the switch path.
//
// 64-bit TSS layout (104 B header, I/O bitmap appended after it):
//   0x00  reserved (4)
//   0x04  RSP0 (8)         ← kernel stack on CPL3→CPL0 transition
//   0x0C  RSP1 (8)
//   0x14  RSP2 (8)
//   0x1C  reserved (8)
//   0x24  IST1..IST7 (7×8)
//   0x5C  reserved (8)
//   0x64  reserved (2)
//   0x66  IO-bitmap base offset (2)  ← `io_bitmap::IO_BITMAP_OFFSET_*`
//   0x68  I/O permission windows (`TssIoBitmap`, 16400 B)
//
// 16-byte system descriptor at GDT[9..11]:
//   bits 0..15   limit_lo (= `io_bitmap::KERNEL_TSS_LIMIT`)
//   bits 16..39  base_lo (24)
//   bits 40..47  access (P|DPL|S=0|TYPE=9)  → 0x89 (avail 64-bit TSS)
//   bits 48..51  limit_hi
//   bits 52..55  flags (G=0 for byte gran)
//   bits 56..63  base_mid (8)
//   bits 64..95  base_hi (32)
//   bits 96..127 reserved zero

extern crate alloc;

pub mod io_bitmap;

use core::cell::UnsafeCell;

pub use io_bitmap::{TssIoBitmap, KERNEL_TSS_LIMIT};

/// Selector for the kernel TSS in the GDT (offset 0x50, post-P2-02).
pub const TSS_SEL: u16 = 0x50;

/// Per-CPU IST exception-stack size. 16 KiB (Linux `EXCEPTION_STKSZ`
/// scale): enough for the deepest fault-handler call chain plus the
/// hardware-pushed frame, small enough to afford one set per online CPU.
pub const IST_STACK_BYTES: usize = 16 * 1024;

/// Number of distinct IST stacks populated per CPU (IST1..IST4).
// Count entry of the IST assignment table below. `setup_ist_stacks` and
// `install_ist_gates` both name the four slots individually rather than
// looping, so nothing reads the count — it stays as the table's declared
// cardinality (and the `# C:` bound on `setup_ist_stacks`).
#[allow(dead_code, reason = "cardinality entry of the IST_DF/IST_NMI/IST_DB/IST_MC assignment table; the four slots are enumerated explicitly, not looped over")]
pub const NR_IST: usize = 4;

/// IST gate-index assignments (1-based: matches the IDT gate `ist` field;
/// 0 there means "use RSP0"). Linux scheme (`IST_INDEX_* + 1`).
pub const IST_DF:  u8 = 1; // #DF  double fault
pub const IST_NMI: u8 = 2; // NMI  non-maskable interrupt
pub const IST_DB:  u8 = 3; // #DB  debug
pub const IST_MC:  u8 = 4; // #MC  machine check

/// 64-bit TSS, repr(C, packed) per Intel SDM Vol. 3 Fig. 7-11. The
/// 4-byte misalignment of the RSP fields (offsets 0x04/0x0C/0x14)
/// matches hardware's expected layout.
#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct Tss64 {
    pub _resv0:  u32,
    pub rsp0:    u64,
    pub rsp1:    u64,
    pub rsp2:    u64,
    pub _resv1:  u64,
    pub ist1:    u64,
    pub ist2:    u64,
    pub ist3:    u64,
    pub ist4:    u64,
    pub ist5:    u64,
    pub ist6:    u64,
    pub ist7:    u64,
    pub _resv2:  u64,
    pub _resv3:  u16,
    pub iomap_base: u16,
}

impl Tss64 {
    /// All-zero header. `iomap_base` is zero — NOT a usable "no bitmap"
    /// value, since offset 0 aims the CPU's port check at the header itself.
    /// `io_bitmap::init_for_cpu` replaces it with `IO_BITMAP_OFFSET_INVALID`
    /// before this CPU's `ltr`; the zero image is what puts the 1 MiB of
    /// per-CPU bitmap in `.bss` instead of the kernel image.
    /// # C: O(1)
    pub const fn empty() -> Self {
        Self {
            _resv0: 0,
            rsp0: 0, rsp1: 0, rsp2: 0,
            _resv1: 0,
            ist1: 0, ist2: 0, ist3: 0, ist4: 0,
            ist5: 0, ist6: 0, ist7: 0,
            _resv2: 0,
            _resv3: 0,
            iomap_base: 0,
        }
    }
}

/// The complete per-CPU TSS: the 104-byte hardware header the CPU reads for
/// RSP0/IST, immediately followed by the two I/O permission windows the
/// header's `iomap_base` selects between. The descriptor limit
/// (`io_bitmap::KERNEL_TSS_LIMIT`) covers the whole struct.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct TssFull {
    pub hw: Tss64,
    pub io: TssIoBitmap,
}

impl TssFull {
    /// # C: O(1)
    pub const fn empty() -> Self { Self { hw: Tss64::empty(), io: TssIoBitmap::zeroed() } }
}

// Page-aligned like the reference: the hardware header must not straddle a
// page boundary, and the alignment also keeps each CPU's bitmap off its
// neighbour's cache lines.
#[repr(C, align(4096))]
struct TssCell(UnsafeCell<TssFull>);

// SAFETY: each CPU mutates only its OWN slot (`TSS[current_cpu()]`) via
// `set_rsp0`; the 8-byte RSP0 store is a single mov, and the CPU re-reads
// RSP0 only on its own CPL3→CPL0 transition (serialized by the transition).
// No cross-CPU sharing of a slot, so no data race.
unsafe impl Sync for TssCell {}

/// Per-CPU TSS count. Matches the architecture per-CPU transport bound: one TSS per possible
/// CPU so each AP scheduling user tasks has its own RSP0 (a shared TSS
/// would clobber across CPUs on every switch). GDT carries one 16-byte
/// TSS descriptor per slot at selector `TSS_SEL + cpu*0x10`.
pub const NR_TSS: usize = hal::MAX_CPUS;

/// Per-CPU TSS array. CPU `i` uses `TSS[i]`, loaded via `ltr(TSS_SEL +
/// i*0x10)` and updated via `set_rsp0` (indexed by `current_cpu()`).
static TSS: [TssCell; NR_TSS] =
    [const { TssCell(UnsafeCell::new(TssFull::empty())) }; NR_TSS];

/// Exclusive reference to CPU `cpu`'s TSS. Every writer is that CPU itself
/// (RSP0 on switch, IST at bring-up, the I/O window), so no slot is ever
/// written from two CPUs.
///
/// # SAFETY: caller is CPU `cpu` (or its single-threaded bring-up / a hosted
/// test), and must not hold two overlapping borrows of the same slot.
/// # C: O(1)
pub(crate) unsafe fn tss_mut(cpu: usize) -> &'static mut TssFull {
    // SAFETY: sole-writer contract handed down from this fn's own contract; the static outlives the kernel.
    unsafe { &mut *TSS[cpu.min(NR_TSS - 1)].0.get() }
}

/// Linear address of CPU `cpu`'s TSS. Used by `gdt::install_kernel_gdt`
/// to stamp the per-CPU TSS descriptors' split base fields.
/// # C: O(1)
pub fn tss_base_addr(cpu: usize) -> u64 {
    TSS[cpu.min(NR_TSS - 1)].0.get() as u64
}

/// Update THIS CPU's RSP0 (kernel stack used on ring3→ring0 transition).
/// Called by the context-switch path (per-task kernel stack). Indexes the
/// per-CPU TSS by `current_cpu()` so an AP never clobbers the BSP's RSP0.
/// # SAFETY: caller asserts `rsp0` is the high end of a writable kernel
/// stack belonging to the about-to-run task on THIS CPU; runs preempt-off
/// on the owning CPU.
/// # C: O(1)
/// # Ctx: process|context-switch path
pub unsafe fn set_rsp0(rsp0: u64) {
    use hal::CpuOps;
    let cpu = (crate::X86CpuOps::current_cpu() as usize).min(NR_TSS - 1);
    // SAFETY: this CPU is the sole writer of its own slot; single mov store.
    let tss = unsafe { tss_mut(cpu) };
    tss.hw.rsp0 = rsp0;
}

/// Allocate CPU `cpu`'s per-CPU IST exception stacks (#DF/NMI/#DB/#MC) and
/// publish their 16-byte-aligned tops into that CPU's TSS IST slots. Stacks
/// are leaked (live for the kernel's lifetime — an exception stack must
/// never be freed underneath the CPU). MUST run AFTER the global allocator
/// is up: BSP from `kmain` post-heap-init, each AP from `ap_main_x86` right
/// after `install_tss_for_cpu` and BEFORE it enables interrupts (`sti`), so
/// the AP's TSS IST slots are non-zero before any IST-routed fault can fire.
///
/// Pairs with `idt::install_ist_gates`, which sets the (shared) IDT gate
/// `ist` indices; that must run only AFTER the BSP's slots are populated
/// here, or a fault would vector to a zero stack top.
///
/// # SAFETY: caller owns CPU `cpu`'s bring-up (it is the sole writer of its
/// own TSS slot); runs single-threaded for that CPU with the allocator live.
/// # C: O(NR_IST)
/// # Ctx: pre-init (BSP) | AP bring-up, IRQ-off
pub unsafe fn setup_ist_stacks(cpu: u16) {
    use alloc::boxed::Box;
    let cpu = (cpu as usize).min(NR_TSS - 1);
    use crate::fault::stack_info::{register_fixed, FixedStack};
    // 16 KiB zeroed stack; leak it, register its bounds for the unwinder, and
    // return a 16-aligned top (RSP grows down).
    let mk = |which: FixedStack| -> u64 {
        let s: Box<[u8]> = alloc::vec![0u8; IST_STACK_BYTES].into_boxed_slice();
        let base = Box::leak(s).as_ptr() as u64;
        register_fixed(cpu, which, base, base + IST_STACK_BYTES as u64);
        (base + IST_STACK_BYTES as u64) & !0xf
    };
    let (df, nmi, db, mc) = (mk(FixedStack::Df), mk(FixedStack::Nmi), mk(FixedStack::Db), mk(FixedStack::Mc));
    // SAFETY: this CPU is the sole writer of its own TSS slot during setup;
    // each store is an aligned 8-byte mov to a field the CPU only re-reads
    // when it takes the matching IST-routed exception (serialized by entry).
    let tss = unsafe { tss_mut(cpu) };
    tss.hw.ist1 = df;  // IST_DF
    tss.hw.ist2 = nmi; // IST_NMI
    tss.hw.ist3 = db;  // IST_DB
    tss.hw.ist4 = mc;  // IST_MC
}

/// Read CPU `cpu`'s TSS IST slot `ist` (1..=7). Test-only helper: not
/// re-exported by `lib.rs`, and the kernel reads the slots through the CPU's
/// own IST-routed entry rather than through Rust.
/// # C: O(1)
#[cfg(test)]
pub fn tss_ist(cpu: usize, ist: u8) -> u64 {
    // SAFETY: read-only load of a u64 field; no concurrent writer once
    // `setup_ist_stacks` has run for this CPU (slots are write-once).
    let tss = unsafe { tss_mut(cpu) };
    match ist {
        1 => tss.hw.ist1, 2 => tss.hw.ist2, 3 => tss.hw.ist3, 4 => tss.hw.ist4,
        5 => tss.hw.ist5, 6 => tss.hw.ist6, 7 => tss.hw.ist7, _ => 0,
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
core::arch::global_asm!(
    ".section .text",
    ".globl oxide_load_tr",
    ".type  oxide_load_tr, @function",
    // di = TSS selector. Loads TR; CPU marks the descriptor's TYPE
    // = busy 64-bit TSS (0xB) on success.
    "oxide_load_tr:",
    "    ltr di",
    "    ret",
    ".size oxide_load_tr, . - oxide_load_tr",
);

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
extern "C" {
    fn oxide_load_tr(sel: u16);
}

/// Load the task register with `TSS_SEL`. Pre-condition: GDT is the
/// kernel-owned one (`gdt::install_kernel_gdt` ran), TSS descriptor
/// at `TSS_SEL` is present and TYPE=0x9 (available, not busy).
///
/// # SAFETY: caller is the boot path; runs single-CPU with IRQs
/// masked. Once-per-boot (re-loading the same selector marks it busy
/// then reload would #GP).
/// # C: O(1)
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn install_tss() {
    // Boot CPU is always cpu 0 here, and this runs in EARLY boot
    // (boot-x86_64 GDT/TSS install) BEFORE `set_percpu_base` sets gs — so
    // it must NOT read `current_cpu()` (gs:0 would be garbage → wrong
    // selector → bad TSS → first user task's ring3→ring0 wedges). The
    // BSP's TSS is slot 0 → `TSS_SEL` (0x50). An AP loads its own via
    // `install_tss_for_cpu` after its gs is established.
    // SAFETY: ltr 0x50 with the GDT slot-0 descriptor TYPE=0x9 (avail).
    unsafe { install_tss_for_cpu(0); }
}

/// Rebuild and load CPU `cpu`'s task register with its own per-CPU TSS selector
/// (`TSS_SEL + cpu*0x10`). Called from AP bring-up AFTER the AP's gs /
/// per-CPU area is established. Each CPU ltr's a DISTINCT descriptor, so
/// the busy bit is per-descriptor (no cross-CPU #GP on the same selector).
/// # SAFETY: caller is the owning CPU's bring-up, CPL=0, IRQs masked; the
/// GDT is loaded and no other CPU can load or rewrite this CPU's descriptor.
/// # C: O(1)
pub unsafe fn install_tss_for_cpu(cpu: u16) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let sel = TSS_SEL + cpu * 0x10;
        // The I/O windows must be real BEFORE the CPU can consult them: the
        // statics are zero-filled, and a zero `iomap_base` inside the
        // descriptor limit would let ring 3 pass the port check against the
        // TSS header's own (mostly zero) bytes.
        // SAFETY: this is CPU `cpu`'s own bring-up, single-threaded, and it is the sole writer of its TSS slot.
        unsafe { io_bitmap::init_for_cpu(cpu as usize); }
        // The prior incarnation marked this shared-GDT entry busy. INIT resets
        // TR, not the descriptor bytes, so every CPU bring-up republishes the
        // complete available descriptor before `ltr`.
        // SAFETY: this stopped/current CPU exclusively owns its descriptor pair.
        unsafe { crate::gdt::reset_tss_descriptor(cpu as usize); }
        // SAFETY: single `ltr`; legal at CPL=0; reset above made the descriptor available.
        unsafe { oxide_load_tr(sel); }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    {
        // SAFETY: hosted build has no `ltr`, but the window init is pure
        // memory and keeps the hosted TSS image identical to the kernel's.
        unsafe { io_bitmap::init_for_cpu(cpu as usize); }
    }
}

/// Republish the descriptor named by a saved TR and load it.
/// # SAFETY: `sel` names this stopped/current CPU's canonical per-CPU TSS;
/// the kernel GDT is loaded and IRQs are masked.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn reload_saved_tr(sel: u16) {
    if sel == 0 { return; }
    if let Some(offset) = sel.checked_sub(TSS_SEL) {
        let cpu = usize::from(offset >> 4);
        if offset & 0x0f == 0 && cpu < NR_TSS {
            // SAFETY: validated selector maps one-to-one to the caller-owned descriptor.
            unsafe { crate::gdt::reset_tss_descriptor(cpu); }
        }
    }
    // SAFETY: caller guarantees the saved selector is canonical; preserving
    // `ltr` here also preserves fail-closed behavior for a corrupt record.
    unsafe { oxide_load_tr(sel); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tss_size_is_104() {
        // SDM Vol. 3 §7.7: the 64-bit TSS header is 104 bytes; the I/O
        // permission windows are appended after it.
        assert_eq!(core::mem::size_of::<Tss64>(), 104);
        assert_eq!(core::mem::offset_of!(TssFull, io), 104);
    }

    #[test]
    fn tss_field_offsets() {
        // SDM Vol. 3 Fig. 7-11; layout is hardware-fixed.
        assert_eq!(core::mem::offset_of!(Tss64, rsp0), 0x04);
        assert_eq!(core::mem::offset_of!(Tss64, rsp1), 0x0C);
        assert_eq!(core::mem::offset_of!(Tss64, rsp2), 0x14);
        assert_eq!(core::mem::offset_of!(Tss64, ist1), 0x24);
        assert_eq!(core::mem::offset_of!(Tss64, ist7), 0x24 + 6 * 8);
        assert_eq!(core::mem::offset_of!(Tss64, iomap_base), 0x66);
    }

    #[test]
    fn zeroed_tss_gets_an_invalid_iomap_base_at_install() {
        // The static image is all-zero so the 64 per-CPU bitmaps live in
        // `.bss`. Zero is NOT a safe resting value — it aims the CPU's port
        // check at the TSS header — so the install path must replace it with
        // a base outside the descriptor limit before `ltr`.
        let base = Tss64::empty().iomap_base;
        assert_eq!(base, 0);
        let cpu = 11u16;
        // SAFETY: hosted single-threaded test; sole writer of TSS[11].
        unsafe { install_tss_for_cpu(cpu); }
        assert_eq!(io_bitmap::iomap_base(cpu as usize), io_bitmap::IO_BITMAP_OFFSET_INVALID);
    }

    #[test]
    fn tss_sel_is_0x50() {
        // P2-02 moved TSS to sel 0x50 to make room for the
        // user CS32/DS/CS64 sysret triple at 0x38/0x40/0x48.
        assert_eq!(TSS_SEL, 0x50);
    }

    #[test]
    fn tss_base_addr_stable() {
        let a = tss_base_addr(0);
        let b = tss_base_addr(0);
        assert_eq!(a, b, "TSS base is a static; must be stable across calls");
        assert_ne!(a, 0, "must point at the actual TSS static");
        // Distinct CPUs get distinct TSS slots (per-CPU RSP0, no clobber).
        assert_ne!(tss_base_addr(0), tss_base_addr(1), "per-CPU TSS slots distinct");
    }

    #[test]
    fn set_rsp0_round_trip() {
        // On host, current_cpu() == 0, so set_rsp0 writes TSS[0].
        // SAFETY: hosted test entry; single-threaded with no concurrent writers; defers to set_rsp0 whose contract requires single-CPU serialisation.
        unsafe { set_rsp0(0xDEAD_BEEF_CAFE_BABE); }
        // SAFETY: hosted test; only this thread accesses TSS, so a raw read of the UnsafeCell payload races nothing.
        let read = unsafe { tss_mut(0) }.hw.rsp0;
        assert_eq!(read, 0xDEAD_BEEF_CAFE_BABE);
        // SAFETY: hosted test reset; same single-thread justification as the prior set_rsp0 call above.
        unsafe { set_rsp0(0); }
    }

    #[test]
    fn setup_ist_stacks_populates_slots() {
        // After setup, IST1..IST4 (DF/NMI/DB/MC) must be non-zero, distinct,
        // and 16-aligned tops; IST5..IST7 stay zero (#PF et al. use RSP0).
        let cpu = 2u16; // avoid TSS[0] used by other tests' set_rsp0
        // SAFETY: hosted single-threaded test; sole writer of TSS[2]'s slot;
        // allocator (std) is live. Leaks 4×16 KiB — acceptable in a test.
        unsafe { setup_ist_stacks(cpu); }
        let c = cpu as usize;
        let (df, nmi, db, mc) = (tss_ist(c, IST_DF), tss_ist(c, IST_NMI),
                                 tss_ist(c, IST_DB), tss_ist(c, IST_MC));
        for v in [df, nmi, db, mc] {
            assert_ne!(v, 0, "IST slot must be a real stack top");
            assert_eq!(v & 0xf, 0, "IST top must be 16-aligned");
        }
        // Distinct stacks (a shared one would clobber across nested vectors).
        assert_ne!(df, nmi); assert_ne!(nmi, db); assert_ne!(db, mc);
        assert_eq!(tss_ist(c, 5), 0, "IST5 must stay zero (#PF on RSP0)");
        assert_eq!(tss_ist(c, 6), 0);
        assert_eq!(tss_ist(c, 7), 0);
    }

    #[test]
    fn install_tss_compiles_on_host() {
        // SAFETY: hosted; the asm path is cfg'd out so this exercises
        // only the no-op fallback.
        unsafe { install_tss() };
    }
}
