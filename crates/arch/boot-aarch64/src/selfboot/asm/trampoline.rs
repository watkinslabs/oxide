// MMU trampoline: runs with the MMU off at whatever physical address the image
// was loaded at, builds the boot page tables, enables the MMU and jumps to the
// kernel's higher-half VMA. Table extents and descriptors come from
// `linear_map`, so the tables `tables.rs` reserves and the arithmetic that
// fills them here are the same constants.

core::arch::global_asm!(
    r#"
    /* ---- MMU trampoline (runs MMU off; phys = wherever loaded) ----- */
    .section .text.boot, "ax"
    .global _arm_entry
_arm_entry:
    /* Distinguish EFI (MMU on; x0=handle, x1=systab) from booti (MMU
       off; x0=DTB). On EFI, run the stub: it returns DTB in x0 and
       leaves boot services exited; then drop the MMU and join booti. */
    mrs     x9, sctlr_el1
    tbz     x9, #0, 1f            /* M==0 -> booti, x0 already = DTB     */
    str     x30, [sp, #-16]!
    bl      efi_stub_setup        /* (x0=handle,x1=systab) -> x0 = DTB   */
    ldr     x30, [sp], #16
    tbz     x0, #63, .Lefi_handoff_ok
    ret                               /* EFI_STATUS, firmware still owns entry context */
.Lefi_handoff_ok:
    mov     x21, x0               /* save DTB across the cache flush     */
    /* GRUB/UEFI copied the image into RAM with the D-cache ON, so the
       loaded code + the page tables we are about to build can sit dirty
       in cache. We are about to run MMU+cache OFF, where fetches/walks
       read RAM directly — clean+invalidate the whole D-cache to PoC and
       invalidate the I-cache first, or _arm_high faults on a stale line. */
    bl      __efi_dcache_flush_all
    mov     x0, x21
    mrs     x9, sctlr_el1         /* drop MMU+caches (still identity)    */
    bic     x9, x9, #(1 << 0)     /* M  */
    bic     x9, x9, #(1 << 2)     /* C  */
    bic     x9, x9, #(1 << 12)    /* I  */
    msr     sctlr_el1, x9
    isb
    dsb     sy
    tlbi    vmalle1
    ic      iallu
    dsb     sy
    isb
1:
    mov     x19, x0               /* preserve DTB phys across the dance */

    /* breadcrumb 'A' to PL011 DR @ 0x0900_0000 (QEMU UART, no init)   */
    movz    x9, #0x0900, lsl #16
    mov     w10, #0x41
    str     w10, [x9]

    /* If at EL2, drop to EL1. cortex-a72 on `virt` enters at EL2.     */
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    /* breadcrumb: ASCII EL digit ('1' or '2')                        */
    movz    x9, #0x0900, lsl #16
    add     w10, w0, #0x30
    str     w10, [x9]
    cmp     x0, #2
    b.ne    1f
    /* EL2: route EL1 as AArch64, allow EL1 timer, seed SCTLR_EL1.     */
    movz    x0, #0x8000, lsl #16  /* HCR_EL2.RW (bit 31)               */
    msr     hcr_el2, x0
    mov     x0, #3                /* CNTHCTL_EL2.EL1PCTEN|EL1PCEN      */
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr
    /* GICv3 CPU interface: ICC_SRE_EL2 = Enable|DFB|DIB|SRE (0xf) so
       EL1 may use the ICC_ system registers; without SRE the kernel's
       GICv3 init cannot deliver IRQs (the timer tick never fires and
       the scheduler wedges). Only when ID_AA64PFR0_EL1.GIC reports the
       system-register interface: on a GICv2-only PE ICC_SRE_EL2 is an
       undefined encoding.                                            */
    mrs     x0, id_aa64pfr0_el1
    ubfx    x0, x0, #24, #4
    cbz     x0, 2f
    mov     x0, #0xf
    msr     S3_4_C12_C9_5, x0     /* ICC_SRE_EL2 */
    isb
2:
    /* (SCTLR_EL1 left at QEMU's EL1 reset value — setting it to
       0x30d00800 here wedged the later MMU enable.) */
    movz    x0, #0x03c5           /* SPSR_EL2: EL1h, DAIF masked       */
    msr     spsr_el2, x0
    adr     x0, 1f                /* ELR_EL2 = phys label 1f           */
    msr     elr_el2, x0
    eret
1:
    /* breadcrumb 'B' (now definitely EL1)                            */
    movz    x9, #0x0900, lsl #16
    mov     w10, #0x42
    str     w10, [x9]

    /* l1_ident[0] = Device 1 GiB block @0 (GIC, PL011).
       block desc: OA | AF(1<<10) | SH | AttrIdx<<2 | type(0b01).
       Device: AttrIdx0, SH=0  -> 0x401.                              */
    adrp    x1, _sb_l1_ident
    add     x1, x1, #:lo12:_sb_l1_ident
    mov     x2, #{device_bits}
    str     x2, [x1, #0]
    /* l1_ident[device slots .. end] = Device 1 GiB blocks. Covers the
       virt PCIe ECAM/MMIO windows at high phys (e.g. 0x40_1000_0000 =
       256 GiB) so HHDM-based PCIe enumeration doesn't fault. RAM ends
       below the first of these, so device attrs there are correct.   */
    mov     x2, #{device_first_slot}
    mov     x5, #{device_bits}          /* device-block attr bits      */
2:
    lsl     x6, x2, #30                 /* OA = i * 1 GiB              */
    orr     x6, x6, x5
    str     x6, [x1, x2, lsl #3]        /* l1_ident[i]                 */
    add     x2, x2, #1
    cmp     x2, #{l1_entries}
    b.lt    2b

    /* The RAM slots are built at PAGE granularity instead of 1 GiB
       blocks, so a single page can later be taken out of the kernel's
       view of RAM without re-granularising a live mapping — which this
       architecture only guarantees free of translation-conflict aborts
       when the implementation says so, and the CPU models we boot do
       not say so. Device space keeps its blocks: nothing is ever
       removed from it and paging it would cost orders of magnitude
       more static memory than paging RAM.
       l1_ident[RAM slots] -> _sb_l2_hhdm -> _sb_l3_hhdm -> RAM.
       Every count and descriptor below is the constant `linear_map`
       is tested against, so the reserved tables and the arithmetic
       that fills them cannot drift apart.                            */
    adrp    x7, _sb_l2_hhdm
    add     x7, x7, #:lo12:_sb_l2_hhdm
    adrp    x8, _sb_l3_hhdm
    add     x8, x8, #:lo12:_sb_l3_hhdm
    /* Bottom level: leaf j outputs RAM base + j*4 KiB, Normal-WB
       inner-shareable, access flag set — the attributes the blocks it
       replaces carried, differing only in descriptor kind.           */
    mov     x2, #0
    mov     x4, #{page_bits}
    mov     x6, #{ram_base}
    mov     x5, #{l3_entries}
14:
    lsl     x3, x2, #12
    add     x3, x3, x6
    orr     x3, x3, x4
    str     x3, [x8, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x5
    b.lt    14b
    /* L2 level: entry j -> the j-th bottom-level table. The tables are
       contiguous, so one flat index spans every RAM slot's L2 table.  */
    mov     x2, #0
    mov     x5, #{l3_tables}
15:
    lsl     x3, x2, #12
    add     x3, x3, x8
    orr     x3, x3, #{table_bits}
    str     x3, [x7, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x5
    b.lt    15b
    /* l1_ident[RAM slots] -> the L2 tables.                          */
    mov     x2, #0
16:
    lsl     x3, x2, #12
    add     x3, x3, x7
    orr     x3, x3, #{table_bits}
    add     x4, x2, #{ram_first_slot}
    str     x3, [x1, x4, lsl #3]
    add     x2, x2, #1
    cmp     x2, #{ram_slots}
    b.lt    16b

    /* The PE loader, raw Image and firmware blobs may be above 4 GiB.
       Give their physical slots a temporary Normal identity/HHDM alias
       until the RAM descriptor walk installs the final page tables. */
    adrp    x0, _arm_image_start
    movz    x1, #:abs_g0_nc:__image_size
    movk    x1, #:abs_g1_nc:__image_size
    movk    x1, #:abs_g2_nc:__image_size
    bl      .Lboot_normal_span
    cbz     x19, .Lmap_efi_blob
    mov     x0, x19
    ldr     w1, [x19, #4]        /* FDT totalsize is big-endian */
    rev     w1, w1
    bl      .Lboot_normal_span
.Lmap_efi_blob:
    adrp    x0, SB_EFI_MAP_PA
    ldr     x0, [x0, #:lo12:SB_EFI_MAP_PA]
    adrp    x1, SB_EFI_MAP_SIZE
    ldr     w1, [x1, #:lo12:SB_EFI_MAP_SIZE]
    bl      .Lboot_normal_span
    adrp    x1, _sb_l1_ident
    add     x1, x1, #:lo12:_sb_l1_ident

    /* ttbr0_l0[0] = l1_ident | table(0b11)                           */
    adrp    x0, _sb_ttbr0_l0
    add     x0, x0, #:lo12:_sb_ttbr0_l0
    orr     x5, x1, #0x3
    str     x5, [x0, #0]
    /* ap_l0[0] = l1_ident | table — a DEDICATED low-identity L0 for PSCI
       AP startup. _sb_ttbr0_l0[0] gets cleared at _arm_high (user-AS root),
       so secondaries can't reuse it for their MMU-off → MMU-on jump. This
       copy is never torn down, so each AP can use it as TTBR0 to fetch its
       own trampoline at the physical PC until it reaches the higher half.  */
    adrp    x6, _sb_ap_l0
    add     x6, x6, #:lo12:_sb_ap_l0
    str     x5, [x6, #0]

    /* ttbr1_l0[256] = l1_ident | table  (HHDM reuse)                 */
    adrp    x6, _sb_ttbr1_l0
    add     x6, x6, #:lo12:_sb_ttbr1_l0
    str     x5, [x6, #(256*8)]
    /* ttbr1_l0[511] = l1_kernel | table                             */
    adrp    x7, _sb_l1_kernel
    add     x7, x7, #:lo12:_sb_l1_kernel
    orr     x8, x7, #0x3
    str     x8, [x6, #(511*8)]
    /* l1_kernel[510] = l2_kernel | table. KB[38:30]=510 selects it.   */
    adrp    x15, _sb_l2_kernel
    add     x15, x15, #:lo12:_sb_l2_kernel
    orr     x16, x15, #0x3
    str     x16, [x7, #(510*8)]
    /* Actual phys load base = adrp of the image start (PC-relative, MMU
       off → real load addr). Record it for build_selfboot_memmap.
       booti/-kernel loads 2 MiB-aligned, but the GRUB/UEFI PE loader can
       place us at only 4 KiB alignment, so map KB -> load_base with 4 KiB
       L3 PAGES (valid OA for any 4K-aligned base) rather than 2 MiB
       blocks (which need a 2 MiB-aligned OA — a 4K-aligned base corrupts
       the block descriptor and the higher-half jump faults).           */
    adrp    x14, _arm_image_start
    adrp    x17, SB_LOAD_BASE
    add     x17, x17, #:lo12:SB_LOAD_BASE
    str     x14, [x17]
    /* N = ceil(__image_size / 2 MiB), capped at 256 (=> <= 512 MiB).   */
    movz    x3, #:abs_g0_nc:__image_size
    movk    x3, #:abs_g1_nc:__image_size
    movk    x3, #:abs_g2_nc:__image_size
    movk    x3, #:abs_g3:__image_size
    mov     x4, #0x200000
    sub     x4, x4, #1                 /* 0x1F_FFFF                      */
    add     x3, x3, x4
    lsr     x3, x3, #21                /* x3 = N (number of 2 MiB chunks) */
    cmp     x3, #256
    b.ls    11f
    mov     x3, #256
11:
    /* _sb_l3_kernel[k] = (load_base + k*4 KiB) | page, k in 0 .. N*512.
       0x707 = page(0b11) | AttrIdx1(Normal) | SH-inner(0b11) | AF.      */
    adrp    x16, _sb_l3_kernel
    add     x16, x16, #:lo12:_sb_l3_kernel
    lsl     x5, x3, #9                 /* total pages = N * 512          */
    movz    x4, #0x0707
    mov     x2, #0
12:
    lsl     x8, x2, #12                /* k * 4 KiB                      */
    add     x8, x8, x14                /* + load_base                    */
    orr     x8, x8, x4
    str     x8, [x16, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x5
    b.lt    12b
    /* l2_kernel[j] = (_sb_l3_kernel + j*4 KiB) | table, j in 0 .. N.   */
    mov     x2, #0
13:
    lsl     x8, x2, #12                /* j-th L3 table (4 KiB each)     */
    add     x8, x8, x16                /* + _sb_l3_kernel base           */
    orr     x8, x8, #0x3
    str     x8, [x15, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x3
    b.lt    13b

    /* MAIR: Attr0=Device-nGnRE, Attr1=Normal-WB, Attr2=Normal-NC.    */
    /* Linux uses Attr2 Normal-NC (0x44) for pgprot_writecombine().  */
    movz    x0, #0xFF04
    movk    x0, #0x44, lsl #16
    msr     mair_el1, x0
    /* TCR: T0SZ=T1SZ=16, 4 KiB granule both, WB/WA, inner-shareable,
       IPS=48-bit, TBI0 (bit 37, top-byte-ignore for TTBR0/EL0) -> the
       hal-aarch64 TCR_EL1_KERNEL constant, 0x25_B510_3510. The lanes are
       pinned by hal-aarch64's `kernel_tcr_lane_immediates` test; TBI0 is
       what gives prctl(PR_SET_TAGGED_ADDR_CTRL) real hardware behaviour.  */
    movz    x0, #0x3510
    movk    x0, #0xB510, lsl #16
    movk    x0, #0x0025, lsl #32
    msr     tcr_el1, x0
    adrp    x0, _sb_ttbr0_l0
    add     x0, x0, #:lo12:_sb_ttbr0_l0
    msr     ttbr0_el1, x0
    adrp    x0, _sb_ttbr1_l0
    add     x0, x0, #:lo12:_sb_ttbr1_l0
    msr     ttbr1_el1, x0
    dsb     sy
    tlbi    vmalle1
    dsb     sy
    isb

    /* breadcrumb 'C' (page tables built, about to enable MMU)        */
    movz    x9, #0x0900, lsl #16
    mov     w10, #0x43
    str     w10, [x9]

    /* SCTLR_EL1: enable M(0)|C(2)|I(12); CLEAR A(1)+SA0(4) so EL0
       unaligned Normal-memory access is hardware-handled, not trapped.
       Firmware (OVMF w/ >1 vCPU) can leave A=1 at handoff; ORing M|C|I
       without clearing A let that leak through → musl memcpy's `ldr`
       on a misaligned ptr faulted (DFSC=0x21) only at -smp 2. Linux
       always sets SCTLR explicitly; mirror that.                     */
    mrs     x0, sctlr_el1
    mov     x1, #0x1005
    orr     x0, x0, x1
    bic     x0, x0, #(1 << 1)     /* A — alignment check off (Linux)    */
    msr     sctlr_el1, x0
    isb

    /* breadcrumb 'D' (MMU on; 0x0900_0000 still mapped via TTBR0)    */
    movz    x9, #0x0900, lsl #16
    mov     w10, #0x44
    str     w10, [x9]

    /* Jump to the higher-half linked VMA of _arm_high. The 4 KiB pages
       map KB -> load_base, so the linked VMA = phys(_arm_high) -
       load_base + KB. x14 still holds load_base.                      */
    adrp    x0, _arm_high
    add     x0, x0, #:lo12:_arm_high
    sub     x0, x0, x14                 /* linked offset from image base */
    movz    x1, #0x8000, lsl #16
    movk    x1, #0xFFFF, lsl #32
    movk    x1, #0xFFFF, lsl #48        /* KB = 0xFFFF_FFFF_8000_0000    */
    add     x0, x0, x1
    br      x0

_arm_high:
    /* breadcrumb 'E' (reached the higher-half jump). Use the LOW-identity
       UART (0x0900_0000, still mapped via TTBR0[0] until the teardown
       below) — NOT HHDM. HHDM-over-the-device-region is unused by the
       real kernel (MMIO goes through KERNEL_DEVICE_BASE), and writing it
       here faults under the GRUB/UEFI entry path.                       */
    movz    x9, #0x0900, lsl #16
    mov     w10, #0x45
    str     w10, [x9]

    /* Running at KB now. Drop the low identity by clearing the TTBR0
       root's entry[0] (the 1 GiB-block L1 chain) — but keep TTBR0_EL1
       pointing at the (now empty) root so the kernel can install
       per-process user mappings under it with 4 KiB pages. Setting
       TTBR0_EL1=0 instead would leave map()/translate() of a user VA
       with no root -> the user-map smoke + exec/login fail. (x86 mirror:
       clear PML4[0], keep CR3.)                                       */
    adrp    x1, _sb_ttbr0_l0
    add     x1, x1, #:lo12:_sb_ttbr0_l0
    str     xzr, [x1, #0]
    dsb     sy
    tlbi    vmalle1
    dsb     sy
    isb
    /* Mark self-boot so _start_rust uses ARM_SELFBOOT_HHDM.          */
    adrp    x1, SB_SELFBOOT_FLAG
    add     x1, x1, #:lo12:SB_SELFBOOT_FLAG
    mov     x2, #1
    str     x2, [x1]
    /* Hand DTB back in x0 and enter the shared bootloader-agnostic
       _start (it installs SP_EL1 and tail-calls _start_rust).        */
    mov     x0, x19
    b       _start

.Lboot_normal_span:
    cbz     x1, .Lspan_done
    add     x1, x0, x1
    sub     x1, x1, #1
    lsr     x0, x0, #30
    lsr     x1, x1, #30
    cmp     x1, #{l1_entries}
    b.hs    .Lbad_boot_span
    adrp    x2, _sb_l1_ident
    add     x2, x2, #:lo12:_sb_l1_ident
.Lspan_slot:
    ldr     x3, [x2, x0, lsl #3]
    tbnz    x3, #1, .Lspan_next     /* existing 4 KiB leaves */
    lsl     x3, x0, #30
    mov     x4, #{normal_block}
    orr     x3, x3, x4
    str     x3, [x2, x0, lsl #3]
.Lspan_next:
    add     x0, x0, #1
    cmp     x0, x1
    b.ls    .Lspan_slot
.Lspan_done:
    ret
.Lbad_boot_span:
    wfi
    b       .Lbad_boot_span

    /* Clean+invalidate the entire data cache to PoC by set/way, then
       invalidate the I-cache. Standard ARMv8 routine (mirrors Linux
       __flush_dcache_all). Clobbers x0-x11; preserves nothing else.
       Used only on the EFI-stub path before dropping MMU+caches. */
    .global __efi_dcache_flush_all
__efi_dcache_flush_all:
    dsb     sy
    mrs     x0, clidr_el1
    and     w3, w0, #0x07000000        /* LoC                          */
    lsr     w3, w3, #23
    cbz     w3, 5f
    mov     w10, #0                     /* w10 = 2*level                */
0:
    add     w2, w10, w10, lsr #1        /* w2 = 3*level                 */
    lsr     w1, w0, w2                  /* cache type this level        */
    and     w1, w1, #7
    cmp     w1, #2
    b.lt    4f                          /* no D-cache at this level     */
    msr     csselr_el1, x10
    isb
    mrs     x1, ccsidr_el1
    and     w2, w1, #7                  /* log2(line)-4                 */
    add     w2, w2, #4
    ubfx    w4, w1, #3, #10             /* ways-1                       */
    clz     w5, w4                      /* way bit position             */
    ubfx    w7, w1, #13, #15            /* sets-1                       */
1:
    mov     w9, w4
2:
    lsl     w6, w9, w5
    orr     w11, w10, w6               /* level | way<<wayshift         */
    lsl     w6, w7, w2
    orr     w11, w11, w6               /* | set<<setshift               */
    dc      cisw, x11                   /* clean+invalidate by set/way  */
    subs    w9, w9, #1
    b.ge    2b
    subs    w7, w7, #1
    b.ge    1b
4:
    add     w10, w10, #2
    cmp     w3, w10
    b.gt    0b
5:
    dsb     sy
    ic      iallu
    dsb     sy
    isb
    ret

    /* Return the assembler to .text before this block ends. `lto = "fat"` +
       `codegen-units = 1` concatenate every crate's module-level asm into ONE
       assembly unit, so the section left current here is inherited by whichever
       block follows. Leaving a non-.text section current made the next crate's
       instructions land in the wrong section: "BSS section '.bss' cannot have
       non-zero bytes", appearing and disappearing with unrelated edits that only
       perturbed the LTO module order. Every block in this module therefore names
       its own section on entry and restores .text on exit. */
    .section .text
    "#,
    device_bits       = const crate::linear_map::DEVICE_BLOCK_BITS,
    page_bits         = const crate::linear_map::NORMAL_PAGE_BITS,
    table_bits        = const crate::linear_map::TABLE_BITS,
    ram_base          = const crate::linear_map::RAM_BASE_PA,
    ram_first_slot    = const crate::linear_map::RAM_FIRST_L1_SLOT,
    normal_block      = const crate::linear_map::NORMAL_BLOCK_BITS,
    ram_slots         = const crate::linear_map::RAM_L1_SLOTS,
    device_first_slot = const crate::linear_map::DEVICE_FIRST_L1_SLOT,
    l1_entries        = const crate::linear_map::L1_ENTRIES,
    l3_tables         = const crate::linear_map::L3_TABLES,
    l3_entries        = const crate::linear_map::L3_ENTRIES,
);
