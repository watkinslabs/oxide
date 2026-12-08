// Synthetic CPUID tables. Values are the leaves these CPU models enumerate
// (vendor, signature, feature words, CPUID.0Dh layout).

pub type Regs = (u32, u32, u32, u32);

pub struct Model { pub leaves: &'static [((u32, u32), Regs)] }

impl Model {
    pub fn leaf(&self, l: u32, s: u32) -> Regs {
        // Sub-leaf-insensitive leaves are listed with sub-leaf 0.
        let indexed = matches!(l, 0x7 | 0xd);
        self.leaves.iter().find(|((ll, ss), _)| *ll == l && (!indexed || *ss == s)).map(|(_, r)| *r).unwrap_or((0, 0, 0, 0))
    }
    pub fn decode(&self) -> super::super::CpuCaps { super::super::decode::decode(|l, s| self.leaf(l, s)) }
}

/// Vendor registers `(EBX, EDX, ECX)` as leaf-0 returns them.
const fn vendor(max: u32, id: &[u8; 12]) -> Regs {
    (max, word(id, 0), word(id, 8), word(id, 4))
}

const fn word(id: &[u8; 12], i: usize) -> u32 {
    (id[i] as u32) | (id[i + 1] as u32) << 8 | (id[i + 2] as u32) << 16 | (id[i + 3] as u32) << 24
}

const P6_EDX: u32 = 0x078b_fbff;
const EXT_EDX_LM: u32 = 1 << 11 | 1 << 20 | 1 << 29;
const EXT_EDX_LM_1G: u32 = EXT_EDX_LM | 1 << 26 | 1 << 27;

/// `-cpu qemu64` under KVM: AMD vendor, family 15, SSE3/CX16, x2APIC added
/// by the accelerator, no XSAVE, no 1 GiB pages, no TSC-deadline.
pub const QEMU64: Model = Model { leaves: &[
    ((0, 0), vendor(0xd, b"AuthenticAMD")),
    ((1, 0), (0x0006_0fb1, 0x0000_0800, 0x8020_2001, P6_EDX)),
    ((0x8000_0000, 0), (0x8000_000a, 0, 0, 0)),
    ((0x8000_0001, 0), (0x0006_0fb1, 0, 0x0000_0005, EXT_EDX_LM)),
] };

/// `-cpu Haswell-v4`: AVX2, XSAVE x87|SSE|YMM, TSC-deadline, PCID/INVPCID.
pub const HASWELL: Model = Model { leaves: &[
    ((0, 0), vendor(0xd, b"GenuineIntel")),
    ((1, 0), (0x0003_06c1, 0x0000_0800, 0xfffa_3223, P6_EDX)),
    ((7, 0), (0, 0x0000_07ab, 0, 0)),
    ((0xd, 0), (0x7, 0x340, 0x340, 0)),
    ((0xd, 1), (0x1, 0, 0, 0)),
    ((0xd, 2), (256, 576, 0, 0)),
    ((0x8000_0000, 0), (0x8000_0008, 0, 0, 0)),
    ((0x8000_0001, 0), (0, 0, 0x21, EXT_EDX_LM_1G)),
    ((0x8000_0007, 0), (0, 0, 0, 1 << 8)),
] };

/// `-cpu Icelake-Server`: AVX-512 in the Intel standard layout (MPX holes
/// at 960/1024), PKRU at 2688.
pub const ICELAKE: Model = Model { leaves: &[
    ((0, 0), vendor(0x1b, b"GenuineIntel")),
    ((1, 0), (0x0006_06a6, 0x0000_0800, 0xfffa_3223, P6_EDX)),
    ((7, 0), (0, 0xd19f_47ab, 0x0040_5f4e, 0xac00_0010)),
    ((0xd, 0), (0x2e7, 0xa88, 0xa88, 0)),
    ((0xd, 1), (0xf, 0, 0, 0)),
    ((0xd, 2), (256, 576, 0, 0)), ((0xd, 5), (64, 1088, 0, 0)), ((0xd, 6), (512, 1152, 0, 0)),
    ((0xd, 7), (1024, 1664, 0, 0)), ((0xd, 9), (8, 2688, 0, 0)),
    ((0x8000_0000, 0), (0x8000_0008, 0, 0, 0)),
    ((0x8000_0001, 0), (0, 0, 0x121, EXT_EDX_LM_1G)),
    ((0x8000_0007, 0), (0, 0, 0, 1 << 8)),
] };

/// `-cpu EPYC-Genoa` (Zen 4): AVX-512 in the AMD standard layout (no MPX
/// holes), PKRU at 2432.
pub const GENOA: Model = Model { leaves: &[
    ((0, 0), vendor(0x10, b"AuthenticAMD")),
    ((1, 0), (0x00a1_0f11, 0x0000_0800, 0xfef8_3203, P6_EDX)),
    ((7, 0), (1, 0xf1bf_07ab, 0x0040_5fce, 0x0000_0010)),
    ((7, 1), (0x20, 0, 0, 0)),
    ((0xd, 0), (0x2e7, 0x988, 0x988, 0)),
    ((0xd, 1), (0xf, 0, 0, 0)),
    ((0xd, 2), (256, 576, 0, 0)), ((0xd, 5), (64, 832, 0, 0)), ((0xd, 6), (512, 896, 0, 0)),
    ((0xd, 7), (1024, 1408, 0, 0)), ((0xd, 9), (8, 2432, 0, 0)),
    ((0x8000_0000, 0), (0x8000_0028, 0, 0, 0)),
    ((0x8000_0001, 0), (0, 0, 0x75c2_37ff, EXT_EDX_LM_1G)),
    ((0x8000_0007, 0), (0, 0, 0, 1 << 8)),
] };

/// Sapphire-Rapids-class Intel part: AMX TILECFG/TILEDATA enumerated.
pub const SPR_AMX: Model = Model { leaves: &[
    ((0, 0), vendor(0x20, b"GenuineIntel")),
    ((1, 0), (0x0008_06f8, 0x0000_0800, 0xfffa_3223, P6_EDX)),
    ((7, 0), (1, 0xd19f_47ab, 0x0040_5f4e, 0x0340_0010)),
    ((0xd, 0), (0x602e7, 0x2b00, 0x2b00, 0)),
    ((0xd, 1), (0x1f, 0, 0, 0)),
    ((0xd, 2), (256, 576, 0, 0)), ((0xd, 5), (64, 1088, 0, 0)), ((0xd, 6), (512, 1152, 0, 0)),
    ((0xd, 7), (1024, 1664, 0, 0)), ((0xd, 9), (8, 2688, 0, 0)),
    ((0xd, 17), (64, 2752, 0, 0)), ((0xd, 18), (8192, 2816, 0, 0)),
    ((0x8000_0000, 0), (0x8000_0008, 0, 0, 0)),
    ((0x8000_0001, 0), (0, 0, 0x121, EXT_EDX_LM_1G)),
] };
