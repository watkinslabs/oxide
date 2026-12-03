// Modern virtio-pci transport (Virtio 1.2 §4.1). Decoder over the
// vendor-specific PCI capability list — each cap_id=0x09 cap holds
// `{u8 cap_vndr; u8 cap_next; u8 cap_len; u8 cfg_type; u8 bar;
// u8 padding[3]; le32 offset; le32 length;}` plus optional trailers.
//
// v1 surface = decode + log only. BAR mapping + register access ride
// alongside the real driver work (F21+).

use pci::{Bdf, ConfigSpaceReader, PciCap, CAP_ID_VENDOR};

const CAP_CFG_OFFSET_MASK: u8 = 0xFC;
const CAP_VENDOR_MASK: u32 = 0xFF;
const CAP_LENGTH_SHIFT: u32 = 16;
const CAP_TYPE_SHIFT: u32 = 24;
const CAP_BAR_MASK: u32 = 0xFF;
const CAP_FIELD_BYTES: u8 = 4;
const CAP_NOTIFY_TRAILER_BYTES: u8 = 20;
/// A shared-memory cap is exactly `virtio_pci_cap64`: the 16-byte header plus
/// `offset_hi` and `length_hi`; any other length is not a shared-memory cap.
const CAP_SHARED_MEMORY_BYTES: u8 = 24;
/// The header's `id` byte (after `bar`) selects one of several caps of a type.
const CAP_ID_SHIFT: u32 = 8;

/// `cfg_type` values per spec §4.1.4.3.
pub const VIRTIO_PCI_CAP_COMMON_CFG:        u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG:        u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG:           u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG:        u8 = 4;
pub const VIRTIO_PCI_CAP_PCI_CFG:           u8 = 5;
pub const VIRTIO_PCI_CAP_SHARED_MEMORY_CFG: u8 = 8;

/// Virtio Red Hat vendor ID, owned by the shared device identity table.
pub use crate::resources::VIRTIO_VENDOR_ID as VIRTIO_PCI_VENDOR_RH;
/// Modern-only device-ID base (non-transitional). 0x1041+ per spec §4.1.2.
pub const VIRTIO_PCI_MODERN_ID_BASE: u16 = 0x1040;
/// Transitional device-ID range: 0x1000..=0x103F. This kernel does not bind
/// transitional devices in the modern-only virtio-pci transport.
pub const VIRTIO_PCI_TRANSITIONAL_LO: u16 = 0x1000;
pub const VIRTIO_PCI_TRANSITIONAL_HI: u16 = 0x103F;
pub const VIRTIO_PCI_MODERN_ID_HI: u16 = 0x107F;

/// Decoded virtio-pci vendor cap. # C: O(1)
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VirtioPciCap {
    pub cfg_type: u8,
    pub bar:      u8,
    pub offset:   u32,
    pub length:   u32,
    /// Only meaningful for NOTIFY_CFG; trailer u32 at +16.
    pub notify_off_multiplier: u32,
    /// High halves and shared-memory ID for `SHARED_MEMORY_CFG` caps.
    pub offset_hi: u32,
    pub length_hi: u32,
    pub shared_memory_id: Option<u32>,
}

/// True iff `(vendor, device)` is a modern-only virtio-pci device.
/// # C: O(1)
pub const fn is_modern_only(vendor: u16, device: u16) -> bool {
    vendor == VIRTIO_PCI_VENDOR_RH
        && device > VIRTIO_PCI_MODERN_ID_BASE
        && device <= VIRTIO_PCI_MODERN_ID_HI
}

/// True iff the device is a modern-only virtio-pci function. Transitional
/// IDs are intentionally not accepted here; binding them through this path
/// would mix legacy and modern transport policy and break child device IDs.
/// # C: O(1)
pub const fn is_modern(vendor: u16, device: u16) -> bool {
    is_modern_only(vendor, device)
}

/// Convert a modern-only PCI device ID into the virtio device ID exposed on the
/// virtio bus. Transitional IDs are rejected instead of underflowing through
/// the modern base.
/// # C: O(1)
pub const fn modern_device_id(pci_device_id: u16) -> Option<u16> {
    if pci_device_id > VIRTIO_PCI_MODERN_ID_BASE && pci_device_id <= VIRTIO_PCI_MODERN_ID_HI {
        Some(pci_device_id - VIRTIO_PCI_MODERN_ID_BASE)
    } else {
        None
    }
}

/// Compute the physical notify address for a queue from a NOTIFY_CFG cap and
/// a firmware-programmed PCI BAR table. Mapping and lifetime remain owned by
/// the caller/transport.
/// # C: O(1)
pub fn notify_pa(cap: &VirtioPciCap, bars: &[pci::Bar; 6], notify_off: u16) -> Option<u64> {
    if cap.cfg_type != VIRTIO_PCI_CAP_NOTIFY_CFG {
        return None;
    }
    let bar = match bars.get(cap.bar as usize)? {
        pci::Bar::Mem32 { base, .. } => *base as u64,
        pci::Bar::Mem64 { base, .. } => *base,
        _ => return None,
    };
    if bar == 0 {
        return None;
    }
    Some(
        bar.wrapping_add(cap.offset as u64)
            .wrapping_add((notify_off as u64) * (cap.notify_off_multiplier as u64)),
    )
}

/// Return the physical range advertised by one virtio shared-memory cap. # C: O(1)
pub fn shared_memory_pa(cap: &VirtioPciCap, bars: &[pci::Bar; 6], shm_id: u32)
    -> Option<(u64, u64)>
{
    if cap.cfg_type != VIRTIO_PCI_CAP_SHARED_MEMORY_CFG
        || cap.shared_memory_id != Some(shm_id) { return None; }
    let bar = match bars.get(cap.bar as usize)? {
        pci::Bar::Mem32 { base, .. } => *base as u64,
        pci::Bar::Mem64 { base, .. } => *base,
        _ => return None,
    };
    // An unassigned BAR (base 0) places no region anywhere.
    if bar == 0 { return None; }
    let offset = (u64::from(cap.offset_hi) << 32) | u64::from(cap.offset);
    let length = (u64::from(cap.length_hi) << 32) | u64::from(cap.length);
    if length == 0 { return None; }
    Some((bar.checked_add(offset)?, length))
}

/// Collect every shared-memory cap into an id-keyed set; each child selects
/// its own region id (Linux `virtio_get_shm_region`). # C: O(N_caps)
pub fn shared_memory_regions(vcaps: &heapless_v::VCapVec, bars: &[pci::Bar; 6])
    -> crate::VirtioShmRegions
{
    let mut regions = crate::VirtioShmRegions::new();
    for cap in vcaps.iter().filter(|cap| cap.cfg_type == VIRTIO_PCI_CAP_SHARED_MEMORY_CFG) {
        let Some(id) = cap.shared_memory_id else { continue };
        if let Some((base_pa, size_bytes)) = shared_memory_pa(cap, bars, id) {
            let _ = regions.insert(crate::VirtioSharedMemoryRegion { id, base_pa, size_bytes });
        }
    }
    regions
}

/// Decode one virtio vendor cap from config space. Returns None if the
/// underlying cap isn't actually a virtio vendor cap.
/// # C: O(1) — five u32 reads.
pub fn decode_one<R: ConfigSpaceReader>(r: &R, bdf: Bdf, cap: PciCap) -> Option<VirtioPciCap> {
    if cap.id != CAP_ID_VENDOR { return None; }
    let off = cap.cfg_off & CAP_CFG_OFFSET_MASK;
    let w0 = r.read32(bdf, off);
    let cap_vndr = (w0 & CAP_VENDOR_MASK) as u8;
    if cap_vndr != CAP_ID_VENDOR { return None; }
    let cap_len = ((w0 >> CAP_LENGTH_SHIFT) & CAP_VENDOR_MASK) as u8;
    let cfg_type = ((w0 >> CAP_TYPE_SHIFT) & CAP_VENDOR_MASK) as u8;
    let w1 = r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES));
    let bar = (w1 & CAP_BAR_MASK) as u8;
    let offset = r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES * 2));
    let length = r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES * 3));
    let notify_mult = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG && cap_len >= CAP_NOTIFY_TRAILER_BYTES {
        r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES * 4))
    } else {
        0
    };
    let shm = cfg_type == VIRTIO_PCI_CAP_SHARED_MEMORY_CFG && cap_len == CAP_SHARED_MEMORY_BYTES;
    let offset_hi = if shm { r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES * 4)) } else { 0 };
    let length_hi = if shm { r.read32(bdf, off.wrapping_add(CAP_FIELD_BYTES * 5)) } else { 0 };
    let shared_memory_id = shm.then_some((w1 >> CAP_ID_SHIFT) & CAP_VENDOR_MASK);
    Some(VirtioPciCap {
        cfg_type, bar, offset, length,
        notify_off_multiplier: notify_mult,
        offset_hi, length_hi, shared_memory_id,
    })
}

/// Heapless collector for decoded virtio caps. A modern device chains
/// 5–7 vendor caps in practice (one per cfg_type the device supports).
pub mod heapless_v {
    use super::VirtioPciCap;
    pub const MAX: usize = 8;

    pub struct VCapVec {
        items: [VirtioPciCap; MAX],
        len:   usize,
    }
    impl VCapVec {
        /// # C: O(1)
        pub const fn new() -> Self {
            Self {
                items: [VirtioPciCap {
                    cfg_type: 0, bar: 0, offset: 0, length: 0, notify_off_multiplier: 0,
                    offset_hi: 0, length_hi: 0, shared_memory_id: None,
                }; MAX],
                len: 0,
            }
        }
        /// # C: O(1)
        pub fn len(&self) -> usize { self.len }
        /// # C: O(1)
        pub fn is_empty(&self) -> bool { self.len == 0 }
        /// # C: O(1)
        pub fn push(&mut self, c: VirtioPciCap) {
            if self.len < MAX { self.items[self.len] = c; self.len += 1; }
        }
        /// # C: O(1) per next()
        pub fn iter(&self) -> core::slice::Iter<'_, VirtioPciCap> {
            self.items[..self.len].iter()
        }
        /// # C: O(N)
        pub fn find(&self, cfg_type: u8) -> Option<VirtioPciCap> {
            self.iter().find(|c| c.cfg_type == cfg_type).copied()
        }
    }
    impl Default for VCapVec {
        fn default() -> Self { Self::new() }
    }
}

/// Decode every virtio vendor cap on `bdf`. Caller has already walked
/// the PCI cap list via `pci::capabilities`.
/// # C: O(N_caps)
pub fn decode_all<R: ConfigSpaceReader>(
    r: &R,
    bdf: Bdf,
    caps: &pci::heapless_caps::CapVec,
) -> heapless_v::VCapVec {
    let mut out = heapless_v::VCapVec::new();
    for c in caps.iter() {
        if let Some(v) = decode_one(r, bdf, *c) {
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MapR { m: Mutex<HashMap<(Bdf, u8), u32>> }
    impl ConfigSpaceReader for MapR {
        fn read32(&self, b: Bdf, o: u8) -> u32 {
            self.m.lock().unwrap().get(&(b, o)).copied().unwrap_or(0xFFFF_FFFF)
        }
        fn write32(&self, b: Bdf, o: u8, v: u32) {
            self.m.lock().unwrap().insert((b, o), v);
        }
    }

    #[test]
    fn decode_common_cfg_cap() {
        let r = MapR { m: Mutex::new(HashMap::new()) };
        let bdf = Bdf { segment: 0, bus: 0, device: 1, function: 0 };
        // {cap_vndr=09, cap_next=00, cap_len=10, cfg_type=01}
        r.write32(bdf, 0x40, 0x0110_0009);
        // bar=4, padding=0
        r.write32(bdf, 0x44, 0x0000_0004);
        // offset=0x1000
        r.write32(bdf, 0x48, 0x0000_1000);
        // length=0x100
        r.write32(bdf, 0x4C, 0x0000_0100);
        let v = decode_one(&r, bdf, PciCap { id: CAP_ID_VENDOR, cfg_off: 0x40 }).unwrap();
        assert_eq!(v.cfg_type, VIRTIO_PCI_CAP_COMMON_CFG);
        assert_eq!(v.bar, 4);
        assert_eq!(v.offset, 0x1000);
        assert_eq!(v.length, 0x100);
    }

    #[test]
    fn modern_id_check() {
        assert!(is_modern_only(0x1AF4, 0x1041));
        assert!(is_modern_only(0x1AF4, 0x1042));
        assert!(!is_modern_only(0x1AF4, 0x1040));
        assert!(!is_modern_only(0x1AF4, 0x1000));
        assert!(!is_modern_only(0x8086, 0x1041));
        assert!(!is_modern(0x1AF4, 0x1000));
        assert!(is_modern(0x1AF4, 0x1041));
        assert!(!is_modern(0x1AF4, 0x1080));
        assert!(!is_modern(0x8086, 0x1000));
        assert_eq!(modern_device_id(0x1041), Some(1));
        assert_eq!(modern_device_id(0x1042), Some(2));
        assert_eq!(modern_device_id(0x1040), None);
        assert_eq!(modern_device_id(0x1000), None);
        assert_eq!(modern_device_id(0x103f), None);
        assert_eq!(modern_device_id(0x1080), None);
    }

    #[test]
    fn notify_pa_uses_memory_bar_and_multiplier() {
        let cap = VirtioPciCap {
            cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
            bar: 2,
            offset: 0x100,
            length: 0x100,
            notify_off_multiplier: 4,
            offset_hi: 0, length_hi: 0, shared_memory_id: None,
        };
        let mut bars = [pci::Bar::None; 6];
        bars[2] = pci::Bar::Mem64 { base: 0x8000_0000, prefetch: false };

        assert_eq!(notify_pa(&cap, &bars, 3), Some(0x8000_010c));
    }

    #[test]
    fn notify_pa_rejects_wrong_or_unmapped_bar() {
        let common = VirtioPciCap {
            cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
            bar: 0,
            offset: 0x100,
            length: 0x100,
            notify_off_multiplier: 4,
            offset_hi: 0, length_hi: 0, shared_memory_id: None,
        };
        let bars = [pci::Bar::None; 6];

        assert_eq!(notify_pa(&common, &bars, 0), None);

        let notify = VirtioPciCap { cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG, ..common };
        assert_eq!(notify_pa(&notify, &bars, 0), None);
    }

    #[test]
    fn shared_memory_cap_carries_wide_range_and_id() {
        let r = MapR { m: Mutex::new(HashMap::new()) };
        let bdf = Bdf { segment: 0, bus: 0, device: 2, function: 0 };
        // virtio_pci_cap64: len 24, type 8; bar 2 and id 0x42 share the
        // second dword; offset/length low then high halves follow.
        r.write32(bdf, 0x40, 0x0818_0009);
        r.write32(bdf, 0x44, 0x0000_4202);
        r.write32(bdf, 0x48, 0x0000_1000);
        r.write32(bdf, 0x4C, 0x0000_2000);
        r.write32(bdf, 0x50, 0x0000_0001);
        r.write32(bdf, 0x54, 0x0000_0001);
        let cap = decode_one(&r, bdf, PciCap { id: CAP_ID_VENDOR, cfg_off: 0x40 }).unwrap();
        let mut bars = [pci::Bar::None; 6];
        bars[2] = pci::Bar::Mem64 { base: 0x8000_0000, prefetch: true };
        assert_eq!(cap.shared_memory_id, Some(0x42));
        assert_eq!(shared_memory_pa(&cap, &bars, 0x42), Some((0x1_8000_1000, 0x1_0000_2000)));
        assert_eq!(shared_memory_pa(&cap, &bars, 0x41), None);
        // Any other length is not a shared-memory cap.
        r.write32(bdf, 0x40, 0x081c_0009);
        let cap = decode_one(&r, bdf, PciCap { id: CAP_ID_VENDOR, cfg_off: 0x40 }).unwrap();
        assert_eq!(cap.shared_memory_id, None);
    }

    #[test]
    fn every_shared_memory_cap_is_found_by_its_own_id() {
        let shm = |id, offset| VirtioPciCap {
            cfg_type: VIRTIO_PCI_CAP_SHARED_MEMORY_CFG, bar: 4, offset, length: 0x1000,
            notify_off_multiplier: 0, offset_hi: 0, length_hi: 0, shared_memory_id: Some(id),
        };
        let mut vcaps = heapless_v::VCapVec::new();
        vcaps.push(shm(0, 0));
        vcaps.push(shm(1, 0x4000));
        let mut bars = [pci::Bar::None; 6];
        bars[4] = pci::Bar::Mem64 { base: 0x10_0000_0000, prefetch: true };
        let regions = shared_memory_regions(&vcaps, &bars);
        assert_eq!(regions.get(1).map(|r| r.base_pa), Some(0x10_0000_4000));
        assert_eq!(regions.get(0).map(|r| r.base_pa), Some(0x10_0000_0000));
        assert_eq!(regions.get(2), None);
        bars[4] = pci::Bar::Mem64 { base: 0, prefetch: true };
        assert_eq!(shared_memory_regions(&vcaps, &bars).get(1), None);
    }
}
