use super::lookup::{export_address, module_base, Memory, NTDLL};
use std::collections::BTreeMap;

/// Sparse little-endian memory image.
#[derive(Default)]
struct Image(BTreeMap<u64, u8>);
impl Image {
    fn put(&mut self, at: u64, bytes: &[u8]) { for (i, b) in bytes.iter().enumerate() { self.0.insert(at + i as u64, *b); } }
    fn put16(&mut self, at: u64, v: u16) { self.put(at, &v.to_le_bytes()); }
    fn put32(&mut self, at: u64, v: u32) { self.put(at, &v.to_le_bytes()); }
    fn put64(&mut self, at: u64, v: u64) { self.put(at, &v.to_le_bytes()); }
    fn read<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() { *b = *self.0.get(&(at + i as u64))?; }
        Some(out)
    }
}
impl Memory for Image {
    fn u8(&self, at: u64) -> Option<u8> { self.read::<1>(at).map(|b| b[0]) }
    fn u16(&self, at: u64) -> Option<u16> { self.read(at).map(u16::from_le_bytes) }
    fn u32(&self, at: u64) -> Option<u32> { self.read(at).map(u32::from_le_bytes) }
    fn u64(&self, at: u64) -> Option<u64> { self.read(at).map(u64::from_le_bytes) }
}

const PEB: u64 = 0x1000;
const LDR: u64 = 0x2000;
const NTDLL_BASE: u64 = 0x10_0000;

/// A loader list of `kernel32.dll` then `NTDLL.DLL`, and an NTDLL image
/// exporting `NtClose` and `NtSetEvent` plus one forwarded export.
fn process() -> Image {
    let mut m = Image::default();
    m.put64(PEB + 0x18, LDR);
    let head = LDR + 0x10;
    let entries = [(0x3000u64, 0x20_0000u64, "kernel32.dll"), (0x4000, NTDLL_BASE, "NTDLL.DLL")];
    m.put64(head, entries[0].0);
    for (i, (entry, base, name)) in entries.iter().enumerate() {
        let next = entries.get(i + 1).map_or(head, |e| e.0);
        m.put64(*entry, next);
        m.put64(entry + 0x30, *base);
        let text = entry + 0x100;
        for (j, c) in name.encode_utf16().enumerate() { m.put16(text + 2 * j as u64, c); }
        m.put16(entry + 0x58, (name.len() * 2) as u16);
        m.put64(entry + 0x58 + 8, text);
    }
    let b = NTDLL_BASE;
    m.put32(b + 0x3c, 0x80);
    let (dir, size) = (0x1000u32, 0x200u32);
    m.put32(b + 0x80 + 0x18 + 0x70, dir);
    m.put32(b + 0x80 + 0x18 + 0x74, size);
    let d = b + dir as u64;
    m.put32(d + 0x14, 3); m.put32(d + 0x18, 3);
    m.put32(d + 0x1c, 0x1100); m.put32(d + 0x20, 0x1120); m.put32(d + 0x24, 0x1140);
    for (i, (name, rva)) in [("NtClose", 0x5000u32), ("NtForwarded", dir + 0x10), ("NtSetEvent", 0x5020)].iter().enumerate() {
        let text = 0x1180 + 0x20 * i as u32;
        m.put(b + text as u64, name.as_bytes()); m.put(b + text as u64 + name.len() as u64, &[0]);
        m.put32(b + 0x1120 + 4 * i as u64, text);
        m.put16(b + 0x1140 + 2 * i as u64, i as u16);
        m.put32(b + 0x1100 + 4 * i as u64, *rva);
    }
    m
}

/// The forwarder target is NTDLL's own export, found by case-insensitive
/// module name past other modules; a forwarded or absent name has no stub.
#[test]
fn service_resolves_to_the_ntdll_export() {
    let m = process();
    assert_eq!(module_base(&m, PEB, NTDLL), Some(NTDLL_BASE));
    assert_eq!(module_base(&m, PEB, "user32.dll"), None);
    assert_eq!(export_address(&m, NTDLL_BASE, "NtSetEvent"), Some(NTDLL_BASE + 0x5020));
    assert_eq!(export_address(&m, NTDLL_BASE, "NtClose"), Some(NTDLL_BASE + 0x5000));
    assert_eq!(export_address(&m, NTDLL_BASE, "NtSet"), None);
    assert_eq!(export_address(&m, NTDLL_BASE, "NtForwarded"), None);
}

/// Before the loader list exists no module resolves.
#[test]
fn no_loader_list_resolves_nothing() {
    let mut m = Image::default();
    m.put64(PEB + 0x18, 0);
    assert_eq!(module_base(&m, PEB, NTDLL), None);
}

/// The forwarded set is the x86-64 service table: unique names, every one a
/// system service, and the ones the audio and window Unix libraries call.
#[cfg(target_arch = "x86_64")]
#[test]
fn forwarded_names_are_the_service_table() {
    let names = super::x86_64::NAMES;
    assert_eq!(names.len(), super::names::SERVICE_COUNT);
    assert!(names.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    assert!(names.iter().all(|n| n.starts_with("Nt")));
    for needed in ["NtCreateEvent", "NtSetEvent", "NtWaitForSingleObject", "NtClose", "NtAllocateVirtualMemory",
        "NtFreeVirtualMemory", "NtDelayExecution", "NtSetInformationThread", "NtOpenKeyEx", "NtQueryValueKey"] {
        assert!(names.contains(&needed), "{needed}");
    }
    assert!(!names.contains(&"NtCurrentTeb") && !names.contains(&"NtGetTickCount"), "Unix-side helpers stay in ntdll.so");
}
