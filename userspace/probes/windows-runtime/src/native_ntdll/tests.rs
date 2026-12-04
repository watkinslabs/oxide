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

/// The forwarded set is the x86-64 service table plus the casing exports:
/// unique names, and the ones the audio and window Unix libraries call.
#[test]
fn forwarded_names_are_the_service_table() {
    use super::names::{forwarded, EXPORT_NAMES, SERVICE_COUNT, SERVICE_NAMES};
    assert_eq!(SERVICE_NAMES.len(), SERVICE_COUNT);
    assert_eq!(SERVICE_COUNT, 264, "the x86-64 NTDLL service table");
    assert!(SERVICE_NAMES.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    assert!(SERVICE_NAMES.iter().all(|n| n.starts_with("Nt")));
    for needed in ["NtCreateEvent", "NtSetEvent", "NtWaitForSingleObject", "NtClose", "NtAllocateVirtualMemory",
        "NtFreeVirtualMemory", "NtDelayExecution", "NtSetInformationThread", "NtOpenKeyEx", "NtQueryValueKey",
        "NtQueryInformationProcess", "NtQuerySystemTime"] {
        assert!(forwarded(needed), "{needed}");
    }
    assert_eq!(EXPORT_NAMES, ["RtlDowncaseUnicodeChar", "RtlUpcaseUnicodeChar"]);
    assert!(!forwarded("NtCurrentTeb") && !forwarded("NtGetTickCount"), "Unix-side helpers stay in ntdll.so");
}

/// Every `ntdll.so` name the shipped Unix libraries import has a server,
/// except the ones that only a Wine server or the hosted configuration
/// directory can answer; exactly the libraries importing those are refused.
#[test]
fn shipped_unix_imports_are_served_or_refused() {
    use super::imports::{server, unserved, Server};
    let list = include_str!("unix_imports.txt");
    let mut refused = Vec::new();
    let mut libraries = 0;
    for line in list.lines().filter(|line| !line.starts_with('#') && !line.is_empty()) {
        let mut words = line.split_whitespace();
        let library = words.next().unwrap();
        libraries += 1;
        for name in unserved(words, |_| true) { refused.push((library, name)); }
    }
    assert!(libraries >= 20, "the list names the shipped libraries");
    assert_eq!(refused, [("mountmgr.so", "ntdll_get_unix_file_name"), ("nsiproxy.so", "wine_server_call"),
        ("winspool.so", "ntdll_get_unix_file_name")]);
    for name in ["PsCreateSystemThread", "PsTerminateSystemThread", "KeUserModeCallback", "ntdll_wcsicmp"] {
        assert_eq!(server(name), Some(Server::Helper), "{name}");
    }
    assert_eq!(server("RtlDowncaseUnicodeChar"), Some(Server::Forwarded));
    assert_eq!(server("NtCurrentTeb"), Some(Server::Attached));
    for name in ["wine_server_call", "wine_server_send_fd", "wine_server_fd_to_handle", "wine_server_handle_to_fd",
        "wine_server_alloc_object_attributes", "__wine_unix_spawnvp", "KeAddSystemServiceTable",
        "ntdll_get_dos_file_name", "ntdll_set_exception_jmp_buf", "RtlInitCodePageTable"] {
        assert_eq!(server(name), None, "{name} needs the hosted startup");
    }
}

/// A name `ntdll.so` does not define is not this gate's to refuse.
#[test]
fn only_ntdll_names_are_gated() {
    use super::imports::unserved;
    let imports = ["malloc", "wine_server_call", "NtClose"];
    assert_eq!(unserved(imports, |name| name != "malloc"), ["wine_server_call"]);
    assert!(unserved(imports, |_| false).is_empty());
}

/// Case-insensitive order is the order of the uppercase units, ending at
/// the first difference or the common terminator.
#[cfg(target_arch = "x86_64")]
#[test]
fn wcsicmp_compares_uppercase_units() {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let upcase = |unit: u16| if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) { unit - 32 } else { unit };
    let cmp = |a: &str, b: &str| super::casing::wcsicmp_with(wide(a).as_ptr(), wide(b).as_ptr(), upcase);
    assert_eq!(cmp("Audio", "aUDIO"), 0);
    assert!(cmp("abc", "ABD") < 0);
    assert!(cmp("abc", "ab") > 0);
    // '_' sorts after the uppercase letters, before the lowercase ones.
    assert!(cmp("a_", "aZ") > 0);
    assert_eq!(cmp("", ""), 0);
}

/// System V callers reach a Windows-convention target with every argument
/// in its Windows position: four registers, two home-area spills, then the
/// stack arguments, and the result back in `rax`.
#[cfg(target_arch = "x86_64")]
#[test]
fn sysv_callers_reach_windows_convention_targets() {
    use core::sync::atomic::{AtomicU64, Ordering};
    static SLOT: AtomicU64 = AtomicU64::new(0);
    extern "win64" fn target(a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64, a8: u64, a9: u64,
        a10: u64, a11: u64, a12: u64, a13: u64, a14: u64, a15: u64, a16: u64, a17: u64) -> u64 {
        [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17].iter().enumerate()
            .fold(0u64, |acc, (i, v)| acc.wrapping_mul(31).wrapping_add(*v ^ (i as u64 + 1)))
    }
    #[unsafe(naked)]
    unsafe extern "C" fn forwarder() {
        core::arch::naked_asm!("lea r11, [rip + {slot}]", "jmp {enter}", slot = sym SLOT, enter = sym super::x86_64::sysv_to_win64);
    }
    SLOT.store(target as extern "win64" fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64 as usize as u64, Ordering::Release);
    type Sysv = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64;
    // SAFETY: the forwarder takes System V arguments and returns the target's result.
    let call: Sysv = unsafe { core::mem::transmute(forwarder as unsafe extern "C" fn()) };
    let args: [u64; 17] = core::array::from_fn(|i| 0x1111_0000_0000 * (i as u64 + 1) + i as u64);
    let [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17] = args;
    let expected = target(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17);
    // SAFETY: as above.
    assert_eq!(unsafe { call(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17) }, expected);
    assert_eq!(super::x86_64::STACK_ARGS, 12, "17 arguments: six in registers, eleven on the stack, one spare");
}
