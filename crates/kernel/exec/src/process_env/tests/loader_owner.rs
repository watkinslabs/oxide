//! The PEB/TEB a runtime-loaded process starts with: kernel-published system
//! facts present, loader state absent, as a suspended child shows it.

use super::*;

fn arena(loader: LoaderOwner) -> (u64, alloc::sync::Arc<[u8]>) {
    let as_ = AddressSpace::new(0x40_000).unwrap();
    let params = NtProcessParameters { current_directory: "C:\\", current_directory_handle: 0, console_handle: 0,
        standard_handles: [0; 3], startup: None, image_key_missing: true };
    let input = EnvironmentInput { debug: None, image_base: 0x1_4000_0000, image_size: 0x1000,
        image_path: "C:\\a.exe", command_line: "a.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None };
    let module = NtModuleInput { base: 0x1_4000_0000, entry: 0, size: 0x1000, full_name: "C:\\a.exe", base_name: "a.exe" };
    let env = build_with_loader_owner(&input, &[module], &params, 0, 0, &as_, loader).unwrap();
    let vma = as_.find_vma(env.base).unwrap();
    let VmaBacking::KernelBytes { data, .. } = vma.backing else { panic!("environment must be kernel-backed") };
    (env.base.as_u64(), data)
}

fn read32(data: &[u8], at: usize) -> u32 { u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) }
fn read64(data: &[u8], at: usize) -> u64 { u64::from_le_bytes(data[at..at + 8].try_into().unwrap()) }

#[test]
fn a_runtime_loaded_process_starts_without_loader_state() {
    let (_, data) = arena(LoaderOwner::Runtime);
    for (field, at) in [("LdrData", PEB_LDR_OFF), ("ProcessHeap", PEB_PROCESS_HEAP_OFF), ("TlsBitmap", 0x78),
                        ("TlsExpansionBitmap", 0x238)] {
        assert_eq!(read64(&data, PEB_OFF + at), 0, "{field}");
    }
    assert_eq!(read64(&data, PEB_OFF + 0x80), 0, "TlsBitmapBits");
    assert_eq!(read32(&data, TEB_OFF + TEB_CURRENT_LOCALE_OFF), 0, "CurrentLocale");
}

#[test]
fn the_kernel_loader_owner_still_publishes_its_loader_state() {
    // Positive control for the test above: the same reads see the pointers
    // when the kernel owns the loader state.
    let (base, data) = arena(LoaderOwner::Kernel);
    assert_eq!(read64(&data, PEB_OFF + PEB_LDR_OFF), base + LDR_OFF as u64);
    assert_eq!(read64(&data, PEB_OFF + 0x78), base + TLS_BITMAP_DESC_OFF as u64);
    assert_ne!(read64(&data, PEB_OFF + PEB_PROCESS_HEAP_OFF), 0);
}

#[test]
fn every_process_starts_with_the_system_facts() {
    for loader in [LoaderOwner::Runtime, LoaderOwner::Kernel] {
        let (_, data) = arena(loader);
        assert_eq!((read32(&data, PEB_OFF + 0x118), read32(&data, PEB_OFF + 0x124)), (10, 2), "version");
        assert_eq!(read32(&data, PEB_OFF + 0x120), 19045);
        // Thirty days, relative.
        assert_eq!(read64(&data, PEB_OFF + 0xc0) as i64, -25_920_000_000_000);
        assert_eq!([read64(&data, PEB_OFF + 0xc8), read64(&data, PEB_OFF + 0xd0), read64(&data, PEB_OFF + 0xd8),
                    read64(&data, PEB_OFF + 0xe0)], [0x10_0000, 0x1_0000, 0x1_0000, 0x1000]);
    }
}
