use super::super::builder::*;
use super::super::layout::*;
use super::super::thread_teb::build_thread_teb;
use super::NtStartupInfo;
use alloc::vec::Vec;
use hal::UserVirtAddr;
use vmm::{AddressSpace, VmaBacking};

fn data(as_: &AddressSpace, address: UserVirtAddr) -> Vec<u8> {
    match as_.find_vma(address).unwrap().backing { VmaBacking::KernelBytes { data, .. } => data.to_vec(), _ => panic!("builder backing") }
}
fn u16_at(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn u32_at(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn u64_at(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn units(s: &str) -> Vec<u16> { s.encode_utf16().collect() }

/// (Length, MaximumLength, bytes Buffer addresses incl. terminator) of a descriptor.
fn string(b: &[u8], base: u64, field: usize) -> (u16, u16, Vec<u8>) {
    let (len, max, ptr) = (u16_at(b, PARAM_OFF + field), u16_at(b, PARAM_OFF + field + 2), u64_at(b, PARAM_OFF + field + 8));
    if ptr == 0 { return (len, max, Vec::new()); }
    let at = (ptr - base) as usize;
    (len, max, b[at..at + max as usize].to_vec())
}

fn build(startup: Option<NtStartupInfo<'_>>) -> (u64, Vec<u8>) {
    let as_ = AddressSpace::new(0x80000).unwrap();
    let params = NtProcessParameters { current_directory: "C:\\", current_directory_handle: 0, console_handle: 0,
        standard_handles: [0; 3], startup, image_key_missing: true };
    let env = build_with_modules_and_params(&EnvironmentInput { debug: None, image_base: 0x140000000, image_size: 0x1000,
        image_path: "C:\\a.exe", command_line: "a.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None },
        &[NtModuleInput { base: 0x140000000, entry: 0, size: 0x1000, full_name: "C:\\a.exe", base_name: "a.exe" }], &params, &as_).unwrap();
    assert_eq!(env.process_parameters.as_u64() - env.base.as_u64(), PARAM_OFF as u64);
    (env.base.as_u64(), data(&as_, env.base))
}

#[test]
fn creator_startup_fields_reach_the_child_parameters_unchanged() {
    let title = units("I'm the title string");
    let desktop = units("winsta0\\default");
    let shell = units("shell");
    let dll = units("C:\\dlls");
    let runtime = [3u8, 0, 0, 0, 0x41];
    let window = [0x3434_3434, 0x4545_4545, 0x5656_5656, 0x6767_6767, 0x1212_1212, 0x2323_2323, 0xa55a, 1, 5];
    let (base, b) = build(Some(NtStartupInfo { debug_flags: 0x10, console_flags: 2, window,
        dll_path: &dll, title: &title, desktop: &desktop, shell_info: &shell, runtime_info: &runtime }));
    for (i, value) in window.iter().enumerate() { assert_eq!(u32_at(&b, PARAM_OFF + PARAM_WINDOW_OFF + i * 4), *value); }
    assert_eq!(u32_at(&b, PARAM_OFF + PARAM_SHOW_WINDOW_OFF), 5);
    assert_eq!(u32_at(&b, PARAM_OFF + PARAM_DEBUG_FLAGS_OFF), 0x10);
    assert_eq!(u32_at(&b, PARAM_OFF + PARAM_CONSOLE_FLAGS_OFF), 2);
    for (field, value) in [(PARAM_WINDOW_TITLE_OFF, &title), (PARAM_DESKTOP_OFF, &desktop), (PARAM_SHELL_INFO_OFF, &shell), (PARAM_DLL_PATH_OFF, &dll)] {
        let (len, max, bytes) = string(&b, base, field);
        assert_eq!((len as usize, max as usize), (value.len() * 2, value.len() * 2 + 2));
        let mut want: Vec<u8> = value.iter().flat_map(|u| u.to_le_bytes()).collect();
        want.extend([0, 0]);
        assert_eq!(bytes, want, "field {field:#x}");
    }
    let (len, max, bytes) = string(&b, base, PARAM_RUNTIME_INFO_OFF);
    assert_eq!((len, max, bytes), (5, 5, runtime.to_vec()));
}

#[test]
fn an_empty_creator_title_stays_empty_and_absent_records_stay_absent() {
    let (base, b) = build(Some(NtStartupInfo::default()));
    let (len, max, bytes) = string(&b, base, PARAM_WINDOW_TITLE_OFF);
    assert_eq!((len, max, bytes), (0, 2, alloc::vec![0, 0]));
    assert_eq!(u32_at(&b, PARAM_OFF + PARAM_SHOW_WINDOW_OFF), 0);
    for field in [PARAM_DLL_PATH_OFF, PARAM_RUNTIME_INFO_OFF] { assert_eq!(&b[PARAM_OFF + field..PARAM_OFF + field + 16], &[0u8; 16]); }
}

#[test]
fn without_a_creator_the_title_is_the_image_path_and_show_is_normal() {
    let (base, b) = build(None);
    let (len, _, bytes) = string(&b, base, PARAM_WINDOW_TITLE_OFF);
    let want: Vec<u8> = units("C:\\a.exe").iter().flat_map(|u| u.to_le_bytes()).collect();
    assert_eq!(&bytes[..len as usize], &want[..]);
    assert_eq!(u32_at(&b, PARAM_OFF + PARAM_SHOW_WINDOW_OFF), SHOW_WINDOW_NORMAL);
}

#[test]
fn an_oversized_creator_string_is_refused_before_mapping() {
    let long = alloc::vec![0x41u16; MAX_PARAM_STRING_BYTES / 2 + 1];
    let as_ = AddressSpace::new(0x80000).unwrap();
    let params = NtProcessParameters { current_directory: "C:\\", current_directory_handle: 0, console_handle: 0,
        standard_handles: [0; 3], startup: Some(NtStartupInfo { title: &long, ..NtStartupInfo::default() }), image_key_missing: true };
    let r = build_with_modules_and_params(&EnvironmentInput { debug: None, image_base: 0x140000000, image_size: 0x1000,
        image_path: "C:\\a.exe", command_line: "a.exe", environment: &[], process_id: 7, thread_id: 8, api_set: None },
        &[NtModuleInput { base: 0x140000000, entry: 0, size: 0x1000, full_name: "C:\\a.exe", base_name: "a.exe" }], &params, &as_);
    assert_eq!(r, Err(pe::Error::Einval));
    assert_eq!(as_.vma_count(), 0);
}

#[test]
fn every_new_teb_carries_its_real_client_id() {
    let as_ = AddressSpace::new(0x80000).unwrap();
    let env = build_with_modules_and_params(&EnvironmentInput { debug: None, image_base: 0x140000000, image_size: 0x1000,
        image_path: "C:\\a.exe", command_line: "a.exe", environment: &[], process_id: 0x2b3c, thread_id: 0x2b3d, api_set: None },
        &[NtModuleInput { base: 0x140000000, entry: 0, size: 0x1000, full_name: "C:\\a.exe", base_name: "a.exe" }],
        &NtProcessParameters::default_for(), &as_).unwrap();
    let b = data(&as_, env.base);
    let teb = (env.teb.as_u64() - env.base.as_u64()) as usize;
    for at in [TEB_CLIENT_ID_OFF, TEB_REAL_CLIENT_ID_OFF] {
        assert_eq!((u64_at(&b, teb + at), u64_at(&b, teb + at + 8)), (0x2b3c, 0x2b3d));
    }
    let thread = build_thread_teb(0x2b3c, 0x2b40, env.peb.as_u64(), &as_).unwrap();
    let t = data(&as_, thread);
    assert_eq!((u64_at(&t, TEB_REAL_CLIENT_ID_OFF), u64_at(&t, TEB_REAL_CLIENT_ID_OFF + 8)), (0x2b3c, 0x2b40));
}
