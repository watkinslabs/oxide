use super::*;
use alloc::vec;
use alloc::vec::Vec;

#[test]
fn load_so_dll_accepts_the_complete_x64_request_envelope() {
    assert_eq!(load_so_dll_output_address(0x1000), Ok(0x1010));
}

#[test]
fn load_so_dll_rejects_request_envelope_overflow_before_loader_dispatch() {
    assert_eq!(load_so_dll_output_address(u64::MAX - 23), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(load_so_dll_output_address(0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn load_so_dll_accepts_a_bounded_even_unicode_request() {
    assert!(load_so_dll_request_valid(12, 16, 0x2000, 0x3000));
    assert!(load_so_dll_request_valid(0, 0, 0, 0x3000));
}

#[test]
fn load_so_dll_rejects_malformed_unicode_request_before_native_handoff() {
    assert!(!load_so_dll_request_valid(3, 4, 0x2000, 0x3000));
    assert!(!load_so_dll_request_valid(8, 6, 0x2000, 0x3000));
    assert!(!load_so_dll_request_valid(8, 8, 0, 0x3000));
    assert!(!load_so_dll_request_valid(8, 8, 0x2000, 0));
}

#[test]
fn load_so_dll_abi_carries_no_native_elf_source_or_dependency_provider() {
    // Wine's request is exactly UNICODE_STRING plus void **module. The
    // source path, dependency closure, and lifecycle owner are outside it.
    assert_eq!(core::mem::size_of::<syscall::nt_wine_unix::WineLoadSoDllParams>(), WINE_LOAD_SO_DLL_PARAMS_BYTES as usize);
    assert_eq!(core::mem::offset_of!(syscall::nt_wine_unix::WineLoadSoDllParams, module), WINE_LOAD_SO_DLL_MODULE_OFFSET as usize);
    assert_eq!(load_so_dll_output_address(0x1000), Ok(0x1010));
}

#[test]
fn mapping_size_defaults_to_remaining_section_and_rejects_overrun() {
    assert_eq!(mapping::mapping_size(0, 0x4000, 0x1000), Some(0x3000));
    assert_eq!(mapping::mapping_size(0x1000, 0x4000, 0x1000), Some(0x1000));
    assert_eq!(mapping::mapping_size(0x3001, 0x4000, 0x1000), None);
    assert_eq!(mapping::mapping_size(1, 0x4000, 0x4000), None);
}

#[test]
fn wine_spawn_result_decodes_linux_exit_status_and_errno() {
    assert_eq!(wine_spawn_result(0), 0);
    assert_eq!(wine_spawn_result(0x2a00), 0x2a);
    assert_eq!(wine_spawn_result(0x0009), 255);
    assert_eq!(wine_spawn_result(-(syscall::errno::Errno::Enoent.as_i32())), 0xc000_0034);
}

fn descriptor(root: u64, table_address: u64, entry_count: u64, module_base: u64, module_end: u64) {
    let as_ = vmm::AddressSpace::new(root).unwrap();
    elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address, entry_count, module_base, module_end,
        entries: (0..entry_count).map(|index| module_base + 0x100 + index * 8).collect(),
        executable_ranges: vec![(module_base + 0x100, module_end)],
    }).unwrap();
}

#[test]
fn unixlib_lookup_returns_bounded_slot_without_reading_memory() {
    let root = 0x7_3000;
    descriptor(root, 0x4200, 3, 0x4000, 0x5000);
    assert_eq!(lookup_unixlib_entry(root, 0x4200, 2), Ok(0x4110));
    elf_load::elf_modules::clear(root);
}

#[test]
fn unixlib_lookup_rejects_missing_and_out_of_range_descriptors() {
    let root = 0x7_3100;
    assert_eq!(lookup_unixlib_entry(root, 0x4200, 0), Err(STATUS_INVALID_PARAMETER));
    let as_ = vmm::AddressSpace::new(root).unwrap();
    assert_eq!(elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address: 0x3ff8, entry_count: 2, module_base: 0x4000, module_end: 0x5000,
        entries: vec![0x4100, 0x4108],
        executable_ranges: vec![(0x4100, 0x4200)],
    }), Err(elf_load::elf_modules::UnixlibRegistrationError::InvalidRange));
    elf_load::elf_modules::clear(root);
}

#[test]
fn unixlib_lookup_rejects_descriptor_arithmetic_overflow() {
    let root = 0x7_3200;
    let as_ = vmm::AddressSpace::new(root).unwrap();
    assert_eq!(elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address: 0x4000, entry_count: u64::MAX, module_base: 0x4000, module_end: u64::MAX,
        entries: Vec::new(),
        executable_ranges: vec![(0x4100, 0x4200)],
    }), Err(elf_load::elf_modules::UnixlibRegistrationError::ArithmeticOverflow));
    elf_load::elf_modules::clear(root);
}

#[test]
fn unixlib_lookup_rejects_table_address_overflow_as_access_violation() {
    let root = 0x7_3300;
    let as_ = vmm::AddressSpace::new(root).unwrap();
    assert_eq!(elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address: u64::MAX - 7, entry_count: 2, module_base: u64::MAX - 7, module_end: u64::MAX,
        entries: vec![u64::MAX - 6, u64::MAX - 5],
        executable_ranges: vec![(u64::MAX - 6, u64::MAX)],
    }), Err(elf_load::elf_modules::UnixlibRegistrationError::ArithmeticOverflow));
    elf_load::elf_modules::clear(root);
}

#[test]
fn unixlib_lookup_rejects_zero_count_and_past_end_entry() {
    let root = 0x7_3400;
    let as_ = vmm::AddressSpace::new(root).unwrap();
    assert_eq!(elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address: 0x4200, entry_count: 0, module_base: 0x4000, module_end: 0x5000,
        entries: Vec::new(),
        executable_ranges: vec![(0x4100, 0x4200)],
    }), Err(elf_load::elf_modules::UnixlibRegistrationError::InvalidRange));
    assert_eq!(elf_load::elf_modules::register_unixlib_table(&as_, elf_load::elf_modules::ElfUnixlibDescriptor {
        name: Vec::new(), table_address: 0x4ff0, entry_count: 2, module_base: 0x4000, module_end: 0x5000,
        entries: vec![0x4100, 0x4108],
        executable_ranges: vec![(0x4100, 0x4200)],
    }), Ok(()));
    assert_eq!(lookup_unixlib_entry(root, 0x4ff0, 2), Err(STATUS_ACCESS_VIOLATION));
    elf_load::elf_modules::clear(root);
}

#[test]
fn wine_dispatch_validates_the_canonical_table_before_matching_a_slot() {
    let root = 0x7_3500;
    let as_ = vmm::AddressSpace::new(root).unwrap();
    let image = elf_load::unixlib::MappedUnixlib { base: 0x4000, end: 0x5000 };
    let entries = (0..8).map(|index| image.base + 0x100 + index * 8).collect::<Vec<_>>();
    elf_load::unixlib::register_callable_table(&as_, image, 0x200, &entries, &[(image.base + 0x100, image.end)]).unwrap();
    let call = NtCall { service: NtService::WineUnixCall,
        args: syscall::SyscallArgs { a0: syscall::nt::WINE_UNIXLIB_HANDLE,
            a1: WineUnixFunction::WineSpawnVp as u64, a2: 0, a3: 0, a4: 0, a5: 0 } };
    assert_eq!(dispatch_for_address_space(root, call), STATUS_NOT_IMPLEMENTED);
    let module_call = NtCall { args: syscall::SyscallArgs { a0: image.base + 0x200, ..call.args }, ..call };
    assert_eq!(dispatch_for_address_space(root, module_call), STATUS_NOT_IMPLEMENTED);
    // The runtime's own handle names the kernel-served table, whose size
    // is the reference function count; an index outside it names no
    // function rather than reaching past some module's table extent.
    let bad = NtCall { args: syscall::SyscallArgs { a1: runtime_table::RUNTIME_FUNCTION_COUNT, ..call.args }, ..call };
    assert_eq!(dispatch_for_address_space(root, bad), STATUS_INVALID_PARAMETER);
    // A module handle still names that module's own table extent.
    let bad_module = NtCall { args: syscall::SyscallArgs { a0: image.base + 0x200, a1: 8, ..call.args }, ..call };
    assert_eq!(dispatch_for_address_space(root, bad_module), STATUS_ACCESS_VIOLATION);
    elf_load::elf_modules::clear(root);
}

#[test]
fn rejects_non_native_unix_table_handles() {
    // An unpublished table outside page zero is refused unread.
    let call = NtCall { service: NtService::WineUnixCall, args: syscall::SyscallArgs { a0: 0x7_0000, a1: 7, a2: 0x1000, a3: 0, a4: 0, a5: 0 } };
    assert_eq!(dispatch(call), STATUS_INVALID_PARAMETER);
    // One whose entry slot is in page zero is the reference's faulting read.
    let low = NtCall { args: syscall::SyscallArgs { a0: 1, ..call.args }, ..call };
    assert_eq!(dispatch(low), STATUS_ACCESS_VIOLATION);
}

#[test]
fn unix_system_time_uses_windows_100ns_units() {
    assert_eq!(windows_time_ticks(1_700_000_000_123_456_700), 133_444_736_001_234_567);
    assert_eq!(windows_time_ticks(99), NT_EPOCH_100NS);
}

#[test]
fn unwind_type_accepts_only_wine_virtual_unwind_flags() {
    assert!(valid_unwind_type(0));
    assert!(valid_unwind_type(1 | 2 | 4));
    assert!(!valid_unwind_type(8));
    assert!(!valid_unwind_type(u32::MAX));
}

#[test]
fn fd_to_handle_preserves_only_the_reference_inherit_attribute() {
    assert_eq!(wine_handle_flags(0), 0);
    assert_eq!(wine_handle_flags(WINE_OBJ_INHERIT), NT_HANDLE_INHERIT);
    assert_eq!(wine_handle_flags(WINE_OBJ_INHERIT | 0x40), NT_HANDLE_INHERIT);
}

#[test]
fn fd_to_handle_records_the_file_mapping_of_the_request() {
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
    // wine_server_fd_to_handle(fd, GENERIC_READ, ...) must admit ReadFile.
    let read = fd_handle_access(crate::nt_access::GENERIC_READ).unwrap();
    assert_eq!(read & FILE_READ_DATA, FILE_READ_DATA);
    assert_eq!(read & crate::nt_access::GENERIC_READ, 0);
    assert_eq!(fd_handle_access(crate::nt_access::GENERIC_WRITE).unwrap() & FILE_WRITE_DATA, FILE_WRITE_DATA);
    assert_eq!(fd_handle_access(crate::nt_access::MAXIMUM_ALLOWED), Ok(FILE_ALL_ACCESS));
    assert_eq!(fd_handle_access(0), Err(crate::nt_access::STATUS_ACCESS_DENIED));
}

#[test]
fn the_runtime_handle_reaches_its_function_with_no_published_table() {
    // No Unix-side object has published a table in this address space.
    // The runtime's own calls are served by the kernel's function table
    // regardless: refusing them for want of a stranger's table is what
    // failed every bootstrap that loaded no Unix-side object.
    let call = NtCall { service: NtService::WineUnixCall, args: syscall::SyscallArgs { a0: syscall::nt::WINE_UNIXLIB_HANDLE, a1: WineUnixFunction::UnwindBuiltinDll as u64, a2: 0, a3: 0, a4: 0, a5: 0 } };
    let status = dispatch(call);
    assert_ne!(status, STATUS_INVALID_PARAMETER, "the runtime handle was refused before reaching its function");
    assert_eq!(status, crate::nt_wine_unwind::unwind_status(Err(crate::nt_wine_unwind::UnwindRefusal::UnsupportedMachine)));
}

#[test]
fn unavailable_unix_unwind_uses_wines_native_fallback_status() {
    // Wine's virtual_unwind tests specifically for STATUS_UNSUCCESSFUL;
    // STATUS_NOT_IMPLEMENTED would terminate the fallback path.
    assert_eq!(STATUS_UNSUCCESSFUL, 0xc000_0001);
    assert_ne!(STATUS_UNSUCCESSFUL, STATUS_NOT_IMPLEMENTED);
}

#[test]
fn server_request_ids_match_wire_protocol() {
    assert_eq!(server_request_kind(21), Some(ServerRequest::CloseHandle));
    assert_eq!(server_request_kind(30), Some(ServerRequest::CreateEvent));
    assert_eq!(server_request_kind(31), Some(ServerRequest::EventOp));
    assert_eq!(server_request_kind(32), Some(ServerRequest::QueryEvent));
    assert_eq!(server_request_kind(29), Some(ServerRequest::Select));
    assert_eq!(server_request_kind(36), Some(ServerRequest::CreateMutex));
    assert_eq!(server_request_kind(37), Some(ServerRequest::ReleaseMutex));
    assert_eq!(server_request_kind(39), Some(ServerRequest::QueryMutex));
    assert_eq!(server_request_kind(40), Some(ServerRequest::CreateSemaphore));
    assert_eq!(server_request_kind(41), Some(ServerRequest::ReleaseSemaphore));
    assert_eq!(server_request_kind(42), Some(ServerRequest::QuerySemaphore));
    assert_eq!(server_request_kind(63), Some(ServerRequest::CreateMapping));
    assert_eq!(server_request_kind(64), Some(ServerRequest::OpenMapping));
    assert_eq!(server_request_kind(65), Some(ServerRequest::GetMappingInfo));
    assert_eq!(server_request_kind(66), Some(ServerRequest::GetImageMapAddress));
    assert_eq!(server_request_kind(67), Some(ServerRequest::MapView));
    assert_eq!(server_request_kind(69), Some(ServerRequest::MapImageView));
    assert_eq!(server_request_kind(68), None);
    assert_eq!(server_request_kind(70), Some(ServerRequest::GetImageViewInfo));
    assert_eq!(server_request_kind(71), Some(ServerRequest::UnmapView));
    assert_eq!(server_request_kind(60), Some(ServerRequest::GetNextConsoleRequest));
    assert_eq!(server_request_kind(59), None);
    assert_eq!(server_request_kind(61), None);
    assert_eq!(server_request_kind(62), None);
    assert_eq!(server_request_kind(23), None);
    assert_eq!(select_opcode_kind(1), Some(0));
    assert_eq!(select_opcode_kind(2), Some(1));
    assert_eq!(select_opcode_kind(3), None);
    assert_eq!(server_request_kind(33), None);
    assert_eq!(SERVER_HEADER_BYTES, 12);
}

/// A module whose Unix half never loaded keeps the zero handle and still
/// calls through it. The reference reads the entry slot in page zero, which
/// faults, so the call answers with an access violation; an unpublished
/// table elsewhere stays refused as an invalid parameter.
#[test]
fn a_call_on_the_zero_handle_is_an_access_violation() {
    let root = 0x7_3200;
    assert_eq!(lookup_unixlib_entry(root, 0, 0), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(lookup_unixlib_entry(root, 0, 1), Err(STATUS_ACCESS_VIOLATION));
    assert_eq!(lookup_unixlib_entry(root, 0, vmm::MIN_USER_VA / 8), Err(STATUS_INVALID_PARAMETER), "a slot past page zero is not known to fault");
    assert_eq!(lookup_unixlib_entry(root, 0x4200, 0), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn console_request_data_vectors_follow_the_request_record() {
    assert_eq!(console::data_vector(0), (SERVER_DATA_ZERO_PTR, SERVER_DATA_ZERO_SIZE));
    assert_eq!(console::data_vector(1), (SERVER_DATA_ONE_PTR, SERVER_DATA_ONE_SIZE));
    assert_eq!(console::data_vector(4), (144, 152));
}

#[test]
fn driver_host_requests_are_routed_by_their_protocol_slots() {
    for request in [139, 251, 252, 253, 254, 255, 256, 257, 258, 259] { assert!(device::is_device_request(request), "{request}"); }
    for request in [138, 140, 250, 260, 60, 21] { assert!(!device::is_device_request(request), "{request}"); }
}

#[test]
fn create_device_names_are_absolute_or_under_their_root() {
    use sched::nt_object::driver::uapi::{STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_PATH_SYNTAX_BAD};
    let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<alloc::vec::Vec<u8>>();
    assert_eq!(device::device_name(None, &[]), Ok(None));
    assert_eq!(device::device_name(None, &utf16("\\Device\\Nsi")).unwrap().as_deref(), Some("\\Device\\Nsi"));
    assert_eq!(device::device_name(None, &utf16("Device\\Nsi")), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(device::device_name(Some("\\Device"), &utf16("Nsi")).unwrap().as_deref(), Some("\\Device\\Nsi"));
    assert_eq!(device::device_name(Some("\\"), &utf16("Nsi")).unwrap().as_deref(), Some("\\Nsi"));
    assert_eq!(device::device_name(Some("\\Device"), &utf16("\\Nsi")), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(device::device_name(None, &[0x5c]), Err(STATUS_OBJECT_NAME_INVALID), "odd byte count");
    assert_eq!(device::device_name(None, &[0x00, 0xd8]), Err(STATUS_OBJECT_NAME_INVALID), "lone surrogate");
}

/// An image mapping-information reply drops the export name, then the file
/// name, then the version resource until it fits the caller's buffer; `total`
/// always names the whole.
#[test]
fn mapping_info_drops_trailing_parts_until_the_reply_fits() {
    use super::mapping::mapping_info_layout as layout;
    let full = layout(96, 8, 20, 12, 4096);
    assert_eq!((full.size, full.total, full.ver_len, full.name_len, full.exp), (136, 136, 8, 20, true));
    let no_export = layout(96, 8, 20, 12, 130);
    assert_eq!((no_export.size, no_export.ver_len, no_export.name_len, no_export.exp), (124, 8, 20, false));
    let version_only = layout(96, 8, 20, 12, 110);
    assert_eq!((version_only.size, version_only.ver_len, version_only.name_len), (104, 8, 0));
    let record_only = layout(96, 8, 20, 12, 100);
    assert_eq!((record_only.size, record_only.ver_len, record_only.total), (96, 0, 136));
    assert_eq!(layout(96, 8, 20, 12, 0).size, 0, "no reply buffer: nothing written");
}

#[test]
fn load_so_dll_finds_no_winelib_module_and_reports_a_missing_file_as_not_found() {
    assert_eq!(load_so_dll_status(true), STATUS_INVALID_IMAGE_FORMAT);
    assert_eq!(load_so_dll_status(false), STATUS_DLL_NOT_FOUND);
}
