use super::*;

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_create_mapping(args: u64, request_size: u32, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(access_address), Some(flags_address), Some(file_access_address), Some(size_address), Some(file_address)) =
        (wine_arg(args, 12), wine_arg(args, 16), wine_arg(args, 20), wine_arg(args, 24), wine_arg(args, 32)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(access) = uaccess::get_user_u32(access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(flags) = uaccess::get_user_u32(flags_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(file_access) = uaccess::get_user_u32(file_access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(requested_size) = uaccess::get_user_u64(size_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(file_raw) = uaccess::get_user_u32(file_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let object = if file_raw == 0 {
        if requested_size == 0 || requested_size > SERVER_MAPPING_MAX_BYTES { return server_reply(args, STATUS_INVALID_PARAMETER); }
        let size = round_mapping_size(requested_size);
        let Some(memory) = crate::nt_section_memory::alloc(size) else { return server_reply(args, STATUS_NO_MEMORY); };
        let Some(object) = table.new_section_with_flags(size, flags, memory) else { return server_reply(args, STATUS_NO_MEMORY); };
        object
    } else {
        // The file rights, extent and share claim are the native path's.
        let every = vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC;
        match crate::nt_section_file::data_section(table, file_raw, file_access, flags, requested_size, every) {
            Ok(object) => object, Err(status) => return server_reply(args, status),
        }
    };
    server_create_named(args, request_size, table, object, access, SERVER_REPLY_HANDLE)
}

#[cfg(target_os = "oxide-kernel")]
fn round_mapping_size(size: u64) -> usize {
    size.saturating_add(hal::PAGE_SIZE_BYTES - 1).min(usize::MAX as u64) as usize & !(hal::PAGE_SIZE_BYTES - 1) as usize
}

pub(super) fn mapping_size(requested: u64, section_size: u64, start: u64) -> Option<u64> {
    if start >= section_size { return None; }
    let available = section_size - start;
    let size = if requested == 0 { available } else { requested };
    if size == 0 || size > available || size > SERVER_MAPPING_MAX_BYTES { None } else { Some(size) }
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_map_view(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(mapping_address), Some(access_address), Some(base_address), Some(size_address), Some(start_address)) =
        (wine_arg(args, 12), wine_arg(args, 16), wine_arg(args, 24), wine_arg(args, 32), wine_arg(args, 40)) else { return STATUS_INVALID_PARAMETER; };
    let (Ok(raw), Ok(access), Ok(base), Ok(size), Ok(start)) = (uaccess::get_user_u32(mapping_address), uaccess::get_user_u32(access_address), uaccess::get_user_u64(base_address), uaccess::get_user_u64(size_address), uaccess::get_user_u64(start_address)) else { return STATUS_INVALID_PARAMETER; };
    if start % hal::PAGE_SIZE_BYTES != 0 || base % hal::PAGE_SIZE_BYTES != 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    // The handle must carry every map right the request names; an image
    // section is mapped only through its image view.
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), access) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
    if section.flags() & SERVER_SEC_IMAGE != 0 { return STATUS_INVALID_PARAMETER; }
    let Some(size) = mapping_size(size, section.size() as u64, start) else { return STATUS_INVALID_PARAMETER; };
    let mapped_size = round_mapping_size(size);
    if mapped_size == 0 || mapped_size as u64 > section.size() as u64 - start { return STATUS_INVALID_PARAMETER; }
    let protection = if access & SERVER_MAPPING_ACCESS_WRITE != 0 { vmm::VmaProt::READ | vmm::VmaProt::WRITE } else { vmm::VmaProt::READ };
    let Some(source) = crate::nt_section_memory::view_source(&section, start) else { return STATUS_INVALID_PARAMETER; };
    let (backing, sharing) = match source {
        crate::nt_section_memory::ViewSource::File(file) =>
            (vmm::VmaBacking::File { backing: crate::mmap_file::InodeFileBacking::new(file, alloc::vec::Vec::new()), off: start }, vmm::VmaFlags::PRIVATE),
        crate::nt_section_memory::ViewSource::Mapped(backing, sharing) => (backing, sharing),
    };
    let placement = match base { 0 => vmm::MmapPlacement::Advisory(None), value => { let Some(address) = hal::UserVirtAddr::new(value) else { return STATUS_INVALID_PARAMETER; }; vmm::MmapPlacement::FixedNoReplace(address) } };
    let mapped = match mm.mmap_with_may_at_file(placement, mapped_size, protection, protection, sharing | vmm::VmaFlags::NT_SECTION_VIEW, backing, section.view_file()) {
        Ok(mapped) => mapped,
        Err(vmm::MmapError::Exists) => return STATUS_CONFLICTING_ADDRESSES,
        Err(vmm::MmapError::Vmm(_)) => return STATUS_NO_MEMORY,
    };
    if !mm.set_mapping_origin(mapped) {
        let _ = elf_load::nt_unmap::unmap_range(&mm, mapped, mapped_size);
        return STATUS_NO_MEMORY;
    }
    if uaccess::put_user_u64(base_address, mapped.as_u64()).is_err()
        || uaccess::put_user_u64(size_address, mapped_size as u64).is_err() {
        let _ = elf_load::nt_unmap::unmap_range(&mm, mapped, mapped_size);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_get_image_map_address(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let Some(handle_address) = wine_arg(args, 12) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), SERVER_SECTION_MAP_READ) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
    let Some(section) = object.section() else { return server_reply(args, STATUS_INVALID_HANDLE); };
    if section.flags() & SERVER_SEC_IMAGE == 0 { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(address) = mm.get_unmapped_area(round_mapping_size(section.size() as u64)) else { return server_reply(args, STATUS_NO_MEMORY); };
    let Some(reply_address) = wine_arg(args, 8) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if uaccess::put_user_u64(reply_address, address.as_u64()).is_err() { return server_reply(args, STATUS_INVALID_PARAMETER); }
    server_reply(args, STATUS_SUCCESS)
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_map_image_view(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(mapping_address), Some(base_address), Some(size_address), Some(offset_address), Some(machine_address)) =
        (wine_arg(args, 12), wine_arg(args, 16), wine_arg(args, 24), wine_arg(args, 32), wine_arg(args, 44)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let (Ok(raw), Ok(base_raw), Ok(size), Ok(offset), Ok(machine)) =
        (uaccess::get_user_u32(mapping_address), uaccess::get_user_u64(base_address), uaccess::get_user_u64(size_address), uaccess::get_user_u64(offset_address), uaccess::get_user_u32(machine_address)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if machine & 0xffff != 0x8664 || size == 0 || offset % hal::PAGE_SIZE_BYTES != 0 { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), SERVER_SECTION_MAP_READ) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
    let Some(section) = object.section() else { return server_reply(args, STATUS_INVALID_HANDLE); };
    if section.flags() & SERVER_SEC_IMAGE == 0 || offset >= section.size() as u64 || size > section.size() as u64 - offset || size > SERVER_MAPPING_MAX_BYTES { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(base) = hal::UserVirtAddr::new(base_raw) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(source) = crate::nt_section_memory::view_source(&section, offset) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let (backing, sharing) = match source {
        crate::nt_section_memory::ViewSource::File(file) =>
            (vmm::VmaBacking::File { backing: crate::mmap_file::InodeFileBacking::new(file, alloc::vec::Vec::new()), off: offset }, vmm::VmaFlags::PRIVATE),
        crate::nt_section_memory::ViewSource::Mapped(backing, sharing) => (backing, sharing),
    };
    let mapped_size = round_mapping_size(size);
    let mapped = match mm.mmap_with_may_at_file(vmm::MmapPlacement::FixedNoReplace(base), mapped_size, vmm::VmaProt::READ | vmm::VmaProt::EXEC, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC, sharing | vmm::VmaFlags::NT_SECTION_VIEW, backing, section.view_file()) {
        Ok(mapped) => mapped,
        Err(vmm::MmapError::Exists) => return server_reply(args, STATUS_CONFLICTING_ADDRESSES),
        Err(vmm::MmapError::Vmm(_)) => return server_reply(args, STATUS_NO_MEMORY),
    };
    if !mm.set_mapping_origin(mapped) {
        let _ = elf_load::nt_unmap::unmap_range(&mm, mapped, mapped_size);
        return server_reply(args, STATUS_NO_MEMORY);
    }
    // An image view IS mapped PE text: publish its extent so the syscall
    // router can tell this module's service stubs from the native code that
    // shares the address space.
    elf_load::pe_modules::append(&mm, elf_load::pe_modules::PeRuntimeModule {
        base: mapped.as_u64(), size: mapped_size as u32,
        exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(),
        file: section.file().map(elf_load::pe_modules::ImageFile) });
    if let Some(task) = sched::registry::lookup(cur.tid) { crate::nt_debug_object::image_mapped(&task, &mm, mapped.as_u64(), section.file()); }
    server_reply(args, STATUS_SUCCESS)
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_get_image_view_info(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(process_address), Some(addr_address)) = (wine_arg(args, 12), wine_arg(args, 16)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let (Ok(process), Ok(addr)) = (uaccess::get_user_u32(process_address), uaccess::get_user_u64(addr_address)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if process != u32::MAX && process != 0x7fff_ffff {
        let handle = sched::nt_object::NtHandle::from_raw(process);
        let Some(object) = table.get(handle, 0) else { return server_reply(args, STATUS_INVALID_HANDLE); };
        if object.kind() != sched::nt_object::NtObjectType::Process { return server_reply(args, STATUS_OBJECT_TYPE_MISMATCH); }
        return server_reply(args, STATUS_INVALID_PARAMETER);
    }
    let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    // SAFETY: the current live task owns the address space reference used by this query.
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(module) = elf_load::pe_modules::find(mm.root_pa(), addr) else { return server_reply(args, STATUS_INVALID_ADDRESS); };
    if uaccess::put_user_u64(wine_arg(args, 8).unwrap_or(0), module.base).is_err()
        || uaccess::put_user_u64(wine_arg(args, 16).unwrap_or(0), module.size as u64).is_err() {
        return server_reply(args, STATUS_INVALID_PARAMETER);
    }
    server_reply(args, STATUS_SUCCESS)
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_unmap_view(args: u64) -> u64 {
    let Some(base_address) = wine_arg(args, 24) else { return STATUS_INVALID_PARAMETER; };
    let Ok(base_raw) = uaccess::get_user_u64(base_address) else { return STATUS_INVALID_PARAMETER; };
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let Some(base) = hal::UserVirtAddr::new(base_raw) else { return STATUS_INVALID_PARAMETER; };
    let Some(vma) = mm.find_vma(base) else { return STATUS_MEMORY_NOT_ALLOCATED; };
    if vma.start != base || !vma.flags.contains(vmm::VmaFlags::NT_SECTION_VIEW) || vma.mapping_origin.is_none() { return STATUS_MEMORY_NOT_ALLOCATED; }
    let Ok((start, len)) = mm.mapping_origin_extent(vma.mapping_origin.unwrap()) else { return STATUS_MEMORY_NOT_ALLOCATED; };
    let image = elf_load::pe_modules::find(mm.root_pa(), start.as_u64()).is_some_and(|module| module.base == start.as_u64());
    if elf_load::nt_unmap::unmap_range(&mm, start, len).is_err() { return STATUS_MEMORY_NOT_ALLOCATED; }
    // The extent no longer holds PE text; a record left behind would keep
    // answering for whatever maps here next.
    elf_load::pe_modules::unregister(mm.root_pa(), start.as_u64());
    if image { if let Some(task) = sched::registry::lookup(cur.tid) { crate::nt_debug_object::report(&task, sched::nt_object::DebugData::UnloadDll { base: start.as_u64() }); } }
    STATUS_SUCCESS
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_get_mapping_info(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(handle_address), Some(access_address)) = (wine_arg(args, 12), wine_arg(args, 16)) else { return STATUS_INVALID_PARAMETER; };
    let (Ok(raw), Ok(access)) = (uaccess::get_user_u32(handle_address), uaccess::get_user_u32(access_address)) else { return STATUS_INVALID_PARAMETER; };
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), access) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
    let fields = [
        (8, section.size() as u64), (16, section.flags() as u64), (20, 0),
        (24, 0), (28, 0), (32, 0),
    ];
    for (offset, value) in fields {
        let Some(address) = wine_arg(args, offset) else { return STATUS_INVALID_PARAMETER; };
        let result = if offset == 8 { uaccess::put_user_u64(address, value) } else { uaccess::put_user_u32(address, value as u32) };
        if result.is_err() { return STATUS_INVALID_PARAMETER; }
    }
    server_reply(args, STATUS_SUCCESS)
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_open_mapping(args: u64, request_size: u32, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(access_address), Some(attributes_address)) =
        (wine_arg(args, 12), wine_arg(args, 16)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(access) = uaccess::get_user_u32(access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(attributes) = uaccess::get_user_u32(attributes_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let path = match wine_object_path(args, request_size, table) {
        Ok(crate::nt_directory::WineObject { path: Some(path), .. }) => path,
        Ok(_) => return server_reply(args, crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD),
        Err(status) => return server_reply(args, status),
    };
    let handle = match crate::nt_named_create::open_in(table, &path, attributes, sched::nt_object::NtObjectType::Section, access, &crate::nt_named_object::OPEN) {
        Ok(handle) => handle, Err(status) => return server_reply(args, status),
    };
    let Some(reply_address) = wine_arg(args, SERVER_REPLY_HANDLE) else { let _ = table.close(handle); return server_reply(args, STATUS_INVALID_PARAMETER); };
    if uaccess::put_user_u64(reply_address, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return server_reply(args, STATUS_INVALID_PARAMETER); }
    server_reply(args, STATUS_SUCCESS)
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_create_mapping(_args: u64, _request_size: u32, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_open_mapping(_args: u64, _request_size: u32, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_get_mapping_info(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_map_view(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_unmap_view(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_get_image_map_address(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_map_image_view(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_get_image_view_info(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
