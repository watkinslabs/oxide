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
    } else if flags & SERVER_SEC_IMAGE != 0 {
        match crate::nt_image_section::create(&table, file_raw, file_access, requested_size, flags, None) {
            Ok(object) => object, Err(status) => return server_reply(args, status),
        }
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

/// What an image mapping-information reply carries: the bytes written
/// (`size`), the full extent (`total`), and which trailing parts fit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct MappingInfo { pub size: usize, pub total: usize, pub ver_len: usize, pub name_len: usize, pub exp: bool }

/// Drop trailing parts (export name, then name, then version) until the reply
/// fits `max`; the record itself is clamped to `max`. # C: O(1)
pub(super) fn mapping_info_layout(record: usize, ver: usize, name: usize, exp: usize, max: usize) -> MappingInfo {
    let total = record + ver + name + exp;
    let size = [total, record + ver + name, record + ver].into_iter().find(|size| *size <= max).unwrap_or(record.min(max));
    MappingInfo { size, total, ver_len: if size >= record + ver { ver } else { 0 },
        name_len: if size >= record + ver + name { name } else { 0 }, exp: size == total }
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
    let Some(source) = crate::nt_section_memory::view_source(&section, start, false) else { return STATUS_INVALID_PARAMETER; };
    let (backing, sharing) = match source {
        crate::nt_section_memory::ViewSource::File(file, sharing) => match crate::mmap_file::InodeFileBacking::new(file, alloc::vec::Vec::new()) {
            Ok(backing) => (vmm::VmaBacking::File { backing, off: start }, sharing),
            Err(e) => return crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e)),
        },
        crate::nt_section_memory::ViewSource::Mapped(backing, sharing) => (backing, sharing),
    };
    let placement = match base { 0 => vmm::MmapPlacement::Advisory(None), value => { let Some(address) = hal::UserVirtAddr::new(value) else { return STATUS_INVALID_PARAMETER; }; vmm::MmapPlacement::FixedNoReplace(address) } };
    let mapped = match mm.mmap_with_may_at_file(placement, mapped_size, protection, protection, sharing | vmm::VmaFlags::NT_SECTION_VIEW, backing, section.view_file()) {
        Ok(mapped) => mapped,
        Err(vmm::MmapError::Exists) => return STATUS_CONFLICTING_ADDRESSES,
        Err(vmm::MmapError::Vmm(_)) => return STATUS_NO_MEMORY,
    };
    if !mm.set_mapping_origin(mapped, elf_load::nt_memory::PageProtection::from_prot(protection).recorded()) {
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

/// Map the image view Wine's Unix loader has laid out. The loader has already
/// copied and protected the PE spans in its address space; this request makes
/// the server retain the section/view relationship and reports the same
/// preferred-base status as the native NT path. Resource-only loads use this
/// route for foreign-machine PEs and do not execute their entry point. # C: O(SizeOfImage)
#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_map_image_view(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(mapping_address), Some(base_address), Some(size_address), Some(offset_address)) =
        (wine_arg(args, 12), wine_arg(args, 16), wine_arg(args, 24), wine_arg(args, 32)) else { return STATUS_INVALID_PARAMETER; };
    let (Ok(raw), Ok(base), Ok(size), Ok(offset)) = (
        uaccess::get_user_u32(mapping_address), uaccess::get_user_u64(base_address),
        uaccess::get_user_u64(size_address), uaccess::get_user_u64(offset_address)) else { return STATUS_INVALID_PARAMETER; };
    if offset != 0 || size == 0 || base % hal::PAGE_SIZE_BYTES as u64 != 0 { return STATUS_INVALID_PARAMETER; }
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), SERVER_SECTION_MAP_READ) {
        Ok(object) => object, Err(error) => return u64::from(error.status()),
    };
    let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
    let Some(image) = section.image() else { return STATUS_INVALID_PARAMETER; };
    // Wine reports the page-rounded map_size in map_image_view, while the
    // section object retains the PE SizeOfImage.  The latter is the layout
    // extent; the former is the temporary Unix view extent.
    if section.flags() & SERVER_SEC_IMAGE == 0 || size > image.server.map_size as u64 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let requested = if base == 0 { None } else { hal::UserVirtAddr::new(base) };
    if let Some(address) = requested {
        let Some(vma) = mm.find_vma(address) else { return STATUS_CONFLICTING_ADDRESSES; };
        let Some(end) = address.as_u64().checked_add(size) else { return STATUS_INVALID_PARAMETER; };
        // Wine has already materialized the PE image through its Unix
        // loader.  That temporary VMA is not an NT section view yet; the
        // request is the handoff that replaces precisely that view with the
        // section-backed layout.
        if vma.start != address || vma.end.as_u64() < end { return STATUS_CONFLICTING_ADDRESSES; }
        if elf_load::nt_unmap::unmap_range(&mm, address, size as usize).is_err() { return STATUS_CONFLICTING_ADDRESSES; }
    }
    let (_, _, status) = match crate::nt_image_section::map_view(
        &mm, &image, section.image_pages(), requested, section.view_file(), section.file(), false) {
        Ok(view) => view, Err(status) => return status,
    };
    status
}

/// The image's shared map address: a relocatable image takes one per image
/// file from the image ranges, held by its sections and views
/// (`sched::nt_object::image_map`); anything else is invalid. A non-DLL, or an
/// exhausted range, replies 0.
#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_get_image_map_address(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let Some(handle_address) = wine_arg(args, 12) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), SERVER_SECTION_MAP_READ) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
    let Some(section) = object.section() else { return server_reply(args, STATUS_INVALID_HANDLE); };
    let (Some(image), Some(map)) = (section.image(), section.image_map()) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if section.flags() & SERVER_SEC_IMAGE == 0 || !image.server.takes_map_address() { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let address = map.address(image.preferred_base, image.server.map_size as u64, image.server.is_dll());
    let Some(reply_address) = wine_arg(args, 8) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if uaccess::put_user_u64(reply_address, address).is_err() { return server_reply(args, STATUS_INVALID_PARAMETER); }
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

/// Size and flags of a mapping; for an image, the image record, version
/// resource, NT file name and export name, each dropped from the tail while
/// the caller's reply buffer cannot hold them. `total` is the full extent.
#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_get_mapping_info(args: u64, table: &sched::nt_object::NtHandleTable) -> u64 {
    let (Some(handle_address), Some(access_address)) = (wine_arg(args, 12), wine_arg(args, 16)) else { return STATUS_INVALID_PARAMETER; };
    let (Ok(raw), Ok(access)) = (uaccess::get_user_u32(handle_address), uaccess::get_user_u32(access_address)) else { return STATUS_INVALID_PARAMETER; };
    let handle = sched::nt_object::NtHandle::from_raw(raw);
    let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Section), access) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
    let (Ok(reply_max), Ok(reply_data)) = (uaccess::get_user_u32(args + SERVER_REPLY_SIZE), uaccess::get_user_u64(args + SERVER_REPLY_DATA)) else { return STATUS_INVALID_PARAMETER; };
    let mut layout = MappingInfo::default();
    let mut data = alloc::vec::Vec::new();
    if let (true, Some(image)) = (section.flags() & SERVER_SEC_IMAGE != 0, section.image()) {
        let name = section.file().and_then(|file| crate::nt_file_name_vfs::object_name(&file)).unwrap_or_default();
        let name: alloc::vec::Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let record = image.server.encode(section.image_map().map_or(0, |map| map.current()));
        let max = if reply_data == 0 { 0 } else { reply_max as usize };
        layout = mapping_info_layout(record.len(), image.server.version.len(), name.len(), image.server.export_name.len(), max);
        data.extend_from_slice(&record[..record.len().min(layout.size)]);
        if layout.size >= record.len() + image.server.version.len() { data.extend_from_slice(&image.server.version); }
        if layout.size >= record.len() + image.server.version.len() + name.len() { data.extend_from_slice(&name); }
        if layout.exp { data.extend_from_slice(&image.server.export_name); }
        if !data.is_empty() && uaccess::copy_to_user(reply_data, &data).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    // Keep these offsets in lockstep with Wine's get_mapping_info_reply:
    // size, flags, shared_file, name_len, ver_len, total.  The image data
    // itself is ordered as the PE record, version resource, NT name, and
    // export name, so the two length fields are intentionally not adjacent
    // to their payload order in the reply structure.
    let fields = [
        (8, section.size() as u64), (16, section.flags() as u64), (20, 0),
        (24, layout.name_len as u64), (28, layout.ver_len as u64), (32, layout.total as u64),
    ];
    for (offset, value) in fields {
        let Some(address) = wine_arg(args, offset) else { return STATUS_INVALID_PARAMETER; };
        let result = if offset == 8 { uaccess::put_user_u64(address, value) } else { uaccess::put_user_u32(address, value as u32) };
        if result.is_err() { return STATUS_INVALID_PARAMETER; }
    }
    if uaccess::put_user_u32(args, STATUS_SUCCESS as u32).is_err() || uaccess::put_user_u32(args + SERVER_REPLY_DATA_SIZE, data.len() as u32).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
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
pub(super) fn server_map_image_view(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_unmap_view(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_get_image_map_address(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_get_image_view_info(_args: u64, _table: &sched::nt_object::NtHandleTable) -> u64 { STATUS_INVALID_PARAMETER }
