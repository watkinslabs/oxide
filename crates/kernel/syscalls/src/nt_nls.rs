//! Native NLS section lookup over the guest's Wine-compatible data files.

#![cfg(target_os = "oxide-kernel")]

use alloc::format;
use syscall::nt::{NtCall, NtThreadCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_PARAMETER_1: u64 = 0xc000_00ef;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const NLS_SORTKEYS: u32 = 9;
const NLS_CASEMAP: u32 = 10;
const NLS_CODEPAGE: u32 = 11;
const NLS_NORMALIZE: u32 = 12;

/// Resolve and map one Wine NLS data file into the current NT process.
///
/// The file remains owned by the VMA's `InodeFileBacking`, so the returned
/// pointer is valid after this adapter returns and shares the normal page
/// cache/fault path with every other file mapping.
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == syscall::nt::NtService::NtInitializeNlsFiles {
        return Some(get_locale_mapping(call));
    }
    if let Some(status) = locale_dispatch(call) { return Some(status); }
    if call.service != syscall::nt::NtService::NtGetNlsSectionPtr { return None; }
    Some(get_section(call))
}

/// Answer the five services that report or replace this process's locale and
/// interface language. Each process owns its three values, so a replacement
/// is visible to that process alone.
fn locale_dispatch(call: NtCall) -> Option<u64> {
    use syscall::nt::NtService;
    use core::sync::atomic::Ordering;
    if !matches!(call.service, NtService::NtQueryDefaultLocale | NtService::NtSetDefaultLocale
        | NtService::NtQueryDefaultUILanguage | NtService::NtSetDefaultUILanguage
        | NtService::NtQueryInstallUILanguage) { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let group = &cur.thread_group;
    let stored = crate::nt_locale::Locales::from_stored(
        group.nt_system_lcid.load(Ordering::Relaxed),
        group.nt_user_lcid.load(Ordering::Relaxed),
        group.nt_user_ui_language.load(Ordering::Relaxed) as u16);
    Some(match call.service {
        NtService::NtQueryDefaultLocale => match crate::nt_locale::admit_locale_query(call.args.a0, call.args.a1) {
            Ok(which) => write_u32(call.args.a1, stored.locale(which)),
            Err(status) => status,
        },
        NtService::NtSetDefaultLocale => match crate::nt_locale::admit_locale_set(call.args.a0, call.args.a1) {
            (crate::nt_locale::Which::System, lcid) => { group.nt_system_lcid.store(lcid, Ordering::Relaxed); STATUS_SUCCESS }
            (crate::nt_locale::Which::User, lcid) => { group.nt_user_lcid.store(lcid, Ordering::Relaxed); STATUS_SUCCESS }
        },
        NtService::NtQueryDefaultUILanguage => match crate::nt_locale::admit_language_query(call.args.a0) {
            Ok(()) => write_u16(call.args.a0, stored.ui),
            Err(status) => status,
        },
        NtService::NtSetDefaultUILanguage => {
            group.nt_user_ui_language.store(crate::nt_locale::language_argument(call.args.a0) as u32, Ordering::Relaxed);
            STATUS_SUCCESS
        }
        _ => match crate::nt_locale::admit_language_query(call.args.a0) {
            Ok(()) => write_u16(call.args.a0, stored.install_language()),
            Err(status) => status,
        },
    })
}

/// An answer the caller's pointer cannot take is an access violation: the
/// service writes it unconditionally, so the pointer is the only thing that
/// can fail here.
fn write_u32(address: u64, value: u32) -> u64 {
    if uaccess::put_user_u32(address, value).is_ok() { STATUS_SUCCESS } else { STATUS_ACCESS_VIOLATION }
}

fn write_u16(address: u64, value: u16) -> u64 {
    if uaccess::copy_to_user(address, &value.to_le_bytes()).is_ok() { STATUS_SUCCESS } else { STATUS_ACCESS_VIOLATION }
}


/// Map the locale file and report where it landed. The two services that do
/// this differ only in whether the caller must supply somewhere to store the
/// mapped extent; the mapping itself is the same.
fn get_locale_mapping(call: NtCall) -> u64 {
    let _size = match crate::nt_nls_policy::admit_arguments(call.args.a0, call.args.a1, call.args.a2) {
        Ok(size) => size,
        Err(status) => return status,
    };
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // NtInitializeNlsFiles reports the mapped address and LCID only. Its
    // third argument is accepted for ABI compatibility but is not written;
    // the PE-side test deliberately keeps its sentinel unchanged.
    let status = map_named(cur, "locale".into(), call.args.a0, None);
    if status != STATUS_SUCCESS { return status; }
    if uaccess::put_user_u32(call.args.a1, crate::nt_nls_policy::SYSTEM_LCID).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn get_section(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Ok(NtThreadCall::GetNlsSection { section, id, unknown, pointer, size }) = syscall::nt::decode_thread(call) else {
        return STATUS_INVALID_PARAMETER;
    };
    // The third argument names nothing this service reads; a caller is free
    // to pass whatever it likes there.
    let _ = unknown;
    let name = match section {
        NLS_SORTKEYS if id == 0 => "sortdefault",
        NLS_SORTKEYS => return STATUS_INVALID_PARAMETER_1,
        NLS_CASEMAP if id == 0 => "l_intl",
        NLS_CASEMAP => return STATUS_UNSUCCESSFUL,
        NLS_CODEPAGE => return map_named(cur, format!("c_{id:03}"), pointer.as_u64(), Some(size.as_u64())),
        NLS_NORMALIZE => match crate::nt_nls_policy::normalization_file(id) {
            Some(name) => name,
            None => return STATUS_OBJECT_NAME_NOT_FOUND,
        },
        _ => return STATUS_INVALID_PARAMETER_1,
    };
    map_named(cur, name.into(), pointer.as_u64(), Some(size.as_u64()))
}

/// `size` is where the mapped extent is reported, when the caller asked for
/// it at all; the initialisation entry never dereferences that argument.
fn map_named(cur: &sched::Task, name: alloc::string::String, pointer: u64, size: Option<u64>) -> u64 {
    if pointer == 0 { return STATUS_INVALID_PARAMETER; }
    if matches!(size, Some(0)) { return STATUS_INVALID_PARAMETER; }
    // The Windows smoke image owns the complete NLS catalog at this explicit
    // boundary; it is not part of the host Wine installation path.
    let path = if name == "locale" { "/usr/local/share/oxide/windows/nls/locale.nls".into() }
        else { format!("/usr/local/share/oxide/windows/nls/{name}.nls") };
    let vp = match crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, vfs::LookupFlags::default()) {
        Ok(vp) => vp,
        Err(_) => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    let file_size = vp.inode().size();
    if file_size == 0 { return STATUS_OBJECT_NAME_NOT_FOUND; }
    let page = hal::PAGE_SIZE_BYTES as u64;
    let mapped = match file_size.checked_add(page - 1).map(|v| v & !(page - 1)) {
        Some(mapped) if mapped != 0 => mapped,
        _ => return STATUS_NO_MEMORY,
    };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    if let Err(e) = crate::landlock::check(&vp, ::landlock::uapi::ACCESS_FS_READ_FILE) {
        return crate::nt_file_policy::status_from_errno(e);
    }
    if let Err(e) = vfs::inode_permission(vp.inode(), vfs::MAY_READ, &crate::pathresolve::current_cred()) {
        return crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e));
    }
    let Some(cred) = crate::pathresolve::file_cred_for(cur) else {
        return crate::nt_file_status::STATUS_ACCESS_DENIED;
    };
    let file = match vfs::file::open_file_path(&vp, vfs::OpenFlags::O_RDONLY, cred, None) {
        Ok(file) => file,
        Err(e) => return crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e)),
    };
    let backing = match crate::mmap_file::InodeFileBacking::new(file, path.into_bytes()) {
        Ok(backing) => backing,
        Err(e) => return crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e)),
    };
    let address = match mm.mmap(None, mapped as usize, vmm::VmaProt::READ,
        vmm::VmaFlags::PRIVATE | vmm::VmaFlags::NT_SECTION_VIEW,
        vmm::VmaBacking::File { backing, off: 0 }, false) {
        Ok(address) => address.as_u64(),
        Err(_) => return STATUS_NO_MEMORY,
    };
    let Some(address_va) = hal::UserVirtAddr::new(address) else { return STATUS_NO_MEMORY; };
    if !mm.set_mapping_origin(address_va, vmm::NtProtect::NONE) {
        let _ = elf_load::nt_unmap::unmap_range(&mm, address_va, mapped as usize);
        return STATUS_NO_MEMORY;
    }
    let extent_written = match size {
        Some(size) => uaccess::put_user_u64(size, file_size).is_ok(),
        None => true,
    };
    if uaccess::put_user_u64(pointer, address).is_err() || !extent_written {
        let _ = elf_load::nt_unmap::unmap_range(&mm, hal::UserVirtAddr::new(address).unwrap(), mapped as usize);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
