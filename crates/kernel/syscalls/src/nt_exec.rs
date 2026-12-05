//! Runtime-owned PE execution handoff.

#![cfg(target_os = "oxide-kernel")]

use alloc::{string::{String, ToString}, vec, vec::Vec};
use syscall::nt::{NtCall, NtLoaderCall};

mod error;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const MAX_IMAGE_BYTES: u64 = 1 << 31;
const MAX_MODULES: u32 = syscall::nt_exec::MAX_EXEC_MODULES as u32;

/// Accept one runtime-owned catalog execution request. The caller may be a
/// Linux personality launcher; successful commit changes it to NT.
pub fn dispatch(call: NtCall) -> Option<u64> {
    let Ok(NtLoaderCall::ExecuteWithCatalog { request }) = syscall::nt::decode_loader(call) else { return None; };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    let base = request.as_u64();
    let Some(image_ptr) = read_u64(base) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(image_len) = read_u64(base.checked_add(8).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(path_ptr) = read_u64(base.checked_add(16).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(path_len) = read_u32(base.checked_add(24).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(command_ptr) = read_u64(base.checked_add(32).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(command_len) = read_u32(base.checked_add(40).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(environment_ptr) = read_u64(base.checked_add(48).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(environment_len) = read_u32(base.checked_add(56).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(modules_ptr) = read_u64(base.checked_add(64).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(module_count) = read_u32(base.checked_add(72).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(unixlib_dirs_ptr) = read_u64(base.checked_add(80).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(unixlib_dirs_len) = read_u32(base.checked_add(88).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(bootstrap_ptr) = read_u64(base.checked_add(96).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(bootstrap_len) = read_u64(base.checked_add(104).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(registry_socket) = read_u32(base.checked_add(112).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(unix_environment_ptr) = read_u64(base.checked_add(120).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(unix_environment_len) = read_u32(base.checked_add(128).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(image_fd) = read_u32(base.checked_add(132).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
    let Ok(image_file) = handoff_file(image_fd as i32) else { return Some(STATUS_INVALID_PARAMETER); };
    if image_len == 0 || image_len > MAX_IMAGE_BYTES || path_len == 0 || path_len > 32 * 1024
        || command_len == 0 || command_len > 32 * 1024 || command_ptr == 0
        || environment_len == 0 || environment_len > 1024 * 1024 || environment_ptr == 0
        || module_count > MAX_MODULES || unixlib_dirs_len as usize > elf::unixlib_search::MAX_UNIXLIB_DIRS_BYTES
        || (module_count != 0 && modules_ptr == 0) || (unixlib_dirs_len != 0 && unixlib_dirs_ptr == 0)
        || bootstrap_len > MAX_IMAGE_BYTES || (bootstrap_len != 0 && bootstrap_ptr == 0)
        || unix_environment_len as usize > syscall::nt_unix_environ::MAX_UNIX_ENVIRONMENT_BYTES
        || (unix_environment_len != 0 && unix_environment_ptr == 0) { return Some(STATUS_INVALID_PARAMETER); }
    let Some(image) = copy_bytes(image_ptr, image_len).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(path_bytes) = copy_bytes(path_ptr, path_len as u64).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
    let Ok(path) = String::from_utf8(path_bytes) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(command_bytes) = copy_bytes(command_ptr, command_len as u64).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
    let Ok(command_line) = String::from_utf8(command_bytes) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(environment_bytes) = copy_bytes(environment_ptr, environment_len as u64).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(environment) = decode_environment(&environment_bytes) else { return Some(STATUS_INVALID_PARAMETER); };
    // The bootstrap and the Unix environment it starts with are one record:
    // the environment is meaningful only as that image's libc `environ`.
    let bootstrap = if bootstrap_len == 0 { None } else {
        let Some(image) = copy_bytes(bootstrap_ptr, bootstrap_len).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
        let unix_environ = if unix_environment_len == 0 { Vec::new() } else {
            match copy_bytes(unix_environment_ptr, unix_environment_len as u64).ok().flatten() {
                Some(bytes) => bytes, None => return Some(STATUS_INVALID_PARAMETER),
            }
        };
        if syscall::nt_unix_environ::entries(&unix_environ).is_none() { return Some(STATUS_INVALID_PARAMETER); }
        Some(alloc::sync::Arc::new(sched::nt_bootstrap::NtBootstrap { image: image.into_boxed_slice(), unix_environ: unix_environ.into_boxed_slice() }))
    };
    // The launcher connected the registry under its own credentials in its
    // own namespaces; admit that exact open file and record the service
    // address it reached, which every NT child of this launch connects to.
    let registry_endpoint = match crate::nt_registry_endpoint::classify(registry_socket as i32) {
        crate::nt_registry_endpoint::Endpoint::Absent => None,
        crate::nt_registry_endpoint::Endpoint::Rejected(status) => return Some(status),
        crate::nt_registry_endpoint::Endpoint::Descriptor(fd) => {
            let Some(file) = crate::net_common::fd_file(fd as u64) else { return Some(STATUS_INVALID_PARAMETER); };
            let peer = crate::net_common::inode_as_inet_socket(file.inode()).and_then(|sock| net::sock::unix_peer_path(&sock));
            let service = match crate::nt_registry_endpoint::service_address(peer) { Ok(service) => service, Err(status) => return Some(status) };
            Some(alloc::sync::Arc::new(sched::nt_object::NtRegistryEndpoint::new(file, service)))
        }
    };
    let mut catalog = pe::catalog::ModuleCatalog::new();
    let mut runtime_file = None;
    for index in 0..module_count as u64 {
        let Some(record) = modules_ptr.checked_add(index.checked_mul(32).unwrap_or(u64::MAX)) else { return Some(STATUS_INVALID_PARAMETER); };
        let Some(name_len) = read_u32(record.checked_add(8).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
        let Some(blob_len) = read_u64(record.checked_add(24).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
        if name_len == 0 || name_len > 512 || blob_len == 0 || blob_len > MAX_IMAGE_BYTES { return Some(STATUS_INVALID_PARAMETER); }
        let Some(name_ptr) = read_u64(record) else { return Some(STATUS_INVALID_PARAMETER); };
        let Some(blob_ptr) = read_u64(record.checked_add(16).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
        let Some(name) = copy_bytes(name_ptr, name_len as u64).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
        let Some(fd) = read_u32(record.checked_add(12).unwrap_or(0)) else { return Some(STATUS_INVALID_PARAMETER); };
        let Ok(file) = handoff_file(fd as i32) else { return Some(STATUS_INVALID_PARAMETER); };
        if pe::loader_name::matches_ascii(&name, elf_load::pe_runtime_loader::RUNTIME_MODULE) { runtime_file = file; }
        let Some(blob) = copy_bytes(blob_ptr, blob_len).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
        if catalog.add(&name, &blob).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    }
    // Only the search order crosses the handoff; each library is read through
    // the VFS when a module asks for it.
    let unixlib_search = if unixlib_dirs_len == 0 { None } else {
        let Some(bytes) = copy_bytes(unixlib_dirs_ptr, unixlib_dirs_len as u64).ok().flatten() else { return Some(STATUS_INVALID_PARAMETER); };
        match elf::UnixlibSearch::decode(&bytes) { Ok(search) => Some(search), Err(_) => return Some(STATUS_INVALID_PARAMETER) }
    };
    let files = elf_load::pe_runtime_loader::ImageFiles { image: image_file, runtime: runtime_file };
    let runtime_file = files.runtime.clone();
    match crate::pe_exec::commit_with_catalog(cur, path.as_bytes(), &image, &catalog, &command_line, &environment, bootstrap.as_deref(), files) {
        Ok(()) => {
            *cur.thread_group.nt_runtime_file.lock() = runtime_file;
            cur.thread_group.set_nt_module_catalog(alloc::sync::Arc::new(catalog));
            cur.thread_group.set_nt_unixlib_search(unixlib_search.map(alloc::sync::Arc::new));
            cur.thread_group.set_nt_bootstrap(bootstrap);
            cur.thread_group.set_nt_registry_endpoint(registry_endpoint);
            attach_interactive_desktop(cur);
            Some(STATUS_SUCCESS)
        },
        Err(error) => Some(error::return_value(error)),
    }
}

/// Create this launch's interactive station and default desktop and make them
/// the process's membership. Without it no NT process has a station at all, so
/// no window can resolve HWND zero and no child has anything to inherit.
///
/// A launch whose process already carries membership keeps it: re-entering the
/// handoff must not unseat a desktop that windows are already published on.
fn attach_interactive_desktop(cur: &sched::Task) {
    if cur.thread_group.nt_window_station.lock().is_some() { return; }
    let table = cur.thread_group.nt_handles();
    let Ok(bootstrap) = sched::nt_object::bootstrap_desktop(&table,
        crate::nt_desktop_names::INTERACTIVE_STATION, crate::nt_desktop_names::DEFAULT_DESKTOP,
        crate::nt_desktop_names::STATION_ACCESS, crate::nt_desktop_names::DESKTOP_ACCESS) else { return; };
    {
        let mut selected = cur.nt_desktop.lock();
        if bootstrap.attach(&mut selected).is_err() { return; }
    }
    *cur.thread_group.nt_window_station.lock() = Some(alloc::sync::Arc::clone(&bootstrap.station));
    let selected = cur.nt_desktop.lock().clone();
    cur.thread_group.nt_default_desktop.lock().inherit_default(&selected);
    bootstrap.commit();
}

fn read_u32(address: u64) -> Option<u32> { uaccess::get_user_u32(address).ok() }

/// The regular file a handoff descriptor names, `None` for `NO_FILE`; any
/// other descriptor that is not an open regular file refuses the handoff.
/// # C: O(1)
fn handoff_file(fd: i32) -> Result<Option<vfs::FileRef>, ()> {
    if fd == syscall::nt_exec::NO_FILE { return Ok(None); }
    let file = crate::net_common::fd_file(u64::try_from(fd).map_err(|_| ())?).ok_or(())?;
    if file.inode().file_type() != vfs::FileType::Regular { return Err(()); }
    Ok(Some(file))
}
fn read_u64(address: u64) -> Option<u64> { uaccess::get_user_u64(address).ok() }

fn copy_bytes(address: u64, length: u64) -> Result<Option<Vec<u8>>, ()> {
    let length = usize::try_from(length).map_err(|_| ())?;
    if address == 0 { return Ok(None); }
    let mut bytes = vec![0u8; length];
    uaccess::copy_from_user(&mut bytes, address).map_err(|_| ())?;
    Ok(Some(bytes))
}

fn decode_environment(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    if bytes.len() & 1 != 0 { return None; }
    let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let text = String::from_utf16(&units).ok()?;
    let mut entries = Vec::new();
    for entry in text.split('\0') {
        if entry.is_empty() { break; }
        let (name, value) = entry.split_once('=')?;
        if name.is_empty() || name.contains('\0') || value.contains('\0') { return None; }
        entries.push((name.to_string(), value.to_string()));
    }
    if entries.is_empty() { None } else { Some(entries) }
}
