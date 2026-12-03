//! Dynamic catalog-backed PE loading for `LdrLoadDll`.

#[cfg(target_arch = "x86_64")]
use alloc::{string::String, vec, vec::Vec};
#[cfg(target_arch = "x86_64")]
use elf_load::pe_loader::{ImportResolver, PeExportModule, PeExportRef, PeGraphResolver};
use super::STATUS_INVALID_PARAMETER;
#[cfg(target_arch = "x86_64")]
use super::{LDR_LOAD_LIST_OFFSET, MODULE_BASE_NAME_OFFSET, MODULE_BASE_OFFSET, PEB_LDR_OFFSET, STATUS_DLL_NOT_FOUND, STATUS_SUCCESS, TEB_PEB_OFFSET};

#[cfg(target_arch = "aarch64")]
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;

/// The ntdll half of a runtime load's import resolution: ntdll is the native
/// runtime, not a PE module, so its names resolve through the runtime export
/// table. Everything else is answered by the loaded-module graph in front of
/// this fallback, which also chases forwarded exports the way the reference
/// follows a forwarder into whichever loaded module owns the target.
#[cfg(target_arch = "x86_64")]
struct NtRuntimeFallback { ntdll: u64 }
#[cfg(target_arch = "x86_64")]
impl ImportResolver for NtRuntimeFallback {
    fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        if !dll.eq_ignore_ascii_case(b"ntdll.dll") { return Err(pe::Error::Unsupported); }
        match import {
            pe::ImportThunk::Name { name, .. } => elf_load::pe_loader::resolve_nt_runtime_export(self.ntdll, name).ok_or(pe::Error::Unsupported),
            pe::ImportThunk::Ordinal(_) => Err(pe::Error::Unsupported),
        }
    }
}

#[cfg(target_arch = "x86_64")]
const STATUS_INVALID_IMAGE_FORMAT: u64 = 0xc000_007b;

/// Process-local filesystem view of the canonical PE module catalog. Bytes are
/// copied into the same catalog used by the runtime handoff; paths only retain
/// the resolved name for loader metadata and never become another lookup DB.
#[cfg(target_arch = "x86_64")]
struct FilesystemCatalog {
    catalog: pe::catalog::ModuleCatalog,
    directories: Vec<Vec<u8>>,
    locations: Vec<(Vec<u8>, Vec<u8>)>,
    unixlib: Option<alloc::sync::Arc<elf::UnixlibSearch>>,
}

#[cfg(target_arch = "x86_64")]
impl FilesystemCatalog {
    fn new(seed: Option<&pe::catalog::ModuleCatalog>, directories: Vec<Vec<u8>>, unixlib: Option<alloc::sync::Arc<elf::UnixlibSearch>>) -> Self {
        let mut catalog = pe::catalog::ModuleCatalog::new();
        if let Some(seed) = seed {
            for module in seed.modules() {
                let _ = catalog.add(&module.name, &module.blob);
            }
        }
        Self { catalog, directories, locations: Vec::new(), unixlib }
    }

    fn ensure_root(&mut self, wanted: &[u8], original: &[u8]) -> Result<(), u64> {
        if self.catalog.load(wanted).is_some() { return Ok(()); }
        let explicit = if original.iter().any(|byte| *byte == b'\\' || *byte == b'/') {
            Some(original)
        } else { None };
        self.probe(wanted, explicit, None)
    }

    fn populate_dependencies(&mut self) -> Result<(), u64> {
        let mut index = 0;
        while index < self.catalog.modules().len() {
            let (module_name, module_blob) = {
                let module = &self.catalog.modules()[index];
                (module.name.clone(), module.blob.clone())
            };
            let image = pe::parse(&module_blob).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
            let dependencies = image.dependencies().map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
            let parent = self.location_for(&module_name);
            let host = pe::loader_name::base_name(&module_name);
            for dependency in dependencies {
                let Some(resolved) = pe::apiset::module_name(self.catalog.api_set().as_ref(), dependency, Some(host))
                    .map(alloc::borrow::Cow::into_owned) else { return Err(STATUS_DLL_NOT_FOUND); };
                if pe::loader_name::matches_ascii(&resolved, b"ntdll.dll")
                    || self.catalog.load(&resolved).is_some() { continue; }
                self.probe(&resolved, None, Some(parent.as_slice()))?;
            }
            index += 1;
        }
        Ok(())
    }

    fn probe(&mut self, name: &[u8], explicit: Option<&[u8]>, parent: Option<&[u8]>) -> Result<(), u64> {
        let mut candidates = Vec::new();
        if let Some(explicit) = explicit { push_candidate(&mut candidates, explicit); }
        if let Some(parent) = parent { push_candidate(&mut candidates, &crate::nt_loader_dir_policy::join_windows_path(parent, name)); }
        for directory in &self.directories { push_candidate(&mut candidates, &crate::nt_loader_dir_policy::join_windows_path(directory, name)); }
        let Some((candidate, blob)) = crate::nt_loader_dir_policy::first_readable_candidate(&candidates, |candidate| {
            let unix_path = crate::nt_path::normalize_narrow_path(candidate)?;
            let path = core::str::from_utf8(&unix_path).ok()?;
            vfs::read_abs_flags(path, crate::nt_path::windows_lookup_flags()).ok()
        }) else { return Err(STATUS_DLL_NOT_FOUND); };
        let unix_path = crate::nt_path::normalize_narrow_path(&candidate).ok_or(STATUS_DLL_NOT_FOUND)?;
        let blob = crate::nt_image_section::select_image_bytes(blob, &unix_path, self.unixlib.as_deref())?;
        pe::parse(&blob).map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
        if self.catalog.add(name, &blob).is_err() { return Err(STATUS_INVALID_IMAGE_FORMAT); }
        self.locations.push((name.to_vec(), candidate));
        Ok(())
    }

    fn location_for(&self, name: &[u8]) -> Vec<u8> {
        self.locations.iter().find(|(known, _)| pe::loader_name::matches_ascii(known, name))
            .map(|(_, path)| directory_of_narrow(path).to_vec())
            .unwrap_or_else(|| crate::nt_loader_dir_policy::SYSTEM_DIRECTORY.to_vec())
    }

    fn full_name_for(&self, name: &[u8]) -> Vec<u8> {
        self.locations.iter().find(|(known, _)| pe::loader_name::matches_ascii(known, name))
            .map(|(_, path)| path.clone())
            .unwrap_or_else(|| crate::nt_loader_dir_policy::join_windows_path(crate::nt_loader_dir_policy::SYSTEM_DIRECTORY, name))
    }
}

#[cfg(target_arch = "x86_64")]
fn push_candidate(candidates: &mut Vec<Vec<u8>>, candidate: &[u8]) {
    if candidate.is_empty() || candidates.iter().any(|known| known == candidate) { return; }
    candidates.push(candidate.to_vec());
}

#[cfg(target_arch = "x86_64")]
fn directory_of_narrow(path: &[u8]) -> &[u8] {
    path.iter().rposition(|byte| *byte == b'\\' || *byte == b'/').map(|index| &path[..index]).unwrap_or(&[])
}

pub(super) fn load(name_descriptor: u64, module_output: u64) -> u64 {
    with_peb_lock(|cur| load_locked(cur, name_descriptor, module_output))
}

/// Load one module named by a delay-load descriptor. The descriptor carries
/// an ASCII name, not a `UNICODE_STRING`; the loaded module handle is
/// published into the descriptor's module slot.
/// # C: O(dependency closure of the named module)
#[cfg(target_arch = "x86_64")]
pub(crate) fn load_ascii(name: &[u8], module_output: u64) -> u64 {
    if name.is_empty() || name.iter().any(|byte| *byte == 0 || !byte.is_ascii()) { return STATUS_INVALID_PARAMETER; }
    let wide: alloc::vec::Vec<u8> = name.iter().flat_map(|byte| [*byte, 0]).collect();
    with_peb_lock(|cur| load_wide_locked(cur, &wide, module_output))
}

/// Run one loader transaction under the process-wide PEB lock. Loader list
/// mutation and module-handle publication are a single critical section.
fn with_peb_lock(transaction: impl FnOnce(&sched::Task) -> u64) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || cur.tid == 0 { return STATUS_INVALID_PARAMETER; }
    // SAFETY: nt_peb_lock is the process-wide loader lock owned by this thread
    // group; the tid identifies this waiter and the release below pairs with
    // this acquisition on every return path.
    let outcome = unsafe { cur.thread_group.nt_peb_lock.wait(cur.tid as u64, 0, timekeeper::monotonic_ns) };
    if outcome != sched::WaitOutcome::Ready { return STATUS_INVALID_PARAMETER; }
    let status = transaction(cur);
    let _ = cur.thread_group.nt_peb_lock.release(cur.tid as u64);
    status
}

/// Wine's `load_so_dll` request: the named module, with a trailing `.so`
/// removed from its NT name, loads through the process DLL loader from the
/// canonical PE catalog (`31fw§1`). # C: O(dependency closure)
#[cfg(target_arch = "x86_64")]
pub(super) fn load_unixlib(name_descriptor: u64, module_output: u64) -> u64 {
    if name_descriptor == 0 || module_output == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(mut wanted) = read_wide_name(name_descriptor) else { return STATUS_INVALID_PARAMETER; };
    let units = wanted.len() / 2;
    if units > 3 && narrow_name(&wanted[(units - 3) * 2..]).is_some_and(|tail| tail.eq_ignore_ascii_case(b".so")) {
        wanted.truncate((units - 3) * 2);
    }
    with_peb_lock(|cur| load_wide_locked(cur, &wanted, module_output))
}

/// Bounded trace naming which loader step refused a dynamic load: a delay
/// import that fails is otherwise indistinguishable from a missing file.
#[cfg(target_arch = "x86_64")]
fn ldr_fail(step: &'static [u8], name: &[u8]) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static BUDGET: AtomicU32 = AtomicU32::new(0);
    if BUDGET.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    klog::write_raw(b"[WINDOWS-LDR-FAIL] step="); klog::write_raw(step);
    klog::write_raw(b" name="); klog::write_raw(name); klog::write_raw(b"\n");
}

#[cfg(target_arch = "x86_64")]
fn load_locked(cur: &sched::Task, name_descriptor: u64, module_output: u64) -> u64 {
    if name_descriptor == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(wanted) = read_wide_name(name_descriptor) else { return STATUS_INVALID_PARAMETER; };
    load_wide_locked(cur, &wanted, module_output)
}

#[cfg(target_arch = "x86_64")]
fn load_wide_locked(cur: &sched::Task, wanted: &[u8], module_output: u64) -> u64 {
    if module_output == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(requested) = narrow_name(wanted) else { return STATUS_INVALID_PARAMETER; };
    let seed = cur.thread_group.nt_module_catalog();
    // The API-set lookup precedes the loaded-module and file searches: a bare
    // contract name loads its default host, and a hostless contract is not
    // found. A name carrying a path is never a contract.
    let narrow_wanted = if requested.iter().any(|byte| *byte == b'\\' || *byte == b'/') { requested } else {
        match pe::apiset::module_name(seed.as_deref().and_then(pe::catalog::ModuleCatalog::api_set).as_ref(), &requested, None) {
            Some(name) => name.into_owned(),
            None => { ldr_fail(b"apiset", &requested); return STATUS_DLL_NOT_FOUND; }
        }
    };
    let wanted: Vec<u8> = narrow_wanted.iter().flat_map(|byte| [*byte, 0]).collect();
    let wanted = wanted.as_slice();
    let Some(teb_peb) = cur.nt_teb().checked_add(TEB_PEB_OFFSET) else { return STATUS_INVALID_PARAMETER; };
    let peb = super::read_u64(teb_peb);
    if peb == 0 { return STATUS_DLL_NOT_FOUND; }
    if let Some(base) = existing_module(peb, wanted) {
        if uaccess::copy_to_user(module_output, &base.to_le_bytes()).is_err() { return STATUS_INVALID_PARAMETER; }
        return STATUS_SUCCESS;
    }
    let Some(as_) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let directories = match super::search_directories(cur, wanted, 0) {
        Ok(value) => value.into_iter().filter_map(|value| narrow_name(&value)).collect(),
        Err(status) => return status,
    };
    let mut filesystem = FilesystemCatalog::new(seed.as_deref(), directories, cur.thread_group.nt_unixlib_search());
    if let Err(status) = filesystem.ensure_root(&narrow_wanted, &narrow_wanted) { ldr_fail(b"root", &narrow_wanted); return status; }
    if let Err(status) = filesystem.populate_dependencies() { ldr_fail(b"dependencies", &narrow_wanted); return status; }
    let Some(root) = filesystem.catalog.modules().iter()
        .find(|module| pe::loader_name::matches_ascii(&narrow_wanted, &module.name)) else { ldr_fail(b"catalog", &narrow_wanted); return STATUS_DLL_NOT_FOUND; };
    let name = root.name.clone();
    let blob = root.blob.clone();
    let (exports, ntdll) = match loaded_exports(peb, &filesystem.catalog) { Ok(value) => value, Err(status) => return status };
    let references: Vec<PeExportRef<'_, '_>> = exports.iter().map(|module| PeExportRef { name: module.name, image: &module.image, base: module.base }).collect();
    let fallback = NtRuntimeFallback { ntdll };
    let resolver = PeGraphResolver { modules: &references, fallback: &fallback, api_set: filesystem.catalog.api_set() };
    let catalog_source = &filesystem.catalog;
    let modules = match pe::discover_owned_modules_with_builtins(&name, &blob, &catalog_source,
        |candidate| pe::loader_name::matches_ascii(candidate, b"ntdll.dll") || loaded_module(peb, candidate)) {
        Ok(modules) => modules,
        Err(_) => { ldr_fail(b"discover", &narrow_wanted); return STATUS_DLL_NOT_FOUND; }
    };
    let loaded = match elf_load::pe_loader::load_owned_pe_module_graph(&modules, &as_, &resolver, 0, filesystem.catalog.api_set()) {
        Ok(loaded) => loaded,
        Err(_) => { ldr_fail(b"map", &narrow_wanted); return STATUS_DLL_NOT_FOUND; }
    };
    let mut names = Vec::new();
    let mut inputs = Vec::new();
    for module in &modules {
        let base_name = narrow_base_name(&module.name);
        let full_name = filesystem.full_name_for(&module.name);
        let full_name = match String::from_utf8(full_name) { Ok(value) => value, Err(_) => { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; } };
        let base_name = match String::from_utf8(base_name) { Ok(value) => value, Err(_) => { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; } };
        names.push((full_name, base_name));
    }
    for (loaded, (full_name, base_name)) in loaded.iter().zip(&names) {
        inputs.push(elf_load::process_env::NtModuleInput { base: loaded.image.base, entry: loaded.image.entry.as_u64(), size: loaded.image.size, full_name, base_name });
    }
    let initializers = match elf_load::pe_init::collect_dynamic_initializers(&loaded, &modules, filesystem.catalog.api_set().as_ref()) {
        Ok(initializers) => initializers,
        Err(_) => { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; },
    };
    // Validate the return-to-user transaction before publishing anything in
    // the PEB.  `publish_modules` mutates the process-visible loader lists;
    // discovering a missing frame after that point would leave dangling
    // entries if this syscall had to abort.
    let return_regs = if initializers.is_empty() {
        None
    } else {
        let regs = crate::arch_frame::current_user_regs();
        if regs.is_null() { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; }
        Some(regs)
    };
    let trampoline = if initializers.is_empty() { None } else {
        let Some(return_entry) = hal::UserVirtAddr::new(crate::arch_frame::current_user_pc()) else { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; };
        match elf_load::pe_init::map_dynamic_return(&as_, return_entry, &initializers) {
            Ok(trampoline) => trampoline,
            Err(_) => { unmap_all(&as_, &loaded); return STATUS_INVALID_PARAMETER; },
        }
    };
    // Parse metadata while the graph is private. PEB loader lists and process
    // refs are canonical observable state, so a late failure must not leave
    // them describing an unmapped dependency.
    let registrations = match elf_load::pe_modules::prepare_registrations(&loaded, &modules) {
        Ok(registrations) => registrations,
        Err(_) => {
            if let Some(trampoline) = &trampoline { unmap(&as_, trampoline.base.as_u64(), trampoline.bytes as u32); }
            unmap_all(&as_, &loaded);
            return STATUS_INVALID_PARAMETER;
        }
    };
    let first_base = loaded.first().map(|module| module.image.base).unwrap_or(0);
    if uaccess::copy_to_user(module_output, &first_base.to_le_bytes()).is_err() {
        if let Some(trampoline) = &trampoline { unmap(&as_, trampoline.base.as_u64(), trampoline.bytes as u32); }
        unmap_all(&as_, &loaded);
        return STATUS_INVALID_PARAMETER;
    }
    if elf_load::process_env::publish_modules(peb, &inputs).is_err() {
        if let Some(trampoline) = &trampoline { unmap(&as_, trampoline.base.as_u64(), trampoline.bytes as u32); }
        unmap_all(&as_, &loaded);
        return STATUS_INVALID_PARAMETER;
    }
    for (loaded, registration) in loaded.iter().zip(registrations) {
        elf_load::pe_modules::append(&as_, registration.module);
        if let Some(rvas) = registration.export_rvas {
            elf_load::pe_modules::register_exports(&as_, loaded.image.base, rvas);
        }
        cur.thread_group.nt_module_refs.lock().push((loaded.image.base, 1));
    }
    cur.thread_group.set_nt_module_catalog(alloc::sync::Arc::new(filesystem.catalog.clone()));
    if let Some(trampoline) = trampoline {
        // SAFETY: current_user_regs is the live syscall frame owned by this
        // dispatch; changing RIP redirects only this task's return-to-user path.
        unsafe { (*return_regs.expect("initializer path validated its return frame")).rip = trampoline.entry.as_u64(); }
    }
    STATUS_SUCCESS
}

#[cfg(target_arch = "aarch64")]
fn load_locked(_cur: &sched::Task, _name_descriptor: u64, _module_output: u64) -> u64 { STATUS_NOT_SUPPORTED }

#[cfg(target_arch = "aarch64")]
pub(super) fn load_unixlib(_name_descriptor: u64, _module_output: u64) -> u64 { STATUS_NOT_SUPPORTED }

#[cfg(target_arch = "x86_64")]
fn unmap_all(as_: &vmm::AddressSpace, modules: &[elf_load::pe_loader::PeLoadedModule<'_>]) {
    for module in modules { unmap(as_, module.image.base, module.image.size); }
}

#[cfg(target_arch = "x86_64")]
fn existing_module(peb: u64, wanted: &[u8]) -> Option<u64> {
    let ldr = super::read_u64(peb.checked_add(PEB_LDR_OFFSET)?);
    if ldr == 0 { return None; }
    let head = ldr.checked_add(LDR_LOAD_LIST_OFFSET)?;
    let entry = crate::nt_ldr_list::find_module(head, super::read_u64_checked, |entry| {
        entry.checked_add(MODULE_BASE_NAME_OFFSET).is_some_and(|name| pe::loader_name::matches_utf16(wanted, &super::read_module_name(name)))
    })?;
    Some(super::read_u64(entry.checked_add(MODULE_BASE_OFFSET)?))
}

#[cfg(target_arch = "x86_64")]
fn loaded_module(peb: u64, wanted: &[u8]) -> bool {
    let Some(ldr_address) = peb.checked_add(PEB_LDR_OFFSET) else { return false; };
    let ldr = super::read_u64(ldr_address);
    if ldr == 0 { return false; }
    let Some(head) = ldr.checked_add(LDR_LOAD_LIST_OFFSET) else { return false; };
    crate::nt_ldr_list::find_module(head, super::read_u64_checked, |entry| {
        let Some(name_address) = entry.checked_add(MODULE_BASE_NAME_OFFSET) else { return false; };
        narrow_name(&super::read_module_name(name_address)).is_some_and(|name| pe::loader_name::matches_ascii(wanted, &name))
    }).is_some()
}

#[cfg(target_arch = "x86_64")]
fn loaded_exports<'a>(peb: u64, catalog: &'a pe::catalog::ModuleCatalog) -> Result<(Vec<PeExportModule<'a>>, u64), u64> {
    let ldr = super::read_u64(peb.checked_add(PEB_LDR_OFFSET).ok_or(STATUS_INVALID_PARAMETER)?);
    if ldr == 0 { return Err(STATUS_DLL_NOT_FOUND); }
    let head = ldr.checked_add(LDR_LOAD_LIST_OFFSET).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut exports = Vec::new();
    let mut ntdll = 0;
    let mut failed = None;
    let mut visit = |entry: u64| -> Result<(), u64> {
        let name_address = entry.checked_add(MODULE_BASE_NAME_OFFSET).ok_or(STATUS_INVALID_PARAMETER)?;
        let wide = super::read_module_name(name_address);
        let narrow = narrow_name(&wide).ok_or(STATUS_INVALID_PARAMETER)?;
        let base = super::read_u64(entry.checked_add(MODULE_BASE_OFFSET).ok_or(STATUS_INVALID_PARAMETER)?);
        if narrow.eq_ignore_ascii_case(b"ntdll.dll") { ntdll = base; }
        if let Some(module) = catalog.modules().iter().find(|module| pe::loader_name::matches_ascii(&narrow, &module.name)) {
            let image = pe::parse(&module.blob).map_err(|_| STATUS_INVALID_PARAMETER)?;
            exports.push(PeExportModule { name: &module.name, image, base });
        }
        Ok(())
    };
    // Every entry is visited; an entry that cannot be read stops the walk with its status.
    crate::nt_ldr_list::find_module(head, super::read_u64_checked, |entry| visit(entry).map_err(|status| failed = Some(status)).is_err());
    if let Some(status) = failed { return Err(status); }
    if ntdll == 0 { return Err(STATUS_DLL_NOT_FOUND); }
    Ok((exports, ntdll))
}

#[cfg(target_arch = "x86_64")]
fn read_wide_name(descriptor: u64) -> Option<Vec<u8>> {
    let mut raw = [0u8; 16]; uaccess::copy_from_user(&mut raw, descriptor).ok()?;
    let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let max = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    let buffer = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    if len == 0 || len > max || len & 1 != 0 || len > 32 * 1024 || buffer == 0 { return None; }
    let mut value = vec![0u8; len]; uaccess::copy_from_user(&mut value, buffer).ok()?; Some(value)
}

#[cfg(target_arch = "x86_64")]
fn narrow_name(wide: &[u8]) -> Option<Vec<u8>> {
    if wide.len() & 1 != 0 { return None; }
    let mut out = Vec::with_capacity(wide.len() / 2);
    for pair in wide.chunks_exact(2) { if pair[1] != 0 { return None; } out.push(pair[0]); }
    Some(out)
}

#[cfg(target_arch = "x86_64")]
fn narrow_base_name(name: &[u8]) -> Vec<u8> { name.rsplit(|byte| *byte == b'\\' || *byte == b'/').next().unwrap_or(name).to_vec() }
#[cfg(target_arch = "x86_64")]
fn unmap(as_: &vmm::AddressSpace, base: u64, size: u32) { if let Some(base) = hal::UserVirtAddr::new(base) { let _ = elf_load::nt_unmap::unmap_range(&as_, base, size as usize); } }
