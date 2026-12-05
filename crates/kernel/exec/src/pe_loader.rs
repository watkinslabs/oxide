#[path = "pe_loader/nt_support.rs"]
pub mod nt_support;
use alloc::sync::Arc; use crate::pe_init; use crate::process_env; use hal::UserVirtAddr; use pe::{self, SectionFlags}; use vmm::{AddressSpace, MmapPlacement, VmaBacking, VmaFlags, VmaProt};
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeLoadedImage {
    pub base: u64,
    pub preferred_base: u64,
    pub entry: UserVirtAddr,
    pub size: u32,
    pub exception_directory: (u32, u32),
    pub tls_directory: (u32, u32),
}
pub struct PeLoadedModule<'a> {
    pub name: &'a [u8],
    pub image: PeLoadedImage,
}
pub struct PeModuleBase<'a> {
    pub name: &'a [u8],
    pub base: u64, pub size: u32,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeEntryState {
    pub rip: UserVirtAddr,
    pub rsp: UserVirtAddr,
    /// First argument register at entry. Zero for an image entered directly;
    /// the loader handover passes the startup context here.
    pub rcx: u64,
    pub gs_base: UserVirtAddr,
    pub personality: ExecutionPersonality,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExecutionPersonality { Linux, Nt }
#[derive(Debug)]
pub struct PeProcess {
    pub image: PeLoadedImage,
    pub environment: process_env::NtProcessEnvironment,
    pub entry: PeEntryState,
    pub startup: crate::pe_startup::PeStartupTransaction,
    pub initializers: alloc::vec::Vec<PeModuleInitializer>,
    pub initializer_trampoline: Option<pe_init::PeInitTrampoline>,
    /// The runtime module's thread-start entries; every created thread enters
    /// through them. Only a runtime handover records them.
    pub thread_start: Option<pe::nt_context::RuntimeThreadStart>,
}
/// One dependency DLL initializer the runtime must call before application startup.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PeInitializerKind { TlsCallback, DllEntry }

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeModuleInitializer { pub base: u64, pub entry: UserVirtAddr, pub kind: PeInitializerKind }

struct PeImageTransaction<'a> {
    as_: &'a AddressSpace,
    base: UserVirtAddr,
    bytes: usize,
    committed: bool,
}

impl PeImageTransaction<'_> {
    fn new(as_: &AddressSpace, base: UserVirtAddr, bytes: usize) -> PeImageTransaction<'_> {
        PeImageTransaction { as_, base, bytes, committed: false }
    }
    fn commit(&mut self) { self.committed = true; }
}

impl Drop for PeImageTransaction<'_> {
    fn drop(&mut self) {
        if !self.committed { let _ = crate::nt_unmap::unmap_range(self.as_, self.base, self.bytes); }
    }
}

fn executable_entry(as_: &AddressSpace, entry: UserVirtAddr) -> bool {
    as_.find_vma(entry).is_some_and(|vma| vma.prot.contains(VmaProt::EXEC))
}

pub trait ImportResolver {
    fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error>;
    /// Resolve on behalf of `importer`, the module whose import or forwarder
    /// names `dll`; only a resolver that consults the API-set namespace
    /// selects by importer. # C: as `resolve`
    fn resolve_for(&self, importer: &[u8], dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        let _ = importer;
        self.resolve(dll, import)
    }
}
pub struct PeExportModule<'a> {
    pub name: &'a [u8],
    pub image: pe::Image<'a>,
    pub base: u64,
}
pub struct PeExportResolver<'a> {
    pub modules: &'a [PeExportModule<'a>],
}
pub struct PeExportRef<'m, 'b> {
    pub name: &'b [u8],
    pub image: &'m pe::Image<'b>,
    pub base: u64,
}
pub struct PeGraphResolver<'m, 'b, R> {
    pub modules: &'m [PeExportRef<'m, 'b>],
    pub fallback: &'m R,
    /// The process API-set namespace contract names resolve through.
    pub api_set: Option<pe::apiset::Namespace<'m>>,
}
/// A resolver bound to the module whose imports it is binding.
struct ImporterResolver<'r, R> { resolver: &'r R, importer: &'r [u8] }
impl<R: ImportResolver> ImportResolver for ImporterResolver<'_, R> {
    fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        self.resolver.resolve_for(self.importer, dll, import)
    }
}
impl ImportResolver for PeExportResolver<'_> {
    fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        let module = self.modules.iter().find(|module| ascii_eq_ignore_case(module.name, dll)).ok_or(pe::Error::Unsupported)?;
        let rva = module.image.executable_export_rva(import)?.ok_or(pe::Error::Unsupported)?;
        module.base.checked_add(rva as u64).ok_or(pe::Error::Einval)
    }
}
impl<R: ImportResolver> ImportResolver for PeGraphResolver<'_, '_, R> {
    fn resolve(&self, dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        self.resolve_graph(None, dll, import, 0)
    }
    fn resolve_for(&self, importer: &[u8], dll: &[u8], import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        self.resolve_graph(Some(pe::loader_name::base_name(importer)), dll, import, 0)
    }
}
impl<'m, 'b, R: ImportResolver> PeGraphResolver<'m, 'b, R> {
    fn resolve_graph(&self, importer: Option<&[u8]>, dll: &[u8], import: &pe::ImportThunk<'_>, depth: u8) -> Result<u64, pe::Error> {
        if depth >= 16 { return Err(pe::Error::Unsupported); }
        // Contract names, in an import or a forwarder, load the host the
        // namespace selects for the importing module.
        let dll = pe::apiset::module_name(self.api_set.as_ref(), dll, importer).ok_or(pe::Error::Unsupported)?;
        let dll: &[u8] = &dll;
        if ascii_eq_ignore_case(dll, b"ntdll.dll") {
            if let Ok(address) = self.fallback.resolve(dll, import) { return Ok(address); }
        }
        if let Some(module) = self.modules.iter().find(|module| ascii_eq_ignore_case(module.name, dll)) {
            let target = module.image.export_target(import)?.ok_or(pe::Error::Unsupported)?;
            return match target {
                pe::ExportTarget::Rva(_) => module.image.executable_export_rva(import)?.and_then(|rva| module.base.checked_add(rva as u64)).ok_or(pe::Error::Unsupported),
                pe::ExportTarget::Forwarder(forwarder) => {
                    let dot = forwarder.iter().position(|byte| *byte == b'.').ok_or(pe::Error::Einval)?;
                    if dot == 0 || dot + 1 >= forwarder.len() { return Err(pe::Error::Einval); }
                    let mut forwarded_dll = [0u8; 256];
                    let mut dll_len = dot.min(forwarded_dll.len());
                    forwarded_dll[..dll_len].copy_from_slice(&forwarder[..dll_len]);
                    if dll_len < 4 || !ascii_eq_ignore_case(&forwarded_dll[dll_len - 4..dll_len], b".dll") {
                        if dll_len + 4 > forwarded_dll.len() { return Err(pe::Error::Einval); }
                        forwarded_dll[dll_len..dll_len + 4].copy_from_slice(b".dll"); dll_len += 4;
                    }
                    let symbol = &forwarder[dot + 1..];
                    let forwarded = if symbol.first() == Some(&b'#') {
                        let mut ordinal = 0u32;
                        for byte in &symbol[1..] { if !byte.is_ascii_digit() { return Err(pe::Error::Einval); } ordinal = ordinal.checked_mul(10).and_then(|n| n.checked_add((byte - b'0') as u32)).ok_or(pe::Error::Einval)?; }
                        pe::ImportThunk::Ordinal(u16::try_from(ordinal).map_err(|_| pe::Error::Einval)?)
                    } else { pe::ImportThunk::Name { hint: 0, name: symbol } };
                    self.resolve_graph(importer, &forwarded_dll[..dll_len], &forwarded, depth + 1)
                }
            };
        }
        match importer { Some(importer) => self.fallback.resolve_for(importer, dll, import), None => self.fallback.resolve(dll, import) }
    }
}
fn ascii_eq_ignore_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}
struct RejectImports;
impl ImportResolver for RejectImports {
    fn resolve(&self, _dll: &[u8], _import: &pe::ImportThunk<'_>) -> Result<u64, pe::Error> {
        Err(pe::Error::Unsupported)
    }
}
pub fn initial_entry_state(image: &PeLoadedImage, stack_top: u64) -> Result<PeEntryState, pe::Error> {
    // A direct image entry has no caller-generated return address. Reserve
    // its slot anyway so the image observes the Windows x64 callee-entry
    // alignment and its 32-byte home area remains above RSP.
    let rsp = stack_top.checked_sub(process_env::X64_SHADOW_SPACE + process_env::X64_RETURN_SLOT).ok_or(pe::Error::Einval)?;
    let rsp = (rsp & !0xf) | 8;
    Ok(PeEntryState { rip: image.entry, rsp: UserVirtAddr::new(rsp).ok_or(pe::Error::Einval)?, rcx: 0, gs_base: UserVirtAddr::new(0).ok_or(pe::Error::Einval)?, personality: ExecutionPersonality::Nt })
}
pub fn initial_entry_state_with_environment(image: &PeLoadedImage, stack_top: u64, env: &process_env::NtProcessEnvironment) -> Result<PeEntryState, pe::Error> {
    let mut state = initial_entry_state(image, stack_top)?;
    state.gs_base = env.teb;
    Ok(state)
}

/// Map one validated PE32+ image into the common address space. # C: O(SizeOfImage + N_sections)
pub fn load_pe_image(blob: &[u8], as_: &AddressSpace) -> Result<PeLoadedImage, pe::Error> {
    load_pe_image_with_resolver(blob, as_, &RejectImports)
}
pub fn load_pe_image_with_resolver<R: ImportResolver>(blob: &[u8], as_: &AddressSpace, resolver: &R) -> Result<PeLoadedImage, pe::Error> {
    load_pe_image_with_resolver_at(blob, as_, resolver, None, 0)
}
/// Map one validated image using the shared import resolver and optional exact placement. # C: O(SizeOfImage + N_sections)
pub fn load_pe_image_with_resolver_at<R: ImportResolver>(blob: &[u8], as_: &AddressSpace, resolver: &R, exact_base: Option<UserVirtAddr>, relay_call: u64) -> Result<PeLoadedImage, pe::Error> {
    load_pe_image_with_resolver_at_mode(blob, as_, resolver, exact_base, relay_call, true, true, &[])
}
/// Map an image and leave its import table exactly as the file carries it.
/// The user-mode loader binds its own graph; binding here would give the same
/// slots a second writer.
/// # C: O(image bytes)
pub fn load_pe_image_unbound(blob: &[u8], as_: &AddressSpace) -> Result<PeLoadedImage, pe::Error> {
    load_pe_image_with_resolver_at_mode(blob, as_, &RejectImports, None, 0, false, false, &[])
}

/// Map an unbound image after writing kernel-owned values into image RVAs.
/// The runtime module exports data slots the kernel must fill before the
/// module's own initialisation reads them; each `(rva, value)` is written
/// after relocations, so a relocated slot keeps the kernel's value.
/// # C: O(image bytes + N_slots)
pub fn load_pe_image_unbound_with_slots(blob: &[u8], as_: &AddressSpace, slots: &[(u32, u64)]) -> Result<PeLoadedImage, pe::Error> {
    load_pe_image_with_resolver_at_mode(blob, as_, &RejectImports, None, 0, false, false, slots)
}

fn load_pe_image_with_resolver_at_mode<R: ImportResolver>(blob: &[u8], as_: &AddressSpace, resolver: &R, exact_base: Option<UserVirtAddr>, relay_call: u64, validate_imports: bool, bind: bool, slots: &[(u32, u64)]) -> Result<PeLoadedImage, pe::Error> {
    let parsed = pe::parse(blob)?;
    // Validate every image-owned TLS address before binding or reserving
    // anything; malformed TLS must leave no VMA behind.
    validate_tls_directory(&parsed)?;
    let _tls_callbacks = parsed.tls_callback_rvas()?;
    let mut image = parsed.materialize()?;
    let len = parsed.size_of_image as usize;
    // Reserve the whole image first. This obtains the preferred base when it
    // is clear, or an ASLR fallback, without exposing a partially mapped PE.
    // The new exec address space is private and not concurrently modified.
    let reservation = match exact_base {
        Some(base) => as_.mmap_with_may_at(MmapPlacement::Fixed(base), len, VmaProt::READ | VmaProt::WRITE,
            VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, VmaFlags::PRIVATE, VmaBacking::Anonymous).map_err(|_| pe::Error::Einval)?,
        None => as_.mmap(UserVirtAddr::new(parsed.image_base), len, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false).map_err(|_| pe::Error::Einval)?,
    };
    let base = reservation.as_u64();
    if let Err(error) = pe::apply_relocations(&mut image, &parsed, base) {
        let _ = crate::nt_unmap::unmap_range(as_, reservation, len);
        return Err(error);
    }
    // Relocations apply to image-owned absolute pointers. Bind external IAT
    // addresses only afterward; otherwise the relocation delta is added to
    // an already-final external function pointer.
    if bind {
        if let Err(error) = bind_imports(&parsed, &mut image, resolver) {
            let _ = crate::nt_unmap::unmap_range(as_, reservation, len);
            return Err(error);
        }
    }
    // Wine owns relay installation. Its loader first records each original
    // EAT target in relay_private_data, then patches the EAT to the generated
    // Windows-ABI thunk. Patching here would make Wine record the thunk as
    // orig_func and the native RelayCall would recurse into that thunk.
    // Imports still resolve relay_export_rva through PeGraphResolver; direct
    // exports remain untouched until Wine has initialized its descriptor.
    for &(rva, value) in slots {
        let start = rva as usize;
        let end = start.checked_add(core::mem::size_of::<u64>()).ok_or(pe::Error::Einval)?;
        let Some(slot) = image.get_mut(start..end) else {
            let _ = crate::nt_unmap::unmap_range(as_, reservation, len);
            return Err(pe::Error::Einval);
        };
        slot.copy_from_slice(&value.to_le_bytes());
    }
    if relay_call != 0 {
        if let Some(descriptor_rva) = parsed.relay_descriptor_rva()? {
            let slot = (descriptor_rva as usize).checked_add(8).ok_or(pe::Error::Einval)?;
            let end = slot.checked_add(8).ok_or(pe::Error::Einval)?;
            image.get_mut(slot..end).ok_or(pe::Error::Einval)?.copy_from_slice(&relay_call.to_le_bytes());
            #[cfg(feature = "debug-faultdiag")]
            {
                klog::write_raw(b"[WINDOWS-PE-RELAY] base=");
                klog::write_hex_u64(base);
                klog::write_raw(b" descriptor=");
                klog::write_hex_u64(base.checked_add(descriptor_rva as u64).ok_or(pe::Error::Einval)?);
                klog::write_raw(b" dispatcher=");
                klog::write_hex_u64(relay_call);
                klog::write_raw(b"\n");
            }
        }
    }
    crate::nt_unmap::unmap_range(as_, reservation, len).map_err(|_| pe::Error::Einval)?;
    let data: Arc<[u8]> = as_.stash_bytes(image.into_boxed_slice());
    let image = &*data;
    as_.mmap_with_may_at(MmapPlacement::FixedNoReplace(reservation), len,
        VmaProt::READ, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
        VmaFlags::PRIVATE, VmaBacking::KernelBytes { data: Arc::clone(&data), off: 0 })
        .map_err(|_| pe::Error::Einval)?;
    let mut transaction = PeImageTransaction::new(as_, reservation, len);
    // One image is one allocation. The per-section protections below split the
    // reservation into fragments, and a memory query anywhere in the image must
    // still answer with the image base: the runtime obtains its own module
    // handle exactly that way, by querying an address inside its own text.
    if !as_.set_mapping_origin(reservation) { return Err(pe::Error::Einval); }
    let header_len = align_up(parsed.size_of_headers, parsed.section_alignment);
    as_.mprotect(reservation, header_len as usize, VmaProt::READ).map_err(|_| pe::Error::Einval)?;
    for section in &parsed.sections {
        let span = align_up(section.virtual_size.max(section.raw_size), parsed.section_alignment);
        if span == 0 { continue; }
        let prot = section_prot(section.characteristics)?;
        let start = base.checked_add(section.virtual_address as u64).ok_or(pe::Error::Einval)?;
        as_.mprotect(UserVirtAddr::new(start).ok_or(pe::Error::Einval)?, span as usize, prot).map_err(|_| pe::Error::Einval)?;
    }
    // IAT entries are indirect code-transfer targets. Validate them only
    // after final section protections are installed, so the resolver cannot
    // admit a mapped writable target that faults on the first import.
    if validate_imports { validate_bound_imports(&parsed, image, as_)?; }
    let entry = UserVirtAddr::new(base.checked_add(parsed.entry_rva as u64).ok_or(pe::Error::Einval)?).ok_or(pe::Error::Einval)?;
    // The transfer address is executable code, not merely an in-range RVA.
    // Keep this check in the loader transaction so a malformed image cannot
    // publish a task that will fault on its first user instruction.
    if !executable_entry(as_, entry) { return Err(pe::Error::Einval); }
    let exception = parsed.directories[pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    let tls = parsed.directories[pe::IMAGE_DIRECTORY_ENTRY_TLS];
    transaction.commit();
    Ok(PeLoadedImage { base, preferred_base: parsed.image_base, entry, size: parsed.size_of_image, exception_directory: (exception.rva, exception.size), tls_directory: (tls.rva, tls.size) })
}

/// Validate the image-owned addresses consumed by the initial TLS setup.
/// Callback-array contents are checked separately by `tls_callback_rvas`.
/// `AddressOfIndex` is a loader write target, so admitting it outside the
/// image would make a later process-attach mutation target unrelated memory.
fn validate_tls_directory(image: &pe::Image<'_>) -> Result<(), pe::Error> {
    let Some(tls) = image.tls()? else { return Ok(()); };
    let image_base = image.image_base;
    let image_size = image.size_of_image as u64;
    let to_rva = |address: u64| address.checked_sub(image_base).ok_or(pe::Error::Einval);
    let in_image = |rva: u64, bytes: u64| {
        rva.checked_add(bytes).map_or(false, |end| end <= image_size)
    };
    if (tls.start_raw == 0) != (tls.end_raw == 0) { return Err(pe::Error::Einval); }
    let (start, end) = if tls.start_raw == 0 { (0, 0) } else {
        (to_rva(tls.start_raw)?, to_rva(tls.end_raw)?)
    };
    if start > end || !in_image(start, end - start) { return Err(pe::Error::Einval); }
    if tls.index != 0 {
        let index = to_rva(tls.index)?;
        if !in_image(index, core::mem::size_of::<u32>() as u64) { return Err(pe::Error::Einval); }
    }
    let _ = (tls.zero_fill as u64).checked_add(end - start).ok_or(pe::Error::Einval)?;
    Ok(())
}
pub fn load_pe_module_set_with_resolver<'a, R: ImportResolver>(modules: &[pe::Module<'a>], as_: &AddressSpace, resolver: &R) -> Result<alloc::vec::Vec<PeLoadedModule<'a>>, pe::Error> {
    let mut loaded = alloc::vec::Vec::new();
    for module in modules {
        match load_pe_image_with_resolver(module.image.raw, as_, resolver) {
            Ok(image) => loaded.push(PeLoadedModule { name: module.name, image }),
            Err(error) => {
                for module in loaded { if let Some(base) = UserVirtAddr::new(module.image.base) { let _ = crate::nt_unmap::unmap_range(as_, base, module.image.size as usize); } }
                return Err(error);
            }
        }
    }
    Ok(loaded)
}
pub fn load_pe_module_graph<'a, R: ImportResolver>(modules: &[pe::Module<'a>], as_: &AddressSpace, fallback: &R, relay_call: u64, api_set: Option<pe::apiset::Namespace<'_>>) -> Result<alloc::vec::Vec<PeLoadedModule<'a>>, pe::Error> {
    let mut bases: alloc::vec::Vec<PeModuleBase<'a>> = alloc::vec::Vec::new();
    for module in modules {
        let size = module.image.size_of_image as usize;
        let reservation = match as_.mmap(UserVirtAddr::new(module.image.image_base), size, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, false) {
            Ok(base) => base,
            Err(_) => {
                for entry in &bases { let _ = crate::nt_unmap::unmap_range(as_, UserVirtAddr::new(entry.base).ok_or(pe::Error::Einval)?, entry.size as usize); }
                return Err(pe::Error::Einval);
            }
        };
        bases.push(PeModuleBase { name: module.name, base: reservation.as_u64(), size: module.image.size_of_image });
    }
    #[cfg(feature = "debug-faultdiag")]
    for module in &bases {
        klog::write_raw(b"[WINDOWS-PE-MODULE] name=");
        klog::write_raw(module.name);
        klog::write_raw(b" base=");
        klog::write_hex_u64(module.base);
        klog::write_raw(b" size=");
        klog::write_hex_u64(module.size as u64);
        klog::write_raw(b"\n");
    }
    let mut exports = alloc::vec::Vec::new();
    for (module, base) in modules.iter().zip(&bases) { exports.push(PeExportRef { name: module.name, image: &module.image, base: base.base }); }
    let resolver = PeGraphResolver { modules: &exports, fallback, api_set };
    let mut loaded = alloc::vec::Vec::new();
    for (module, base) in modules.iter().zip(&bases) {
        let bound = ImporterResolver { resolver: &resolver, importer: module.name };
        match load_pe_image_with_resolver_at_mode(module.image.raw, as_, &bound, UserVirtAddr::new(base.base), relay_call, false, true, &[]) {
            Ok(image) => loaded.push(PeLoadedModule { name: module.name, image }),
            Err(error) => {
                for entry in &bases { if let Some(address) = UserVirtAddr::new(entry.base) { let _ = crate::nt_unmap::unmap_range(as_, address, entry.size as usize); } }
                return Err(error);
            }
        }
    }
    Ok(loaded)
}
pub fn load_owned_pe_module_graph<'a, R: ImportResolver>(modules: &'a [pe::OwnedModule], as_: &AddressSpace, fallback: &R, relay_call: u64, api_set: Option<pe::apiset::Namespace<'_>>) -> Result<alloc::vec::Vec<PeLoadedModule<'a>>, pe::Error> {
    let mut views = alloc::vec::Vec::new();
    for module in modules {
        views.push(pe::Module { name: &module.name, image: pe::parse(&module.blob)? });
    }
    load_pe_module_graph(&views, as_, fallback, relay_call, api_set)
}
fn validate_bound_imports(parsed: &pe::Image<'_>, image: &[u8], as_: &AddressSpace) -> Result<(), pe::Error> {
    for import in parsed.imports()? {
        let thunks = parsed.import_thunks(&import)?;
        for (index, _) in thunks.iter().enumerate() {
            let offset = (import.first_thunk as usize).checked_add(index.checked_mul(8).ok_or(pe::Error::Einval)?).ok_or(pe::Error::Einval)?;
            let end = offset.checked_add(8).ok_or(pe::Error::Einval)?;
            let address = u64::from_le_bytes(image.get(offset..end).ok_or(pe::Error::Einval)?.try_into().map_err(|_| pe::Error::Einval)?);
            let target = UserVirtAddr::new(address).ok_or(pe::Error::Einval)?;
            let vma = as_.find_vma(target).ok_or(pe::Error::Einval)?;
            if !vma.prot.contains(VmaProt::EXEC) { return Err(pe::Error::Einval); }
        }
    }
    Ok(())
}

fn bind_imports<R: ImportResolver>(parsed: &pe::Image<'_>, image: &mut [u8], resolver: &R) -> Result<(), pe::Error> {
    for import in parsed.imports()? {
        let thunks = parsed.import_thunks(&import)?;
        for (index, thunk) in thunks.iter().enumerate() {
            let offset = (import.first_thunk as usize).checked_add(index.checked_mul(8).ok_or(pe::Error::Einval)?).ok_or(pe::Error::Einval)?;
            let end = offset.checked_add(8).ok_or(pe::Error::Einval)?;
            if end > image.len() || !parsed.sections.iter().any(|section| {
                let section_end = section.virtual_address.saturating_add(section.virtual_size.max(section.raw_size));
                (offset as u32) >= section.virtual_address && (end as u32) <= section_end
                    && section.characteristics.contains(pe::SectionFlags::MEM_WRITE)
            }) { return Err(pe::Error::Einval); }
            let address = match resolver.resolve(import.name, thunk) {
                Ok(address) => address,
                Err(error) => return Err(error),
            };
            #[cfg(feature = "debug-faultdiag")]
            if import.name.eq_ignore_ascii_case(b"ntdll.dll")
                && matches!(thunk, pe::ImportThunk::Name { name, .. } if *name == b"RtlGetVersion" || *name == b"RtlRunOnceExecuteOnce") {
                klog::write_raw(b"[WINDOWS-PE-BIND-NT] name=");
                if let pe::ImportThunk::Name { name, .. } = thunk { klog::write_raw(name); }
                klog::write_raw(b" address=");
                klog::write_hex_u64(address);
                klog::write_raw(b"\n");
            }
            #[cfg(feature = "debug-faultdiag")]
            if (0x1800_04c00..0x1800_05000).contains(&address) {
                klog::write_raw(b"[WINDOWS-PE-BIND] dll=");
                klog::write_raw(import.name);
                klog::write_raw(b" symbol=");
                match thunk {
                    pe::ImportThunk::Name { name, .. } => klog::write_raw(name),
                    pe::ImportThunk::Ordinal(ordinal) => klog::write_dec_u64(*ordinal as u64),
                }
                klog::write_raw(b" address=");
                klog::write_hex_u64(address);
                klog::write_raw(b"\n");
            }
            image[offset..end].copy_from_slice(&address.to_le_bytes());
        }
    }
    Ok(()) } fn section_prot(flags: SectionFlags) -> Result<VmaProt, pe::Error> {
    let mut prot = VmaProt::empty(); if flags.contains(SectionFlags::MEM_READ) { prot |= VmaProt::READ; } if flags.contains(SectionFlags::MEM_WRITE) { prot |= VmaProt::WRITE; } if flags.contains(SectionFlags::MEM_EXECUTE) { prot |= VmaProt::EXEC; } Ok(prot) } fn align_up(v: u32, a: u32) -> u32 { v.saturating_add(a - 1) & !(a - 1) } #[cfg(test)] #[path = "tests/pe_loader.rs"] mod tests;
