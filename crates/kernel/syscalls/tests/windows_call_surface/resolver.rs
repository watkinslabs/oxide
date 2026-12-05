//! Import binding against loaded export tables, as the shipped runtime
//! module's loader performs it in user mode: the audit binds every import
//! of the closure through the same rules (API-set contracts, forwarders,
//! ordinals) without mapping anything.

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
