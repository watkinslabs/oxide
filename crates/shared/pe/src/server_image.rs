// The image record a mapping-information server reply carries
// (`pe_image_info`), and the version resource and export name that follow it.
//
// Every value is read from the file the way the section was created from it:
// directory contents through each section's file extent (sector-aligned raw
// start, size clamped to the mapped extent), never through a laid-out view.
use alloc::vec::Vec;
use crate::image_info::{image_information, ImageInformation, IMAGE_FLAGS_DYNAMICALLY_RELOCATED};
use crate::parser::{Error, Image, Section, IMAGE_DIRECTORY_ENTRY_EXPORT};

/// Bytes of the record on a 64-bit client.
pub const PE_IMAGE_INFO_BYTES: usize = 96;
/// `IMAGE_FILE_DLL` in the file header characteristics.
pub const IMAGE_FILE_DLL: u16 = 0x2000;
const RESOURCE_DIRECTORY: usize = 2;
const LOAD_CONFIG_DIRECTORY: usize = 10;
const RT_VERSION: u32 = 16;
const LANG_EN_US: u32 = 0x0409;
const LANG_NEUTRAL: u32 = 0;
const SECTOR_MASK: u32 = 0x1ff;
const PAGE_MASK: u32 = 0xfff;
/// `IMAGE_LOAD_CONFIG_DIRECTORY64.Size` and `.CHPEMetadataPointer`.
const CFG_SIZE_END: usize = 4;
const CFG_CHPE_METADATA: usize = 0xc8;
/// `IMAGE_LOAD_CONFIG_DIRECTORY32.CHPEMetadataPointer`.
const CFG32_CHPE_METADATA: usize = 0x7c;
const CFG_BYTES: usize = 0x140;
const EXPORT_DIRECTORY_BYTES: usize = 40;
const EXPORT_NAME_FIELD: usize = 12;
const EXPORT_NAME_MAX: usize = 1024;
const RESOURCE_DIRECTORY_BYTES: usize = 16;
const RESOURCE_ENTRY_BYTES: usize = 8;
const RESOURCE_DATA_ENTRY_BYTES: usize = 16;
const BUILTIN_SIGNATURE: &[u8] = b"Wine builtin DLL";
const FAKEDLL_SIGNATURE: &[u8] = b"Wine placeholder DLL";
/// Where the signature sits: just past the 64-byte DOS header.
const SIGNATURE_OFFSET: usize = 0x40;

/// What a mapping-information reply reports for one image section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerImage {
    pub base: u64, pub entry_point: u32, pub map_size: u32, pub alignment: u32,
    pub header_size: u32, pub header_map_size: u32, pub dbg_offset: u32, pub dbg_size: u32,
    pub wine_builtin: bool, pub wine_fakedll: bool, pub is_hybrid: bool,
    pub info: ImageInformation,
    /// The `RT_VERSION` resource, zero-padded to four bytes; none for a builtin.
    pub version: Vec<u8>,
    /// The export directory's module name; only for a builtin or placeholder.
    pub export_name: Vec<u8>,
}

impl ServerImage {
    /// Whether the image takes a shared map address: a relocatable DLL. # C: O(1)
    pub fn takes_map_address(&self) -> bool {
        self.info.image_flags & IMAGE_FLAGS_DYNAMICALLY_RELOCATED != 0
    }
    /// Whether an assigned map address applies: the reference assigns DLLs only. # C: O(1)
    pub fn is_dll(&self) -> bool { self.info.image_characteristics & IMAGE_FILE_DLL != 0 }
    /// Encode the record with the image's current map address. # C: O(1)
    pub fn encode(&self, map_addr: u64) -> [u8; PE_IMAGE_INFO_BYTES] {
        let mut out = [0u8; PE_IMAGE_INFO_BYTES];
        let i = &self.info;
        let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, &self.base.to_le_bytes()); put(8, &map_addr.to_le_bytes());
        put(16, &i.maximum_stack_size.to_le_bytes()); put(24, &i.committed_stack_size.to_le_bytes());
        put(32, &self.entry_point.to_le_bytes()); put(36, &self.map_size.to_le_bytes());
        put(40, &self.alignment.to_le_bytes()); put(44, &i.zero_bits.to_le_bytes());
        put(48, &i.subsystem.to_le_bytes()); put(52, &i.subsystem_minor.to_le_bytes());
        put(54, &i.subsystem_major.to_le_bytes()); put(56, &i.os_major.to_le_bytes());
        put(58, &i.os_minor.to_le_bytes()); put(60, &i.image_characteristics.to_le_bytes());
        put(62, &i.dll_characteristics.to_le_bytes()); put(64, &i.machine.to_le_bytes());
        put(66, &[u8::from(i.contains_code) | u8::from(self.wine_builtin) << 1 | u8::from(self.wine_fakedll) << 2
            | u8::from(self.is_hybrid) << 3]);
        put(67, &[i.image_flags]); put(68, &i.loader_flags.to_le_bytes());
        put(72, &self.header_size.to_le_bytes()); put(76, &self.header_map_size.to_le_bytes());
        put(80, &i.file_size.to_le_bytes()); put(84, &i.checksum.to_le_bytes());
        put(88, &self.dbg_offset.to_le_bytes()); put(92, &self.dbg_size.to_le_bytes());
        out
    }
}

/// Build the record one image file reports. # C: O(N_sections + resource walk)
pub fn server_image(image: &Image<'_>, file_size: u64) -> Result<ServerImage, Error> {
    let info = image_information(image, file_size)?;
    let raw = image.raw;
    let pe = u32at(raw, 0x3c).ok_or(Error::Einval)? as usize;
    let coff = pe + 4;
    let optional_size = u16at(raw, coff + 16).ok_or(Error::Einval)? as usize;
    let headers_end = (coff + 20 + optional_size + image.sections.len() * 40) as u32;
    let align_mask = image.section_alignment.saturating_sub(1).max(PAGE_MASK);
    let map_size = image.size_of_image.checked_add(align_mask).ok_or(Error::Einval)? & !align_mask;
    let header_map_size = image.sections.iter().map(|s| s.virtual_address).fold(map_size, u32::min);
    let signature = raw.get(SIGNATURE_OFFSET..).unwrap_or(&[]);
    let wine_builtin = signature.starts_with(BUILTIN_SIGNATURE) && signature.get(BUILTIN_SIGNATURE.len()) == Some(&0);
    let wine_fakedll = signature.starts_with(FAKEDLL_SIGNATURE) && signature.get(FAKEDLL_SIGNATURE.len()) == Some(&0);
    let reader = DirReader::of(image);
    let dir = |index: usize| image.directories.get(index).copied().filter(|d| d.rva != 0 && d.size != 0);
    let (mut version, mut export_name) = (Vec::new(), Vec::new());
    if wine_builtin || wine_fakedll {
        if let Some(exp) = dir(IMAGE_DIRECTORY_ENTRY_EXPORT) { export_name = reader.export_name(exp.rva, exp.size); }
    } else if let Some(res) = dir(RESOURCE_DIRECTORY) {
        version = reader.version_resource(res.rva, res.size);
    }
    let is_hybrid = dir(LOAD_CONFIG_DIRECTORY).and_then(|cfg| reader.load(cfg.rva, cfg.size, CFG_BYTES)).is_some_and(|bytes| {
        if bytes.len() < CFG_SIZE_END { return false; }
        let len = bytes.len().min(u32at(bytes, 0).unwrap_or(0) as usize);
        let field = bytes.get(..len);
        // PE32 carries the 32-bit directory, its pointer a 32-bit word.
        if image.pe32 { field.and_then(|b| u32at(b, CFG32_CHPE_METADATA)).is_some_and(|ptr| ptr != 0) }
        else { field.and_then(|b| u64at(b, CFG_CHPE_METADATA)).is_some_and(|ptr| ptr != 0) }
    });
    Ok(ServerImage {
        base: image.image_base, entry_point: image.entry_rva, map_size, alignment: image.section_alignment,
        header_size: image.size_of_headers.max(headers_end), header_map_size,
        dbg_offset: u32at(raw, coff + 8).ok_or(Error::Einval)?, dbg_size: u32at(raw, coff + 12).ok_or(Error::Einval)?,
        wine_builtin, wine_fakedll, is_hybrid, info, version, export_name,
    })
}

/// Directory reads through section file extents, as the section's creator reads them.
pub(crate) struct DirReader<'a> { raw: &'a [u8], sections: &'a [Section], align_mask: u32 }

impl<'a> DirReader<'a> {
    /// The reader over one parsed image's file bytes. # C: O(1)
    pub(crate) fn of(image: &'a Image<'a>) -> Self {
        Self { raw: image.raw, sections: &image.sections, align_mask: image.section_alignment.saturating_sub(1).max(PAGE_MASK) }
    }
    /// Up to `max` bytes of the `size`-byte directory at `va`, from the first
    /// section whose mapped extent holds it whole. # C: O(N_sections)
    pub(crate) fn load(&self, va: u32, size: u32, max: usize) -> Option<&'a [u8]> {
        if va == 0 || size == 0 { return None; }
        for sec in self.sections {
            if va < sec.virtual_address { continue; }
            if sec.virtual_size != 0 && va - sec.virtual_address >= sec.virtual_size { continue; }
            let span = if sec.virtual_size == 0 { sec.raw_size } else { sec.virtual_size };
            let map_size = span.checked_add(self.align_mask)? & !self.align_mask;
            let file_start = sec.raw_offset & !SECTOR_MASK;
            let file_size = ((sec.raw_size + (sec.raw_offset & SECTOR_MASK)).checked_add(SECTOR_MASK)? & !SECTOR_MASK).min(map_size);
            if size >= map_size || va - sec.virtual_address >= map_size - size { continue; }
            let len = (size as usize).min(max).min(file_size as usize);
            let from = file_start as usize + (va - sec.virtual_address) as usize;
            let file = self.raw.get(from..).unwrap_or(&[]);
            return Some(&file[..len.min(file.len())]);
        }
        None
    }

    /// The export directory's NUL-terminated module name. # C: O(name)
    fn export_name(&self, va: u32, size: u32) -> Vec<u8> {
        let Some(exp) = self.load(va, size, EXPORT_DIRECTORY_BYTES).filter(|b| b.len() == EXPORT_DIRECTORY_BYTES) else { return Vec::new() };
        let name = u32at(exp, EXPORT_NAME_FIELD).unwrap_or(0);
        if name <= va || name >= va + size { return Vec::new(); }
        let Some(bytes) = self.load(name, size - (name - va), EXPORT_NAME_MAX) else { return Vec::new() };
        bytes.iter().position(|b| *b == 0).map_or_else(Vec::new, |end| bytes[..end].to_vec())
    }

    /// The offset a resource directory at `offset` names for `id` (zero: the
    /// first of en-US, neutral, or a leaf). # C: O(entries)
    fn resource_entry(&self, id: u32, va: u32, size: u32, offset: u32) -> u32 {
        if offset >= size { return 0; }
        let Some(dir) = self.load(va + offset, size - offset, RESOURCE_DIRECTORY_BYTES).filter(|b| b.len() == RESOURCE_DIRECTORY_BYTES) else { return 0 };
        let named = u16at(dir, 12).unwrap_or(0) as u32;
        let ids = u16at(dir, 14).unwrap_or(0) as usize;
        let at = offset + RESOURCE_DIRECTORY_BYTES as u32 + named * RESOURCE_ENTRY_BYTES as u32;
        if at >= size { return 0; }
        let Some(entries) = self.load(va + at, size - at, ids * RESOURCE_ENTRY_BYTES) else { return 0 };
        let entries: Vec<(u32, u32, bool)> = entries.chunks_exact(RESOURCE_ENTRY_BYTES).map(|e| {
            let name = u32at(e, 0).unwrap_or(0);
            let target = u32at(e, 4).unwrap_or(0);
            (name & 0xffff, target & 0x7fff_ffff, target & 0x8000_0000 != 0)
        }).collect();
        let find = |id: u32, want_dir: bool| entries.iter().find(|e| e.0 == id && e.2 == want_dir).map_or(0, |e| e.1);
        if entries.is_empty() { return 0; }
        if id != 0 { return find(id, true); }
        match (find(LANG_EN_US, false), find(LANG_NEUTRAL, false)) {
            (0, 0) if !entries[0].2 => entries[0].1,
            (0, neutral) => neutral,
            (en, _) => en,
        }
    }

    /// The `RT_VERSION` resource's data, zero-padded to four bytes. # C: O(resource)
    fn version_resource(&self, va: u32, size: u32) -> Vec<u8> {
        let mut offset = 0;
        for id in [RT_VERSION, 1, 0] {
            offset = self.resource_entry(id, va, size, offset);
            if offset == 0 { return Vec::new(); }
        }
        if offset >= size { return Vec::new(); }
        let Some(entry) = self.load(va + offset, size - offset, RESOURCE_DATA_ENTRY_BYTES).filter(|b| b.len() == RESOURCE_DATA_ENTRY_BYTES) else { return Vec::new() };
        let (data, len) = (u32at(entry, 0).unwrap_or(0), u32at(entry, 4).unwrap_or(0));
        let Some(bytes) = self.load(data, len, len as usize).filter(|b| !b.is_empty()) else { return Vec::new() };
        let mut out = bytes.to_vec();
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }
}

fn u16at(b: &[u8], o: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?)) }
fn u32at(b: &[u8], o: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?)) }
fn u64at(b: &[u8], o: usize) -> Option<u64> { Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?)) }
