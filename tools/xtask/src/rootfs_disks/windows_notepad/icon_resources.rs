//! A PE image's program icon as its resources carry it: the first
//! `RT_GROUP_ICON` in resource directory order (named entries, then ids
//! ascending; the shell's icon index 0), its first language, and the
//! `RT_ICON` image each group entry names by id. Read-only parse of the file
//! bytes; any out-of-range offset yields no icon rather than a guess.

/// Resource type ids (PE format, resource types).
const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const DOS_LFANEW: usize = 0x3c;
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const COFF_HEADER_LEN: usize = 20;
const OPT_MAGIC_PE32: u16 = 0x10b;
const OPT_MAGIC_PE32_PLUS: u16 = 0x20b;
/// `(count of data directories, first data directory)` offsets in the optional header.
const PE32_DIRS: (usize, usize) = (92, 96);
const PE32_PLUS_DIRS: (usize, usize) = (108, 112);
const RESOURCE_DIR_INDEX: usize = 2;
const DATA_DIR_LEN: usize = 8;
const SECTION_LEN: usize = 40;
const RES_DIR_LEN: usize = 16;
const RES_ENTRY_LEN: usize = 8;
/// High bit of a resource entry: a name string (name field) or a subdirectory (offset field).
const RES_HIGH_BIT: u32 = 0x8000_0000;
/// `GRPICONDIR` header (reserved, type, count) and one `GRPICONDIRENTRY`.
const GROUP_HEADER_LEN: usize = 6;
const GROUP_ENTRY_LEN: usize = 14;
/// `GRPICONDIR.idType` of an icon (a cursor group is 2).
const GROUP_TYPE_ICON: u16 = 1;

/// One entry of the group: its declared bit count and its `RT_ICON` image bytes.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct IconImage { pub bits: u16, pub data: Vec<u8> }

fn u16_at(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?)) }
fn u32_at(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?)) }

struct Pe<'a> { bytes: &'a [u8], sections: Vec<(u32, u32, u32, u32)>, rsrc: usize }

impl<'a> Pe<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..2)? != b"MZ" { return None; }
        let pe = u32_at(bytes, DOS_LFANEW)? as usize;
        if bytes.get(pe..pe + 4)? != PE_SIGNATURE { return None; }
        let coff = pe + 4;
        let nsections = u16_at(bytes, coff + 2)? as usize;
        let opt_len = u16_at(bytes, coff + 16)? as usize;
        let opt = coff + COFF_HEADER_LEN;
        let (count_at, dirs_at) = match u16_at(bytes, opt)? { OPT_MAGIC_PE32 => PE32_DIRS, OPT_MAGIC_PE32_PLUS => PE32_PLUS_DIRS, _ => return None };
        if u32_at(bytes, opt + count_at)? as usize <= RESOURCE_DIR_INDEX { return None; }
        let rva = u32_at(bytes, opt + dirs_at + RESOURCE_DIR_INDEX * DATA_DIR_LEN)?;
        if rva == 0 { return None; }
        let table = opt + opt_len;
        let sections = (0..nsections).map(|i| {
            let s = table + i * SECTION_LEN;
            Some((u32_at(bytes, s + 12)?, u32_at(bytes, s + 8)?, u32_at(bytes, s + 20)?, u32_at(bytes, s + 16)?))
        }).collect::<Option<Vec<_>>>()?;
        let mut pe = Pe { bytes, sections, rsrc: 0 };
        pe.rsrc = pe.offset(rva)?;
        Some(pe)
    }

    /// File offset of `rva`: inside a section's raw data, never past it.
    fn offset(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|&(va, vsize, raw, rawsize)| {
            let delta = rva.checked_sub(va)?;
            (delta < vsize.max(1) && delta < rawsize).then(|| (raw + delta) as usize)
        })
    }

    /// `(name field, offset field)` of each entry of the directory at `dir`
    /// (relative to the resource root), in stored order: named, then ids ascending.
    fn entries(&self, dir: usize) -> Option<Vec<(u32, u32)>> {
        let at = self.rsrc + dir;
        let count = u16_at(self.bytes, at + 12)? as usize + u16_at(self.bytes, at + 14)? as usize;
        (0..count).map(|i| { let e = at + RES_DIR_LEN + i * RES_ENTRY_LEN; Some((u32_at(self.bytes, e)?, u32_at(self.bytes, e + 4)?)) }).collect()
    }

    /// Subdirectory under the entry of `dir` that `pick` selects.
    fn child(&self, dir: usize, pick: impl Fn(&[(u32, u32)]) -> Option<(u32, u32)>) -> Option<u32> {
        let (_, target) = pick(&self.entries(dir)?)?;
        Some(target)
    }

    /// Bytes of the first language of the resource `(kind, which)`.
    fn resource(&self, kind: u32, which: impl Fn(&[(u32, u32)]) -> Option<(u32, u32)>) -> Option<&'a [u8]> {
        let by_id = |id: u32| move |list: &[(u32, u32)]| list.iter().copied().find(|&(name, _)| name == id);
        let types = self.child(0, by_id(kind))?;
        if types & RES_HIGH_BIT == 0 { return None; }
        let names = self.child((types & !RES_HIGH_BIT) as usize, which)?;
        if names & RES_HIGH_BIT == 0 { return None; }
        let lang = self.child((names & !RES_HIGH_BIT) as usize, |list| list.first().copied())?;
        if lang & RES_HIGH_BIT != 0 { return None; }
        let data = self.rsrc + lang as usize;
        let (rva, size) = (u32_at(self.bytes, data)?, u32_at(self.bytes, data + 4)? as usize);
        let at = self.offset(rva)?;
        self.bytes.get(at..at + size)
    }
}

/// Every entry of the program icon group whose icon image exists, in group
/// order; `None` when the image carries no icon group or no named image.
/// # C: O(resource entries + icon bytes)
pub(super) fn program_icon(bytes: &[u8]) -> Option<Vec<IconImage>> {
    let pe = Pe::parse(bytes)?;
    let group = pe.resource(RT_GROUP_ICON, |list| list.first().copied())?;
    if u16_at(group, 2)? != GROUP_TYPE_ICON { return None; }
    let count = u16_at(group, 4)? as usize;
    if count == 0 { return None; }
    let images: Vec<IconImage> = (0..count).filter_map(|i| {
        let e = GROUP_HEADER_LEN + i * GROUP_ENTRY_LEN;
        let bits = u16_at(group, e + 6)?;
        let id = u16_at(group, e + 12)? as u32;
        let data = pe.resource(RT_ICON, |list| list.iter().copied().find(|&(name, _)| name == id))?;
        Some(IconImage { bits, data: data.to_vec() })
    }).collect();
    (!images.is_empty()).then_some(images)
}
