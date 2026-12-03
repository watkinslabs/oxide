//! Module manifest: the process API-set namespace, the one owner of contract
//! name → host DLL resolution for the launcher, every kernel resolver and the
//! process `PEB.ApiSetMap`.
//!
//! - `layout`: schema v6 record layout constants.
//! - this file: namespace view, lookup, redirection and presence decisions.
//!
//! Source: the `.apiset` section of the system schema module
//! (`apisetschema.dll`), read by file offset exactly as the process map is
//! published. Namespace offsets are relative to the section start, so the
//! section bytes are the map: they are copied verbatim, never re-encoded.

use alloc::{borrow::Cow, vec::Vec};

use crate::{parse, Error};

#[path = "apiset/layout.rs"] pub mod layout;
use layout::*;

/// One validated API-set namespace (schema version 6). Field reads are
/// bounds-checked on use; a malformed record reads as absent.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Namespace<'a> { bytes: &'a [u8] }

/// Outcome of mapping an import-form module name through the namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Redirect<'n> {
    /// Not an API-set contract in this namespace: load the name as written.
    Module(Cow<'n, [u8]>),
    /// A contract the namespace names with no host: `STATUS_DLL_NOT_FOUND`.
    NoHost,
}

/// Why a presence query was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PresenceError { InvalidParameter }

struct Entry { name_off: u32, name_len: u32, value_off: u32, value_count: u32 }

impl<'a> Namespace<'a> {
    /// The namespace carried by a schema module's `.apiset` section, located
    /// by file offset. The section must hold `VirtualSize` bytes and the map
    /// must fit inside them. # C: O(N_sections)
    pub fn from_schema_image(blob: &'a [u8]) -> Result<Self, Error> {
        let image = parse(blob)?;
        let section = image.sections.iter().find(|section| section.name == SECTION_NAME).ok_or(Error::Enoexec)?;
        let start = section.raw_offset as usize;
        let end = start.checked_add(section.virtual_size as usize).ok_or(Error::Einval)?;
        Self::new(blob.get(start..end).ok_or(Error::Einval)?)
    }

    /// Validate a namespace image: version 6, declared size within the
    /// supplied bytes, entry and hash tables inside it. # C: O(1)
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        let map = Self { bytes };
        if map.u32(HDR_VERSION) != Some(NAMESPACE_VERSION) { return Err(Error::Einval); }
        let size = map.u32(HDR_SIZE).ok_or(Error::Einval)? as usize;
        if size < HEADER_BYTES || size > bytes.len() { return Err(Error::Einval); }
        let count = map.u32(HDR_COUNT).ok_or(Error::Einval)? as usize;
        for (offset, stride) in [(HDR_ENTRY_OFFSET, ENTRY_BYTES), (HDR_HASH_OFFSET, HASH_ENTRY_BYTES)] {
            let table = map.u32(offset).ok_or(Error::Einval)? as usize;
            let end = count.checked_mul(stride).and_then(|len| len.checked_add(table)).ok_or(Error::Einval)?;
            if end > size { return Err(Error::Einval); }
        }
        Ok(map)
    }

    /// The namespace bytes exactly as the process map publishes them. # C: O(1)
    pub fn bytes(&self) -> &'a [u8] { self.bytes }

    /// Number of contracts. # C: O(1)
    pub fn count(&self) -> u32 { self.u32(HDR_COUNT).unwrap_or(0) }

    fn u32(&self, off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes.get(off..off.checked_add(4)?)?.try_into().ok()?))
    }

    fn unit(&self, off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes.get(off..off.checked_add(2)?)?.try_into().ok()?))
    }

    /// Case-insensitive compare of `units` against `len` UTF-16 units at `off`.
    fn equals(&self, off: u32, units: &[u16]) -> bool {
        units.iter().enumerate().all(|(index, unit)| {
            self.unit(off as usize + index * 2).is_some_and(|stored| fold(stored) == fold(*unit))
        })
    }

    /// The contract record for `name`. The hash covers the name up to its
    /// last `-` before any `.`, so a request matches regardless of extension
    /// or trailing minor version. `Err(InvalidParameter)` for a name that
    /// cannot be a contract; `Ok(None)` when it is not in the namespace.
    /// # C: O(name + log N_contracts)
    fn entry(&self, name: &[u16]) -> Result<Option<Entry>, PresenceError> {
        if !is_contract_form(name) { return Err(PresenceError::InvalidParameter); }
        let mut hash_len = 0;
        for (index, unit) in name.iter().enumerate() {
            if *unit == u16::from(b'.') { break; }
            if *unit == u16::from(b'-') { hash_len = index; }
        }
        let factor = self.u32(HDR_HASH_FACTOR).unwrap_or(0);
        let hash = name[..hash_len].iter().fold(0u32, |hash, unit| hash.wrapping_mul(factor).wrapping_add(fold(*unit) as u32));
        let hashes = self.u32(HDR_HASH_OFFSET).unwrap_or(0) as usize;
        let entries = self.u32(HDR_ENTRY_OFFSET).unwrap_or(0) as usize;
        let (mut low, mut high) = (0usize, self.count() as usize);
        while low < high {
            let pos = low + (high - low) / 2;
            let at = hashes + pos * HASH_ENTRY_BYTES;
            let Some(stored) = self.u32(at) else { return Ok(None) };
            if stored < hash { low = pos + 1; continue; }
            if stored > hash { high = pos; continue; }
            let Some(index) = self.u32(at + HASH_INDEX) else { return Ok(None) };
            let record = entries + index as usize * ENTRY_BYTES;
            let field = |off| self.u32(record + off);
            let (Some(name_off), Some(name_len), Some(hashed), Some(value_off), Some(value_count)) =
                (field(ENTRY_NAME_OFFSET), field(ENTRY_NAME_LENGTH), field(ENTRY_HASHED_LENGTH), field(ENTRY_VALUE_OFFSET), field(ENTRY_VALUE_COUNT)) else { return Ok(None) };
            if hashed as usize != hash_len * 2 || !self.equals(name_off, &name[..hash_len]) { return Ok(None); }
            return Ok(Some(Entry { name_off, name_len, value_off, value_count }));
        }
        Ok(None)
    }

    /// The host DLL for a contract record: the value whose importer name
    /// equals `host`, else the default value 0. `None` when the record has no
    /// value or its selected value is empty. # C: O(N_values)
    fn target(&self, entry: &Entry, host: Option<&[u16]>) -> Option<&'a [u8]> {
        if entry.value_count == 0 { return None; }
        let value = |index: u32| entry.value_off as usize + index as usize * VALUE_BYTES;
        let mut chosen = value(0);
        if let Some(host) = host {
            for index in 1..entry.value_count {
                let at = value(index);
                let (Some(name_off), Some(name_len)) = (self.u32(at + VALUE_NAME_OFFSET), self.u32(at + VALUE_NAME_LENGTH)) else { continue };
                if name_len as usize == host.len() * 2 && self.equals(name_off, host) { chosen = at; break; }
            }
        }
        let offset = self.u32(chosen + VALUE_VALUE_OFFSET)? as usize;
        let length = self.u32(chosen + VALUE_VALUE_LENGTH)? as usize;
        if offset == 0 { return None; }
        self.bytes.get(offset..offset.checked_add(length)?)
    }

    /// Map one import-form module name the way the loader builds an import
    /// name: trailing spaces dropped, `.dll` supplied when the name has no
    /// extension, then the host chosen for `host` (the importing module's
    /// base name; `None` selects the default). # C: O(name + log N_contracts)
    pub fn redirect<'n>(&self, name: &'n [u8], host: Option<&[u8]>) -> Redirect<'n> {
        let trimmed = name.iter().rposition(|byte| *byte != b' ').map_or(&name[..0], |end| &name[..=end]);
        if !trimmed.is_ascii() { return Redirect::Module(Cow::Borrowed(name)); }
        let mut units: Vec<u16> = trimmed.iter().map(|byte| u16::from(*byte)).collect();
        if !trimmed.contains(&b'.') { units.extend(DLL_SUFFIX.iter().map(|byte| u16::from(*byte))); }
        let Ok(Some(entry)) = self.entry(&units) else { return Redirect::Module(Cow::Borrowed(name)); };
        let host: Option<Vec<u16>> = host.map(|host| host.iter().map(|byte| u16::from(*byte)).collect());
        let Some(target) = self.target(&entry, host.as_deref()) else { return Redirect::NoHost; };
        let narrow: Option<Vec<u8>> = target.chunks_exact(2).map(|pair| {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            u8::try_from(unit).ok().filter(u8::is_ascii)
        }).collect();
        match narrow { Some(narrow) if !narrow.is_empty() => Redirect::Module(Cow::Owned(narrow)), _ => Redirect::NoHost }
    }

    /// `ApiSetQueryApiSetPresenceEx`: `(in_schema, present)` for a contract
    /// name without extension. In schema requires the full stored name to
    /// match; present additionally requires a default host.
    /// # C: O(name + log N_contracts)
    pub fn presence(&self, name: &[u16]) -> Result<(bool, bool), PresenceError> {
        presence(Some(self), name)
    }
}

/// Presence query against a process that may have no namespace mapped.
/// # C: O(name + log N_contracts)
pub fn presence(map: Option<&Namespace<'_>>, name: &[u16]) -> Result<(bool, bool), PresenceError> {
    if name.contains(&u16::from(b'.')) { return Err(PresenceError::InvalidParameter); }
    if !is_contract_form(name) { return Err(PresenceError::InvalidParameter); }
    let Some(map) = map else { return Ok((false, false)) };
    let Some(entry) = map.entry(name)? else { return Ok((false, false)) };
    let in_schema = entry.name_len as usize == name.len() * 2 && map.equals(entry.name_off, name);
    Ok((in_schema, in_schema && map.target(&entry, None).is_some()))
}

/// Map an import-form name through an optional process namespace. A process
/// without a namespace loads every name as written. # C: O(name + log N_contracts)
pub fn redirect<'n>(map: Option<&Namespace<'_>>, name: &'n [u8], host: Option<&[u8]>) -> Redirect<'n> {
    match map { Some(map) => map.redirect(name, host), None => Redirect::Module(Cow::Borrowed(name)) }
}

/// The module a dependency loads as, or `None` for a hostless contract.
/// # C: O(name + log N_contracts)
pub fn module_name<'n>(map: Option<&Namespace<'_>>, name: &'n [u8], host: Option<&[u8]>) -> Option<Cow<'n, [u8]>> {
    match redirect(map, name, host) { Redirect::Module(name) => Some(name), Redirect::NoHost => None }
}

/// A contract name is longer than its prefix and starts `api-` or `ext-`.
fn is_contract_form(name: &[u16]) -> bool {
    name.len() > CONTRACT_PREFIX_UNITS && CONTRACT_PREFIXES.iter().any(|prefix| {
        prefix.iter().zip(name).all(|(want, unit)| fold(*unit) == u16::from(*want))
    })
}

fn fold(unit: u16) -> u16 { if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) { unit + 32 } else { unit } }

#[cfg(test)] #[path = "tests/apiset.rs"] pub(crate) mod tests;
