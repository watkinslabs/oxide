//! Kernel-owned binding for the Windows GDI client projection (`31gf`).
//!
//! This module owns mapping lifetime metadata only.  `GdiManager` remains the
//! sole object/identity owner; the shared syscall crate owns all byte layouts.

#![cfg(target_os = "oxide-kernel")]


use syscall::nt_gdi_client as abi;
use super::lifecycle::ClientGate;

#[path = "client/memory.rs"]
pub(super) mod memory;
#[path = "client/text.rs"]
mod text;
#[path = "client/lease.rs"]
mod lease;

const PEB_OFFSET: u64 = abi::PEB_TABLE_OFFSET;
const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientError {
    NoCurrentProcess,
    NoAddressSpace,
    ForeignTable,
    InvalidBinding,
    Mapping,
    UserCopy,
    Codec,
}

/// Retained identity of the two canonical client mappings.
///
/// This is intentionally not an object table.  Main keeps this capability
/// beside its canonical `GdiManager`; all handle admission still goes through
/// that owner before these methods are called.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientBinding {
    pub table_base: u64,
    pub attr_base: u64,
    pub table_bytes: usize,
    pub attr_bytes: usize,
    pub attr_stride: usize,
}

impl ClientBinding {
    #[allow(dead_code)] // KI-0709
    pub const fn table_bytes() -> usize { abi::TABLE_BYTES }
    #[allow(dead_code)] // KI-0709
    pub const fn attr_bytes() -> usize { abi::DC_ATTR_BYTES }
    #[allow(dead_code)] // KI-0709
    pub const fn attr_stride() -> usize { abi::DC_ATTR_SIZE }

    /// Compute the DC_ATTR address from retained mapping identity and the
    /// canonical slot.  Client `UserPointer` is deliberately not consulted.
    pub fn dc_attr_address(&self, handle: u32) -> Result<u64, ClientError> {
        let slot = handle & 0xffff;
        if ((handle & abi::HANDLE_TYPE_MASK) >> 16) as u8 & 0x1f != 1 || slot == 0 {
            return Err(ClientError::Codec);
        }
        abi::dc_attr_address(self.attr_base, slot).map_err(|_| ClientError::InvalidBinding)
    }

    pub fn update_dc_dimensions(&self, handle: u32, width: i32, height: i32) -> Result<(), ClientError> {
        self.update_lease_dimensions(handle, width, height)
    }

    /// Text consumers carry MM_TEXT origin separately from logical attributes.
    pub fn read_text_attr(&self, handle: u32) -> Result<[u8; abi::DC_ATTR_SIZE], ClientError> {
        self.validate_current()?;
        let address = self.dc_attr_address(handle)?;
        let mut bytes = [0u8; abi::DC_ATTR_SIZE];
        uaccess::copy_from_user(&mut bytes, address).map_err(|_| ClientError::UserCopy)?;
        abi::decode_mapped_text(&bytes, handle).map_err(|_| ClientError::Codec)?;
        Ok(bytes)
    }

    /// Commit a complete client DC_ATTR record after validating its identity
    /// and text fields.  Callers must preserve fields they do not own; this
    /// method never merges against a private TextAttributes shadow.
    #[allow(dead_code)] // KI-0709
    pub fn write_dc_attr(&self, handle: u32, bytes: &[u8; abi::DC_ATTR_SIZE]) -> Result<(), ClientError> {
        self.validate_current()?;
        abi::decode_text(bytes, handle).map_err(|_| ClientError::Codec)?;
        let address = self.dc_attr_address(handle)?;
        memory::write(address, bytes)
    }

    /// Copy one DC's complete client record, checked only for its identity:
    /// the record is the store of the client-visible fields (`31fk§8`).
    pub fn read_attr(&self, handle: u32) -> Result<[u8; abi::DC_ATTR_SIZE], ClientError> {
        self.validate_current()?;
        let address = self.dc_attr_address(handle)?;
        let mut bytes = [0u8; abi::DC_ATTR_SIZE];
        uaccess::copy_from_user(&mut bytes, address).map_err(|_| ClientError::UserCopy)?;
        if u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != handle { return Err(ClientError::Codec); }
        Ok(bytes)
    }

    /// Store one field of a DC's client record, leaving every other field to
    /// the client.
    pub fn write_attr_field(&self, handle: u32, offset: usize, value: &[u8]) -> Result<(), ClientError> {
        if offset.checked_add(value.len()).is_none_or(|end| end > abi::DC_ATTR_SIZE) { return Err(ClientError::Codec); }
        let address = self.dc_attr_address(handle)?.checked_add(offset as u64).ok_or(ClientError::InvalidBinding)?;
        memory::write(address, value)
    }

    /// One shared read supplies text attributes and their coordinate page.
    pub fn text_snapshot(&self, handle: u32) -> Result<(abi::DcText, ipc::win32_gdi::PageAttr), ClientError> {
        text::snapshot(*self, handle)
    }

    /// Update one owned text field without rewriting unrelated PE-owned bytes.
    pub fn set_text_attribute(&self, handle: u32, attribute: u32, value: u32) -> Result<u32, ClientError> {
        text::set_attribute(*self, handle, attribute, value)
    }

    /// Update current position as one eight-byte shared write.
    pub fn set_text_position(&self, handle: u32, position: (i32, i32)) -> Result<(i32, i32), ClientError> {
        text::set_position(*self, handle, position)
    }

    /// Publish a canonical DC.  Attributes are initialized before the handle
    /// entry becomes visible, matching Wine's lookup ordering.
    ///
    /// Every entry publish and retirement takes `&ClientGate`: the process gate
    /// serialises them, so retiring a generation never interleaves with a
    /// publish into the same reused slot.
    pub fn publish_dc(&self, gate: &ClientGate, handle: u32, process_id: u16, width: i32, height: i32,
        text: abi::DcText) -> Result<(), ClientError> {
        self.validate_current()?;
        self.publish_dc_unchecked(gate, handle, process_id, width, height, text)
    }

    pub(crate) fn publish_dc_unchecked(&self, _gate: &ClientGate, handle: u32, process_id: u16, width: i32, height: i32,
        text: abi::DcText) -> Result<(), ClientError> {
        let attr = abi::encode_dc_attr(handle, width, height, text).map_err(|_| ClientError::Codec)?;
        let attr_address = self.dc_attr_address(handle)?;
        let entry = abi::HandleEntry::for_handle(handle, process_id, attr_address)
            .map_err(|_| ClientError::Codec)?.encode().map_err(|_| ClientError::Codec)?;
        memory::write(attr_address, &attr)?;
        let entry_address = abi::entry_address(self.table_base, handle & 0xffff)
            .map_err(|_| ClientError::InvalidBinding)?;
        if let Err(error) = memory::write(entry_address, &entry) {
            let _ = memory::zero(attr_address, abi::DC_ATTR_SIZE);
            return Err(error);
        }
        Ok(())
    }

    /// Publish a canonical owner snapshot when a DC is created or rebound.
    /// Font identity remains in the canonical owner; only shared DC text
    /// attributes cross this projection boundary.
    pub fn publish_dc_state(&self, gate: &ClientGate, handle: u32, process_id: u16,
        state: ipc::win32_gdi::TextState) -> Result<(), ClientError> {
        let attrs = state.attributes;
        self.publish_dc(gate, handle, process_id, state.width, state.height, abi::DcText {
            foreground: attrs.foreground, background: attrs.background,
            alignment: attrs.alignment, background_mode: attrs.background_mode,
            current_position: attrs.current_position,
        })
    }

    /// Publish a non-DC canonical handle.  No native/private object pointer
    /// is projected; the owner supplies only the canonical handle identity.
    pub fn publish_handle(&self, gate: &ClientGate, handle: u32, process_id: u16) -> Result<(), ClientError> {
        self.validate_current()?;
        self.publish_handle_unchecked(gate, handle, process_id)
    }

    pub(crate) fn publish_handle_unchecked(&self, _gate: &ClientGate, handle: u32, process_id: u16) -> Result<(), ClientError> {
        let entry = abi::HandleEntry::for_handle(handle, process_id, 0)
            .map_err(|_| ClientError::Codec)?.encode().map_err(|_| ClientError::Codec)?;
        let address = abi::entry_address(self.table_base, handle & 0xffff)
            .map_err(|_| ClientError::InvalidBinding)?;
        memory::write(address, &entry)
    }

    /// Publish an already-existing canonical stock identity.  Stock objects
    /// have no native pointer payload; the shared codec preserves their stock
    /// bit from the canonical handle.
    #[allow(dead_code)] // KI-0709
    pub fn publish_stock(&self, gate: &ClientGate, handle: u32, process_id: u16) -> Result<(), ClientError> {
        self.publish_handle(gate, handle, process_id)
    }

    #[allow(dead_code)] // KI-0709
    pub(crate) fn publish_stock_unchecked(&self, gate: &ClientGate, handle: u32, process_id: u16) -> Result<(), ClientError> {
        self.publish_handle_unchecked(gate, handle, process_id)
    }

    pub(crate) fn claim_peb(&self) -> Result<(), ClientError> {
        let peb = sched::live::current().ok_or(ClientError::NoCurrentProcess)?.nt_peb();
        let address = peb.checked_add(PEB_OFFSET).ok_or(ClientError::InvalidBinding)?;
        let current = uaccess::get_user_u64(address).map_err(|_| ClientError::UserCopy)?;
        if current != 0 && current != self.table_base { return Err(ClientError::ForeignTable); }
        uaccess::put_user_u64(address, self.table_base).map_err(|_| ClientError::UserCopy)
    }

    /// Retire only the deleted generation under the publication gate. Rebuild
    /// the inactive entry from canonical values, ignoring client payloads.
    pub fn delete_handle(&self, _gate: &ClientGate, handle: u32) -> Result<(), ClientError> {
        self.validate_current()?;
        let entry_address = abi::entry_address(self.table_base, handle & 0xffff)
            .map_err(|_| ClientError::InvalidBinding)?;
        let mut entry = [0u8; abi::ENTRY_SIZE];
        uaccess::copy_from_user(&mut entry, entry_address).map_err(|_| ClientError::UserCopy)?;
        if !abi::HandleEntry::bytes_name(&entry, handle) { return Ok(()); }
        let retired = abi::HandleEntry::retired(handle, current_process_id()?)
            .and_then(|entry| entry.encode()).map_err(|_| ClientError::Codec)?;
        memory::write(entry_address, &retired)?;
        if ((handle & abi::HANDLE_TYPE_MASK) >> 16) as u8 & 0x1f == 1 {
            let attr_address = self.dc_attr_address(handle)?;
            memory::zero(attr_address, abi::DC_ATTR_SIZE)?;
        }
        Ok(())
    }

    /// Revalidate PEB ownership before every projection mutation.
    fn validate_current(&self) -> Result<(), ClientError> {
        let peb = sched::live::current().ok_or(ClientError::NoCurrentProcess)?.nt_peb();
        if peb == 0 { return Err(ClientError::NoCurrentProcess); }
        let value = uaccess::get_user_u64(peb.checked_add(PEB_OFFSET).ok_or(ClientError::InvalidBinding)?)
            .map_err(|_| ClientError::UserCopy)?;
        if value != self.table_base { return Err(ClientError::ForeignTable); }
        Ok(())
    }
}

/// Process identity used by the shared client entry owner field.
pub fn current_process_id() -> Result<u16, ClientError> {
    let current = sched::live::current().ok_or(ClientError::NoCurrentProcess)?;
    Ok(syscall::nt_gdi_client::owner_process_id(sched::nt_cid::process_id(&current.thread_group)))
}
