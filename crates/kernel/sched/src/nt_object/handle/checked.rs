//! Handle resolution in the object server's order: an absent entry is an
//! invalid handle, then a wrong object type a type mismatch, then a missing
//! right an access denial, all judged on one table snapshot.
use alloc::sync::Arc;
use super::{NtHandle, NtHandleTable, NtObject, NtObjectType};

/// Why a handle resolves to no usable object, in judging order.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HandleError {
    /// No live entry at this value.
    Invalid,
    /// The entry holds an object of another type.
    TypeMismatch,
    /// The entry lacks a requested right.
    AccessDenied,
}

impl HandleError {
    /// NTSTATUS this failure reports. # C: O(1)
    pub const fn status(self) -> u32 {
        match self { Self::Invalid => 0xc000_0008, Self::TypeMismatch => 0xc000_0024, Self::AccessDenied => 0xc000_0022 }
    }
}

impl NtHandleTable {
    /// Resolve `handle` to an object of `kind` (any type when `None`) whose
    /// grant holds every right in `access`. # C: O(1)
    pub fn get_checked(&self, handle: NtHandle, kind: Option<NtObjectType>, access: u32) -> Result<Arc<NtObject>, HandleError> {
        let (object, granted) = self.entry(handle).ok_or(HandleError::Invalid)?;
        if kind.is_some_and(|kind| object.kind() != kind) { return Err(HandleError::TypeMismatch); }
        if granted & access != access { return Err(HandleError::AccessDenied); }
        Ok(object)
    }
}
