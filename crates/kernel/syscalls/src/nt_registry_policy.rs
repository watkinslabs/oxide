//! Target-independent decisions of the native registry services: handle
//! width and which event completes a notification request.

pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;

/// Admit the 64-bit NT handle argument without truncation. Native key handles
/// are 32-bit table values, and an unrepresentable value is an invalid handle,
/// not a different key selected by low bits.
pub const fn flush_handle(raw: u64) -> Result<u32, u64> {
    if raw > u32::MAX as u64 { Err(STATUS_INVALID_HANDLE) } else { Ok(raw as u32) }
}

/// Event one notification request completes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NotifyEvent {
    /// The caller's event; the request returns pending.
    Caller,
    /// A private synchronization event the service waits on before
    /// returning the IOSB status; the caller's event argument is not used.
    Private,
}

/// Which event completes a request in mode `asynchronous`. # C: O(1)
pub const fn notify_event(asynchronous: bool) -> NotifyEvent { if asynchronous { NotifyEvent::Caller } else { NotifyEvent::Private } }

#[cfg(test)]
mod tests {
    use super::{flush_handle, notify_event, NotifyEvent, STATUS_INVALID_HANDLE};

    #[test]
    fn flush_rejects_unrepresentable_64_bit_handle_without_truncation() {
        assert_eq!(flush_handle(u32::MAX as u64 + 1), Err(STATUS_INVALID_HANDLE));
        assert_eq!(flush_handle(u64::MAX), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn flush_preserves_native_handle_width() {
        assert_eq!(flush_handle(0), Ok(0));
        assert_eq!(flush_handle(u32::MAX as u64), Ok(u32::MAX));
    }

    /// A synchronous request (no caller event, mode FALSE) waits on a
    /// private event, as the NT service defines it.
    #[test]
    fn synchronous_request_waits_on_a_private_event() {
        assert_eq!(notify_event(false), NotifyEvent::Private);
        assert_eq!(notify_event(true), NotifyEvent::Caller);
    }

    #[test]
    fn registry_has_one_dispatch_owner_before_legacy_fallbacks() {
        let source = include_str!("nt_dispatch.rs");
        let owner = "crate::nt_registry::dispatch(call)";
        assert_eq!(source.matches(owner).count(), 1);
        let owner_at = source.find(owner).expect("registry owner");
        let file_at = source.find("crate::nt_file::dispatch_native(call)").expect("file owner");
        assert!(owner_at < file_at);
    }
}
