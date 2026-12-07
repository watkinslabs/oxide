//! Completion-port binding of a file or pipe end and its notification modes
//! (`FileCompletionInformation`, `FileIoCompletionNotificationInformation`);
//! a driver-device open is a file here too.
//! A binding is made once, only on an overlapped handle's object; modes are
//! only ever added.

use alloc::sync::Arc;
use super::{NtObject, NtObjectType};
use crate::nt_object::NtCompletionPort;

/// Post no packet for an operation that completed without returning pending.
pub const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u32 = 0x1;
/// Leave the file object unsignaled when an operation completes.
pub const FILE_SKIP_SET_EVENT_ON_HANDLE: u32 = 0x2;
/// Leave the caller's event unset on a fast-I/O completion.
pub const FILE_SKIP_SET_USER_EVENT_ON_FAST_IO: u32 = 0x4;
const COMPLETION_MODES: u32 = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO;
/// The two synchronous-I/O open options; an object opened with neither is overlapped.
const FILE_SYNCHRONOUS_IO: u32 = 0x0000_0030;

/// Why a binding or mode change was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CompletionRefusal {
    /// Not a file, pipe end or device open.
    NotFile,
    /// A synchronous handle's object, or one already bound.
    Refused,
}

/// One object's binding and modes.
pub struct FileCompletion { port: Option<(Arc<NtCompletionPort>, u64)>, modes: u32 }

impl FileCompletion {
    pub const NONE: Self = Self { port: None, modes: 0 };
}

impl NtObject {
    /// Whether I/O on this object may return pending: neither synchronous
    /// open option was given. A file made from a Unix descriptor is
    /// synchronous. `None` for objects that are no file, pipe end or device
    /// open. # C: O(1)
    pub fn overlapped(&self) -> Option<bool> {
        match self.kind {
            NtObjectType::File => match self.mailslot_end.as_ref().and_then(|end| end.reader()) {
                Some(reader) => Some(!super::super::NtIoIssuer::synchronous(reader)),
                None => Some(self.file_info.is_some_and(|info| info.options & FILE_SYNCHRONOUS_IO == 0)),
            },
            NtObjectType::NamedPipe => self.pipe_endpoint.as_ref().map(|endpoint| !super::super::NtIoIssuer::synchronous(endpoint.as_ref())),
            NtObjectType::Device => self.device_file().map(|open| open.options() & FILE_SYNCHRONOUS_IO == 0),
            _ => None,
        }
    }

    /// Bind the object to `port` with `key`, once, on an overlapped object.
    /// # C: O(1)
    pub fn bind_file_completion(&self, port: Arc<NtCompletionPort>, key: u64) -> Result<(), CompletionRefusal> {
        let overlapped = self.overlapped().ok_or(CompletionRefusal::NotFile)?;
        let mut state = self.file_completion.lock();
        if !overlapped || state.port.is_some() { return Err(CompletionRefusal::Refused); }
        state.port = Some((port, key));
        let skip_sync = state.modes & FILE_SKIP_SET_EVENT_ON_HANDLE != 0;
        drop(state);
        // Binding a port signals the object's own sync.
        if let (false, Some(sync)) = (skip_sync, self.sync()) { sync.set(); }
        Ok(())
    }

    /// Add notification modes; a mode is never removed. Only an overlapped
    /// object takes modes. # C: O(1)
    pub fn add_completion_modes(&self, modes: u32) -> Result<(), CompletionRefusal> {
        if !self.overlapped().ok_or(CompletionRefusal::NotFile)? { return Err(CompletionRefusal::Refused); }
        // Skipping the handle's signal leaves its sync unsignaled from now on.
        if modes & FILE_SKIP_SET_EVENT_ON_HANDLE != 0 { if let Some(sync) = self.sync() { sync.reset(); } }
        self.file_completion.lock().modes |= modes & COMPLETION_MODES;
        Ok(())
    }

    /// Notification modes in force. # C: O(1)
    pub fn completion_modes(&self) -> u32 { self.file_completion.lock().modes }

    /// Port and key one completion posts to: none when unbound, or when the
    /// operation completed without returning pending (`pending == false`)
    /// and the object skips the port on success. # C: O(1)
    pub fn completion_target(&self, pending: bool) -> Option<(Arc<NtCompletionPort>, u64)> {
        let state = self.file_completion.lock();
        if !pending && state.modes & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0 { return None; }
        state.port.clone()
    }

    /// Bound port and key, whatever the modes. # C: O(1)
    pub fn file_completion(&self) -> Option<(Arc<NtCompletionPort>, u64)> { self.file_completion.lock().port.clone() }
}
