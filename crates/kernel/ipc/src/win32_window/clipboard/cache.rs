//! The per-process client cache of clipboard handles: which handle a format
//! answered at which sequence number, and the handles retired since the last
//! EmptyClipboard. One cache per process; the store never sees a handle.
use alloc::vec::Vec;
use super::formats::*;

/// One cached handle; `handle` zero means the bytes were handed out for
/// unmarshaling and no handle has been recorded yet.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CachedFormat { pub format: u32, pub seqno: u32, pub handle: u64 }

/// How a retired handle is released: a GDI object the kernel deletes, or a
/// client allocation the client frees through its callback.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CacheRelease { GdiObject, Client }

/// Release kind of one format's handle. # C: O(1)
pub const fn release_kind(format: u32) -> CacheRelease {
    match format { CF_BITMAP | CF_PALETTE | CF_DSPBITMAP => CacheRelease::GdiObject, _ => CacheRelease::Client }
}

/// Whether a format's handle is a GDI or metafile object that survives an
/// open by a process that does not own the contents. # C: O(1)
const fn survives_foreign_open(format: u32) -> bool {
    matches!(format, CF_BITMAP | CF_DSPBITMAP | CF_PALETTE | CF_ENHMETAFILE | CF_DSPENHMETAFILE
        | CF_METAFILEPICT | CF_DSPMETAFILEPICT)
}

#[derive(Default)]
pub struct ClientCache { entries: Vec<CachedFormat>, retired: Vec<CachedFormat> }

impl ClientCache {
    /// # C: O(1)
    pub const fn new() -> Self { Self { entries: Vec::new(), retired: Vec::new() } }

    /// The entry one format holds. # C: O(N_entries)
    pub fn lookup(&self, format: u32) -> Option<CachedFormat> { self.entries.iter().copied().find(|entry| entry.format == format) }

    /// Record the client's handle for bytes it unmarshaled at `seqno`. A
    /// stale or missing entry refuses. # C: O(N_entries)
    pub fn record_handle(&mut self, format: u32, seqno: u32, handle: u64) -> bool {
        match self.entries.iter_mut().find(|entry| entry.format == format) {
            Some(entry) if entry.seqno == seqno => { entry.handle = handle; true }
            _ => false,
        }
    }

    /// Install a fresh entry for `format` (or none), answering the one it
    /// displaced, which the caller releases. # C: O(N_entries)
    pub fn replace(&mut self, format: u32, entry: Option<CachedFormat>) -> Option<CachedFormat> {
        let previous = self.entries.iter().position(|cached| cached.format == format).map(|index| self.entries.remove(index));
        if let Some(entry) = entry { if self.entries.try_reserve(1).is_ok() { self.entries.push(entry); } }
        previous
    }

    /// Move a stale entry to the retired list; it is released at the next
    /// EmptyClipboard, since the application may still hold it. # C: O(N_entries)
    pub fn retire(&mut self, format: u32) {
        let Some(index) = self.entries.iter().position(|cached| cached.format == format) else { return; };
        let entry = self.entries.remove(index);
        if self.retired.try_reserve(1).is_ok() { self.retired.push(entry); }
    }

    /// Opening contents another process owns invalidates every memory-backed
    /// handle; GDI and metafile handles stay until EmptyClipboard. Answers the
    /// handles to release now. # C: O(N_entries)
    pub fn invalidate_memory(&mut self) -> Vec<CachedFormat> {
        let mut released = Vec::new();
        self.entries.retain(|entry| {
            if survives_foreign_open(entry.format) || released.try_reserve(1).is_err() { return true; }
            released.push(*entry);
            false
        });
        released
    }

    /// EmptyClipboard: every cached and retired handle is released. # C: O(N_entries)
    pub fn drain(&mut self) -> Vec<CachedFormat> {
        let mut released = core::mem::take(&mut self.retired);
        released.append(&mut self.entries);
        released
    }
}
