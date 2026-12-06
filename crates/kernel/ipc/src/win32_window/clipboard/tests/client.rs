//! Listener notification counts, the get-data request, the client handle
//! cache and the client read loop.
use super::*;
use alloc::vec::Vec;
use super::client::{read, ClipboardHost, GetOutcome};

fn window(raw: u32) -> Option<WindowId> { WindowId::from_raw(raw) }

#[test]
fn an_unchanged_open_close_cycle_owes_the_listeners_nothing() {
    let mut clipboard = ClipboardManager::new();
    let reader = window(4).unwrap();
    clipboard.add_listener(reader).unwrap();
    clipboard.open(7, Some(reader)).unwrap();
    assert_eq!(clipboard.close(7).unwrap().updates, 0);
    clipboard.open(7, Some(reader)).unwrap();
    clipboard.empty(7).unwrap();
    clipboard.set_data(CF_UNICODETEXT, Some(b"a\0"), 0).unwrap();
    assert_eq!(clipboard.close(7).unwrap().updates, 1);
}

#[test]
fn an_owner_destroyed_with_no_viewer_still_updates_the_listeners_when_formats_go() {
    let mut clipboard = ClipboardManager::new();
    let owner = window(2).unwrap();
    clipboard.add_listener(window(5).unwrap()).unwrap();
    clipboard.open(7, Some(owner)).unwrap();
    clipboard.empty(7).unwrap();
    clipboard.set_data(CF_UNICODETEXT, None, 0).unwrap();
    clipboard.close(7).unwrap();
    let notify = clipboard.cleanup_window(owner);
    assert_eq!((notify.viewer, notify.updates), (None, 1));
    // Only the locale, which carries its own bytes, survives the owner.
    assert_eq!(clipboard.format_ids(), alloc::vec![CF_LOCALE]);
}

#[test]
fn a_read_larger_than_the_buffer_reports_its_size_and_leaves_the_render_count() {
    let mut clipboard = ClipboardManager::new();
    clipboard.open(7, None).unwrap();
    clipboard.set_data(CF_UNICODETEXT, Some(&[1u8; 2048]), 0).unwrap();
    let mut out = Vec::new();
    let (status, reply) = clipboard.get_request(7, CF_UNICODETEXT, true, None, 1024, &mut out);
    assert_eq!((status, reply.total), (Err(ClipboardError::BufferOverflow), 2048));
    let (status, reply) = clipboard.get_request(7, CF_UNICODETEXT, true, None, 2048, &mut out);
    assert_eq!((status, reply.total, out.len()), (Ok(()), 2048, 2048));
    assert_eq!(clipboard.get_request(8, CF_UNICODETEXT, true, None, 2048, &mut out).0, Err(ClipboardError::NotOpen));
}

#[test]
fn a_write_while_rendering_keeps_the_sequence_and_a_fresh_cache_answers_no_bytes() {
    let mut clipboard = ClipboardManager::new();
    let owner = window(2);
    clipboard.open(7, owner).unwrap();
    clipboard.empty(7).unwrap();
    clipboard.set_data(CF_UNICODETEXT, None, 0).unwrap();
    clipboard.close(7).unwrap();
    clipboard.open(7, None).unwrap();
    let before = clipboard.sequence();
    let mut out = Vec::new();
    let (status, reply) = clipboard.get_request(7, CF_UNICODETEXT, true, None, 64, &mut out);
    assert_eq!((status, reply.total, reply.owner), (Ok(()), 0, owner));
    let stamped = clipboard.set_data(CF_UNICODETEXT, Some(b"x\0"), 0).unwrap();
    assert_eq!(clipboard.sequence(), before);
    let (status, reply) = clipboard.get_request(7, CF_UNICODETEXT, false, Some(stamped), 64, &mut out);
    assert_eq!((status, reply.total, out.len()), (Ok(()), 2, 0));
    // The render is retired: the next write advances the sequence again.
    clipboard.set_data(CF_TEXT, Some(b"x"), 0).unwrap();
    assert_eq!(clipboard.sequence(), before.wrapping_add(1));
}

#[test]
fn opening_another_process_contents_releases_memory_handles_only() {
    let mut cache = ClientCache::new();
    cache.replace(CF_UNICODETEXT, Some(CachedFormat { format: CF_UNICODETEXT, seqno: 1, handle: 0x10 }));
    cache.replace(CF_BITMAP, Some(CachedFormat { format: CF_BITMAP, seqno: 1, handle: 0x20 }));
    assert_eq!(cache.invalidate_memory(), alloc::vec![CachedFormat { format: CF_UNICODETEXT, seqno: 1, handle: 0x10 }]);
    cache.retire(CF_BITMAP);
    assert_eq!(cache.lookup(CF_BITMAP), None);
    assert_eq!(cache.drain().len(), 1);
    assert!(!cache.record_handle(CF_TEXT, 1, 5));
    assert_eq!(release_kind(CF_PALETTE), CacheRelease::GdiObject);
    assert_eq!(release_kind(CF_ENHMETAFILE), CacheRelease::Client);
}

/// A host over one real store; render steps act on it as the client would.
struct Host { store: ClipboardManager, cache: ClientCache, thread: u64, synthesized: Vec<(u32, u32)>, rendered: Vec<u32> }

impl ClipboardHost for Host {
    fn get(&mut self, format: u32, render: bool, cached: Option<u32>, capacity: u64, out: &mut Vec<u8>) -> (Result<(), ClipboardError>, GetReply) {
        self.store.get_request(self.thread, format, render, cached, capacity, out)
    }
    fn cache<R>(&mut self, f: impl FnOnce(&mut ClientCache) -> R) -> R { f(&mut self.cache) }
    fn render_synthesized(&mut self, format: u32, from: u32) {
        self.synthesized.push((format, from));
        self.store.set_data(format, Some(b"ansi"), 0).unwrap();
    }
    fn render_format(&mut self, _owner: WindowId, format: u32) {
        self.rendered.push(format);
        self.store.set_data(format, Some(b"late"), 0).unwrap();
    }
}

fn host() -> Host { Host { store: ClipboardManager::new(), cache: ClientCache::new(), thread: 7, synthesized: Vec::new(), rendered: Vec::new() } }

#[test]
fn a_read_is_unmarshaled_once_then_answered_from_the_cache_until_the_contents_change() {
    let mut host = host();
    host.store.open(7, None).unwrap();
    host.store.set_data(CF_UNICODETEXT, Some(b"h\0i\0"), 0).unwrap();
    let mut out = Vec::new();
    let (outcome, size) = read(&mut host, CF_UNICODETEXT, false, 1024, &mut out);
    let GetOutcome::Unmarshal { seqno } = outcome else { panic!("unmarshal expected") };
    assert_eq!((size, out.as_slice()), (4, &b"h\0i\0"[..]));
    assert!(host.cache.record_handle(CF_UNICODETEXT, seqno, 0x55));
    assert_eq!(read(&mut host, CF_UNICODETEXT, false, 1024, &mut out).0, GetOutcome::Handle(0x55));
    host.store.set_data(CF_UNICODETEXT, Some(b"x\0"), 0).unwrap();
    assert!(matches!(read(&mut host, CF_UNICODETEXT, false, 1024, &mut out).0, GetOutcome::Unmarshal { .. }));
    assert_eq!(read(&mut host, CF_UNICODETEXT, true, 1024, &mut out).0, GetOutcome::Bytes);
    assert_eq!(read(&mut host, CF_UNICODETEXT, false, 1, &mut out).0, GetOutcome::Overflow { size: 2 });
}

#[test]
fn a_synthesized_format_is_rendered_by_the_client_and_a_delayed_one_by_its_owner() {
    let mut host = host();
    let owner = window(2);
    host.store.open(7, owner).unwrap();
    host.store.empty(7).unwrap();
    host.store.set_data(CF_UNICODETEXT, Some(b"a\0"), 0).unwrap();
    host.store.set_data(CF_DIB, None, 0).unwrap();
    host.store.close(7).unwrap();
    host.store.open(7, None).unwrap();
    let mut out = Vec::new();
    assert!(matches!(read(&mut host, CF_TEXT, true, 64, &mut out).0, GetOutcome::Bytes));
    assert_eq!((host.synthesized.as_slice(), out.as_slice()), (&[(CF_TEXT, CF_UNICODETEXT)][..], &b"ansi"[..]));
    assert!(matches!(read(&mut host, CF_DIB, true, 64, &mut out).0, GetOutcome::Bytes));
    assert_eq!(host.rendered, alloc::vec![CF_DIB]);
    assert_eq!(read(&mut host, CF_PALETTE, true, 64, &mut out).0, GetOutcome::Failed(ClipboardError::NotFound));
}
