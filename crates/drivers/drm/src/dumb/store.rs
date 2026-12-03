//! Global GEM store (`TABLES`), id allocation, and the one release path a
//! GEM object's last reference takes: host resource, then guest pages.

use super::*;
use super::math::DUMB_PAGE_SIZE;

pub static TABLES: Spinlock<DumbTables, DumbLockClass> = Spinlock::new(DumbTables::new());
static NEXT_DUMB_HANDLE: AtomicU32 = AtomicU32::new(1);
static NEXT_FB_ID: AtomicU32 = AtomicU32::new(1);

pub fn alloc_dumb_handle() -> u32 { NEXT_DUMB_HANDLE.fetch_add(1, Ordering::AcqRel) }
pub fn alloc_fb_id() -> u32 { NEXT_FB_ID.fetch_add(1, Ordering::AcqRel) }

/// Release an object whose last reference dropped: its host resource (a
/// host-visible blob's window object owns that), then its guest pages.
/// Called with no table lock held. # Sleeps: n # C: O(pages)
pub(crate) fn release_object(card_id: u32, obj: DumbBuf) {
    let DumbBuf { resource_id, vram, pa, order, .. } = obj;
    if vram.is_some() { drop(vram); }
    else if resource_id != 0 {
        if let Some(driver) = crate::card(card_id) { let _ = driver.virtgpu_resource_destroy(resource_id); }
    }
    free_buf_pages(pa, order);
}

pub(super) fn release_scanout_resource(card_id: u32, res_id: u32) {
    if res_id == 0 { return; }
    if let Some(ops) = crate::node::scanout_ops(card_id) {
        let _ = (ops.destroy_resource)(ops.driver_key, res_id);
    }
}

pub(super) fn release_fb(card_id: u32, retired: RetiredFb) {
    release_scanout_resource(card_id, retired.1);
    for obj in retired.0.into_iter().flatten() { release_object(card_id, obj); }
}

pub fn replace_bound_fb(card_id: u32, old_id: u32, new_id: u32) {
    let retired = TABLES.lock().replace_bound_fb(card_id, old_id, new_id);
    if let Some(retired) = retired { release_fb(card_id, retired); }
}

/// True when `fb_id` names a live framebuffer object on `card_id`. The DIRTYFB
/// and GETFB paths need the framebuffer-lookup verdict on its own: an id that
/// resolves to nothing is `ENOENT`, which is a different answer from an id that
/// resolves to a framebuffer nothing is scanning out. # C: O(fbs)
pub fn fb_exists(card_id: u32, fb_id: u32) -> bool {
    TABLES.lock().find_fb(card_id, fb_id).is_some()
}

pub fn bind_fb_scanout_resource(card_id: u32, fb_id: u32, res_id: u32) -> bool {
    if res_id == 0 { return false; }
    let mut t = TABLES.lock();
    let Some(fb) = t.find_fb_mut(card_id, fb_id) else { return false };
    if fb.scanout_res_id != 0 { return false; }
    fb.scanout_res_id = res_id;
    true
}

pub(crate) fn free_buf_pages(pa: u64, order: u8) {
    // Host3d blobs carry no guest backing.
    if pa == 0 { return; }
    // Reached only from `release_object` handing back the run after the LAST
    // handle and mmap reference went away.
    // SAFETY: `pa`/`order` name the `alloc_contig_object` run this dumb buffer
    // was created with, and the per-frame drop frees only at refcount zero, so a
    // still-mapped VMA — which holds one object ref per page — keeps its page.
    unsafe {
        let frames = 1u64 << order;
        for i in 0..frames {
            pmm::setup::dec_object_ref_and_maybe_free_frame(pa + i * DUMB_PAGE_SIZE);
        }
    }
}

pub fn pin_mmap(card_id: u32, cookie: u64) -> Option<DumbMmapPin> {
    let obj = handle_of_cookie(cookie)?;
    TABLES.lock().pin_mmap(card_id, obj)
}

pub fn unpin_mmap(pin: DumbMmapPin) {
    let freed = TABLES.lock().unpin_mmap(pin.card_id, pin.handle);
    if let Some(obj) = freed { release_object(pin.card_id, obj); }
}

/// Snapshot a 32-bit dumb buffer suitable for a tightly-packed cursor
/// resource. The caller retains it with `ref_cursor_handle` before issuing a
/// device command, so a concurrently closed DRM handle cannot free its pages.
/// # C: O(n) over the card's dumb table.
pub fn cursor_source(card_id: u32, token: u64, handle: u32) -> Option<(u64, u32, u32, u32)> {
    let t = TABLES.lock();
    let b = t.find_buf_owned(card_id, token, handle)?;
    Some((b.pa, b.w, b.h, b.pitch))
}

/// Hold the object behind a handle while it is bound as the card cursor;
/// the object id to release later. # C: O(n)
pub fn ref_cursor_handle(card_id: u32, token: u64, handle: u32) -> Option<u32> {
    TABLES.lock().ref_handle_owned(card_id, token, handle)
}

/// Drop the cursor's object reference and release the object if it was last.
/// # C: O(n)
pub fn unref_cursor_handle(card_id: u32, obj: u32) {
    let freed = TABLES.lock().unref_handle(card_id, obj);
    if let Some(obj) = freed { release_object(card_id, obj); }
}

pub fn mmap_backing(card_id: u32, cookie: u64) -> Option<(u64, u64)> {
    let obj = handle_of_cookie(cookie)?;
    let t = TABLES.lock();
    let b = t.find_buf(card_id, obj)?;
    Some((b.pa, b.size))
}

pub fn clear_card_state(card_id: u32) {
    let (freed, resources) = TABLES.lock().remove_card(card_id);
    for res_id in resources { release_scanout_resource(card_id, res_id); }
    // The card is gone: only guest pages remain to return.
    for obj in freed { free_buf_pages(obj.pa, obj.order); }
}
