//! GEM object store: objects, the per-file handle table that names them, and
//! framebuffers. One object can carry handles in several files (PRIME
//! import); every handle, framebuffer plane, mapping and exported dma-buf
//! holds one `refcnt` reference, and the last reference releases the object.

use super::*;
use alloc::sync::Arc;

/// One GEM object. `handle` is the object id: the handle number it was
/// created under (handle numbers are never reused), which also keys its mmap
/// offset.
#[derive(Clone, Default)]
pub struct DumbBuf {
    pub card_id: u32,
    pub handle: u32,
    pub resource_id: u32,
    pub blob_mem: u32,
    pub pa: u64,
    pub size: u64,
    pub order: u8,
    pub w: u32,
    pub h: u32,
    pub pitch: u32,
    pub bpp: u32,
    pub refcnt: u32,
    pub mmap_refs: u32,
    /// Open handles across all files.
    pub handle_count: u32,
    /// Fences of the operations still accessing the object.
    pub resv: Arc<dma_buf::Resv>,
    /// Host-visible window of a mappable host3d blob; its last reference
    /// releases the host resource.
    pub vram: Option<Arc<dyn crate::VirtgpuVram>>,
    /// The object's live dma-buf, reused by every export while it lives.
    pub dma_buf: Option<vfs::WeakFile>,
}

impl core::fmt::Debug for DumbBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DumbBuf(card={} obj={} res={} pa={:#x} size={} refs={} handles={})", self.card_id, self.handle,
            self.resource_id, self.pa, self.size, self.refcnt, self.handle_count)
    }
}

/// One entry of a file's handle table. `prime`: the file's PRIME lookup
/// returns this handle for the object's dma-buf.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GemHandle { pub card_id: u32, pub token: u64, pub handle: u32, pub obj: u32, pub prime: bool }

/// Framebuffer; `handles` hold the object ids of its planes.
#[derive(Copy, Clone, Debug)]
pub struct FbObj {
    pub card_id: u32,
    pub fb_id: u32,
    pub owner_token: u64,
    pub bound: bool,
    pub w: u32,
    pub h: u32,
    pub pixel_format: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub scanout_res_id: u32,
}

/// Framebuffer retired from the table: its planes' released objects and its
/// private scanout resource.
pub type RetiredFb = ([Option<DumbBuf>; 4], u32);

pub struct DumbTables {
    pub bufs: Vec<DumbBuf>,
    pub handles: Vec<GemHandle>,
    pub fbs: Vec<FbObj>,
}

impl DumbTables {
    pub const fn new() -> Self { Self { bufs: Vec::new(), handles: Vec::new(), fbs: Vec::new() } }

    /// Publish a new object with its creating handle (`b.handle`) in file
    /// `token`; `b.refcnt` counts that handle. # C: O(1)
    pub fn insert_buf(&mut self, mut b: DumbBuf, token: u64) {
        b.handle_count = 1;
        self.handles.push(GemHandle { card_id: b.card_id, token, handle: b.handle, obj: b.handle, prime: false });
        self.bufs.push(b);
    }

    /// Live object `obj` that still has an open handle. # C: O(n)
    pub fn find_buf(&self, card_id: u32, obj: u32) -> Option<&DumbBuf> {
        self.bufs.iter().find(|b| b.card_id == card_id && b.handle == obj && b.handle_count != 0)
    }

    /// Object `obj` while any reference holds it. # C: O(n)
    pub fn find_buf_object(&self, card_id: u32, obj: u32) -> Option<&DumbBuf> {
        self.bufs.iter().find(|b| b.card_id == card_id && b.handle == obj)
    }

    fn object_mut(&mut self, card_id: u32, obj: u32) -> Option<&mut DumbBuf> {
        self.bufs.iter_mut().find(|b| b.card_id == card_id && b.handle == obj)
    }

    /// Handle table entry `h` of file `token`. # C: O(handles)
    pub fn handle_entry(&self, card_id: u32, token: u64, h: u32) -> Option<&GemHandle> {
        self.handles.iter().find(|e| e.card_id == card_id && e.token == token && e.handle == h)
    }

    /// Object behind handle `h` of file `token`. # C: O(n)
    pub fn find_buf_owned(&self, card_id: u32, token: u64, h: u32) -> Option<&DumbBuf> {
        let obj = self.handle_entry(card_id, token, h)?.obj;
        self.find_buf_object(card_id, obj)
    }

    /// File `token`'s PRIME handle for object `obj`. # C: O(handles)
    pub fn prime_handle(&self, card_id: u32, token: u64, obj: u32) -> Option<u32> {
        self.handles.iter().find(|e| e.card_id == card_id && e.token == token && e.obj == obj && e.prime)
            .map(|e| e.handle)
    }

    /// Record handle `h` as the file's PRIME handle of its object. # C: O(handles)
    pub fn set_prime(&mut self, card_id: u32, token: u64, h: u32) {
        if let Some(e) = self.handles.iter_mut().find(|e| e.card_id == card_id && e.token == token && e.handle == h) {
            e.prime = true;
        }
    }

    /// Remember `file` as object `obj`'s dma-buf. # C: O(n)
    pub fn set_export(&mut self, card_id: u32, obj: u32, file: vfs::WeakFile) {
        if let Some(b) = self.object_mut(card_id, obj) { b.dma_buf = Some(file); }
    }

    /// Open a new handle `h` on live object `obj` in file `token`. # C: O(n)
    pub fn open_handle(&mut self, card_id: u32, token: u64, obj: u32, h: u32, prime: bool) -> bool {
        let Some(b) = self.object_mut(card_id, obj) else { return false };
        b.refcnt += 1;
        b.handle_count += 1;
        self.handles.push(GemHandle { card_id, token, handle: h, obj, prime });
        true
    }

    pub fn find_fb(&self, card_id: u32, id: u32) -> Option<&FbObj> {
        self.fbs.iter().find(|f| f.card_id == card_id && f.fb_id == id)
    }

    pub fn find_fb_mut(&mut self, card_id: u32, id: u32) -> Option<&mut FbObj> {
        self.fbs.iter_mut().find(|f| f.card_id == card_id && f.fb_id == id)
    }

    pub fn owns_fb(&self, card_id: u32, token: u64, id: u32) -> bool {
        self.fbs.iter().any(|f| f.card_id == card_id && f.fb_id == id && f.owner_token == token)
    }

    /// Take one reference on object `obj`. # C: O(n)
    pub fn ref_handle(&mut self, card_id: u32, obj: u32) -> bool {
        match self.object_mut(card_id, obj) { Some(b) => { b.refcnt += 1; true } None => false }
    }

    /// Take one reference on the object behind file `token`'s handle `h`;
    /// the object id it now holds. # C: O(n)
    pub fn ref_handle_owned(&mut self, card_id: u32, token: u64, h: u32) -> Option<u32> {
        let obj = self.handle_entry(card_id, token, h)?.obj;
        self.ref_handle(card_id, obj).then_some(obj)
    }

    /// Drop one reference on object `obj`; the object when it was the last.
    /// # C: O(n)
    pub fn unref_handle(&mut self, card_id: u32, obj: u32) -> Option<DumbBuf> {
        let idx = self.bufs.iter().position(|b| b.card_id == card_id && b.handle == obj)?;
        if self.bufs[idx].refcnt > 0 { self.bufs[idx].refcnt -= 1; }
        if self.bufs[idx].refcnt == 0 { Some(self.bufs.remove(idx)) } else { None }
    }

    /// GEM_CLOSE: remove file `token`'s handle `h`; `Ok(obj)` carries the
    /// object when that was its last reference. # C: O(n)
    pub fn close_handle(&mut self, card_id: u32, token: u64, h: u32) -> Result<Option<DumbBuf>, ()> {
        let idx = self.handles.iter().position(|e| e.card_id == card_id && e.token == token && e.handle == h)
            .ok_or(())?;
        let obj = self.handles.remove(idx).obj;
        if let Some(b) = self.object_mut(card_id, obj) { b.handle_count = b.handle_count.saturating_sub(1); }
        Ok(self.unref_handle(card_id, obj))
    }

    fn retire_fb_at(&mut self, idx: usize) -> RetiredFb {
        let fb = self.fbs.remove(idx);
        let mut freed = [None, None, None, None];
        for (slot, &obj) in fb.handles.iter().enumerate() {
            if obj != 0 { freed[slot] = self.unref_handle(fb.card_id, obj); }
        }
        (freed, fb.scanout_res_id)
    }

    pub fn close_fb(&mut self, card_id: u32, token: u64, fb_id: u32) -> Result<Option<RetiredFb>, ()> {
        let Some(idx) = self.fbs.iter().position(|f| f.card_id == card_id
            && f.fb_id == fb_id && f.owner_token == token) else { return Err(()) };
        self.fbs[idx].owner_token = 0;
        if self.fbs[idx].bound { Ok(None) } else { Ok(Some(self.retire_fb_at(idx))) }
    }

    pub fn remove_owned_fb(&mut self, card_id: u32, token: u64, fb_id: u32) -> Result<RetiredFb, ()> {
        let Some(idx) = self.fbs.iter().position(|f| f.card_id == card_id
            && f.fb_id == fb_id && f.owner_token == token) else { return Err(()) };
        Ok(self.retire_fb_at(idx))
    }

    pub fn replace_bound_fb(&mut self, card_id: u32, old_id: u32, new_id: u32) -> Option<RetiredFb> {
        if old_id == new_id { return None; }
        if new_id != 0 {
            if let Some(fb) = self.find_fb_mut(card_id, new_id) { fb.bound = true; }
        }
        if old_id == 0 { return None; }
        let idx = self.fbs.iter().position(|f| f.card_id == card_id && f.fb_id == old_id)?;
        self.fbs[idx].bound = false;
        if self.fbs[idx].owner_token == 0 { Some(self.retire_fb_at(idx)) } else { None }
    }

    pub fn owned_fb_ids(&self, card_id: u32, token: u64) -> Vec<u32> {
        self.fbs.iter().filter(|f| f.card_id == card_id && f.owner_token == token)
            .map(|f| f.fb_id).collect()
    }

    /// Every handle file `token` holds. # C: O(handles)
    pub fn owned_handles(&self, card_id: u32, token: u64) -> Vec<u32> {
        self.handles.iter().filter(|e| e.card_id == card_id && e.token == token).map(|e| e.handle).collect()
    }

    /// Pin object `obj`'s guest pages for one VMA. # C: O(n)
    pub fn pin_mmap(&mut self, card_id: u32, obj: u32) -> Option<DumbMmapPin> {
        // A host3d blob owns no guest pages (`pa == 0`); its mapping is the
        // host-visible window, never guest frames.
        let b = self.bufs.iter_mut().find(|b| b.card_id == card_id && b.handle == obj
            && b.handle_count != 0 && b.pa != 0)?;
        b.refcnt = b.refcnt.saturating_add(1);
        b.mmap_refs = b.mmap_refs.saturating_add(1);
        Some(DumbMmapPin { card_id, handle: obj, pa: b.pa, size: b.size })
    }

    pub fn pin_mmap_owned(&mut self, card_id: u32, token: u64, h: u32) -> Option<DumbMmapPin> {
        let obj = self.handle_entry(card_id, token, h)?.obj;
        self.pin_mmap(card_id, obj)
    }

    pub fn unpin_mmap(&mut self, card_id: u32, obj: u32) -> Option<DumbBuf> {
        let idx = self.bufs.iter().position(|b| b.card_id == card_id && b.handle == obj)?;
        if self.bufs[idx].mmap_refs > 0 { self.bufs[idx].mmap_refs -= 1; }
        if self.bufs[idx].refcnt > 0 { self.bufs[idx].refcnt -= 1; }
        if self.bufs[idx].refcnt == 0 { Some(self.bufs.remove(idx)) } else { None }
    }

    /// Card removal: drop every framebuffer and handle; mapped objects stay
    /// until their last VMA unpins. Returns released objects and private
    /// scanout resources. # C: O(n)
    pub fn remove_card(&mut self, card_id: u32) -> (Vec<DumbBuf>, Vec<u32>) {
        let mut freed = Vec::new();
        let mut resources = Vec::new();
        let mut fb_idx = 0usize;
        while fb_idx < self.fbs.len() {
            if self.fbs[fb_idx].card_id != card_id { fb_idx += 1; continue; }
            let (objs, res) = self.retire_fb_at(fb_idx);
            if res != 0 { resources.push(res); }
            freed.extend(objs.into_iter().flatten());
        }
        self.handles.retain(|e| e.card_id != card_id);
        let mut idx = 0usize;
        while idx < self.bufs.len() {
            let b = &mut self.bufs[idx];
            if b.card_id != card_id { idx += 1; continue; }
            b.handle_count = 0;
            b.refcnt = b.mmap_refs;
            if b.refcnt == 0 { freed.push(self.bufs.remove(idx)); } else { idx += 1; }
        }
        (freed, resources)
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DumbMmapPin {
    pub card_id: u32,
    pub handle: u32,
    pub pa: u64,
    pub size: u64,
}
