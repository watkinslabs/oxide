// Hosted page tables and page cache for image views: the production fault
// arms run against a file whose every page is resident in one cache frame, as
// the section's own read of the file leaves it, and against per-root leaves.

use alloc::{sync::Arc, vec::Vec};
use core::cell::RefCell;
use std::collections::HashMap;
use std::sync::Mutex;
use hal::{MmuOps, Pa, PageFlags, PageSize, UserVirtAddr, Va};
use vmm::{AddressSpace, FaultAccess, FaultKind, FileBacking, FileBackingError, SharedFrame};

pub const PG: u64 = 4096;

std::thread_local! {
    static ROOTS: RefCell<HashMap<u64, HashMap<u64, (u64, u64)>>> = RefCell::new(HashMap::new());
    static ACTIVE: RefCell<u64> = const { RefCell::new(0) };
    static RC: RefCell<HashMap<u64, i64>> = RefCell::new(HashMap::new());
}

fn fresh_pa() -> u64 {
    use std::alloc::{alloc_zeroed, Layout};
    // SAFETY: non-zero 4 KiB layout; alloc_zeroed returns an aligned zeroed block, leaked for the test.
    (unsafe { alloc_zeroed(Layout::from_size_align(PG as usize, PG as usize).unwrap()) }) as u64
}
fn rc_inc(pa: u64) { RC.with(|r| *r.borrow_mut().entry(pa).or_insert(0) += 1); }
fn rc_dec(pa: u64) { RC.with(|r| *r.borrow_mut().entry(pa).or_insert(0) -= 1); }
fn rc_get(pa: u64) -> u32 { RC.with(|r| r.borrow().get(&pa).copied().unwrap_or(0).max(0) as u32) }

pub struct Mmu;
impl MmuOps for Mmu {
    unsafe fn map(va: Va, pa: Pa, flags: PageFlags, _size: PageSize) -> Option<Pa> {
        let root = ACTIVE.with(|a| *a.borrow());
        ROOTS.with(|r| r.borrow_mut().entry(root).or_default().insert(va.0, (pa.0, flags.bits()))
            .filter(|(old, _)| (old >> 12) != (pa.0 >> 12)).map(|(old, _)| Pa(old)))
    }
    unsafe fn unmap(va: Va, _size: PageSize) {
        let root = ACTIVE.with(|a| *a.borrow());
        ROOTS.with(|r| { if let Some(m) = r.borrow_mut().get_mut(&root) { m.remove(&va.0); } });
    }
    fn translate(va: Va) -> Option<(Pa, PageFlags)> {
        let root = ACTIVE.with(|a| *a.borrow());
        ROOTS.with(|r| r.borrow().get(&root).and_then(|m| m.get(&va.0)).map(|(pa, f)| (Pa(*pa), PageFlags::from_bits_truncate(*f))))
    }
    unsafe fn flush_va(_va: Va) {}
    fn flush_all_local() {}
    unsafe fn map_at(root: u64, va: Va, pa: Pa, flags: PageFlags, _size: PageSize, _spare: &mut Option<u64>)
        -> Result<(), hal::pt_walker::WalkErr> {
        ROOTS.with(|r| {
            let mut roots = r.borrow_mut();
            let leaves = roots.entry(root).or_default();
            if leaves.get(&va.0).is_some_and(|(old, _)| *old != pa.0) { return Err(hal::pt_walker::WalkErr::AlreadyMapped); }
            leaves.insert(va.0, (pa.0, flags.bits()));
            Ok(())
        })
    }
    unsafe fn activate(root: u64) { ACTIVE.with(|a| *a.borrow_mut() = root); }
}

/// A file whose pages are all resident: one cache frame per page, filled with
/// the file's bytes. Private reads may map those frames; writes must copy.
pub struct CacheFile { bytes: Vec<u8>, frames: Mutex<HashMap<u64, u64>> }
impl CacheFile {
    pub fn new(blob: &[u8]) -> Arc<dyn FileBacking> { Self::shared(blob) }
    pub fn shared(blob: &[u8]) -> Arc<CacheFile> { Arc::new(Self { bytes: blob.to_vec(), frames: Mutex::new(HashMap::new()) }) }
    /// The cache frame holding the file page at `off`. # C: O(1)
    pub fn frame(&self, off: u64) -> u64 {
        *self.frames.lock().unwrap().entry(off & !(PG - 1)).or_insert_with(|| {
            let pa = fresh_pa();
            let from = (off & !(PG - 1)) as usize;
            let src = self.bytes.get(from..).unwrap_or(&[]);
            let n = src.len().min(PG as usize);
            // SAFETY: pa is a fresh 4 KiB host frame and src holds n <= 4096 readable bytes.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), pa as *mut u8, n); }
            pa
        })
    }
    /// The file's own bytes. # C: O(1)
    pub fn bytes(&self) -> &[u8] { &self.bytes }
}
impl FileBacking for CacheFile {
    fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<usize, FileBackingError> {
        let src = self.bytes.get(off as usize..).unwrap_or(&[]);
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
    fn size_hint(&self) -> u64 { self.bytes.len() as u64 }
    fn fault_around_frame(&self, off: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        if off >= self.bytes.len() as u64 { return Ok(None); }
        Ok(Some(SharedFrame { pa: self.frame(off), map_ref_held: false }))
    }
}

/// Take one fault at `va` in `as_` (page tables rooted at `as_`'s root). # C: O(fault)
pub fn fault(as_: &AddressSpace, va: u64, access: FaultAccess) {
    // SAFETY: hosted Mmu over host frames (hhdm 0 is identity); the root is activated first.
    unsafe {
        Mmu::activate(as_.root_pa());
        let kind = if matches!(access, FaultAccess::Write) && Mmu::translate(Va(va & !(PG - 1))).is_some()
            { FaultKind::Protection { access } } else { FaultKind::NotPresent { access } };
        as_.handle_page_fault_cow_rmap::<Mmu, _, _, _, _, _, _, _, _, _>(
            UserVirtAddr::new(va).unwrap(), kind, 0, false,
            || Some(fresh_pa()), rc_get, rc_dec, |_pa, _owner, _index| {}, rc_inc, |_pa| false,
            || Ok(()), || {}, |_pa| {},
        ).expect("fault");
    }
}

/// The frame mapped at `va`, read-faulting it in first. # C: O(fault)
pub fn frame_at(as_: &AddressSpace, va: u64) -> u64 {
    // SAFETY: hosted Mmu; activating a root only selects which leaf map translate reads.
    unsafe { Mmu::activate(as_.root_pa()); }
    if Mmu::translate(Va(va & !(PG - 1))).is_none() { fault(as_, va, FaultAccess::Read); }
    Mmu::translate(Va(va & !(PG - 1))).expect("mapped").0 .0 & !(PG - 1)
}

/// Whether the leaf at `va` admits a store. # C: O(1)
pub fn writable_at(as_: &AddressSpace, va: u64) -> bool {
    // SAFETY: hosted Mmu; activating a root only selects which leaf map translate reads.
    unsafe { Mmu::activate(as_.root_pa()); }
    Mmu::translate(Va(va & !(PG - 1))).expect("mapped").1.contains(PageFlags::WRITE)
}

/// Read `len` bytes of a view through its mapped frames. # C: O(len)
pub fn read_view(as_: &AddressSpace, base: UserVirtAddr, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut at = 0usize;
    while at < len {
        let pa = frame_at(as_, base.as_u64() + at as u64);
        let n = (len - at).min(PG as usize);
        // SAFETY: pa is a live 4 KiB host frame mapped at this page; n <= 4096.
        out.extend_from_slice(unsafe { core::slice::from_raw_parts(pa as *const u8, n) });
        at += n;
    }
    out
}

/// Store `bytes` at `va` as user code would: a write fault, then the store. # C: O(fault)
pub fn store(as_: &AddressSpace, va: u64, bytes: &[u8]) {
    if !(frame_at(as_, va) != 0 && writable_at(as_, va)) { fault(as_, va, FaultAccess::Write); }
    let pa = frame_at(as_, va) + (va & (PG - 1));
    // SAFETY: the leaf at va is writable and maps a live host frame; bytes stay inside the page.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), pa as *mut u8, bytes.len()); }
}

/// The bytes of one cache or mapped frame. # C: O(1)
pub fn cache_bytes(pa: u64) -> &'static [u8] {
    // SAFETY: cache frames are leaked 4 KiB host allocations that live for the test process.
    unsafe { core::slice::from_raw_parts(pa as *const u8, PG as usize) }
}
