//! A thread's TEB is built while sibling threads of the process map memory:
//! creation fails only on real address-space exhaustion, never because a
//! sibling's mapping was placed in the arena's range while it was filled,
//! and never takes a sibling's mapping down with it.
use super::*;
use alloc::sync::Arc;
use vmm::{VmaBacking, VmaFlags};
use core::sync::atomic::{AtomicBool, Ordering};

const CREATES: usize = 4000;

#[test]
fn teb_build_survives_sibling_mmaps_into_the_same_hole() {
    let as_ = AddressSpace::new(0x80000).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let sibling = {
        let (as_, stop) = (as_.clone(), stop.clone());
        std::thread::spawn(move || {
            let (mut maps, mut lost) = (0usize, 0usize);
            while !stop.load(Ordering::Acquire) {
                // The size a TEB takes: the top-down search hands it the hole a
                // TEB reservation would occupy.
                let Ok(at) = as_.mmap(None, THREAD_TEB_BYTES, VmaProt::READ | VmaProt::WRITE,
                    VmaFlags::PRIVATE, VmaBacking::Anonymous, false) else { continue; };
                std::thread::yield_now();
                if !as_.find_vma(at).is_some_and(|vma| vma.start <= at && matches!(vma.backing, VmaBacking::Anonymous)) { lost += 1; continue; }
                crate::nt_unmap::unmap_range(&as_, at, THREAD_TEB_BYTES).unwrap();
                maps += 1;
            }
            (maps, lost)
        })
    };
    let mut refused = 0usize;
    for tid in 0..CREATES {
        match build_thread_teb(7, tid as u32 + 9, 0x7000_0000, &as_) {
            Ok(teb) => assert!(unmap_thread_teb(teb, &as_), "a built TEB was unmapped by another owner"),
            Err(_) => refused += 1,
        }
    }
    stop.store(true, Ordering::Release);
    let (maps, lost) = sibling.join().unwrap();
    assert!(maps > 0, "sibling never mapped");
    assert_eq!((refused, lost), (0, 0), "TEB refused, or a sibling mapping removed, while the sibling mapped memory");
}
