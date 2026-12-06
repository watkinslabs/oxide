use super::*;
use crate::PhysCacheMode;
use hal::UserVirtAddr;

const BASE: u64 = 0x7f00_0000_0000;
const LEN: u64 = 0x4000;

fn vma(prot: VmaProt, may: VmaProt, flags: VmaFlags, backing: VmaBacking) -> Vma {
    let s = UserVirtAddr::new(BASE).unwrap();
    let e = UserVirtAddr::new(BASE + LEN).unwrap();
    Vma::new_with_may(s, e, prot, may, flags, backing)
}

fn rw() -> VmaProt { VmaProt::READ | VmaProt::WRITE }

/// A raw-PFN device mapping (GPU BAR, framebuffer) is refused for every
/// access kind, forced or not: its frames have no page descriptors.
#[test]
fn pfnmap_refused_for_every_access() {
    let v = vma(rw(), rw(), VmaFlags::SHARED,
        VmaBacking::PhysRange { base_pa: 0xc0_4000_0000, cache: PhysCacheMode::WriteCombine });
    for acc in [RemoteAccess::READ, RemoteAccess::WRITE, RemoteAccess::FORCE_READ, RemoteAccess::FORCE_WRITE] {
        assert!(!v.remote_access_permits(acc), "PFNMAP admitted for {:?}", acc);
    }
}

#[test]
fn anon_rw_admits_all() {
    let v = vma(rw(), rw(), VmaFlags::PRIVATE | VmaFlags::ANONYMOUS, VmaBacking::Anonymous);
    for acc in [RemoteAccess::READ, RemoteAccess::WRITE, RemoteAccess::FORCE_READ, RemoteAccess::FORCE_WRITE] {
        assert!(v.remote_access_permits(acc));
    }
}

#[test]
fn secretmem_refused() {
    let v = vma(rw(), rw(), VmaFlags::SHARED | VmaFlags::SECRETMEM, VmaBacking::Anonymous);
    assert!(!v.remote_access_permits(RemoteAccess::FORCE_READ));
}

/// PROT_NONE: plain read faults; forced read succeeds while MAY_READ holds.
#[test]
fn prot_none_needs_force_and_mayread() {
    let v = vma(VmaProt::empty(), rw(), VmaFlags::PRIVATE | VmaFlags::ANONYMOUS, VmaBacking::Anonymous);
    assert!(!v.remote_access_permits(RemoteAccess::READ));
    assert!(v.remote_access_permits(RemoteAccess::FORCE_READ));
    let no_may = vma(VmaProt::empty(), VmaProt::empty(), VmaFlags::PRIVATE, VmaBacking::Anonymous);
    assert!(!no_may.remote_access_permits(RemoteAccess::FORCE_READ));
}

/// Read-only text: forced write only for a private MAY_WRITE mapping.
#[test]
fn forced_write_needs_cow_mapping() {
    let text = vma(VmaProt::READ | VmaProt::EXEC, VmaProt::all(), VmaFlags::PRIVATE, VmaBacking::Anonymous);
    assert!(!text.remote_access_permits(RemoteAccess::WRITE));
    assert!(text.remote_access_permits(RemoteAccess::FORCE_WRITE));
    let shared = vma(VmaProt::READ, VmaProt::all(), VmaFlags::SHARED, VmaBacking::Anonymous);
    assert!(!shared.remote_access_permits(RemoteAccess::FORCE_WRITE));
    let nomay = vma(VmaProt::READ, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous);
    assert!(!nomay.remote_access_permits(RemoteAccess::FORCE_WRITE));
}
