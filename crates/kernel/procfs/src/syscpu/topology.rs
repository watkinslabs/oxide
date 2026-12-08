// `/sys/devices/system/cpu/cpuN/topology` (Linux `topology_attr_group`):
// attribute bodies from `topology_render` over the arch topology owner.
//
// Module manifest:
// - `x86` / `arm`: the arch reader (`FILES`, `topo`), selected by target.

#[cfg(target_arch = "x86_64")] mod x86;
#[cfg(target_arch = "x86_64")] use x86 as arch;
#[cfg(target_arch = "aarch64")] mod arm;
#[cfg(target_arch = "aarch64")] use arm as arch;

use alloc::sync::Arc;
use vfs::{mk_mode, DirContext, FileOps, FileType, Ino, Inode, InodeBuilder, InodeOps, InodeRef, KResult, VfsError};

/// `cpu`'s topology from the arch owner (also `/proc/cpuinfo`'s core lines). # C: O(MAX_CPUS)
pub fn cpu_topo(cpu: usize) -> crate::topology_render::CpuTopo { arch::topo(cpu) }

/// `i_private` for a `cpuN/topology` directory. # C: O(1)
pub struct SysCpuTopologyInode { c: usize }

struct SysCpuTopologyOps;
impl InodeOps for SysCpuTopologyOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<SysCpuTopologyInode>().ok_or(VfsError::Einval)?;
        let body = crate::topology_render::attr(&arch::topo(d.c), arch::FILES, name, super::ncpu() as u32)
            .ok_or(VfsError::Enoent)?;
        Ok(vfs::InodeHold::adopt(crate::dyn_file::make_owned_file(crate::ids::CPU_TOPOLOGY_ATTR + d.c as Ino, body)))
    }
}
impl FileOps for SysCpuTopologyOps {
    /// kernfs / procfs attributes always install a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    /// # C: O(N log N)
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let names = crate::readdir::typed(arch::FILES, FileType::Regular);
        crate::readdir::emit_resolved(names, |n| inode.lookup(n).ok().map(|i| i.ino()), ctx)
    }
}

/// `/sys/devices/system/cpu/cpuN/topology` dir inode. # C: O(1)
pub fn make_syscpu_topology(c: usize) -> InodeRef {
    InodeBuilder::new(crate::ids::CPU_TOPOLOGY_DIR + c as Ino, mk_mode(FileType::Directory, super::SYSCPU_DIR_MODE),
                      Arc::new(SysCpuTopologyOps), Arc::new(SysCpuTopologyOps))
        .private(Arc::new(SysCpuTopologyInode { c }))
        .build()
}
