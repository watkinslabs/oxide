//! Remote-access VMA admission: the per-mapping half of a page walk that
//! another task (process_vm_readv/writev, ptrace PEEK/POKE, /proc/PID/mem,
//! NT cross-process memory) performs on this address space.

use crate::vma::{Vma, VmaBacking, VmaFlags, VmaProt};

/// Which remote access a walker performs. `force` is the debugger right to
/// read a mapping without `PROT_READ` (needs `VM_MAYREAD`) or write a private
/// mapping without `PROT_WRITE` (needs a copy-on-write mapping).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RemoteAccess { pub write: bool, pub force: bool }

impl RemoteAccess {
    /// process_vm_readv: plain read, VMA must be readable.
    pub const READ: Self = Self { write: false, force: false };
    /// process_vm_writev / completion writes: plain write.
    pub const WRITE: Self = Self { write: true, force: false };
    /// ptrace PEEK, /proc/PID/mem read, NT cross-process read.
    pub const FORCE_READ: Self = Self { write: false, force: true };
    /// ptrace POKE, /proc/PID/mem write, exec argument stack, NT write.
    pub const FORCE_WRITE: Self = Self { write: true, force: true };
}

impl Vma {
    /// Whether a remote walker may follow pages of this mapping at all.
    ///
    /// Order is the contract: an I/O or raw-PFN mapping (`PhysRange`) has no
    /// page descriptors and always faults first; secret memory is never
    /// reachable; then the write or read permission ladder, where `force`
    /// widens a write only to a private copy-on-write mapping
    /// (`MAY_WRITE` without `SHARED`) and a read only to `MAY_READ`.
    /// # C: O(1)
    pub fn remote_access_permits(&self, acc: RemoteAccess) -> bool {
        if matches!(self.backing, VmaBacking::PhysRange { .. }) { return false; }
        if self.flags.contains(VmaFlags::SECRETMEM) { return false; }
        if acc.write {
            if self.prot.contains(VmaProt::WRITE) { return true; }
            return acc.force && self.is_cow_mapping();
        }
        if self.prot.contains(VmaProt::READ) { return true; }
        acc.force && self.may_prot.contains(VmaProt::READ)
    }

    /// Private mapping that may become writable: writes break sharing.
    /// # C: O(1)
    pub fn is_cow_mapping(&self) -> bool {
        !self.flags.contains(VmaFlags::SHARED) && self.may_prot.contains(VmaProt::WRITE)
    }
}

#[cfg(test)]
#[path = "tests/gup.rs"]
mod tests;
