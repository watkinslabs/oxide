//! Remote address-space access for another task: process_vm_readv/writev,
//! ptrace PEEK/POKE and /proc/PID/mem. Each page is copied through the one
//! foreign walker; a page the walker cannot follow is faulted in once,
//! when the mapping admits the access and its protection permits the fault,
//! and the walk retried. The first page that still fails ends the transfer.

use super::*;

const PAGE_MASK: u64 = hal::PAGE_SIZE_BYTES - 1;

/// Fault `va`'s page into `target` for `acc`, under the same admission the
/// walker applies. # C: O(fault)
fn fault_in(target: &AddressSpace, va: u64, acc: vmm::RemoteAccess) -> bool {
    let Some(page) = UserVirtAddr::new(va & !PAGE_MASK) else { return false; };
    let access = if acc.write { FaultAccess::Write } else { FaultAccess::Read };
    let admitted = target.with_mapping_pte(page, |vma|
        vma.remote_access_permits(acc) && vma.prot.permits(access)) == Some(true);
    admitted && super::prefault_user_range_with_access(target, page.as_u64(), hal::PAGE_SIZE_BYTES, access).is_ok()
}

/// Page-by-page transfer; `step(at, va, len)` copies one in-page chunk.
fn transfer(target: &AddressSpace, va: u64, len: usize, acc: vmm::RemoteAccess,
            mut step: impl FnMut(usize, u64, usize) -> usize) -> usize {
    let mut done = 0usize;
    while done < len {
        let Some(cur) = va.checked_add(done as u64) else { break; };
        let count = ((hal::PAGE_SIZE_BYTES - (cur & PAGE_MASK)) as usize).min(len - done);
        let mut n = step(done, cur, count);
        if n < count && fault_in(target, cur + n as u64, acc) {
            n += step(done + n, cur + n as u64, count - n);
        }
        done += n;
        if n < count { break; }
    }
    done
}

/// Read `dst.len()` bytes at `va` of `target`; returns bytes copied.
/// `force`: debugger read right (ptrace, /proc/PID/mem).
/// # Ctx: process; # Sleeps: yes (fault-in)
/// # C: O(pages + faults)
pub fn access_remote_read(target: &AddressSpace, va: u64, dst: &mut [u8], force: bool) -> usize {
    let acc = if force { vmm::RemoteAccess::FORCE_READ } else { vmm::RemoteAccess::READ };
    transfer(target, va, dst.len(), acc, |at, cur, n| {
        // SAFETY: caller pins `target` by Arc; dst[at..at+n] is a distinct kernel buffer.
        unsafe { super::read_foreign_user(target, cur, &mut dst[at..at + n], force) }
    })
}

/// Write `src` at `va` of `target`; returns bytes copied.
/// # Ctx: process; # Sleeps: yes (fault-in)
/// # C: O(pages + faults)
pub fn access_remote_write(target: &AddressSpace, va: u64, src: &[u8], force: bool) -> usize {
    let acc = if force { vmm::RemoteAccess::FORCE_WRITE } else { vmm::RemoteAccess::WRITE };
    transfer(target, va, src.len(), acc, |at, cur, n| {
        // SAFETY: caller pins `target` by Arc; src[at..at+n] is a distinct kernel buffer.
        unsafe { super::write_foreign_user(target, cur, &src[at..at + n], force) }
    })
}
