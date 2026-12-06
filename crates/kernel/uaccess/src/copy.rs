use syscall::errno::Errno;

use crate::access_ok;

/// Raw copy from user, returning the number of bytes not copied. # C: O(len + page faults)
pub unsafe fn raw_copy_from_user(dst: *mut u8, src: u64, len: usize) -> usize {
    if !access_ok(src, len) { return len; }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: caller owns dst; selected HAL routine recovers user faults through the exception table.
        unsafe { hal_x86_64::raw_copy_from_user(dst, src as *const u8, len) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: caller owns dst; selected HAL routine recovers user faults through the exception table.
        unsafe { hal_aarch64::raw_copy_from_user(dst, src as *const u8, len) }
    }
}

/// Raw copy to user, returning the number of bytes not copied. # C: O(len + page faults)
pub unsafe fn raw_copy_to_user(dst: u64, src: *const u8, len: usize) -> usize {
    if !access_ok(dst, len) { return len; }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: caller owns src; selected HAL routine recovers user faults through the exception table.
        unsafe { hal_x86_64::raw_copy_to_user(dst as *mut u8, src, len) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: caller owns src; selected HAL routine recovers user faults through the exception table.
        unsafe { hal_aarch64::raw_copy_to_user(dst as *mut u8, src, len) }
    }
}

/// Copy from user, zeroing the uncopied destination tail on fault. # C: O(len + page faults)
pub fn copy_from_user(dst: &mut [u8], src: u64) -> Result<(), Errno> {
    // SAFETY: dst is live and writable for its full length.
    let left = unsafe { raw_copy_from_user(dst.as_mut_ptr(), src, dst.len()) };
    if left == 0 { return Ok(()); }
    let copied = dst.len() - left;
    dst[copied..].fill(0);
    Err(Errno::Efault)
}

/// Copy `len` user bytes into a new kernel buffer that is never zero-filled
/// first: the copy writes every byte the buffer exposes (the reference's
/// `copy_from_user` into a fresh allocation). EFAULT on any uncopied byte,
/// ENOMEM when the buffer cannot be reserved. # C: O(len + page faults)
pub fn copy_from_user_vec(src: u64, len: usize) -> Result<alloc::vec::Vec<u8>, Errno> {
    let mut out = alloc::vec::Vec::new();
    out.try_reserve_exact(len).map_err(|_| Errno::Enomem)?;
    // SAFETY: `out` owns `len` bytes of reserved capacity; the raw copy writes
    // at most that many and reports how many it could not.
    let left = unsafe { raw_copy_from_user(out.as_mut_ptr(), src, len) };
    if left != 0 { return Err(Errno::Efault); }
    // SAFETY: the copy above initialised all `len` reserved bytes.
    unsafe { out.set_len(len); }
    Ok(out)
}

/// Copy to user, returning EFAULT for any uncopied suffix. # C: O(len + page faults)
pub fn copy_to_user(dst: u64, src: &[u8]) -> Result<(), Errno> {
    // SAFETY: src is live and readable for its full length.
    let left = unsafe { raw_copy_to_user(dst, src.as_ptr(), src.len()) };
    if left == 0 { Ok(()) } else { Err(Errno::Efault) }
}

#[cfg(target_arch = "x86_64")]
fn fault_cpu() -> usize {
    use hal::CpuOps;
    hal_x86_64::X86CpuOps::current_cpu() as usize
}

#[cfg(target_arch = "aarch64")]
fn fault_cpu() -> usize {
    use hal::CpuOps;
    hal_aarch64::ArmCpuOps::current_cpu() as usize
}

/// Copy a resident user prefix without resolving a page fault. Returns the
/// number of bytes copied; a short result asks the caller to drop its locks,
/// fault in the uncopied range, and retry. # C: O(len)
pub fn copy_from_user_atomic(dst: &mut [u8], src: u64) -> usize {
    let _atomic = hal::fault_reentry::disable_usercopy_faults(fault_cpu);
    // SAFETY: dst is live and writable; the guard makes a user fault recover
    // through the raw copy's exception-table fixup rather than the VM resolver.
    dst.len() - unsafe { raw_copy_from_user(dst.as_mut_ptr(), src, dst.len()) }
}

/// Copy a resident prefix to user memory without resolving a page fault.
/// Returns the copied prefix so callers can release backend locks, fault in the
/// destination, and retry. # C: O(len)
pub fn copy_to_user_atomic(dst: u64, src: &[u8]) -> usize {
    let _atomic = hal::fault_reentry::disable_usercopy_faults(fault_cpu);
    // SAFETY: src is live and readable; the guard sends a user fault through
    // the raw copy's exception-table fixup instead of the VM resolver.
    src.len() - unsafe { raw_copy_to_user(dst, src.as_ptr(), src.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec_copy_holds_exactly_the_source_bytes() {
        let src: alloc::vec::Vec<u8> = (0..40_000u32).map(|i| (i * 7) as u8).collect();
        assert_eq!(copy_from_user_vec(src.as_ptr() as u64, src.len()).unwrap(), src);
        assert_eq!(copy_from_user_vec(src.as_ptr() as u64, 0).unwrap(), alloc::vec::Vec::<u8>::new());
    }

    #[test]
    fn vec_copy_of_a_kernel_address_is_efault() {
        assert_eq!(copy_from_user_vec(0xffff_8000_0000_0000, 16), Err(Errno::Efault));
    }
}
