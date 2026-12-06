use super::*;

fn facts(task_found: bool, has_mm: bool, owns_mm: bool, may_attach: bool) -> MemOpenFacts {
    MemOpenFacts { task_found, has_mm, owns_mm, may_attach }
}

#[test]
fn open_order_esrch_before_eacces() {
    assert_eq!(mem_open_verdict(&facts(false, false, false, false)), Err(VfsError::Esrch));
    assert_eq!(mem_open_verdict(&facts(true, false, false, false)), Err(VfsError::Esrch), "kthread/no mm");
    assert_eq!(mem_open_verdict(&facts(true, true, false, false)), Err(VfsError::Eacces));
    assert_eq!(mem_open_verdict(&facts(true, true, true, false)), Ok(()), "own mm needs no ptrace check");
    assert_eq!(mem_open_verdict(&facts(true, true, false, true)), Ok(()));
}

/// Nothing readable at the start: EIO, not 0 and not EFAULT.
#[test]
fn unreadable_first_chunk_is_eio() {
    assert_eq!(mem_rw(true, 0x1000, 64, |_, _, _| 0), Err(VfsError::Eio));
}

/// A device range or hole after some bytes: the bytes done, no error.
#[test]
fn partial_transfer_reports_bytes_done() {
    let r = mem_rw(true, 0x7000_0000_0f00, 3 * MEM_CHUNK, |addr, _, n| {
        if addr < 0x7000_0000_1000 { n.min(0x100) } else if addr < 0x7000_0000_2000 { n } else { 0 }
    });
    assert_eq!(r, Ok(0x100 + MEM_CHUNK));
}

#[test]
fn chunks_are_page_sized_and_contiguous() {
    let mut seen = alloc::vec::Vec::new();
    let r = mem_rw(true, 0x5000, 2 * MEM_CHUNK + 10, |addr, at, n| { seen.push((addr, at, n)); n });
    assert_eq!(r, Ok(2 * MEM_CHUNK + 10));
    assert_eq!(seen, [(0x5000, 0, MEM_CHUNK), (0x6000, MEM_CHUNK, MEM_CHUNK), (0x7000, 2 * MEM_CHUNK, 10)]);
}

/// An address space without users (exited/exec'd target) reads as EOF.
#[test]
fn dead_mm_reads_zero() {
    assert_eq!(mem_rw(false, 0x1000, 64, |_, _, n| n), Ok(0));
}

#[test]
fn lseek_set_cur_only_unsigned() {
    assert_eq!(mem_lseek(0, SeekFrom::Start, 0x7fff_0000), Ok(0x7fff_0000));
    assert_eq!(mem_lseek(0x1000, SeekFrom::Current, 0x10), Ok(0x1010));
    assert_eq!(mem_lseek(0, SeekFrom::Start, -1), Ok(u64::MAX), "unsigned offsets");
    assert_eq!(mem_lseek(0, SeekFrom::End, 0), Err(VfsError::Einval));
}
