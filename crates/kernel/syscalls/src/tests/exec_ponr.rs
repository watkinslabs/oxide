use super::*;

/// An in-memory file read in chunks of at most `chunk` bytes.
fn reader(file: &[u8], chunk: usize) -> impl FnMut(u64, &mut [u8]) -> Result<usize, ()> + '_ {
    move |off, buf| {
        let rest = file.get(off as usize..).unwrap_or(&[]);
        let n = rest.len().min(buf.len()).min(chunk);
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
}

#[test]
fn before_the_point_of_no_return_a_failure_returns_its_errno() {
    assert!(!fails_fatally(false, false));
    assert!(!fails_fatally(false, true));
}

#[test]
fn past_the_point_of_no_return_a_failure_is_a_fatal_sigsegv() {
    assert!(fails_fatally(true, false));
}

#[test]
fn a_pending_fatal_signal_needs_no_sigsegv() {
    assert!(!fails_fatally(true, true));
}

#[test]
fn an_image_is_read_whole_across_short_reads() {
    let file: alloc::vec::Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    assert_eq!(read_image(file.len() as u64, reader(&file, 4096)).unwrap(), file);
    assert_eq!(read_image(file.len() as u64, reader(&file, 7)).unwrap(), file);
}

#[test]
fn an_image_that_shrank_is_truncated_at_end_of_file() {
    let file = [1u8, 2, 3];
    assert_eq!(read_image(10, reader(&file, 4096)).unwrap(), file);
}

/// The failure KI-2310 recorded: an image larger than free memory. A 1 EiB
/// size is a real allocation the host cannot satisfy; the read must answer
/// ENOMEM (exec fails before its point of no return) without touching the
/// file, never abort in the allocator.
#[test]
fn an_image_larger_than_memory_is_enomem_not_an_abort() {
    let mut reads = 0;
    let got = read_image(1 << 60, |_, _| { reads += 1; Ok(0) });
    assert_eq!(got, Err(Errno::Enomem));
    assert_eq!(reads, 0);
}

#[test]
fn a_failed_read_is_eio() {
    assert_eq!(read_image(8, |_, _| Err(())), Err(Errno::Eio));
}
