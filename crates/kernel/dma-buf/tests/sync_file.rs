//! sync_file: derived names, FILE_INFO admission and status folding, poll.


use dma_buf::sync_file::{create_file, derived_name, file_info, name_bytes, sync_file_of};
use dma_buf::uapi::SyncFileInfo;
use dma_buf::{array_create, context_alloc, DmaFence};
use syscall::errno::Errno;

fn text(b: &[u8; 32]) -> &str { std::str::from_utf8(&b[..b.iter().position(|c| *c == 0).unwrap()]).unwrap() }

#[test]
fn derived_name_is_driver_timeline_context_seqno() {
    let f = DmaFence::new(5, 7, "virtio_gpu", "controlq");
    assert_eq!(text(&derived_name(&f)), "virtio_gpu-controlq5-7");
    let g = DmaFence::new(3, u64::MAX, "d", "t");
    assert_eq!(text(&derived_name(&g)), "d-t3--1", "the seqno prints signed");
}

#[test]
fn names_truncate_to_31_bytes_plus_nul() {
    let n = name_bytes(&[b'x'; 40]);
    assert_eq!(n[30], b'x');
    assert_eq!(n[31], 0);
}

#[test]
fn file_info_counts_and_folds_leaf_status() {
    let (a, b) = (DmaFence::new(context_alloc(1), 1, "d", "a"), DmaFence::new(context_alloc(1), 1, "d", "b"));
    let arr = array_create(vec![a.clone(), b.clone()], context_alloc(1), 1);
    let file = create_file(arr, name_bytes(b"merged"));
    let sf = sync_file_of(&file).unwrap();
    let (reply, recs) = file_info(sf, SyncFileInfo::default()).unwrap();
    assert_eq!((reply.num_fences, reply.status, recs.len()), (2, 0, 0));
    assert_eq!(text(&reply.name), "merged");
    let small = SyncFileInfo { num_fences: 1, ..Default::default() };
    assert_eq!(file_info(sf, small).err(), Some(Errno::Einval));
    let flagged = SyncFileInfo { flags: 1, ..Default::default() };
    assert_eq!(file_info(sf, flagged).err(), Some(Errno::Einval));
    a.signal_timestamp(9);
    let full = SyncFileInfo { num_fences: 2, ..Default::default() };
    let (reply, recs) = file_info(sf, full).unwrap();
    assert_eq!(reply.status, 0, "a pending leaf keeps the file pending");
    assert_eq!((recs[0].status, recs[0].timestamp_ns, recs[1].status), (1, 9, 0));
    assert_eq!(text(&recs[0].obj_name), "a");
    b.set_error(-5);
    b.signal();
    let (reply, _) = file_info(sf, full).unwrap();
    assert_eq!(reply.status, -5);
}

#[test]
fn poll_reports_pollin_once_signaled() {
    let f = DmaFence::new(context_alloc(1), 1, "d", "t");
    let file = create_file(f.clone(), [0; 32]);
    let ops = file.inode().i_fop();
    assert_eq!(ops.poll_open_file(&file) & vfs::POLL_IN, 0);
    f.signal();
    assert_ne!(ops.poll_open_file(&file) & vfs::POLL_IN, 0);
}
