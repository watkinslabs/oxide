// Exercise the encoder with a destination that can apply backpressure or stop.

use super::{fixture, reader::Image};
use crate::coredump::elf::{emit_core_image, CoreArch, CoreImageInput, CoreSegment, CORE_PAGE_SIZE};
use crate::coredump::stream::{Chunk, Delivery, Sink};

const PAGE: usize = CORE_PAGE_SIZE as usize;

fn with_mapping(size: u64, f: impl FnOnce(&CoreImageInput<'_>)) {
    let arch = CoreArch::Aarch64;
    let regs = fixture::regs(arch, 0);
    let threads = [fixture::thread(fixture::TID_MAIN, &regs, None)];
    let segs = [CoreSegment { start: 0, end: size.next_multiple_of(CORE_PAGE_SIZE), dump_size: size,
        prot: super::super::SEG_READ, file: None }];
    f(&CoreImageInput { arch, identity: fixture::identity(), threads: &threads, segments: &segs,
        auxv: &[], siginfo: None });
}

#[derive(Default)]
struct Sparse {
    pos: usize,
    eof: usize,
    charged: usize,
    skips: alloc::vec::Vec<usize>,
    writes: alloc::vec::Vec<(usize, usize)>,
}

impl Sink for Sparse {
    fn write(&mut self, bytes: &[u8]) -> Chunk {
        assert!(bytes.len() <= PAGE);
        self.writes.push((self.pos, bytes.len()));
        self.pos += bytes.len();
        self.eof = self.eof.max(self.pos);
        self.charged += bytes.len();
        Chunk::Took(bytes.len())
    }
    fn seek_forward(&mut self, n: u64) -> Option<bool> {
        self.skips.push(n as usize);
        self.pos += n as usize;
        Some(true)
    }
}

#[test]
fn large_mapping_streams_before_page_lookup_and_limit_applies_to_each_page() {
    let size = 1u64 << 60;
    with_mapping(size, |input| {
        let mut metadata = alloc::vec::Vec::new();
        let nbytes = core::cell::Cell::new(0usize);
        let mut reads = 0;
        let mut mem = |va: u64, dst: &mut [u8]| {
            // Alignment remains a pending hole until a present page is written.
            assert!(nbytes.get() > 0);
            assert_eq!(dst.len(), PAGE);
            assert_eq!(va, (reads * PAGE) as u64);
            reads += 1;
            dst.fill(reads as u8);
            dst.len()
        };
        let mut sink = |bytes: &[u8]| {
            assert!(bytes.len() <= PAGE);
            if nbytes.get() < PAGE { metadata.extend_from_slice(bytes); }
            nbytes.set(nbytes.get() + bytes.len());
            Chunk::Took(bytes.len())
        };
        let d = emit_core_image(input, &mut mem, (3 * PAGE + 1) as u64, &mut sink, &mut || false).unwrap();
        assert_eq!(reads, 3, "must look up the refused page because a hole is free to a seekable sink");
        assert_eq!(Image::new(&metadata).phdr(1).filesz, size);
        assert_eq!(d, Delivery { complete: false, written: 3 * PAGE });
    });
}

#[test]
fn short_backend_write_stops_without_retry_or_charging_the_failed_record() {
    with_mapping(1u64 << 60, |input| {
        let mut reads = 0;
        let mut mem = |_: u64, dst: &mut [u8]| { reads += 1; dst.fill(1); dst.len() };
        let mut accepted = 0;
        let mut sink = |bytes: &[u8]| {
            assert!(accepted <= PAGE);
            let n = if accepted == PAGE { 17 } else { bytes.len() };
            accepted += n;
            Chunk::Took(n)
        };
        let d = emit_core_image(input, &mut mem, u64::MAX, &mut sink, &mut || false).unwrap();
        assert_eq!(accepted, PAGE + 17);
        assert_eq!(d, Delivery { complete: false, written: PAGE });
        assert_eq!(reads, 1);
    });
}

#[test]
fn internal_and_trailing_holes_seek_then_extend_file_with_one_byte() {
    with_mapping((8 * PAGE) as u64, |input| {
        let mut mem = |va: u64, dst: &mut [u8]| {
            if va != (4 * PAGE) as u64 { return 0 }
            // A resident page containing zeros is still a charged write.
            dst.fill(0);
            dst.len()
        };
        let mut file = Sparse::default();
        let d = emit_core_image(input, &mut mem, (2 * PAGE) as u64, &mut file, &mut || false).unwrap();
        assert!(d.complete);
        assert_eq!(file.eof, 9 * PAGE);
        assert_eq!(d.written, file.charged);
        assert!(file.charged < 2 * PAGE);
        assert!(file.writes.contains(&(5 * PAGE, PAGE)));
        assert_eq!(file.writes.last(), Some(&(9 * PAGE - 1, 1)));
        assert!(file.skips.contains(&(3 * PAGE - 1)));
    });
}

#[test]
fn absent_pages_reach_stream_collectors_as_zeros() {
    with_mapping((4 * PAGE) as u64, |input| {
        let mut bytes = alloc::vec::Vec::new();
        let mut sink = |b: &[u8]| { bytes.extend_from_slice(b); Chunk::Took(b.len()) };
        let mut mem = |_: u64, _: &mut [u8]| 0;
        let d = emit_core_image(input, &mut mem, u64::MAX, &mut sink, &mut || false).unwrap();
        assert_eq!(d, Delivery { complete: true, written: 5 * PAGE });
        assert!(bytes[PAGE..].iter().all(|b| *b == 0));
    });
}

#[test]
fn metadata_limit_refuses_entire_descriptor_after_header_and_name() {
    with_mapping(CORE_PAGE_SIZE, |input| {
        let mut file = Sparse::default();
        let mut mem = |_: u64, _: &mut [u8]| -> usize { unreachable!() };
        use super::super::uapi::{EHDR64_BYTES, PHDR64_BYTES, NOTE_HDR_BYTES, NOTE_NAME_CORE_Z};
        let before = EHDR64_BYTES + 2 * PHDR64_BYTES + NOTE_HDR_BYTES + NOTE_NAME_CORE_Z.len();
        let limit = before + input.arch.prstatus_bytes() - 1;
        let d = emit_core_image(input, &mut mem, limit as u64, &mut file, &mut || false).unwrap();
        assert_eq!(d, Delivery { complete: false, written: before });
        assert_eq!(file.eof, before);
        assert_eq!(file.pos, before.next_multiple_of(4));
    });
}

#[test]
fn interrupted_hole_walk_ends_without_extending_the_file() {
    with_mapping(1u64 << 60, |input| {
        let reads = core::cell::Cell::new(0usize);
        let mut mem = |_: u64, _: &mut [u8]| { reads.set(reads.get()+1); 0 };
        let mut file = Sparse::default();
        let d = emit_core_image(input, &mut mem, u64::MAX, &mut file, &mut || reads.get() == 2).unwrap();
        assert!(!d.complete);
        assert_eq!(reads.get(), 2);
        assert!(file.eof < PAGE);
    });
}
