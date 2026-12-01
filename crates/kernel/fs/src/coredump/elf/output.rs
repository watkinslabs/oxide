// Charged writes and deferred holes share a cursor across the whole ELF image.

use alloc::vec::Vec;
use super::{CoreImageError, CoreMem, CoreSegment, CORE_PAGE_SIZE};
use crate::coredump::stream::{Chunk, Delivery, Sink};

const PAGE: usize = CORE_PAGE_SIZE as usize;
static ZERO_PAGE: [u8; PAGE] = [0; PAGE];

pub(super) struct Output<'a> {
    sink: &'a mut dyn Sink,
    interrupted: &'a mut dyn FnMut() -> bool,
    written: usize,
    pending: usize,
    limit: u64,
    page: Vec<u8>,
}

impl<'a> Output<'a> {
    pub(super) fn new(sink: &'a mut dyn Sink, limit: u64, interrupted: &'a mut dyn FnMut() -> bool)
        -> Result<Self, CoreImageError> {
        let mut page = Vec::new();
        page.try_reserve_exact(PAGE).map_err(|_| CoreImageError::NoMemory)?;
        page.resize(PAGE, 0);
        Ok(Self { sink, interrupted, written: 0, pending: 0, limit, page })
    }

    pub(super) fn skip(&mut self, len: usize) { self.pending += len; }

    fn admit(&mut self, n: usize) -> Result<(), ()> {
        if sched::rlimit::dump::emit_admits(self.written as u64, n as u64, self.limit)
            && !(self.interrupted)() { Ok(()) } else { Err(()) }
    }

    fn flush_skip(&mut self) -> Result<(), ()> {
        let mut left = self.pending;
        if left == 0 { return Ok(()) }
        if (self.interrupted)() { return Err(()) }
        match self.sink.seek_forward(left as u64) {
            Some(false) => return Err(()),
            Some(true) => {}
            None => while left != 0 {
                let n = left.min(PAGE);
                self.admit(n)?;
                exact(self.sink, &ZERO_PAGE[..n])?;
                self.written += n;
                left -= n;
            },
        }
        self.pending = 0;
        Ok(())
    }

    /// Check the full ELF record's size before sending any of its pieces.
    fn begin(&mut self, n: usize) -> Result<(), ()> { self.flush_skip()?; self.admit(n) }

    pub(super) fn bytes(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.begin(bytes.len())?;
        for chunk in bytes.chunks(PAGE) { exact(self.sink, chunk)?; }
        self.written += bytes.len();
        Ok(())
    }

    /// Pack the NT_FILE tables into the staging page under one descriptor charge.
    pub(super) fn record(&mut self, len: usize,
        encode: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<(), ()>) -> Result<(), ()>) -> Result<(), ()> {
        self.begin(len)?;
        let mut used = 0;
        encode(&mut |mut bytes| {
            while !bytes.is_empty() {
                let n = bytes.len().min(PAGE - used);
                self.page[used..used+n].copy_from_slice(&bytes[..n]);
                used += n;
                bytes = &bytes[n..];
                if used == PAGE { exact(self.sink, &self.page)?; used = 0; }
            }
            Ok(())
        })?;
        if used != 0 { exact(self.sink, &self.page[..used])? }
        self.written += len;
        Ok(())
    }

    pub(super) fn mapping(&mut self, seg: &CoreSegment<'_>, mem: &mut impl CoreMem) -> Result<(), ()> {
        let mut off = 0;
        while off < seg.dump_size {
            let n = (seg.dump_size - off).min(CORE_PAGE_SIZE) as usize;
            let got = mem.read(seg.start + off, &mut self.page[..n]).min(n);
            if got == 0 { self.skip(n); } else {
                self.begin(n)?;
                self.page[got..n].fill(0);
                exact(self.sink, &self.page[..n])?;
                self.written += n;
            }
            if (self.interrupted)() { return Err(()) }
            off += n as u64;
        }
        Ok(())
    }

    pub(super) fn finish(mut self, emitted: Result<(), ()>) -> Delivery {
        let mut complete = emitted.is_ok();
        if self.pending > 0 {
            self.pending -= 1;
            complete &= self.bytes(&[0]).is_ok();
        }
        Delivery { written: self.written, complete }
    }
}

fn exact(sink: &mut dyn Sink, bytes: &[u8]) -> Result<(), ()> {
    if sink.write(bytes) == Chunk::Took(bytes.len()) { Ok(()) } else { Err(()) }
}
