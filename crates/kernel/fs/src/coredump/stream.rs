// Output operations on the open destination. Stream collectors cannot seek.

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Chunk { Took(usize), Refused }

pub trait Sink {
    fn write(&mut self, bytes: &[u8]) -> Chunk;
    /// None for a nonseekable destination. A failed seek terminates the dump.
    fn seek_forward(&mut self, _bytes: u64) -> Option<bool> { None }
}

impl<F: FnMut(&[u8]) -> Chunk> Sink for F {
    fn write(&mut self, bytes: &[u8]) -> Chunk { self(bytes) }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Delivery {
    /// Bytes charged to the dump limit by completed writes. Seeks are free.
    pub written: usize,
    pub complete: bool,
}
