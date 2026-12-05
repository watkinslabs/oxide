use super::*;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

struct DeferredOps {
    calls: AtomicUsize,
    off: AtomicU64,
}

impl FileOps for DeferredOps {
    fn write_source_file(&self, _file: &File, off: u64, source: &mut dyn WriteSource,
        len: usize, _nonblock: bool) -> KResult<usize>
    {
        let mut page = [0u8; 16];
        let copied = source.copy_into(&mut page[..len])?;
        source.advance(copied);
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.off.store(off, Ordering::Relaxed);
        Ok(copied)
    }
}

struct ResidentSource {
    bytes: [u8; 4],
    consumed: usize,
}

impl WriteSource for ResidentSource {
    fn remaining(&self) -> usize { self.bytes.len() - self.consumed }

    fn copy_prefix(&self, _len: usize) -> KResult<Vec<Vec<u8>>> {
        panic!("deferred backend materialised a resident source")
    }

    fn copy_into(&self, dst: &mut [u8]) -> KResult<usize> {
        dst.copy_from_slice(&self.bytes[self.consumed..self.consumed + dst.len()]);
        Ok(dst.len())
    }

    fn advance(&mut self, len: usize) { self.consumed += len; }
}

#[test]
fn positional_write_reaches_deferred_backend_without_materialising() {
    let ops = Arc::new(DeferredOps { calls: AtomicUsize::new(0), off: AtomicU64::new(0) });
    let inode = InodeBuilder::new(0x3929, mk_mode(FileType::Regular, 0o644),
        default_inode_ops(), ops.clone()).build();
    let dentry = Dentry::new_root(Arc::clone(&inode));
    let file = File::new(inode, dentry, OpenFlags::O_WRONLY);
    let mut source = ResidentSource { bytes: *b"fast", consumed: 0 };

    assert_eq!(file.pwrite_source(&mut source, 37), Ok(4));
    assert_eq!(source.consumed, 4);
    assert_eq!(ops.calls.load(Ordering::Relaxed), 1);
    assert_eq!(ops.off.load(Ordering::Relaxed), 37);
}
