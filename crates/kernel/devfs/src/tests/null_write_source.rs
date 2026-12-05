use alloc::vec::Vec;

use vfs::{Dentry, File, OpenFlags, WriteSource};

struct NoCopySource { remaining: usize, advanced: usize }

impl WriteSource for NoCopySource {
    fn remaining(&self) -> usize { self.remaining }

    fn copy_prefix(&self, _len: usize) -> vfs::KResult<Vec<Vec<u8>>> {
        panic!("discard iterator copied payload")
    }

    fn advance(&mut self, len: usize) {
        self.remaining -= len;
        self.advanced += len;
    }
}

#[test]
fn null_write_source_advances_without_copying_payload() {
    let inode = crate::misc::make_null_inode();
    let dentry = Dentry::new_root(inode.clone());
    let file = File::new(inode, dentry, OpenFlags::O_WRONLY);
    let mut source = NoCopySource { remaining: 256, advanced: 0 };

    assert_eq!(file.write_source(&mut source), Ok(256));
    assert_eq!(source.remaining, 0);
    assert_eq!(source.advanced, 256);
}
