//! Operation-local ownership of references not yet reachable from a parent.
use alloc::vec::Vec;
use crate::{Mount, MountError};
use crate::mount::{ErrorDisposition, ErrorPhase};

pub(super) struct Provisional<'a> {
    mount: &'a Mount,
    values: Vec<u32>,
    block: Option<u64>,
}

impl<'a> Provisional<'a> {
    pub(super) fn new(mount: &'a Mount) -> Self { Self { mount, values: Vec::new(), block: None } }
    pub(super) fn value(&mut self, ino: u32) { self.values.push(ino); }
    pub(super) fn block(&mut self, block: u64) { self.block = Some(block); }
    pub(super) fn published(&mut self) { self.values.clear(); self.block = None; }

    pub(super) fn release_values(&mut self) -> Result<(), MountError> {
        let mut reclaim_error = None;
        while let Some(&ino) = self.values.last() {
            let last = match self.mount.detach_ea_inode_reference(ino, &[], |_, _| Ok(())) {
                Ok(last) => last,
                Err(error) => return Err(self.mount.filesystem_error(error, ErrorPhase::Cleanup, ErrorDisposition::Abort)),
            };
            // Journalled zero-reference values now belong to the recovery chain.
            self.values.pop();
            if last {
                if let Err(error) = self.mount.reclaim_detached_ea_inode(ino) { reclaim_error.get_or_insert(error); }
            }
        }
        reclaim_error.map_or(Ok(()), Err)
    }

    pub(super) fn cleanup(&mut self) -> Result<(), MountError> {
        // An unpublished block contains no installed physical EA references.
        if let Some(block) = self.block {
            self.mount.free_unpublished_blocks(&[block])?;
            self.block = None;
        }
        self.release_values()
    }
}
