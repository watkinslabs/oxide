//! Setting and removing extended attributes.
//!
//! The whole region is re-encoded on every change. That is not laziness: the
//! records are packed contiguously with no free list, an attribute in the
//! middle growing or vanishing moves every record after it, and patching in
//! place would leave a gap that terminates the walk early — losing every
//! attribute past it with no error anywhere.

use alloc::vec;
use alloc::vec::Vec;

use syscall::errno::Errno;

use sectors::SectorSource;

use crate::flags::INLINE_XATTR;
use crate::uapi::*;
use crate::xattr::{self, Attr};

use super::dnode::put32;
use super::Volume;

/// Encode a whole attribute list, header first, records packed.
/// # C: O(total bytes)
pub fn encode(attrs: &[Attr]) -> Vec<u8> {
    let mut out = vec![0u8; XATTR_HEADER_SIZE];
    put32(&mut out, XATTR_H_MAGIC, XATTR_MAGIC);
    put32(&mut out, XATTR_H_REFCOUNT, 1);
    for a in attrs {
        let size = xattr::entry_size(a.name.len(), a.value.len());
        let at = out.len();
        out.resize(at + size, 0);
        out[at + XATTR_E_NAME_INDEX] = a.index;
        out[at + XATTR_E_NAME_LEN] = a.name.len() as u8;
        out[at + XATTR_E_VALUE_SIZE..at + XATTR_E_VALUE_SIZE + 2]
            .copy_from_slice(&(a.value.len() as u16).to_le_bytes());
        let body = at + XATTR_ENTRY_HEADER;
        out[body..body + a.name.len()].copy_from_slice(&a.name);
        out[body + a.name.len()..body + a.name.len() + a.value.len()].copy_from_slice(&a.value);
    }
    // The terminator is four zero bytes; without room for it the walk runs
    // into whatever follows the region.
    out.extend_from_slice(&[0u8; XATTR_ENTRY_HEADER]);
    out
}

impl<S: SectorSource> Volume<S> {
    /// Set, replace or remove one attribute.
    ///
    /// `create` refuses a name that exists and `replace` refuses one that does
    /// not; passing both is a contradiction and is refused. A `None` value
    /// removes.
    /// # C: O(region bytes)
    pub fn set_xattr(&mut self, ino: u32, name: &str, value: Option<&[u8]>, create: bool,
                     replace: bool) -> Result<(), Errno> {
        self.set_xattr_with_mode(ino, name, value, create, replace, None)
    }

    /// Publish attribute storage and optional mode through one inode update. # C: O(attribute bytes + node I/O)
    pub(crate) fn set_xattr_with_mode(&mut self, ino: u32, name: &str, value: Option<&[u8]>,
        create: bool, replace: bool, prepared_mode: Option<u16>) -> Result<(), Errno> {
        self.writable_or_err()?;
        if create && replace { return Err(Errno::Einval); }
        // An attribute list that outgrows the inode's own region takes a block,
        // which is charged to the file's owners.
        self.dquot_initialize(ino)?;
        let (index, key) = xattr::split_name(name).ok_or(Errno::Eopnotsupp)?;
        let inode = self.read_inode(ino)?;
        let area = self.xattr_area(&inode, ino)?;
        let mut attrs = xattr::list(&area).map_err(|_| Errno::Eio)?;
        let at = attrs.iter().position(|a| a.index == index && a.name == key);
        match (value, at) {
            (None, None) if prepared_mode.is_none() => return Err(Errno::Enodata),
            (None, None) => {},
            (None, Some(i)) => { attrs.remove(i); }
            (Some(_), Some(_)) if create => return Err(Errno::Eexist),
            (Some(_), None) if replace => return Err(Errno::Enodata),
            (Some(v), Some(i)) => attrs[i].value = v.to_vec(),
            (Some(v), None) => {
                attrs.push(Attr { index, name: key.to_vec(), value: v.to_vec() })
            }
        }
        self.store_xattrs_with_update(ino, &attrs, prepared_mode, None, None)
    }

    /// Lay an attribute list back down across the two halves.
    ///
    /// Whatever does not fit in the inode's own region goes to a block, which
    /// is allocated on demand and released again once the list shrinks enough
    /// to fit inline.
    /// # C: O(region bytes)
    pub(crate) fn store_xattrs(&mut self, ino: u32, attrs: &[Attr]) -> Result<(), Errno> {
        self.store_xattrs_with_update(ino, attrs, None, None, None)
    }

    /// Publish xattrs with the inode fields whose meaning they establish. # C: O(region bytes)
    pub(crate) fn store_xattrs_with_update(&mut self, ino: u32, attrs: &[Attr],
        prepared_mode: Option<u16>, prepared_flags: Option<u32>,
        prepared_ctime: Option<(u64, u32)>) -> Result<(), Errno> {
        let inode = self.read_inode(ino)?;
        let encoded = encode(attrs);
        let reserve = inode.inline_xattr_addrs * 4;
        let empty = attrs.is_empty();
        // The region's own span excludes the terminator, which the reader
        // supplies from its own padding word.
        let inline_len = if empty { 0 } else { reserve };
        if encoded.len().saturating_sub(XATTR_ENTRY_HEADER) > reserve + VALID_XATTR_BLOCK_SIZE {
            return Err(Errno::Enospc);
        }
        let needs_block = encoded.len().saturating_sub(XATTR_ENTRY_HEADER) > reserve;
        if needs_block && reserve == 0 { return Err(Errno::Enospc); }
        let mut nid = inode.xattr_nid;
        if needs_block && nid == 0 { nid = self.alloc_nid()?; }
        let mut block = self.inode_bytes(ino)?;
        if inline_len > 0 {
            let at = OFFSET_OF_END_OF_I_EXT
                + (DEF_ADDRS_PER_INODE - inode.inline_xattr_addrs) * 4;
            block[at..at + inline_len].fill(0);
            let take = encoded.len().min(inline_len);
            block[at..at + take].copy_from_slice(&encoded[..take]);
            block[I_INLINE] |= INLINE_XATTR;
        } else {
            block[I_INLINE] &= !INLINE_XATTR;
        }
        put32(&mut block, I_XATTR_NID, if needs_block { nid } else { 0 });
        if let Some(mode) = prepared_mode {
            super::dnode::put16(&mut block, I_MODE, (inode.mode & crate::mode::S_IFMT) | (mode & crate::mode::PERM_MASK));
        }
        if let Some(flags) = prepared_flags { put32(&mut block, I_FLAGS, flags); }
        if let Some((sec, nsec)) = prepared_ctime {
            super::dnode::put64(&mut block, I_CTIME, sec);
            put32(&mut block, I_CTIME_NSEC, nsec);
        }
        self.put_inode(ino, block)?;
        if needs_block {
            let mut xb = vec![0u8; BLKSIZE];
            let tail = &encoded[inline_len..];
            let take = tail.len().min(VALID_XATTR_BLOCK_SIZE);
            xb[..take].copy_from_slice(&tail[..take]);
            // An attribute node has its OWN reserved tree offset, outside the
            // range an ordinary node offset can take. Left at zero it claims
            // to be the inode, which is what a replay reads it as — and it is
            // the offset that names the log the block belongs in, now that the
            // block rather than the caller says so.
            super::dnode::set_node_ofs(&mut xb, super::recover::marks::xattr_node_offset());
            let kind = self.node_kind(inode.mode);
            self.write_node(nid, ino, xb, kind)?;
        } else if inode.xattr_nid != 0 {
            self.release_node(inode.xattr_nid)?;
            // The attribute block was charged as space when it was written,
            // so dropping it without giving that space back leaves the owner
            // paying for a block nothing occupies.
            self.uncharge_space(ino, BLKSIZE as u64)?;
        }
        let blocks = self.count_blocks(ino)?;
        self.stamp_inode(ino, |b| Self::set_iblocks(b, blocks))?;
        self.note_xattr_write(ino, &inode);
        Ok(())
    }

    /// Record that a DIRECTORY's attributes were rewritten, which an `fsync`
    /// of a file below it has to account for.
    ///
    /// The two mounts answer differently, and the difference is the point. A
    /// strict mount owes a consistent tree for every `fsync`, so it marks the
    /// whole volume as owing a checkpoint rather than one directory; any other
    /// mount owes only the file being synced, so the directory alone is
    /// recorded and only a file whose parent it is pays.
    ///
    /// A file's own attributes are not recorded by either: they travel in the
    /// file's inode block, which the chain already carries.
    /// # C: O(log n)
    fn note_xattr_write(&mut self, ino: u32, inode: &crate::node::Inode) {
        if crate::mode::file_type(inode.mode) != vfs::FileType::Directory { return; }
        if self.opts.fsync_mode == crate::opts::FsyncMode::Strict {
            self.sbi.set(crate::sbflags::bits::NEED_CP);
        } else {
            self.ino_lists.add(crate::checkpoint::InoKind::XattrDir, ino);
        }
    }

    /// Remove one attribute. # C: O(region bytes)
    pub fn remove_xattr(&mut self, ino: u32, name: &str) -> Result<(), Errno> {
        self.set_xattr(ino, name, None, false, false)
    }
}

#[cfg(test)]
#[path = "../tests/xattrw.rs"]
mod tests;
