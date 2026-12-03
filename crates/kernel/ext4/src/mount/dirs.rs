// Directory entry publication and lookup share the canonical metadata owner.
mod replace;
pub(crate) mod publication;
mod insert;
pub(crate) use insert::PreparedDirInsert;
pub(crate) use replace::{DirReplacement, PreparedDirEdits};

use alloc::vec::Vec;

use crate::dir;
use crate::htree::{EXT4_INDEX_FL, HtreeLookup};
use crate::inode::Inode;
use crate::inode::flags::EXT4_CASEFOLD_FL;

use super::{Mount, MountError};

/// How a directory's entry names are compared, decided by its inode flags
/// alone. Ungated so the dispatch is testable without a mounted volume.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NameEq { Bytes, Casefold }

/// Linux bounds directory lookup readahead to a small fixed block window.
/// Keep this separate from file-data readahead policy: directory metadata is
/// consumed by the namespace walk, not by a file's `file_ra_state`.
const DIR_LOOKUP_READAHEAD_BLOCKS: u32 = 4;

/// Linux compares ordinary ext4 names with `memcmp` and reaches the Unicode
/// tables only for a casefolded directory. # C: O(1)
pub(crate) fn name_eq_mode(i_flags: u32) -> NameEq {
    if i_flags & EXT4_CASEFOLD_FL != 0 { NameEq::Casefold } else { NameEq::Bytes }
}

impl Mount {
    pub(crate) fn names_equal(&self, dir: &Inode, a: &[u8], b: &[u8]) -> bool {
        // A byte compare needs no superblock. Upgrading the quota `Weak` under
        // its lock for every entry of a linear directory scan bought nothing:
        // `names_eq_bytes` answers `a == b` for a non-casefolded directory.
        if name_eq_mode(dir.i_flags) == NameEq::Bytes { return a == b; }
        let folded = dir.i_flags & EXT4_CASEFOLD_FL != 0;
        self.vfs_superblock().map_or(a == b, |sb|
            vfs::dentry::casefold::names_eq_bytes(&sb, folded, a, b))
    }

    fn strict_name_valid(&self, dir: &Inode, name: &[u8]) -> bool {
        let folded = dir.i_flags & EXT4_CASEFOLD_FL != 0;
        self.vfs_superblock().map_or(true, |sb|
            vfs::dentry::casefold::strict_name_ok_bytes(&sb, folded, name))
    }

    /// Grow directory `dir_ino` by one block, subject to the mount's
    /// `max_dir_size_kb=` ceiling.
    ///
    /// Structural coupled appends share the same `dir_may_grow` policy;
    /// final name insertion remains with the prepared directory owner.
    /// # C: O(N_extents) + 1 block I/O
    pub(crate) fn append_dir_block(&self, dir_ino: u32, data: &[u8]) -> Result<u32, MountError> {
        let b = self.behaviour();
        // Skip the inode read entirely on the mounts that set no ceiling, which
        // is every mount that did not name the option.
        if b.max_dir_size_kb != crate::mount_opts::behaviour::NO_DIR_SIZE_LIMIT {
            if !b.dir_may_grow(self.read_inode(dir_ino)?.size) { return Err(MountError::NoSpace); }
        }
        self.append_block(dir_ino, data)
    }

    /// Stamp the dir-block tail csum (no-op without metadata_csum)
    /// and write the block back through the journaled metadata path.
    /// # C: O(bs) csum + 1 block I/O
    fn write_dir_block(&self, dir_node: &Inode, dir_ino: u32, gen: u32, fb: u32, blk: &mut Vec<u8>)
        -> Result<(), MountError>
    {
        crate::csum::stamp_dirent_tail(&self.sb, dir_ino, gen, blk);
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.write_file_block_meta(dir_node, fb, blk))
    }

    /// Add a `name → child_ino` entry to directory `dir_ino`.
    ///
    /// Linear dirs: scan every data block for slack; insert into the
    /// first with room, reserving + restamping the metadata_csum tail.
    /// When all blocks are full, grow the directory by one fresh block.
    /// Indexed (htree) dirs: hash the name, descend the dx index to the
    /// covering leaf, and insert there (so Linux's hash lookup finds
    /// it). The dx index is never linear-overwritten — the prior code
    /// corrupted dx_root by splicing into block 0.
    /// # C: O(N entries) walk + O(1) block I/Os (+hash for htree)
    pub fn dir_link(&self, dir_ino: u32, name: &[u8], child_ino: u32, file_type: u8)
        -> Result<(), MountError>
    {
        self.run_journaled_planned(|m| {
            let mut plan = crate::mount::budgets::CreditPlan::new(m);
            m.plan_dir_insert(&mut plan, dir_ino)?;
            plan.finish()
        }, |m| m.dir_link_inner(dir_ino, name, child_ino, file_type))
    }

    /// Link a directory entry inside an already-open journal transaction.
    /// Linux's ext4 namespace callbacks share their caller's `handle_t`; they
    /// do not open a second transaction for the directory leaf update.
    /// # C: O(N entries) + O(1) block I/O
    pub(crate) fn dir_link_in_transaction(&self, dir_ino: u32, name: &[u8],
                                          child_ino: u32, file_type: u8)
        -> Result<(), MountError>
    {
        self.dir_link_inner(dir_ino, name, child_ino, file_type)
    }

    /// Link using the parent inode image already held by the VFS mutation
    /// owner. Linux carries the same in-core parent through its namespace
    /// operation; re-reading the parent table slot here adds avoidable I/O.
    pub(crate) fn dir_link_in_transaction_with_inode(
        &self, dir_node: &Inode, name: &[u8], child_ino: u32, file_type: u8,
    ) -> Result<(), MountError> {
        self.dir_link_inner_with_inode(dir_node, name, child_ino, file_type, false)
    }

    /// Publish mkdir's name and parent link increment under the same metadata
    /// buffer owner. Capacity growth is independently valid. # C: O(dir blocks)
    pub(crate) fn dir_link_with_parent_link(&self, dir_node: &Inode, name: &[u8], child_ino: u32)
        -> Result<(), MountError>
    {
        self.dir_link_inner_with_inode(dir_node, name, child_ino, dir::DT_DIR, true)
    }

    fn dir_link_inner(&self, dir_ino: u32, name: &[u8], child_ino: u32, file_type: u8)
        -> Result<(), MountError>
    {
        let dir_node = self.read_inode(dir_ino)?;
        self.dir_link_inner_with_inode(&dir_node, name, child_ino, file_type, false)
    }

    fn dir_link_inner_with_inode(&self, dir_node: &Inode, name: &[u8],
                                 child_ino: u32, file_type: u8, parent_link: bool) -> Result<(), MountError>
    {
        let prepared = self.prepare_dir_insert(dir_node, name, child_ino, file_type)?;
        self.publish_dir_insert(&prepared, parent_link)
    }

    /// Prepare insertion after any independently valid capacity growth. Caller
    /// retains the parent namespace lock through final publication. # C: O(dir blocks)
    pub(crate) fn prepare_dir_insert<'m, 'n>(&'m self, dir_node: &Inode, name: &'n [u8],
        child_ino: u32, file_type: u8) -> Result<PreparedDirInsert<'m, 'n>, MountError>
    {
        if !dir_node.is_dir() { return Err(MountError::NotDir); }
        if !self.strict_name_valid(&dir_node, name) {
            return Err(MountError::Dir(dir::DirError::BadNameLen));
        }
        match self.lookup_in_dir(dir_node, name) {
            Ok(_) => return Err(MountError::Dir(dir::DirError::Exists)),
            Err(MountError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let dir_ino = dir_node.ino;
        let flags = dir_node.i_flags;
        let gen = dir_node.generation;
        let bs = self.sb.block_size as usize;
        let usable = crate::csum::dir_usable_len(&self.sb, bs);

        if flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            match self.prepare_inline_dir_insert(dir_node, child_ino, file_type, name) {
                Ok(prepared) => return Ok(prepared),
                Err(MountError::NotExtents) => {
                    self.convert_inline_data(dir_ino, dir_node, 0, &[])?;
                    let converted = self.read_inode(dir_ino)?;
                    return self.prepare_dir_insert(&converted, name, child_ino, file_type);
                }
                Err(e) => return Err(e),
            }
        }

        if (flags & EXT4_INDEX_FL) != 0 {
            return self.prepare_htree_insert(&dir_node, dir_ino, gen, name, child_ino, file_type);
        }

        let total = dir_node.size;
        let nblocks = ((total + bs as u64 - 1) / bs as u64) as u32;
        for fb in 0..nblocks {
            let mut blk = self.read_file_block_meta(&dir_node, fb)?;
            if blk.len() < bs { blk.resize(bs, 0); }
            match dir::insert(&mut blk[..usable], child_ino, file_type, name) {
                Ok(()) => return self.prepare_dir_leaf_insert(dir_node, fb, name, child_ino, file_type),
                Err(dir::DirError::Full) => continue,
                Err(e) => return Err(MountError::Dir(e)),
            }
        }
        // Block 0 is full and dir_index is enabled → convert to an INDEXED
        // (htree) directory instead of appending a 2nd linear block (Linux
        // `make_indexed_dir` at the 1→2 block boundary; keeps lookup O(log N)).
        use crate::superblock::COMPAT_DIR_INDEX;
        if nblocks == 1 && (self.live_feature_compat() & COMPAT_DIR_INDEX) != 0 {
            return self.htree_create(dir_ino, gen, name, child_ino, file_type);
        }
        let mut newblk = alloc::vec![0u8; bs];
        newblk[0..4].copy_from_slice(&0u32.to_le_bytes());
        newblk[4..6].copy_from_slice(&(usable as u16).to_le_bytes());
        crate::csum::stamp_dirent_tail(&self.sb, dir_ino, gen, &mut newblk);
        let logical = self.append_dir_block(dir_ino, &newblk)?;
        let grown = self.read_inode(dir_ino)?;
        self.prepare_dir_leaf_insert(&grown, logical, name, child_ino, file_type)
    }

    /// Remove `name` from directory `dir_ino`. Returns the inode
    /// number of the unlinked target (caller decrements its link
    /// count + frees blocks/inode when nlink reaches 0). Scans every
    /// data block; restamps the metadata_csum tail of the modified
    /// block.
    /// # C: O(N entries) walk + 2 block I/Os
    pub fn dir_unlink(&self, dir_ino: u32, name: &[u8]) -> Result<u32, MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.dir_unlink_inner(dir_ino, name))
    }

    /// Remove a directory entry inside an already-open journal transaction.
    /// # C: O(N entries) + 2 block I/Os
    pub(crate) fn dir_unlink_in_transaction(&self, dir_ino: u32, name: &[u8])
        -> Result<u32, MountError>
    {
        self.dir_unlink_inner(dir_ino, name)
    }

    fn dir_unlink_inner(&self, dir_ino: u32, name: &[u8]) -> Result<u32, MountError> {
        let dir_node = self.read_inode(dir_ino)?;
        if !dir_node.is_dir() { return Err(MountError::NotDir); }
        if !self.strict_name_valid(&dir_node, name) { return Err(MountError::Dir(dir::DirError::BadNameLen)); }
        if dir_node.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            return super::inline::remove_inline_dir(self, &dir_node, name)?
                .filter(|ino| *ino != 0)
                .ok_or(MountError::NotFound);
        }
        let gen = dir_node.generation;
        let bs = self.sb.block_size as u64;
        let total = dir_node.size;
        let nblocks = ((total + bs - 1) / bs) as u32;
        for fb in 0..nblocks {
            let mut blk = self.read_file_block_meta(&dir_node, fb)?;
            match dir::remove_matching(&mut blk, |entry| self.names_equal(&dir_node, entry, name)) {
                Ok(removed) => {
                    self.write_dir_block(&dir_node, dir_ino, gen, fb, &mut blk)?;
                    return Ok(removed);
                }
                Err(dir::DirError::NotFound) => continue,
                Err(e) => return Err(MountError::Dir(e)),
            }
        }
        Err(MountError::NotFound)
    }

    /// Rewrite directory `dir_ino`'s `..` entry to point at `new_parent` — the
    /// on-disk half of a cross-parent directory move (Linux `ext4_rename`
    /// `ext4_rename_dir_finish`/`ext4_setent`). `..` lives in the first dir
    /// block; the dirent-tail metadata_csum is re-stamped by `write_dir_block`.
    /// Journaled. # C: O(entries in block 0) + 2 block I/Os
    pub fn set_dotdot(&self, dir_ino: u32, new_parent: u32) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.set_dotdot_inner(dir_ino, new_parent))
    }


    fn set_dotdot_inner(&self, dir_ino: u32, new_parent: u32) -> Result<(), MountError> {
        let dir_node = self.read_inode(dir_ino)?;
        if !dir_node.is_dir() { return Err(MountError::NotDir); }
        if super::inline::set_dotdot_inline(self, &dir_node, new_parent)? { return Ok(()); }
        let gen = dir_node.generation;
        let bs = self.sb.block_size as usize;
        let mut blk = self.read_file_block_meta(&dir_node, 0)?;
        if blk.len() < bs { blk.resize(bs, 0); }
        let mut off = 0usize;
        loop {
            let (e, next) = match dir::next_entry(&blk, off) { Ok(v) => v, Err(_) => break };
            if e.inode != 0 && e.name == b".." {
                blk[off..off + 4].copy_from_slice(&new_parent.to_le_bytes());
                return self.write_dir_block(&dir_node, dir_ino, gen, 0, &mut blk);
            }
            if next <= off || next >= blk.len() { break; }
            off = next;
        }
        Err(MountError::NotFound)
    }

    /// Look `name` up in the directory. Walks all data blocks
    /// covered by the inode's `i_size`, not just the first —
    /// rootfs `/bin` overflows one 1 KiB block once we stage
    /// more than ~25 hardlinks alongside the coreutils binaries.
    /// # C: O(N_entries)
    pub fn lookup_in_dir(&self, dir_inode: &Inode, name: &[u8]) -> Result<u32, MountError> {
        self.lookup_in_dir_hint(dir_inode, name, 0).map(|(ino, _)| ino)
    }

    /// Lookup a common-fscrypt search record without inventing a second name
    /// representation. Exact records retain the ordinary indexed fast path;
    /// abbreviated no-key records compare through their stored digest.
    /// # C: O(index depth + collisions) or O(N_entries)
    pub(crate) fn lookup_in_dir_search(&self, dir_inode: &Inode, search: &fscrypt::name::Search,
        start: u32) -> Result<(u32, u32), MountError> {
        self.resolve_in_dir_search(dir_inode, search, start).map(|(ino, block, _)| (ino, block))
    }

    /// Resolve the exact stored name selected by a common-fscrypt search.
    /// Removal consumes this value rather than reinterpreting a no-key name.
    /// # C: O(index depth + collisions) or O(N_entries)
    pub(crate) fn resolve_in_dir_search(&self, dir_inode: &Inode, search: &fscrypt::name::Search,
        start: u32) -> Result<(u32, u32, Vec<u8>), MountError> {
        if let Some(name) = search.disk_name() {
            return self.lookup_in_dir_hint(dir_inode, name, start)
                .map(|(ino, block)| (ino, block, Vec::from(name)));
        }
        if !dir_inode.is_dir() { return Err(MountError::NotDir); }
        if dir_inode.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            let entries = super::inline::read_inline_dir_entries(self, dir_inode)?;
            return entries.into_iter().find(|(_, _, name, _)| search.matches(name))
                .map(|(ino, _, name, _)| (ino, 0, name)).ok_or(MountError::NotFound);
        }
        if dir_inode.i_flags & EXT4_INDEX_FL != 0 {
            if let Some((ino, name)) = self.htree_lookup_search(dir_inode, search)? {
                return Ok((ino, 0, name));
            }
        }
        let bs = u64::from(self.sb.block_size);
        let nblocks = dir_inode.size.div_ceil(bs) as u32;
        let start = if nblocks == 0 { 0 } else { start % nblocks };
        for step in 0..nblocks {
            let fb = (start + step) % nblocks;
            let blk = self.read_file_block_meta_shared(dir_inode, fb)?;
            if let Some(entry) = dir::lookup_matching(&blk, |entry| search.matches(entry))? {
                return Ok((entry.inode, fb, Vec::from(entry.name)));
            }
        }
        Err(MountError::NotFound)
    }

    /// Hash one stored directory name using this directory's format policy.
    /// # C: O(name)
    pub(crate) fn dir_name_hash(&self, dir_inode: &Inode, name: &[u8]) -> Result<u32, MountError> {
        crate::htree::stored_name_hash(self, dir_inode, name)
    }

    /// Lookup with the Linux per-directory starting-block hint. The returned
    /// block is meaningful for a linear directory and is fed back into the
    /// in-core inode owner after a successful match. # C: O(N_entries)
    pub(crate) fn lookup_in_dir_hint(&self, dir_inode: &Inode, name: &[u8], start: u32)
        -> Result<(u32, u32), MountError>
    {
        if !dir_inode.is_dir() { return Err(MountError::NotDir); }
        if !self.strict_name_valid(dir_inode, name) { return Err(MountError::Dir(dir::DirError::BadNameLen)); }
        if dir_inode.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            return super::inline::lookup_inline_dir(self, dir_inode, name)?
                .map(|ino| (ino, 0)).ok_or(MountError::NotFound);
        }
        let block_size = self.sb.block_size as u64;
        let total = dir_inode.size;
        let nblocks = ((total + block_size - 1) / block_size) as u32;
        // Linux ext4_dx_find_entry descends the directory's hash index and
        // reads one leaf in the common case. Keep the linear walk below as a
        // correctness fallback: an equal-hash collision can continue into the
        // next leaf, and it also lets a damaged/partial index be diagnosed by
        // the ordinary directory parser instead of turning a miss into false
        // ENOENT.
        if name == b"." { return Ok((dir_inode.ino, 0)); }
        if dir_inode.i_flags & EXT4_INDEX_FL != 0 {
            #[cfg(feature = "debug-resolve-cost")]
            let _htree_cost = vfs::resolve_cost::ext4_htree_lookup();
            match self.htree_lookup_in_dir(dir_inode, name)? {
                HtreeLookup::Found(ino) => return Ok((ino, 0)),
                HtreeLookup::Miss => return Err(MountError::NotFound),
                HtreeLookup::Fallback => {}
            }
        }
        // Linear dirs carry an `ext4_dir_entry_tail` metadata_csum on every
        // block (Linux ext4_dirblock_csum_verify → EFSBADCRC). htree dirs are
        // skipped here: their block 0 is a `dx_root` with a `dx_tail`, not a
        // dirent tail, so verifying it against the dirent seed would false-
        // reject. htree dx-block verify is a separate item. No-op w/o csum.
        let verify_tail = (dir_inode.i_flags & EXT4_INDEX_FL) == 0 && dir_inode.ino != 0;
        // Linux's lookup path never scans a directory for `.` and only reads
        // block zero for `..`. Keep that same constant-time/one-block owner;
        // the general linear walk is for actual names.
        if name == b".." {
            let blk = self.read_file_block_meta_shared(dir_inode, 0)?;
            if verify_tail
                && !crate::csum::verify_dirent_tail(&self.sb, dir_inode.ino, dir_inode.generation, &blk)
            {
                super::first_csum_failure(b"directory", dir_inode.ino as u64, 0);
                return Err(MountError::BadChecksum);
            }
            let ino = dir::lookup_bytes(&blk, name)?.ok_or(MountError::NotFound)?;
            return Ok((ino, 0));
        }
        #[cfg(feature = "debug-resolve-cost")]
        let _linear_cost = vfs::resolve_cost::ext4_linear_lookup();
        let start = if nblocks == 0 { 0 } else { start % nblocks };
        for step in 0..nblocks {
            let fb = (start + step) % nblocks;
            // Shadow-aware read (read-your-writes): under cross-op batching a dir
            // block just written by `dir_link` lives in `MountState.running_buffers` until
            // `commit_batch`. Reading via the plain `read_file_block` returned the
            // stale on-disk block, so a lookup of an entry created earlier in the
            // SAME batch missed it — Linux sees a transaction's own metadata
            // writes through the buffer cache; our running_buffers is that buffer.
            // The directory parser only borrows these bytes. Keep the Linux
            // buffer-cache ownership through the scan instead of cloning a
            // full filesystem block for every linear lookup.
            let blk = self.read_file_block_meta_shared(dir_inode, fb)?;
            // Linux batches future directory buffers while consuming the
            // current buffer once. Queue only the following window here: the
            // old ordering resolved `fb` for readahead and then resolved it
            // again for the synchronous read, doubling the extent walk on
            // every linear-directory probe.
            if step % DIR_LOOKUP_READAHEAD_BLOCKS == 0 && fb + 1 < nblocks {
                let remaining = nblocks - step - 1;
                self.prefetch_file_blocks_async(
                    dir_inode, fb + 1, remaining.min(DIR_LOOKUP_READAHEAD_BLOCKS));
            }
            if verify_tail
                && !crate::csum::verify_dirent_tail(&self.sb, dir_inode.ino, dir_inode.generation, &blk)
            {
                super::first_csum_failure(b"directory", dir_inode.ino as u64, fb as u64);
                return Err(MountError::BadChecksum);
            }
            if name_eq_mode(dir_inode.i_flags) == NameEq::Bytes {
                if let Some(ino) = dir::lookup_bytes(&blk, name)? { return Ok((ino, fb)); }
            } else if let Some(e) = dir::lookup_matching(&blk, |entry| self.names_equal(dir_inode, entry, name))? {
                return Ok((e.inode, fb));
            }
        }
        Err(MountError::NotFound)
    }

    /// Walk an absolute path from the root inode (always 2 in ext4).
    /// Returns the final inode number.
    /// # C: O(path components × dir size)
    pub fn lookup_path(&self, path: &[u8]) -> Result<u32, MountError> {
        if path.is_empty() || path[0] != b'/' { return Err(MountError::NotFound); }
        self.lookup_path_from(2, path, 0)
    }

    /// Component walk with symlink following (Linux `link_path_walk`), starting
    /// at directory `start` (used for resolving a symlink target relative to the
    /// directory that held it). An absolute `path` restarts at the root (ino 2).
    /// Both intermediate directory symlinks (usrmerge `/lib`→`usr/lib`) and a
    /// final symlink (`/sbin/init`→`../lib/systemd/systemd`) are resolved, so a
    /// stock Fedora rootfs boots with no init-path hack. `depth` bounds symlink
    /// chains (ELOOP → NotFound). # C: O(components × symlink depth)
    fn lookup_path_from(&self, start: u32, path: &[u8], depth: u32) -> Result<u32, MountError> {
        const SYMLINK_MAX_DEPTH: u32 = 40;
        if depth > SYMLINK_MAX_DEPTH { return Err(MountError::NotFound); }
        let mut cur = if !path.is_empty() && path[0] == b'/' { 2u32 } else { start };
        let mut i = 0usize;
        while i < path.len() {
            while i < path.len() && path[i] == b'/' { i += 1; }
            if i >= path.len() { break; }
            let s = i;
            while i < path.len() && path[i] != b'/' { i += 1; }
            let comp = &path[s..i];
            let dir_node = self.read_inode(cur)?;
            let child = self.lookup_in_dir(&dir_node, comp)?;
            let child_node = self.read_inode(child)?;
            if child_node.is_link() {
                // Resolve the symlink target relative to the directory that held
                // it (`cur`), then continue the walk from the resolved inode.
                let target = self.read_symlink_target(child, &child_node)?;
                cur = self.lookup_path_from(cur, &target, depth + 1)?;
            } else {
                cur = child;
            }
        }
        Ok(cur)
    }

    /// Read a symlink's target bytes: fast (≤60B, inline in `i_block`) or slow
    /// (first data block, truncated to `i_size`). # C: O(1) or 1 block I/O
    fn read_symlink_target(&self, _ino: u32, inode: &Inode) -> Result<Vec<u8>, MountError> {
        if let Some(t) = inode.fast_symlink_target() { return Ok(t.to_vec()); }
        // Shadow-aware (read-your-writes): a slow symlink created earlier in the
        // same batch has its target block staged in the running_buffers, not yet on disk.
        let blk = self.read_file_block_meta(inode, 0)?;
        let n = (inode.size as usize).min(blk.len());
        Ok(blk[..n].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::{name_eq_mode, NameEq};
    use crate::inode::flags::EXT4_CASEFOLD_FL;

    #[test]
    fn a_plain_directory_compares_names_as_bytes() {
        assert_eq!(name_eq_mode(0), NameEq::Bytes);
        assert_eq!(name_eq_mode(crate::htree::EXT4_INDEX_FL), NameEq::Bytes);
    }

    #[test]
    fn only_the_casefold_flag_selects_unicode_comparison() {
        assert_eq!(name_eq_mode(EXT4_CASEFOLD_FL), NameEq::Casefold);
        assert_eq!(name_eq_mode(EXT4_CASEFOLD_FL | crate::htree::EXT4_INDEX_FL), NameEq::Casefold);
    }
}
