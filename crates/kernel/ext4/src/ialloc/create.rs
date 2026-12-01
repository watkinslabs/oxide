extern crate alloc;

use alloc::vec;

use crate::dir;
use crate::inode::{self, I_BLOCK_LEN, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK};
use crate::mount::{Mount, MountError};


impl Mount {
    /// Create a regular file `name` under directory `parent_ino`.
    /// Allocates an inode, writes a fresh on-disk inode (mode
    /// `S_IFREG | mode_perm`, nlink=1, empty extent tree, size 0),
    /// and adds a directory entry. Returns the new inode number.
    /// `uid`/`gid` are the fs-domain owner ids stamped on the new inode
    /// (Linux `ext4_new_inode`).
    /// # C: O(N parent entries) + 1 inode-alloc + 2 block I/Os
    pub fn create_file(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u32, MountError> {
        self.create_file_inode(parent_ino, name, mode_perm, uid, gid).map(|(ino, _)| ino)
    }

    /// `create_file` returning the freshly written in-memory `Inode` alongside
    /// its number, so the VFS layer instantiates from it instead of reading the
    /// slot back off disk. Linux `ext4_create` does exactly this: the
    /// live `struct inode` from allocation goes straight to dentry
    /// instantiation without a re-read.
    /// # C: same as `create_file`, minus one inode-table read
    pub fn create_file_inode(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_file_inode_inner(parent_ino, name, mode_perm, uid, gid, None, || Ok(()), || Ok(()))
    }

    /// Create a regular inode and persist the already-decided ACLs before its
    /// name becomes visible. # C: same as `create_file_inode`
    pub(crate) fn create_file_inode_with_acl(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_file_inode_inner(parent_ino, name, mode_perm, uid, gid, Some(acl), charge, cleanup)
    }

    /// VFS create variant using the already-resolved parent inode image. The
    /// parent is the canonical lock owner, so both inheritance and directory
    /// insertion consume it rather than re-reading the inode table.
    pub(crate) fn create_file_inode_with_acl_parent(
        &self,
        parent: &inode::Inode,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        let parent_ino = parent.ino;
        self.create_op(|mount| mount.create_credits(Some(parent_ino), 0, Some(acl)), |m| {
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, false, |new| {
            let new_ino = new.ino;
            let node = m.init_inode_with_parent(parent, new_ino,
                S_IFREG | (mode_perm & 0x0FFF), 1, uid, gid)?;
            new.initialized();
            acl.store(m, new_ino)?;
            m.dir_link_in_transaction_with_inode(parent, name, new_ino, dir::DT_REG)?;
            new.published();
            Ok((new_ino, node))
            }, charge, cleanup)
        })
    }

    fn create_file_inode_inner(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: Option<&crate::acl::Inherited>,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        // Parent namespace exclusion and per-group allocation ownership are
        // retained independently of the shared journal handle.
        self.create_op(|mount| mount.create_credits(Some(parent_ino), 0, acl), |m| {
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, false, |new| {
            let new_ino = new.ino;
            let node = m.init_inode(parent_ino, new_ino, S_IFREG | (mode_perm & 0x0FFF), 1, uid, gid)?;
            new.initialized();
            if let Some(acl) = acl { acl.store(m, new_ino)?; }
            m.dir_link_in_transaction(parent_ino, name, new_ino, dir::DT_REG)?;
            new.published();
            Ok((new_ino, node))
            }, charge, cleanup)
        })
    }

    /// Create an empty subdirectory `name` under `parent_ino`.
    /// Allocates a fresh inode, initializes mode `S_IFDIR | perm`,
    /// nlink=2 (the implicit `.` self-link), then `dir_link`s the
    /// name into the parent, with a populated `.` / `..` block.
    /// # Lk: caller serializes parent namespace mutations; VFS holds parent i_rwsem exclusive.
    /// # C: O(parent entries) + 1 inode alloc + 2 I/Os
    pub fn create_dir(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
    ) -> Result<u32, MountError> {
        self.create_dir_inode(parent_ino, name, mode_perm, uid, gid).map(|(ino, _)| ino)
    }

    /// `create_dir` returning the freshly written in-memory `Inode` alongside
    /// its number, so `mkdir` instantiates from it instead of reading the slot
    /// back off disk (Linux `ext4_mkdir` → `d_instantiate_new` on the live
    /// inode). `size` is stamped to the `.`/`..` block this writes, matching
    /// the `set_inode_size` below.
    /// # C: same as `create_dir`, minus one inode-table read
    /// # Lk: same parent namespace exclusion as `create_dir`.
    pub fn create_dir_inode(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_dir_inode_inner(parent_ino, name, mode_perm, uid, gid, None, None, || Ok(()), || Ok(()))
    }

    /// Create a directory and persist its inherited ACLs before publishing the
    /// directory entry. # C: same as `create_dir_inode`
    pub(crate) fn create_dir_inode_with_acl(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_dir_inode_inner(parent_ino, name, mode_perm, uid, gid, Some(acl), None, charge, cleanup)
    }

    /// VFS mkdir variant using the locked parent inode image for inheritance
    /// and directory insertion. The parent link-count update still uses the
    /// inode-byte owner below, because that is the serialized on-disk field.
    pub(crate) fn create_dir_inode_with_acl_parent(
        &self,
        parent: &inode::Inode,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_dir_inode_inner(parent.ino, name, mode_perm, uid, gid, Some(acl), Some(parent), charge, cleanup)
    }

    fn create_dir_inode_inner(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode_perm: u16,
        uid: u32,
        gid: u32,
        acl: Option<&crate::acl::Inherited>,
        parent: Option<&inode::Inode>,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, inode::Inode), MountError> {
        self.create_op(|mount| mount.create_credits(Some(parent_ino), 1, acl), |m| {
            let bs = m.sb.block_size as usize;
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, true, |new| {
            let new_ino = new.ino;
            let mut node = match parent {
                Some(parent) => m.init_inode_with_parent(parent, new_ino,
                    S_IFDIR | (mode_perm & 0x0FFF), 2, uid, gid)?,
                None => m.init_inode(parent_ino, new_ino,
                    S_IFDIR | (mode_perm & 0x0FFF), 2, uid, gid)?,
            };
            new.initialized();
            let blk = m.new_directory_block(&node, parent_ino);
            m.append_block_with_inode(new_ino, &blk, &mut node)?;
            m.set_inode_size(new_ino, bs as u64)?;
            node.size = bs as u64;
            if let Some(acl) = acl { acl.store(m, new_ino)?; }
            let parent_node = match parent { Some(parent) => parent.clone(), None => m.read_inode(parent_ino)? };
            m.dir_link_with_parent_link(&parent_node, name, new_ino)?;
            new.published();
            Ok((new_ino, node))
            }, charge, cleanup)
        })
    }

    /// Create a symlink `name` under `parent_ino` whose target is
    /// `target`. Fast-symlink path (target <= 60 B) writes target
    /// directly into `i_block`; slow path allocates one data block.
    /// `target` must be non-empty and <= one filesystem block.
    /// # C: O(N parent entries) + 1 inode-alloc + (target>60 ? 1 block-alloc + 2 block I/Os : 1 inode I/O)
    pub fn create_symlink(
        &self,
        parent_ino: u32,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<u32, MountError> {
        self.create_symlink_inner(None, parent_ino, name, target, uid, gid, || Ok(()), || Ok(()))
    }

    /// Create a symlink whose allocation owns its quota charge completion.
    /// # C: same as create_symlink
    pub(crate) fn create_symlink_with_cleanup(&self, parent: u32, name: &[u8], target: &[u8], uid: u32, gid: u32,
        charge: impl FnOnce() -> Result<(), MountError>, cleanup: impl FnOnce() -> Result<(), MountError>) -> Result<u32, MountError>
    {
        self.create_symlink_inner(None, parent, name, target, uid, gid, charge, cleanup)
    }

    /// VFS symlink variant using the caller's locked parent inode image for
    /// inheritance and directory insertion.
    pub(crate) fn create_symlink_with_parent(
        &self,
        parent: &inode::Inode,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        self.create_symlink_inner(Some(parent), parent.ino, name, target, uid, gid, charge, cleanup)
    }

    fn create_symlink_inner(
        &self,
        parent: Option<&inode::Inode>,
        parent_ino: u32,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        let bs = self.sb.block_size as usize;
        if target.is_empty() || target.len() > bs {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        self.create_op(|mount| mount.create_credits(Some(parent_ino), usize::from(target.len() > I_BLOCK_LEN), None), |m| {
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, false, |new| {
            let new_ino = new.ino;
            let mut bytes = match parent {
                Some(parent) => m.init_inode_with_parent_bytes(parent, new_ino, S_IFLNK | 0o777, 1, uid, gid)?.1,
                None => {
                    // Unchecked VFS callers always provide the parent image;
                    // retain the checked helper for direct mount callers.
                    let parent = m.read_inode(parent_ino)?;
                    m.init_inode_with_parent_bytes(&parent, new_ino, S_IFLNK | 0o777, 1, uid, gid)?.1
                }
            };
            new.initialized();
            if target.len() <= I_BLOCK_LEN {
                let flags = u32::from_le_bytes(bytes[0x20..0x24].try_into().unwrap());
                bytes[0x20..0x24].copy_from_slice(&(flags & !inode::EXT4_EXTENTS_FL).to_le_bytes());
                for b in &mut bytes[0x28..0x28 + I_BLOCK_LEN] {
                    *b = 0;
                }
                bytes[0x28..0x28 + target.len()].copy_from_slice(target);
                let n = target.len() as u64;
                bytes[0x04..0x08].copy_from_slice(&((n & 0xFFFF_FFFF) as u32).to_le_bytes());
                bytes[0x6C..0x70].copy_from_slice(&((n >> 32) as u32).to_le_bytes());
                m.write_inode_bytes(new_ino, &bytes)?;
            } else {
                let mut buf = vec![0u8; bs];
                buf[..target.len()].copy_from_slice(target);
                m.append_block(new_ino, &buf)?;
                m.set_inode_size(new_ino, target.len() as u64)?;
            }
            match parent {
                Some(parent) => m.dir_link_in_transaction_with_inode(parent, name, new_ino, dir::DT_LNK)?,
                None => m.dir_link_in_transaction(parent_ino, name, new_ino, dir::DT_LNK)?,
            }
            new.published();
            Ok(new_ino)
            }, charge, cleanup)
        })
    }

    /// Create a device/FIFO/socket node `name` under `parent_ino`.
    /// `mode` must encode one of `S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK`
    /// in its file-type bits; `rdev` is stored verbatim in
    /// `i_block[0..4]` for CHR/BLK (Linux "small dev" layout) and
    /// ignored for FIFO/SOCK.
    /// # C: O(N parent entries) + 1 inode-alloc + 1 inode I/O
    pub fn create_mknod(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u32, MountError> {
        self.create_mknod_inner(parent_ino, name, mode, rdev, uid, gid, None, || Ok(()), || Ok(()))
    }

    /// Create a special inode with its inherited access ACL in the allocation
    /// transaction before the inode is linked. # C: same as `create_mknod`
    pub(crate) fn create_mknod_with_acl(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        self.create_mknod_inner(parent_ino, name, mode, rdev, uid, gid, Some(acl), charge, cleanup)
    }

    /// VFS mknod variant using the caller's locked parent inode image for
    /// inheritance and directory insertion.
    pub(crate) fn create_mknod_with_acl_parent(
        &self,
        parent: &inode::Inode,
        name: &[u8],
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
        acl: &crate::acl::Inherited,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        self.create_op(|mount| mount.create_credits(Some(parent.ino), 0, Some(acl)), |m| m.create_mknod_in_transaction_with_parent(
            Some(parent), parent.ino, name, mode, rdev, uid, gid, Some(acl), charge, cleanup))
    }

    fn create_mknod_inner(
        &self,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
        acl: Option<&crate::acl::Inherited>,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        self.create_op(|mount| mount.create_credits(Some(parent_ino), 0, acl), |m| m.create_mknod_in_transaction_with_parent(None, parent_ino, name, mode, rdev, uid, gid, acl, charge, cleanup))
    }


    fn create_mknod_in_transaction_with_parent(
        &self,
        parent: Option<&inode::Inode>,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
        acl: Option<&crate::acl::Inherited>,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<u32, MountError> {
        let ftype = mode & S_IFMT;
        let dirent_dt = match ftype {
            S_IFCHR => dir::DT_CHR,
            S_IFBLK => dir::DT_BLK,
            S_IFIFO => dir::DT_FIFO,
            S_IFSOCK => dir::DT_SOCK,
            _ => return Err(MountError::Inode(inode::InodeError::BadLen)),
        };
        let parent_group = (parent_ino - 1) / self.sb.inodes_per_group;
        self.with_new_inode_cleanup(parent_group, false, |new| {
            let new_ino = new.ino;
        let mut bytes = self.new_inode_bytes(mode, 1, uid, gid);
        match parent {
            Some(parent) => self.inherit_inode_flags_project_from(parent, mode, &mut bytes)?,
            None => self.inherit_inode_flags_project(parent_ino, mode, &mut bytes)?,
        }
        if matches!(ftype, S_IFCHR | S_IFBLK) {
            bytes[0x28..0x2C].copy_from_slice(&rdev.to_le_bytes());
        }
        self.write_inode_bytes(new_ino, &bytes)?;
        new.initialized();
        if let Some(acl) = acl { acl.store(self, new_ino)?; }
        match parent {
            Some(parent) => self.dir_link_in_transaction_with_inode(parent, name, new_ino, dirent_dt)?,
            None => self.dir_link_in_transaction(parent_ino, name, new_ino, dirent_dt)?,
        }
        new.published();
            Ok(new_ino)
            }, charge, cleanup)
    }
}

impl Mount {
    fn new_directory_block(&self, node: &inode::Inode, parent_ino: u32) -> alloc::vec::Vec<u8> {
        let bs = self.sb.block_size as usize;
        let usable = crate::csum::dir_usable_len(&self.sb, bs);
        let mut blk = alloc::vec![0u8; bs];
        blk[0..4].copy_from_slice(&node.ino.to_le_bytes());
        blk[4..6].copy_from_slice(&12u16.to_le_bytes());
        blk[6] = 1;
        blk[7] = dir::DT_DIR;
        blk[8] = b'.';
        blk[12..16].copy_from_slice(&parent_ino.to_le_bytes());
        blk[16..18].copy_from_slice(&((usable - 12) as u16).to_le_bytes());
        blk[18] = 2;
        blk[19] = dir::DT_DIR;
        blk[20] = b'.';
        blk[21] = b'.';
        crate::csum::stamp_dirent_tail(&self.sb, node.ino, node.generation, &mut blk);
        blk
    }

    pub(crate) fn restore_directory_dot_entries(&self, node: &mut inode::Inode, parent: u32) -> Result<(), MountError> {
        if node.i_flags & inode::EXT4_INLINE_DATA_FL != 0 { return Ok(()); }
        let data = self.new_directory_block(node, parent);
        match self.resolve_pblock(node, 0) {
            Ok(phys) => {
                // A directory block might have reached its target before the
                // crash. Preserve the existing children in a materialized block.
                let old = self.read_metadata_block(phys)?;
                if old.get(8) == Some(&b'.') && old[0..4] == node.ino.to_le_bytes() { return Ok(()); }
                self.metadata_write(phys * u64::from(self.sb.block_size), &data)
            }
            Err(MountError::NotFound) => {
                self.set_inode_size(node.ino, 0)?;
                self.append_block_with_inode(node.ino, &data, node)?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}
