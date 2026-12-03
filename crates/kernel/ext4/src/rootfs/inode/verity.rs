//! Ext4's on-disk adapter for the shared fs-verity engine.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use fsverity::merkle::{self, TreeIo};
use vfs::{File, Fmode, Inode, KResult, VfsError};

use super::data::Ext4FileData;

fn data(inode: &Inode) -> KResult<&Ext4FileData> {
    inode.private::<Ext4FileData>().ok_or(VfsError::Eio)
}

fn mount_error(error: crate::MountError) -> VfsError {
    crate::mount::errors::vfs_errno(error)
}

fn verity_error(error: fsverity::VerityError) -> VfsError {
    VfsError::from_posix_errno(error.errno().as_i32())
}

fn supported(d: &Ext4FileData) -> bool {
    d.st.mount.live_feature_ro_compat() & crate::superblock::RO_COMPAT_VERITY != 0
}

fn read_at(mount: &crate::Mount, raw: &crate::Inode, crypt: Option<&fscrypt::Info>,
    offset: u64, len: usize) -> Result<Vec<u8>, crate::MountError>
{
    let block_size = mount.sb.block_size as usize;
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let position = offset.checked_add(done as u64).ok_or(crate::MountError::BadBlock)?;
        let logical = u32::try_from(position / block_size as u64)
            .map_err(|_| crate::MountError::BadBlock)?;
        let skew = (position % block_size as u64) as usize;
        let take = (block_size - skew).min(len - done);
        let block = mount.read_file_block_crypt(raw, logical, crypt)?;
        out[done..done + take].copy_from_slice(&block[skew..skew + take]);
        done += take;
    }
    Ok(out)
}

fn descriptor(mount: &crate::Mount, ino: u32, raw: &crate::Inode, crypt: Option<&fscrypt::Info>)
    -> Result<(fsverity::Descriptor, Vec<u8>, u64), VfsError>
{
    let block_size = u64::from(mount.sb.block_size);
    let end = mount.extent_map(ino).map_err(mount_error)?.into_iter()
        .filter(|(_, _, _, unwritten)| !*unwritten)
        .map(|(logical, _, blocks, _)| u64::from(logical) + u64::from(blocks))
        .max().ok_or(VfsError::Euclean)?
        .checked_mul(block_size).ok_or(VfsError::Euclean)?;
    if end < 4 { return Err(VfsError::Euclean); }
    let trailer = read_at(mount, raw, crypt, end - 4, 4).map_err(mount_error)?;
    let size = u32::from_le_bytes(trailer.try_into().unwrap()) as u64;
    if size < fsverity::uapi::DESCRIPTOR_SIZE as u64
        || size > fsverity::uapi::MAX_DESCRIPTOR_SIZE as u64 || size > end - 4
    { return Err(VfsError::Euclean); }
    let position = (end - 4 - size) / block_size * block_size;
    if position < fsverity::metadata_pos(raw.size) { return Err(VfsError::Euclean); }
    let bytes = read_at(mount, raw, crypt, position, size as usize).map_err(mount_error)?;
    let descriptor = fsverity::descriptor::parse(&bytes).map_err(verity_error)?;
    fsverity::descriptor::check(&descriptor, raw.size).map_err(verity_error)?;
    let signature = fsverity::descriptor::signature(&bytes, &descriptor)
        .map_err(|_| VfsError::Euclean)?.to_vec();
    Ok((descriptor, signature, position))
}

fn load_info(mount: &crate::Mount, ino: u32, raw: &crate::Inode, crypt: Option<&fscrypt::Info>)
    -> KResult<fsverity::Info>
{
    let (descriptor, signature, _) = descriptor(mount, ino, raw, crypt)?;
    fsverity::Info::open(&descriptor, &signature, raw.size, &fsverity::Policy::new())
        .map_err(verity_error)
}

fn ensure_info(inode: &Inode) -> KResult<()> {
    let d = data(inode)?;
    if !supported(d) { return Err(VfsError::Eopnotsupp); }
    // SAFETY: open/ioctl runs in process context and holds no spinlock.
    let mut cache = unsafe { d.frames.verity.lock() };
    if cache.is_some() { return Ok(()); }
    let raw = d.st.mount.read_inode(d.ino).map_err(mount_error)?;
    if raw.i_flags & crate::inode::flags::EXT4_VERITY_FL == 0 {
        return Err(VfsError::Enodata);
    }
    let crypt = crate::rootfs::inode::crypt::regular_info(&d.st, d.ino)?;
    *cache = Some(load_info(&d.st.mount, d.ino, &raw, crypt.as_deref())?);
    Ok(())
}

pub(crate) fn on_open(file: &File) -> KResult<()> {
    if file.inode().i_flags() & vfs::inode::S_VERITY == 0 { return Ok(()); }
    if file.f_mode().contains(Fmode::WRITE) { return Err(VfsError::Eperm); }
    ensure_info(file.inode())
}

struct Ext4Tree<'a> {
    data: &'a Ext4FileData,
    raw: &'a crate::Inode,
    crypt: Option<&'a fscrypt::Info>,
    tree_at: u64,
}

impl TreeIo for Ext4Tree<'_> {
    type Error = crate::MountError;

    fn read_data(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Self::Error> {
        let bytes = read_at(&self.data.st.mount, self.raw, self.crypt,
            offset, buf.len())?;
        buf.copy_from_slice(&bytes);
        Ok(())
    }

    fn write_tree(&mut self, offset: u64, buf: &[u8]) -> Result<(), Self::Error> {
        self.data.st.mount.write_verity_metadata(self.data.ino, self.raw.size,
            self.tree_at + offset, buf, self.crypt)
    }
}

pub(crate) fn enable(file: &File, arg: vfs::VerityEnableArg) -> KResult<()> {
    let inode = file.inode();
    let d = data(inode)?;
    if !supported(d) { return Err(VfsError::Eopnotsupp); }
    if inode.i_flags() & vfs::inode::S_DAX != 0 { return Err(VfsError::Einval); }
    let algorithm = u8::try_from(arg.hash_algorithm).map_err(|_| VfsError::Einval)?;
    let log_blocksize = arg.block_size.trailing_zeros() as u8;
    if arg.block_size > d.st.mount.sb.block_size { return Err(VfsError::Einval); }
    let mut raw = d.st.mount.read_inode(d.ino).map_err(mount_error)?;
    let params = merkle::Params::new(algorithm, log_blocksize, &arg.salt, raw.size)
        .map_err(verity_error)?;
    let crypt = crate::rootfs::inode::crypt::regular_info(&d.st, d.ino)?;
    let tree_at = fsverity::metadata_pos(raw.size);
    {
        let _inode_lock = inode.inode_lock();
        raw = d.st.mount.read_inode(d.ino).map_err(mount_error)?;
        if raw.i_flags & crate::inode::flags::EXT4_VERITY_FL != 0 {
            return Err(VfsError::Eexist);
        }
        if d.frames.verity_enabling.load(Ordering::Acquire) { return Err(VfsError::Ebusy); }
        if raw.i_flags & crate::inode::EXT4_EXTENTS_FL == 0 {
            return Err(VfsError::Eopnotsupp);
        }
        let _dio = d.exclude_dio();
        let _mapping = d.frames.lock_clean_range(0, u64::MAX).map_err(|_| VfsError::Eio)?;
        d.st.mount.convert_inline_for_verity(d.ino, &raw).map_err(mount_error)?;
        d.st.mount.truncate_inode(d.ino, raw.size).map_err(mount_error)?;
        raw = d.st.mount.read_inode(d.ino).map_err(mount_error)?;
        d.st.mount.orphan_add(d.ino).map_err(mount_error)?;
        d.frames.verity_enabling.store(true, Ordering::Release);
    }
    let publish = (|| {
        let mut io = Ext4Tree { data: d, raw: &raw, crypt: crypt.as_deref(), tree_at };
        let root = match merkle::build_tree(&params, &mut io) {
            Ok(root) => root,
            Err(merkle::BuildError::Verity(error)) => return Err(verity_error(error)),
            Err(merkle::BuildError::Storage(error)) => return Err(mount_error(error)),
        };
        let mut descriptor = fsverity::Descriptor {
            version: fsverity::uapi::DESCRIPTOR_VERSION,
            hash_algorithm: algorithm,
            log_blocksize,
            salt_size: arg.salt.len() as u8,
            sig_size: arg.signature.len() as u32,
            data_size: raw.size,
            root_hash: [0; fsverity::uapi::MAX_ROOT_HASH],
            salt: [0; fsverity::uapi::MAX_SALT],
        };
        descriptor.root_hash[..root.len()].copy_from_slice(&root);
        descriptor.salt[..arg.salt.len()].copy_from_slice(&arg.salt);
        let info = fsverity::Info::open(&descriptor, &arg.signature, raw.size,
            &fsverity::Policy::new()).map_err(verity_error)?;
        let bytes = fsverity::descriptor::encode(&descriptor, &arg.signature);
        let block_size = u64::from(d.st.mount.sb.block_size);
        let descriptor_end = tree_at.checked_add(params.tree_size).ok_or(VfsError::Efbig)?;
        let descriptor_at = descriptor_end.checked_add(block_size - 1)
            .ok_or(VfsError::Efbig)? / block_size * block_size;
        let trailer_end = descriptor_at.checked_add(bytes.len() as u64)
            .and_then(|end| end.checked_add(4)).ok_or(VfsError::Efbig)?;
        let trailer_at = trailer_end.checked_add(block_size - 1)
            .ok_or(VfsError::Efbig)? / block_size * block_size - 4;
        d.st.mount.write_verity_metadata(d.ino, raw.size, descriptor_at, &bytes,
            crypt.as_deref()).map_err(mount_error)?;
        d.st.mount.write_verity_metadata(d.ino, raw.size, trailer_at,
            &(bytes.len() as u32).to_le_bytes(), crypt.as_deref()).map_err(mount_error)?;
        let _inode_lock = inode.inode_lock();
        let flags = raw.i_flags | crate::inode::flags::EXT4_VERITY_FL;
        let inode_at = d.st.mount.inode_byte_offset(d.ino).map_err(mount_error)?;
        d.st.mount.orphan_del_with_metadata(d.ino,
            &[(inode_at, d.st.mount.sb.inode_size as usize)], |_, bytes| {
                bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
                crate::csum::stamp_inode_csum(&d.st.mount.sb, d.ino, bytes);
                Ok(())
            }).map_err(mount_error)?;
        super::meta::set_cached_raw_flags(inode, flags);
        inode.set_i_flags(crate::rootfs::inode::state_flags::merge(
            inode.i_flags(), flags, false));
        // SAFETY: ioctl runs in process context; publication follows durable flag write.
        *unsafe { d.frames.verity.lock() } = Some(info);
        d.frames.verity_enabling.store(false, Ordering::Release);
        Ok(())
    })();
    if let Err(error) = publish {
        let _inode_lock = inode.inode_lock();
        let cleanup = d.st.mount.truncate_inode(d.ino, raw.size)
            .and_then(|()| d.st.mount.orphan_del_if_linked(d.ino));
        d.frames.verity_enabling.store(false, Ordering::Release);
        if let Err(cleanup) = cleanup {
            return Err(mount_error(cleanup));
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) fn measure(inode: &Inode) -> KResult<(u16, Vec<u8>)> {
    ensure_info(inode)?;
    let d = data(inode)?;
    // SAFETY: ioctl runs in process context and holds no spinlock.
    let cache = unsafe { d.frames.verity.lock() };
    let info = cache.as_ref().ok_or(VfsError::Eio)?;
    Ok((u16::from(info.params.hash_alg), info.file_digest.clone()))
}

pub(crate) fn read_metadata(inode: &Inode, kind: u64, offset: u64, length: u64)
    -> KResult<Vec<u8>>
{
    ensure_info(inode)?;
    let d = data(inode)?;
    let raw = d.st.mount.read_inode(d.ino).map_err(mount_error)?;
    let crypt = crate::rootfs::inode::crypt::regular_info(&d.st, d.ino)?;
    let (descriptor, signature, _) = descriptor(&d.st.mount, d.ino, &raw, crypt.as_deref())?;
    match kind {
        fsverity::ioctl::VERITY_METADATA_TYPE_MERKLE_TREE => {
            let tree_size = fsverity::descriptor::tree_size(&descriptor, raw.size)
                .map_err(|_| VfsError::Euclean)?;
            if offset >= tree_size { return Ok(Vec::new()); }
            let take = length.min(tree_size - offset) as usize;
            read_at(&d.st.mount, &raw, crypt.as_deref(),
                fsverity::metadata_pos(raw.size) + offset, take)
                .map_err(mount_error)
        }
        fsverity::ioctl::VERITY_METADATA_TYPE_DESCRIPTOR => {
            let bytes = fsverity::descriptor::metadata_descriptor(&descriptor);
            Ok(fsverity::descriptor::metadata_window(&bytes, offset, length))
        }
        fsverity::ioctl::VERITY_METADATA_TYPE_SIGNATURE => {
            if signature.is_empty() { return Err(VfsError::Enodata); }
            Ok(fsverity::descriptor::metadata_window(&signature, offset, length))
        }
        _ => Err(VfsError::Einval),
    }
}

pub(crate) fn verify_range(d: &crate::rootfs::framecache::Ext4FrameStore, raw: &crate::Inode,
    crypt: Option<&fscrypt::Info>, first_fs_block: u32, bytes: &[u8]) -> KResult<()> {
    if raw.i_flags & crate::inode::flags::EXT4_VERITY_FL == 0 { return Ok(()); }
    // SAFETY: page fill runs in process context and holds no spinlock.
    let mut cache = unsafe { d.verity.lock() };
    if cache.is_none() { *cache = Some(load_info(&d.st.mount, d.ino, raw, crypt)?); }
    let info = cache.as_mut().ok_or(VfsError::Eio)?;
    let fs_block_size = d.st.mount.sb.block_size as usize;
    let per = fs_block_size / info.params.block_size;
    for (filesystem_slot, block) in bytes.chunks_exact(fs_block_size).enumerate() {
        for sub in 0..per {
            let index = (u64::from(first_fs_block) + filesystem_slot as u64) * per as u64
                + sub as u64;
            let at = sub * info.params.block_size;
            let data_block = &block[at..at + info.params.block_size];
            let fsverity::Info { params, root_hash, verified, .. } = info;
            let valid = if merkle::is_flat(params) {
                if index << params.log_blocksize >= params.data_size {
                    data_block.iter().all(|byte| *byte == 0)
                } else {
                    params.hash_block(data_block).map_err(|_| VfsError::Eio)?.as_bytes()
                        == root_hash.as_slice()
                }
            } else {
                let tree_at = fsverity::metadata_pos(raw.size);
                let block_size = params.block_size;
                fsverity::walk::verify_block(params, root_hash, verified, index, data_block,
                    |tree_block| read_at(&d.st.mount, raw, crypt,
                        tree_at + tree_block * block_size as u64, block_size)
                        .map_err(|_| fsverity::VerityError::Corrupted))
                    .map_err(|_| VfsError::Eio)?
            };
            if !valid { return Err(VfsError::Eio); }
        }
    }
    Ok(())
}
