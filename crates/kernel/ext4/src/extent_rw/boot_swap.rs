use crate::{Inode, JournalCredits, Mount, MountError};
use crate::inode::{EXT4_EXTENTS_FL, EXT4_HUGE_FILE_FL, EXT4_EXT_MAGIC, S_IFMT, S_IFREG};
use crate::timestamp::{I_ATIME, I_ATIME_EXTRA, I_CTIME, I_CTIME_EXTRA,
    I_MTIME, I_MTIME_EXTRA, set_xtime};
use vfs::Timespec64;

pub(crate) const EXT4_BOOT_LOADER_INO: u32 = 5;
const SWAP_FLAGS: u32 = EXT4_HUGE_FILE_FL | EXT4_EXTENTS_FL;
const OFF_SIZE_LO: usize = 0x04;
const OFF_BLOCKS_LO: usize = 0x1c;
const OFF_FLAGS: usize = 0x20;
const OFF_BLOCK: usize = 0x28;
const OFF_GENERATION: usize = 0x64;
const OFF_SIZE_HI: usize = 0x6c;
const OFF_BLOCKS_HI: usize = 0x74;

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn wr32(b: &mut [u8], off: usize, value: u32) {
    b[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn initialize_boot_inode(b: &mut [u8], extents: bool) {
    b.fill(0);
    b[0..2].copy_from_slice(&S_IFREG.to_le_bytes());
    b[0x1a..0x1c].copy_from_slice(&1u16.to_le_bytes());
    if extents {
        wr32(b, OFF_FLAGS, EXT4_EXTENTS_FL);
        b[OFF_BLOCK..OFF_BLOCK + 2].copy_from_slice(&EXT4_EXT_MAGIC.to_le_bytes());
        b[OFF_BLOCK + 4..OFF_BLOCK + 6].copy_from_slice(&4u16.to_le_bytes());
    }
}

fn swap_bytes(a: &mut [u8], b: &mut [u8], range: core::ops::Range<usize>) {
    for i in range { core::mem::swap(&mut a[i], &mut b[i]); }
}

impl Mount {
    /// Atomically exchange one regular inode's data identity with reserved
    /// boot-loader inode 5. Cache and quota admission belong to the caller.
    /// # C: O(inode size + one journal transaction)
    pub(crate) fn swap_boot_inode(&self, ino: u32, now: Timespec64)
        -> Result<(Inode, Inode), MountError>
    {
        self.run_journaled(JournalCredits::new(2, 0), |m| {
            let (mut file, _) = m.read_inode_bytes(ino)?;
            let (mut boot, _) = m.read_inode_bytes(EXT4_BOOT_LOADER_INO)?;
            let boot_mode = u16::from_le_bytes(boot[0..2].try_into().unwrap());
            if boot_mode & S_IFMT != S_IFREG {
                initialize_boot_inode(&mut boot, m.live_has_extents());
            }

            let file_atime = crate::timestamp::get_xtime(
                &file, file.len(), I_ATIME, I_ATIME_EXTRA);
            let file_mtime = crate::timestamp::get_xtime(
                &file, file.len(), I_MTIME, I_MTIME_EXTRA);
            let boot_atime = crate::timestamp::get_xtime(
                &boot, boot.len(), I_ATIME, I_ATIME_EXTRA);
            let boot_mtime = crate::timestamp::get_xtime(
                &boot, boot.len(), I_MTIME, I_MTIME_EXTRA);

            swap_bytes(&mut file, &mut boot, OFF_BLOCK..OFF_BLOCK + 60);
            swap_bytes(&mut file, &mut boot, OFF_SIZE_LO..OFF_SIZE_LO + 4);
            swap_bytes(&mut file, &mut boot, OFF_SIZE_HI..OFF_SIZE_HI + 4);
            let file_flags = rd32(&file, OFF_FLAGS);
            let boot_flags = rd32(&boot, OFF_FLAGS);
            wr32(&mut file, OFF_FLAGS, (file_flags & !SWAP_FLAGS) | (boot_flags & SWAP_FLAGS));
            wr32(&mut boot, OFF_FLAGS, (boot_flags & !SWAP_FLAGS) | (file_flags & SWAP_FLAGS));
            set_xtime(&mut file, m.sb.inode_size as usize, I_ATIME, I_ATIME_EXTRA, boot_atime);
            set_xtime(&mut file, m.sb.inode_size as usize, I_MTIME, I_MTIME_EXTRA, boot_mtime);
            set_xtime(&mut boot, m.sb.inode_size as usize, I_ATIME, I_ATIME_EXTRA, file_atime);
            set_xtime(&mut boot, m.sb.inode_size as usize, I_MTIME, I_MTIME_EXTRA, file_mtime);
            set_xtime(&mut file, m.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, now);
            set_xtime(&mut boot, m.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, now);
            wr32(&mut file, OFF_GENERATION, crng::next_u64() as u32);
            wr32(&mut boot, OFF_GENERATION, crng::next_u64() as u32);
            swap_bytes(&mut file, &mut boot, OFF_BLOCKS_LO..OFF_BLOCKS_LO + 4);
            swap_bytes(&mut file, &mut boot, OFF_BLOCKS_HI..OFF_BLOCKS_HI + 2);

            crate::csum::stamp_inode_csum(&m.sb, ino, &mut file);
            crate::csum::stamp_inode_csum(&m.sb, EXT4_BOOT_LOADER_INO, &mut boot);
            let ranges = [(m.inode_byte_offset(ino)?, file.len()),
                (m.inode_byte_offset(EXT4_BOOT_LOADER_INO)?, boot.len())];
            m.metadata_modify_ranges(&ranges, |index, bytes| {
                #[cfg(not(target_os = "oxide-kernel"))]
                {
                    let target = if index == 0 { ino } else { EXT4_BOOT_LOADER_INO };
                    m.check_inode_write_for_tests(target)?;
                }
                let source = if index == 0 { &file } else { &boot };
                bytes.copy_from_slice(source);
                Ok(())
            })?;
            let mut file = m.parse_inode(&file).map_err(MountError::Inode)?;
            let mut boot = m.parse_inode(&boot).map_err(MountError::Inode)?;
            file.ino = ino;
            boot.ino = EXT4_BOOT_LOADER_INO;
            Ok((file, boot))
        })
    }
}
