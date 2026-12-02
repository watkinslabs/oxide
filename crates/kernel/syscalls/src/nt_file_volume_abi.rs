//! Host-testable NT filesystem-information encoders backed by VFS statfs.

extern crate alloc;
use vfs::SbStatFs;

pub(crate) const FILE_FS_DEVICE_INFORMATION: u32 = 4;
pub(crate) const FILE_FS_SIZE_INFORMATION: u32 = 3;
pub(crate) const FILE_FS_ATTRIBUTE_INFORMATION: u32 = 5;
pub(crate) const FILE_FS_VOLUME_INFORMATION: u32 = 1;
pub(crate) const FILE_FS_FULL_SIZE_INFORMATION: u32 = 7;
pub(crate) const FILE_FS_FULL_SIZE_INFORMATION_EX: u32 = 14;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const BYTES_PER_SECTOR: u64 = 512;

// FILE_FS_DEVICE_INFORMATION.DeviceType values.
pub(crate) const FILE_DEVICE_CD_ROM_FILE_SYSTEM: u32 = 0x03;
pub(crate) const FILE_DEVICE_DISK: u32 = 0x07;
pub(crate) const FILE_DEVICE_DISK_FILE_SYSTEM: u32 = 0x08;
pub(crate) const FILE_DEVICE_NAMED_PIPE: u32 = 0x11;
pub(crate) const FILE_DEVICE_NETWORK_FILE_SYSTEM: u32 = 0x14;
pub(crate) const FILE_DEVICE_NULL: u32 = 0x15;
pub(crate) const FILE_DEVICE_PARALLEL_PORT: u32 = 0x16;
pub(crate) const FILE_DEVICE_SERIAL_PORT: u32 = 0x1b;
pub(crate) const FILE_DEVICE_TAPE: u32 = 0x1f;
pub(crate) const FILE_DEVICE_UNKNOWN: u32 = 0x22;
pub(crate) const FILE_DEVICE_VIRTUAL_DISK: u32 = 0x24;
// FILE_FS_DEVICE_INFORMATION.Characteristics bits.
pub(crate) const FILE_REMOVABLE_MEDIA: u32 = 0x01;
pub(crate) const FILE_READ_ONLY_DEVICE: u32 = 0x02;
pub(crate) const FILE_REMOTE_DEVICE: u32 = 0x10;

// Linux character/block majors that name a Windows device class.
const MEM_MAJOR: u32 = 1;
const FLOPPY_MAJOR: u32 = 2;
const TTY_MAJOR: u32 = 4;
const LP_MAJOR: u32 = 6;
const SCSI_TAPE_MAJOR: u32 = 9;

// statfs f_type magics that name a Windows device class.
const ISO9660_SUPER_MAGIC: u64 = 0x9660;
const SUPERMOUNT_SUPER_MAGIC: u64 = 0x9fa1;
const UDF_SUPER_MAGIC: u64 = 0x1501_3346;
const NFS_SUPER_MAGIC: u64 = 0x6969;
const CIFS_SUPER_MAGIC: u64 = 0xff53_4d42;
const SMB2_SUPER_MAGIC: u64 = 0xfe53_4d42;
const SMB_SUPER_MAGIC: u64 = 0x517b;
const NCP_SUPER_MAGIC: u64 = 0x564c;
const DEVFS_SUPER_MAGIC: u64 = 0x1373;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;

/// What classifies the device behind one open file: its inode type, the
/// major of the device node it is (`rdev`) and of the device it lives on (`dev`).
#[derive(Copy, Clone, Debug)]
pub(crate) struct FileDevice { pub kind: vfs::FileType, pub rdev_major: u32, pub dev_major: u32 }

/// `(DeviceType, Characteristics)` for one open file. A regular file or
/// directory reports the class of the filesystem holding it; device nodes,
/// pipes and sockets report their own class. # C: O(1)
pub(crate) fn device_information(device: FileDevice, f_type: u64) -> (u32, u32) {
    match device.kind {
        vfs::FileType::CharDev => (match device.rdev_major {
            MEM_MAJOR => FILE_DEVICE_NULL,
            TTY_MAJOR => FILE_DEVICE_SERIAL_PORT,
            LP_MAJOR => FILE_DEVICE_PARALLEL_PORT,
            SCSI_TAPE_MAJOR => FILE_DEVICE_TAPE,
            _ => FILE_DEVICE_UNKNOWN,
        }, 0),
        vfs::FileType::BlockDev => (FILE_DEVICE_DISK, 0),
        vfs::FileType::Fifo | vfs::FileType::Socket => (FILE_DEVICE_NAMED_PIPE, 0),
        vfs::FileType::Regular | vfs::FileType::Directory | vfs::FileType::Symlink => {
            let floppy = if device.dev_major == FLOPPY_MAJOR { FILE_REMOVABLE_MEDIA } else { 0 };
            match f_type {
                ISO9660_SUPER_MAGIC | SUPERMOUNT_SUPER_MAGIC | UDF_SUPER_MAGIC =>
                    (FILE_DEVICE_CD_ROM_FILE_SYSTEM, floppy | FILE_REMOVABLE_MEDIA | FILE_READ_ONLY_DEVICE),
                NFS_SUPER_MAGIC | CIFS_SUPER_MAGIC | SMB2_SUPER_MAGIC | SMB_SUPER_MAGIC | NCP_SUPER_MAGIC =>
                    (FILE_DEVICE_NETWORK_FILE_SYSTEM, floppy | FILE_REMOTE_DEVICE),
                DEVFS_SUPER_MAGIC | PROC_SUPER_MAGIC => (FILE_DEVICE_VIRTUAL_DISK, floppy),
                _ => (FILE_DEVICE_DISK_FILE_SYSTEM, floppy),
            }
        }
    }
}

pub(crate) fn encode(stat: &SbStatFs, class: u32, device: FileDevice) -> Result<(alloc::vec::Vec<u8>, usize), u64> {
    match class {
        FILE_FS_DEVICE_INFORMATION => {
            let (device_type, characteristics) = device_information(device, stat.f_type);
            let mut out = alloc::vec![0u8; 8];
            out[0..4].copy_from_slice(&device_type.to_le_bytes());
            out[4..8].copy_from_slice(&characteristics.to_le_bytes());
            Ok((out, 8))
        }
        FILE_FS_SIZE_INFORMATION => {
            let (total, available, _actual_available, sectors) = allocation_units(stat);
            let mut out = alloc::vec![0u8; 24];
            out[0..8].copy_from_slice(&total.to_le_bytes());
            out[8..16].copy_from_slice(&available.to_le_bytes());
            out[16..20].copy_from_slice(&sectors.to_le_bytes());
            out[20..24].copy_from_slice(&(BYTES_PER_SECTOR as u32).to_le_bytes());
            Ok((out, 24))
        }
        FILE_FS_FULL_SIZE_INFORMATION => {
            let (total, available, actual_available, sectors) = allocation_units(stat);
            let mut out = alloc::vec![0u8; 32];
            out[0..8].copy_from_slice(&total.to_le_bytes());
            out[8..16].copy_from_slice(&available.to_le_bytes());
            out[16..24].copy_from_slice(&actual_available.to_le_bytes());
            out[24..28].copy_from_slice(&sectors.to_le_bytes());
            out[28..32].copy_from_slice(&(BYTES_PER_SECTOR as u32).to_le_bytes());
            Ok((out, 32))
        }
        FILE_FS_FULL_SIZE_INFORMATION_EX => {
            let (total, caller_available, actual_available, sectors) = allocation_units(stat);
            let used = total.saturating_sub(actual_available);
            let caller_total = caller_available.saturating_add(used);
            let mut out = alloc::vec![0u8; 96];
            out[0..8].copy_from_slice(&total.to_le_bytes());
            out[8..16].copy_from_slice(&actual_available.to_le_bytes());
            out[16..24].copy_from_slice(&0u64.to_le_bytes());
            out[24..32].copy_from_slice(&caller_total.to_le_bytes());
            out[32..40].copy_from_slice(&caller_available.to_le_bytes());
            out[40..48].copy_from_slice(&0u64.to_le_bytes());
            out[48..56].copy_from_slice(&used.to_le_bytes());
            out[56..64].copy_from_slice(&0u64.to_le_bytes());
            out[64..72].copy_from_slice(&0u64.to_le_bytes());
            out[72..80].copy_from_slice(&0u64.to_le_bytes());
            out[80..88].copy_from_slice(&0u64.to_le_bytes());
            out[88..92].copy_from_slice(&sectors.to_le_bytes());
            out[92..96].copy_from_slice(&(BYTES_PER_SECTOR as u32).to_le_bytes());
            Ok((out, 96))
        }
        FILE_FS_ATTRIBUTE_INFORMATION => {
            let name = filesystem_name(stat.f_type);
            let mut out = alloc::vec![0u8; 12 + name.len() * 2];
            out[0..4].copy_from_slice(&0x10au32.to_le_bytes());
            out[4..8].copy_from_slice(&255u32.to_le_bytes());
            out[8..12].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
            for (index, ch) in name.iter().enumerate() {
                out[12 + index * 2..14 + index * 2].copy_from_slice(&(*ch as u16).to_le_bytes());
            }
            Ok((out, 12 + name.len() * 2))
        }
        FILE_FS_VOLUME_INFORMATION => {
            let mut out = alloc::vec![0u8; 20];
            out[8..12].copy_from_slice(&(stat.f_fsid as u32).to_le_bytes());
            Ok((out, 20))
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

fn allocation_units(stat: &SbStatFs) -> (u64, u64, u64, u32) {
    let bytes = u64::from(stat.f_bsize.max(BYTES_PER_SECTOR as u32));
    let sectors = (bytes / BYTES_PER_SECTOR).max(1) as u32;
    let divisor = u64::from(sectors);
    (stat.f_blocks / divisor, stat.f_bavail / divisor, stat.f_bfree / divisor, sectors)
}

fn filesystem_name(magic: u64) -> &'static [u8] {
    match magic { ISO9660_SUPER_MAGIC => b"CDFS", UDF_SUPER_MAGIC => b"UDF", 0x4d44 => b"FAT32", _ => b"NTFS" }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK_DIRECTORY: FileDevice = FileDevice { kind: vfs::FileType::Directory, rdev_major: 0, dev_major: 8 };

    #[test]
    fn full_size_ex_preserves_actual_and_caller_accounting() {
        let stat = SbStatFs { f_bsize: 4096, f_blocks: 8192, f_bfree: 6144, f_bavail: 4096, ..Default::default() };
        let (out, required) = encode(&stat, FILE_FS_FULL_SIZE_INFORMATION_EX, DISK_DIRECTORY).unwrap();
        assert_eq!(required, 96);
        assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 1024);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 768);
        assert_eq!(u64::from_le_bytes(out[24..32].try_into().unwrap()), 768);
        assert_eq!(u64::from_le_bytes(out[32..40].try_into().unwrap()), 512);
        assert_eq!(u64::from_le_bytes(out[48..56].try_into().unwrap()), 256);
        assert_eq!(u32::from_le_bytes(out[88..92].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(out[92..96].try_into().unwrap()), 512);
    }

    #[test]
    fn full_size_information_uses_actual_free_blocks() {
        let stat = SbStatFs { f_bsize: 4096, f_blocks: 8192, f_bfree: 6144, f_bavail: 4096, ..Default::default() };
        let (out, _) = encode(&stat, FILE_FS_FULL_SIZE_INFORMATION, DISK_DIRECTORY).unwrap();
        assert_eq!(u64::from_le_bytes(out[16..24].try_into().unwrap()), 768);
    }

    #[test]
    fn size_information_reports_caller_available_units_and_sector_shape() {
        let stat = SbStatFs { f_bsize: 1024, f_blocks: 4096, f_bfree: 3072, f_bavail: 2048, ..Default::default() };
        let (out, required) = encode(&stat, FILE_FS_SIZE_INFORMATION, DISK_DIRECTORY).unwrap();
        assert_eq!(required, 24);
        assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 2048);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 1024);
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(out[20..24].try_into().unwrap()), 512);
    }

    #[test]
    fn unsupported_information_class_is_not_silent_success() {
        assert_eq!(encode(&SbStatFs::default(), 99, DISK_DIRECTORY), Err(STATUS_INVALID_INFO_CLASS));
    }

    fn device_type(device: FileDevice, f_type: u64) -> (u32, u32) {
        let stat = SbStatFs { f_type, ..Default::default() };
        let (out, required) = encode(&stat, FILE_FS_DEVICE_INFORMATION, device).unwrap();
        assert_eq!(required, 8);
        (u32::from_le_bytes(out[0..4].try_into().unwrap()), u32::from_le_bytes(out[4..8].try_into().unwrap()))
    }

    /// A drive root on a local filesystem is a disk file system with no
    /// removable/remote bits: the class the drive-type ladder maps to a fixed
    /// drive. ext4, tmpfs and btrfs magics all land here.
    #[test]
    fn local_filesystem_directory_is_a_fixed_disk_file_system() {
        for magic in [0xef53, 0x0102_1994, 0x9123_683e] {
            assert_eq!(device_type(DISK_DIRECTORY, magic), (FILE_DEVICE_DISK_FILE_SYSTEM, 0));
        }
        let file = FileDevice { kind: vfs::FileType::Regular, ..DISK_DIRECTORY };
        assert_eq!(device_type(file, 0xef53), (FILE_DEVICE_DISK_FILE_SYSTEM, 0));
    }

    #[test]
    fn optical_network_and_virtual_filesystems_report_their_class() {
        assert_eq!(device_type(DISK_DIRECTORY, ISO9660_SUPER_MAGIC),
            (FILE_DEVICE_CD_ROM_FILE_SYSTEM, FILE_REMOVABLE_MEDIA | FILE_READ_ONLY_DEVICE));
        assert_eq!(device_type(DISK_DIRECTORY, UDF_SUPER_MAGIC).0, FILE_DEVICE_CD_ROM_FILE_SYSTEM);
        assert_eq!(device_type(DISK_DIRECTORY, NFS_SUPER_MAGIC), (FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_REMOTE_DEVICE));
        assert_eq!(device_type(DISK_DIRECTORY, CIFS_SUPER_MAGIC), (FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_REMOTE_DEVICE));
        assert_eq!(device_type(DISK_DIRECTORY, PROC_SUPER_MAGIC), (FILE_DEVICE_VIRTUAL_DISK, 0));
        let floppy = FileDevice { dev_major: FLOPPY_MAJOR, ..DISK_DIRECTORY };
        assert_eq!(device_type(floppy, 0x4d44), (FILE_DEVICE_DISK_FILE_SYSTEM, FILE_REMOVABLE_MEDIA));
    }

    #[test]
    fn device_nodes_pipes_and_sockets_report_their_own_class() {
        let node = |kind, rdev_major| FileDevice { kind, rdev_major, dev_major: 0 };
        assert_eq!(device_type(node(vfs::FileType::CharDev, MEM_MAJOR), 0).0, FILE_DEVICE_NULL);
        assert_eq!(device_type(node(vfs::FileType::CharDev, TTY_MAJOR), 0).0, FILE_DEVICE_SERIAL_PORT);
        assert_eq!(device_type(node(vfs::FileType::CharDev, LP_MAJOR), 0).0, FILE_DEVICE_PARALLEL_PORT);
        assert_eq!(device_type(node(vfs::FileType::CharDev, SCSI_TAPE_MAJOR), 0).0, FILE_DEVICE_TAPE);
        assert_eq!(device_type(node(vfs::FileType::CharDev, 13), 0).0, FILE_DEVICE_UNKNOWN);
        assert_eq!(device_type(node(vfs::FileType::BlockDev, 8), 0).0, FILE_DEVICE_DISK);
        assert_eq!(device_type(node(vfs::FileType::Fifo, 0), 0).0, FILE_DEVICE_NAMED_PIPE);
        assert_eq!(device_type(node(vfs::FileType::Socket, 0), 0).0, FILE_DEVICE_NAMED_PIPE);
    }
}
