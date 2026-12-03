//! sync_file UAPI (`<linux/sync_file.h>`) and dma-buf UAPI (`<linux/dma-buf.h>`).

/// `_IOWR('>', 3, struct sync_merge_data)`.
pub const SYNC_IOC_MERGE: u64 = 0xc030_3e03;
/// `_IOWR('>', 4, struct sync_file_info)`.
pub const SYNC_IOC_FILE_INFO: u64 = 0xc038_3e04;
/// `_IOW('>', 5, struct sync_set_deadline)`.
pub const SYNC_IOC_SET_DEADLINE: u64 = 0x4010_3e05;

/// Name bytes in every sync_file record.
pub const SYNC_NAME_LEN: usize = 32;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncMergeData { pub name: [u8; SYNC_NAME_LEN], pub fd2: i32, pub fence: i32, pub flags: u32, pub pad: u32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncFenceInfo {
    pub obj_name: [u8; SYNC_NAME_LEN], pub driver_name: [u8; SYNC_NAME_LEN],
    pub status: i32, pub flags: u32, pub timestamp_ns: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncFileInfo {
    pub name: [u8; SYNC_NAME_LEN], pub status: i32, pub flags: u32, pub num_fences: u32, pub pad: u32,
    pub sync_fence_info: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncSetDeadline { pub deadline_ns: u64, pub pad: u64 }

const _: () = assert!(core::mem::size_of::<SyncMergeData>() == 48);
const _: () = assert!(core::mem::size_of::<SyncFenceInfo>() == 80);
const _: () = assert!(core::mem::size_of::<SyncFileInfo>() == 56);
const _: () = assert!(core::mem::size_of::<SyncSetDeadline>() == 16);

/// `_IOW('b', 0, struct dma_buf_sync)`.
pub const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;
/// `_IOW('b', 1, __u32)` / `_IOW('b', 1, __u64)`: one command, two encodings.
pub const DMA_BUF_SET_NAME_A: u64 = 0x4004_6201;
pub const DMA_BUF_SET_NAME_B: u64 = 0x4008_6201;
/// `_IOWR('b', 2, struct dma_buf_export_sync_file)`.
pub const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u64 = 0xc008_6202;
/// `_IOW('b', 3, struct dma_buf_import_sync_file)`.
pub const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u64 = 0x4008_6203;

pub const DMA_BUF_SYNC_READ: u32 = 1;
pub const DMA_BUF_SYNC_WRITE: u32 = 2;
pub const DMA_BUF_SYNC_RW: u32 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
pub const DMA_BUF_SYNC_END: u32 = 1 << 2;
/// Name bytes a dma-buf keeps, terminator included.
pub const DMA_BUF_NAME_LEN: usize = 32;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmaBufExportSyncFile { pub flags: u32, pub fd: i32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmaBufImportSyncFile { pub flags: u32, pub fd: i32 }
