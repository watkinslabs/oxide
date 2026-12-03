// DRM sync-object UAPI (`47§19`): ioctl numbers, flags and wire structs.

pub const DRM_IOCTL_SYNCOBJ_CREATE:          u64 = 0xc00864bf;
pub const DRM_IOCTL_SYNCOBJ_DESTROY:         u64 = 0xc00864c0;
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD:    u64 = 0xc01864c1;
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE:    u64 = 0xc01864c2;
pub const DRM_IOCTL_SYNCOBJ_WAIT:            u64 = 0xc02864c3;
pub const DRM_IOCTL_SYNCOBJ_RESET:           u64 = 0xc01064c4;
pub const DRM_IOCTL_SYNCOBJ_SIGNAL:          u64 = 0xc01064c5;
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT:   u64 = 0xc03064ca;
pub const DRM_IOCTL_SYNCOBJ_QUERY:           u64 = 0xc01864cb;
pub const DRM_IOCTL_SYNCOBJ_TRANSFER:        u64 = 0xc02064cc;
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL: u64 = 0xc01864cd;
pub const DRM_IOCTL_SYNCOBJ_EVENTFD:         u64 = 0xc01864cf;

pub const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE: u32 = 1 << 1;
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE: u32 = 1 << 1;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE: u32 = 1 << 3;
pub const DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED: u32 = 1 << 0;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjCreate { pub handle: u32, pub flags: u32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjDestroy { pub handle: u32, pub pad: u32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjHandle { pub handle: u32, pub flags: u32, pub fd: i32, pub pad: u32, pub point: u64 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjTransfer {
    pub src_handle: u32, pub dst_handle: u32, pub src_point: u64, pub dst_point: u64, pub flags: u32, pub pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjWait {
    pub handles: u64, pub timeout_nsec: i64, pub count_handles: u32, pub flags: u32,
    pub first_signaled: u32, pub pad: u32, pub deadline_nsec: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjTimelineWait {
    pub handles: u64, pub points: u64, pub timeout_nsec: i64, pub count_handles: u32, pub flags: u32,
    pub first_signaled: u32, pub pad: u32, pub deadline_nsec: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjEventfd { pub handle: u32, pub flags: u32, pub point: u64, pub fd: i32, pub pad: u32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjArray { pub handles: u64, pub count_handles: u32, pub pad: u32 }

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DrmSyncobjTimelineArray { pub handles: u64, pub points: u64, pub count_handles: u32, pub flags: u32 }

const _: () = assert!(core::mem::size_of::<DrmSyncobjHandle>() == 24);
const _: () = assert!(core::mem::size_of::<DrmSyncobjTransfer>() == 32);
const _: () = assert!(core::mem::size_of::<DrmSyncobjWait>() == 40);
const _: () = assert!(core::mem::size_of::<DrmSyncobjTimelineWait>() == 48);
const _: () = assert!(core::mem::size_of::<DrmSyncobjEventfd>() == 24);
const _: () = assert!(core::mem::size_of::<DrmSyncobjArray>() == 16);
const _: () = assert!(core::mem::size_of::<DrmSyncobjTimelineArray>() == 24);
