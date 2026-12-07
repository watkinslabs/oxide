// DRM vblank UAPI: WAIT_VBLANK, CRTC_GET_SEQUENCE / CRTC_QUEUE_SEQUENCE ioctl
// numbers, request-type bits and wire structs (`47§11`).

pub const DRM_IOCTL_WAIT_VBLANK:         u64 = 0xc018643a;
pub const DRM_IOCTL_CRTC_GET_SEQUENCE:   u64 = 0xc018643b;
pub const DRM_IOCTL_CRTC_QUEUE_SEQUENCE: u64 = 0xc018643c;

// `enum drm_vblank_seq_type` bits.
pub const DRM_VBLANK_ABSOLUTE:        u32 = 0x0;
pub const DRM_VBLANK_RELATIVE:        u32 = 0x1;
pub const DRM_VBLANK_HIGH_CRTC_MASK:  u32 = 0x0000_003e;
pub const DRM_VBLANK_HIGH_CRTC_SHIFT: u32 = 1;
pub const DRM_VBLANK_EVENT:           u32 = 0x0400_0000;
pub const DRM_VBLANK_FLIP:            u32 = 0x0800_0000;
pub const DRM_VBLANK_NEXTONMISS:      u32 = 0x1000_0000;
pub const DRM_VBLANK_SECONDARY:       u32 = 0x2000_0000;
pub const DRM_VBLANK_SIGNAL:          u32 = 0x4000_0000;
pub const DRM_VBLANK_TYPES_MASK:      u32 = DRM_VBLANK_ABSOLUTE | DRM_VBLANK_RELATIVE;
pub const DRM_VBLANK_FLAGS_MASK:      u32 =
    DRM_VBLANK_EVENT | DRM_VBLANK_SIGNAL | DRM_VBLANK_SECONDARY | DRM_VBLANK_NEXTONMISS;

pub const DRM_CRTC_SEQUENCE_RELATIVE:     u32 = 0x1;
pub const DRM_CRTC_SEQUENCE_NEXT_ON_MISS: u32 = 0x2;

/// `union drm_wait_vblank` on LP64 — 24 bytes. Request view:
/// `{type, sequence, signal}`; reply view: `{type, sequence, tval_sec, tval_usec}`.
/// `word2` is `request.signal` / `reply.tval_sec`, `word3` is `reply.tval_usec`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct DrmWaitVblank {
    pub ty:       u32,
    pub sequence: u32,
    pub word2:    u64,
    pub word3:    u64,
}

/// `struct drm_crtc_get_sequence` — 24 bytes.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct DrmCrtcGetSequence {
    pub crtc_id:     u32,
    pub active:      u32,
    pub sequence:    u64,
    pub sequence_ns: i64,
}

/// `struct drm_crtc_queue_sequence` — 24 bytes.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct DrmCrtcQueueSequence {
    pub crtc_id:   u32,
    pub flags:     u32,
    pub sequence:  u64,
    pub user_data: u64,
}

/// `struct drm_event_crtc_sequence` — 32 bytes, type `DRM_EVENT_CRTC_SEQUENCE`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct DrmEventCrtcSequence {
    pub base:      crate::DrmEvent,
    pub user_data: u64,
    pub time_ns:   i64,
    pub sequence:  u64,
}

/// Bytes of event space each DRM file may hold queued or pending; a reservation
/// past it is `ENOMEM`.
pub const DRM_FILE_EVENT_SPACE: usize = 4096;
