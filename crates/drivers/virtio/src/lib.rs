// virtio (modern, MMIO + PCI) per Virtio 1.2. v1 implements the
// shared queue layout — split virtqueue (descriptor ring +
// available ring + used ring) — plus the per-device IDs every
// driver consumes (net=1, blk=2, console=3, …).
//
// The MMIO accessor + IRQ wiring lives in arch-specific HAL
// crates; this crate is pure data shapes + ring math.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(any(test, feature = "hosted"))]
extern crate std;

extern crate alloc;

pub mod pci;
pub use pci::{
    VirtioPciCap, decode_one, decode_all, is_modern, is_modern_only,
    modern_device_id, notify_pa,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_PCI_CFG, VIRTIO_PCI_CAP_SHARED_MEMORY_CFG,
};

pub mod resources;
pub use resources::{
    VirtioChildBus, VirtioChildDeviceKey, VirtioChildDriver, VirtioChildDriverId,
    VirtioChildDriverOps, VirtioChildModelIdentity, VirtioChildProbeFacts,
    VirtioChildRequirements, VirtioChildResourceState, VirtioChildTransportSession,
    VirtioNetBootPayloads, VirtioNetRxBuffer, VirtioProbeFrameSet, VirtioProbeLease, VirtioProbeOwnedFrames,
    VirtioQueueIrq, VirtioQueueNotifyMappings, VirtioQueuePlan, VirtioResources, VirtioRuntimeHandoff,
    VirtioRuntimeHandoffInput, VirtioTransportLocation, VirtioTransportProbeResult,
    VirtioTransportProfile, VirtioSharedMemoryRegion, VirtioShmRegions, VirtQueueResource, MAX_RESOURCE_QUEUES, VIRTIO_CHILD_BUS,
    VIRTIO_CHILD_CLASS, VIRTIO_MSI_NO_VECTOR, VIRTIO_NET_RX_BOOT_POOL, VIRTIO_VENDOR_ID,
    POLL_QUEUE_INDEX,
    build_queue_resources, build_runtime_handoff, push_unique_frame, virtio_child_addr,
    virtio_child_has_parent, resolve_planned_notify_mappings, run_child_probe, run_child_remove,
    run_child_shutdown, allocate_dma_frame, device_dma_addr, release_dma_frame,
};

pub mod common_cfg;
pub use common_cfg::{
    bring_up_common_cfg_with_wait, complete_driver_status, negotiate_features_with_wait,
    read_status, reset_device_sleepable, reset_device_with_wait,
    scan_queue_sizes, set_driver_ok, set_failed, CommonCfgBringup, FeatureNegotiation,
    set_config_msix_vector,
};

pub mod queue_cfg;
mod queue_restore;
pub use queue_cfg::read_queue_msix_vector;
pub use queue_cfg::{
    program_queue, program_queue_set, ProgrammedQueues, QueueRing, VirtioDmaFrame, VirtioQueueAllocator,
};
pub use queue_restore::restore_queue;

pub mod dma;

pub mod queue;
pub use queue::{
    Desc, AvailRing, UsedElem, UsedRing, VirtQueue,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VRING_DESC_F_INDIRECT,
    VRING_AVAIL_F_NO_INTERRUPT, VRING_AVAIL_FLAGS_OFF,
};

mod split_queue;
pub use split_queue::{SplitQueueError, SplitQueueSeg, SplitUsed, VirtioSplitQueue};

pub mod net;
pub use net::{VirtioNet, VirtioNetHdr, VIRTIO_NET_HDR_LEN_V1,
              VIRTIO_NET_F_CSUM, VIRTIO_NET_F_MAC, VIRTIO_NET_F_MRG_RXBUF,
              VIRTIO_NET_F_STATUS, VIRTIO_NET_S_LINK_UP,
              NET_CFG_MAC_OFFSET, NET_CFG_STATUS_OFFSET, carrier_from_status};

pub mod blk;
pub use blk::{
    DescSpec, build_chain, encode_header, decode_status, cache_mode_writeback, pack_desc,
    VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID,
    VIRTIO_BLK_S_OK, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_MQ,
    VIRTIO_BLK_SECTOR_BYTES, BLK_CFG_OFF_CAPACITY, BLK_CFG_OFF_BLK_SIZE,
    BLK_CFG_OFF_NUM_QUEUES,
    BLK_SERIAL_LEN, validate_blk_size, capacity_blocks, trim_serial, vd_name,
    sector_plan,
};
pub use blk::zoned::VIRTIO_BLK_F_ZONED;

/// Virtio device IDs per spec §5.1.
pub const VIRTIO_DEV_NET:     u16 = 1;
pub const VIRTIO_DEV_BLOCK:   u16 = 2;
pub const VIRTIO_DEV_CONSOLE: u16 = 3;
pub const VIRTIO_DEV_RNG:     u16 = 4;
pub const VIRTIO_DEV_SCSI:    u16 = 8;
pub const VIRTIO_DEV_PMEM:    u16 = 27;
// Linux's VIRTIO_PMEM_F_SHMEM_REGION is feature bit 0. The Oxide transport
// API carries negotiated features as a mask, so this is the corresponding
// mask rather than the raw bit position.
pub const VIRTIO_PMEM_F_SHMEM_REGION: u64 = 1;

/// Status register bits per spec §2.1.
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER:      u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK:   u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_FAILED:      u8 = 0x80;

/// Virtio-pci legacy ISR status bits. Reading the ISR acknowledges the line.
pub const VIRTIO_PCI_ISR_QUEUE: u8 = 0x1;
pub const VIRTIO_PCI_ISR_CONFIG: u8 = 0x2;

/// Common feature bits (high bits = device-specific).
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1 << 28;
pub const VIRTIO_F_RING_EVENT_IDX:     u64 = 1 << 29;
