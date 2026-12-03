use super::*;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VirtioResources {
    pub cfg_va: u64,
    pub device_cfg_va: u64,
    pub hhdm: u64,
    /// Shared-memory apertures the transport advertised to this child, keyed
    /// by shared-memory id (Linux `virtio_get_shm_region`).
    pub shared_memory: VirtioShmRegions,
    /// Features accepted by the transport for this child. Queue owners use
    /// transport-ring bits here; device protocols keep their own feature use.
    pub drv_features: u64,
    queues: [Option<VirtQueueResource>; MAX_RESOURCE_QUEUES],
}

impl VirtioResources {
    pub const fn new(cfg_va: u64, hhdm: u64) -> Self {
        Self { cfg_va, device_cfg_va: 0, hhdm, shared_memory: VirtioShmRegions::new(), drv_features: 0, queues: [None; MAX_RESOURCE_QUEUES] }
    }

    pub const fn with_device_cfg_va(mut self, device_cfg_va: u64) -> Self {
        self.device_cfg_va = device_cfg_va;
        self
    }

    /// Attach the transport-owned shared-memory apertures to child resources.
    /// # C: O(1)
    pub const fn with_shared_memory(mut self, shared_memory: VirtioShmRegions) -> Self {
        self.shared_memory = shared_memory;
        self
    }

    /// Attach the features accepted during the parent transport probe.
    /// # C: O(1)
    pub const fn with_drv_features(mut self, drv_features: u64) -> Self {
        self.drv_features = drv_features;
        self
    }

    pub fn from_queues(cfg_va: u64, hhdm: u64, queues: &[VirtQueueResource]) -> Self {
        let mut resources = Self::new(cfg_va, hhdm);
        for queue in queues {
            resources.set_queue(*queue);
        }
        resources
    }

    pub fn set_queue(&mut self, queue: VirtQueueResource) {
        let index = queue.index as usize;
        if index < MAX_RESOURCE_QUEUES {
            self.queues[index] = Some(queue);
        }
    }

    pub const fn queue(&self, index: u16) -> Option<VirtQueueResource> {
        let index = index as usize;
        if index < MAX_RESOURCE_QUEUES { self.queues[index] } else { None }
    }

    pub const fn require_queue(&self, index: u16) -> Option<VirtQueueResource> {
        let Some(queue) = self.queue(index) else { return None };
        if queue.index == index && queue.is_runtime_valid() { Some(queue) } else { None }
    }

    /// Return a valid queue only when it has enough descriptor ids for this consumer.
    /// # C: O(1)
    pub const fn require_queue_at_least(&self, index: u16, min_size: u16) -> Option<VirtQueueResource> {
        let Some(queue) = self.require_queue(index) else { return None };
        if queue.size >= min_size { Some(queue) } else { None }
    }

    pub const fn common_cfg_valid(&self) -> bool {
        self.cfg_va != 0 && self.hhdm != 0
    }

    pub fn require_common_and_queues(&self, queues: &[u16]) -> bool {
        if !self.common_cfg_valid() {
            return false;
        }
        for queue in queues {
            if self.require_queue(*queue).is_none() {
                return false;
            }
        }
        true
    }
}

/// Physical range belonging to one virtio shared-memory capability.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VirtioSharedMemoryRegion {
    pub id: u32,
    pub base_pa: u64,
    pub size_bytes: u64,
}

/// Every shared-memory capability one transport advertised. A device may
/// publish several regions, each selected by its id (virtio 1.2 §4.1.4.7).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VirtioShmRegions {
    regions: [Option<VirtioSharedMemoryRegion>; MAX_SHM_REGIONS],
}

/// Shared-memory regions retained per transport; caps beyond this are ignored.
pub const MAX_SHM_REGIONS: usize = 4;

impl VirtioShmRegions {
    /// # C: O(1)
    pub const fn new() -> Self { Self { regions: [None; MAX_SHM_REGIONS] } }

    /// Record `region`; a repeated id keeps the first cap, as a by-id lookup
    /// that walks caps in order would. Returns false when full or duplicate.
    /// # C: O(MAX_SHM_REGIONS)
    pub fn insert(&mut self, region: VirtioSharedMemoryRegion) -> bool {
        if self.get(region.id).is_some() { return false; }
        let Some(slot) = self.regions.iter_mut().find(|slot| slot.is_none()) else { return false };
        *slot = Some(region);
        true
    }

    /// Region with shared-memory id `id`. # C: O(MAX_SHM_REGIONS)
    pub fn get(&self, id: u32) -> Option<VirtioSharedMemoryRegion> {
        self.regions.iter().flatten().find(|region| region.id == id).copied()
    }
}

impl Default for VirtioShmRegions {
    fn default() -> Self { Self::new() }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtioTransportLocation {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl VirtioTransportLocation {
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Self { bus, device, function }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtioNetRxBuffer {
    pub desc_id: u16,
    pub pa: u64,
    pub dma: u64,
    pub len: u16,
}

pub const VIRTIO_NET_RX_BOOT_POOL: usize = 8;

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtioNetBootPayloads {
    pub rx_bufs: [VirtioNetRxBuffer; VIRTIO_NET_RX_BOOT_POOL],
    pub rx_bufs_len: usize,
    pub tx_buf: VirtioDmaFrame,
}

impl VirtioNetBootPayloads {
    pub const fn new(rx_buf_pa: u64, rx_buf_len: u16, tx_buf_pa: u64) -> Self {
        let mut rx_bufs = [VirtioNetRxBuffer { desc_id: 0, pa: 0, dma: 0, len: 0 }; VIRTIO_NET_RX_BOOT_POOL];
        let rx_bufs_len = if rx_buf_pa != 0 && rx_buf_len != 0 {
            rx_bufs[0] = VirtioNetRxBuffer { desc_id: 0, pa: rx_buf_pa, dma: rx_buf_pa, len: rx_buf_len };
            1
        } else {
            0
        };
        Self { rx_bufs, rx_bufs_len, tx_buf: VirtioDmaFrame { pa: tx_buf_pa, dma: tx_buf_pa } }
    }

    pub const fn from_rx_pool(
        rx_bufs: [VirtioNetRxBuffer; VIRTIO_NET_RX_BOOT_POOL],
        rx_bufs_len: usize,
        tx_buf: VirtioDmaFrame,
    ) -> Self {
        Self { rx_bufs, rx_bufs_len, tx_buf }
    }

    pub const fn is_present(&self) -> bool {
        self.rx_bufs_len != 0 && self.rx_bufs_valid() && self.tx_buf.pa != 0 && self.tx_buf.dma != 0
    }

    pub const fn rx_bufs_valid(&self) -> bool {
        let mut i = 0;
        while i < self.rx_bufs_len {
            if i >= VIRTIO_NET_RX_BOOT_POOL || self.rx_bufs[i].pa == 0
                || self.rx_bufs[i].dma == 0 || self.rx_bufs[i].len == 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}
