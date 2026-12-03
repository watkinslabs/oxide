// The one virtio-gpu resource-id space: boot console, KMS scanouts and
// userspace 3D/blob objects all draw from it, so no two can collide on the host.

use core::sync::atomic::{AtomicU32, Ordering};

/// Boot fbcon scanout resource id (set up at probe, before any allocation).
pub const BOOT_SCANOUT_RES_ID: u32 = 1;

static NEXT_RESOURCE_ID: AtomicU32 = AtomicU32::new(BOOT_SCANOUT_RES_ID + 1);

/// Allocate a resource id; never 0 and never the boot console's. # C: O(1)
pub fn alloc_resource_id() -> u32 {
    loop {
        let id = NEXT_RESOURCE_ID.fetch_add(1, Ordering::AcqRel);
        if id > BOOT_SCANOUT_RES_ID { return id; }
    }
}
