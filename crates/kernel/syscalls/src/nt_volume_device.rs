//! Volume-device controls backed by the canonical block registry.

extern crate alloc;
use alloc::{vec, vec::Vec};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const VOLUME_DISK_EXTENTS_BYTES: usize = 32;

pub(crate) struct Reply { pub status: u32, pub output: Vec<u8>, pub information: u64, pub preserve_io_status: bool }

/// Return the one extent owned by the first published disk. # C: O(1)
pub(crate) fn ioctl(code: u32, out_len: usize, disk: &block::registry::Disk) -> Reply {
    if code != IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS {
        return Reply { status: STATUS_INVALID_DEVICE_REQUEST, output: Vec::new(), information: 0, preserve_io_status: false };
    }
    if out_len < VOLUME_DISK_EXTENTS_BYTES {
        return Reply { status: STATUS_INVALID_PARAMETER, output: Vec::new(), information: 0, preserve_io_status: true };
    }
    let mut out = vec![0; VOLUME_DISK_EXTENTS_BYTES];
    out[..4].copy_from_slice(&1u32.to_le_bytes());
    let length = disk.dev.capacity_blocks().saturating_mul(u64::from(disk.dev.block_size()));
    out[24..32].copy_from_slice(&length.to_le_bytes());
    Reply { status: STATUS_SUCCESS, output: out, information: VOLUME_DISK_EXTENTS_BYTES as u64, preserve_io_status: false }
}
