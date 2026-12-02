use crate::registry::CapBitmap;
use crate::types::{VirtioInputAbsInfo, VirtioInputDevIds};
use crate::uapi::*;

/// Stable owner identity for one input device. Input devices are not all
/// virtio children: platform controllers and transport devices share the same
/// canonical input registry while keeping their driver-model provenance.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum InputDeviceKey {
    Virtio(virtio::VirtioChildDeviceKey),
    Platform(u32),
}

impl From<virtio::VirtioChildDeviceKey> for InputDeviceKey {
    fn from(key: virtio::VirtioChildDeviceKey) -> Self { Self::Virtio(key) }
}

impl InputDeviceKey {
    /// Construct an identity for a platform-owned input endpoint.
    pub const fn platform(id: u32) -> Self { Self::Platform(id) }

    /// Return the transport key only when this input endpoint is virtio-backed.
    pub const fn virtio(self) -> Option<virtio::VirtioChildDeviceKey> {
        match self { Self::Virtio(key) => Some(key), Self::Platform(_) => None }
    }
}

#[derive(Clone)]
pub struct InputMetadata {
    pub device_key: InputDeviceKey,
    pub input_id: u32,
    pub evdev_id: u32,
    pub is_pointer: bool,
    pub name: [u8; INPUT_NAME_BYTES],
    pub name_len: usize,
    pub name_present: bool,
    pub phys: [u8; INPUT_PHYS_BYTES],
    pub phys_len: usize,
    pub phys_present: bool,
    pub serial: [u8; INPUT_SERIAL_BYTES],
    pub serial_len: usize,
    pub serial_present: bool,
    pub ids: VirtioInputDevIds,
    pub ev_bits: [u8; INPUT_EV_STORAGE_BYTES],
    pub key_bits: CapBitmap,
    pub rel_bits: CapBitmap,
    pub abs_bits: CapBitmap,
    pub msc_bits: CapBitmap,
    pub led_bits: CapBitmap,
    pub snd_bits: CapBitmap,
    pub ff_bits: CapBitmap,
    pub sw_bits: CapBitmap,
    pub abs_info: [Option<VirtioInputAbsInfo>; ABS_CNT],
    pub prop_bits: [u8; INPUT_PROP_STORAGE_BYTES],
    /// Values per synchronization frame, fixed at registration; sizes the
    /// staged-value array and each evdev client ring.
    pub hint_events_per_packet: usize,
}
