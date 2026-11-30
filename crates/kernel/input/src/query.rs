use crate::registry::{notify_released_keys, release_state, OUTPUT_HOOK};
use crate::{InputDeviceKey, RepeatSettings, VirtioInputAbsInfo};
use crate::state::OutputBatch;
use crate::live_device::{exact, device_handle};

/// One absolute-axis snapshot from an exact canonical input record.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AbsSnapshot { pub value: i32, pub parameters: VirtioInputAbsInfo }

/// Read inhibited state only for the exact installed Linux input object.
/// # C: O(N_devices)
pub fn inhibited_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32) -> Option<bool> {
    let device_key = device_key.into();
    Some(exact(device_key, input_id, evdev_id)?.state().inhibited)
}

/// Read repeat parameters for the exact installed Linux input object.
/// # C: O(N_devices)
pub fn repeat_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32) -> Option<RepeatSettings> {
    let device_key = device_key.into();
    Some(exact(device_key, input_id, evdev_id)?.state().repeat)
}

/// Replace repeat parameters for the exact installed Linux input object.
/// # C: O(N_devices)
pub fn set_repeat_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32, repeat: RepeatSettings) -> bool {
    let device_key = device_key.into();
    let Some(handle) = exact(device_key, input_id, evdev_id) else { return false; };
    let mut dev = handle.state();
    if !dev.connected { return false; }
    dev.repeat = repeat;
    true
}

/// Snapshot one absolute axis for the exact installed Linux input object.
/// # C: O(N_devices)
pub fn abs_snapshot_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32, axis: u16) -> Option<AbsSnapshot> {
    let device_key = device_key.into();
    let handle = exact(device_key, input_id, evdev_id)?;
    let dev = handle.state();
    let (value, parameters) = dev.abs_snapshot(axis)?;
    Some(AbsSnapshot { value, parameters })
}

/// Commit userspace LED, sound, and repeat output in event order.
/// # C: O(N_devices + output events)
pub fn apply_output_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32, requested: &OutputBatch) -> Option<OutputBatch> {
    let device_key = device_key.into();
    let hook = (*OUTPUT_HOOK.lock())?;
    let handle = exact(device_key, input_id, evdev_id)?;
    let mut dev = handle.state();
    if !dev.connected { return None; }
    let before = (dev.led_state.clone(), dev.sound_state.clone(), dev.repeat);
    let accepted = OutputBatch {
        events: requested.events.iter().filter_map(|event| dev.apply_output_event(event)).collect(),
    };
    if !accepted.events.is_empty() && device_key.virtio().is_some() && !hook(&handle, &accepted) {
        (dev.led_state, dev.sound_state, dev.repeat) = before;
        return None;
    }
    Some(accepted)
}

/// Apply Linux input inhibit/uninhibit to the exact installed object.
/// # C: O(N_devices + KEY_CNT)
pub fn set_inhibited_by_identity(device_key: impl Into<InputDeviceKey>, input_id: u32, evdev_id: u32, inhibited: bool) -> Option<OutputBatch> {
    let device_key = device_key.into();
    let hook = *OUTPUT_HOOK.lock();
    let handle = exact(device_key, input_id, evdev_id)?;
    let mut dev = handle.state();
    if !dev.connected { return None; }
    if dev.inhibited == inhibited { return Some(OutputBatch::default()); }
    let output = if inhibited { dev.inhibit_output_batch() } else { dev.uninhibit_output_batch() };
    if device_key.virtio().is_some() && hook.is_some_and(|send| !send(&handle, &output)) {
        return None;
    }
    let released = if inhibited { release_state(&mut dev, true) } else { alloc::vec::Vec::new() };
    dev.inhibited = inhibited;
    notify_released_keys(released);
    Some(output)
}

/// Return whether the exact event endpoint is a pointer.
/// # C: O(N_devices)
pub fn is_pointer(evdev_id: u32) -> bool {
    device_handle(evdev_id).is_some_and(|dev| dev.is_pointer)
}
