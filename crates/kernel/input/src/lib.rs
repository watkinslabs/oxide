#![no_std]
extern crate alloc;
#[cfg(test)]
extern crate std;

// Module manifest:
// - `absolute`: absolute-axis filtering and multi-touch slot state.
// - `identity`: normalized capabilities, modalias, and uevent rendering.
// - `packet`: synchronization-frame assembly.
// - `handler`: input-handler registration and per-packet fan-out.
// - `controller`: bounded XInput snapshots over canonical EV_KEY/EV_ABS state.
// - `locking`: IRQ-safe registry and callback publication locks.
// - `registry`: canonical device identities, publication, and hook boundary.
// - `repeat`: software key autorepeat lifecycle.
// - `state`: event validation and canonical dynamic state.
// - `types`: virtio wire and evdev ABI records.
// - `uapi`: Linux input constants and bitmap limits.

mod absolute;
mod identity;
mod packet;
mod controller;
mod handler;
pub use handler::{register_handler, unregister_handler, InputHandler, MAX_INPUT_HANDLERS};
mod query;
mod raw;
mod registry;
mod locking;
mod live_device;
mod metadata;
pub use live_device::{device_handle, device_handle_for_key, DeviceHandle};
pub use registry::InputMetadata;
mod repeat;
mod state;
mod types;
mod uapi;

pub use identity::{format_bitmap, modalias, uevent_env, uevent_env_for};
pub use registry::{
    clear_devices_for_tests, count,
    device, devices_snapshot, disconnect_device, evdev_id_for_device,
    raw_input_dropped, take_raw_input,
    install, install_handle, install_and_publish, install_and_publish_handle,
    name_of, publish_evdev, push_evdev_event, remove_device,
    set_evdev_hooks, set_native_key_hook, set_native_key_focus, native_key_focus, set_native_rel_hook, dispatch_native_key_event,
    dispatch_native_rel_event, set_native_mouse_hook, dispatch_native_mouse_event,
    set_output_hook, unpublish_evdev, CapBitmap, EvdevHooks,
    NativeKeyHook, NativeRelHook, NativeMouseHook,
    InputDeviceKey, VirtioInputDev,
};
pub use query::{abs_snapshot_by_identity, apply_output_by_identity, inhibited_by_identity,
    is_pointer, repeat_by_identity, set_inhibited_by_identity, set_repeat_by_identity, AbsSnapshot};
pub use raw::{RawInputEvent, RawInputKind, RawInputPublish};
pub use controller::{controller_state, ControllerError, XInputGamepad, XInputState,
    XINPUT_MAX_CONTROLLERS};
pub use packet::InputValue;
pub use state::with_state_bits_by_identity;
pub use state::{OutputBatch, OutputEvent};
pub use types::{InputEvent, VirtioInputAbsInfo, VirtioInputDevIds, VirtioInputEvent};
pub use uapi::{
    ABS_CNT, ABS_MAX, ABS_MT_FIRST, ABS_MT_LAST, ABS_MT_SLOT, ABS_MT_TRACKING_ID, ABS_RX, ABS_RY,
    ABS_RZ, ABS_X, ABS_Y, ABS_Z, BTN_A, BTN_B, BTN_DPAD_DOWN, BTN_DPAD_LEFT, BTN_DPAD_RIGHT,
    BTN_DPAD_UP, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_SELECT, BTN_START, BTN_THUMBL, BTN_THUMBR,
    BTN_TL, BTN_TR, BTN_WEST, BTN_NORTH, BTN_SOUTH, BTN_EAST, BUS_HOST,
    EVENT_MINOR_BASE, EV_ABS, EV_CNT, EV_FF, EV_KEY, EV_LED, EV_MAX, EV_MSC, EV_PWR,
    EV_REL, EV_REP, EV_SND,
    EV_SW, EV_SYN, FF_CNT, FF_MAX, INPUT_PROP_CNT, INPUT_PROP_MAX, KEY_CNT, KEY_MAX,
    INPUT_MAJOR, INPUT_NAME_BYTES, KEY_POWER, KEY_RESERVED, KEY_SLEEP, KEY_WAKEUP, LED_CNT, LED_MAX, MSC_CNT, MSC_MAX,
    REL_CNT, REL_MAX, REL_WHEEL, REL_X, REL_Y, REP_CNT, REP_DELAY,
    REP_PERIOD, SND_CNT, SND_MAX, SW_CNT, SW_MAX, SYN_CONFIG, SYN_MT_REPORT,
    SYN_REPORT,
};
pub use virtio::VirtioChildDeviceKey;

pub const MAX_INPUT_DEVICES: usize = 8;
/// Red Hat virtio PCI vendor ID used by the synthetic virtio-input model.
pub use virtio::resources::VIRTIO_VENDOR_ID as VIRTIO_PCI_VENDOR_ID;
pub type RepeatSettings = [u32; REP_CNT];
pub const DEFAULT_REPEAT: RepeatSettings = [250, 33];

#[cfg(test)]
mod tests;
