use alloc::boxed::Box;
use alloc::sync::Arc;
use crate::live_device::{DeviceHandle, device_handle, device_handle_for_key, DEVICES};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::locking::InputLock;

use crate::absolute::MtState;
use crate::packet::InputValue;
use crate::raw::RawInputEvent;
use crate::state::OutputBatch;
use crate::uapi::{
    ABS_CNT, CAP_BITMAP_BYTES, INPUT_EV_STORAGE_BYTES, INPUT_NAME_BYTES, INPUT_PHYS_BYTES,
    INPUT_PROP_STORAGE_BYTES, INPUT_SERIAL_BYTES, KEY_RELEASED, KEY_REPEAT,
};
use crate::{
    types::VirtioInputDevIds, DEFAULT_REPEAT, MAX_INPUT_DEVICES,
    RepeatSettings,
};

const UNASSIGNED_ID: u32 = u32::MAX;

pub type RegisterEvdevFn = fn(&DeviceHandle) -> bool;
pub type UnregisterEvdevFn = fn(&DeviceHandle) -> bool;
pub type PushEvdevPacketFn = fn(u32, bool, &[InputValue]);
pub type PushOutputFn = fn(&DeviceHandle, &OutputBatch) -> bool;
pub type NativeKeyHook = fn(u16, bool, bool) -> bool;
pub type NativeRelHook = fn(u16, i32) -> bool;
pub type NativeMouseHook = fn(u16, u16, i32) -> bool;

#[derive(Copy, Clone)]
pub struct EvdevHooks {
    pub register: Option<RegisterEvdevFn>,
    pub unregister: Option<UnregisterEvdevFn>,
    pub push_packet: Option<PushEvdevPacketFn>,
}

const NO_EVDEV_HOOKS: EvdevHooks = EvdevHooks {
    register: None,
    unregister: None,
    push_packet: None,
};

#[derive(Clone, Debug)]
pub struct CapBitmap {
    pub bits: [u8; CAP_BITMAP_BYTES],
}

impl Default for CapBitmap {
    fn default() -> Self {
        Self { bits: [0u8; CAP_BITMAP_BYTES] }
    }
}

pub use crate::metadata::{InputDeviceKey, InputMetadata};

#[derive(Clone)]
pub struct VirtioInputDev {
    pub(crate) metadata: Arc<InputMetadata>,
    pub repeat: RepeatSettings,
    pub(crate) inhibited: bool,
    pub(crate) key_state: CapBitmap,
    pub(crate) switch_state: CapBitmap,
    pub(crate) led_state: CapBitmap,
    pub(crate) sound_state: CapBitmap,
    pub(crate) repeat_key: Option<u16>,
    pub(crate) repeat_timer: Option<timer::TimerId>,
    pub(crate) pending_values: Vec<InputValue>,
    pub(crate) abs_values: [i32; ABS_CNT],
    pub(crate) mt_state: Option<MtState>,
    pub(crate) connected: bool,
    pub(crate) controller_packet: u32,
    pub(crate) controller_dirty: bool,
    pub(crate) raw_events: alloc::collections::VecDeque<RawInputEvent>,
    pub(crate) raw_dropped: u64,
}

impl core::ops::Deref for VirtioInputDev {
    type Target = InputMetadata;
    fn deref(&self) -> &Self::Target { &self.metadata }
}

impl core::ops::DerefMut for VirtioInputDev {
    fn deref_mut(&mut self) -> &mut Self::Target { Arc::make_mut(&mut self.metadata) }
}

impl VirtioInputDev {
    /// Build one empty record directly in its heap home. Every kernel caller
    /// uses this: the record is kilobytes wide, and the bind path that builds
    /// one is already several frames deep inside a syscall, so materializing
    /// it on the stack overflows the kernel stack.
    /// # C: O(KEY_CNT + ABS_CNT)
    pub fn empty_boxed(device_key: virtio::VirtioChildDeviceKey) -> Box<Self> {
        Self::empty_boxed_with_key(device_key.into())
    }

    /// Build a platform-owned input device in its heap home.
    /// # C: O(KEY_CNT + ABS_CNT)
    pub fn empty_platform_boxed(platform_id: u32) -> Box<Self> {
        Self::empty_boxed_with_key(InputDeviceKey::platform(platform_id))
    }

    fn empty_boxed_with_key(device_key: InputDeviceKey) -> Box<Self> {
        let mut dev = Box::<Self>::new_uninit();
        // SAFETY: `empty_inline` initializes every `VirtioInputDev` field,
        // and `write` publishes that complete value before `assume_init`.
        unsafe {
            dev.as_mut_ptr().write(Self::empty_inline(device_key));
            dev.assume_init()
        }
    }

    /// Private: the only caller is `empty_boxed`, which moves the result
    /// straight to the heap. Nothing else may put a record on a stack.
    /// # C: O(KEY_CNT + ABS_CNT)
    fn empty_inline(device_key: InputDeviceKey) -> Self {
        Self {
            metadata: Arc::new(InputMetadata {
            device_key,
            input_id: UNASSIGNED_ID,
            evdev_id: UNASSIGNED_ID,
            is_pointer: false,
            name: [0; INPUT_NAME_BYTES],
            name_len: 0,
            name_present: false,
            phys: [0; INPUT_PHYS_BYTES],
            phys_len: 0,
            phys_present: false,
            serial: [0; INPUT_SERIAL_BYTES],
            serial_len: 0,
            serial_present: false,
            ids: VirtioInputDevIds::default(),
            ev_bits: [0; INPUT_EV_STORAGE_BYTES],
            key_bits: CapBitmap::default(),
            rel_bits: CapBitmap::default(),
            abs_bits: CapBitmap::default(),
            msc_bits: CapBitmap::default(),
            led_bits: CapBitmap::default(),
            snd_bits: CapBitmap::default(),
            ff_bits: CapBitmap::default(),
            sw_bits: CapBitmap::default(),
            abs_info: [None; ABS_CNT],
            prop_bits: [0; INPUT_PROP_STORAGE_BYTES],
            hint_events_per_packet: 0,
            }),
            repeat: DEFAULT_REPEAT,
            inhibited: false,
            key_state: CapBitmap::default(),
            switch_state: CapBitmap::default(),
            led_state: CapBitmap::default(),
            sound_state: CapBitmap::default(),
            repeat_key: None,
            repeat_timer: None,
            pending_values: Vec::new(),
            abs_values: [0; ABS_CNT],
            mt_state: None,
            connected: true,
            controller_packet: 0,
            controller_dirty: false,
            raw_events: alloc::collections::VecDeque::new(),
            raw_dropped: 0,
        }
    }

}

static EVDEV_HOOKS: InputLock<EvdevHooks> = InputLock::new(NO_EVDEV_HOOKS);
static NATIVE_KEY_HOOK: InputLock<Option<NativeKeyHook>> = InputLock::new(None);
static NATIVE_KEY_FOCUS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static NATIVE_REL_HOOK: InputLock<Option<NativeRelHook>> = InputLock::new(None);
static NATIVE_MOUSE_HOOK: InputLock<Option<NativeMouseHook>> = InputLock::new(None);
pub(crate) static OUTPUT_HOOK: InputLock<Option<PushOutputFn>> = InputLock::new(None);
static NEXT_INPUT_ID: AtomicU32 = AtomicU32::new(0);

/// # C: O(1)
pub fn set_evdev_hooks(hooks: EvdevHooks) {
    *EVDEV_HOOKS.lock() = hooks;
}

/// Install the optional NT foreground keyboard sink.
/// # C: O(1)
pub fn set_native_key_hook(hook: Option<NativeKeyHook>) {
    *NATIVE_KEY_HOOK.lock() = hook;
}

/// Publish whether a focused native NT window owns ordinary key presses. The
/// NT window service is the sole writer; it decides from its focus state.
/// # C: O(1)
pub fn set_native_key_focus(owned: bool) {
    // Every GUI unlock republishes; a store only on change keeps the line shared.
    if NATIVE_KEY_FOCUS.load(core::sync::atomic::Ordering::Relaxed) != owned {
        NATIVE_KEY_FOCUS.store(owned, core::sync::atomic::Ordering::Release);
    }
}

/// True while an installed native sink has a focused owner for key presses.
/// The VT keyboard keeps system controls but queues no text while it holds.
/// # C: O(1) # Ctx: any, IRQs off allowed
pub fn native_key_focus() -> bool {
    NATIVE_KEY_FOCUS.load(core::sync::atomic::Ordering::Acquire) && NATIVE_KEY_HOOK.lock().is_some()
}

/// Install the optional NT relative-pointer sink.
/// # C: O(1)
pub fn set_native_rel_hook(hook: Option<NativeRelHook>) {
    *NATIVE_REL_HOOK.lock() = hook;
}

/// Install the optional native pointer transition sink.
/// # C: O(1)
pub fn set_native_mouse_hook(hook: Option<NativeMouseHook>) {
    *NATIVE_MOUSE_HOOK.lock() = hook;
}

/// Offer one accepted physical pointer transition to the native sink.
/// # C: O(1)
pub fn dispatch_native_mouse_event(ev_type: u16, code: u16, value: i32) -> bool {
    let hook = *NATIVE_MOUSE_HOOK.lock();
    hook.is_some_and(|hook| hook(ev_type, code, value))
}

/// Offer one accepted relative input event to the native sink.
/// # C: O(1)
pub fn dispatch_native_rel_event(code: u16, value: i32) -> bool {
    let hook = *NATIVE_REL_HOOK.lock();
    hook.is_some_and(|hook| hook(code, value))
}

/// Offer one accepted physical key transition to the native sink.
/// # C: O(1)
pub fn dispatch_native_key_event(key: u16, pressed: bool, repeat: bool) -> bool {
    let hook = *NATIVE_KEY_HOOK.lock();
    hook.is_some_and(|hook| hook(key, pressed, repeat))
}

/// Install the one device-output transport sink. The sink must take durable
/// ownership of every batch before returning and retry transient queue pressure.
/// # C: O(1)
pub fn set_output_hook(hook: PushOutputFn) {
    *OUTPUT_HOOK.lock() = Some(hook);
}

/// # C: O(register callback)
pub fn publish_evdev(id: u32) -> bool {
    device_handle(id).is_some_and(|handle| publish_handle(&handle))
}

/// # C: O(endpoint registration)
pub(crate) fn publish_handle(handle: &DeviceHandle) -> bool {
    let register = EVDEV_HOOKS.lock().register;
    match register {
        Some(register) => register(handle),
        None => true,
    }
}

/// # C: O(unregister callback)
pub fn unpublish_evdev(id: u32) -> bool {
    device_handle(id).is_some_and(|dev| dev.unpublish_evdev())
}

/// # C: O(endpoint teardown)
pub(crate) fn unpublish_handle(dev: &DeviceHandle) -> bool {
    let unregister = EVDEV_HOOKS.lock().unregister;
    match unregister {
        Some(unregister) => unregister(dev),
        None => true,
    }
}

/// Filter and dispatch one input event from canonical device state.
/// # C: O(N_devices)
pub fn push_evdev_event(id: u32, ev_type: u16, code: u16, value: i32) -> bool {
    device_handle(id).is_some_and(|handle| handle.report(ev_type, code, value))
}

/// # C: O(packet + subscribed clients)
pub(crate) fn report(handle: &DeviceHandle, ev_type: u16, code: u16, value: i32) -> bool {
    let mut state = handle.state();
    let dev = &mut **state;
    if !dev.connected { return false; }
    #[cfg(feature = "debug-present-lat")]
    if ev_type == crate::EV_KEY { klog::latwin::open(); klog::latwin::emit(b"KEY", b"", code as u64, value as u64); }
    let controller_event = dev.controller_event(ev_type, code);
    let Some(accepted) = dev.accept_event(ev_type, code, value) else {
        return false;
    };
    if controller_event { dev.controller_dirty = true; }
    if ev_type == crate::EV_SYN && code == crate::SYN_REPORT && dev.controller_dirty {
        let next = dev.controller_packet.wrapping_add(1);
        dev.controller_packet = if next == 0 { 1 } else { next };
        dev.controller_dirty = false;
    }
    let _ = dev.publish_raw(ev_type, code, accepted.value);
    let native_key = (ev_type == crate::EV_KEY && code < crate::BTN_LEFT)
        .then_some((code, accepted.value));
    let native_rel = (ev_type == crate::EV_REL).then_some((code, accepted.value));
    let native_mouse = ((ev_type == crate::EV_KEY && code >= crate::BTN_LEFT) || ev_type == crate::EV_REL)
        .then_some((ev_type, code, accepted.value));
    if let Some(values) = dev.stage_accepted(ev_type, code, accepted) {
        dispatch_values(dev, &values);
        crate::repeat::accepted_packet(handle, dev, &values);
        dev.recycle_report(values);
    }
    if let Some((key, state)) = native_key {
        let _ = dispatch_native_key_event(key, state != KEY_RELEASED, state == KEY_REPEAT);
    }
    if let Some((code, value)) = native_rel {
        let _ = dispatch_native_rel_event(code, value);
    }
    if let Some((ev_type, code, value)) = native_mouse {
        let _ = dispatch_native_mouse_event(ev_type, code, value);
    }
    true
}

/// Flush one packet to the evdev endpoint, then to every matching handler.
/// # C: O(packet callback + handlers)
pub(crate) fn dispatch_values(dev: &VirtioInputDev, values: &[InputValue]) {
    let push = EVDEV_HOOKS.lock().push_packet;
    if let Some(push) = push {
        push(dev.evdev_id, dev.is_pointer, values);
    }
    crate::handler::pass_values(dev, values);
}

/// # C: O(pending input state)
pub(crate) fn release_state(dev: &mut VirtioInputDev, release_mt: bool) -> Vec<u16> {
    if release_mt {
        dev.release_mt_to_pending();
    }
    let keys = dev.release_keys_to_pending();
    crate::repeat::cancel(dev);
    if let Some(values) = dev.flush_synthetic_report() {
        dispatch_values(dev, &values);
        dev.recycle_report(values);
    }
    keys
}

/// # C: O(released keys)
pub(crate) fn notify_released_keys(keys: Vec<u16>) {
    for key in keys {
        if key < crate::BTN_LEFT { dispatch_native_key_event(key, false, false); }
        else { dispatch_native_mouse_event(crate::EV_KEY, key, KEY_RELEASED); }
    }
}

fn lowest_free_evdev_id(devs: &[DeviceHandle]) -> Option<u32> {
    for id in 0..MAX_INPUT_DEVICES as u32 {
        if devs.iter().all(|d| d.evdev_id != id) {
            return Some(id);
        }
    }
    None
}

/// Atomically allocate Linux inputN/eventN identities and publish one model.
/// inputN is monotonic and never recycled; eventN is a bounded evdev minor.
/// # C: O(N_devices)
pub fn install(dev: Box<VirtioInputDev>) -> Option<(u32, u32)> {
    install_handle(dev).map(|dev| (dev.input_id, dev.evdev_id))
}

/// Publish an input device and retain its exact installation.
/// # C: O(N_devices)
pub fn install_handle(mut dev: Box<VirtioInputDev>) -> Option<DeviceHandle> {
    crate::identity::normalize(&mut dev);
    dev.reserve_packets();
    let mut devices = DEVICES.lock();
    if devices.iter().any(|present| present.device_key == dev.device_key) {
        return None;
    }
    let evdev_id = lowest_free_evdev_id(&devices)?;
    let input_id = NEXT_INPUT_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .ok()?;
    dev.input_id = input_id;
    dev.evdev_id = evdev_id;
    let handle = DeviceHandle::new(dev);
    devices.push(handle.clone());
    Some(handle)
}

/// Register one input model and its evdev endpoint as one unwindable action.
/// A failed endpoint publication removes the just-installed model, leaving its
/// evdev minor available for the next device.
/// # C: O(N_devices + callback)
pub fn install_and_publish(dev: Box<VirtioInputDev>) -> Option<(u32, u32)> {
    install_and_publish_handle(dev).map(|dev| (dev.input_id, dev.evdev_id))
}

/// Publish both layers before returning a producer reference.
/// # C: O(N_devices + callback)
pub fn install_and_publish_handle(dev: Box<VirtioInputDev>) -> Option<DeviceHandle> {
    let handle = install_handle(dev)?;
    if publish_handle(&handle) { return Some(handle); }
    handle.remove();
    None
}

/// # C: O(1)
pub fn count() -> usize {
    DEVICES.lock().len()
}

/// # C: O(N_devices + cloned device state)
pub fn devices_snapshot() -> Vec<Box<VirtioInputDev>> {
    crate::live_device::handles().into_iter().flatten().map(|handle| handle.state().clone()).collect()
}

/// Release tracked key/MT state through the still-attached handler and cancel
/// autorepeat, leaving the canonical record installed. Linux runs this while
/// evdev clients and the driver-model object are both still live, so the
/// release report reaches readers and sysfs teardown can still project the
/// object. Idempotent.
/// # C: O(N_devices + KEY_CNT + pending packet)
pub fn disconnect_device(device_key: impl Into<InputDeviceKey>) -> Option<u32> {
    let device_key = device_key.into();
    let handle = device_handle_for_key(device_key)?;
    disconnect(&handle);
    Some(handle.evdev_id)
}

/// # C: O(KEY_CNT + packet + clients)
pub(crate) fn disconnect(handle: &DeviceHandle) {
    let mut dev = handle.state();
    if !dev.connected { return; }
    dev.connected = false;
    dev.controller_packet = 0;
    dev.controller_dirty = false;
    let released = release_state(&mut dev, false);
    dev.raw_events.clear();
    notify_released_keys(released);
}

/// Drop the canonical record. Callers that also own a driver-model node must
/// tear that node down first: sysfs projection, the remove uevent, and cached
/// path invalidation all read this record, so removing it first silently skips
/// them and leaves stale `inputN` paths behind.
/// # C: O(N_devices + KEY_CNT + pending packet)
pub fn remove_device(device_key: impl Into<InputDeviceKey>) -> Option<u32> {
    let device_key = device_key.into();
    let handle = device_handle_for_key(device_key)?;
    remove_handle(&handle)
}

/// # C: O(N_devices + disconnect)
pub(crate) fn remove_handle(handle: &DeviceHandle) -> Option<u32> {
    disconnect(handle);
    let mut devices = DEVICES.lock();
    let idx = devices.iter().position(|dev| dev.input_id == handle.input_id)?;
    devices.remove(idx);
    Some(handle.evdev_id)
}

/// # C: O(N_devices)
pub fn evdev_id_for_device(device_key: impl Into<InputDeviceKey>) -> Option<u32> {
    let device_key = device_key.into();
    DEVICES
        .lock()
        .iter()
        .find(|d| d.device_key == device_key)
        .map(|d| d.evdev_id)
}

/// # C: O(N_devices)
pub fn name_of(evdev_id: u32) -> Option<[u8; INPUT_NAME_BYTES]> {
    DEVICES.lock().iter().find(|d| d.evdev_id == evdev_id).map(|d| d.name)
}

/// # C: O(N_devices + cloned device state)
pub fn device(evdev_id: u32) -> Option<Box<VirtioInputDev>> {
    Some(device_handle(evdev_id)?.state().clone())
}

/// Remove up to `limit` raw events from one still-live canonical input device.
/// # C: O(limit)
pub fn take_raw_input(evdev_id: u32, limit: usize) -> Option<Vec<RawInputEvent>> {
    Some(device_handle(evdev_id)?.state().take_raw(limit))
}

/// Return the number of raw events discarded after one device queue filled.
/// # C: O(N_devices)
pub fn raw_input_dropped(evdev_id: u32) -> Option<u64> {
    Some(device_handle(evdev_id)?.state().raw_dropped)
}

/// # C: O(N_devices)
#[doc(hidden)]
pub fn clear_devices_for_tests() {
    {
        let devices = core::mem::take(&mut *DEVICES.lock());
        for handle in devices { crate::repeat::cancel(&mut handle.state()); }
    }
    *EVDEV_HOOKS.lock() = NO_EVDEV_HOOKS;
    *OUTPUT_HOOK.lock() = None;
    NEXT_INPUT_ID.store(0, Ordering::Relaxed);
}
