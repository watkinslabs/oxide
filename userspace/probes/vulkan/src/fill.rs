//! GPU execution probe: one device fills a host-visible buffer through a real
//! queue submission and the CPU reads the pattern back after the fence.
//!
//! Prints the physical device the loader selected, so a run on a virtio-gpu
//! Venus guest names the host GPU that executed the fill.

use std::ffi::{c_char, c_void, CStr};
use std::ptr;

const VK_SUCCESS: i32 = 0;
const VK_INCOMPLETE: i32 = 5;
const VK_API_VERSION_1_1: u32 = (1 << 22) | (1 << 12);
const ST_SUBMIT_INFO: u32 = 4;
const ST_MEMORY_ALLOCATE_INFO: u32 = 5;
const ST_FENCE_CREATE_INFO: u32 = 8;
const ST_BUFFER_CREATE_INFO: u32 = 12;
const ST_COMMAND_POOL_CREATE_INFO: u32 = 39;
const ST_COMMAND_BUFFER_ALLOCATE_INFO: u32 = 40;
const ST_COMMAND_BUFFER_BEGIN_INFO: u32 = 42;
const ST_DEVICE_QUEUE_CREATE_INFO: u32 = 2;
const ST_DEVICE_CREATE_INFO: u32 = 3;
const BUFFER_USAGE_TRANSFER_DST: u32 = 0x2;
const MEMORY_HOST_VISIBLE: u32 = 0x2;
const MEMORY_HOST_COHERENT: u32 = 0x4;
const QUEUE_GRAPHICS_OR_COMPUTE: u32 = 0x1 | 0x2;
const ONE_TIME_SUBMIT: u32 = 0x1;
const FENCE_TIMEOUT_NS: u64 = 10_000_000_000;
const FILL_BYTES: u64 = 1 << 20;
const PATTERN: u32 = 0xC0FF_EE11;
/// `VkPhysicalDeviceProperties.deviceName` offset and length.
const DEVICE_NAME_OFFSET: usize = 20;
const DEVICE_NAME_BYTES: usize = 256;
const DEVICE_PROPERTIES_BYTES: usize = 4096;

#[repr(C)] struct AppInfo { s_type: u32, next: *const c_void, app: *const c_char, app_v: u32, engine: *const c_char, engine_v: u32, api: u32 }
#[repr(C)] struct InstanceInfo { s_type: u32, next: *const c_void, flags: u32, app: *const AppInfo, layers: u32, layer_names: *const *const c_char, exts: u32, ext_names: *const *const c_char }
#[derive(Clone, Copy)] #[repr(C)] struct QueueFamily { flags: u32, count: u32, ts_bits: u32, granularity: [u32; 3] }
#[repr(C)] struct QueueInfo { s_type: u32, next: *const c_void, flags: u32, family: u32, count: u32, priorities: *const f32 }
#[repr(C)] struct DeviceInfo { s_type: u32, next: *const c_void, flags: u32, queue_infos: u32, queues: *const QueueInfo, layers: u32, layer_names: *const *const c_char, exts: u32, ext_names: *const *const c_char, features: *const c_void }
#[repr(C)] struct BufferInfo { s_type: u32, next: *const c_void, flags: u32, size: u64, usage: u32, sharing: u32, families: u32, family_ptr: *const u32 }
#[repr(C)] #[derive(Default)] struct MemReqs { size: u64, alignment: u64, type_bits: u32 }
#[repr(C)] #[derive(Clone, Copy, Default)] struct MemType { flags: u32, heap: u32 }
#[repr(C)] #[derive(Clone, Copy, Default)] struct MemHeap { size: u64, flags: u32 }
#[repr(C)] struct MemProps { type_count: u32, types: [MemType; 32], heap_count: u32, heaps: [MemHeap; 16] }
#[repr(C)] struct AllocInfo { s_type: u32, next: *const c_void, size: u64, type_index: u32 }
#[repr(C)] struct PoolInfo { s_type: u32, next: *const c_void, flags: u32, family: u32 }
#[repr(C)] struct CmdAllocInfo { s_type: u32, next: *const c_void, pool: u64, level: u32, count: u32 }
#[repr(C)] struct BeginInfo { s_type: u32, next: *const c_void, flags: u32, inheritance: *const c_void }
#[repr(C)] struct FenceInfo { s_type: u32, next: *const c_void, flags: u32 }
#[repr(C)] struct SubmitInfo { s_type: u32, next: *const c_void, waits: u32, wait_sems: *const u64, wait_stages: *const u32, cmds: u32, cmd_ptr: *const *mut c_void, signals: u32, signal_sems: *const u64 }

type H = *mut c_void;
type GetProc = unsafe extern "C" fn(H, *const c_char) -> *const c_void;

struct Vk { get: GetProc, instance: H }
impl Vk {
    /// Resolve one entry point as `T`. # Safety: `T` matches the C prototype.
    unsafe fn f<T>(&self, name: &CStr) -> Result<T, String> {
        let address = (self.get)(self.instance, name.as_ptr());
        if address.is_null() { return Err(format!("{} is unavailable", name.to_string_lossy())); }
        Ok(std::mem::transmute_copy(&address))
    }
}

fn check(status: i32, what: &str) -> Result<(), String> {
    if status == VK_SUCCESS { Ok(()) } else { Err(format!("{what} failed: VkResult {status}")) }
}

/// First memory type allowed by `type_bits` carrying every `required` flag.
fn host_visible_type(props: &MemProps, type_bits: u32, required: u32) -> Option<u32> {
    (0..props.type_count.min(32)).find(|&i| type_bits & (1 << i) != 0 && props.types[i as usize].flags & required == required)
}

/// Every word of `words` equals the fill pattern.
fn filled(words: &[u32]) -> bool { !words.is_empty() && words.iter().all(|&w| w == PATTERN) }

fn main() {
    // SAFETY: dlopen of the platform loader; closed after `run` retires every object.
    let loader = unsafe { libc::dlopen(c"libvulkan.so.1".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if loader.is_null() { println!("vulkan-fill: FAIL libvulkan.so.1 is unavailable"); std::process::exit(1); }
    let result = run(loader);
    // SAFETY: no loader-owned object or function pointer outlives `run`.
    unsafe { libc::dlclose(loader); }
    match result {
        Ok(line) => println!("{line}"),
        Err(error) => { println!("vulkan-fill: FAIL {error}"); std::process::exit(1); }
    }
}

#[allow(clippy::too_many_lines)]
fn run(loader: H) -> Result<String, String> {
    // SAFETY: every call below follows the Vulkan C ABI with records declared
    // above; each object is created, used and destroyed in order within `run`.
    unsafe {
        let get = libc::dlsym(loader, c"vkGetInstanceProcAddr".as_ptr());
        if get.is_null() { return Err("vkGetInstanceProcAddr is unavailable".into()); }
        let mut vk = Vk { get: std::mem::transmute::<*mut c_void, GetProc>(get), instance: ptr::null_mut() };
        let name = c"oxide-vulkan-fill";
        let app = AppInfo { s_type: 0, next: ptr::null(), app: name.as_ptr(), app_v: 1, engine: name.as_ptr(), engine_v: 1, api: VK_API_VERSION_1_1 };
        let info = InstanceInfo { s_type: 1, next: ptr::null(), flags: 0, app: &app, layers: 0, layer_names: ptr::null(), exts: 0, ext_names: ptr::null() };
        let create_instance: unsafe extern "C" fn(*const InstanceInfo, *const c_void, *mut H) -> i32 = vk.f(c"vkCreateInstance")?;
        let mut instance = ptr::null_mut();
        check(create_instance(&info, ptr::null(), &mut instance), "vkCreateInstance")?;
        vk.instance = instance;
        let enumerate: unsafe extern "C" fn(H, *mut u32, *mut H) -> i32 = vk.f(c"vkEnumeratePhysicalDevices")?;
        let mut count = 0u32;
        let status = enumerate(instance, &mut count, ptr::null_mut());
        if (status != VK_SUCCESS && status != VK_INCOMPLETE) || count == 0 { return Err("no physical devices".into()); }
        let mut physicals = vec![ptr::null_mut(); count as usize];
        enumerate(instance, &mut count, physicals.as_mut_ptr());
        let physical = physicals[0];
        let properties: unsafe extern "C" fn(H, *mut u8) = vk.f(c"vkGetPhysicalDeviceProperties")?;
        let mut props = vec![0u8; DEVICE_PROPERTIES_BYTES];
        properties(physical, props.as_mut_ptr());
        let raw = &props[DEVICE_NAME_OFFSET..DEVICE_NAME_OFFSET + DEVICE_NAME_BYTES];
        let device_name = String::from_utf8_lossy(&raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())]).into_owned();
        let families_fn: unsafe extern "C" fn(H, *mut u32, *mut QueueFamily) = vk.f(c"vkGetPhysicalDeviceQueueFamilyProperties")?;
        let mut family_count = 0u32;
        families_fn(physical, &mut family_count, ptr::null_mut());
        let mut families = vec![QueueFamily { flags: 0, count: 0, ts_bits: 0, granularity: [0; 3] }; family_count as usize];
        families_fn(physical, &mut family_count, families.as_mut_ptr());
        let family = families.iter().position(|f| f.count != 0 && f.flags & QUEUE_GRAPHICS_OR_COMPUTE != 0)
            .ok_or("no graphics/compute queue")? as u32;
        let priority = 1.0f32;
        let queue_info = QueueInfo { s_type: ST_DEVICE_QUEUE_CREATE_INFO, next: ptr::null(), flags: 0, family, count: 1, priorities: &priority };
        let device_info = DeviceInfo { s_type: ST_DEVICE_CREATE_INFO, next: ptr::null(), flags: 0, queue_infos: 1, queues: &queue_info, layers: 0, layer_names: ptr::null(), exts: 0, ext_names: ptr::null(), features: ptr::null() };
        let create_device: unsafe extern "C" fn(H, *const DeviceInfo, *const c_void, *mut H) -> i32 = vk.f(c"vkCreateDevice")?;
        let mut device = ptr::null_mut();
        check(create_device(physical, &device_info, ptr::null(), &mut device), "vkCreateDevice")?;
        let get_queue: unsafe extern "C" fn(H, u32, u32, *mut H) = vk.f(c"vkGetDeviceQueue")?;
        let mut queue = ptr::null_mut();
        get_queue(device, family, 0, &mut queue);
        let create_buffer: unsafe extern "C" fn(H, *const BufferInfo, *const c_void, *mut u64) -> i32 = vk.f(c"vkCreateBuffer")?;
        let buffer_info = BufferInfo { s_type: ST_BUFFER_CREATE_INFO, next: ptr::null(), flags: 0, size: FILL_BYTES, usage: BUFFER_USAGE_TRANSFER_DST, sharing: 0, families: 0, family_ptr: ptr::null() };
        let mut buffer = 0u64;
        check(create_buffer(device, &buffer_info, ptr::null(), &mut buffer), "vkCreateBuffer")?;
        let requirements: unsafe extern "C" fn(H, u64, *mut MemReqs) = vk.f(c"vkGetBufferMemoryRequirements")?;
        let mut reqs = MemReqs::default();
        requirements(device, buffer, &mut reqs);
        let mem_props_fn: unsafe extern "C" fn(H, *mut MemProps) = vk.f(c"vkGetPhysicalDeviceMemoryProperties")?;
        let mut mem_props = MemProps { type_count: 0, types: [MemType::default(); 32], heap_count: 0, heaps: [MemHeap::default(); 16] };
        mem_props_fn(physical, &mut mem_props);
        let type_index = host_visible_type(&mem_props, reqs.type_bits, MEMORY_HOST_VISIBLE | MEMORY_HOST_COHERENT)
            .ok_or("no host-visible coherent memory type")?;
        let allocate: unsafe extern "C" fn(H, *const AllocInfo, *const c_void, *mut u64) -> i32 = vk.f(c"vkAllocateMemory")?;
        let mut memory = 0u64;
        check(allocate(device, &AllocInfo { s_type: ST_MEMORY_ALLOCATE_INFO, next: ptr::null(), size: reqs.size, type_index }, ptr::null(), &mut memory), "vkAllocateMemory")?;
        let bind: unsafe extern "C" fn(H, u64, u64, u64) -> i32 = vk.f(c"vkBindBufferMemory")?;
        check(bind(device, buffer, memory, 0), "vkBindBufferMemory")?;
        let map: unsafe extern "C" fn(H, u64, u64, u64, u32, *mut *mut c_void) -> i32 = vk.f(c"vkMapMemory")?;
        let mut mapped = ptr::null_mut();
        check(map(device, memory, 0, FILL_BYTES, 0, &mut mapped), "vkMapMemory")?;
        ptr::write_bytes(mapped as *mut u8, 0, FILL_BYTES as usize);
        let create_pool: unsafe extern "C" fn(H, *const PoolInfo, *const c_void, *mut u64) -> i32 = vk.f(c"vkCreateCommandPool")?;
        let mut pool = 0u64;
        check(create_pool(device, &PoolInfo { s_type: ST_COMMAND_POOL_CREATE_INFO, next: ptr::null(), flags: 0, family }, ptr::null(), &mut pool), "vkCreateCommandPool")?;
        let alloc_cmd: unsafe extern "C" fn(H, *const CmdAllocInfo, *mut H) -> i32 = vk.f(c"vkAllocateCommandBuffers")?;
        let mut cmd = ptr::null_mut();
        check(alloc_cmd(device, &CmdAllocInfo { s_type: ST_COMMAND_BUFFER_ALLOCATE_INFO, next: ptr::null(), pool, level: 0, count: 1 }, &mut cmd), "vkAllocateCommandBuffers")?;
        let begin: unsafe extern "C" fn(H, *const BeginInfo) -> i32 = vk.f(c"vkBeginCommandBuffer")?;
        check(begin(cmd, &BeginInfo { s_type: ST_COMMAND_BUFFER_BEGIN_INFO, next: ptr::null(), flags: ONE_TIME_SUBMIT, inheritance: ptr::null() }), "vkBeginCommandBuffer")?;
        let fill: unsafe extern "C" fn(H, u64, u64, u64, u32) = vk.f(c"vkCmdFillBuffer")?;
        fill(cmd, buffer, 0, FILL_BYTES, PATTERN);
        let end: unsafe extern "C" fn(H) -> i32 = vk.f(c"vkEndCommandBuffer")?;
        check(end(cmd), "vkEndCommandBuffer")?;
        let create_fence: unsafe extern "C" fn(H, *const FenceInfo, *const c_void, *mut u64) -> i32 = vk.f(c"vkCreateFence")?;
        let mut fence = 0u64;
        check(create_fence(device, &FenceInfo { s_type: ST_FENCE_CREATE_INFO, next: ptr::null(), flags: 0 }, ptr::null(), &mut fence), "vkCreateFence")?;
        let submit: unsafe extern "C" fn(H, u32, *const SubmitInfo, u64) -> i32 = vk.f(c"vkQueueSubmit")?;
        let submit_info = SubmitInfo { s_type: ST_SUBMIT_INFO, next: ptr::null(), waits: 0, wait_sems: ptr::null(), wait_stages: ptr::null(), cmds: 1, cmd_ptr: &cmd, signals: 0, signal_sems: ptr::null() };
        check(submit(queue, 1, &submit_info, fence), "vkQueueSubmit")?;
        let wait: unsafe extern "C" fn(H, u32, *const u64, u32, u64) -> i32 = vk.f(c"vkWaitForFences")?;
        check(wait(device, 1, &fence, 1, FENCE_TIMEOUT_NS), "vkWaitForFences")?;
        let words = std::slice::from_raw_parts(mapped as *const u32, (FILL_BYTES / 4) as usize);
        let ok = filled(words);
        let first_bad = words.iter().position(|&w| w != PATTERN);
        let destroy_fence: unsafe extern "C" fn(H, u64, *const c_void) = vk.f(c"vkDestroyFence")?;
        destroy_fence(device, fence, ptr::null());
        let destroy_pool: unsafe extern "C" fn(H, u64, *const c_void) = vk.f(c"vkDestroyCommandPool")?;
        destroy_pool(device, pool, ptr::null());
        let unmap: unsafe extern "C" fn(H, u64) = vk.f(c"vkUnmapMemory")?;
        unmap(device, memory);
        let destroy_buffer: unsafe extern "C" fn(H, u64, *const c_void) = vk.f(c"vkDestroyBuffer")?;
        destroy_buffer(device, buffer, ptr::null());
        let free: unsafe extern "C" fn(H, u64, *const c_void) = vk.f(c"vkFreeMemory")?;
        free(device, memory, ptr::null());
        let destroy_device: unsafe extern "C" fn(H, *const c_void) = vk.f(c"vkDestroyDevice")?;
        destroy_device(device, ptr::null());
        let destroy_instance: unsafe extern "C" fn(H, *const c_void) = vk.f(c"vkDestroyInstance")?;
        destroy_instance(instance, ptr::null());
        if !ok { return Err(format!("device={device_name} pattern mismatch at word {first_bad:?}")); }
        Ok(format!("vulkan-fill: PASS device={device_name} bytes={FILL_BYTES} pattern={PATTERN:#x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_type_selection_honours_both_mask_and_flags() {
        let mut props = MemProps { type_count: 3, types: [MemType::default(); 32], heap_count: 1, heaps: [MemHeap::default(); 16] };
        props.types[0].flags = 0x1;
        props.types[1].flags = MEMORY_HOST_VISIBLE;
        props.types[2].flags = MEMORY_HOST_VISIBLE | MEMORY_HOST_COHERENT;
        assert_eq!(host_visible_type(&props, 0b111, MEMORY_HOST_VISIBLE | MEMORY_HOST_COHERENT), Some(2));
        assert_eq!(host_visible_type(&props, 0b011, MEMORY_HOST_VISIBLE | MEMORY_HOST_COHERENT), None);
    }

    #[test]
    fn readback_requires_every_word_to_match() {
        assert!(filled(&[PATTERN; 8]));
        let mut words = [PATTERN; 8];
        words[7] = 0;
        assert!(!filled(&words));
        assert!(!filled(&[]));
    }

    #[test]
    fn vulkan_record_layouts_match_the_c_abi() {
        assert_eq!(std::mem::size_of::<MemProps>(), 520);
        assert_eq!(std::mem::size_of::<SubmitInfo>(), 72);
        assert_eq!(std::mem::size_of::<BufferInfo>(), 56);
        assert_eq!(std::mem::offset_of!(BufferInfo, size), 24);
    }
}
