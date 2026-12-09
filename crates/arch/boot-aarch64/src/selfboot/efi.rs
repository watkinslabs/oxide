use super::{EFI_CMDLINE, EFI_CMDLINE_LEN, EFI_CMDLINE_MAX, EFI_FB_BASE, EFI_FB_BLUE_MASK, EFI_FB_BYTES, EFI_FB_FORMAT, EFI_FB_GREEN_MASK, EFI_FB_HEIGHT, EFI_FB_PIXELS_PER_SCANLINE, EFI_FB_RED_MASK, EFI_FB_RESERVED_MASK, EFI_FB_WIDTH, EFI_RSDP_PA, EFI_SYSTAB_PA, EFI_TYPE_PAGES};
use core::sync::atomic::Ordering;

/// EFI device-tree config-table GUID (gFdtTableGuid,
/// b1b621d5-f19c-41a5-830b-d9152c69aae0) in EFI mixed-endian byte order:
/// Data1/2/3 little-endian, Data4 big-endian.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const FDT_TABLE_GUID: [u8; 16] = [
    0xd5, 0x21, 0xb6, 0xb1, 0x9c, 0xf1, 0xa5, 0x41,
    0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0,
];

/// EFI ACPI 2.0 config-table GUID (gEfiAcpi20TableGuid,
/// 8868e871-e4f1-11d3-bc22-0080c73c8881) in EFI mixed-endian byte order.
/// Its VendorTable pointer is the ACPI RSDP physical address.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const ACPI_20_TABLE_GUID: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11,
    0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];

/// `EFI_RT_PROPERTIES_TABLE_GUID` (eb66918a-7eef-402a-842e-931d21c38ae9) in
/// EFI mixed-endian byte order; its table says which runtime services remain
/// supported after ExitBootServices.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const RT_PROPERTIES_TABLE_GUID: [u8; 16] = [
    0x8a, 0x91, 0x66, 0xeb, 0xef, 0x7e, 0x2a, 0x40,
    0x84, 0x2e, 0x93, 0x1d, 0x21, 0xc3, 0x8a, 0xe9,
];
/// `EFI_RT_PROPERTIES_TABLE.RuntimeServicesSupported` offset and the
/// SetVirtualAddressMap bit in it.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const RT_PROPERTIES_SUPPORTED: usize = 4;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP: u32 = 0x0080;
/// `EFI_SYSTEM_TABLE.RuntimeServices` and
/// `EFI_RUNTIME_SERVICES.SetVirtualAddressMap` slots.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const SYSTAB_RUNTIME: usize = 0x58;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const RT_SET_VIRTUAL_ADDRESS_MAP: usize = 0x38;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const EFI_LOADER_DATA: u32 = 2;

/// EFI loaded-image protocol GUID (gEfiLoadedImageProtocolGuid,
/// 5b1b31a1-9562-11d2-8e3f-00a0c969723b) in EFI mixed-endian byte order.
/// Its interface carries the command line the bootloader passed us.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const LOADED_IMAGE_GUID: [u8; 16] = [
    0xa1, 0x31, 0x1b, 0x5b, 0x62, 0x95, 0xd2, 0x11,
    0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
];

/// EFI graphics-output and console-output-device protocol identifiers.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const GRAPHICS_OUTPUT_GUID: [u8; 16] = [
    0xde, 0xa9, 0x42, 0x90, 0xdc, 0x23, 0x38, 0x4a,
    0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a,
];
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const CONSOLE_OUT_DEVICE_GUID: [u8; 16] = [
    0x2c, 0x6f, 0xb3, 0xd3, 0x51, 0xd5, 0xd4, 0x11,
    0x9a, 0x46, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];

/// `EFI_BOOT_SERVICES.HandleProtocol` slot (UEFI 2.x table order).
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const BS_HANDLE_PROTOCOL: usize = 0x98;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const BS_ALLOCATE_POOL: usize = 0x40;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const BS_FREE_POOL: usize = 0x48;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const BS_LOCATE_HANDLE_BUFFER: usize = 0x138;
/// `EFI_LOADED_IMAGE_PROTOCOL.LoadOptionsSize` (UINT32) and `.LoadOptions`
/// (pointer) field offsets under LP64 natural alignment.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const LOADED_IMAGE_OPTIONS_SIZE: usize = 0x30;
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const LOADED_IMAGE_OPTIONS: usize = 0x38;

/// Capture the bootloader command line from the loaded-image protocol's
/// UTF-16 `LoadOptions` into `EFI_CMDLINE`, decoded to UTF-8.
///
/// Must run while boot services are alive (before `ExitBootServices`) — the
/// protocol lookup is a boot-services call and the options buffer is
/// firmware-owned memory that need not survive the exit, so the bytes are
/// copied out here rather than referenced later.
///
/// # SAFETY: called once from `efi_stub_setup` with the firmware `handle` and
/// a live `boot_services` table; writes only the two boot-owned statics.
/// # C: O(load_options_size)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
unsafe fn capture_load_options(boot_services: *const u8, handle: u64) {
    // SAFETY: boot_services is the live EFI_BOOT_SERVICES table; the
    // HandleProtocol slot holds an AAPCS64 fn pointer per UEFI 2.x.
    unsafe {
        type HandleProtocolFn = extern "C" fn(u64, *const u8, *mut *const u8) -> u64;
        let handle_protocol: HandleProtocolFn =
            core::mem::transmute(*(boot_services.add(BS_HANDLE_PROTOCOL) as *const u64));
        let mut image: *const u8 = core::ptr::null();
        if handle_protocol(handle, LOADED_IMAGE_GUID.as_ptr(), &mut image) != 0 { return; }
        if image.is_null() { return; }
        let size = *(image.add(LOADED_IMAGE_OPTIONS_SIZE) as *const u32);
        let options = *(image.add(LOADED_IMAGE_OPTIONS) as *const *const u16);
        if options.is_null() { return; }
        let count = crate::efi_cmdline::load_options_units(size);
        if count == 0 { return; }
        let units = core::slice::from_raw_parts(options, count);
        let mut n = 0usize;
        crate::efi_cmdline::utf16_to_utf8(units, |b| {
            if n >= EFI_CMDLINE_MAX { return false; }
            EFI_CMDLINE[n].store(b, core::sync::atomic::Ordering::Release);
            n += 1;
            true
        });
        EFI_CMDLINE_LEN.store(n as u64, core::sync::atomic::Ordering::Release);
    }
}

/// Capture the firmware-selected linear GOP before boot services disappear.
/// The console-associated GOP wins; a usable non-console GOP is the fallback.
/// # SAFETY: runs once while all referenced UEFI boot-service tables live.
/// # C: O(number of GOP handles)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
unsafe fn capture_framebuffer(boot_services: *const u8) {
    type LocateHandleBufferFn = extern "C" fn(u32, *const u8, *const u8, *mut usize, *mut *mut u64) -> u64;
    type HandleProtocolFn = extern "C" fn(u64, *const u8, *mut *const u8) -> u64;
    type FreePoolFn = extern "C" fn(*mut u8) -> u64;
    // SAFETY: function slots and returned protocol records follow the UEFI
    // ABI; all reads occur before ExitBootServices invalidates the services.
    unsafe {
        let locate: LocateHandleBufferFn = core::mem::transmute(*(boot_services.add(BS_LOCATE_HANDLE_BUFFER) as *const u64));
        let handle_protocol: HandleProtocolFn = core::mem::transmute(*(boot_services.add(BS_HANDLE_PROTOCOL) as *const u64));
        let free_pool: FreePoolFn = core::mem::transmute(*(boot_services.add(BS_FREE_POOL) as *const u64));
        let mut count = 0usize;
        let mut handles: *mut u64 = core::ptr::null_mut();
        // LocateByProtocol is 2. Firmware owns the returned pool buffer until
        // FreePool, so it is consumed and released in this same boot phase.
        if locate(2, GRAPHICS_OUTPUT_GUID.as_ptr(), core::ptr::null(), &mut count, &mut handles) != 0 || handles.is_null() { return; }
        let mut first = None;
        let mut selected = None;
        for index in 0..count {
            let handle = *handles.add(index);
            let mut gop: *const u8 = core::ptr::null();
            if handle_protocol(handle, GRAPHICS_OUTPUT_GUID.as_ptr(), &mut gop) != 0 || gop.is_null() { continue; }
            let mode = *(gop.add(24) as *const *const u8);
            if mode.is_null() { continue; }
            let info = *(mode.add(8) as *const *const u8);
            if info.is_null() { continue; }
            let raw = crate::efi_gop::GopMode {
                base_pa: *(mode.add(24) as *const u64), bytes: *(mode.add(32) as *const u64),
                width: *(info.add(4) as *const u32), height: *(info.add(8) as *const u32),
                pixel_format: *(info.add(12) as *const u32), red_mask: *(info.add(16) as *const u32),
                green_mask: *(info.add(20) as *const u32), blue_mask: *(info.add(24) as *const u32),
                reserved_mask: *(info.add(28) as *const u32), pixels_per_scanline: *(info.add(32) as *const u32),
            };
            if crate::efi_gop::framebuffer(raw).is_none() { continue; }
            if first.is_none() { first = Some(raw); }
            let mut console: *const u8 = core::ptr::null();
            if handle_protocol(handle, CONSOLE_OUT_DEVICE_GUID.as_ptr(), &mut console) == 0 {
                selected = Some(raw);
                break;
            }
        }
        let raw = selected.or(first);
        let _ = free_pool(handles.cast());
        let Some(raw) = raw else { return };
        EFI_FB_BYTES.store(raw.bytes, Ordering::Relaxed);
        EFI_FB_WIDTH.store(u64::from(raw.width), Ordering::Relaxed);
        EFI_FB_HEIGHT.store(u64::from(raw.height), Ordering::Relaxed);
        EFI_FB_FORMAT.store(u64::from(raw.pixel_format), Ordering::Relaxed);
        EFI_FB_RED_MASK.store(u64::from(raw.red_mask), Ordering::Relaxed);
        EFI_FB_GREEN_MASK.store(u64::from(raw.green_mask), Ordering::Relaxed);
        EFI_FB_BLUE_MASK.store(u64::from(raw.blue_mask), Ordering::Relaxed);
        EFI_FB_RESERVED_MASK.store(u64::from(raw.reserved_mask), Ordering::Relaxed);
        EFI_FB_PIXELS_PER_SCANLINE.store(u64::from(raw.pixels_per_scanline), Ordering::Relaxed);
        EFI_FB_BASE.store(raw.base_pa, Ordering::Release);
    }
}

/// EFI-stub bring-up, called from `_arm_entry` when entered MMU-on (GRUB
/// `linux` / UEFI LoadImage). Walks the EFI configuration table for the
/// flattened device tree, then sizes the memory map and calls
/// `ExitBootServices` (retry loop — the map key goes stale if the
/// firmware mutates the map between calls). Returns the DTB phys (== VA
/// under the firmware's identity map) for the trampoline; the caller
/// disables the MMU on return. Touches only its args, the stack, and the
/// firmware tables — no kernel statics (HHDM/klog aren't up yet).
///
/// EFI_SYSTEM_TABLE / EFI_BOOT_SERVICES field offsets per UEFI 2.x;
/// AArch64 UEFI uses AAPCS64 so the fn pointers are plain `extern "C"`.
///
/// # SAFETY: invoked once from the asm EFI entry with valid firmware
/// `handle`/`systab`; boot services live until ExitBootServices returns.
/// # C: O(config_entries + memmap_descriptors)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
pub unsafe extern "C" fn efi_stub_setup(handle: u64, systab: *const u8) -> u64 {
    // SAFETY: systab is the firmware EFI_SYSTEM_TABLE; offsets 0x60/0x68/
    // 0x70 are BootServices/NumberOfTableEntries/ConfigurationTable.
    unsafe {
        let boot_services = *(systab.add(0x60) as *const *const u8);
        let num_entries   = *(systab.add(0x68) as *const u64);
        let cfg_table     = *(systab.add(0x70) as *const *const u8);

        // Walk the config table (24 bytes each: 16-byte GUID + 8-byte
        // VendorTable pointer) for BOTH the FDT and the ACPI 2.0 RSDP. Don't
        // break early — UEFI may carry either or both, and we want each.
        let mut dtb: u64 = 0;
        let mut rsdp: u64 = 0;
        let mut rt_supported_svam = true;
        let mut i: u64 = 0;
        while i < num_entries {
            let ent = cfg_table.add((i * 24) as usize);
            let mut fdt_hit = true;
            let mut acpi_hit = true;
            let mut rt_prop_hit = true;
            let mut k = 0usize;
            while k < 16 {
                let b = *ent.add(k);
                if b != FDT_TABLE_GUID[k]  { fdt_hit = false; }
                if b != ACPI_20_TABLE_GUID[k] { acpi_hit = false; }
                if b != RT_PROPERTIES_TABLE_GUID[k] { rt_prop_hit = false; }
                k += 1;
            }
            if fdt_hit  { dtb  = *(ent.add(16) as *const u64); }
            if acpi_hit { rsdp = *(ent.add(16) as *const u64); }
            if rt_prop_hit {
                let table = *(ent.add(16) as *const *const u8);
                let mask = *(table.add(RT_PROPERTIES_SUPPORTED) as *const u32);
                rt_supported_svam = mask & RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP != 0;
            }
            i += 1;
        }
        // Without SetVirtualAddressMap the runtime regions keep their
        // physical addresses and the firmware is called on them as they are.
        let novamap = !rt_supported_svam;
        // Publish the RSDP for build_boot_info (FDT goes back in x0).
        EFI_RSDP_PA.store(rsdp, core::sync::atomic::Ordering::Release);
        // …and the system table itself, which is what a LATER kernel needs:
        // it reaches ACPI through the configuration tables this heads, and on
        // this firmware ACPI is the only description of processors, interrupt
        // controller, timer and console there is.
        EFI_SYSTAB_PA.store(systab as u64, core::sync::atomic::Ordering::Release);

        // Command line, while boot services still answer protocol lookups.
        // SAFETY: same firmware contract as this fn's caller; boot services
        // are alive until the ExitBootServices below returns.
        capture_load_options(boot_services, handle);
        // Graphics must be captured before ExitBootServices for the same
        // reason as load options: GOP is a boot-services protocol.
        capture_framebuffer(boot_services);

        // GetMemoryMap @ bs+0x38, AllocatePool @ bs+0x40,
        // ExitBootServices @ bs+0xE8.
        type GetMemoryMapFn =
            extern "C" fn(*mut u64, *mut u8, *mut u64, *mut u64, *mut u32) -> u64;
        type AllocatePoolFn = extern "C" fn(u32, usize, *mut *mut u8) -> u64;
        type ExitBootServicesFn = extern "C" fn(u64, u64) -> u64;
        let get_memory_map: GetMemoryMapFn =
            core::mem::transmute(*(boot_services.add(0x38) as *const u64));
        let allocate_pool: AllocatePoolFn =
            core::mem::transmute(*(boot_services.add(BS_ALLOCATE_POOL) as *const u64));
        let exit_boot_services: ExitBootServicesFn =
            core::mem::transmute(*(boot_services.add(0xE8) as *const u64));

        use crate::efi_exit::{exit_with_map, map_capacity, DESC_MIN, LOAD_ERROR};
        const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
        let (mut size, mut key, mut stride, mut version) = (0, 0, 0, 0);
        let status = get_memory_map(&mut size, core::ptr::null_mut(), &mut key, &mut stride, &mut version);
        let Some(capacity) = map_capacity(status, size, stride) else { return LOAD_ERROR };
        let mut buf = core::ptr::null_mut();
        let status = allocate_pool(EFI_ACPI_RECLAIM_MEMORY, capacity, &mut buf);
        if status != 0 { return status; }
        if buf.is_null() { return LOAD_ERROR; }
        // The SetVirtualAddressMap argument: runtime descriptors only, so no
        // larger than the map itself. Allocated now, while allocation is legal.
        let mut virtmap: *mut u8 = core::ptr::null_mut();
        if !novamap {
            let status = allocate_pool(EFI_LOADER_DATA, capacity, &mut virtmap);
            if status != 0 || virtmap.is_null() { return if status != 0 { status } else { LOAD_ERROR }; }
        }
        let mut virtmap_count = 0usize;
        let firmware_dtb = dtb;
        let result = exit_with_map(|| {
            size = capacity as u64;
            let status = get_memory_map(&mut size, buf, &mut key, &mut stride, &mut version);
            if status != 0 { return Err(status); }
            if stride < DESC_MIN || size == 0 || size > capacity as u64 || size % stride != 0
                || size > u32::MAX as u64 { return Err(LOAD_ERROR); }
            // The complete map stays in its own firmware allocation. Only the final key is consumed.
            super::efi_memmap::retain(buf, size as u32, stride as u32, version);
            let map = core::slice::from_raw_parts_mut(buf, size as usize);
            let out: &mut [u8] = if novamap { &mut [] } else { core::slice::from_raw_parts_mut(virtmap, capacity) };
            virtmap_count = crate::efi_memmap_edit::assign_virtmap(map, stride as usize, novamap, out)
                .ok_or(LOAD_ERROR)?;
            for total in &EFI_TYPE_PAGES { total.store(0, Ordering::Relaxed); }
            for d in map.chunks_exact(stride as usize) {
                let ty = u32::from_le_bytes(d[0..4].try_into().unwrap()) as usize;
                let pages = u64::from_le_bytes(d[24..32].try_into().unwrap());
                if let Some(total) = EFI_TYPE_PAGES.get(ty) { total.fetch_add(pages, Ordering::Relaxed); }
            }
            if firmware_dtb == 0 {
                dtb = super::synth_fdt::build();
                if dtb == 0 { return Err(LOAD_ERROR); }
            }
            Ok(key)
        }, |k| exit_boot_services(handle, k));
        if let Err((status, attempted_exit)) = result {
            if !attempted_exit {
                let free_pool: extern "C" fn(*mut u8) -> u64 =
                    core::mem::transmute(*(boot_services.add(BS_FREE_POOL) as *const u64));
                free_pool(buf);
                if !virtmap.is_null() { free_pool(virtmap); }
            }
            return status;
        }
        if !novamap {
            // Install the runtime virtual map. Past the point of no return: on
            // failure every runtime region is stamped as unmapped, and the
            // kernel leaves runtime services off.
            type SetVirtualAddressMapFn = extern "C" fn(usize, usize, u32, *mut u8) -> u64;
            let runtime = *(systab.add(SYSTAB_RUNTIME) as *const *const u8);
            let svam: SetVirtualAddressMapFn =
                core::mem::transmute(*(runtime.add(RT_SET_VIRTUAL_ADDRESS_MAP) as *const u64));
            let status = svam(virtmap_count * stride as usize, stride as usize, version, virtmap);
            if status != 0 {
                let map = core::slice::from_raw_parts_mut(buf, size as usize);
                crate::efi_memmap_edit::mark_no_virtual_mapping(map, stride as usize);
            }
        }
        dtb
    }
}
