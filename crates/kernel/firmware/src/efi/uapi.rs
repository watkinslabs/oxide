//! UEFI ABI used after ExitBootServices (UEFI 2.x, AArch64 LP64 layout).

/// `EFI_SYSTEM_TABLE.RuntimeServices` (pointer).
pub const SYSTAB_RUNTIME: usize = 0x58;
/// `EFI_SYSTEM_TABLE.NumberOfTableEntries` (UINTN).
pub const SYSTAB_NR_TABLES: usize = 0x68;
/// `EFI_SYSTEM_TABLE.ConfigurationTable` (pointer).
pub const SYSTAB_TABLES: usize = 0x70;
/// Bytes of `EFI_SYSTEM_TABLE` through `ConfigurationTable`.
pub const SYSTAB_BYTES: usize = 0x78;
/// `EFI_RUNTIME_SERVICES.GetTime`.
pub const RT_GET_TIME: usize = 0x18;
/// `EFI_RUNTIME_SERVICES.SetTime`.
pub const RT_SET_TIME: usize = 0x20;
/// `EFI_RUNTIME_SERVICES.SetVirtualAddressMap`.
pub const RT_SET_VIRTUAL_ADDRESS_MAP: usize = 0x38;
/// One `EFI_CONFIGURATION_TABLE` entry: GUID + VendorTable pointer.
pub const CONFIG_ENTRY_BYTES: usize = 24;
/// Offset of VendorTable in a configuration-table entry.
pub const CONFIG_ENTRY_TABLE: usize = 16;

/// `EFI_RT_PROPERTIES_TABLE_GUID` eb66918a-7eef-402a-842e-931d21c38ae9 in
/// EFI byte order.
pub const RT_PROPERTIES_TABLE_GUID: [u8; 16] = [
    0x8a, 0x91, 0x66, 0xeb, 0xef, 0x7e, 0x2a, 0x40,
    0x84, 0x2e, 0x93, 0x1d, 0x21, 0xc3, 0x8a, 0xe9,
];
/// `EFI_RT_PROPERTIES_TABLE.RuntimeServicesSupported` (UINT32) offset.
pub const RT_PROPERTIES_SUPPORTED: usize = 4;
/// `EFI_RT_SUPPORTED_GET_TIME`.
pub const RT_SUPPORTED_GET_TIME: u32 = 0x0001;
/// `EFI_RT_SUPPORTED_SET_TIME`.
pub const RT_SUPPORTED_SET_TIME: u32 = 0x0002;
/// `EFI_RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP`.
pub const RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP: u32 = 0x0080;
/// Every runtime service; the assumption without a properties table.
pub const RT_SUPPORTED_ALL: u32 = 0x3fff;
/// `EFI_RT_SUPPORTED_TIME_SERVICES`.
pub const RT_SUPPORTED_TIME_SERVICES: u32 = RT_SUPPORTED_GET_TIME | RT_SUPPORTED_SET_TIME;

/// `EFI_SUCCESS`.
pub const EFI_SUCCESS: u64 = 0;

/// Memory-descriptor field offsets.
pub const DESC_TYPE: usize = 0;
pub const DESC_PHYS: usize = 8;
pub const DESC_VIRT: usize = 16;
pub const DESC_PAGES: usize = 24;
pub const DESC_ATTR: usize = 32;
/// Smallest descriptor carrying `Attribute`.
pub const DESC_MIN: usize = 40;
/// EFI page size.
pub const EFI_PAGE_BYTES: u64 = 4096;
/// `VirtualStart` of a runtime region no virtual map was installed for.
pub const NO_VIRT_MAPPING: u64 = u64::MAX;

/// Memory types.
pub const EFI_RUNTIME_SERVICES_CODE: u32 = 5;
pub const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
pub const EFI_MEMORY_MAPPED_IO: u32 = 11;
/// Memory attributes.
pub const EFI_MEMORY_WB: u64 = 1 << 3;
pub const EFI_MEMORY_WP: u64 = 1 << 12;
pub const EFI_MEMORY_RP: u64 = 1 << 13;
pub const EFI_MEMORY_XP: u64 = 1 << 14;
pub const EFI_MEMORY_RO: u64 = 1 << 17;
pub const EFI_MEMORY_RUNTIME: u64 = 1 << 63;

/// `EFI_TIME.Daylight`: adjust for daylight saving.
pub const EFI_TIME_ADJUST_DAYLIGHT: u8 = 0x01;
/// `EFI_TIME.Daylight`: time is in daylight saving.
pub const EFI_TIME_IN_DAYLIGHT: u8 = 0x02;
/// `EFI_TIME.TimeZone`: local time, offset unknown.
pub const EFI_UNSPECIFIED_TIMEZONE: i16 = 0x07ff;

/// `EFI_TIME`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EfiTime {
    pub year: u16, pub month: u8, pub day: u8, pub hour: u8, pub minute: u8, pub second: u8,
    pub pad1: u8, pub nanosecond: u32, pub timezone: i16, pub daylight: u8, pub pad2: u8,
}

/// `EFI_TIME_CAPABILITIES`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EfiTimeCap { pub resolution: u32, pub accuracy: u32, pub sets_to_zero: u8 }
