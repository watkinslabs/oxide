// EFI firmware interface after ExitBootServices: runtime services and the RTC
// they expose (`rtc-efi`).
//
// Module manifest:
// - `uapi`: UEFI ABI records, table offsets, GUIDs and flag bits.
// - `time`: EFI_TIME → `rtc_time` conversion, pure and ungated.
// - `memmap`: memory-map descriptor decode, runtime-region protection and
//   virtual→physical translation, pure and ungated.
// - `config`: configuration-table walk for the runtime-properties mask.
// - `runtime`: runtime-services page table, enablement and calls (aarch64;
//   other architectures have no EFI runtime path).
// - `rtc`: the `rtc-efi` device registered with the RTC owner.

pub mod uapi;
pub mod time;
pub mod memmap;
pub mod config;
#[cfg(target_arch = "aarch64")]
#[path = "efi/runtime_arm.rs"]
pub mod runtime;
#[cfg(not(target_arch = "aarch64"))]
#[path = "efi/runtime_none.rs"]
pub mod runtime;
pub mod rtc;

#[cfg(test)]
#[path = "efi/tests/mod.rs"]
mod tests;
