#![no_std]
#![cfg(target_os = "oxide-kernel")]
//! Boot-time integration smoke tests per `42`. Per-submodule
//! debug-* feature gates externalize R06 klog gating.
#[macro_use] extern crate kmacros;
extern crate alloc;
#[cfg(feature = "debug-pmm")]
pub mod pmm;
#[cfg(feature = "debug-memtest")]
pub mod memtest;

#[cfg(feature = "debug-sched")]
pub mod canary;
pub mod device_map;
mod init_image;
pub mod elf;
#[cfg(target_arch = "aarch64")]
pub mod elf_arm;
#[cfg(feature = "debug-sched")]
pub mod ksched;
#[cfg(feature = "debug-vmm")]
pub mod mmuops;
#[cfg(feature = "debug-vmm")]
pub mod pf_recover;
#[cfg(feature = "debug-sched")]
pub mod preempt;
#[cfg(feature = "debug-vmm")]
pub mod user_map;
pub mod userspace;
#[cfg(target_arch = "aarch64")]
pub mod userspace_arm;
