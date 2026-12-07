// User address-space module manifest.
//
// `state` owns global AS/HHDM state and CPU/mm cpumask helpers.
// `foreign` owns foreign-root copy helpers, PTE permission rewrites, rmap walks.
// `remote_vm` owns faulting remote access (process_vm_*, ptrace, /proc/PID/mem).
// `teardown` owns AS page-table teardown and fault classification helpers.
// `debug` owns cfg-gated fault diagnostics and debug watch hooks.
// `fault` owns arch fault dispatch and demand-page resolution.
// `uffd` owns userfaultfd fault interception and poisoned-page reporting.
// `mmap` owns mmap syscall glue.
// `unmap` owns madvise/munmap page eviction glue.
// `diag` owns file-page diagnostics; `prefault` owns eager range population.
// `signal` owns SIGSEGV delivery.
// `swap_in` owns the one authoritative swap-PTE-to-RAM restoration path.
// `swapoff` owns live-area drain orchestration across all address spaces.
// `accounting` owns PTE-derived resident/swap observation for procfs.
// `mlock` owns the mlock-family VMA transition, present-frame LRU moves and populate for any mm.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use alloc::sync::Arc;

use vmm::{AddressSpace, FaultAccess, FaultKind, VmaBacking, VmaFlags, VmaProt};
use hal::{UserVirtAddr, USER_VA_END};

mod signal;
mod accounting;
mod swap_in;
mod swapoff;
pub(crate) mod pageout;
mod state;
mod foreign;
mod remote_vm;
mod dump_page;
mod mprotect;
mod tlb;
use tlb::flush_user_range;
mod teardown;
#[cfg(any(feature = "debug-cow", feature = "debug-displaystack", all(feature = "debug-mount", target_arch = "x86_64")))]
mod debug;
mod fault;
pub(crate) mod uffd;
mod mmap;
mod unmap;
mod mremap;
mod diag;
mod prefault;
mod mlock;
mod rlimit_as;

pub use accounting::{range_memory_stats, RangeMemoryStats};
pub use rlimit_as::{admit_as_growth, admit_current_as_growth, stack_growth_caps};
#[cfg(target_arch = "x86_64")]
pub use signal::force_user_fault_x86;
#[cfg(target_arch = "aarch64")]
pub use signal::force_user_fault_arm;

#[cfg(feature = "debug-cow")]
use state::current_cpu_idx;
use state::HHDM_OFFSET;
pub use state::{clone_global_arc, hhdm_offset, init, with};
pub use dump_page::{get_dump_page, DumpPage};
pub use remote_vm::{access_remote_read, access_remote_write};
pub use foreign::{ pin_writable_user_page, read_foreign_user, rmap_walk_anon_pa, unmap_truncated_file_range, write_foreign_user};
#[cfg(feature = "debug-cow")]
use foreign::read_foreign_leaf;
#[cfg(all(feature = "debug-mount", target_arch = "x86_64"))]
use foreign::read_foreign_leaf_pa;
#[cfg(target_arch = "x86_64")]
pub use teardown::classify_x86_pf;
#[cfg(target_arch = "aarch64")]
pub use teardown::classify_arm_abort;
pub use teardown::{exit_mmap, free_unpublished_root, install_teardown, mmdrop, prot_from_linux};
#[cfg(all(feature = "debug-mount", target_arch = "x86_64"))]
pub use debug::{install_lock_step_hook, lock_step_hook};
#[cfg(feature = "debug-cow")]
use debug::segv_dump;
#[cfg(feature = "debug-displaystack")]
#[cfg(all(feature = "debug-displaystack", target_arch = "aarch64"))]
use debug::dump_arm_vmas;
pub use fault::user_fault_handler;
pub use swapoff::drain_swap_area;
pub use swap_in::restore_swap_for_fork;
pub use mmap::{glue_mmap, glue_mmap_with_file};
pub use mmap::populate_current_range;
pub use pageout::{flush_reclaim_mapping, pageout_anon_range};
pub use crate::munmap_range::validate_munmap_range;
pub use unmap::{zap_vma_leaves, evict_foreign_pages_in_range, evict_pages_in_range, glue_munmap, munmap_in};
pub use mremap::move_pages;
#[cfg(target_arch = "x86_64")]
pub use diag::diag_verify_file_pages;
pub use mlock::{mlock_fixup, mlockall, mm_populate, munlockall};
pub use prefault::{prefault_stack, prefault_user_range, prefault_user_range_with_access};
