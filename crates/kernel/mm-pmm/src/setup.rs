// PMM setup module manifest.
//
// `boot_init` owns BootInfo memmap ingestion, HHDM backing, static PMM storage.
// `fwmap` retains the firmware-owned ranges the boot map described.
// `frame_alloc` owns single-frame allocation entry points and alloc-time checks.
// `refs` owns PageMeta refcount/mapcount transitions.
// `metadata` owns PageMeta installation, reclaim metadata, debug attribution.
// `page_lock` owns the blocking per-page lock slow path and bounded wait table.
// `rmap` owns the tagged PageMeta mapping owner.
// `contig` owns contiguous allocation and final frame free paths.
// `direct_map` owns kernel linear-map granularity and translation-validity control.
// `alloc_integrity` owns debug-cow shadow allocation tracking.
// `pagecache_frames` names this allocator to the page cache, so a cached page
//   can be a frame a user page table points at.
// `tests` owns setup unit tests.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::{Pfn, PAGE_SHIFT, PAGE_SIZE_BYTES};
use crate::{BITMAP_SLOTS, Error as PmmError, HIBERNATE_FORBIDDEN_SLOT,
            PAGEBLOCK_TYPE_SLOT, PageBacking, PcpStorage, Pmm, UsableRegion, PCP_BITMAP_SLOT};

use boot_info::{BootInfo, BootMemKind, BootMemRegion};

mod fwmap;
mod topology;
mod boot_init;
mod frame_alloc;
mod refs;
mod metadata;
mod page_lock;
mod rmap;
mod file_writeback;
pub use file_writeback::clean_file_page_mappings;
mod contig;
mod direct_map;
mod page_tables;
mod pagecache_frames;
mod percpu;
#[cfg(feature = "debug-cow")]
#[cfg(feature = "debug-cow")]
mod alloc_integrity;
#[cfg(test)]
mod tests;

pub use boot_init::{HhdmBacking, KernelHibernateFrame, KernelHibernateSavedFrame, KernelIrqGate, KernelPmm, MAX_REGIONS, SetupError, direct_map_base, init_from_boot_info, pmm_static, usable_regions};
pub use fwmap::{firmware_regions, FirmwareRegion, MAX_FIRMWARE_REGIONS};
pub use topology::{memory_topology, MemoryRegion, MAX_MEMORY_REGIONS};
pub use frame_alloc::{acquire_mapping_ref, alloc_one_frame, alloc_one_frame_below, alloc_object_frame, alloc_movable_object_frame, alloc_raw_frame, alloc_raw_frame_below, alloc_raw_frame_nowait, copy_frame_from, frame_ptr, migrate_movable_object_frame, release_movable_object_frame, release_object_frame, zero_frame};
pub use refs::{can_reuse_anon_exclusive, dec_and_maybe_free_frame, dec_object_ref_and_maybe_free_frame, dec_ref_no_free, frame_refcount, inc_object_ref, inc_ref};
#[cfg(target_os = "oxide-kernel")]
pub(crate) use metadata::isolate_anon_pfn_with_pin;
pub use metadata::{admit_anon_lru, admit_file_lru, admit_shmem_lru, classify_file_page, classify_shmem_page, clear_anon_exclusive, frame_mapcount, init_page_meta, init_page_meta_from_storage, init_page_meta_with_native_storage, isolate_anon_lru_pfn, isolate_inactive_anon_lru, isolate_inactive_anon_lru_memcg, isolate_inactive_file_lru, mark_lru_referenced, memcg_for_pa, native_page_base, native_page_for_pa, native_page_pa, page_index_for_pa, pfn_max_from_boot_info, publish_file_cache_page, putback_isolated_lru, reclaim_snapshot, release_isolated_lru, rmap_aware_dec_and_maybe_free, set_lru_unevictable, set_memcg_for_pa, unlink_lru_for_final_free, unpublish_file_cache_page};
#[cfg(target_os = "oxide-kernel")]
pub(crate) use metadata::age_anon_for_hibernate;
pub use page_lock::{lock_file_cache_page, lock_page, try_lock_page, unlock_page};
pub use pagecache_frames::install_page_cache_frames;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use rmap::anon_owner_and_index;
pub use rmap::{anon_vma_for_pa, clear_anon_rmap_for_pa, clear_file_rmap_for_pa, file_owner_and_index_for_pa, file_rmap_for_pa, set_anon_rmap_for_pa, set_file_rmap_for_pa};
// free-while-mapped peer-scan repair: opt-in DIAG only. The always-on
// never-free-a-mapped-page invariant lives in `refs::release_frame_on_zero`
// (cheap own-mapcount check); the expensive cross-AS page-table scan below is
// a `debug-fwm` backstop for an under-count, not a production hot path.
#[cfg(feature = "debug-fwm")]
pub use refs::repair_frame_counts;
#[cfg(feature = "debug-fwm")]
pub use metadata::fwm_peer_maps;
#[cfg(feature = "debug-atexit")]
pub use metadata::set_dec_ctx;
pub(crate) use metadata::page_meta;
pub use contig::{alloc_contig, alloc_contig_below, alloc_contig_object, alloc_contig_object_below, free_contig, free_contig_object, free_one_frame};
pub(crate) use contig::alloc_contig_nowait;
pub use direct_map::{can_set_direct_map, flush_kernel_page, flush_kernel_range, kernel_page_present, kernel_range_is_executable, set_direct_map_default_noflush, set_direct_map_invalid_noflush, set_memory_rox, set_memory_rw_nx};
pub use page_tables::{alloc_page_table_frame, page_table_snapshot, PageTableSnapshot};
pub use percpu::{alloc_percpu_page, percpu_snapshot, PerCpuSnapshot};
pub use crate::watermark::{allocation_policy, watermark_snapshot, AllocationPolicy, WatermarkSnapshot};
#[cfg(target_os = "oxide-kernel")]
pub use crate::kswapd::spawn_kswapd;
