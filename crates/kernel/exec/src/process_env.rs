//! Module manifest: builder publishes the process arena; thread_teb the TEB of every thread; layout owns offsets;
//! processor_features owns the published feature-vector numbering and maps
//! architectural identification onto it for every architecture, not just the
//! host one, so both mappings stay testable from either;
//! user_shared_data builds the fixed read-only NT shared page image;
//! user_shared_time encodes its clock fields and their lock-free store order;
//! user_shared_frame owns the one system-wide frame every NT process maps and
//! the timer-tick publication into it;
//! debug_options builds the WINEDEBUG channel table published above the PEB;
//! publish updates catalog-owned regions; runtime provides bounded environment views;
//! startup publishes creator-supplied STARTUPINFO fields and strings;
//! system_facts writes the OS version, critical-section timeout and heap defaults every PEB starts with;
//! api_set maps the catalog's API-set namespace as the process `PEB.ApiSetMap`;
//! reservation places self-addressed kernel-built content without freeing its range.
mod layout;
mod api_set;
mod reservation;
pub mod processor_features;
mod user_shared_data;
mod user_shared_time;
mod user_shared_frame;
mod builder;
mod thread_teb;
mod system_facts;
mod startup;
mod debug_options;
mod publish;
pub mod runtime;
pub use builder::*;
pub use thread_teb::{build_thread_teb, build_thread_teb_with_stack, build_thread_teb_with_stack_reservation, unmap_thread_teb};
pub use startup::NtStartupInfo;
pub use layout::PARAM_WINDOW_FIELDS;
pub use user_shared_data::{USER_SHARED_DATA_BASE, USER_SHARED_DATA_BYTES, SYSTEM_CALL_OFF as USER_SHARED_DATA_SYSTEM_CALL_OFF,
    SYSTEM_CALL_ADDRESS as USER_SHARED_DATA_SYSTEM_CALL_ADDRESS};
pub use layout::{X64_SHADOW_SPACE, X64_RETURN_SLOT, THREAD_TEB_BYTES, NT_DEBUG_INFO_OFFSET, TEB_DEALLOCATION_STACK_OFF};
/// TEB slot the loader fills with the thread's TLS vector after startup.
pub const TEB_TLS_POINTER_OFF: usize = 0x58;
#[cfg(target_os = "oxide-kernel")]
pub use user_shared_frame::{init as init_user_shared_data, pa as user_shared_data_pa, publish_time as publish_user_shared_time};
#[cfg(target_os = "oxide-kernel")]
pub use publish::{publish_module, publish_modules};
