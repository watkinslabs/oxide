// /dev, /proc, /sys per docs/19. This crate hosts the *shared
// pseudo-FS primitive* (`pseudo.rs`) used by all three; per-FS
// bodies (per-pid procfs / sysfs KObj tree / devfs DevId nodes)
// ride in their own follow-up branches atop this surface.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

// dead_code is meaningful for this crate ONLY on the kernel target. A large
// part of it sits behind `cfg(target_os = "oxide-kernel")`, so a host build
// (`cargo test`, `cargo check --workspace`) compiles a strict subset and calls
// hundreds of live items dead. The kernel builds keep dead_code fully enabled
// and are warning-clean, and every one of these crates links into `kmain`, so
// nothing is hidden: real dead code still surfaces on `xtask kernel`.
#![cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
extern crate alloc;
// `kmacros`' `debug_*!` macros are consumed only by the kernel-target
// modules below; the host build imports none of them.
#[cfg(target_os = "oxide-kernel")]
#[macro_use] extern crate kmacros;
mod ids;
#[cfg(any(target_os = "oxide-kernel", test))]
#[path = "live/oom.rs"]
mod oom;
pub mod devicetree;
mod status_ids;
#[cfg(any(target_os = "oxide-kernel", test))] mod task_flags;
pub mod ino;
// Cookie-ordered readdir for this crate's synthesized directories. Ungated so
// the entry-set / d_type / vanished-entry decisions are hosted-testable.
pub mod readdir;
pub use vfs::StaticFileInode;  // generic inode lives in vfs
// Consolidated kernel-side procfs (was kernel/src/procfs/), docs/53.
#[cfg(any(target_os = "oxide-kernel", test))] pub mod dyn_file;
#[cfg(target_os = "oxide-kernel")] pub mod live;
#[cfg(target_os = "oxide-kernel")] pub use live::*;
#[cfg(target_os = "oxide-kernel")] pub mod fs_impl;
#[cfg(target_os = "oxide-kernel")] pub mod proc_links;
#[cfg(target_os = "oxide-kernel")] pub mod static_files;
#[cfg(target_os = "oxide-kernel")] pub mod cgroup_file;
#[cfg(target_os = "oxide-kernel")] pub mod mounts;
#[cfg(all(target_os = "oxide-kernel", feature = "debug-mntcost"))] mod mnt_cost;
#[cfg(any(target_os = "oxide-kernel", test))] mod mount_snapshot;
#[cfg(target_os = "oxide-kernel")] pub mod cmdline;
#[cfg(target_os = "oxide-kernel")] pub mod stat;
#[cfg(target_os = "oxide-kernel")] pub mod cpuinfo;
#[cfg(target_os = "oxide-kernel")] pub mod vmstat;
#[cfg(target_os = "oxide-kernel")] pub mod partitions;
#[cfg(target_os = "oxide-kernel")] pub mod diskstats;
#[cfg(any(test, target_os = "oxide-kernel"))] pub mod interrupts;
#[cfg(target_os = "oxide-kernel")] pub mod softirqs;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod devices;
#[cfg(target_os = "oxide-kernel")] pub mod filesystems;
#[cfg(target_os = "oxide-kernel")] pub mod syscpu;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod topology_render;
pub mod zoneinfo;
pub mod iomem;
#[cfg(target_os = "oxide-kernel")] pub mod fdinfo;
#[cfg(target_os = "oxide-kernel")] pub mod sysctl;
#[cfg(target_os = "oxide-kernel")] pub mod ctl;
// The `/proc/sys/kernel/kexec_*` bindings: ungated so the latch and the
// tighten-only budgets are checkable without the kernel target.
pub mod ctl_kexec;
pub mod kcore;
pub mod sysrq;
#[cfg(target_os = "oxide-kernel")] pub mod pressure;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod driver_rtc;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod limits_render;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod keys;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod sysvipc;
pub mod proc_dointvec;
pub mod proc_handler;
pub mod proc_handler_netstr;
pub mod random_uuid;
#[cfg(target_os = "oxide-kernel")] mod pid_sched;
#[cfg(any(target_os = "oxide-kernel", test))] mod proc_clock;
#[cfg(any(target_os = "oxide-kernel", test))] mod coredump_filter;
#[cfg(any(target_os = "oxide-kernel", test))] mod audit_identity;
// `/proc/<pid>/nt`: personality, NT client ids, kernel build identity.
#[cfg(any(target_os = "oxide-kernel", test))] mod nt_identity;
#[cfg(any(target_os = "oxide-kernel", test))] mod timens_offsets;
#[cfg(any(target_os = "oxide-kernel", test))] mod userns_idmap;
pub mod hooks;
#[cfg(target_os = "oxide-kernel")] mod util;

#[cfg(any(test, feature = "hosted"))]
extern crate std;

pub mod fs_dir;
pub mod paths;
pub mod pseudo;
pub mod reg;
mod root_children;
pub use reg::{proc_reg, register, PROCFS_FSID};
pub use paths::{child_under, parse_proc_path, ProcPath};
pub use pseudo::{
    DynamicOps, KResult as PseudoKResult, PseudoError, PseudoFs, PseudoLeaf, PseudoOps,
    StaticBytesOps,
};

#[cfg(test)]
mod tests;

/// Subsystem-level error per `38`. Kept for the existing skeleton
/// `init` shim; the canonical pseudo-FS error is `PseudoError`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    NotImplemented,
    NoMem,
    Inval,
    Io,
}

#[allow(dead_code)]
pub(crate) type StubResult<T> = core::result::Result<T, Error>;

// The real boot init is `live::init` (registers all /proc + /sys + /etc
// static files), re-exported via `pub use live::*` above. The old stub
// `init` skeleton was deleted with the consolidation (docs/53).

#[cfg(target_os = "oxide-kernel")]
pub mod meminfo;
#[cfg(any(target_os = "oxide-kernel", test))]
pub mod memory;
#[cfg(target_os = "oxide-kernel")]
pub mod swaps;

#[cfg(target_os = "oxide-kernel")]
pub mod net;
#[cfg(any(target_os = "oxide-kernel", test))]
pub mod net_raw;
#[cfg(any(target_os = "oxide-kernel", test))]
pub mod net_icmp;

#[cfg(any(target_os = "oxide-kernel", test))] pub mod pid_stat;
#[cfg(target_os = "oxide-kernel")] pub mod pid_status;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod status_render;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod mem_render;
#[cfg(any(target_os = "oxide-kernel", test))] pub mod pid_mem;
pub mod maps_name;
pub mod maps_line;
pub mod io_render;
pub mod fs_info;
pub mod pid_file_policy;
pub mod pid_mem_rw;
pub mod wchan_render;
pub mod syscall_render;
#[cfg(target_os = "oxide-kernel")] pub mod smaps;
mod smaps_page_size;
