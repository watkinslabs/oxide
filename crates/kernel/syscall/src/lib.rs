// Syscall ABI boundary crate per docs/15, docs/53. Holds the shared ABI
// vocabulary only — NOT a dispatcher. The single kernel dispatcher is
// `oxide_syscall_dispatch` in the `syscalls` crate (`15§4.1`), driven by the
// per-arch syscall_entry asm; per-syscall work lives in `syscalls`/subsystems.
//
// `args.rs` — `SyscallArgs` register block per `15§4`.
// `userptr.rs` — `UserPtr<T>` / `UserSlice<T>` range + alignment
// validation per `15§1.4`.
// `errno.rs` — Linux-numbered `Errno` enum used as the universal
// `KResult<T>` error type at the syscall boundary.
// `nrs.rs` — Linux syscall numbers. `tracepoint.rs` — sys_enter/exit hooks.
// `at.rs` — `AT_*` dirfd/`*at` flag numbers (fcntl UAPI).
// `getrandom.rs` — `GRND_*` flags + flag-validation for `sys_getrandom`.
// `io_uring_ctl.rs` — the live `io_uring_disabled`/`io_uring_group` cells
// shared by the ring-creation admission check and `/proc/sys/kernel`.
// `time.rs` — shared timespec→ns decode + `ktime_set`-style clamp.
// `ptrace.rs` — PTRACE_EVENT_* codes + stop-code composition, shared with
// the wait status encoder.
// `wait.rs` — wait(2)-family option masks, event-class gating, idtype
// mapping, wstatus→siginfo decode. `rusage.rs` — `struct rusage` layout,
// `who` selector, and the one encoder every producer shares.
// `uts.rs` — the ONE kernel version identity (`uname(2)` release/sysname/
// version, the `/proc` bodies derived from them, module vermagic).
// `registry_path.rs` — which hive an NT key path selects; the registry
// service and the NT boundary resolve link reparses through it.
// `registry_name.rs` — lossless registry name text and its fold order.
// `xfeature.rs` — x86 xstate component numbering and user-feature masks.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(any(test, feature = "hosted"))]
extern crate std;

pub mod args;
pub mod at;
pub mod errno;
pub mod getrandom;
pub mod io_uring_ctl;
pub mod nrs;
pub mod nt;
pub mod nt_exec;
pub mod nt_unix_environ;
pub mod nt_directory_list;
pub mod nt_compositor;
pub mod nt_native_thread;
pub mod nt_native_callback;
pub mod nt_native_gdi;
pub mod nt_native_loader;
pub mod nt_gdi_client;
pub mod nt_loader_name;
pub mod nt_registry;
pub mod nt_wine_unix;
pub mod registry_name;
pub mod registry_path;
pub mod registry_wire;
pub mod ptrace;
pub mod restart;
pub mod rseq;
pub mod rusage;
pub mod sigset;
pub mod time;
pub mod tracepoint;
pub mod userptr;
pub mod uts;
pub mod wait;
pub mod xfeature;

pub use args::SyscallArgs;
pub use errno::{Errno, KResult};
pub use userptr::{UserPtr, UserSlice};

/// Subsystem-level error per `38`. Kept for the existing skeleton
/// `init` shim; the canonical syscall-error type is `Errno` above.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    NotImplemented,
    NoMem,
    Inval,
    Io,
}

#[allow(dead_code)]
pub(crate) type StubResult<T> = core::result::Result<T, Error>;

/// Initialization entry; called by the kernel boot phase per `00§3` /
/// `boot-flow.md`. v1 returns `NotImplemented`; bodies in P1-N.
///
/// # SAFETY: caller is the boot path, runs single-CPU with IRQs off
/// per `boot-flow.md`. Subsystem-specific preconditions documented at
/// the implementation site.
///
/// # C: O(N_pfn) once at boot
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn init() -> StubResult<()> {
    Err(Error::NotImplemented)
}

#[cfg(test)]
mod stub_tests {
    use super::*;

    #[test]
    fn init_returns_not_implemented() {
        // SAFETY: hosted-test entry; nothing else has touched the subsystem; init's preconditions trivially hold.
        let r = unsafe { init() };
        assert_eq!(r, Err(Error::NotImplemented));
    }
}




#[cfg(any(target_os = "oxide-kernel", test))] pub mod arm_abi;
