// IPC — pipes, signals, futex, eventfd, AF_UNIX.
//
// Per docs/24 (FROZEN). `WaitQueue` (`06§6`) lands here as the
// foundation for `block_on` / `wake_up` (`13§10`), pipe / eventfd /
// signalfd / timerfd / futex blocking, and the AF_UNIX state machine.
// Pipe / signal / futex bodies land in subsequent P1-N branches.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(any(test, feature = "hosted"))]
extern crate std;

mod ipc_namespace;

/// Install SysV/POSIX IPC cleanup before publishing a newly allocated IPC
/// namespace. Namespace creation is the sole registration site.
pub fn prepare_ipc_namespace(namespace: &namespace_identity::NamespaceRef) {
    ipc_namespace::prepare(namespace);
}
// futex(2) FUTEX_WAIT restart rule. Kept out of the kernel-only `live` tree so
// the `-ERESTARTSYS` vs `-ERESTART_RESTARTBLOCK` split is hosted-tested.
pub mod futex_restart;
// futex2 flag/operand validation (`futex_flags_valid`, `futex_validate_input`).
// Non-gated so the reject ladder is hosted-tested; the slot files that consume
// it are kernel-gated.
pub mod futex2_flags;
// futex2 NUMA/memory-policy node ladder (`FUTEX2_NUMA`, `FUTEX2_MPOL`).
// Non-gated so the node-selection order and the write-back rule are
// hosted-tested; `live::futex::numa` performs the user-memory transfers it
// implies and holds no policy of its own.
pub mod futex_numa;
// PI-futex user-word transitions (`futex_lock_pi_atomic`, `wake_futex_pi`, the
// owner-death handoff). Non-gated so every word transition and errno is
// hosted-tested; `live::futex::pi` applies them.
pub mod futex_pi_rules;
// POSIX mqueue open/unlink/notify/getsetattr decision rules. Non-gated so the
// errno ladders are hosted-tested (`live` is kernel-only).
pub mod mqueue_policy;
// POSIX mqueue blocking rules (wq_sleep / prepare_timeout). Non-gated so the
// signal-before-timeout order and the timespec validation are hosted-tested.
pub mod mqueue_wait;
// Robust-futex list decoding + handle_futex_death ladder. Non-gated so the
// PI-tag decode and the pending_op/pi branch order are hosted-tested.
pub mod robust_decode;
pub mod signal;
pub mod sysv;
// Every user-memory transfer this crate makes, in one non-gated owner. `live`
// is kernel-only, so a usercopy helper written beside its callers cannot be
// tested; this one can, and it is where the exception-table recovery lives.
pub mod useraccess;
pub mod sysv_shm;
pub mod waitqueue;
/// Win32 window handles and message queues used by the native NT GUI layer.
pub mod win32_window;
/// Win32 menu handles and item state used by the native NT GUI layer.
pub mod win32_menu;
/// Win32 accelerator tables used by the native NT GUI layer.
pub mod win32_accel;
pub mod win32_hook;
/// Shared frames behind pagefile-backed NT sections and the DIBs drawn over them.
pub mod section_run;
/// Win32 GDI device-context and font state used by the native NT GUI layer.
pub mod win32_gdi;
/// Session-wide Win32 system parameters: the one owner of every setting the
/// system-parameter entry point reads or writes.
pub mod win32_sysparams;
/// Win32 input contexts (HIMC) used by the native NT GUI layer.
pub mod win32_imc;
/// The wide-to-ANSI code page conversion every ANSI Win32 entry point answers
/// through.
pub mod win32_text;
pub use signal::{
    SigAction, SigInfo, Signal, SignalSet, SignalState, SIG_DFL, SIG_IGN,
};
pub use waitqueue::{WaitQueue, WaitQueueInner};

#[cfg(test)]
mod signal_tests;
#[cfg(test)]
mod sysv_removed_gate_race;

/// Subsystem-level error per `38`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    NotImplemented,
    NoMem,
    Inval,
    Io,
}

pub type KResult<T> = core::result::Result<T, Error>;

/// Initialization entry; called by the kernel boot phase per `00§3` /
/// `boot-flow.md`. v1 returns `NotImplemented`; bodies in P1-N.
///
/// # SAFETY: caller is the boot path, runs single-CPU with IRQs off
/// per `boot-flow.md`. Subsystem-specific preconditions documented at
/// the implementation site.
///
/// # C: O(N_pfn) once at boot
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn init() -> KResult<()> {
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

#[cfg(target_os = "oxide-kernel")]
pub mod live;
