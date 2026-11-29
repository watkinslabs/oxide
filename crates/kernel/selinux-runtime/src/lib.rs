// Kernel-side owner of the mandatory-access-control security server.
//
// The engine in `selinux` is pure and holds no state of its own. This crate
// owns the ONE live instance of it, the lock around it, and the boot-time
// decision about whether it runs at all. Everything in the kernel that asks a
// question of the policy asks it through here.
//
// There is exactly one instance. A second copy of the policy, the SID table
// or the enforcement flag could disagree with this one, and a disagreement is
// an access granted that the policy refuses.
//
// Module manifest:
//   boot  — command-line parsing and one-time initialisation
//   check — the permission-check entry points kernel subsystems call
//   label — SID storage helpers shared by the object owners
//   inode — how a mount and its inodes acquire labels
//   task  — the subject side of a check, read from the task owner
//   network — how sockets acquire labels and how a peer label renders

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]

extern crate alloc;

pub mod boot;
pub mod check;
pub mod inode;
pub mod label;
pub mod network;
pub mod task;

use core::sync::atomic::{AtomicBool, Ordering};
use sync::{Spinlock, SecurityPolicy};

use selinux::{BootConfig, SecurityServer};

/// The one security server.
///
/// Ownership is transferred under this short lock; policy work runs after the
/// lock is released, so checks may allocate or sleep without atomic context.
static SERVER: Spinlock<Option<SecurityServer>, SecurityPolicy> = Spinlock::new(None);
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install the security server for this boot. # C: O(1)
///
/// Called once, before any check can run. Calling it twice would discard a
/// loaded policy, so a second call is refused rather than honoured.
pub fn install(boot: BootConfig) -> bool {
    let mut slot = SERVER.lock();
    if slot.is_some() { return false; }
    *slot = Some(SecurityServer::new(boot));
    INSTALLED.store(true, Ordering::Release);
    true
}

/// Whether the server has been installed. # C: O(1)
pub fn installed() -> bool { INSTALLED.load(Ordering::Acquire) }

/// Run a closure against the server, if it is installed. # C: O(1) plus closure
///
/// Every caller goes through here so the lock is never held across a call the
/// engine cannot make; the engine takes no tracked lock of its own.
pub fn with<R>(f: impl FnOnce(&mut SecurityServer) -> R) -> Option<R> {
    if !INSTALLED.load(Ordering::Acquire) { return None; }
    // The spinlock protects only ownership transfer.  Policy parsing, SID
    // growth, cache insertion, and rendering run after it is released; this
    // is the critical distinction from the old `slot.as_mut().map(f)` path.
    let mut server = loop {
        let mut slot = SERVER.lock();
        if let Some(server) = slot.take() {
            break server;
        }
        drop(slot);
        core::hint::spin_loop();
    };
    let result = f(&mut server);
    *SERVER.lock() = Some(server);
    Some(result)
}

/// Read the current boot and policy status without transferring ownership of
/// the policy engine. A writer may have checked the server out of the slot;
/// wait for its publication just as a mutable server operation would. # C: O(1)
fn security_state() -> Option<selinux::SecurityState> {
    if !installed() { return None; }
    loop {
        let slot = SERVER.lock();
        if let Some(server) = slot.as_ref() { return Some(*server.state()); }
        drop(slot);
        core::hint::spin_loop();
    }
}

/// Whether the module runs and has a policy loaded. # C: O(1)
///
/// A caller that only needs to know whether to bother asking uses this; it is
/// not a permission answer and must never be used as one.
pub fn active() -> bool {
    security_state().is_some_and(|state| state.consults_policy())
}

/// Return the policy generation for object-label caches. # C: O(1)
pub fn policy_seq() -> u32 { security_state().map_or(0, |state| state.seqno) }
