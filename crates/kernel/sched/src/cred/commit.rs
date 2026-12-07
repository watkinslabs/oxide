// Linux `commit_creds` side effects that are observable
// through the credential syscalls: the dumpability downgrade and the
// `pdeath_signal` reset that fire whenever a task's privilege identity
// changes.
//
// Without this a process that drops privileges stays `SUID_DUMP_USER`, so a
// `ptrace`/`/proc/PID/mem` attacher that would be rejected on real Linux is
// admitted here — the exact hole `commit_creds`' `smp_wmb()` comment names.
//
// It also carries the `RLIMIT_NPROC` charge from the old account to the new
// one. That transfer is UNCONDITIONAL in Linux and must run even when the
// dumpability block below decides nothing observable changed: `setreuid(r,
// -1)` moves the real uid — the id the charge is keyed on — without touching
// a single field the dumpability test looks at.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::Task;
use crate::task::SUID_DUMP_DISABLE;

/// Linux's `int suid_dumpable = 0`, exported to userspace as
/// `/proc/sys/fs/suid_dumpable`. Canonical here (the credential owner);
/// procfs BINDS its sysctl leaf to this cell rather than keeping a copy.
static SUID_DUMPABLE: AtomicU8 = AtomicU8::new(SUID_DUMP_DISABLE);

/// Read `fs.suid_dumpable`. # C: O(1)
pub fn suid_dumpable() -> u8 { SUID_DUMPABLE.load(Ordering::Acquire) }

/// Write `fs.suid_dumpable` (`/proc/sys/fs/suid_dumpable`). Out-of-range
/// values are rejected by the sysctl bounds, so this stores what it is given.
/// # C: O(1)
pub fn set_suid_dumpable(value: u8) { SUID_DUMPABLE.store(value, Ordering::Release); }

/// The privilege identity `commit_creds` compares before/after a change.
#[derive(Clone, Copy)]
pub(super) struct CredIdentity {
    pub euid: u32,
    pub egid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub cap_permitted: u64,
}

impl CredIdentity {
    /// Capture the task's current privilege identity. # C: O(1)
    pub(super) fn capture(cur: &Task) -> Self {
        Self {
            euid:  cur.security.creds.euid.load(Ordering::Acquire),
            egid:  cur.security.creds.egid.load(Ordering::Acquire),
            fsuid: cur.security.creds.fsuid.load(Ordering::Acquire),
            fsgid: cur.security.creds.fsgid.load(Ordering::Acquire),
            cap_permitted: cur.security.creds.cap_permitted.load(Ordering::Acquire),
        }
    }
}

/// Linux `commit_creds`' dumpability block: on any change to euid, egid,
/// fsuid, fsgid, or a capability set that is NOT a subset of the old one,
/// downgrade dumpability to `fs.suid_dumpable` and clear `pdeath_signal`.
/// A task with no mm (kernel thread) keeps the shared init dumpability.
/// # C: O(1); # Lk: TaskList
pub(super) fn commit_creds(cur: &Task, old: CredIdentity) {
    cur.security.creds.refresh_user_account();
    crate::ucounts::recharge_after_setuid(cur);
    let now = CredIdentity::capture(cur);
    // Linux `commit_creds`: `if (!uid_eq(new->fsuid, old->fsuid))
    // key_fsuid_changed(new)` and the fsgid twin. The thread keyring is owned
    // by whoever the filesystem ids say the task is, so a task that moves them
    // must take its `@t` along or it can no longer reach it through the user
    // permission byte. Driven from here — the ONE credential commit point — so
    // setfsuid, setuid, setreuid, setresuid and their gid twins all reach it
    // without a per-syscall call site to forget.
    if now.fsuid != old.fsuid || now.fsgid != old.fsgid {
        crate::live::run_fsids_changed(cur.tid, now.fsuid, now.fsgid);
    }
    let changed = now.euid != old.euid
        || now.egid != old.egid
        || now.fsuid != old.fsuid
        || now.fsgid != old.fsgid
        || !cur.security.creds.cap_permitted_is_subset_of(old.cap_permitted);
    if !changed { return; }
    if cur.clone_mm().is_some() {
        cur.security.dumpable.store(suid_dumpable(), Ordering::Release);
    }
    cur.security.pdeathsig.store(0, Ordering::Release);
}
