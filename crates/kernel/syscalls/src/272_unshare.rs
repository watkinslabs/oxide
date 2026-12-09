// 272 unshare - one syscall, one file (docs/53 section 0).
#![cfg(any(target_os = "oxide-kernel", test))]

use alloc::sync::Arc;

use namespace_identity::{NamespaceKind, NamespaceRef};
use syscall::{errno::Errno, SyscallArgs};

use crate::unshare_policy::{
    CLONE_FILES, CLONE_FS, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS,
    CLONE_NEWPID, CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS,
    check_unshare_flags, detaches_sysvsem, expand_implied, needs_sys_admin,
};

const MNT_BIT:    u32 = 0;
const UTS_BIT:    u32 = 1;
const IPC_BIT:    u32 = 2;
const USER_BIT:   u32 = 3;
const PID_BIT:    u32 = 4;
const NET_BIT:    u32 = 5;
const CGROUP_BIT: u32 = 6;
const TIME_BIT:   u32 = 7;

#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum NamespaceChange { CloneChild { share_vm: bool, cgid: u64 }, Unshare }

#[inline]
fn ns_bit_for_clone(clone_flag: u64) -> Option<u32> {
    Some(match clone_flag {
        CLONE_NEWNS      => MNT_BIT,
        CLONE_NEWUTS     => UTS_BIT,
        CLONE_NEWIPC     => IPC_BIT,
        CLONE_NEWUSER    => USER_BIT,
        CLONE_NEWPID     => PID_BIT,
        CLONE_NEWNET     => NET_BIT,
        CLONE_NEWCGROUP  => CGROUP_BIT,
        CLONE_NEWTIME    => TIME_BIT,
        _ => return None,
    })
}


fn has_bit(bits: u64, bit: u32) -> bool { (bits & (1u64 << bit)) != 0 }

/// Translate CLONE_NEW* flags into requested replacement bits. # C: O(1)
pub(crate) fn ns_bits_from_flags(flags: u64) -> u64 {
    let mut bits = 0u64;
    for clone_flag in [CLONE_NEWNS, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER,
        CLONE_NEWPID, CLONE_NEWNET, CLONE_NEWCGROUP, CLONE_NEWTIME]
    {
        if (flags & clone_flag) != 0 {
            if let Some(bit) = ns_bit_for_clone(clone_flag) { bits |= 1u64 << bit; }
        }
    }
    bits
}

/// Release a dead user namespace's account link. # C: O(log N)
fn forget_ucounts_link(kind: NamespaceKind, id: namespace_identity::NamespaceId) {
    if kind == NamespaceKind::User { sched::ucounts::forget_user_namespace(id.as_u64()); }
}

fn identity_error(error: namespace_identity::AllocError) -> Errno {
    match error {
        namespace_identity::AllocError::IdExhausted => Errno::Enospc,
        namespace_identity::AllocError::OwnerNotUserNamespace
        | namespace_identity::AllocError::ParentKindMismatch => Errno::Eio,
    }
}

fn uts_error(_: nscg::uts_ns::UtsError) -> Errno { Errno::Eio }

fn allocate_identity(kind: NamespaceKind, owner: &NamespaceRef,
    parent: Option<NamespaceRef>) -> Result<NamespaceRef, Errno>
{
    namespace_identity::allocate(kind, owner.clone(), parent).map_err(identity_error)
}

/// `sys_unshare(flags)` - slot 272 (Linux `ksys_unshare`). Order: implied-flag
/// expansion, `check_unshare_flags`, then the per-resource unshares, with the
/// namespace set's single `ns_capable(user_ns, CAP_SYS_ADMIN)` gate.
/// # C: O(snapshotted mount entries)
pub fn sys_unshare(args: &SyscallArgs) -> i64 {
    let flags = expand_implied(args.a0);
    let cur = match sched::live::current() { Some(task) => task, None => return 0 };
    if let Err(error) = check_unshare_flags(flags, cur.thread_group.is_single_member(),
        cur.sigactions_shared())
    {
        return -(error.as_i32() as i64);
    }
    let unshare_files = (flags & CLONE_FILES) != 0;
    let unshare_fs = (flags & CLONE_FS) != 0;
    let sysvsem = detaches_sysvsem(flags);
    let bits = ns_bits_from_flags(flags);
    if bits == 0 && !unshare_files && !unshare_fs && !sysvsem { return 0; }
    // Linux `unshare_nsproxy_namespaces`: ONE capability test covers the whole
    // requested namespace set, in the user namespace the new set will be OWNED
    // by. `CLONE_NEWUSER` alone is exempt — creating a user namespace is
    // unprivileged.
    //
    // When CLONE_NEWUSER rides along, that owning namespace is the one this
    // call is about to create, so the test cannot happen here: it runs inside
    // `apply_new_namespaces`, immediately after the allocation. Testing the
    // caller's OWN namespace instead — as this did — is a different and
    // strictly stricter decision, and it is what made rootless
    // `unshare(CLONE_NEWUSER|CLONE_NEWNS)` fail closed with EPERM.
    if needs_sys_admin(flags) && (flags & CLONE_NEWUSER) == 0 {
        if let Err(error) = may_unshare_namespaces(&cur) {
            return -(error.as_i32() as i64);
        }
    }
    // SAFETY: `fd_table_ref` borrows the CURRENT task's own fd-table slot,
    // which only that task replaces, and it is here rather than in a replacing
    // path, so the borrow has no competing mutator.
    #[cfg(feature = "debug-fdlife")]
    if let Some(table) = unsafe { cur.fd_table_ref() } {
        crate::fd_life::op(cur, table, b"unshare", flags as i32, -1, 0);
    }
    let new_fd_table = if unshare_files {
        // SAFETY: current task owns its fd-table slot; publication happens only
        // after every requested namespace replacement has succeeded.
        match unsafe { cur.fd_table_ref().map(|table| table.fork_clone()).transpose() } {
            Ok(table) => table.map(Arc::new),
            Err(e) => return crate::namei_common::errno_from_vfs(e),
        }
    } else {
        None
    };
    if bits != 0 {
        let snapshot = match cur.namespace_snapshot() {
            Some(snapshot) => snapshot,
            None => return -(Errno::Esrch.as_i32() as i64),
        };
        if let Err(error) = apply_new_namespaces(cur, snapshot, None, bits,
            unshare_fs, NamespaceChange::Unshare)
        {
            return -(error.as_i32() as i64);
        }
    } else if unshare_fs {
        cur.unshare_fs_context();
    }
    // Linux: "CLONE_SYSVSEM is equivalent to sys_exit()" — the undo list is
    // dropped once every namespace replacement succeeded, so a failed unshare
    // leaves the caller's SEM_UNDO adjustments intact. `CLONE_NEWIPC` triggers
    // it too: the arrays the entries name are unreachable from the new
    // namespace, so leaving them registered would apply an adjustment to an
    // array the caller can no longer see.
    if sysvsem {
        let vtg = cur.security.vtgid.load(core::sync::atomic::Ordering::Acquire);
        let tg = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
        ipc::sysv::sem::undo::exit_sem(&cur.security.sysvsem_undo,
            if vtg != 0 { vtg } else { tg });
    }
    if let Some(table) = new_fd_table {
        // SAFETY: current task is the sole writer of its fd-table owner slot.
        unsafe { cur.replace_fd_table(Some(table)); }
    }
    0
}

/// Linux `unshare_nsproxy_namespaces`'s `ns_capable(user_ns, CAP_SYS_ADMIN)`.
/// A task whose namespace set has already been released has no user namespace
/// to test against and reports ESRCH, ahead of the capability answer.
/// # C: O(userns-depth)
fn may_unshare_namespaces(cur: &sched::Task) -> Result<(), Errno> {
    let Some(user_ns) = cur.namespace_owner(NamespaceKind::User) else {
        return Err(Errno::Esrch);
    };
    if nscg::proc_ns::has_cap_for(cur, &user_ns.pin(), sched::cap::SYS_ADMIN) { Ok(()) }
    else { Err(Errno::Eperm) }
}

/// Build and publish a concrete namespace set for clone or unshare.
/// # C: O(snapshotted mount entries)
pub(crate) fn apply_new_namespaces(task: &sched::Task,
    mut snapshot: sched::task::TaskNamespaceSnapshot,
    inherited_network: Option<network_namespace::NetworkNamespaceRef>, bits: u64, private_fs: bool,
    change: NamespaceChange) -> Result<(), Errno>
{
    // Linux rejects a second pending PID transition before allocating any
    // replacement namespace; keeping this gate first makes the failure
    // transactional and leaves the namespace registry unchanged.
    if has_bit(bits, PID_BIT) && !NamespaceRef::ptr_eq(&snapshot.pid, &snapshot.pid_for_children) {
        return Err(Errno::Einval);
    }
    let current_user = snapshot.user.clone();
    if has_bit(bits, USER_BIT) {
        snapshot.user = allocate_identity(NamespaceKind::User, &current_user,
            Some(current_user.clone()))?;
        // Linux `create_user_ns`'s `ns->owner = new->euid`. This is what lets
        // the creator hold every capability INSIDE the namespace it just made
        // without holding any outside it, and it must be recorded before the
        // namespace is reachable — the CAP_SYS_ADMIN gate for the rest of the
        // requested set is decided against it moments later.
        ::user_namespace::register_owner(&snapshot.user,
            task.security.creds.euid.load(core::sync::atomic::Ordering::Acquire))
            .map_err(|_| Errno::Eio)?;
        // Linux `create_user_ns`: the new namespace remembers the account
        // that made it and the `RLIMIT_NPROC` ceiling that account was under
        // (`set_userns_rlimit_max(ns, UCOUNT_RLIMIT_NPROC, enforced_nproc_rlimit())`).
        // Without the link, `unshare(CLONE_NEWUSER)` would zero the caller's
        // process count and be a one-line way out of its own quota.
        if let Some(creator) = sched::live::current() {
            sched::ucounts::register_user_namespace(&creator, snapshot.user.id().as_u64());
        }
        snapshot.user.register_finalizer(forget_ucounts_link);
        // Linux `unshare_nsproxy_namespaces`' `ns_capable(new_cred->user_ns,
        // CAP_SYS_ADMIN)`, tested with the caller's CURRENT credentials against
        // the namespace that will own the rest of the set. It cannot run before
        // the allocation above: the whole point is that the creator is granted
        // the capability BY having created this namespace, which is how
        // rootless `unshare(CLONE_NEWUSER|CLONE_NEWNS)` succeeds.
        if bits & !(1u64 << USER_BIT) != 0
            && !nscg::proc_ns::has_cap_for(task, &snapshot.user.pin(), sched::cap::SYS_ADMIN)
        {
            return Err(Errno::Eperm);
        }
    }
    let owner_user = snapshot.user.clone();

    let mut uts_state = None;
    if has_bit(bits, UTS_BIT) {
        let host = crate::hostname::host_for(&snapshot.uts).map_err(uts_error)?;
        let dom = crate::hostname::dom_for(&snapshot.uts).map_err(uts_error)?;
        let namespace = allocate_identity(NamespaceKind::Uts, &owner_user, None)?;
        uts_state = Some((namespace, host, dom));
    }
    if has_bit(bits, IPC_BIT) {
        snapshot.ipc = allocate_identity(NamespaceKind::Ipc, &owner_user, None)?;
        ipc::prepare_ipc_namespace(&snapshot.ipc);
    }
    if has_bit(bits, CGROUP_BIT) {
        let cgid = match change {
            NamespaceChange::CloneChild { cgid, .. } => cgid,
            NamespaceChange::Unshare => cgroup::cgroup_of(cgroup_key(task)),
        };
        let root = cgroup::path_of_cgroup(cgid).ok_or(Errno::Enodev)?;
        let namespace = allocate_identity(NamespaceKind::Cgroup, &owner_user, None)?;
        nscg::cgroup_ns::allocate(&namespace, root).map_err(|_| Errno::Eio)?;
        snapshot.cgroup = namespace;
    }
    if has_bit(bits, TIME_BIT) {
        let old = snapshot.time_for_children.clone();
        let namespace = allocate_identity(NamespaceKind::Time, &owner_user, None)?;
        nscg::time_ns::clone_from(&namespace, &old).map_err(|_| Errno::Eio)?;
        snapshot.time_for_children = namespace;
    }
    if has_bit(bits, PID_BIT) {
        let parent = snapshot.pid.clone();
        let namespace = allocate_identity(NamespaceKind::Pid, &owner_user, Some(parent))?;
        snapshot.pid_for_children = namespace.clone();
        // The child's visible numbers are drawn from this namespace and every
        // ancestor after the set is published; the namespace's own allocator
        // hands its first task the number 1.
        if matches!(change, NamespaceChange::CloneChild { .. }) { snapshot.pid = namespace; }
    } else if matches!(change, NamespaceChange::CloneChild { .. }) {
        snapshot.pid = snapshot.pid_for_children.clone();
    }
    if matches!(change, NamespaceChange::CloneChild { share_vm: false, .. })
        && !NamespaceRef::ptr_eq(&snapshot.time, &snapshot.time_for_children)
    {
        nscg::time_ns::freeze(&snapshot.time_for_children).map_err(|_| Errno::Eio)?;
        snapshot.time = snapshot.time_for_children.clone();
    }
    let mut mount_parent = None;
    if has_bit(bits, MNT_BIT) {
        let parent = Arc::clone(&snapshot.mount);
        let namespace = vfs::mntns::allocate(owner_user.pin()).map_err(|error| match error {
            vfs::mntns::MntNamespaceAllocError::IdExhausted => Errno::Enospc,
            vfs::mntns::MntNamespaceAllocError::OwnerNotUserNamespace => Errno::Eio,
        })?;
        mount_parent = Some(parent);
        snapshot.mount = namespace;
    }

    let network = if has_bit(bits, NET_BIT) {
        Some(net::net_ns::create_namespace(owner_user.pin()).map_err(|error| match error {
            net::net_ns::CreateError::CallbackConflict
            | net::net_ns::CreateError::ReaperUnavailable => Errno::Eio,
            net::net_ns::CreateError::Allocation(network_namespace::AllocError::IdExhausted) =>
                Errno::Enospc,
            net::net_ns::CreateError::Allocation(
                network_namespace::AllocError::FinalDropCallbackMissing)
            | net::net_ns::CreateError::Allocation(
                network_namespace::AllocError::OwnerNotUserNamespace) => Errno::Eio,
        })?)
    } else { inherited_network };

    if let Some((namespace, host, dom)) = uts_state {
        nscg::uts_ns::allocate(&namespace, host, dom).map_err(uts_error)?;
        snapshot.uts = namespace;
    }
    if private_fs { task.unshare_fs_context(); }
    if let Some(parent) = mount_parent {
        devfs::snapshot_ns(&parent, &snapshot.mount);
        let mount_map = vfs::mount::snapshot_ns_map(&parent, &snapshot.mount)
            .map_err(|error| match error {
                vfs::VfsError::Enospc => Errno::Enospc,
                _ => Errno::Eio,
            })?;
        task.remap_fs_mount_ids(&mount_map).map_err(|_| Errno::Estale)?;
    }

    task.replace_namespace_set(snapshot).map_err(|_| Errno::Esrch)?;
    // Linux `set_cred_user_ns`, run with `commit_creds` — AFTER the namespace
    // set is published, never before. Full capability sets scoped to the OLD
    // user namespace would be an escalation rather than a grant, and every
    // check above this line is decided with the credentials the caller
    // actually had.
    if has_bit(bits, USER_BIT) { task.security.creds.enter_new_user_namespace(); }
    if let Some(namespace) = network {
        task.replace_network_namespace(namespace).map_err(|_| Errno::Esrch)?;
    }
    Ok(())
}

/// cgroup membership is stored per thread GROUP; a non-leader thread must
/// resolve to its leader or it reads the root cgroup. # C: O(1)
fn cgroup_key(task: &sched::Task) -> u64 {
    let tgid = task.tgid.load(core::sync::atomic::Ordering::Acquire);
    if tgid != 0 { tgid as u64 } else { task.tid as u64 }
}

#[cfg(test)]
#[path = "272_unshare/tests.rs"]
mod tests;
