// `/proc/<pid>/ns/<type>` magic links and their nsfs targets. Per `26§5`.
//
// The proc inode retains task identity without owning the namespace. Following
// it snapshots the task's current namespace into an owning NsInode, so
// open(/proc/self/ns/uts) yields a descriptor that remains valid after task
// exit and setns(fd, nstype) can install that exact captured owner.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use namespace_identity::{NamespaceKind, NamespacePin};
#[cfg(test)]
use namespace_identity::NamespaceRef;
use network_namespace::NetworkNamespaceRef;
use vfs::inode::InodeBuilder;
use vfs::inode_ops::{default_inode_ops, mk_mode};
use vfs::file_ops::default_file_ops;
use vfs::{FileType, Ino, Inode, InodeOps, InodeHold, KResult, LinkTarget, VfsError, VfsPath};

use crate::owner::NsOwner;

pub mod setns_perm;

/// Linux CLONE_NEW* bits — match clone(2) for setns(fd, nstype) checks.
pub const CLONE_NEWNS:    u64 = 0x00020000;
pub const CLONE_NEWTIME:  u64 = 0x00000080;
pub const CLONE_NEWCGROUP:u64 = 0x02000000;
pub const CLONE_NEWUTS:   u64 = 0x04000000;
pub const CLONE_NEWIPC:   u64 = 0x08000000;
pub const CLONE_NEWUSER:  u64 = 0x10000000;
pub const CLONE_NEWPID:   u64 = 0x20000000;
pub const CLONE_NEWNET:   u64 = 0x40000000;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum NsKind {
    Mnt, Cgroup, Uts, Ipc, User, Pid, PidForChildren, Net, Time, TimeForChildren,
}

impl NsKind {
    /// Return the matching CLONE_NEW* bit for setns(fd, nstype) check.
    /// # C: O(1)
    pub fn clone_bit(self) -> u64 {
        match self {
            NsKind::Mnt    => CLONE_NEWNS,
            NsKind::Cgroup => CLONE_NEWCGROUP,
            NsKind::Uts    => CLONE_NEWUTS,
            NsKind::Ipc    => CLONE_NEWIPC,
            NsKind::User   => CLONE_NEWUSER,
            NsKind::Pid    => CLONE_NEWPID,
            NsKind::PidForChildren => CLONE_NEWPID,
            NsKind::Net    => CLONE_NEWNET,
            NsKind::Time | NsKind::TimeForChildren => CLONE_NEWTIME,
        }
    }

    /// nsfs link prefix — Linux `readlink(/proc/<pid>/ns/<t>)` returns
    /// "<proc_name>:[<inode>]" (`ns_prune_dentry`/`ns_get_name`). # C: O(1)
    pub fn proc_name(self) -> &'static str {
        match self {
            NsKind::Mnt    => "mnt",
            NsKind::Cgroup => "cgroup",
            NsKind::Uts    => "uts",
            NsKind::Ipc    => "ipc",
            NsKind::User   => "user",
            NsKind::Pid    => "pid",
            NsKind::PidForChildren => "pid",
            NsKind::Net    => "net",
            NsKind::Time | NsKind::TimeForChildren => "time",
        }
    }

    /// Parse the leaf name from /proc/<pid>/ns/<leaf> into an NsKind.
    /// # C: O(1)
    pub fn from_leaf(s: &str) -> Option<Self> {
        Some(match s {
            "mnt"    => NsKind::Mnt,
            "cgroup" => NsKind::Cgroup,
            "uts"    => NsKind::Uts,
            "ipc"    => NsKind::Ipc,
            "user"   => NsKind::User,
            "pid"    => NsKind::Pid,
            "pid_for_children" => NsKind::PidForChildren,
            "net"    => NsKind::Net,
            "time"   => NsKind::Time,
            "time_for_children" => NsKind::TimeForChildren,
            _        => return None,
        })
    }
}

/// Point-in-time concrete ownership snapshot held by an nsfs inode.
pub struct NsInode {
    pub kind: NsKind,
    owner: NsOwner,
}

impl NsInode {
    fn new(kind: NsKind, owner: NsOwner) -> Self { Self { kind, owner } }

    fn ino(&self) -> Ino { self.owner.ino() }

    /// The exact namespace owner this nsfs node retains — what
    /// `setns_perm::check_install` judges. # C: O(1)
    pub fn owner(&self) -> &NsOwner { &self.owner }

    fn clone_for_node(&self) -> Self {
        Self { kind: self.kind, owner: self.owner.clone_ref() }
    }
}

/// `i_op` for the `/proc/<pid>/ns/<type>` MAGIC symlink (Linux nsfs). A walk
/// THROUGH it (`open`/`access`/`stat` with LOOKUP_FOLLOW) does `nd_jump_link`
/// (Linux `proc_ns_get_link`) to the backing nsfs node, so `open(2)` returns a
/// fd whose inode `setns(2)` can downcast to `NsInode`; `readlink(2)` returns
/// the "<type>:[<ino>]" TEXT. Without a real target the default `readlink`
/// yields `EINVAL`, which made `access("/proc/self/ns/uts", F_OK)` fail —
/// systemd then logs "the kernel does not support UTS namespaces" and
/// `open("/proc/self/ns/net")` failed the same way, tripping the PrivateNetwork
/// "does not support ... network namespace" path.
struct NsLinkOps;

/// Non-owning identity for a `/proc/<pid>/ns/<kind>` magic link. Linux keeps
/// the target PID in the proc inode and acquires the namespace only while
/// resolving the link into nsfs. Keeping a namespace owner here lets a cached
/// proc dentry retain a dead mount namespace and its entire mount tree.
struct ProcNsLink {
    task: Weak<sched::Task>,
    kind: NsKind,
}

impl InodeOps for NsLinkOps {
    /// `readlink(2)` text — Linux nsfs "<type>:[<inode>]". # C: O(1)
    fn readlink(&self, inode: &Inode) -> KResult<Vec<u8>> {
        use core::fmt::Write as _;
        let link = inode.private::<ProcNsLink>().ok_or(VfsError::Einval)?;
        let task = link.task.upgrade().ok_or(VfsError::Enoent)?;
        let owner = owner_for(&task, link.kind)?;
        let mut s = String::new();
        let _ = write!(s, "{}:[{}]", link.kind.proc_name(), owner.ino());
        Ok(s.into_bytes())
    }

    /// Magic-link follow — jump to a fresh nsfs node carrying the SAME
    /// `(kind, id)` (Linux `nd_jump_link` into nsfs). `mnt_id 0` = anonymous
    /// inode (nsfs owns no vfsmount in this tree; matches pipe/socket fds).
    /// # C: O(1)
    fn get_link(&self, inode: &Inode) -> KResult<LinkTarget> {
        let link = inode.private::<ProcNsLink>().ok_or(VfsError::Einval)?;
        let task = link.task.upgrade().ok_or(VfsError::Enoent)?;
        let target = ns_node(&NsInode::new(link.kind, owner_for(&task, link.kind)?));
        let inode = Arc::clone(&target);
        let dentry = vfs::d_obtain_alias(target);
        Ok(LinkTarget::Jump(VfsPath::new(0, dentry, inode, None)?))
    }
}

/// The nsfs node the `/proc/<pid>/ns/<type>` magic link JUMPS to — a non-symlink
/// inode whose `i_private` carries `(kind, id)` for `setns(2)` to downcast. Not
/// a symlink (Linux nsfs files aren't links; only the `/proc/.../ns/<t>` entry
/// is), so the walk terminates here instead of re-following. # C: O(1)
fn ns_node(ns: &NsInode) -> InodeHold {
    InodeHold::adopt(InodeBuilder::new(ns.ino(), mk_mode(FileType::Regular, 0o444), default_inode_ops(), default_file_ops())
        .private(Arc::new(ns.clone_for_node()))
        .build())
}

/// Build an nsfs node retaining a concrete network namespace owner. # C: O(1)
pub fn net_ns_inode(namespace: NetworkNamespaceRef) -> InodeHold {
    let ns = NsInode::new(NsKind::Net, NsOwner::Net(namespace));
    ns_node(&ns)
}

/// Resolve an nsfs file descriptor to its retained network namespace. The
/// descriptor's open-file reference pins the owner through this operation.
/// # C: O(1)
pub fn net_ns_from_fd(fdt: &vfs::FdTable, fd: i32) -> KResult<NetworkNamespaceRef> {
    let file = fdt.get(fd)?;
    let ns = file.inode().private::<NsInode>().ok_or(VfsError::Einval)?;
    match ns.owner() {
        NsOwner::Net(namespace) => Ok(Arc::clone(namespace)),
        _ => Err(VfsError::Einval),
    }
}

/// Build an nsfs node retaining a concrete MOUNT namespace owner — the node a
/// walk through `/proc/<pid>/ns/mnt` lands on, and the object a mark or a
/// `setns` names when it says "that mount namespace". # C: O(1)
pub fn mnt_ns_inode(namespace: vfs::mntns::MntNamespaceRef) -> InodeHold {
    let ns = NsInode::new(NsKind::Mnt, NsOwner::Mnt(namespace));
    ns_node(&ns)
}

/// Construct the non-owning `/proc/<pid>/ns/<type>` magic link. A walk through
/// it snapshots the task's then-current owner into [`ns_node`]; the proc inode
/// itself retains only weak task identity, matching Linux `proc_ns_get_link`.
/// Returns `ENOENT` when lookup races task namespace release. # C: O(1)
pub fn proc_ns_inode_for(task: &Arc<sched::Task>, kind: NsKind) -> KResult<InodeHold> {
    let ino = owner_for(task, kind)?.ino();
    Ok(InodeHold::adopt(InodeBuilder::new(ino, mk_mode(FileType::Symlink, 0o777), Arc::new(NsLinkOps), default_file_ops())
        .private(Arc::new(ProcNsLink { task: Arc::downgrade(task), kind }))
        .build()))
}

/// The nsfs node a descriptor for `task`'s `kind` namespace refers to — what a
/// walk THROUGH `/proc/<pid>/ns/<type>` lands on, and what the pidfs
/// namespace-descriptor ioctls hand back without a procfs path in between.
/// Same retained owner, so `setns(2)` downcasts it identically.
/// Returns `ENOENT` when the lookup races task namespace release. # C: O(1)
pub fn ns_fd_inode_for(task: &sched::Task, kind: NsKind) -> KResult<InodeHold> {
    Ok(ns_node(&NsInode::new(kind, owner_for(task, kind)?)))
}

/// `task`'s exact retained owner for `kind`. # C: O(1)
fn owner_for(task: &sched::Task, kind: NsKind) -> KResult<NsOwner> {
    Ok(match kind {
        NsKind::Cgroup => NsOwner::Cgroup(task.namespace_owner(NamespaceKind::Cgroup).ok_or(VfsError::Enoent)?),
        NsKind::Ipc => NsOwner::Ipc(task.namespace_owner(NamespaceKind::Ipc).ok_or(VfsError::Enoent)?),
        NsKind::Pid => NsOwner::Pid(task.namespace_owner(NamespaceKind::Pid).ok_or(VfsError::Enoent)?),
        NsKind::PidForChildren => NsOwner::Pid(task.pid_namespace_for_children().ok_or(VfsError::Enoent)?),
        NsKind::Time => NsOwner::Time(task.namespace_owner(NamespaceKind::Time).ok_or(VfsError::Enoent)?),
        NsKind::TimeForChildren => NsOwner::Time(task.time_namespace_for_children().ok_or(VfsError::Enoent)?),
        NsKind::User => NsOwner::User(task.namespace_owner(NamespaceKind::User).ok_or(VfsError::Enoent)?),
        NsKind::Uts => NsOwner::Uts(task.namespace_owner(NamespaceKind::Uts).ok_or(VfsError::Enoent)?),
        NsKind::Mnt => NsOwner::Mnt(task.mount_namespace_snapshot().ok_or(VfsError::Enoent)?),
        NsKind::Net => NsOwner::Net(task.network_namespace_snapshot().ok_or(VfsError::Enoent)?),
    })
}

/// True when `ancestor` is the exact owner or a concrete retained parent.
/// # C: O(depth)
pub fn user_ns_is_ancestor(ancestor: &NamespacePin, descendant: &NamespacePin) -> bool {
    let mut cur = Some(descendant.clone());
    while let Some(namespace) = cur {
        if NamespacePin::ptr_eq(ancestor, &namespace) { return true; }
        cur = namespace.parent();
    }
    false
}

/// Per-user-NS cap check (`27§4`) — Linux `cap_capable`.
///
/// Walks from `target_user_ns` up towards the caller's own user namespace, and
/// grants on the FIRST of two rules to match:
///
/// 1. The target IS the caller's own namespace: the answer is the caller's
///    effective set. Reaching it after ascending is the "a capability held in a
///    parent applies to every descendant" rule.
/// 2. The target's PARENT is the caller's namespace and the caller's effective
///    uid is the one that CREATED the target. The creator of a user namespace
///    holds every capability inside it, whatever it holds outside — that is
///    what makes rootless `unshare(CLONE_NEWUSER|CLONE_NEWNS)` work, and it is
///    the rule this check previously lacked entirely, so an unprivileged
///    creator was refused CAP_SYS_ADMIN in the namespace it had just made.
///
/// Running out of parents without reaching the caller's namespace means the
/// target is not a descendant, which is a refusal.
/// # C: O(depth)
pub fn has_cap_for(cur: &sched::Task, target_user_ns: &NamespacePin, cap: u32) -> bool {
    let guard = sync::rcu_read_lock();
    let cred_ns = cur.security.creds.user_namespace_rcu(&guard);
    let cred_id = cred_ns.id();
    let cred_is_initial = cred_ns.is_initial();
    let sid = cur.security.selinux_label_rcu(&guard).sid;
    let euid = cur.security.creds.euid.load(core::sync::atomic::Ordering::Acquire);
    let mut ns = target_user_ns.clone();
    loop {
        if cred_id == ns.id() {
            return cur.has_cap_in_admission(cap, cred_is_initial, sid);
        }
        let Some(parent) = ns.parent() else { return false };
        if cred_id == parent.id()
            && user_namespace::owner_euid(&ns) == Ok(Some(euid))
        {
            return selinux_runtime::check::capability(sid, cap, false).is_ok();
        }
        ns = parent;
    }
}

/// Decide the common equal-owner arm from a stable namespace identity without
/// retaining the target owner. `None` asks the caller to supply the concrete
/// namespace for the uncommon ancestry walk. # C: O(1)
pub fn has_cap_for_equal_id(cur: &sched::Task, target_id: namespace_identity::NamespaceId,
    cap: u32) -> Option<bool>
{
    let guard = sync::rcu_read_lock();
    let cred_ns = cur.security.creds.user_namespace_rcu(&guard);
    if cred_ns.id() != target_id { return None; }
    let sid = cur.security.selinux_label_rcu(&guard).sid;
    Some(cur.has_cap_in_admission(cap, cred_ns.is_initial(), sid))
}

/// Check `cur`'s capability against the immutable user namespace retained by
/// `target`'s credentials, including after ordinary namespace teardown.
/// # C: O(userns depth)
pub fn has_cap_for_task(cur: &sched::Task, target: &sched::Task, cap: u32) -> bool {
    let target_ns = target.security.creds.user_namespace();
    has_cap_for(cur, &target_ns.pin(), cap)
}

/// Check `cur`'s capability against the initial user namespace. # C: O(depth)
pub fn has_cap_in_initial_user_ns(cur: &sched::Task, cap: u32) -> bool {
    let initial = namespace_identity::initial(NamespaceKind::User);
    has_cap_for(cur, &initial.pin(), cap)
}

/// The writer must hold `cap` in `target_user_ns`'s PARENT (or an ancestor of
/// the parent), not merely in `target_user_ns` itself. Gates uid_map/gid_map
/// writes (`27§4`). The initial user namespace has no parent, so this is
/// never satisfied for it. # C: O(depth)
pub fn has_cap_in_parent_of(cur: &sched::Task, target_user_ns: &NamespacePin, cap: u32) -> bool {
    match target_user_ns.parent() {
        Some(parent) => has_cap_for(cur, &parent, cap),
        None => false,
    }
}

/// True when `cur` has CAP_NET_ADMIN in the user namespace that owns
/// `namespace`, or in one of that owner's ancestors.
/// # C: O(depth)
pub fn has_net_admin_for(cur: &sched::Task, namespace: &NetworkNamespaceRef) -> bool {
    has_cap_for(cur, &namespace.owner_user_namespace(), sched::cap::NET_ADMIN)
}

/// True when `cur` has CAP_NET_RAW in the user namespace owning `namespace`.
/// # C: O(depth)
pub fn has_net_raw_for(cur: &sched::Task, namespace: &NetworkNamespaceRef) -> bool {
    has_cap_for(cur, &namespace.owner_user_namespace(), sched::cap::NET_RAW)
}

/// True when `cur` has CAP_NET_BIND_SERVICE in the user namespace owning
/// `namespace`, or in one of that owner's ancestors. # C: O(depth)
pub fn has_net_bind_service_for(cur: &sched::Task, namespace: &NetworkNamespaceRef) -> bool {
    has_cap_for(cur, &namespace.owner_user_namespace(), sched::cap::NET_BIND_SERVICE)
}

/// Apply an NsInode (resolved from setns's fd arg) to the calling task.
///
/// Linux `setns(2)` on an `/proc/<pid>/ns/*` fd is: type check, then the
/// namespace's own `install()` callback (`setns_perm::check_install` — the
/// CAP_SYS_ADMIN / CAP_SYS_CHROOT / descendancy / single-thread ladder), then
/// the state swap. The permission ladder runs BEFORE any task slot is
/// touched, so a rejected call leaves the caller exactly as it was.
/// # C: O(depth)
/// Entering a mount namespace is not just a pointer swap: the caller's root
/// AND cwd must be re-pointed at the new
/// namespace's root, or it joins the namespace on paper while still resolving
/// every path through the tree it came from — a containment escape, since a
/// process that "entered" a container's mount namespace can still reach the
/// host filesystem through its unchanged cwd.
///
/// `CAP_SYS_CHROOT` is NOT re-checked here: `setns_perm::check_install` already
/// owns that ladder for `NsKind::Mnt`, and a second copy would be a split source
/// of truth that can disagree with it.
///
/// One guard Linux applies that is easy to miss:
///   * `fs->users != 1` → `EINVAL`. This is STRICTER than the `LSM_UNSAFE_SHARE`
///     rule (`users > n_fs`): any sharing at all is refused, including a
///     `CLONE_FS` thread in the caller's own group, because re-rooting would
///     move that sibling's cwd out from under it.
///
/// The namespace swap happens FIRST and is reverted if the root lookup fails,
/// exactly as Linux does — a half-installed namespace with the old root is the
/// state this function exists to prevent.
/// # C: O(1)
fn mntns_install(owner: &vfs::mntns::MntNamespaceRef, cur: &sched::Task) -> i64 {
    use syscall::errno::Errno;
    // `fs->users != 1`: one strong ref is the clone `fs_context()` just took.
    if cur.fs_context_users() != 1 { return -(Errno::Einval.as_i32() as i64); }
    let ns_id = owner.id();
    let old = match cur.mount_namespace_snapshot() {
        Some(o) => o,
        None => return -(Errno::Esrch.as_i32() as i64),
    };
    if cur.replace_mount_namespace(owner.clone()).is_err() {
        return -(Errno::Esrch.as_i32() as i64);
    }
    // Resolve "/" in the namespace just installed.
    let Some(path) = vfs::mount::root_path_for_ns(ns_id) else {
        // Revert to the old namespace rather than leave the caller in a
        // namespace whose root it cannot resolve (Linux's error arm).
        let _ = cur.replace_mount_namespace(old);
        return -(Errno::Einval.as_i32() as i64);
    };
    cur.set_fs_root(alloc::string::String::from("/"), path.clone());
    cur.set_fs_cwd(alloc::string::String::from("/"), path);
    0
}

pub fn setns_apply(ns: &NsInode, nstype: u64, cur: &sched::Task) -> i64 {
    use syscall::errno::Errno;
    if nstype != 0 && nstype != ns.kind.clone_bit() {
        return -(Errno::Einval.as_i32() as i64);
    }
    if let Err(e) = setns_perm::check_install(ns.kind, &ns.owner, cur) {
        return -(e.as_i32() as i64);
    }
    if matches!(ns.kind, NsKind::Time | NsKind::TimeForChildren) {
        let NsOwner::Time(owner) = &ns.owner else {
            return -(Errno::Einval.as_i32() as i64);
        };
        if !cur.thread_group.is_single_member() {
            return -(Errno::Eusers.as_i32() as i64);
        }
        // Namespace installation is prepared against a live namespace set;
        // no irreversible time-offset commit may happen after that set has
        // already been released. A successful replacement below cannot fail
        // for the current task once this point has been reached.
        if cur.namespace_snapshot().is_none() {
            return -(Errno::Esrch.as_i32() as i64);
        }
        let target_user = owner.owner_user_namespace();
        let current_user = cur.security.creds.user_namespace();
        if !has_cap_for(cur, &target_user, sched::cap::SYS_ADMIN)
            || !has_cap_for(cur, &current_user.pin(), sched::cap::SYS_ADMIN)
        {
            return -(Errno::Eperm.as_i32() as i64);
        }
        if crate::time_ns::freeze(owner).is_err() {
            return -(Errno::Eio.as_i32() as i64);
        }
        let installed = cur.replace_time_namespace_pair(
            owner.clone(), owner.clone()).is_ok();
        return if installed { 0 } else { -(Errno::Esrch.as_i32() as i64) };
    }
    let installed = match &ns.owner {
        NsOwner::Pid(owner) => cur.replace_pid_namespace_for_children(owner.clone()).is_ok(),
        NsOwner::User(owner) => {
            let ok = cur.replace_namespace(owner.clone()).is_ok();
            // Linux `userns_install` -> `set_cred_user_ns`: entering a user
            // namespace rewrites the caller's credential sets, exactly as
            // CREATING one does. Without it a task that `setns`'d into a
            // namespace it owns holds nothing in it by its own capability
            // sets, so `capget` and `/proc/self/status` disagree with what the
            // namespace walk grants — and the same rule was applied on the
            // unshare/clone path and not here, which is one rule with two
            // answers depending on how the namespace was entered.
            if ok { cur.security.creds.enter_new_user_namespace(); }
            ok
        }
        NsOwner::Cgroup(owner) | NsOwner::Ipc(owner)
        | NsOwner::Uts(owner) => cur.replace_namespace(owner.clone()).is_ok(),
        NsOwner::Time(_) => false,
        NsOwner::Mnt(owner) => return mntns_install(owner, cur),
        NsOwner::Net(owner) => cur.replace_network_namespace(owner.clone()).is_ok(),
    };
    if !installed { return -(Errno::Esrch.as_i32() as i64); }
    0
}

fn setns_from_fd_with<F>(fdt: &vfs::FdTable, fd: i32, nstype: u64,
    cur: &sched::Task, after_pin: F) -> i64
where F: FnOnce() {
    use syscall::errno::Errno;
    let file = match fdt.get(fd) {
        Ok(file) => file,
        Err(_) => return -(Errno::Ebadf.as_i32() as i64),
    };
    after_pin();
    let ns = match file.inode().private::<NsInode>() {
        Some(ns) => ns,
        None => return -(Errno::Einval.as_i32() as i64),
    };
    setns_apply(ns, nstype, cur)
}

/// Resolve and apply one namespace fd while retaining its open-file pin. # C: O(1)
pub fn setns_from_fd(fdt: &vfs::FdTable, fd: i32, nstype: u64, cur: &sched::Task) -> i64 {
    setns_from_fd_with(fdt, fd, nstype, cur, || {})
}

#[cfg(test)]
#[path = "proc_ns/tests/time.rs"]
mod time_tests;

#[cfg(test)]
mod setns_fd_tests;

#[cfg(test)]
mod cap_ns_tests;

#[cfg(test)]
mod setns_perm_tests;

#[cfg(test)]
mod tests;
