use alloc::sync::Arc;

use namespace_identity::{NamespaceId, NamespaceKind, NamespaceRef};
use sync::RcuReadGuard;
use vfs::mntns::MntNamespaceRef;

use super::Task;
use crate::pid::PidMappingError;

/// One immutable publication for every non-network namespace kind.
#[derive(Clone)]
pub(crate) struct TaskNamespaces {
    cgroup: NamespaceRef,
    ipc: NamespaceRef,
    pid: NamespaceRef,
    pid_for_children: NamespaceRef,
    time: NamespaceRef,
    time_for_children: NamespaceRef,
    uts: NamespaceRef,
    mount: MntNamespaceRef,
}

/// Retained point-in-time task namespace set.
#[derive(Clone)]
pub struct TaskNamespaceSnapshot {
    pub cgroup: NamespaceRef,
    pub ipc: NamespaceRef,
    pub pid: NamespaceRef,
    pub pid_for_children: NamespaceRef,
    pub time: NamespaceRef,
    pub time_for_children: NamespaceRef,
    pub user: NamespaceRef,
    pub uts: NamespaceRef,
    pub mount: MntNamespaceRef,
}

impl TaskNamespaces {
    pub(super) fn initial() -> Self {
        Self {
            cgroup: namespace_identity::initial(NamespaceKind::Cgroup),
            ipc: namespace_identity::initial(NamespaceKind::Ipc),
            pid: namespace_identity::initial(NamespaceKind::Pid),
            pid_for_children: namespace_identity::initial(NamespaceKind::Pid),
            time: namespace_identity::initial(NamespaceKind::Time),
            time_for_children: namespace_identity::initial(NamespaceKind::Time),
            uts: namespace_identity::initial(NamespaceKind::Uts),
            mount: vfs::mntns::initial(),
        }
    }

    fn snapshot(&self, user: NamespaceRef) -> TaskNamespaceSnapshot {
        TaskNamespaceSnapshot {
            cgroup: self.cgroup.clone(), ipc: self.ipc.clone(),
            pid: self.pid.clone(),
            pid_for_children: self.pid_for_children.clone(),
            time: self.time.clone(),
            time_for_children: self.time_for_children.clone(),
            user, uts: self.uts.clone(),
            mount: Arc::clone(&self.mount),
        }
    }

    fn from_snapshot(snapshot: TaskNamespaceSnapshot) -> (Self, NamespaceRef) {
        (Self {
            cgroup: snapshot.cgroup, ipc: snapshot.ipc, pid: snapshot.pid,
            pid_for_children: snapshot.pid_for_children, time: snapshot.time,
            time_for_children: snapshot.time_for_children,
            uts: snapshot.uts, mount: snapshot.mount,
        }, snapshot.user)
    }

    fn replace(&mut self, namespace: NamespaceRef) -> Result<NamespaceRef, NamespaceRef> {
        let slot = match namespace.kind() {
            NamespaceKind::Cgroup => &mut self.cgroup,
            NamespaceKind::Ipc => &mut self.ipc,
            NamespaceKind::Pid => &mut self.pid,
            NamespaceKind::Time => &mut self.time,
            NamespaceKind::User => return Err(namespace),
            NamespaceKind::Uts => &mut self.uts,
            NamespaceKind::Mnt | NamespaceKind::Net => return Err(namespace),
        };
        Ok(core::mem::replace(slot, namespace))
    }
}

impl Task {
    /// Retain the complete non-network namespace set atomically.
    /// # C: O(1)
    /// # Lk: RCU read side
    /// # Sleeps: no
    pub fn namespace_snapshot(&self) -> Option<TaskNamespaceSnapshot> {
        let user = self.security.creds.user_namespace();
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| set.snapshot(user))
    }

    /// Replace the complete namespace set with a retained snapshot.
    /// # C: O(1) + final-owner drops
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes the namespace publication writer (rank 75)
    /// # Sleeps: no
    pub fn replace_namespace_set(&self, snapshot: TaskNamespaceSnapshot)
        -> Result<(), TaskNamespaceSnapshot>
    {
        let (replacement, user) = TaskNamespaces::from_snapshot(snapshot);
        let credential_user = user.clone();
        let result = self.namespaces.try_update(|slot| match slot {
            Some(_) => Ok((Some(replacement), ())),
            None => Err((replacement, user)),
        });
        if let Err((replacement, user)) = result {
            return Err(replacement.snapshot(user));
        }
        drop(self.security.creds.replace_user_namespace(credential_user));
        Ok(())
    }

    /// Replace one concrete non-mount namespace owner.
    /// # C: O(1) + final-owner drop
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes the namespace publication writer (rank 75)
    /// # Sleeps: no
    pub fn replace_namespace(&self, namespace: NamespaceRef) -> Result<(), NamespaceRef> {
        if namespace.kind() == NamespaceKind::User {
            let guard = sync::rcu_read_lock();
            if self.namespaces.read(&guard).is_none() { return Err(namespace); }
            drop(guard);
            let old = self.security.creds.replace_user_namespace(namespace);
            drop(old);
            return Ok(());
        }
        self.namespaces.try_update(|slot| {
            let Some(current) = slot else { return Err(namespace); };
            let mut next = current.clone();
            let old = next.replace(namespace)?;
            Ok((Some(next), old))
        }).map(drop)
    }

    /// Replace the concrete mount namespace owner.
    /// # C: O(1) + final-owner drop
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes the namespace publication writer (rank 75)
    /// # Sleeps: no
    pub fn replace_mount_namespace(&self, namespace: MntNamespaceRef)
        -> Result<(), MntNamespaceRef>
    {
        self.namespaces.try_update(|slot| {
            let Some(current) = slot else { return Err(namespace); };
            let mut next = current.clone();
            let old = core::mem::replace(&mut next.mount, namespace);
            Ok((Some(next), old))
        }).map(drop)
    }

    /// Set the PID namespace inherited by the next child.
    /// # C: O(1) + final-owner drop
    pub fn replace_pid_namespace_for_children(&self, namespace: NamespaceRef)
        -> Result<(), NamespaceRef>
    {
        if namespace.kind() != NamespaceKind::Pid { return Err(namespace); }
        self.namespaces.try_update(|slot| {
            let Some(current) = slot else { return Err(namespace); };
            let mut next = current.clone();
            let old = core::mem::replace(&mut next.pid_for_children, namespace);
            Ok((Some(next), old))
        }).map(drop)
    }

    /// Retain the PID namespace inherited by a new child.
    /// # C: O(1)
    pub fn pid_namespace_for_children(&self) -> Option<NamespaceRef> {
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| set.pid_for_children.clone())
    }

    /// Retain the TIME namespace inherited by a new child.
    /// # C: O(1)
    pub fn time_namespace_for_children(&self) -> Option<NamespaceRef> {
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| set.time_for_children.clone())
    }

    /// Set the TIME namespace inherited by the next child.
    /// # C: O(1) + final-owner drop
    pub fn replace_time_namespace_for_children(&self, namespace: NamespaceRef)
        -> Result<(), NamespaceRef>
    {
        if namespace.kind() != NamespaceKind::Time { return Err(namespace); }
        self.namespaces.try_update(|slot| {
            let Some(current) = slot else { return Err(namespace); };
            let mut next = current.clone();
            let old = core::mem::replace(&mut next.time_for_children, namespace);
            Ok((Some(next), old))
        }).map(drop)
    }

    /// Replace current and for-children TIME namespace owners atomically.
    /// # C: O(1) + final-owner drops
    pub fn replace_time_namespace_pair(&self, current: NamespaceRef,
        for_children: NamespaceRef) -> Result<(), (NamespaceRef, NamespaceRef)>
    {
        if current.kind() != NamespaceKind::Time ||
            for_children.kind() != NamespaceKind::Time
        {
            return Err((current, for_children));
        }
        self.namespaces.try_update(|slot| {
            let Some(old) = slot else { return Err((current, for_children)); };
            let mut next = old.clone();
            let old_current = core::mem::replace(&mut next.time, current);
            let old_for_children = core::mem::replace(&mut next.time_for_children, for_children);
            Ok((Some(next), (old_current, old_for_children)))
        }).map(drop)
    }

    /// Freeze exact inner-to-outer PID numbers before registry publication.
    /// # C: O(depth)
    pub fn configure_pid_mappings(&self, numbers: &[u32]) -> Result<(), PidMappingError> {
        let namespace = self.namespace_owner(NamespaceKind::Pid)
            .ok_or(PidMappingError::NamespaceKind)?;
        self.pid.configure_mappings(&namespace, numbers)
    }

    /// Draw this task's number in its own PID namespace and in every ancestor,
    /// then stamp the own-namespace number as the visible thread id. `set_tid`
    /// names numbers innermost-first for a caller that picked them. The
    /// visible process id follows for a thread-group leader; a task joining an
    /// existing group keeps the leader's. # C: O(depth log N_held)
    pub fn alloc_pid_mappings(&self, set_tid: &[u32], group_leader: bool)
        -> Result<(), PidMappingError>
    {
        let namespace = self.namespace_owner(NamespaceKind::Pid)
            .ok_or(PidMappingError::NamespaceKind)?;
        let numbers = self.pid.alloc_mappings(&namespace, set_tid)?;
        let own = numbers[0];
        self.security.vtid.store(own, core::sync::atomic::Ordering::Release);
        if group_leader { self.security.vtgid.store(own, core::sync::atomic::Ordering::Release); }
        Ok(())
    }

    /// The number this task carries as seen from `namespace`; 0 when
    /// `namespace` does not number it. # C: O(depth)
    pub fn pid_nr_ns(&self, namespace: &NamespaceRef) -> u32 {
        self.pid.nr_in(namespace)
    }

    /// Configure ordinary initial-namespace tasks at publication. Nested PID
    /// namespaces require explicit ancestor numbers from clone setup. # C: O(1)
    pub(crate) fn configure_initial_pid_mapping(&self) {
        if self.pid.mappings_configured() { return; }
        let Some(namespace) = self.namespace_owner(NamespaceKind::Pid) else { return };
        if !namespace.is_initial() { return; }
        // The number this task is known by: its own stamped thread number, or
        // the process number a leader was stamped with. A task that took
        // neither (a kernel thread, a thread built outside clone) draws a fresh
        // one from the namespace. Its internal tid is never a candidate: that
        // counter is not the namespace's, so reusing it would give the task a
        // number the allocator may already have handed to another process.
        use core::sync::atomic::Ordering;
        let vtid = self.security.vtid.load(Ordering::Acquire);
        let vtgid = self.security.vtgid.load(Ordering::Acquire);
        let leader = self.tgid.load(Ordering::Acquire) == self.tid;
        let stamped = if vtid != 0 { vtid } else if leader { vtgid } else { 0 };
        if stamped != 0 {
            if vtid == 0 { self.security.vtid.store(stamped, Ordering::Release); }
            let _ = self.pid.configure_mappings(&namespace, &[stamped]);
            return;
        }
        let _ = self.alloc_pid_mappings(&[], leader && vtgid == 0);
    }

    /// Current namespace identity for `kind`.
    /// # C: O(1)
    pub fn namespace_id(&self, kind: NamespaceKind) -> Option<u64> {
        self.namespace_identity_id(kind).map(NamespaceId::as_u64)
    }

    /// Current namespace identity for `kind`, without cloning its owner.
    /// The task's namespace set retains the identity for the entire syscall.
    /// # C: O(1)
    pub fn namespace_identity_id(&self, kind: NamespaceKind) -> Option<NamespaceId> {
        if kind == NamespaceKind::User {
            return Some(self.security.creds.user_namespace().id());
        }
        if kind == NamespaceKind::Mnt {
            return self.mount_namespace_snapshot()
                .map(|owner| owner.namespace_identity().id());
        }
        if kind == NamespaceKind::Net {
            return self.network_namespace_snapshot()
                .map(|owner| owner.namespace_identity().id());
        }
        let guard = sync::rcu_read_lock();
        let set = self.namespaces.read(&guard).as_ref()?;
        Some(match kind {
            NamespaceKind::Cgroup => set.cgroup.id(),
            NamespaceKind::Ipc => set.ipc.id(),
            NamespaceKind::Pid => set.pid.id(),
            NamespaceKind::Time => set.time.id(),
            NamespaceKind::User => unreachable!(),
            NamespaceKind::Uts => set.uts.id(),
            NamespaceKind::Mnt | NamespaceKind::Net => unreachable!(),
        })
    }

    /// Borrow the current PID namespace inside one caller-owned RCU section. # C: O(1)
    pub(crate) fn with_pid_namespace<R>(&self,
        f: impl FnOnce(&NamespaceRef, &RcuReadGuard) -> R) -> R
    {
        let guard = sync::rcu_read_lock();
        if let Some(set) = self.namespaces.read(&guard).as_ref() {
            return f(&set.pid, &guard);
        }
        drop(guard);
        let initial = namespace_identity::initial(NamespaceKind::Pid);
        let guard = sync::rcu_read_lock();
        f(&initial, &guard)
    }

    /// Retain one concrete non-mount namespace owner.
    /// # C: O(1)
    pub fn namespace_owner(&self, kind: NamespaceKind) -> Option<NamespaceRef> {
        if kind == NamespaceKind::User { return Some(self.security.creds.user_namespace()); }
        if matches!(kind, NamespaceKind::Mnt | NamespaceKind::Net) { return None; }
        let guard = sync::rcu_read_lock();
        let set = self.namespaces.read(&guard).as_ref()?;
        Some(match kind {
            NamespaceKind::Cgroup => &set.cgroup, NamespaceKind::Ipc => &set.ipc,
            NamespaceKind::Pid => &set.pid, NamespaceKind::Time => &set.time,
            NamespaceKind::User => unreachable!(), NamespaceKind::Uts => &set.uts,
            NamespaceKind::Mnt | NamespaceKind::Net => unreachable!(),
        }.clone())
    }

    /// Current mount namespace identity.
    /// # C: O(1)
    pub fn mount_namespace_id(&self) -> Option<u64> {
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| set.mount.id())
    }

    /// User namespace owning the current mount namespace, without retaining
    /// either owner beyond the RCU read-side lifetime. # C: O(1)
    pub fn mount_namespace_owner_user_id(&self) -> Option<NamespaceId> {
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| set.mount.owner_user_namespace_id())
    }


    /// Retain the concrete current mount namespace owner.
    /// # C: O(1)
    pub fn mount_namespace_snapshot(&self) -> Option<MntNamespaceRef> {
        let guard = sync::rcu_read_lock();
        self.namespaces.read(&guard).as_ref().map(|set| Arc::clone(&set.mount))
    }

    /// Release every non-network namespace owner before zombie publication.
    /// # C: O(RCU grace period + final-owner drops)
    pub fn release_namespaces(&self) {
        drop(self.namespaces.replace_after_grace(None));
    }
}
