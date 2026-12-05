//! Linux-shaped LSM hook dispatch.
//!
//! Providers register their hooks here and callers invoke one dispatcher. The
//! registry owns no policy: it snapshots the installed providers before
//! calling them, so one security module cannot silently replace another.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use sync::{SecurityPolicy as LockClass, Spinlock};
use vfs::{Dentry, FileType, InodeRef, KResult, VfsPath};

use super::task_dispatch;

pub const LSM_ID_LANDLOCK: u64 = lsm_framework::uapi::LSM_ID_LANDLOCK;
pub const LSM_ID_CAPABILITY: u64 = lsm_framework::uapi::LSM_ID_CAPABILITY;
pub const LSM_ID_SELINUX: u64 = lsm_framework::uapi::LSM_ID_SELINUX;
pub const LSM_ID_BPF: u64 = lsm_framework::uapi::LSM_ID_BPF;

/// Context passed to the common open hook. `access` is the current access
/// mask; a provider may return a reduced/recorded mask, or refuse the open.
pub struct OpenContext<'a> {
    pub path: &'a VfsPath,
    pub inode: &'a InodeRef,
    pub access: u64,
    pub flags: u64,
    pub is_device: bool,
}

/// One provider in the open hook chain.
pub type OpenHook = for<'a> fn(&OpenContext<'a>) -> Result<u64, i64>;

/// One provider in the inode-permission hook chain.
pub type InodePermissionHook = fn(&InodeRef, u32) -> KResult<()>;
pub type InodeCreateHook = fn(&InodeRef, &InodeRef, &str);
pub type InodeInstantiateHook = fn(&Dentry, &InodeRef);
pub type InodeInitSecurityAnonHook = fn(&InodeRef, &str, Option<&InodeRef>) -> KResult<()>;
pub type DevicePermissionHook = fn(FileType, u32, u32) -> KResult<()>;
pub type FileIoctlHook = fn(&InodeRef, u32) -> KResult<()>;
pub type TaskSetNiceHook = fn(&sched::Task, &sched::Task, i32) -> Result<(), i64>;
pub type TaskSetSchedulerHook = fn(&sched::Task, &sched::Task) -> Result<(), i64>;

// Dispatch can nest into registration. Publish a new ordered list only when
// registration changes it; in-flight readers keep the preceding list.
type OpenHooks = Arc<Vec<(u16, OpenHook)>>;
static OPEN_HOOKS: Spinlock<Option<OpenHooks>, LockClass> = Spinlock::new(None);
type InodePermissionHooks = Arc<Vec<(u16, InodePermissionHook)>>;
static INODE_PERMISSION_HOOKS: Spinlock<Option<InodePermissionHooks>, LockClass> =
    Spinlock::new(None);
type InodeGetattrHooks = Arc<Vec<(u16, vfs::getattr::InodeGetattrHook)>>;
static INODE_GETATTR_HOOKS: Spinlock<Option<InodeGetattrHooks>, LockClass> = Spinlock::new(None);
static INODE_CREATE_HOOKS: Spinlock<Vec<(u16, InodeCreateHook)>, LockClass> = Spinlock::new(Vec::new());
static INODE_INSTANTIATE_HOOKS: Spinlock<Vec<(u16, InodeInstantiateHook)>, LockClass> =
    Spinlock::new(Vec::new());
static INODE_INIT_SECURITY_ANON_HOOKS: Spinlock<Vec<(u16, InodeInitSecurityAnonHook)>, LockClass> =
    Spinlock::new(Vec::new());
static DEVICE_PERMISSION_HOOKS: Spinlock<Vec<(u16, DevicePermissionHook)>, LockClass> =
    Spinlock::new(Vec::new());
static FILE_IOCTL_HOOKS: Spinlock<Vec<(u16, FileIoctlHook)>, LockClass> = Spinlock::new(Vec::new());
static TASK_HOOKS: Spinlock<task_dispatch::TaskHooks, LockClass> =
    Spinlock::new(task_dispatch::TaskHooks::new());

fn install_open_hook(slot: &mut Option<OpenHooks>, at: u16, hook: OpenHook) {
    let published = slot.get_or_insert_with(|| Arc::new(Vec::new()));
    if published.iter().any(|(_, installed)| *installed as usize == hook as usize) { return; }
    let hooks = Arc::make_mut(published);
    hooks.push((at, hook));
    hooks.sort_by_key(|(at, _)| *at);
}

fn position(module: u64) -> Option<u16> {
    lsm_framework::registry::position(module)
}

fn hook_identity(module: u64) -> Option<(lsm_framework::LsmId, u16)> {
    let name = lsm_framework::uapi::id_name(module)?;
    Some((lsm_framework::LsmId { name, id: module }, position(module)?))
}

/// Register one open provider. Registration is idempotent by function address,
/// matching the one-time LSM init window and preventing duplicate decisions.
pub fn register_open(hook: OpenHook) {
    register_open_for(LSM_ID_BPF, hook);
}

pub fn register_open_for(module: u64, hook: OpenHook) {
    let Some(at) = position(module) else { return };
    install_open_hook(&mut OPEN_HOOKS.lock(), at, hook);
}

/// Register one inode-permission provider. # C: O(providers)
pub fn register_inode_permission(hook: InodePermissionHook) {
    register_inode_permission_for(LSM_ID_SELINUX, hook);
}

pub fn register_inode_permission_for(module: u64, hook: InodePermissionHook) {
    let Some(at) = position(module) else { return };
    let mut slot = INODE_PERMISSION_HOOKS.lock();
    let published = slot.get_or_insert_with(|| Arc::new(Vec::new()));
    if published.iter().any(|(_, installed)| *installed as usize == hook as usize) { return; }
    let hooks = Arc::make_mut(published);
    hooks.push((at, hook));
    hooks.sort_by_key(|(at, _)| *at);
}

/// Register a target metadata provider in configured LSM order.
pub fn register_inode_getattr_for(module: u64, hook: vfs::getattr::InodeGetattrHook) {
    let Some(at) = position(module) else { return };
    let mut slot = INODE_GETATTR_HOOKS.lock();
    let published = slot.get_or_insert_with(|| Arc::new(Vec::new()));
    if published.iter().any(|(_, installed)| *installed as usize == hook as usize) { return; }
    let hooks = Arc::make_mut(published);
    hooks.push((at, hook));
    hooks.sort_by_key(|(at, _)| *at);
}

/// Dispatch metadata authorization on the resolved target. # C: O(providers)
pub fn inode_getattr(dentry: &Dentry, inode: &InodeRef) -> KResult<()> {
    let hooks = INODE_GETATTR_HOOKS.lock().clone();
    if let Some(hooks) = hooks {
        for &(_, hook) in hooks.iter() { hook(dentry, inode)?; }
    }
    Ok(())
}

fn register_once<T>(hooks: &mut Vec<(u16, T)>, module: u64, hook: T, same: fn(&T, &T) -> bool) {
    let Some(at) = position(module) else { return };
    if hooks.iter().any(|(_, installed)| same(installed, &hook)) { return; }
    hooks.push((at, hook));
    hooks.sort_by_key(|(at, _)| *at);
}

/// Register an inode-create provider. # C: O(providers)
pub fn register_inode_create(hook: InodeCreateHook) {
    register_inode_create_for(LSM_ID_SELINUX, hook);
}
pub fn register_inode_create_for(module: u64, hook: InodeCreateHook) {
    register_once(&mut INODE_CREATE_HOOKS.lock(), module, hook,
                  |a, b| *a as usize == *b as usize);
}

/// Register an inode-instantiation provider. # C: O(providers)
pub fn register_inode_instantiate(hook: InodeInstantiateHook) {
    register_inode_instantiate_for(LSM_ID_SELINUX, hook);
}
pub fn register_inode_instantiate_for(module: u64, hook: InodeInstantiateHook) {
    register_once(&mut INODE_INSTANTIATE_HOOKS.lock(), module, hook,
                  |a, b| *a as usize == *b as usize);
}

/// Register a secure-anonymous-inode provider. # C: O(providers)
pub fn register_inode_init_security_anon(hook: InodeInitSecurityAnonHook) {
    register_inode_init_security_anon_for(LSM_ID_SELINUX, hook);
}
pub fn register_inode_init_security_anon_for(module: u64, hook: InodeInitSecurityAnonHook) {
    register_once(&mut INODE_INIT_SECURITY_ANON_HOOKS.lock(), module, hook,
                  |a, b| *a as usize == *b as usize);
}

/// Register a device-permission provider. # C: O(providers)
pub fn register_device_permission(hook: DevicePermissionHook) {
    register_device_permission_for(LSM_ID_BPF, hook);
}
pub fn register_device_permission_for(module: u64, hook: DevicePermissionHook) {
    register_once(&mut DEVICE_PERMISSION_HOOKS.lock(), module, hook,
                  |a, b| *a as usize == *b as usize);
}

pub fn register_file_ioctl(hook: FileIoctlHook) {
    register_file_ioctl_for(LSM_ID_SELINUX, hook);
}
pub fn register_file_ioctl_for(module: u64, hook: FileIoctlHook) {
    register_once(&mut FILE_IOCTL_HOOKS.lock(), module, hook,
                  |a, b| *a as usize == *b as usize);
}

/// Register one task-nice provider. # C: O(providers)
pub fn register_task_setnice_for(module: u64, hook: TaskSetNiceHook) {
    let Some((lsm, at)) = hook_identity(module) else { return };
    TASK_HOOKS.lock().register_setnice(lsm, at, hook);
}

/// Register one task-scheduler provider. # C: O(providers)
pub fn register_task_setscheduler_for(module: u64, hook: TaskSetSchedulerHook) {
    let Some((lsm, at)) = hook_identity(module) else { return };
    TASK_HOOKS.lock().register_setscheduler(lsm, at, hook);
}

/// Run every open provider in registration order. # C: O(providers)
pub fn open(path: &VfsPath, inode: &InodeRef, access: u64, flags: u64,
            is_device: bool) -> Result<u64, i64>
{
    let hooks = OPEN_HOOKS.lock().clone();
    let mut access = access;
    if let Some(hooks) = hooks {
        for &(_, hook) in hooks.iter() {
            access = hook(&OpenContext { path, inode, access, flags, is_device })?;
        }
    }
    Ok(access)
}

#[cfg(test)]
mod open_hook_tests {
    use alloc::{sync::Arc, vec::Vec};

    use super::{install_open_hook, OpenContext, OpenHook, OpenHooks};

    fn first(ctx: &OpenContext<'_>) -> Result<u64, i64> { Ok(ctx.access | 1) }
    fn second(ctx: &OpenContext<'_>) -> Result<u64, i64> { Ok(ctx.access | 2) }

    #[test]
    fn published_snapshot_keeps_framework_order_without_dispatch_allocation() {
        let mut slot: Option<OpenHooks> = None;
        install_open_hook(&mut slot, 20, second);
        install_open_hook(&mut slot, 10, first);
        install_open_hook(&mut slot, 10, first);
        let hooks: Arc<Vec<(u16, OpenHook)>> = slot.unwrap();
        let snapshot = Arc::clone(&hooks);
        assert!(Arc::ptr_eq(&hooks, &snapshot));
        let installed: Vec<_> = snapshot.iter()
            .map(|(at, hook)| (*at, *hook as usize)).collect();
        assert_eq!(installed, alloc::vec![
            (10, first as *const () as usize),
            (20, second as *const () as usize),
        ]);
    }
}

/// VFS adapter for the common inode-permission hook. # C: O(providers)
pub fn inode_permission(inode: &InodeRef, mask: u32) -> KResult<()> {
    let hooks = INODE_PERMISSION_HOOKS.lock().clone();
    if let Some(hooks) = hooks {
        for &(_, hook) in hooks.iter() { hook(inode, mask)?; }
    }
    Ok(())
}

/// VFS adapter for inode creation notifications. # C: O(providers)
pub fn inode_created(dir: &InodeRef, inode: &InodeRef, name: &str) {
    let hooks = INODE_CREATE_HOOKS.lock().clone();
    for (_, hook) in hooks { hook(dir, inode, name); }
}

/// VFS adapter for inode instantiation notifications. # C: O(providers)
pub fn inode_instantiated(dentry: &Dentry, inode: &InodeRef) {
    let hooks = INODE_INSTANTIATE_HOOKS.lock().clone();
    for (_, hook) in hooks { hook(dentry, inode); }
}

/// VFS adapter for secure anonymous inode initialization. # C: O(providers)
pub fn inode_init_security_anon(inode: &InodeRef, name: &str,
                                context: Option<&InodeRef>) -> KResult<()> {
    let hooks = INODE_INIT_SECURITY_ANON_HOOKS.lock().clone();
    for (_, hook) in hooks { hook(inode, name, context)?; }
    Ok(())
}

/// VFS adapter for device permission. # C: O(providers)
pub fn device_permission(file_type: FileType, rdev: u32, mask: u32) -> KResult<()> {
    if rdev == 0 || !matches!(file_type, FileType::CharDev | FileType::BlockDev) {
        return Ok(());
    }
    let hooks = DEVICE_PERMISSION_HOOKS.lock().clone();
    for (_, hook) in hooks { hook(file_type, rdev, mask)?; }
    Ok(())
}

pub fn file_ioctl(inode: &InodeRef, cmd: u32) -> KResult<()> {
    let hooks = FILE_IOCTL_HOOKS.lock().clone();
    for (_, hook) in hooks { hook(inode, cmd)?; }
    Ok(())
}

/// Mediate a task nice-value change through the framework's module order.
/// # C: O(userns depth + providers)
pub fn task_setnice(caller: &sched::Task, target: &sched::Task, nice: i32) -> Result<(), i64> {
    task_dispatch::setnice(&TASK_HOOKS, caller, target, nice)
}

/// Mediate a task scheduler-policy or parameter change.
/// # C: O(userns depth + providers)
pub fn task_setscheduler(caller: &sched::Task, target: &sched::Task) -> Result<(), i64> {
    task_dispatch::setscheduler(&TASK_HOOKS, caller, target)
}
