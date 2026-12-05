//! The mount manager's `\??` drive and volume links as namespace objects:
//! reconciled with the drive registry before `\??` is listed or a link is
//! opened, published permanent, retired when their drive goes
//! (`nt_dos_drive::LinkLedger`).

#![cfg(target_os = "oxide-kernel")]

use alloc::{format, string::String};
use sync::{Spinlock, TaskList as TaskListClass};
use crate::nt_dos_drive::LinkLedger;

static LEDGER: Spinlock<LinkLedger, TaskListClass> = Spinlock::new(LinkLedger::new());

/// Publish the links of drives that appeared and retire those of drives
/// that went, as the caller's drive registry shows them. The ledger decides
/// under its lock; the namespace changes after it is released.
/// # C: O(drives × (lookup + published))
pub(crate) fn reconcile() {
    let links = crate::nt_dos_drive::dos_links(&crate::nt_file_name_vfs::drive_roots());
    let changes = LEDGER.lock().reconcile(&links);
    for link in changes.publish {
        let _ = sched::nt_object::publish_permanent_link(&path(&link.name), link.target);
    }
    for name in changes.retire {
        if let Some(object) = sched::nt_object::lookup_object(&path(&name), sched::nt_object::NtObjectType::SymbolicLink) { sched::nt_object::unlink(&object); }
    }
}

fn path(name: &str) -> String { format!("{}\\{name}", sched::nt_object::DOS_DEVICES) }
