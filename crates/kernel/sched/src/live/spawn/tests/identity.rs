//! The security identity a created process inherits: one owner for fork and
//! for the NT process builder (KI-2054: an NT child kept the root defaults).
use core::sync::atomic::Ordering;
use crate::{SchedClass, Task};

fn task(tid: u32) -> Task { Task::new(tid, "identity", SchedClass::Normal { weight: 1024 }) }

/// A standard-user creator's child runs as that user, confinement included.
#[test]
fn child_takes_the_creators_credentials_and_confinement() {
    let creator = task(0x7b01);
    let c = &creator.security.creds;
    for id in [&c.ruid, &c.euid, &c.suid, &c.fsuid] { id.store(1000, Ordering::Release); }
    for id in [&c.rgid, &c.egid, &c.sgid, &c.fsgid] { id.store(1001, Ordering::Release); }
    for set in [&c.cap_permitted, &c.cap_effective] { set.store(0, Ordering::Release); }
    creator.security.no_new_privs.store(true, Ordering::Release);
    creator.security.seccomp_mode.store(2, Ordering::Release);
    let mut child = task(0x7b02);
    // A fresh task is root: the defaults the NT child used to keep.
    assert_eq!(child.security.creds.euid.load(Ordering::Acquire), 0);
    super::super::inherit::inherit_identity(&mut child, &creator);
    let n = &child.security.creds;
    let uids = [&n.ruid, &n.euid, &n.suid, &n.fsuid].map(|id| id.load(Ordering::Acquire));
    let gids = [&n.rgid, &n.egid, &n.sgid, &n.fsgid].map(|id| id.load(Ordering::Acquire));
    assert_eq!((uids, gids), ([1000; 4], [1001; 4]));
    assert_eq!(n.cap_effective.load(Ordering::Acquire) | n.cap_permitted.load(Ordering::Acquire), 0);
    assert!(child.security.no_new_privs.load(Ordering::Acquire));
    assert_eq!(child.security.seccomp_mode.load(Ordering::Acquire), 2);
}
