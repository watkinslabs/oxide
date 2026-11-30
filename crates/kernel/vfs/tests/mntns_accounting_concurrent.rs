use std::sync::{Arc, Barrier, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use vfs::mntns::{self, MountReservation};

static SERIAL: Mutex<()> = Mutex::new(());

fn namespace() -> mntns::MntNamespaceRef {
    mntns::allocate(mntns::initial().owner_user_namespace()).unwrap()
}

#[test]
fn concurrent_commit_abort_and_detach_conserve_reservations() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ns = namespace();
    let barrier = Arc::new(Barrier::new(9));
    let mut workers = Vec::new();
    for i in 0..8 {
        let (ns, barrier) = (ns.clone(), barrier.clone());
        workers.push(std::thread::spawn(move || {
            for _ in 0..1000 {
                let reservation = MountReservation::reserve(&ns, 1).unwrap();
                barrier.wait();
                barrier.wait();
                if i % 2 == 0 { reservation.commit(); } else { drop(reservation); }
                barrier.wait();
                barrier.wait();
                if i % 2 == 0 { ns.detach_mounts(1); }
                barrier.wait();
                barrier.wait();
            }
        }));
    }
    let mut correct = true;
    for _ in 0..1000 {
        barrier.wait();
        correct &= mntns::ns_pending_mounts(ns.id()) == 8 && mntns::ns_nr_mounts(ns.id()) == 0;
        barrier.wait();
        barrier.wait();
        correct &= mntns::ns_pending_mounts(ns.id()) == 0 && mntns::ns_nr_mounts(ns.id()) == 4;
        barrier.wait();
        barrier.wait();
        correct &= mntns::ns_pending_mounts(ns.id()) == 0 && mntns::ns_nr_mounts(ns.id()) == 0;
        barrier.wait();
    }
    for worker in workers { worker.join().unwrap(); }
    assert!(correct, "concurrent commit/abort/detach lost namespace charges");
}

#[test]
fn pending_to_live_transfer_never_readmits_an_occupied_slot() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    mntns::set_sysctl_mount_max(4);
    let ns = namespace();
    let charged = Arc::new(AtomicUsize::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(9));
    let mut workers = Vec::new();
    for i in 0..8 {
        let (ns, charged, exceeded, start) = (ns.clone(), charged.clone(), exceeded.clone(), start.clone());
        workers.push(std::thread::spawn(move || {
            start.wait();
            for _ in 0..10000 {
                let Ok(reservation) = MountReservation::reserve(&ns, 1) else { continue; };
                if charged.fetch_add(1, Ordering::SeqCst) >= 4 { exceeded.store(true, Ordering::Relaxed); }
                if i % 2 == 0 {
                    reservation.commit();
                    charged.fetch_sub(1, Ordering::SeqCst);
                    ns.detach_mounts(1);
                } else {
                    charged.fetch_sub(1, Ordering::SeqCst);
                    drop(reservation);
                }
            }
        }));
    }
    start.wait();
    for worker in workers { worker.join().unwrap(); }
    mntns::set_sysctl_mount_max(mntns::DEFAULT_MOUNT_MAX);
    assert!(!exceeded.load(Ordering::Relaxed), "admission reused a still-owned slot");
    assert_eq!(mntns::ns_pending_mounts(ns.id()), 0);
    assert_eq!(mntns::ns_nr_mounts(ns.id()), 0);
}

#[test]
fn admission_checks_wide_counts_without_saturating_overflow() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    mntns::set_sysctl_mount_max(u64::MAX);
    let ns = namespace();
    let reservation = MountReservation::reserve(&ns, u64::MAX).unwrap();
    assert_eq!(MountReservation::reserve(&ns, 1).err(), Some(vfs::VfsError::Enospc));
    reservation.commit();
    assert_eq!(ns.mount_counts(), (u64::MAX, 0));
    assert_eq!(MountReservation::reserve(&ns, 1).err(), Some(vfs::VfsError::Enospc));
    ns.detach_mounts(u64::MAX);
    assert_eq!(ns.mount_counts(), (0, 0));
    mntns::set_sysctl_mount_max(mntns::DEFAULT_MOUNT_MAX);
}
