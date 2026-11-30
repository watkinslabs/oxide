//! Per-namespace mount cap (`sysctl_mount_max` + a mount-count reserve): a
//! single `mount(2)` whose MS_SHARED propagation / rbind fan-out would push a
//! namespace past `sysctl_mount_max` must fail with ENOSPC and leave NO partial
//! reservation behind — unbounded fan-out via propagation/rbind is a DoS this
//! cap closes. The accounting is a reserve → commit / abort / detach cycle on
//! `mnt_ns->{nr_mounts,pending_mounts}`.
//!
//! Own test binary → own copy of the vfs statics; single-threaded so the shared
//! `SYSCTL_MOUNT_MAX` / per-ns counters are mutated deterministically.

use vfs::VfsError;
use vfs::mntns;

#[test]
fn count_commit_abort_detach_cycle() {
    // Shrink the global ceiling so the test needn't graft 100k mounts.
    mntns::set_sysctl_mount_max(10);
    let namespace = mntns::initial();
    let ns = namespace.id();
    assert_eq!(mntns::ns_nr_mounts(ns), 0, "fresh ns has no mounts");
    assert_eq!(mntns::ns_pending_mounts(ns), 0, "fresh ns has no reservation");

    // Admit 4 → reserved in pending, NOT yet live.
    let four = mntns::MountReservation::reserve(&namespace, 4).expect("4 fits under cap 10");
    assert_eq!(mntns::ns_pending_mounts(ns), 4, "count_mounts reserves in pending");
    assert_eq!(mntns::ns_nr_mounts(ns), 0, "reservation is not yet live");

    // Commit the graft → reservation rolls into live nr_mounts.
    four.commit();
    assert_eq!(mntns::ns_pending_mounts(ns), 0, "commit drains the reservation");
    assert_eq!(mntns::ns_nr_mounts(ns), 4, "commit makes the 4 mounts live");

    // Admit 6 more (live 4 + 6 == cap 10) → exactly fits.
    let six = mntns::MountReservation::reserve(&namespace, 6).expect("4 live + 6 == cap 10 fits exactly");
    // One more mount now would exceed the cap → ENOSPC, with the in-flight 6
    // still reserved and untouched (the over-cap probe must not consume slots).
    let over = mntns::MountReservation::reserve(&namespace, 1).err();
    assert_eq!(over, Some(VfsError::Enospc), "10 live+pending + 1 exceeds cap → ENOSPC");
    assert_eq!(mntns::ns_pending_mounts(ns), 6, "a rejected admit reserves nothing");

    // The 6-mount graft fails downstream → abort returns the reservation.
    drop(six);
    assert_eq!(mntns::ns_pending_mounts(ns), 0, "abort releases the reservation");
    assert_eq!(mntns::ns_nr_mounts(ns), 4, "abort leaves live count unchanged");

    // After the abort there's headroom again: 6 fits (4 live + 6 == 10).
    let six = mntns::MountReservation::reserve(&namespace, 6).expect("post-abort headroom restored");
    six.commit();
    assert_eq!(mntns::ns_nr_mounts(ns), 10, "ns now at the ceiling");

    // At the ceiling even a single-mount graft is refused.
    assert_eq!(mntns::MountReservation::reserve(&namespace, 1).err(), Some(VfsError::Enospc), "full ns refuses 1 more");

    // umount/detach decrements live; freed slots are immediately re-grantable.
    namespace.detach_mounts(3);
    assert_eq!(mntns::ns_nr_mounts(ns), 7, "detach drops 3 live mounts");
    let three = mntns::MountReservation::reserve(&namespace, 3).expect("freed slots are re-grantable");
    drop(three);

    // num == 0 is a no-op admit (Linux admits an empty subtree).
    mntns::MountReservation::reserve(&namespace, 0).expect("empty reservation");
    assert_eq!(mntns::ns_pending_mounts(ns), 0, "zero-admit reserves nothing");

    // Detach exactly the remaining live mounts.
    namespace.detach_mounts(7);
    assert_eq!(mntns::ns_nr_mounts(ns), 0, "all committed mounts detached");

    // Restore the default ceiling so a sibling test binary isn't affected via a
    // shared process image (defensive; each test binary has its own statics).
    mntns::set_sysctl_mount_max(mntns::DEFAULT_MOUNT_MAX);
}
