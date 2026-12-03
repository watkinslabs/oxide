//! Carrying out filesystem-specific commands through their raw ioctl owner.
//!
//! Before this surface, nothing in the tree called any of them from outside
//! their own tests. Each test here drives the command by its real number and
//! then checks the RESULT through a different path, so a command wired to the
//! wrong operation cannot pass by agreeing with itself.

use sectors::MemImage;
use syscall::errno::Errno;

use crate::ioctl::entry::{handle, Answer};
use crate::ioctl::perm::Ctx;
use crate::ioctl::req::Extra;
use crate::ioctl::uapi::*;
use crate::mode::S_IFREG;
use crate::test_image::{self, ROOT_INO};
use crate::volume::{NewInode, Volume};

const NOW: (u64, u32) = (1_800_000_000, 5);

fn root() -> Ctx {
    Ctx {
        cap_sys_admin: true, fmode_read: true, fmode_write: true, o_direct: false,
        owner_or_capable: true, mnt_writable: true, writecount: 1, dirty_pages: 0,
        mmapped: false, dst: crate::ioctl::DstFd::Unusable,
    }
}

fn send(v: &mut Volume<MemImage>, ino: u32, cmd: u32, p: &[u8], x: &Extra)
    -> Result<Answer, Errno> {
    handle(v, ino, cmd, p, x, &root())
}

fn sealable(bytes: &[u8]) -> (Volume<MemImage>, u32) {
    let mut v = test_image::with_root().mount_rw().unwrap();
    let ino = v.create(ROOT_INO, b"f",
        &NewInode { mode: S_IFREG | 0o644, uid: 0, gid: 0, rdev: 0, now: NOW },
        None).unwrap();
    if !bytes.is_empty() { v.write_file(ino, 0, bytes).unwrap(); }
    (v, ino)
}

// ---- collecting -----------------------------------------------------------

/// The cleaner existed and the only thing that called it was the allocator
/// running out. This is the caller that asks for it on purpose.
#[test]
fn a_collection_asked_for_by_hand_reaches_the_cleaner() {
    let (mut v, ino) = sealable(&[0u8; 0]);
    // A background pass over a volume with nothing to move reports success
    // without freeing anything, which is the answer, not a failure.
    let a = send(&mut v, ino, GARBAGE_COLLECT, &0u32.to_le_bytes(), &Extra::default());
    assert!(a.is_ok(), "a background pass must not fail: {a:?}");
}

/// A synchronous collection over a volume with no reclaimable section reports
/// that it could not, rather than reporting success having done nothing.
#[test]
fn a_synchronous_collection_with_nothing_to_reclaim_says_so() {
    let (mut v, ino) = sealable(&[0u8; 0]);
    assert_eq!(send(&mut v, ino, GARBAGE_COLLECT, &1u32.to_le_bytes(), &Extra::default())
                   .map(|_| ()), Err(Errno::Eagain));
}

// ------------------------------------------------------------- the shutdown

/// The command whose entire purpose is to stop the filesystem. It used to sync
/// and report success, leaving the mount running, checkpointing enabled and
/// the next mount told nothing — so the volume it was issued against reached
/// fsck looking clean.
#[test]
fn every_shutdown_mode_stops_checkpointing_and_records_the_reason() {
    for mode in [GOING_DOWN_FULLSYNC, GOING_DOWN_METASYNC, GOING_DOWN_NOSYNC,
                 GOING_DOWN_METAFLUSH] {
        let (mut v, ino) = sealable(&[0u8; 0]);
        assert!(!v.sbi_flags().shutdown());
        assert!(send(&mut v, ino, SHUTDOWN, &mode.to_le_bytes(), &Extra::default()).is_ok());
        assert!(v.sbi_flags().shutdown(), "mode {mode} left the volume running");
        assert_ne!(v.checkpoint().flags & crate::flags::CP_ERROR_FLAG, 0,
                   "mode {mode} left checkpointing enabled");
        // Read the reason back off the MEDIUM through a fresh mount, so the
        // case cannot pass on in-memory state the command happened to set.
        let bytes = v.into_source().snapshot();
        let img = MemImage::from_bytes(crate::uapi::BLKSIZE as u32, bytes);
        let again = Volume::mount_with(img, crate::opts::Options::defaults(), true)
            .expect("remount");
        assert_eq!(again.error_record().stops(crate::errrec::StopReason::Shutdown), 1,
                   "mode {mode} recorded no reason for the next mount");
    }
}

/// `NEED_FSCK` is the one mode that is NOT a shutdown: it marks the volume as
/// wanting a repair and leaves the mount live.
#[test]
fn the_need_fsck_mode_marks_the_volume_without_stopping_it() {
    let (mut v, ino) = sealable(&[0u8; 0]);
    assert!(send(&mut v, ino, SHUTDOWN, &GOING_DOWN_NEED_FSCK.to_le_bytes(),
                 &Extra::default()).is_ok());
    assert!(!v.sbi_flags().shutdown(), "a repair request is not a shutdown");
    assert!(v.sbi_flags().is_set(crate::sbflags::bits::NEED_FSCK));
    assert!(v.sbi_flags().is_set(crate::sbflags::bits::CP_DISABLED_QUICK));
    assert_eq!(v.error_record().stops(crate::errrec::StopReason::Shutdown), 0);
}
