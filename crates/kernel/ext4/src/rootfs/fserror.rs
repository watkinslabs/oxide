// ext4 FILESYSTEM-ERROR reporting: the point where an error coming back from
// the on-disk layer is classified, announced to whoever is watching the
// filesystem, and turned into the errno the caller sees.
//
// Not every failure is a filesystem error. Running out of space, asking for a
// feature this build does not implement, or naming something that is not there
// are ordinary answers about a healthy filesystem. A filesystem error is the
// filesystem saying its OWN state is wrong — a malformed extent tree, a
// metadata checksum that does not verify, an inode whose extent header is not
// an extent header — or that its device would not answer at all. Those are what
// a monitoring daemon exists to hear about, and reporting the ordinary answers
// alongside them would bury the ones that matter.
//
// Deliberately free of any target gate so the classification is hosted-testable.

use crate::MountError;
#[cfg(any(feature = "debug-boot", feature = "debug-eio", feature = "debug-fillverify", test))]
use crate::DirError;
use super::state::RootfsState;
use crate::mount::{ErrorDisposition, ErrorPhase};
#[cfg(test)]
use crate::mount_opts::ErrorsPolicy;
#[cfg(test)]
use crate::mount::errors::{action_for, ErrorAction};

pub(crate) use crate::mount::errors::is_inconsistency;

/// VFS adapter: structural errors have a known metadata disposition. An I/O
/// errno alone does not identify the failed phase or justify publication abort.
/// # C: O(1) + error notification subscribers
pub(crate) fn report(st: &RootfsState, error: MountError) -> vfs::VfsError { report_mount(&st.mount, error) }

/// Report known structural corruption; phase-aware owners already report their
/// I/O failures before returning from the transaction body. # C: O(1)
pub(crate) fn report_mount(mount: &crate::Mount, error: MountError) -> vfs::VfsError {
    if is_inconsistency(&error) { mount.filesystem_error(error, ErrorPhase::Metadata, ErrorDisposition::Policy); }
    crate::mount::errors::vfs_errno(error)
}

/// What `-o warn_on_error` announces. Behind the same gate every other
/// diagnostic in this kernel carries (`04§4.0`): a log call site that is not
/// `cfg`-elidable is a build failure here, so the option's announcement is a
/// debug-build one. The option is still parsed, validated and recorded, and it
/// is the only one whose entire observable effect is a message.
/// Stable error-only diagnostic kind; no pathname or transient allocation.
/// # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio", feature = "debug-fillverify", test))]
pub(crate) fn error_kind(e: &MountError) -> &'static [u8] {
    match e {
        MountError::ReadOnly => b"read-only",
        MountError::BlockIo => b"block-io",
        MountError::JournalAborted => b"journal-aborted",
        MountError::ForcedShutdown => b"forced-shutdown",
        MountError::Superblock(_) => b"superblock",
        MountError::Gdt(_) => b"gdt",
        MountError::Inode(_) => b"inode",
        MountError::Dir(DirError::Short) => b"directory-short",
        MountError::Dir(DirError::BadRecLen) => b"directory-bad-rec-len",
        MountError::Dir(DirError::Overrun) => b"directory-overrun",
        MountError::Dir(DirError::BadNameLen) => b"directory-bad-name-len",
        MountError::Dir(DirError::Full) => b"directory-full",
        MountError::Dir(DirError::Exists) => b"directory-exists",
        MountError::Dir(DirError::NotFound) => b"directory-not-found",
        MountError::NotFound => b"not-found",
        MountError::NotDir => b"not-directory",
        MountError::NotExtents => b"not-extents",
        MountError::DepthUnsupported => b"extent-depth",
        MountError::NoSpace => b"no-space",
        MountError::BadBlock => b"bad-block",
        MountError::DoubleFree => b"double-free",
        MountError::ExtentTreeFull => b"extent-tree-full",
        MountError::DirFull => b"directory-full",
        MountError::CorruptExtentTree => b"corrupt-extent-tree",
        MountError::BadChecksum => b"bad-checksum",
        MountError::UnsupportedFeature => b"unsupported-feature",
        MountError::MultipleMount => b"multiple-mount",
        MountError::ResizeBusy => b"resize-busy",
        MountError::MountInterrupted => b"mount-interrupted",
        MountError::MmpBadMagic => b"mmp-bad-magic",
        MountError::MmpBadChecksum => b"mmp-bad-checksum",
        MountError::MmpInvalidBlock => b"mmp-invalid-block",
        MountError::NoMemory => b"no-memory",
        MountError::Quota(_) => b"quota",
        MountError::Fscrypt(_) => b"fscrypt",
    }
}

/// Name the filesystem error behind an `Eio` a caller is about to see.
///
/// Every mapper funnels its unclassified errors to one errno, so the operation
/// that failed and the reason it failed are both gone by the time userspace
/// reports the I/O error. `op` is the mapper, not the syscall: the two mappers
/// serve the namespace and the file paths respectively.
/// # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
pub(crate) fn log_eio(op: &'static [u8], e: &MountError) {
    klog::write_raw(b"[EXT4-EIO] op=");
    klog::write_raw(op);
    klog::write_raw(b" kind=");
    klog::write_raw(error_kind(e));
    klog::write_raw(b"\n");
}

/// Name a writeback leg that failed with no filesystem error to report.
///
/// The page-resolution legs fail with nothing but a missing page, yet they
/// abort the flush and reach userspace as the same `Eio` a real filesystem
/// error does. Without this the log shows the errno and nothing about which
/// leg produced it.
/// # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
pub(crate) fn log_eio_leg(op: &'static [u8], leg: &'static [u8], ino: u32, idx: u64) {
    klog::write_raw(b"[EXT4-EIO] op=");
    klog::write_raw(op);
    klog::write_raw(b" leg=");
    klog::write_raw(leg);
    klog::write_raw(b" ino=");
    klog::write_dec_u64(ino as u64);
    klog::write_raw(b" page=");
    klog::write_dec_u64(idx);
    klog::write_raw(b"\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dir::DirError, InodeError};

    /// The structural failures a monitoring daemon exists to hear about.
    /// # C: O(1)
    #[test]
    fn malformed_on_disk_state_is_a_filesystem_error() {
        assert!(is_inconsistency(&MountError::CorruptExtentTree));
        assert!(is_inconsistency(&MountError::BadChecksum));
        assert!(is_inconsistency(&MountError::Inode(InodeError::BadExtentMagic)));
        assert!(is_inconsistency(&MountError::Inode(InodeError::TooManyExtents)));
        assert!(is_inconsistency(&MountError::DoubleFree));
        assert!(is_inconsistency(&MountError::BadBlock));
        assert!(!is_inconsistency(&MountError::BlockIo), "I/O disposition requires its owning phase");
        assert!(is_inconsistency(&MountError::Dir(DirError::BadRecLen)));
        assert_eq!(error_kind(&MountError::BlockIo), b"block-io");
        assert_eq!(error_kind(&MountError::BadChecksum), b"bad-checksum");
        assert_eq!(error_kind(&MountError::Dir(DirError::BadRecLen)), b"directory-bad-rec-len");
    }

    /// Ordinary answers about a HEALTHY filesystem are not errors about the
    /// filesystem, and reporting them would bury the ones that are.
    /// # C: O(1)
    #[test]
    fn ordinary_answers_are_not_filesystem_errors() {
        assert!(!is_inconsistency(&MountError::NoSpace));
        assert!(!is_inconsistency(&MountError::DirFull));
        assert!(!is_inconsistency(&MountError::NotFound));
        assert!(!is_inconsistency(&MountError::NotDir));
        assert!(!is_inconsistency(&MountError::UnsupportedFeature));
        assert!(!is_inconsistency(&MountError::DepthUnsupported));
        assert!(!is_inconsistency(&MountError::ExtentTreeFull));
        assert!(!is_inconsistency(&MountError::NotExtents));
        assert!(!is_inconsistency(&MountError::Inode(InodeError::BadLen)));
        assert!(!is_inconsistency(&MountError::Dir(DirError::Full)));
        assert!(!is_inconsistency(&MountError::Dir(DirError::NotFound)));
    }

    /// `-o errors=` is the difference between a filesystem that keeps taking
    /// writes after contradicting itself and one that stops. Before this the
    /// option was accepted and dropped, so every mount behaved as `continue`
    /// no matter what it was written with — including the `remount-ro` that a
    /// root filesystem is mounted with.
    /// # C: O(1)
    #[test]
    fn the_error_policy_decides_what_happens_after_an_inconsistency() {
        assert_eq!(action_for(ErrorsPolicy::Continue), ErrorAction::KeepGoing);
        assert_eq!(action_for(ErrorsPolicy::RemountRo), ErrorAction::StopWriting);
        assert_eq!(action_for(ErrorsPolicy::Panic), ErrorAction::Halt);
        // The default a mount that names no policy gets is the one that stops.
        assert_eq!(action_for(crate::mount_opts::Ext4Behaviour::default().errors),
            ErrorAction::StopWriting);
    }

    /// A superblock that records its own error policy supplies the default,
    /// and an unrecognised value gets the conservative one.
    /// # C: O(1)
    #[test]
    fn the_on_disk_error_policy_is_the_default() {
        use crate::mount_opts::behaviour::{SB_ERRORS_CONTINUE, SB_ERRORS_PANIC, SB_ERRORS_RO};
        assert_eq!(ErrorsPolicy::from_sb_errors(SB_ERRORS_CONTINUE), ErrorsPolicy::Continue);
        assert_eq!(ErrorsPolicy::from_sb_errors(SB_ERRORS_PANIC), ErrorsPolicy::Panic);
        assert_eq!(ErrorsPolicy::from_sb_errors(SB_ERRORS_RO), ErrorsPolicy::RemountRo);
        assert_eq!(ErrorsPolicy::from_sb_errors(0), ErrorsPolicy::RemountRo);
    }

    /// A corrupt extent tree surfaces as an I/O error, which is the number the
    /// record carries. Classification and mapping are separate questions: a
    /// reported error still has to be the errno the caller was refused with.
    /// # C: O(1)
    #[test]
    fn the_reported_number_is_the_errno_the_caller_sees() {
        let mapped = super::super::inode::regular::vfs_error_from_mount(MountError::CorruptExtentTree);
        assert_eq!(mapped, vfs::VfsError::Eio);
        assert!(mapped as i32 > 0, "the record carries a POSITIVE errno");
    }
}
