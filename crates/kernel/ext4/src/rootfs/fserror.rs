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

use crate::dir::DirError;
use crate::mount_opts::ErrorsPolicy;
use crate::{InodeError, MountError};
use core::sync::atomic::AtomicBool;

use super::state::RootfsState;

static WARNED_ON_ERROR: AtomicBool = AtomicBool::new(false);

/// Is `e` the filesystem reporting that its own state is wrong, rather than
/// answering a question about a healthy one? # C: O(1)
pub(crate) fn is_inconsistency(e: &MountError) -> bool {
    match e {
        // On-disk structure that cannot be what it claims to be.
        MountError::CorruptExtentTree | MountError::BadChecksum => true,
        MountError::Inode(InodeError::BadExtentMagic)
        | MountError::Inode(InodeError::TooManyExtents) => true,
        MountError::Superblock(_) | MountError::Gdt(_) => true,
        MountError::Dir(DirError::Short)
        | MountError::Dir(DirError::BadRecLen)
        | MountError::Dir(DirError::Overrun)
        | MountError::Dir(DirError::BadNameLen) => true,
        // Freeing a block whose bit was already clear, or naming one outside
        // every group, means the allocator's on-disk view disagrees with
        // itself.
        MountError::DoubleFree | MountError::BadBlock => true,
        // The device did not answer. The structures may be perfectly fine, but
        // the filesystem is no longer able to read them, which is the other
        // half of what a watcher is listening for.
        MountError::BlockIo => true,
        _ => false,
    }
}

/// Announce a filesystem error and map it to the errno the caller sees.
///
/// One call site does both so the two can never disagree: an error cannot be
/// returned to userspace as a corruption errno while no watcher was told, and a
/// watcher cannot be told about something the caller was never refused for.
/// # C: O(1) + subscribers
pub(crate) fn report(st: &RootfsState, e: MountError) -> vfs::VfsError {
    let bad = is_inconsistency(&e);
    #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
    if bad { log_error(&e); }
    let mapped = super::inode::regular::vfs_error_from_mount(e);
    if bad {
        // The volume's own history, before anything is done about the error:
        // `errors=panic` never returns, and an event the machine went down
        // over is exactly the one worth having recorded.
        st.mount.record_error(&e);
        act_on_error(st);
        vfs::fire_fs_error(watcher_fsid(st), None, mapped as i32);
    }
    mapped
}

/// What `-o errors=` asks the filesystem to DO when it finds itself wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorAction {
    /// Keep serving the filesystem and let the caller see the error.
    KeepGoing,
    /// Stop accepting writes.
    StopWriting,
    /// Take the machine down rather than write anything else.
    Halt,
}

/// The action a policy asks for. Split out from the acting so the decision is
/// answerable on the host — the acting needs a live superblock.
/// # C: O(1)
pub(crate) fn action_for(policy: ErrorsPolicy) -> ErrorAction {
    match policy {
        ErrorsPolicy::Continue => ErrorAction::KeepGoing,
        ErrorsPolicy::RemountRo => ErrorAction::StopWriting,
        ErrorsPolicy::Panic => ErrorAction::Halt,
    }
}

/// Carry out the mount's error policy.
///
/// `remount-ro` is the default and the one that matters: a filesystem that has
/// contradicted itself must stop accepting writes, or the next write compounds
/// the damage the first one revealed. Marking the superblock read-only is what
/// makes every write path refuse — the permission check every writer already
/// passes through, rather than a new refusal bolted onto each of them.
/// # C: O(1)
fn act_on_error(st: &RootfsState) {
    let opts = st.opts();
    if opts.behaviour.warn_on_error {
        // Linux's WARN_ON_ONCE is a production warning, not a debug trace:
        // it also honours panic_on_warn, so use the shared warning owner.
        klog::warn::warn_on_once(true, &WARNED_ON_ERROR,
                                 "ext4: filesystem error on warn_on_error mount");
    }
    match action_for(opts.behaviour.errors) {
        ErrorAction::KeepGoing => {}
        ErrorAction::StopWriting => { if let Some(sb) = st.i_sb() { sb.set_readonly(true); } }
        ErrorAction::Halt => hal::kassert!(false, "ext4: panic forced after filesystem error"),
    }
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
        MountError::BlockIo => b"block-io",
        MountError::JournalAborted => b"journal-aborted",
        MountError::Superblock(_) => b"superblock",
        MountError::Gdt(_) => b"gdt",
        MountError::Inode(_) => b"inode",
        MountError::Dir(DirError::Short) => b"directory-short",
        MountError::Dir(DirError::BadRecLen) => b"directory-bad-rec-len",
        MountError::Dir(DirError::Overrun) => b"directory-overrun",
        MountError::Dir(DirError::BadNameLen) => b"directory-bad-name-len",
        MountError::Dir(DirError::Full) => b"directory-full",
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
        MountError::Quota(_) => b"quota",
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

/// Emit the diagnostic-build record without changing error delivery.
/// # C: O(1)
#[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
fn log_error(e: &MountError) {
    klog::write_raw(b"[EXT4-ERROR] kind=");
    klog::write_raw(error_kind(e));
    klog::write_raw(b"\n");
}

/// The filesystem identity a report carries: the `st_dev` every inode on this
/// mount reports. It MUST be that number and not any other per-mount identity,
/// because a watcher attaches its mark by `st_dev` — a report keyed on anything
/// else reaches nobody. `0` for a mount whose superblock is already gone, which
/// no mark can be attached to either.
/// # C: O(1)
fn watcher_fsid(st: &RootfsState) -> u64 {
    st.sb.lock().upgrade().map(|sb| sb.s_dev).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(is_inconsistency(&MountError::BlockIo));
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
