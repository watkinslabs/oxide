/// Unnamed-file creation bit, without its required directory bit.
pub const __O_TMPFILE: u32 = 0o20000000;
/// Full file-integrity synchronization bit, without O_DSYNC.
pub const __O_SYNC: u32 = 0o4000000;

bitflags::bitflags! {
    /// Architecture-native open flags shared by syscall decoding and VFS.
    #[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
    pub struct OpenFlags: u32 {
        const O_RDONLY    = 0;
        const O_WRONLY    = 1;
        const O_RDWR      = 2;
        const O_ACCMODE   = 3;
        const O_CREAT     = 0o100;
        const O_EXCL      = 0o200;
        const O_NOCTTY    = 0o400;
        const O_TRUNC     = 0o1000;
        const O_APPEND    = 0o2000;
        const O_NONBLOCK  = 0o4000;
        const O_DSYNC     = 0o10000;
        const O_ASYNC     = 0o20000;
        const O_DIRECT    = super::arch::O_DIRECT;
        const O_LARGEFILE = super::arch::O_LARGEFILE;
        const O_DIRECTORY = super::arch::O_DIRECTORY;
        const O_NOFOLLOW  = super::arch::O_NOFOLLOW;
        const O_NOATIME   = 0o1000000;
        const O_CLOEXEC   = 0o2000000;
        const O_SYNC      = __O_SYNC | Self::O_DSYNC.bits();
        const O_PATH      = 0o10000000;
        const O_TMPFILE   = __O_TMPFILE | super::arch::O_DIRECTORY;
    }
}
