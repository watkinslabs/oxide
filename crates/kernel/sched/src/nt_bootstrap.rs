//! Native bootstrap admitted with an NT launch: the ELF image entered before
//! the PE runtime and the Unix environment its libc `environ` starts from.
//! Immutable once admitted; NT children share the creator's record, as a
//! forked-and-exec'd loader inherits its parent's `environ` (`nt_unix_environ`).

use alloc::boxed::Box;

pub struct NtBootstrap {
    /// ELF bootstrap image; children reuse it rather than reopening a host path.
    pub image: Box<[u8]>,
    /// Launcher's Unix environment block, `syscall::nt_unix_environ` format.
    pub unix_environ: Box<[u8]>,
}
