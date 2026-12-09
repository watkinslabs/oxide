//! Kernel-stack size classes: the one owner of how large a kernel stack is.
//!
//! Every stack starts as `Thread` (`THREAD_SIZE`, 16 KiB on both arches). A
//! thread that enters the window system has its entry stack replaced by a
//! `Large` one at that syscall boundary (`31fd§8`); a callback level's stack
//! has the size of the entry stack it is called from. Both classes are slots
//! of one window with one geometry: a slot is wide enough for a `Large`
//! stack, and the unmapped bytes below a stack are its guard.

/// Large kernel-stack bytes: the x86-64 reference's large (GUI) stack size.
pub const LARGE_KSTACK_BYTES: usize = 72 * 1024;

/// Size class of one guarded kernel stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackSize {
    /// `THREAD_SIZE`: every task's first stack and every IRQ stack.
    Thread,
    /// The window-system stack (`LARGE_KSTACK_BYTES`).
    Large,
}

impl StackSize {
    /// Usable bytes. # C: O(1)
    pub const fn bytes(self) -> usize {
        match self { Self::Thread => hal::KERNEL_STACK_BYTES, Self::Large => LARGE_KSTACK_BYTES }
    }
    /// Mapped 4 KiB pages. # C: O(1)
    pub const fn pages(self) -> u64 { self.bytes() as u64 / hal::PAGE_SIZE_BYTES }
}

const _: () = assert!(LARGE_KSTACK_BYTES as u64 % hal::PAGE_SIZE_BYTES == 0);
const _: () = assert!(LARGE_KSTACK_BYTES > hal::KERNEL_STACK_BYTES);
