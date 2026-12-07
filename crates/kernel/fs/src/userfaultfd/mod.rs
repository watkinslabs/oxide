// userfaultfd(2) per `27`.
//
// A registered range routes its faults to a monitor holding this fd instead of
// resolving them in the kernel. Four registration/resolve modes share one
// message queue, one block/wake protocol and one destination ladder:
//
//   MISSING — an absent page is reported; the monitor supplies contents with
//             UFFDIO_COPY / UFFDIO_ZEROPAGE, or releases the faulter with
//             UFFDIO_WAKE.
//   MINOR   — a page the backing already holds but the page table does not is
//             reported; the monitor publishes it with UFFDIO_CONTINUE.
//   WP      — a write to a page armed by UFFDIO_WRITEPROTECT is reported; the
//             monitor releases it by resolving the same range.
//   POISON  — UFFDIO_POISON marks pages unrecoverable, so an access raises a
//             memory error instead of faulting a page in.
//
// UFFDIO_MOVE relocates pages between two anonymous mappings of the address
// space the fd owns, without copying them.
//
// Module manifest:
//   - mod.rs (this file): context state, inode ctor, sys_userfaultfd.
//   - msg.rs: the message type, the blocking read/poll, and the ONE fault
//     delivery path every mode goes through.
//   - events.rs: the cooperative half — the in-flight-change charge every
//     resolve is refused against, and the address-space announcements a
//     tracking monitor blocks the changing thread on.
//   - uapi.rs: numbers, struct sizes/offsets, feature and mode bits.
//   - policy/: UNGATED decision logic — every ladder, errno and reply bitmap.
//   - ioctl/: UFFDIO_* dispatch and the per-command ABI shims.
//   - work/: the page work each resolve performs (target-gated) plus its
//     hosted stand-in.
//   - tests/: hosted logic tests.

#![allow(dead_code)]

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use sync::{Spinlock, TaskList as UffdLockClass};
use vfs::{InodeBuilder, InodeRef, PollSubscribers, default_inode_ops, mk_mode};

pub mod policy;
pub mod uapi;
pub mod work;
mod events;
mod ioctl;
mod msg;
#[cfg(test)]
mod tests;

pub use ioctl::handle_uffd_ioctl;
pub use msg::UffdMsg;

/// Hosted-test stand-in: `WaitList` only exists under the live scheduler.
/// Blocking arms are `oxide-kernel`-gated, so hosted builds never reach
/// `park`; the stub keeps the type/symbols present for compilation.
#[cfg(not(target_os = "oxide-kernel"))]
struct WaitList;
#[cfg(not(target_os = "oxide-kernel"))]
impl WaitList {
    const fn new() -> Self { Self }
    fn wake_all(&self) {}
    /// # SAFETY: never invoked under hosted; blocking arms are cfg-gated out.
    unsafe fn park(&self) { unreachable!("uffd park under hosted"); }
}
#[cfg(target_os = "oxide-kernel")]
use sched::live::wait_list::WaitList;

/// A `UFFDIO_REGISTER`ed range on this fd.
pub struct RegisteredRange {
    pub start: u64,
    pub end:   u64,
    pub mode:  u64,
}

/// One queued address-space announcement plus the slot its generator is
/// blocked on. The generator does not return until `consumed` flips, which is
/// what makes the change invisible to the monitor before it has been told.
pub struct PendingEvent {
    /// `uffd_msg.event`.
    pub event: u8,
    /// The message's three argument slots — the union every event shares.
    pub a0: u64,
    pub a1: u64,
    pub a2: u64,
    /// The context the CHILD address space carries, for a fork announcement.
    /// It becomes a descriptor in the READING process, because that is the
    /// process that must end up holding it. `None` for every other event.
    pub fork_child: Option<Arc<UfData>>,
    /// Flipped by the reader once the message has been handed over.
    pub consumed: Arc<core::sync::atomic::AtomicBool>,
    /// True while this announcement's in-flight-change charge is outstanding.
    /// Cleared by whichever side ends the announcement, so a withdrawal racing
    /// a read cannot release it twice.
    pub charge: Arc<core::sync::atomic::AtomicBool>,
}

/// Locked userfaultfd state.
pub struct UfState {
    pub ranges:  Vec<RegisteredRange>,
    /// Page-fault messages, each with a faulting thread blocked behind it.
    pub faults:  VecDeque<UffdMsg>,
    /// Address-space announcements, each with the changing thread blocked
    /// behind it. Drained only once `faults` is empty (`policy::next_message`).
    pub events:  VecDeque<PendingEvent>,
    /// Child contexts minted by [`UffdContext::fork_dup`] and not yet
    /// announced. One is taken per fork announcement, so a context forked
    /// twice hands out the two children in the order they were made.
    pub pending_forks: VecDeque<Arc<UfData>>,
}

/// Per-inode userfaultfd state (Linux `i_private` + `userfaultfd_ctx`).
pub struct UfData {
    pub state: Spinlock<UfState, UffdLockClass>,
    /// Linux `ctx->flags` — the `userfaultfd(2)` flag word, including
    /// `UFFD_USER_MODE_ONLY`. u32, not u16: `O_CLOEXEC` is 0o2000000 and was
    /// being truncated away by the old `as u16`.
    pub flags: AtomicU32,
    /// Linux `ctx->features` — the negotiated set plus the kernel-private
    /// `UFFD_FEATURE_INITIALIZED` bit that marks a completed `UFFDIO_API`.
    pub features: AtomicU64,
    /// The address space captured at `userfaultfd(2)` time. EVERY range op
    /// targets THIS one, never the caller's: the fd is inheritable and
    /// sendable over a socket, so a holder in another process must not be able
    /// to redirect an install into its own address space. `Weak` keeps no
    /// address space alive — which would also be a reference cycle, since the
    /// registered VMAs hold this context — and an upgrade failure is ESRCH.
    mm: Weak<vmm::AddressSpace>,
    /// Monitor threads blocked in `read` waiting for an event.
    read_waiters: WaitList,
    /// Faulting threads blocked in delivery waiting for a resolve.
    fault_waiters: WaitList,
    /// Monotonic wake generation: bumped by every resolve. A parked
    /// faulter snapshots it before parking and returns (retries its
    /// instruction) once it advances — closes the lost-wake race without
    /// needing a per-address resolved-set.
    wake_gen: AtomicU64,
    /// The inode's epoll/poll subscriber set (same `Arc` the inode holds),
    /// so delivery can notify pollers from `&UfData` alone.
    poll: Arc<PollSubscribers>,
    /// Address-space changes in flight against this context. Non-zero refuses
    /// every resolve with EAGAIN: the layout the monitor last saw is not the
    /// one a resolve would land in.
    mmap_changing: AtomicU32,
    /// Threads blocked in an address-space change waiting for the monitor to
    /// read its announcement. Separate from the fault waiters: a resolve wakes
    /// faulters, and waking a change on a resolve would let it return before
    /// the monitor had seen it.
    change_waiters: WaitList,
}

impl UfData {
    /// Bump the wake generation and wake every blocked faulter so each
    /// re-checks its address (retries the faulting instruction). Called by
    /// every resolve after its work completes.
    /// # C: O(N_faulters)
    pub(crate) fn wake_faulters(&self) {
        self.wake_gen.fetch_add(1, Ordering::AcqRel);
        self.fault_waiters.wake_all();
    }

    /// The current wake generation. A resolve bumps it; a parked faulter
    /// returns once it moves. Exposed so a test can tell "this command
    /// released the blocked threads" from "it silently did not".
    /// # C: O(1)
    pub(crate) fn wake_generation(&self) -> u64 { self.wake_gen.load(Ordering::Acquire) }

    /// The address space this fd owns, or `None` once it has been torn down
    /// (the ioctl paths turn that into ESRCH).
    /// # C: O(1)
    pub(crate) fn mm(&self) -> Option<Arc<vmm::AddressSpace>> { self.mm.upgrade() }
}

/// userfaultfd's reserved inode-number range, owned by `vfs::pseudo_ino`.
static NEXT_UFFD_INO: vfs::pseudo_ino::RegionAllocator
    = vfs::pseudo_ino::RegionAllocator::new(&vfs::pseudo_ino::USERFAULTFD);

/// A Regular pseudo-inode whose `read` drains queued events and whose `poll`
/// reports POLLIN when events are queued. `mm` is the address space the fd is
/// bound to for its whole life.
/// # C: O(1)
pub fn make_userfaultfd_inode(flags: u32, mm: Weak<vmm::AddressSpace>) -> InodeRef {
    inode_for(new_context(flags, 0, mm))
}

/// A fresh context. `features` is 0 for a `userfaultfd(2)` fd — the handshake
/// installs them — and the parent's negotiated set for a fork child, which
/// inherits the whole agreement rather than renegotiating one the monitor
/// never asked for.
/// # C: O(1)
pub(crate) fn new_context(flags: u32, features: u64, mm: Weak<vmm::AddressSpace>)
    -> Arc<UfData> {
    Arc::new(UfData {
        state: Spinlock::new(UfState {
            ranges:  Vec::new(),
            faults:  VecDeque::new(),
            events:  VecDeque::new(),
            pending_forks: VecDeque::new(),
        }),
        flags: AtomicU32::new(flags),
        features: AtomicU64::new(features),
        mm,
        read_waiters:  WaitList::new(),
        fault_waiters: WaitList::new(),
        change_waiters: WaitList::new(),
        wake_gen: AtomicU64::new(0),
        mmap_changing: AtomicU32::new(0),
        poll: Arc::new(PollSubscribers::new()),
    })
}

/// Wrap an EXISTING context in a fresh inode. A fork child is minted while the
/// address space is being built and only becomes a descriptor when the monitor
/// reads the announcement, so the context outlives the point at which its
/// inode is created.
/// # C: O(1)
pub(crate) fn inode_for(data: Arc<UfData>) -> InodeRef {
    let ino = NEXT_UFFD_INO.alloc();
    let poll = data.poll.clone();
    InodeBuilder::new(ino, mk_mode(vfs::FileType::Regular, 0),
        default_inode_ops(), Arc::new(msg::UffdFileOps))
        .poll_subs_arc(poll)
        .private(data)
        .build()
}

/// The privileged arm of the creation gate requires the capability in the
/// INITIAL user namespace. An effective-set-only test would let any user reach
/// that arm by first unsharing a user namespace where they are root — exactly
/// the bypass the sysctl exists to stop.
/// # C: O(1)
pub(crate) fn capable_sys_ptrace(cur: &sched::Task) -> bool {
    let guard = sync::rcu_read_lock();
    let initial = cur.security.creds.user_namespace_rcu(&guard).is_initial();
    let sid = cur.security.selinux_label_rcu(&guard).sid;
    initial && cur.has_cap_in_admission(sched::cap::SYS_PTRACE, initial, sid)
}

/// `userfaultfd(flags)` — slot 323. Returns a fresh fd.
///
/// The EPERM gate runs FIRST and unknown flag bits are rejected after it, so
/// an unprivileged caller passing garbage flags sees EPERM. See
/// `policy::check_create`.
/// # C: O(1)
pub fn sys_userfaultfd(args: &syscall::SyscallArgs) -> i64 {
    use vfs::{File, OpenFlags};
    use syscall::errno::Errno;
    let raw = args.a0 as u32;
    let cur = match sched::current() {
        Some(c) => c, None => return -(Errno::Einval.as_i32() as i64),
    };
    if let Err(e) = policy::check_create(raw, capable_sys_ptrace(&cur),
                                         vmm::uffd::unprivileged_userfaultfd() != 0) {
        return -(e.as_i32() as i64);
    }
    // SAFETY: running task on this CPU; preempt-off; single-mutator mm slot per 13§5; we only take a weak reference.
    let mm = match unsafe { cur.mm_ref() } {
        Some(m) => Arc::downgrade(m), None => return -(Errno::Einval.as_i32() as i64),
    };
    let inode_ref = make_userfaultfd_inode(raw, mm);
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let dentry = vfs::dcache::d_alloc_pseudo("[userfaultfd]", inode_ref.clone(), &crate::anon_dname::ANON_INODE_OPS);
    let mut fl = OpenFlags::O_RDWR;
    if (raw & uapi::O_NONBLOCK) != 0 { fl |= OpenFlags::O_NONBLOCK; }
    let file = File::new(inode_ref, dentry, fl);
    match fdt.alloc_limit(file, cur.nofile_soft()) {
        Ok(fd) => {
            if (raw & uapi::O_CLOEXEC) != 0 { let _ = fdt.set_cloexec(fd, true); }
            fd as i64
        }
        Err(e) => -(e as i64),
    }
}

/// Lift a generic `vfs::InodeRef` to `Arc<UfData>` via `i_private`. # C: O(1)
pub(crate) fn as_uffd(inode: &vfs::InodeRef) -> Option<Arc<UfData>> {
    inode.i_private().clone().downcast::<UfData>().ok()
}

/// Whether an inode really is a userfaultfd, by the identity of its private
/// state. The ioctl router used the inode NUMBER's high half instead, which
/// reserves a range but proves no ownership: any inode reusing that half was
/// routed here, and the handler then took its unrelated private state for a
/// context. # C: O(1)
pub fn is_uffd_inode(inode: &vfs::InodeRef) -> bool { as_uffd(inode).is_some() }
