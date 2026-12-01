// io_uring per `30` — kernel-side manifest.
//
// A ring shares two regions with userspace, mapped from the ring fd at fixed
// magic offsets: the rings region (SQ/CQ headers, CQE array, SQ index array)
// and the SQE array. Userspace fills SQEs, advances the SQ tail and calls
// `io_uring_enter`; the kernel drains SQ head→tail, executes each entry, and
// posts completions.
//
// Module manifest:
//   acct        — the running task's side of the memory-lock charge: whose
//                 account a ring uses and what its ceiling is
//   region      — one shared region's physical run, its lifetime and refcounting
//   mem_region  — a registered `IORING_REGISTER_MEM_REGION` region: kernel-
//                 allocated (mappable) or caller-provided (pinned)
//   ring        — the two shared regions, their lifetime, the inode, mmap routing
//   ctx         — one ring's state and its three locks
//   cqe         — completion posting and the overflow backlog
//   submit      — the submission engine: links, drain, silent success
//   wait        — the `min_complete` wait
//   dispatch    — `IORING_OP_*` → the work each opcode does
//   filter      — running a ring's BPF filters against one submission
//   register    — the `io_uring_register(2)` work functions
//   rsrc        — registered files, buffers, personalities, buffer groups
//   pin         — pinned user memory behind registered buffers
//   personality — credentials an entry runs under
//   req         — one in-flight request and the ring's in-flight table
//   defer       — which entries cannot finish inline, and how they are armed
//   iowq        — the worker pool that runs deferred work
//   sqpoll      — the submission-polling thread of an IORING_SETUP_SQPOLL ring
//   timeout     — armed timeouts, completion-count gates and link timeouts
//   poll        — armed polls and the poll-armed retry
//   mshot       — a receive that stays armed, one completion per delivery
//   cancel      — the in-flight search and how a waiting request is ended
//   iopoll      — driving a backend's completion poll for an IORING_SETUP_IOPOLL ring
//   zcrx        — zero-copy receive: the interface queue, its area and its refill queue
//
// The ABI numbers, the setup admission ladder, the enter argument forms, the
// register-opcode ladder and the restriction tables live in
// `crate::io_uring_abi` (`io_uring/abi/`), which is NOT target-gated so
// `cargo test` can reach the decisions (CLAUDE.md phantom-test rule).

#![cfg(target_os = "oxide-kernel")]
#![allow(dead_code)]

pub mod acct;
pub mod region;
pub mod zcrx;
pub mod mem_region;
pub mod ring;
pub mod ctx;
pub mod cqe;
pub mod submit;
pub mod wait;
pub mod dispatch;
pub mod filter;
pub mod register;
pub mod rsrc;
pub mod pin;
pub mod personality;
pub mod req;
pub mod defer;
pub mod iowq;
pub mod sqpoll;
pub mod timeout;
pub mod poll;
pub mod mshot;
pub mod cancel;
pub mod iopoll;
pub mod linux_cmd;

pub use ctx::IoUringInode;
pub use iowq::submitter::cancel_task;
pub use ring::{make_io_uring_inode, mmap_backing, ring_ctx, ring_of, IoUring, MmapBacking};
pub use rsrc::IoUringReg;

// The three io_uring syscall handlers live in per-syscall files per docs/53§0;
// re-exported here so the dispatch.rs call sites keep resolving:
//   * sys_io_uring_setup    (425) → s425_io_uring_setup
//   * sys_io_uring_enter    (426) → s426_io_uring_enter
//   * sys_io_uring_register (427) → s427_io_uring_register
pub use crate::s425_io_uring_setup::sys_io_uring_setup;
pub use crate::s426_io_uring_enter::sys_io_uring_enter;
pub use crate::s427_io_uring_register::sys_io_uring_register;
