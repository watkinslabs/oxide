// Kernel-side owner of the mandatory-access-control security server.
//
// The engine in `selinux` is pure and holds no state of its own. This crate
// owns the ONE live composition of it and the boot-time decision about
// whether it runs at all. Everything in the kernel that asks a question of the
// policy asks it through here.
//
// There is exactly one live policy, SID table per policy, decision cache and
// enforcement flag. A second copy could disagree with this one, and a
// disagreement is an access granted that the policy refuses.
//
// Module manifest:
//   live   — RCU-published policy, cache and state; the reader view `Live`
//   writer — the one policy writer: load, staged booleans, commit
//   boot   — command-line parsing and one-time initialisation
//   check  — the permission-check entry points kernel subsystems call
//   label  — SID storage helpers shared by the object owners
//   inode  — how a mount and its inodes acquire labels
//   task   — the subject side of a check, read from the task owner
//   network — how sockets acquire labels and how a peer label renders

#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]

extern crate alloc;

pub mod boot;
pub mod check;
pub mod inode;
pub mod label;
mod live;
pub mod network;
pub mod task;
mod writer;

pub use live::{active, install, installed, policy_seq, security_state, set_enforcing, with, Live};
pub use writer::PolicyWriter;
