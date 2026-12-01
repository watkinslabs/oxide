//! Actual hook registry adapter and client record, driven through synchronous
//! client callbacks whose bodies edit the chain while it is walked.
#![allow(dead_code)] // Neighbor hook APIs are outside this fixture.
extern crate alloc;
#[path = "../src/nt_window/tests/hook_chain/environment.rs"]
mod environment;
use environment::{sched, timekeeper, Spinlock, GuiLockClass};
#[path = "../src/nt_window/tests/hook_chain/families.rs"]
mod families;
#[path = "../src/nt_window/tests/hook_chain/cases.rs"]
mod cases;
mod nt_window { pub use crate::environment::send; }
use environment::{nt_user_callback, send};
