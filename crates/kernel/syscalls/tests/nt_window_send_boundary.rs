// Cargo-discovered target executing the production send boundary harness.
#![allow(dead_code, unused_imports)]
extern crate alloc;
extern crate self as sched;
extern crate self as ipc;
extern crate self as timekeeper;
include!("../src/nt_window/send/tests/hosted_body.rs");
