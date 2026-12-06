//! Module manifest for the window-procedure call tests.
//! - `support.rs`  — region-backed client memory.
//! - `coverage.rs` — every packed message the reference sizes is classified.
//! - `size.rs`     — packed and reply sizes.
//! - `pack.rs`     — packed record images.
//! - `params.rs`   — call header, flavours, payload and reply split.
//! - `result.rs`   — reply copy-back.
//! - `hook.rs`     — hook record layout.
//! - `cbt.rs`      — CBT records, copy-back and veto.
//! - `cross.rs`    — cross-process marshalling and reply copy-back.
#[path = "tests/support.rs"]
mod support;
#[path = "tests/coverage.rs"]
mod coverage;
#[path = "tests/size.rs"]
mod size;
#[path = "tests/pack.rs"]
mod pack;
#[path = "tests/params.rs"]
mod params;
#[path = "tests/result.rs"]
mod result;
#[path = "tests/hook.rs"]
mod hook;
#[path = "tests/cbt.rs"]
mod cbt;
#[path = "tests/cross.rs"]
mod cross;
