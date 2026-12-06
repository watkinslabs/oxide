// The security server: loaded policy, SID table, decision cache and
// enforcement state, answered through one decision surface.
//
// The decisions are written ONCE, in `engine`, against four primitives a
// composition supplies (state snapshot, policy tables, the policy's SID table,
// the decision cache). Two compositions exist and neither keeps decision logic
// of its own:
//   * `SecurityServer` — one owned value, single-threaded; the engine's own
//     tests and any caller that holds the whole server exclusively;
//   * the kernel's live composition in `selinux-runtime` — RCU-published
//     tables, spinlocked SID table and cache, sleeping writer.
//
// Still pure: no globals, no logging, no task state.
//
// Module manifest:
//   tables — parsed policy tables, staging, reload conversion, boolean commit
//   engine — the decision surface and every decision on it
//   owned  — the single-owner composition

mod engine;
mod owned;
mod tables;

pub use engine::{Engine, Verdict};
pub use owned::SecurityServer;
pub use tables::{carry_over, convert_context, PolicyTables, StagedPolicy};

#[allow(unused_imports)]
use crate::status::BootConfig;

/// Base-two logarithm of the decision cache's bucket count.
pub const AVC_SLOTS_LOG2: u32 = 9;

#[cfg(test)]
#[path = "tests/server.rs"]
mod tests;
