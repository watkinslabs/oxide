//! Module manifest: NT token objects.
//! - `state`: one token — identity, type and impersonation level, ids,
//!   groups, privileges, default DACL; duplicate, filter and adjust.
//! - `owner`: the process primary-token slot and the thread
//!   impersonation-token slot, and the effective token a thread acts with.

mod state;
mod owner;

pub use state::{allocate_luid, sid_for_id, NtToken, NtTokenGroup, NtTokenPrivilege, TokenKind, BadImpersonationLevel,
    SECURITY_ANONYMOUS, SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION, SECURITY_DELEGATION,
    TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED};
pub use owner::{effective_token, inherit_process_token, process_token, set_process_token, set_thread_token, thread_token};

#[cfg(test)]
#[path = "token/tests.rs"]
mod tests;
