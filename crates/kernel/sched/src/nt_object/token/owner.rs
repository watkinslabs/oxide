//! Who holds which token: each process one primary token, each thread at
//! most one impersonation token. The process token of a process that was not
//! created by an NT creator is the one its credentials name, made at first
//! use; an NT child starts with a primary duplicate of its creator's (or the
//! creation's explicit) token. A thread acts with its impersonation token
//! while it holds one and with its process's token otherwise.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use super::NtToken;
use crate::{task::Task, thread_group::ThreadGroup};

/// The primary token of `task`'s process. # C: O(groups) first use, O(1) after
pub fn process_token(task: &Task) -> Arc<NtToken> {
    if let Some(token) = task.thread_group.nt_token.lock().clone() { return token; }
    let creds = &task.security.creds;
    let extra = creds.group_list();
    let made = Arc::new(NtToken::with_groups(creds.euid.load(Ordering::Acquire), creds.egid.load(Ordering::Acquire), extra.as_deref().unwrap_or(&[])));
    let mut slot = task.thread_group.nt_token.lock();
    Arc::clone(slot.get_or_insert(made))
}

/// Replace `group`'s primary token. # C: O(1)
pub fn set_process_token(group: &ThreadGroup, token: Arc<NtToken>) { *group.nt_token.lock() = Some(token); }

/// Give a new NT process a primary duplicate of `source`. # C: O(groups + privileges)
pub fn inherit_process_token(child: &ThreadGroup, source: &NtToken) {
    if let Ok(token) = source.duplicate(true, 0, &[], &[]) { set_process_token(child, Arc::new(token)); }
}

/// `task`'s impersonation token, if it impersonates one. # C: O(1)
pub fn thread_token(task: &Task) -> Option<Arc<NtToken>> { task.nt_impersonation.lock().clone() }

/// Impersonate `token`, or revert to the process token with `None`. # C: O(1)
pub fn set_thread_token(task: &Task, token: Option<Arc<NtToken>>) { *task.nt_impersonation.lock() = token; }

/// The token `task` acts with. # C: O(1)
pub fn effective_token(task: &Task) -> Arc<NtToken> { thread_token(task).unwrap_or_else(|| process_token(task)) }
