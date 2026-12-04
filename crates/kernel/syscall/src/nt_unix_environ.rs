//! Unix environment of a Windows process's native side (`NtExecRequest::unix_environment`).
//!
//! Two environments per Windows process, as the Unix-side loader keeps them:
//! the native libraries' libc `environ` is the launching process's own Unix
//! environment, unchanged; the PEB environment block is a separate Windows
//! translation of it (special host names renamed `WINE_HOST_*`). A child NT
//! process inherits its creator's Unix environment, as a forked-and-exec'd
//! loader inherits `environ`; its Windows block comes from the creation request.
//!
//! Block: `NAME=value` byte strings, each NUL-terminated; no encoding is
//! assumed. A name is non-empty and holds neither `=` nor NUL.

use alloc::vec::Vec;

/// Largest block the handoff admits; the Windows block carries the same cap.
pub const MAX_UNIX_ENVIRONMENT_BYTES: usize = 1 << 20;

/// Encode `NAME=value` pairs; `None` for a malformed name or a NUL in a value.
/// # C: O(bytes)
pub fn encode<'a, I>(vars: I) -> Option<Vec<u8>> where I: IntoIterator<Item = (&'a [u8], &'a [u8])> {
    let mut block = Vec::new();
    for (name, value) in vars {
        if !valid_name(name) || value.contains(&0) { return None; }
        block.extend_from_slice(name); block.push(b'='); block.extend_from_slice(value); block.push(0);
    }
    if block.len() > MAX_UNIX_ENVIRONMENT_BYTES { return None; }
    Some(block)
}

/// Entries of a well-formed block in order; `None` when any entry is
/// malformed or the block is over the cap or lacks its final NUL. An empty
/// block is an empty environment. # C: O(bytes)
pub fn entries(block: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    if block.len() > MAX_UNIX_ENVIRONMENT_BYTES || block.last().is_some_and(|last| *last != 0) { return None; }
    let body = block.strip_suffix(&[0]).unwrap_or(block);
    let split = move || body.split(|byte| *byte == 0).filter(move |_| !block.is_empty());
    if !split().all(|entry| entry.iter().position(|byte| *byte == b'=').is_some_and(|eq| valid_name(&entry[..eq]))) { return None; }
    Some(split())
}

/// Initial `envp` of the native bootstrap: the process's Unix environment,
/// then the bootstrap-owned startup variables, each of which replaces any
/// inherited entry of the same name so the kernel's value is the one read.
/// `None` when the block is malformed. # C: O(bytes × owned)
pub fn bootstrap_envp(block: &[u8], owned: &[(&[u8], &[u8])]) -> Option<Vec<Vec<u8>>> {
    let mut envp: Vec<Vec<u8>> = entries(block)?
        .filter(|entry| !owned.iter().any(|(name, _)| entry.starts_with(name) && entry.get(name.len()) == Some(&b'=')))
        .map(<[u8]>::to_vec).collect();
    for (name, value) in owned {
        if !valid_name(name) || value.contains(&0) { return None; }
        let mut entry = Vec::with_capacity(name.len() + value.len() + 1);
        entry.extend_from_slice(name); entry.push(b'='); entry.extend_from_slice(value);
        envp.push(entry);
    }
    Some(envp)
}

/// Value of `name` in a well-formed block, first entry winning as libc
/// `getenv` reads it; `None` when absent or the block is malformed.
/// # C: O(bytes)
pub fn get<'a>(block: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    entries(block)?.find(|entry| entry.starts_with(name) && entry.get(name.len()) == Some(&b'=')).map(|entry| &entry[name.len() + 1..])
}

/// Debug-channel specification (`WINEDEBUG`) the process's runtime reads:
/// the native side's Unix environment when the process has one, so every
/// child inherits its creator's value whatever Windows block it is given;
/// the Windows block only for a process with no native side.
/// # C: O(bytes)
pub fn debug_spec<'a>(unix: Option<&'a [u8]>, windows: &[(&'a str, &'a str)]) -> Option<&'a str> {
    match unix {
        Some(block) => get(block, DEBUG_VARIABLE.as_bytes()).and_then(|value| core::str::from_utf8(value).ok()),
        None => windows.iter().find(|(name, _)| *name == DEBUG_VARIABLE).map(|(_, value)| *value),
    }
}

/// Environment variable naming the runtime's debug channels.
pub const DEBUG_VARIABLE: &str = "WINEDEBUG";

fn valid_name(name: &[u8]) -> bool { !name.is_empty() && !name.contains(&b'=') && !name.contains(&0) }

#[cfg(test)]
#[path = "nt_unix_environ/tests.rs"]
mod tests;
