//! Raw message-retrieval return encoding; 31fl§1.
const WM_QUIT: u32 = 0x12;
const ERROR: u64 = u32::MAX as u64;

/// GetMessage's BOOL-or-error and PeekMessage's BOOL from one retrieval
/// status and the message it fetched. # C: O(1)
pub(crate) fn raw_result(get: bool, status: u64, message: Option<u32>) -> u64 {
    if status != 0 { return if get { ERROR } else { 0 }; }
    if !get { return 1; }
    match message { Some(WM_QUIT) => 0, Some(_) => 1, None => ERROR }
}

#[cfg(test)]
#[path = "tests/retrieval_policy.rs"]
mod tests;
