use alloc::vec::Vec;
use sched::nt_native_thread::Phase;
use syscall::nt_native_gdi as abi;

/// Draw one PE text call through the font backend after all bounded usercopies
/// succeed. # C: O(text units)
pub(crate) fn begin(mut request: abi::TextRequest) -> u64 {
    let Some(bytes) = request.payload_bytes() else { return 0; };
    let mut copy = Vec::new();
    if copy.try_reserve_exact(bytes).is_err() { return 0; }
    copy.resize(bytes, 0);
    let head = core::mem::size_of::<abi::TextRequest>();
    let end = head + request.count as usize * 2;
    if request.count != 0 && uaccess::copy_from_user(&mut copy[head..end], request.text).is_err() { return 0; }
    if request.advances != 0 {
        let start = (end + 3) & !3;
        if request.count != 0 && uaccess::copy_from_user(&mut copy[start..], request.advances).is_err() { return 0; }
    }
    launch(&mut copy, |payload, copy| {
        request.text = payload + head as u64;
        if request.advances != 0 { request.advances = payload + ((end + 3) & !3) as u64; }
        // SAFETY: repr(C) header contains initialized integer fields without padding.
        copy[..head].copy_from_slice(unsafe { core::slice::from_raw_parts((&request as *const abi::TextRequest).cast(), head) });
    })
}

/// Draw a text run the kernel itself owns: the units are copied straight into
/// the callback payload instead of fetched from the caller's address space.
/// `None` when the backend could not be entered. # C: O(text units)
pub(crate) fn begin_kernel_text(mut request: abi::TextRequest, text: &[u16]) -> Option<u64> {
    request.count = match u32::try_from(text.len()) { Ok(count) => count, Err(_) => return None };
    request.advances = 0;
    // The text pointer is written by the payload placement below, so the
    // record is sized on the fields that are final here: the user-facing
    // check would reject it for the null pointer it still carries.
    let Some(bytes) = request.kernel_payload_bytes() else { return None; };
    let mut copy = Vec::new();
    if copy.try_reserve_exact(bytes).is_err() { return None; }
    copy.resize(bytes, 0);
    let head = core::mem::size_of::<abi::TextRequest>();
    for (index, unit) in text.iter().enumerate() { copy[head + index * 2..head + index * 2 + 2].copy_from_slice(&unit.to_le_bytes()); }
    launch_checked(&mut copy, |payload, copy| {
        request.text = payload + head as u64;
        // SAFETY: repr(C) header contains initialized integer fields without padding.
        copy[..head].copy_from_slice(unsafe { core::slice::from_raw_parts((&request as *const abi::TextRequest).cast(), head) });
    })
}

pub(super) fn launch(copy: &mut [u8], patch: impl FnOnce(u64, &mut [u8])) -> u64 {
    launch_checked(copy, patch).unwrap_or(0)
}

/// Run the native font backend on one payload and answer with its result
/// (`31fd` `Routine` entry). `None` when the backend cannot be entered.
/// # C: O(payload bytes) plus the backend; # Sleeps: yes
pub(super) fn launch_checked(copy: &mut [u8], patch: impl FnOnce(u64, &mut [u8])) -> Option<u64> {
    use crate::nt_user_callback::sync::{self, Entry, PAYLOAD};
    let task = sched::live::current()?;
    if !task.is_nt_personality() || task.nt_teb() == 0 { return None; }
    let native_ready = match task.nt_native_thread.lock().child {
        Some(child) => child.phase == Phase::Running,
        None => task.tid == task.tgid.load(core::sync::atomic::Ordering::Acquire),
    };
    if !native_ready || crate::nt_native_thread::factory(&task).is_none() { return None; }
    let (entry, return_leg) = super::service::registration(&task)?;
    let reply = sync::call_with(Entry::Routine { entry, args: [PAYLOAD, 0, 0, 0], return_leg }, copy, patch).ok()?;
    sync::read_reply(&reply, 8).and_then(|bytes| bytes.try_into().ok()).map(u64::from_le_bytes)
}
