use crate::nt_user_callback::sync::{self, Entry, PAYLOAD};
use syscall::nt_native_loader as abi;

/// Open the library at `path` in the calling process and publish its table
/// under `name`. `Ok((module, funcs))`; `Err` is the NTSTATUS the query
/// answers. No registered helper or no native attachment on this Task means
/// the process has no loader to open it: `STATUS_DLL_NOT_FOUND`.
/// # C: O(path) plus the dynamic loader; # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn load(path: &[u8], name: &[u8], flags: u32) -> Result<(u64, u64), u64> {
    let mut payload = abi::load_payload(path, name, flags).ok_or(abi::INVALID)?;
    let (module, funcs, _) = run(&mut payload, abi::place_load_payload)?;
    Ok((module, funcs))
}

/// Drop one reference on a by-name module handle. `Ok((funcs, wow64))`
/// names each table the close retired. # C: O(1) plus the dynamic loader
/// # Sleeps: yes; # Ctx: NT syscall work fn, IRQs on, no lock held
pub(crate) fn unload(module: u64) -> Result<(u64, u64), u64> {
    let mut payload = abi::unload_payload(module).ok_or(abi::STATUS_INVALID_HANDLE)?;
    let (_, funcs, wow64) = run(&mut payload, |_, _| {})?;
    Ok((funcs, wow64))
}

fn run(payload: &mut [u8], place: impl FnOnce(u64, &mut [u8])) -> Result<(u64, u64, u64), u64> {
    let task = sched::live::current().ok_or(abi::INVALID)?;
    if !task.is_nt_personality() || task.nt_teb() == 0 { return Err(abi::INVALID); }
    if !crate::nt_native_thread::native_ready(&task) { return Err(abi::STATUS_DLL_NOT_FOUND); }
    let (entry, return_leg) = super::service::registration(&task).ok_or(abi::STATUS_DLL_NOT_FOUND)?;
    let mut at = 0;
    let reply = sync::call_with(Entry::Routine { entry, args: [PAYLOAD, 0, 0, 0], return_leg }, payload,
        |address, bytes| { at = address; place(address, bytes) })?;
    let status = sync::read_reply(&reply, 8).and_then(|bytes| bytes.try_into().ok()).map(u64::from_le_bytes)
        .ok_or(abi::INVALID)?;
    if status != abi::SUCCESS { return Err(status); }
    // The helper left its reply in the request record; nothing has run on
    // the waiting user stack since it returned.
    let mut back = [0u8; abi::REQUEST_BYTES];
    uaccess::copy_from_user(&mut back, at).map_err(|_| abi::INVALID)?;
    abi::reply_words(&back).ok_or(abi::INVALID)
}
