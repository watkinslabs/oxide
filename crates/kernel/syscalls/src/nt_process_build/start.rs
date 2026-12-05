//! Inputs a parentless start takes from the kernel's NT side (`31e§5`): the
//! boot generation it waits for, its Windows environment's exec layers, and the
//! interactive station and desktop it joins.

use alloc::{string::String, vec::Vec};
use crate::nt_process_start::environment::{account_name, Environment, LoaderNames};

/// Boot event of the object-server generation (`31ab§3`).
const BOOT_EVENT: &str = "\\KernelObjects\\__wineboot_event";
/// Longest wait for a running setup.
const BOOT_WAIT_NS: u64 = 5 * 60 * 1_000_000_000;

/// While this generation's setup runs, a start waits for it, at most
/// `BOOT_WAIT_NS`; with no generation there is nothing to wait for. A
/// signal restarts the exec. # Sleeps: yes
pub(super) fn await_boot(cur: &sched::Task) -> Result<(), i64> {
    let Some(event) = sched::nt_object::lookup_object(BOOT_EVENT, sched::nt_object::NtObjectType::Event) else { return Ok(()); };
    let list = cur.thread_group.nt_handles().waiter_list();
    let deadline = timekeeper::monotonic_ns().saturating_add(BOOT_WAIT_NS);
    let mut select = sched::nt_object::Select::new(alloc::vec![event], sched::nt_object::SelectOp::Any, cur.tid as u64);
    // SAFETY: exec runs in process context holding no lock; the select owns
    // its object reference and the process wait list outlives the wait.
    match unsafe { select.wait(&list, deadline, timekeeper::monotonic_ns, None) } {
        sched::nt_object::SelectOutcome::Interrupted => Err(syscall::restart::restart_nointr()),
        _ => Ok(()),
    }
}

/// The PEB environment the exec publishes for a parentless start: the Unix
/// environment's translation, the loader directories as drive names and the
/// account name. The registry layer follows in-process, at init, from the
/// native side (`31e§5`); the exec does no registry I/O.
/// # C: O(envp)
pub(super) fn windows_environment(unix: &[(Vec<u8>, Vec<u8>)], roots: &[crate::nt_dos_drive::DriveRoot]) -> Vec<(String, String)> {
    let name = |path: &str| -> Option<String> {
        let name = crate::nt_file_name::object_name(path, roots);
        (!name.starts_with(crate::nt_file_name::UNIX_PREFIX)).then_some(name)
    };
    let home = unix.iter().find(|(key, _)| key.as_slice() == b"HOME").and_then(|(_, value)| core::str::from_utf8(value).ok())
        .filter(|home| home.starts_with('/'));
    let names = LoaderNames { data_dir: name(winlayout::DATA_DIR), home_dir: home.and_then(name),
        config_dir: name(winlayout::MACHINE_CONFIG_DIR), dll_dir: name(winlayout::RUNTIME_ROOT) };
    let mut env = Environment::from_host(unix);
    env.add_dynamic(&account_name(unix), &names);
    env.entries().to_vec()
}

/// Join this start to the session desktop (`crate::nt_session_desktop`).
pub(super) fn attach_interactive_desktop(cur: &sched::Task) { crate::nt_session_desktop::join(cur); }
