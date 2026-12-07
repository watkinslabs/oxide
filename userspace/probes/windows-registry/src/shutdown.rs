//! Service stop (`31ac§3`): the service manager's stop request (`SIGTERM`)
//! commits every mutation the lazy writer has not yet written, then the
//! service exits, as Windows writes its hives back at shutdown. A process
//! that blocks the signal in every thread (`block_stop_signal` before its
//! first thread) gets a stop writer from `serve_listener`; one that does not
//! keeps the default disposition.
use std::{io, mem::MaybeUninit, sync::{Arc, Mutex}, thread};
use crate::{wire, RegistryStore};

/// Exit status after a stop whose commit failed.
const COMMIT_FAILED: i32 = 1;

fn stop_set() -> libc::sigset_t {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initialises the set it is given; sigaddset adds a valid signal to that initialised set.
    unsafe { libc::sigemptyset(set.as_mut_ptr()); libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM); set.assume_init() }
}

/// Block the stop signal in the calling thread and every thread it starts
/// after; call first in `main`. # C: O(1)
pub fn block_stop_signal() -> io::Result<()> {
    let set = stop_set();
    // SAFETY: pthread_sigmask reads a valid initialised set and writes no old mask (null).
    match unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) } { 0 => Ok(()), error => Err(io::Error::from_raw_os_error(error)) }
}

/// Whether the calling thread blocks the stop signal. # C: O(1)
pub(crate) fn stop_signal_blocked() -> bool {
    let mut current = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: a null new set only queries; pthread_sigmask initialises `current` on success.
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), current.as_mut_ptr()) } != 0 { return false; }
    // SAFETY: `current` was initialised by the successful query above.
    unsafe { libc::sigismember(current.as_ptr(), libc::SIGTERM) == 1 }
}

/// Commit `store` for a stop: the exit status the service ends with. # C: O(N_values)
pub(crate) fn stop_commit(store: &Mutex<RegistryStore>) -> i32 {
    match store.lock().map_err(|_| io::Error::other("registry owner poisoned")).and_then(|mut store| wire::commit(&mut store)) {
        Ok(()) => 0,
        Err(error) => { eprintln!("registry stop: {error}"); COMMIT_FAILED }
    }
}

/// Start the stop writer when the stop signal is blocked: it waits for the
/// signal, commits, and exits the process. # C: O(1)
pub(crate) fn spawn_stop_writer(store: Arc<Mutex<RegistryStore>>) -> io::Result<()> {
    if !stop_signal_blocked() { return Ok(()); }
    let worker = thread::Builder::new().name("registry-stop".into()).spawn(move || {
        let set = stop_set();
        let mut signal = 0;
        // SAFETY: sigwait reads the initialised set and writes the received signal number into `signal`.
        while unsafe { libc::sigwait(&set, &mut signal) } != 0 {}
        std::process::exit(stop_commit(&store));
    })?;
    drop(worker);
    Ok(())
}
