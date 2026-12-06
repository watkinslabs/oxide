// The policy writer lock.
//
// Every policy change ends in a grace-period wait and may sleep while it
// builds the replacement, so the one `PolicyWriter` lives under a SLEEPING
// lock: a second writer waits by sleeping. Readers never take this lock.

#![allow(unsafe_code)]

use sched::live::Mutex;
use selinux_runtime::PolicyWriter;

/// The one policy writer, claimed on first use.
static WRITER: Mutex<Option<PolicyWriter>> = Mutex::new(None);

/// Run `f` as the policy writer; `None` if the writer belongs to someone
/// else. # Sleeps: y # C: O(f)
pub fn with_writer<R>(f: impl FnOnce(&mut PolicyWriter) -> R) -> Option<R> {
    // SAFETY: with_writer is reached only from selinuxfs node write and read
    // handlers, which run in process context holding no spinlock, so the
    // sleeping acquire may park.
    let mut slot = unsafe { WRITER.lock() };
    if slot.is_none() { *slot = PolicyWriter::claim(); }
    slot.as_mut().map(f)
}
