//! The security descriptor of one object identity.
//!
//! Every object may store one descriptor: the one its creator passed, or
//! one a later set stored (`ntsec::Descriptor::stored`). The cell lives with
//! the identity the object names, so every handle sees one descriptor: a
//! process's on its thread group, a thread's on its task, a token's on the
//! token, a named pipe's on the pipe its instances share, and every other
//! object's on the object itself. A registry key's descriptor is the
//! registry service's and a file's is derived from its inode, so neither
//! has a cell here.

use alloc::sync::Arc;
use ntsec::{Descriptor, Subject};
use sync::{Spinlock, TaskList as TaskListClass};
use super::{NtObject, NtObjectType};

/// One object identity's stored descriptor; empty until one is stored.
pub struct SecurityCell(Spinlock<Option<Arc<Descriptor>>, TaskListClass>);

impl SecurityCell {
    /// An empty cell. # C: O(1)
    pub const fn new() -> Self { Self(Spinlock::new(None)) }
    /// A cell holding `sd`. # C: O(1)
    pub fn holding(sd: Descriptor) -> Self { Self(Spinlock::new(Some(Arc::new(sd)))) }
    /// The stored descriptor. # C: O(1)
    pub fn get(&self) -> Option<Arc<Descriptor>> { self.0.lock().clone() }
    /// Store `incoming`'s parts named by `info` over the current descriptor,
    /// defaults from `subject` (`Descriptor::stored`). # C: O(descriptor)
    pub fn store(&self, incoming: &Descriptor, info: u32, subject: Option<&Subject>) {
        let mut slot = self.0.lock();
        let stored = Descriptor::stored(slot.as_deref(), incoming, info, subject);
        *slot = Some(Arc::new(stored));
    }
}

impl Default for SecurityCell { fn default() -> Self { Self::new() } }

impl NtObject {
    /// The cell holding this object's descriptor; `None` for a key or a
    /// file, whose descriptors other owners answer, except a mailslot end,
    /// which answers its mailslot's. # C: O(1)
    pub fn security(&self) -> Option<&SecurityCell> {
        match self.kind {
            NtObjectType::File => self.mailslot_end.as_ref().map(|end| end.slot().security()),
            NtObjectType::Key => None,
            NtObjectType::Process => self.task.as_ref().map(|task| &task.thread_group.nt_security),
            NtObjectType::Thread => self.task.as_ref().map(|task| &task.nt_security),
            NtObjectType::Token => self.token.as_ref().map(|token| token.security()),
            NtObjectType::NamedPipe => self.pipe.as_ref().map(|pipe| pipe.security()),
            _ => Some(&self.security),
        }
    }
}
