// The one writer of the live policy: load, staged booleans, boolean commit.
//
// There is exactly one `PolicyWriter` per boot (`claim`). Its holder keeps it
// under a SLEEPING lock, because every write ends in a grace-period wait; the
// holder may also sleep while building a replacement. Readers never take that
// lock and never wait on it — they keep reading the published version until
// the new one is swapped in.
//
// A reload converts the old SID table in two passes so the old table's lock is
// not held across the bulk of the work: entries present at the start are
// copied out under the lock and converted outside it; entries allocated
// meanwhile are converted under the lock in the same section that freezes the
// old table and publishes the new policy.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use selinux::server::carry_over;
use selinux::{Error, PolicyTables, Result, StagedPolicy};
use sync::Spinlock;

use crate::live::{self, LivePolicy};

static CLAIMED: AtomicBool = AtomicBool::new(false);

/// Exclusive right to change the live policy.
pub struct PolicyWriter {
    /// Boolean values written but not yet committed, indexed by boolean value
    /// minus one; reset by every load.
    pending: Vec<Option<bool>>,
}

impl PolicyWriter {
    /// Take the one writer. `None` once it has been taken. # C: O(1)
    pub fn claim() -> Option<Self> {
        if CLAIMED.swap(true, Ordering::AcqRel) { return None; }
        Some(Self { pending: Vec::new() })
    }

    /// Replace the live policy with one already parsed. # Sleeps: y # C: O(SIDs + grace)
    ///
    /// A failure leaves the previous policy in force. Every SID the old policy
    /// issued, including one allocated while this load runs, names the same
    /// context afterwards.
    pub fn load(&mut self, staged: StagedPolicy) -> Result<()> {
        if !live::installed() { return Err(Error::InvalidContext); }
        let seqno = live::state().seqno.wrapping_add(1);
        let tables = PolicyTables::new(staged, seqno);
        let mut next = tables.initial_sidtab()?;
        let retired = match live::current_protected(self) {
            None => live::publish(self, LivePolicy { tables, sidtab: Arc::new(Spinlock::new(next)) }),
            Some(old) => {
                let (seen, snapshot) = {
                    let sidtab = old.sidtab.lock();
                    let mut snapshot = Vec::new();
                    snapshot.try_reserve(sidtab.count() as usize).map_err(|_| Error::NoMemory)?;
                    snapshot.extend(sidtab.entries().map(|(_, c)| c.clone()));
                    (snapshot.len(), snapshot)
                };
                carry_over(&old.tables.db, snapshot.iter(), &tables.db, &mut next)?;
                drop(snapshot);
                let mut sidtab = old.sidtab.lock();
                carry_over(&old.tables.db, sidtab.entries().skip(seen).map(|(_, c)| c),
                           &tables.db, &mut next)?;
                sidtab.freeze();
                let retired = live::publish(self,
                    LivePolicy { tables, sidtab: Arc::new(Spinlock::new(next)) });
                drop(sidtab);
                retired
            }
        };
        live::update_state(|s| s.note_policy_load());
        let bools = live::current_protected(self).map_or(0, |p| p.tables.db.symbols.bools.len());
        self.pending = alloc::vec![None; bools];
        retired.retire();
        live::with_avc(|avc| avc.reset(seqno));
        Ok(())
    }

    /// Committed and pending value of one boolean. # C: O(1)
    pub fn bool_value(&self, index: usize) -> Option<(bool, bool)> {
        let committed = live::current_protected(self)?.tables.db.symbols.bools.get(index)?.state;
        Some((committed, self.pending.get(index).copied().flatten().unwrap_or(committed)))
    }

    /// Index of a boolean by name. # C: O(booleans)
    pub fn bool_index(&self, name: &str) -> Option<usize> {
        live::current_protected(self)?.tables.db.symbols.bools.iter().position(|b| b.name == name)
    }

    /// Stage a boolean value without committing it. # C: O(1)
    pub fn set_bool_pending(&mut self, index: usize, value: bool) -> Result<()> {
        if live::current_protected(self).is_none() { return Err(Error::UnknownSymbol); }
        *self.pending.get_mut(index).ok_or(Error::UnknownSymbol)? = Some(value);
        Ok(())
    }

    /// Apply every staged boolean value at once. # Sleeps: y # C: O(policy + grace)
    ///
    /// Publishes a copy of the tables with the values applied; the SID table
    /// is shared with the version it replaces.
    pub fn commit_bools(&mut self) -> Result<()> {
        let old = live::current_protected(self).ok_or(Error::UnknownSymbol)?;
        let seqno = live::state().seqno.wrapping_add(1);
        let next = LivePolicy { tables: old.tables.with_bools(&self.pending, seqno),
                                sidtab: old.sidtab.clone() };
        let retired = live::publish(self, next);
        live::update_state(|s| s.note_bool_commit());
        self.pending.iter_mut().for_each(|p| *p = None);
        retired.retire();
        live::with_avc(|avc| avc.reset(seqno));
        Ok(())
    }
}
