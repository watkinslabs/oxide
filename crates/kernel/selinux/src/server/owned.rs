// The single-owner composition: one value holds the whole server.
//
// For a holder with exclusive access — the engine's own tests, an offline
// tool. It is not shareable between threads (`RefCell` inside); the kernel's
// concurrent composition lives in `selinux-runtime`, and both decide through
// the same `Engine` methods.

use core::cell::{Ref, RefCell};

use crate::avc::Avc;
use crate::error::{Error, Result};
use crate::sidtab::Sidtab;
use crate::status::{BootConfig, Enforcing, SecurityState};

use super::engine::Engine;
use super::tables::{carry_over, PolicyTables, StagedPolicy};
use super::AVC_SLOTS_LOG2;

/// A loaded policy with its SID table and staged boolean writes.
struct Loaded {
    tables: PolicyTables,
    sidtab: RefCell<Sidtab>,
    /// Boolean values written but not yet committed.
    pending_bools: alloc::vec::Vec<Option<bool>>,
}

/// The security server, owned whole by one holder.
pub struct SecurityServer {
    state: SecurityState,
    avc: RefCell<Avc>,
    loaded: Option<Loaded>,
}

impl Engine for SecurityServer {
    fn state(&self) -> SecurityState { self.state }

    fn tables(&self) -> Option<&PolicyTables> { self.loaded.as_ref().map(|l| &l.tables) }

    fn with_policy<R>(&self, f: impl FnOnce(&PolicyTables, &mut Sidtab) -> R) -> Option<R> {
        let l = self.loaded.as_ref()?;
        Some(f(&l.tables, &mut l.sidtab.borrow_mut()))
    }

    fn with_avc<R>(&self, f: impl FnOnce(&mut Avc) -> R) -> R { f(&mut self.avc.borrow_mut()) }
}

impl SecurityServer {
    /// A server that has not yet loaded a policy. # C: O(cache slots)
    pub fn new(boot: BootConfig) -> Self {
        Self { state: SecurityState::new(boot), avc: RefCell::new(Avc::new(AVC_SLOTS_LOG2)),
               loaded: None }
    }

    /// The decision cache. # C: O(1)
    pub fn avc(&self) -> Ref<'_, Avc> { self.avc.borrow() }

    /// Change the enforcement mode. # C: O(1)
    pub fn set_enforcing(&mut self, e: Enforcing) -> Result<()> { self.state.set_enforcing(e) }

    /// Load a policy image, replacing any policy already loaded. # C: O(image)
    pub fn load_policy(&mut self, image: &[u8]) -> Result<()> {
        self.install_policy(StagedPolicy::parse(image)?)
    }

    /// Replace the loaded policy with one already parsed. # C: O(existing SIDs)
    ///
    /// A failure leaves the previous policy in force: the new tables and SID
    /// table are built completely before anything live changes.
    pub fn install_policy(&mut self, staged: StagedPolicy) -> Result<()> {
        let mut state = self.state;
        state.note_policy_load();
        let tables = PolicyTables::new(staged, state.seqno);
        let mut sidtab = tables.initial_sidtab()?;
        if let Some(old) = self.loaded.as_ref() {
            let old_sidtab = old.sidtab.borrow();
            carry_over(&old.tables.db, old_sidtab.entries().map(|(_, c)| c), &tables.db,
                       &mut sidtab)?;
        }
        let pending = alloc::vec![None; tables.db.symbols.bools.len()];
        self.loaded = Some(Loaded { tables, sidtab: RefCell::new(sidtab), pending_bools: pending });
        self.state = state;
        self.avc.get_mut().reset(state.seqno);
        Ok(())
    }

    /// Committed and pending value of one boolean. # C: O(1)
    pub fn get_bool(&self, index: usize) -> Option<(bool, bool)> {
        let l = self.loaded.as_ref()?;
        let committed = self.bool_state(index)?;
        Some((committed, l.pending_bools.get(index).copied().flatten().unwrap_or(committed)))
    }

    /// Stage a boolean value without committing it. # C: O(1)
    ///
    /// Nothing changes until `commit_bools`: applying each write immediately
    /// would let a caller setting several related booleans be observed in a
    /// state no policy author ever wrote.
    pub fn set_bool_pending(&mut self, index: usize, value: bool) -> Result<()> {
        let l = self.loaded.as_mut().ok_or(Error::UnknownSymbol)?;
        *l.pending_bools.get_mut(index).ok_or(Error::UnknownSymbol)? = Some(value);
        Ok(())
    }

    /// Apply every staged boolean value at once. # C: O(policy)
    pub fn commit_bools(&mut self) -> Result<()> {
        let l = self.loaded.as_mut().ok_or(Error::UnknownSymbol)?;
        let mut state = self.state;
        state.note_bool_commit();
        l.tables = l.tables.with_bools(&l.pending_bools, state.seqno);
        l.pending_bools.iter_mut().for_each(|p| *p = None);
        self.state = state;
        // Conditional rules changed, so every cached decision may be wrong.
        self.avc.get_mut().reset(state.seqno);
        Ok(())
    }
}
