// Parsed policy tables: what a loaded policy IS, independent of who holds it.
//
// A `PolicyTables` value is immutable once a composition makes it live. A
// change of policy — a reload or a boolean commit — builds a NEW value and the
// composition swaps it in whole; nothing edits live tables in place, because a
// concurrent reader would see half of one policy and half of another.

use alloc::string::String;

use crate::context::Context;
use crate::error::Result;
use crate::mapping::Mapping;
use crate::policydb::Policydb;
use crate::services;
use crate::sidtab::Sidtab;

/// A policy image parsed into tables, not yet live.
///
/// Parsing is the most expensive thing this module does: a distribution
/// policy is megabytes and expands into hundreds of thousands of rules. It
/// takes no server and borrows nothing from one, so it runs with no lock held
/// and a failed parse never reaches the live policy.
pub struct StagedPolicy {
    db: Policydb,
    map: Mapping,
}

impl StagedPolicy {
    /// Parse and index a policy image. # C: O(image)
    pub fn parse(image: &[u8]) -> Result<Self> {
        let db = crate::policydb::load(image)?;
        let map = Mapping::build(&db)?;
        Ok(Self { db, map })
    }

    /// Version of the parsed policy. # C: O(1)
    pub fn version(&self) -> u32 { self.db.version }
}

/// One loaded policy: rules, class mapping, and the sequence number every
/// decision computed against it carries.
#[derive(Clone)]
pub struct PolicyTables {
    /// The policy rules and symbols.
    pub db: Policydb,
    /// Kernel-to-policy class and permission numbering.
    pub map: Mapping,
    /// Sequence number of this policy version; a cached decision carrying an
    /// older one is stale.
    pub seqno: u32,
}

impl PolicyTables {
    /// Tables for a staged image, at sequence number `seqno`. # C: O(1)
    pub fn new(staged: StagedPolicy, seqno: u32) -> Self {
        Self { db: staged.db, map: staged.map, seqno }
    }

    /// A SID table holding only this policy's initial SIDs. # C: O(isids)
    pub fn initial_sidtab(&self) -> Result<Sidtab> {
        let mut sidtab = Sidtab::new();
        services::load_initial_sids(&self.db, &mut sidtab)?;
        Ok(sidtab)
    }

    /// A copy with the staged boolean values applied and the conditional
    /// rules re-evaluated, at sequence number `seqno`. # C: O(policy)
    ///
    /// A copy, never an edit: readers of the current tables keep a consistent
    /// rule set until the copy is published.
    pub fn with_bools(&self, pending: &[Option<bool>], seqno: u32) -> Self {
        let mut next = self.clone();
        for (i, value) in pending.iter().enumerate() {
            let Some(value) = value else { continue };
            if let Some(b) = next.db.symbols.bools.get_mut(i) { b.state = *value; }
        }
        crate::policydb::read::evaluate_cond_nodes(&mut next.db);
        next.seqno = seqno;
        next
    }
}

/// One context the old policy issued, as the new policy holds it. # C: O(categories)
///
/// A context the new policy cannot interpret is retained as its written form,
/// so a later reload that restores the type recovers it.
pub fn convert_context(old: &Policydb, new: &Policydb, context: &Context) -> Context {
    match context {
        Context::Valid(v) if new.context_is_valid(v) => context.clone(),
        Context::Valid(v) => Context::Unmapped(
            services::context_to_string(old, &Context::Valid(v.clone()))
                .unwrap_or_else(|_| String::new())),
        Context::Unmapped(s) => match services::context_from_string(new, s) {
            Ok(v) => Context::Valid(v),
            Err(_) => context.clone(),
        },
    }
}

/// Enter every context of `entries`, in SID order, into the new policy's
/// table. # C: O(entries * categories)
///
/// A SID is a handle the kernel and userspace already hold; entering the old
/// contexts in their SID order is what keeps each handle naming the same
/// object across the reload.
pub fn carry_over<'a>(old: &Policydb, entries: impl Iterator<Item = &'a Context>,
                      new: &Policydb, next: &mut Sidtab) -> Result<()> {
    for context in entries { next.context_to_sid(convert_context(old, new, context))?; }
    Ok(())
}
