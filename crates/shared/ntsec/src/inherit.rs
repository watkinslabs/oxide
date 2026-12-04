//! Security descriptor assignment for a new child object (`SeAssignSecurity`).
//!
//! Owner and group come from the explicit descriptor, else from the creating
//! subject. A DACL the caller names explicitly (and not as a default) is
//! used as given; otherwise the parent's inheritable ACEs propagate when any
//! apply; otherwise a defaulted explicit DACL; otherwise the subject's
//! default DACL. The SACL follows the same order without a subject default.

use alloc::vec::Vec;
use crate::{access::Mapping, acl::*, descriptor::*, sid::{self, Sid}, subject::Subject};

/// Why a descriptor could not be assigned.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AssignError { InvalidOwner }

/// Build the descriptor a new object receives below `parent`. `container`
/// says whether the new object can itself hold children (a key can).
/// # C: O(parent ACEs + explicit ACEs)
pub fn assign(parent: Option<&Descriptor>, explicit: Option<&Descriptor>, subject: &Subject, container: bool, mapping: &Mapping) -> Result<Descriptor, AssignError> {
    let owner = match explicit.and_then(|sd| sd.owner.clone()) {
        Some(owner) if !subject.may_own(&owner) => return Err(AssignError::InvalidOwner),
        Some(owner) => owner,
        None => subject.owner.clone(),
    };
    let group = explicit.and_then(|sd| sd.group.clone()).unwrap_or_else(|| subject.primary_group.clone());
    let mut control = 0;
    let explicit_dacl = explicit.filter(|sd| sd.dacl_present());
    let parent_dacl = parent.filter(|sd| sd.dacl_present()).and_then(|sd| sd.dacl.as_ref());
    let dacl = select(explicit_dacl.map(|sd| (sd.dacl.as_ref(), sd.control & SE_DACL_DEFAULTED != 0)), parent_dacl,
        Some(&subject.default_dacl), &owner, &group, container, mapping, &mut control, SE_DACL_PRESENT, SE_DACL_AUTO_INHERITED);
    let explicit_sacl = explicit.filter(|sd| sd.control & SE_SACL_PRESENT != 0);
    let parent_sacl = parent.filter(|sd| sd.control & SE_SACL_PRESENT != 0).and_then(|sd| sd.sacl.as_ref());
    let sacl = select(explicit_sacl.map(|sd| (sd.sacl.as_ref(), sd.control & SE_SACL_DEFAULTED != 0)), parent_sacl,
        None, &owner, &group, container, mapping, &mut control, SE_SACL_PRESENT, SE_SACL_AUTO_INHERITED);
    Ok(Descriptor { control, owner: Some(owner), group: Some(group), sacl, dacl })
}

#[allow(clippy::too_many_arguments)]
fn select(explicit: Option<(Option<&Acl>, bool)>, parent: Option<&Acl>, default: Option<&Acl>, owner: &Sid, group: &Sid,
    container: bool, mapping: &Mapping, control: &mut u16, present: u16, auto_inherited: u16) -> Option<Acl> {
    if let Some((acl, false)) = explicit { *control |= present; return acl.map(|acl| propagate(acl, owner, group, false, container, mapping)); }
    if let Some(parent) = parent {
        let inherited = propagate(parent, owner, group, true, container, mapping);
        if !inherited.aces.is_empty() { *control |= present | auto_inherited; return Some(inherited); }
    }
    if let Some((acl, true)) = explicit { *control |= present; return acl.map(|acl| propagate(acl, owner, group, false, container, mapping)); }
    let default = default?;
    *control |= present;
    Some(propagate(default, owner, group, false, container, mapping))
}

/// Copy `source`'s ACEs that reach a child (`inherited`) or apply to the
/// object itself (`!inherited`). An inherited effective ACE has its generic
/// rights mapped and CREATOR OWNER/GROUP replaced; a container ACE that so
/// changed and is still inheritable splits into the effective ACE and an
/// inherit-only ACE keeping the original rights and SID. # C: O(ACEs)
pub fn propagate(source: &Acl, owner: &Sid, group: &Sid, inherited: bool, container: bool, mapping: &Mapping) -> Acl {
    let mut aces = Vec::new();
    for ace in &source.aces {
        let Some(flags) = inherited_flags(ace.flags, inherited, container) else { continue };
        let marker = if inherited { INHERITED_ACE } else { 0 };
        if flags & INHERIT_ONLY_ACE != 0 { aces.push(Ace { kind: ace.kind, flags: flags | marker, mask: ace.mask, sid: ace.sid.clone() }); continue; }
        let mask = mapping.map(ace.mask) & mapping.all;
        let mut sid = ace.sid.clone();
        if inherited {
            if sid == sid::creator_owner() { sid = owner.clone(); } else if sid == sid::creator_group() { sid = group.clone(); }
        }
        let split = inherited && container && flags & CONTAINER_INHERIT_ACE != 0 && (mask != ace.mask || sid != ace.sid);
        if split {
            aces.push(Ace { kind: ace.kind, flags: (flags & !VALID_INHERIT_FLAGS) | marker, mask, sid });
            aces.push(Ace { kind: ace.kind, flags: flags | INHERIT_ONLY_ACE | marker, mask: ace.mask, sid: ace.sid.clone() });
        } else {
            aces.push(Ace { kind: ace.kind, flags: flags | marker, mask, sid });
        }
    }
    Acl { revision: source.revision, aces }
}

/// Flags one ACE carries on the child, or `None` when it does not reach it.
fn inherited_flags(flags: u8, inherited: bool, container: bool) -> Option<u8> {
    if !inherited { return Some(flags); }
    let rest = flags & !VALID_INHERIT_FLAGS;
    if !container { return (flags & OBJECT_INHERIT_ACE != 0).then_some(rest); }
    if flags & NO_PROPAGATE_INHERIT_ACE != 0 { return (flags & CONTAINER_INHERIT_ACE != 0).then_some(rest); }
    if flags & CONTAINER_INHERIT_ACE != 0 { return Some(CONTAINER_INHERIT_ACE | (flags & OBJECT_INHERIT_ACE) | rest); }
    if flags & OBJECT_INHERIT_ACE != 0 { return Some(INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE | rest); }
    None
}
