// The decision surface, and every decision on it.
//
// A composition supplies four primitives — a state snapshot, the loaded
// tables, the SID table OF THOSE tables, and the decision cache — and every
// question is answered here from them. Nothing in a composition decides.
//
// Primitives may be backed by locks; no provided method holds one primitive
// while entering another, so a composition's locks never nest through here.

use alloc::string::{String, ToString};

use crate::avc::{Avc, AvDecision, CacheStats, AVD_FLAGS_PERMISSIVE};
use crate::context::{Context, ValidContext};
use crate::error::{Error, Result};
use crate::policydb::Policydb;
use crate::services;
use crate::sidtab::{HashStats, Sid, Sidtab};
use crate::status::{Enforcing, SecurityState};
use crate::uapi::initsid::InitSid;

use super::tables::PolicyTables;

/// Outcome of one access check.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Verdict {
    /// Whether the operation proceeds.
    pub allowed: bool,
    /// Permissions the request asked for that the policy does not grant.
    pub denied: u32,
    /// Whether the denial was allowed through because the domain is permissive
    /// or the server is not enforcing.
    pub permissive: bool,
    /// Whether the caller should emit an audit record.
    pub audit: bool,
}

impl Verdict {
    /// An allow with nothing to report. # C: O(1)
    pub const fn allow() -> Self {
        Self { allowed: true, denied: 0, permissive: false, audit: false }
    }
}

/// Pre-policy rendering of one SID. # C: O(1)
fn initial_sid_context(sid: Sid) -> Result<String> {
    crate::uapi::initsid::initial_sid_context(sid)
        .map(ToString::to_string)
        .ok_or(Error::InvalidContext)
}

/// The security server's decision surface.
pub trait Engine {
    /// Enforcement and initialisation snapshot. # C: O(1)
    fn state(&self) -> SecurityState;

    /// The loaded policy, if any. # C: O(1)
    fn tables(&self) -> Option<&PolicyTables>;

    /// Run `f` against one loaded policy and that policy's SID table. # C: O(f)
    ///
    /// The pair is one version: a composition that replaces the policy
    /// concurrently never pairs one policy's rules with another's SID table.
    fn with_policy<R>(&self, f: impl FnOnce(&PolicyTables, &mut Sidtab) -> R) -> Option<R>;

    /// Run `f` against the decision cache. # C: O(f)
    fn with_avc<R>(&self, f: impl FnOnce(&mut Avc) -> R) -> R;

    /// `with_policy` for an operation that may allocate a SID. # C: O(f * reloads)
    ///
    /// A SID table being retired by a reload refuses allocation with `Stale`;
    /// the replacement is already published when it does, so the operation is
    /// re-run against it.
    fn with_live_sidtab<R>(&self, mut f: impl FnMut(&PolicyTables, &mut Sidtab) -> Result<R>)
        -> Option<Result<R>>
    {
        loop {
            match self.with_policy(&mut f) {
                Some(Err(Error::Stale)) => continue,
                other => return other,
            }
        }
    }

    /// Whether the module runs at all this boot. # C: O(1)
    fn enabled(&self) -> bool { self.state().enabled }

    /// Whether a policy has been loaded. # C: O(1)
    fn initialized(&self) -> bool { self.state().initialized }

    /// Current enforcement mode. # C: O(1)
    fn enforcing(&self) -> Enforcing { self.state().enforcing }

    /// The loaded policy's rules, if any. # C: O(1)
    fn policy(&self) -> Option<&Policydb> { self.tables().map(|t| &t.db) }

    /// Whether the loaded policy publishes one policy capability. # C: O(1)
    fn policycap(&self, bit: u32) -> bool { self.policy().is_some_and(|db| db.policycap(bit)) }

    /// Decide whether a subject may exercise permissions on an object. # C: O(1) cached
    ///
    /// Before the first policy load there is no policy and everything is
    /// allowed; that is the bootstrap window, not a decision.
    fn has_perm(&self, ssid: Sid, tsid: Sid, kernel_class: u16, requested: u32) -> Verdict {
        let state = self.state();
        if !state.consults_policy() { return Verdict::allow(); }
        let avd = self.compute(ssid, tsid, kernel_class);
        let denied = requested & !avd.allowed;
        if denied == 0 {
            let audit = requested & avd.auditallow != 0;
            return Verdict { allowed: true, denied: 0, permissive: false, audit };
        }
        let permissive = !state.enforcing.refuses() || avd.flags & AVD_FLAGS_PERMISSIVE != 0;
        // A permissive domain repeats the same denied access constantly. Widen
        // the cached decision so the next repeat is a cache hit rather than a
        // full policy consultation; the verdict itself is unchanged.
        if permissive { self.with_avc(|avc| avc.grant(ssid, tsid, kernel_class, denied)); }
        let audit = denied & avd.auditdeny != 0;
        Verdict { allowed: permissive, denied, permissive, audit }
    }

    /// Refine an ordinary permission with one policy xperm bit. # C: O(attrs²)
    fn has_xperm(&self, ssid: Sid, tsid: Sid, kernel_class: u16,
                 base_perm: u32, kind: u8, driver: u8, xperm: u8) -> Verdict {
        let base = self.has_perm(ssid, tsid, kernel_class, base_perm);
        if !base.allowed { return base; }
        let Some(x) = self.with_policy(|t, sidtab| services::compute_xperm(&t.db, &t.map,
            sidtab, ssid, tsid, kernel_class, kind, driver, xperm, t.seqno)).flatten()
            else { return base; };
        if x.allowed {
            return Verdict { allowed: true, denied: 0, permissive: false, audit: x.auditallow };
        }
        let permissive = !self.state().enforcing.refuses();
        Verdict { allowed: permissive, denied: 1, permissive, audit: x.auditdeny }
    }

    /// Full decision for a subject/object/class triple. # C: O(1) cached
    ///
    /// The decision carries the sequence number of the policy it was computed
    /// against, so the cache refuses it if that policy has since been replaced.
    fn compute(&self, ssid: Sid, tsid: Sid, kernel_class: u16) -> AvDecision {
        if let Some(avd) = self.with_avc(|avc| avc.lookup(ssid, tsid, kernel_class)) { return avd; }
        let Some(avd) = self.with_policy(|t, sidtab|
            services::compute_av(&t.db, &t.map, sidtab, ssid, tsid, kernel_class, t.seqno))
        else {
            return AvDecision { allowed: u32::MAX, ..AvDecision::init(self.state().seqno) };
        };
        self.with_avc(|avc| avc.insert(ssid, tsid, kernel_class, avd));
        avd
    }

    /// Full decision for a class named in the POLICY's numbering, uncached and
    /// answered in policy bit numbering. # C: O(attrs^2 * bucket)
    ///
    /// Before the first policy load there are no rules to consult and
    /// everything is permitted; answering the zero vector instead would report
    /// every access as denied to a caller that cannot tell "denied" from
    /// "nothing loaded yet".
    fn compute_av_user(&self, ssid: Sid, tsid: Sid, policy_class: u32) -> AvDecision {
        self.with_policy(|t, sidtab|
            services::compute_av_user(&t.db, sidtab, ssid, tsid, policy_class, t.seqno))
            .unwrap_or_else(|| AvDecision { allowed: u32::MAX, ..AvDecision::init(self.state().seqno) })
    }

    /// Label a computation answers with before any policy is loaded. # C: O(1)
    ///
    /// `None` once a policy is loaded, so the caller computes. Before then a
    /// new process keeps its creator's label and any other object keeps the
    /// one it is created against. The class is compared against the KERNEL's
    /// `process` value because with no policy there is no other numbering.
    fn bootstrap_sid(&self, ssid: Sid, tsid: Sid, class: u32) -> Option<Sid> {
        if self.initialized() { return None }
        let process = crate::uapi::classmap::class_by_name("process")? as u32;
        Some(if class == process { ssid } else { tsid })
    }

    /// SID of a newly created object. # C: O(rules)
    fn transition_sid(&self, ssid: Sid, tsid: Sid, kernel_class: u16, objname: Option<&str>)
        -> Result<Sid>
    {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, kernel_class as u32) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::transition_sid(&t.db, &t.map, sidtab,
            ssid, tsid, kernel_class, objname)).unwrap_or(Err(Error::UnknownSid))
    }

    /// SID of a newly created object, for a class in the POLICY's numbering. # C: O(rules)
    fn transition_sid_user(&self, ssid: Sid, tsid: Sid, policy_class: u32,
                           objname: Option<&str>) -> Result<Sid> {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, policy_class) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::transition_sid_user(&t.db, &t.map, sidtab,
            ssid, tsid, policy_class, objname)).unwrap_or(Err(Error::UnknownSid))
    }

    /// SID an object takes when relabelled. # C: O(rules)
    fn change_sid(&self, ssid: Sid, tsid: Sid, kernel_class: u16) -> Result<Sid> {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, kernel_class as u32) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::change_sid(&t.db, &t.map, sidtab,
            ssid, tsid, kernel_class)).unwrap_or(Err(Error::UnknownSid))
    }

    /// SID an object takes when relabelled, for a class in the POLICY's
    /// numbering. # C: O(rules)
    fn change_sid_user(&self, ssid: Sid, tsid: Sid, policy_class: u32) -> Result<Sid> {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, policy_class) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::change_sid_user(&t.db, &t.map, sidtab,
            ssid, tsid, policy_class)).unwrap_or(Err(Error::UnknownSid))
    }

    /// SID of a polyinstantiated member. # C: O(rules)
    fn member_sid(&self, ssid: Sid, tsid: Sid, kernel_class: u16) -> Result<Sid> {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, kernel_class as u32) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::member_sid(&t.db, &t.map, sidtab,
            ssid, tsid, kernel_class)).unwrap_or(Err(Error::UnknownSid))
    }

    /// SID of a polyinstantiated member, for a class in the POLICY's
    /// numbering. # C: O(rules)
    fn member_sid_user(&self, ssid: Sid, tsid: Sid, policy_class: u32) -> Result<Sid> {
        if let Some(sid) = self.bootstrap_sid(ssid, tsid, policy_class) { return Ok(sid) }
        self.with_live_sidtab(|t, sidtab| services::member_sid_user(&t.db, &t.map, sidtab,
            ssid, tsid, policy_class)).unwrap_or(Err(Error::UnknownSid))
    }

    /// Whether an object may move from one written label to another at the
    /// request of a task. # C: O(constraints)
    ///
    /// The class's validate-transition constraints are the only thing guarding
    /// a relabel; resolving the three contexts and stopping there would accept
    /// every move the policy forbids.
    fn validate_transition(&self, old: &str, new: &str, kernel_class: u16, task: &str)
        -> Result<()>
    {
        if !self.initialized() { return Ok(()) }
        self.with_live_sidtab(|t, sidtab| {
            let old_sid = services::string_to_sid(&t.db, sidtab, old)?;
            let new_sid = services::string_to_sid(&t.db, sidtab, new)?;
            let task_sid = services::string_to_sid(&t.db, sidtab, task)?;
            services::validate_transition(&t.db, &t.map, sidtab, old_sid, new_sid, task_sid,
                                          kernel_class)
        }).unwrap_or(Err(Error::InvalidContext))
    }

    /// `validate_transition` for a class in the POLICY's numbering. # C: O(constraints)
    fn validate_transition_user(&self, old: &str, new: &str, policy_class: u32, task: &str)
        -> Result<()>
    {
        if !self.initialized() { return Ok(()) }
        self.with_live_sidtab(|t, sidtab| {
            let old_sid = services::string_to_sid(&t.db, sidtab, old)?;
            let new_sid = services::string_to_sid(&t.db, sidtab, new)?;
            let task_sid = services::string_to_sid(&t.db, sidtab, task)?;
            services::validate_transition_user(&t.db, sidtab, old_sid, new_sid, task_sid,
                                               policy_class)
        }).unwrap_or(Err(Error::InvalidContext))
    }

    /// Rendered context of a SID. # C: O(categories)
    ///
    /// Before a policy is loaded the answer is the initial SID's own policy
    /// name: refusing would make every early label read fail, which userspace
    /// reads as a kernel without the module.
    fn sid_to_context(&self, sid: Sid) -> Result<String> {
        self.with_policy(|t, sidtab| services::sid_to_context(&t.db, sidtab, sid))
            .unwrap_or_else(|| initial_sid_context(sid))
    }

    /// Rendered context of a SID without substituting the unlabeled context. # C: O(categories)
    fn sid_to_context_force(&self, sid: Sid) -> Result<String> {
        self.with_policy(|t, sidtab| services::sid_to_context_force(&t.db, sidtab, sid))
            .unwrap_or_else(|| initial_sid_context(sid))
    }

    /// One SID's user, role and type carrying another's MLS range.
    /// # C: O(categories)
    ///
    /// With no policy, no MLS, or an opaque context on either side there is no
    /// range to move and the first SID stands.
    fn sid_mls_copy(&self, sid: Sid, mls_sid: Sid) -> Result<Sid> {
        self.with_live_sidtab(|t, sidtab| {
            if !t.db.mls { return Ok(sid); }
            let Some(base) = sidtab.search(sid).ok_or(Error::UnknownSid)?.valid().cloned()
                else { return Ok(sid) };
            let Some(range) = sidtab.search(mls_sid).ok_or(Error::UnknownSid)?
                .valid().map(|c| c.range.clone()) else { return Ok(sid) };
            let new = ValidContext { range, ..base };
            if !t.db.context_is_valid(&new) { return Err(Error::InvalidContext); }
            sidtab.context_to_sid(Context::Valid(new))
        }).unwrap_or(Ok(sid))
    }

    /// SID for a written context, allocating one if it is new. # C: O(categories)
    fn context_to_sid(&self, s: &str) -> Result<Sid> {
        self.with_live_sidtab(|t, sidtab| services::string_to_sid(&t.db, sidtab, s))
            .unwrap_or(Err(Error::InvalidContext))
    }

    /// Whether a dynamic transition stays within the old domain's type bound.
    /// # C: O(types)
    fn bounded_transition(&self, old_sid: Sid, new_sid: Sid) -> Result<bool> {
        self.with_policy(|t, sidtab| services::bounded_transition(&t.db, sidtab, old_sid, new_sid))
            .unwrap_or(Ok(true))
    }

    /// SID of one initial SID number. # C: O(1)
    fn initial_sid(&self, sid: InitSid) -> Sid { sid.sid() }

    /// Resolve a policy `portcon` object context to the SID used by the
    /// socket `name_bind`/`name_connect` checks. # C: O(portcon entries)
    fn network_port_sid(&self, protocol: u8, port: u16) -> Sid {
        let fallback = InitSid::Port.sid();
        self.with_live_sidtab(|t, sidtab| match t.db.ocontexts.port(protocol, port) {
            Some(context) => sidtab.context_to_sid(Context::Valid(context.clone())),
            None => Ok(fallback),
        }).and_then(Result::ok).unwrap_or(fallback)
    }

    /// Resolve an IPv4 network-node object context. # C: O(nodecon entries)
    fn network_node_sid_v4(&self, addr: u32) -> Sid {
        let fallback = InitSid::Node.sid();
        self.with_live_sidtab(|t, sidtab| {
            match t.db.ocontexts.nodes.iter().find(|n| (addr & n.mask) == (n.addr & n.mask)) {
                Some(n) => sidtab.context_to_sid(Context::Valid(n.context.clone())),
                None => Ok(fallback),
            }
        }).and_then(Result::ok).unwrap_or(fallback)
    }

    /// Resolve an IPv6 network-node object context. # C: O(nodecon entries)
    fn network_node_sid_v6(&self, addr: [u32; 4]) -> Sid {
        let fallback = InitSid::Node.sid();
        self.with_live_sidtab(|t, sidtab| {
            let node = t.db.ocontexts.nodes6.iter()
                .find(|n| (0..4).all(|i| (addr[i] & n.mask[i]) == (n.addr[i] & n.mask[i])));
            match node {
                Some(n) => sidtab.context_to_sid(Context::Valid(n.context.clone())),
                None => Ok(fallback),
            }
        }).and_then(Result::ok).unwrap_or(fallback)
    }

    /// Committed value of one boolean. # C: O(1)
    fn bool_state(&self, index: usize) -> Option<bool> {
        Some(self.policy()?.symbols.bools.get(index)?.state)
    }

    /// Boolean names in value order. # C: O(booleans)
    fn bool_names(&self) -> impl Iterator<Item = &str> {
        self.policy().into_iter().flat_map(|db| db.symbols.bools.iter().map(|b| b.name.as_str()))
    }

    /// Index of a boolean by name. # C: O(booleans)
    fn bool_index(&self, name: &str) -> Option<usize> {
        self.policy()?.symbols.bools.iter().position(|b| b.name == name)
    }

    /// Decision-cache activity counters. # C: O(1)
    fn avc_stats(&self) -> CacheStats { self.with_avc(|avc| avc.stats()) }

    /// Decision-cache bucket shape. # C: O(slots)
    fn avc_hash_stats(&self) -> HashStats { self.with_avc(|avc| avc.hash_stats()) }

    /// Entry count above which a cache insertion reclaims. # C: O(1)
    fn avc_threshold(&self) -> u32 { self.with_avc(|avc| avc.threshold()) }

    /// Set the entry count above which a cache insertion reclaims. # C: O(1)
    fn set_avc_threshold(&self, n: u32) { self.with_avc(|avc| avc.set_threshold(n)) }

    /// SID-table reverse-index shape, when a policy is loaded. # C: O(entries)
    fn sidtab_hash_stats(&self) -> Option<HashStats> {
        self.with_policy(|_, sidtab| sidtab.hash_stats())
    }
}
