//! Timeline points: a chain fence links one fence to the previous point and
//! signals once its fence and every earlier point signaled. Walking a chain
//! drops links whose contained fence already signaled.

use alloc::sync::Arc;

use crate::fence::{Callback, ChainData, DmaFence, Kind};
use sync::Spinlock;

/// Driver and timeline name of a chain fence.
pub(crate) const CHAIN_DRIVER: &str = "dma_fence_chain";
pub(crate) const UNBOUND_TIMELINE: &str = "unbound";

/// Timeline point lookup result (`chain_find_seqno`).
#[derive(Clone)]
pub enum ChainPoint {
    /// The point is not on this timeline yet (later than the last point, or
    /// the fence is not a timeline).
    NotSubmitted,
    /// The point is covered by this fence; `None` = already signaled and
    /// collected.
    Fence(Option<Arc<DmaFence>>),
}

fn data(f: &DmaFence) -> Option<&ChainData> { match &f.kind { Kind::Chain(c) => Some(c), _ => None } }

/// The fence a chain point carries, or `f` itself. # C: O(1)
pub(crate) fn contained(f: &Arc<DmaFence>) -> Arc<DmaFence> {
    data(f).map_or_else(|| Arc::clone(f), |c| Arc::clone(&c.fence))
}

/// Chain `prev_seqno` (0 for a non-chain). # C: O(1)
pub fn chain_prev_seqno(f: &DmaFence) -> u64 { data(f).map_or(0, |c| c.prev_seqno) }

/// Link `fence` as point `seqno` after `prev`. A point later than a chain
/// `prev` continues its context; otherwise the point opens a new context and
/// its seqno is raised to at least `prev`'s. # C: O(1)
pub fn chain_create(prev: Option<Arc<DmaFence>>, fence: Arc<DmaFence>, seqno: u64) -> Arc<DmaFence> {
    let prev_chain = prev.as_ref().filter(|p| p.is_chain());
    let (context, seqno, prev_seqno) = match prev_chain {
        Some(p) if crate::seqno_is_later(true, seqno, p.seqno()) => (p.context(), seqno, p.seqno()),
        Some(p) => (crate::context_alloc(1), seqno.max(p.seqno()), 0),
        None => (crate::context_alloc(1), seqno, 0),
    };
    let chain = Arc::new(DmaFence::build(context, seqno, true, CHAIN_DRIVER, UNBOUND_TIMELINE,
        Kind::Chain(ChainData { prev: Spinlock::new(prev), prev_seqno, fence })));
    if arm(&chain) { chain.signal(); }
    chain
}

/// Linux `dma_fence_chain_walk`: collect signaled links behind `fence`, then
/// return its current predecessor. `None` once `fence` is not a chain or
/// has no predecessor. # C: O(collected links)
pub fn chain_walk(fence: &Arc<DmaFence>) -> Option<Arc<DmaFence>> {
    let chain = data(fence)?;
    loop {
        let prev = chain.prev.lock().clone()?;
        let replacement = match data(&prev) {
            Some(pc) if pc.fence.is_signaled() => pc.prev.lock().clone(),
            Some(_) => return Some(prev),
            None if prev.is_signaled() => None,
            None => return Some(prev),
        };
        let old = {
            let mut g = chain.prev.lock();
            if g.as_ref().is_some_and(|p| Arc::ptr_eq(p, &prev)) { core::mem::replace(&mut *g, replacement) }
            else { None }
        };
        drop(old);
    }
}

/// Linux `dma_fence_chain_find_seqno`: the point covering `seqno` on the
/// timeline `fence` heads. Seqno 0 selects `fence` itself. # C: O(points)
pub fn chain_find_seqno(fence: Arc<DmaFence>, seqno: u64) -> ChainPoint {
    if seqno == 0 { return ChainPoint::Fence(Some(fence)); }
    if !fence.is_chain() || fence.seqno() < seqno { return ChainPoint::NotSubmitted; }
    let context = fence.context();
    let mut iter = Some(fence);
    while let Some(f) = iter.as_ref() {
        if f.context() != context || chain_prev_seqno(f) < seqno { break; }
        iter = chain_walk(f);
    }
    ChainPoint::Fence(iter)
}

/// Arm `chain` on its first unsignaled contained fence. True when every
/// contained fence on the walk already signaled (the chain is complete).
/// # C: O(points)
pub(crate) fn arm(chain: &Arc<DmaFence>) -> bool {
    let mut iter = Some(Arc::clone(chain));
    while let Some(link) = iter {
        let f = contained(&link);
        if f.add_edge(Callback::ChainRecheck(Arc::downgrade(chain))) { return false; }
        iter = chain_walk(&link);
    }
    true
}
