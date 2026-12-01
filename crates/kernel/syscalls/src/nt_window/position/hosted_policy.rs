// Module manifest: position's target-independent nonclient-calc policy and
// display-geometry queueing, mirrored for hosted compilation; the live
// transaction and the cross-thread route stay gated in position.rs.
#[path = "nccalc.rs"]
pub(crate) mod nccalc;

#[path="compositor.rs"] mod compositor;
pub(crate) use compositor::queue_compositor;
