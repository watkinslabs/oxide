// Module manifest: position's target-independent nonclient-calc policy, compositor
// planning and queued work, mirrored for hosted compilation; the live and remote
// adapters stay gated in position.rs.
#[path = "nccalc.rs"]
pub(crate) mod nccalc;

#[path="compositor.rs"] mod compositor;
pub(crate) use compositor::queue_compositor;
#[path="work.rs"] mod work;
pub(crate) use work::RemotePosition;
