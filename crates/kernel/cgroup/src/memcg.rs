// Module manifest — memory controller charge owner:
// - `counter`: per-cgroup hierarchical page counter, stat classes, events.
// - `index`: RCU cgid -> counter lookup; the hierarchy is its only writer.
// - `charge`: global charge/uncharge entry points; never take `TREE`.

mod charge;
mod counter;
mod index;
#[cfg(test)]
mod tests;

pub use charge::{
    charge_atomic_in, charge_in, charge_swap_in, record_memory_event, try_charge_memcg, try_charge_memory,
    try_charge_memory_atomic, try_charge_swap, uncharge_memcg, uncharge_memory, uncharge_swap,
};
pub use counter::{MemCg, UNLIMITED};
pub use index::MemcgIndex;
