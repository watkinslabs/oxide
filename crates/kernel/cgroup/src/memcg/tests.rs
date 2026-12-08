// Module manifest — hosted memcg charge-owner tests:
// - `lock_free`: charging under the hierarchy lock cannot self-deadlock.
// - `exact`: concurrent charge/uncharge leaves exact hierarchical counters.

extern crate std;

mod exact;
mod lock_free;
