// Tunables of the RX bottom half. Values match the reference defaults so a
// workload tuned against Linux behaves the same here; `/proc/sys/net/core`
// names are given for each.

/// `net.core.netdev_max_backlog` — per-CPU input-queue cap. The reference
/// admits while `qlen <= max_backlog`, i.e. the queue can hold one entry more
/// than the number itself; [`super::queue::SoftnetData::enqueue`] encodes that
/// off-by-one deliberately.
pub const NETDEV_MAX_BACKLOG: usize = 1000;

/// `net.core.dev_weight` — packets one poll of the backlog may deliver before
/// yielding to the next entry on the poll list.
pub const DEV_RX_WEIGHT: usize = 64;

/// `net.core.netdev_budget` — packets ALL poll entries together may deliver in
/// one softirq run before the drain re-raises itself and returns.
pub const NETDEV_BUDGET: usize = 300;

/// `NAPI_POLL_WEIGHT` — budget one NAPI poll receives. An instance that uses
/// all of it stays scheduled and is requeued behind the rest of the list.
pub const NAPI_POLL_WEIGHT: usize = 64;

/// `net.core.netdev_budget_usecs` — wall-clock cap on one NET_RX pass.
pub const NETDEV_BUDGET_USECS: u64 = 2000;

/// Columns in one `/proc/net/softnet_stat` row.
pub const SOFTNET_COLUMNS: usize = 15;
