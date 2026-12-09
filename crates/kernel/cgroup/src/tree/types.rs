use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use vfs::{Ino, InodeRef, PollSubscribers, VfsError};
use alloc::sync::Arc;

use super::bpf_types::CgroupBpfState;
use super::controllers::{ALL, MEMORY};
use crate::memcg::{MemCg, MemcgIndex};
use super::task_index::TaskIndex;
use super::hugetlb_types::{HierarchyKind, HugetlbState};

pub type KResult<T> = core::result::Result<T, VfsError>;

/// One cgroup's cpu.max bandwidth state, snapshotted for the scanner.
/// Times in ns.
pub struct CpuGroup {
    pub cgid: u64,
    pub quota_ns: u64,
    pub period_ns: u64,
    pub base_ns: u64,
    pub period_start_ns: u64,
    pub throttled: bool,
    pub pids: Vec<u64>,
}

/// Resident-memory owner class.  A charge has exactly one class for its
/// lifetime; aggregate totals are derived from these fields, never kept as a
/// second mutable ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryKind {
    Anon,
    File,
    Shmem,
    KernelStack,
    SlabReclaimable,
    SlabUnreclaimable,
    PageTables,
    PerCpu,
    Sock,
    Vmalloc,
}

/// Cumulative memory-controller event emitted by the owner that observed it.
/// Reclaim and OOM selection deliberately own their respective event calls;
/// a failed charge only records `Max` here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryEvent { Low, High, Max, Oom, OomKill }

/// Result of one resident-memory reservation before any external reclaim
/// work runs.  The tree reports facts only: policy lives behind the
/// registered pressure hook after the hierarchy lock is released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryCharge {
    Charged { crossed_high: bool },
    Max { limit_cgid: u64 },
    /// No live memcg: unknown cgid, or its directory is being removed.
    Offline,
}

/// A pressure transition exported by the leaf cgroup owner.  `High` is
/// emitted only for an actual below-to-above high crossing; `Max` denotes an
/// uncharged hard-limit failure that may be reclaimed and retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryPressure { High, Max { limit_cgid: u64 } }

/// Outcome of a pressure owner transaction.  Retry is valid only for an
/// uncommitted `memory.max` reservation after real memory was released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryPressureResult { Continue, Retry }

/// Direct resident-byte ledger for one cgroup.  `memory.current` and
/// `memory.stat` derive from this one canonical owner-class source.
#[derive(Clone, Copy, Default)]
pub struct MemoryStats {
    pub anon: u64,
    pub file: u64,
    pub shmem: u64,
    pub kernel_stack: u64,
    pub slab_reclaimable: u64,
    pub slab_unreclaimable: u64,
    pub pagetables: u64,
    pub percpu: u64,
    pub sock: u64,
    pub vmalloc: u64,
}

impl MemoryStats {
    pub fn total(&self) -> u64 {
        self.anon.saturating_add(self.file).saturating_add(self.shmem)
            .saturating_add(self.kernel_stack).saturating_add(self.slab_reclaimable)
            .saturating_add(self.slab_unreclaimable).saturating_add(self.pagetables)
            .saturating_add(self.percpu).saturating_add(self.sock).saturating_add(self.vmalloc)
    }

    /// Linux `memory.stat:file`: ordinary page cache plus swap-backed shmem.
    pub fn file_total(&self) -> u64 { self.file.saturating_add(self.shmem) }

    /// Linux `memory.stat:kernel`: all directly-accounted kernel classes.
    pub fn kernel_total(&self) -> u64 {
        self.kernel_stack.saturating_add(self.slab_reclaimable)
            .saturating_add(self.slab_unreclaimable).saturating_add(self.pagetables)
            .saturating_add(self.percpu).saturating_add(self.sock).saturating_add(self.vmalloc)
    }

    pub fn get(&self, kind: MemoryKind) -> u64 {
        match kind {
            MemoryKind::Anon => self.anon,
            MemoryKind::File => self.file,
            MemoryKind::Shmem => self.shmem,
            MemoryKind::KernelStack => self.kernel_stack,
            MemoryKind::SlabReclaimable => self.slab_reclaimable,
            MemoryKind::SlabUnreclaimable => self.slab_unreclaimable,
            MemoryKind::PageTables => self.pagetables,
            MemoryKind::PerCpu => self.percpu,
            MemoryKind::Sock => self.sock,
            MemoryKind::Vmalloc => self.vmalloc,
        }
    }

    pub fn add(&mut self, kind: MemoryKind, bytes: u64) {
        let slot = match kind {
            MemoryKind::Anon => &mut self.anon,
            MemoryKind::File => &mut self.file,
            MemoryKind::Shmem => &mut self.shmem,
            MemoryKind::KernelStack => &mut self.kernel_stack,
            MemoryKind::SlabReclaimable => &mut self.slab_reclaimable,
            MemoryKind::SlabUnreclaimable => &mut self.slab_unreclaimable,
            MemoryKind::PageTables => &mut self.pagetables,
            MemoryKind::PerCpu => &mut self.percpu,
            MemoryKind::Sock => &mut self.sock,
            MemoryKind::Vmalloc => &mut self.vmalloc,
        };
        *slot = slot.saturating_add(bytes);
    }

    pub fn sub(&mut self, kind: MemoryKind, bytes: u64) {
        let slot = match kind {
            MemoryKind::Anon => &mut self.anon,
            MemoryKind::File => &mut self.file,
            MemoryKind::Shmem => &mut self.shmem,
            MemoryKind::KernelStack => &mut self.kernel_stack,
            MemoryKind::SlabReclaimable => &mut self.slab_reclaimable,
            MemoryKind::SlabUnreclaimable => &mut self.slab_unreclaimable,
            MemoryKind::PageTables => &mut self.pagetables,
            MemoryKind::PerCpu => &mut self.percpu,
            MemoryKind::Sock => &mut self.sock,
            MemoryKind::Vmalloc => &mut self.vmalloc,
        };
        *slot = slot.saturating_sub(bytes);
    }
}

/// Direct event ledger for one cgroup; hierarchy is derived at read time.
#[derive(Clone, Copy, Default)]
pub struct MemoryEvents { pub low: u64, pub high: u64, pub max: u64, pub oom: u64, pub oom_kill: u64 }

impl MemoryEvents {
    pub fn add(&mut self, event: MemoryEvent) {
        match event {
            MemoryEvent::Low => self.low = self.low.saturating_add(1),
            MemoryEvent::High => self.high = self.high.saturating_add(1),
            MemoryEvent::Max => self.max = self.max.saturating_add(1),
            MemoryEvent::Oom => self.oom = self.oom.saturating_add(1),
            MemoryEvent::OomKill => self.oom_kill = self.oom_kill.saturating_add(1),
        }
    }
}

/// One cgroup directory.
pub struct Node {
    /// Inode number owned by this directory node.  It is assigned when the
    /// hierarchy creates the node, independent of the cgroup id.
    pub dir_ino: Ino,
    /// Inode numbers owned by the control-file nodes already exposed through
    /// this directory.  Names remain the canonical control-file identity.
    pub file_inos: BTreeMap<String, Ino>,
    /// Canonical VFS objects for control files already materialized. Keeping
    /// the inode, not only its number, preserves ACL, xattr, LSM, and rwsem
    /// state across lookups and direct kernel permission checks.
    pub file_objects: BTreeMap<String, InodeRef>,
    /// Persistent `cgroup.events` notification object.  Synthesized inode
    /// wrappers borrow this one source so a
    /// cgroup population transition wakes every existing open description.
    pub events_poll: Arc<PollSubscribers>,
    pub pids_events_poll: Arc<PollSubscribers>,
    pub pids_events_local_poll: Arc<PollSubscribers>,
    pub name: String,
    pub parent: Option<u64>,
    pub children: BTreeMap<String, u64>,
    /// DAC owner `(i_uid, i_gid)` of the cgroup DIRECTORY inode. Stamped to the
    /// creating task's fsuid/fsgid at `mkdir` (Linux `cgroup_create` uses
    /// `current_fsuid`/`current_fsgid`) and re-writable via `chown(2)` on the
    /// dir — systemd's cgroup delegation chowns the delegated subtree's
    /// directory to the target uid so the unprivileged user manager owns it
    /// (`26§4`). Default root (0).
    pub uid: u32,
    pub gid: u32,
    /// Default owner of this node's control-file inodes that were not
    /// individually chowned. It starts as the creation owner. When every
    /// currently visible interface is chowned to the directory owner, the
    /// default follows that recursive delegation too, so controller files made
    /// visible later retain the delegated owner. Kept separate from `uid` so a
    /// boundary which delegates only selected files keeps its resource controls
    /// (`memory.max`, …) root-owned.
    pub file_uid: u32,
    pub file_gid: u32,
    /// Per-control-file `chown(2)` overrides `(uid, gid)` keyed by file name.
    /// systemd delegates ONLY `cgroup.procs`/`cgroup.threads`/
    /// `cgroup.subtree_control` by chowning them to the user; the rest stay at
    /// the frozen creation owner.
    pub file_owner: BTreeMap<String, (u32, u32)>,
    /// Member process pids directly in this cgroup (cgroup.procs).
    pub procs: BTreeSet<u64>,
    /// Non-leader thread count directly in this cgroup. pids.current counts
    /// every task (Linux pids controller), so threads charge here too.
    pub threads: u64,
    /// Forks admitted by pids.max but not yet linked into membership.
    pub(crate) pending_forks: u64,
    /// Live fork preparations pinning this node against directory removal.
    pub(crate) fork_pins: u64,
    /// Controllers this node delegates to children (cgroup.subtree_control).
    pub subtree_control: u8,
    /// Controllers available here = parent's subtree_control (root: ALL).
    pub avail: u8,
    pub frozen: bool,
    // pids controller
    pub pids_max: Option<u64>,
    pub pids_peak: u64,
    pub pids_events: u64,
    pub pids_events_local: u64,
    pub pids_forkfail_local: u64,
    /// Monotonic generation advanced by every cgroup.kill affecting this node.
    pub kill_seq: u64,
    // memory controller (bytes)
    pub mem_low: u64,
    pub mem_min: u64,
    pub mem_oom_group: bool,
    pub zswap_max: Option<u64>,
    /// Sole owner of usage, `memory.max`/`high`/`swap.max`, stat classes and
    /// events. Swap slots and pages, not tasks, hold its charges, so fork,
    /// migration and swap-in cannot double-account or lose them.
    pub memcg: Arc<MemCg>,
    // cpu controller
    pub cpu_weight: u32,
    pub cpu_quota: Option<u64>,
    pub cpu_period: u64,
    // cpu.max bandwidth runtime state (`13§3`/`26`): runtime baseline at
    // period start, period start timestamp, and whether members are
    // currently throttled (frozen for being over quota this period).
    pub cpu_runtime_base_ns: u64,
    pub cpu_period_start_ns: u64,
    pub cpu_throttled: bool,
    // io controller — opaque per-device lines, stored verbatim
    pub io_max: String,
    pub io_weight: u32,
    // io.stat accounting (`26`): cumulative bytes/ops charged to this
    // node at block submit (read/write). io.stat reports the subtree sum.
    pub io_rbytes: u64,
    pub io_wbytes: u64,
    pub io_rios: u64,
    pub io_wios: u64,
    // cpuset controller
    pub cpuset_cpus: String,
    pub cpuset_mems: String,
    /// hugetlb controller: the per-granule usage and reservation ledgers.
    pub hugetlb: HugetlbState,
    pub(super) bpf: CgroupBpfState,
}

impl Node {
    pub(super) fn new(cgid: u64, ino: Ino, name: String, parent: Option<u64>, avail: u8,
                      parent_memcg: Option<Arc<MemCg>>) -> Self {
        Self {
            dir_ino: ino, file_inos: BTreeMap::new(), file_objects: BTreeMap::new(),
            events_poll: Arc::new(PollSubscribers::new()),
            pids_events_poll: Arc::new(PollSubscribers::new()),
            pids_events_local_poll: Arc::new(PollSubscribers::new()),
            name, parent, children: BTreeMap::new(), procs: BTreeSet::new(),
            uid: 0, gid: 0, file_uid: 0, file_gid: 0, file_owner: BTreeMap::new(),
            threads: 0, pending_forks: 0, fork_pins: 0,
            subtree_control: 0, avail, frozen: false,
            pids_max: None, pids_peak: 0, pids_events: 0, pids_events_local: 0,
            pids_forkfail_local: 0, kill_seq: 0,
            mem_low: 0, mem_min: 0, mem_oom_group: false, zswap_max: None,
            memcg: Arc::new(MemCg::new(cgid, parent_memcg, avail & MEMORY != 0)),
            cpu_weight: 100, cpu_quota: None, cpu_period: 100_000,
            cpu_runtime_base_ns: 0, cpu_period_start_ns: 0, cpu_throttled: false,
            io_max: String::new(), io_weight: 100,
            io_rbytes: 0, io_wbytes: 0, io_rios: 0, io_wios: 0,
            cpuset_cpus: String::new(), cpuset_mems: String::new(),
            hugetlb: HugetlbState::default(),
            bpf: CgroupBpfState::new(cgid),
        }
    }
}

pub struct Tree {
    pub(super) nodes: BTreeMap<u64, Node>,
    /// Offline cgroups whose hugetlb CSS is kept alive by a reservation or a
    /// page charge. They have no directory, but their recorded parent and
    /// counters remain visible to ancestor usage and valid to uncharge.
    pub(super) dying: BTreeMap<u64, Node>,
    pub(super) next_id: u64,
    /// Next cgroupfs node inode.  Directory and control-file nodes share this
    /// one hierarchy-owned sequence, so a file handle names exactly one node.
    pub(super) next_ino: Ino,
    /// tid → cgid for every tracked leader and thread: the only record of a
    /// task's cgroup, read lock-free by the scheduler and charge paths.
    pub(super) tasks: &'static TaskIndex,
    /// Non-leader thread tid → its thread-group leader. Leaders are the
    /// remaining `tasks` entries, listed per node in `Node::procs`.
    pub(super) thread_leader: BTreeMap<u64, u64>,
    /// Leaders that exited while another thread retained the process.
    pub(super) exited_procs: BTreeSet<u64>,
    pub(super) mounted: bool,
    /// Which hierarchy this tree IS. Controllers whose interface and
    /// semantics differ between the two read it rather than carrying a second
    /// copy of the answer.
    pub(super) hierarchy: HierarchyKind,
    /// Lock-free reader index this tree publishes its memcgs to; `None` for
    /// a private tree that no charge path resolves through.
    pub(super) memcg_index: Option<&'static MemcgIndex>,
}

pub const ROOT: u64 = 1;

impl Tree {
    /// Empty (unmounted) tree publishing membership to `tasks`. # C: O(1)
    pub const fn with_task_index(tasks: &'static TaskIndex) -> Self {
        Self { nodes: BTreeMap::new(), dying: BTreeMap::new(), next_id: ROOT, next_ino: ROOT, tasks,
               thread_leader: BTreeMap::new(), exited_procs: BTreeSet::new(), mounted: false,
               hierarchy: HierarchyKind::V2, memcg_index: None }
    }

    /// Empty private tree (hosted tests): its own leaked membership index.
    /// # C: O(1)
    #[cfg(test)]
    pub fn new() -> Self { Self::with_task_index(alloc::boxed::Box::leak(alloc::boxed::Box::default())) }

    /// Empty tree whose memcgs and memberships are published to the given
    /// lock-free indexes. # C: O(1)
    pub const fn with_indexes(memcg: &'static MemcgIndex, tasks: &'static TaskIndex) -> Self {
        let mut t = Self::with_task_index(tasks);
        t.memcg_index = Some(memcg);
        t
    }

    /// True once the hierarchy is mounted.
    /// # C: O(1)
    pub fn is_mounted(&self) -> bool { self.mounted }

    /// Create the root cgroup on first mount. Idempotent.
    /// # C: O(1)
    pub fn mount_root(&mut self) -> bool {
        if self.mounted { return false; }
        self.install_root();
        self.next_id = ROOT + 1;
        self.next_ino = ROOT + 1;
        self.mounted = true;
        true
    }

    /// Create and publish the root node if absent. # C: O(1)
    pub(super) fn install_root(&mut self) {
        if self.nodes.contains_key(&ROOT) { return; }
        let root = Node::new(ROOT, ROOT, String::new(), None, ALL, None);
        if let Some(ix) = self.memcg_index { ix.publish(&root.memcg); }
        self.nodes.insert(ROOT, root);
    }

    /// Memory counter owner of a live cgroup. # C: O(log n)
    pub fn memcg(&self, id: u64) -> Option<&Arc<MemCg>> { self.nodes.get(&id).map(|n| &n.memcg) }

    /// Borrow a node by id.
    /// # C: O(log n)
    pub fn node(&self, id: u64) -> Option<&Node> { self.nodes.get(&id) }

    /// Shared `cgroup.events` readiness source for one live cgroup. # C: O(log n)
    pub fn events_poll(&self, id: u64) -> Option<Arc<PollSubscribers>> {
        self.nodes.get(&id).map(|n| Arc::clone(&n.events_poll))
    }

    /// Shared readiness source for one event-valued control file. # C: O(log n)
    pub fn file_poll(&self, id: u64, file: &str) -> Option<Arc<PollSubscribers>> {
        let n = self.nodes.get(&id)?;
        match file {
            "cgroup.events" => Some(Arc::clone(&n.events_poll)),
            "pids.events" => Some(Arc::clone(&n.pids_events_poll)),
            "pids.events.local" => Some(Arc::clone(&n.pids_events_local_poll)),
            _ => None,
        }
    }

    /// Number of offline CSS descendants retained for charge lifetime. # C: O(N)
    pub fn dying_descendants(&self, id: u64) -> usize {
        self.dying.values().filter(|n| {
            let mut cur = n.parent;
            while let Some(parent) = cur {
                if parent == id { return true; }
                cur = self.nodes.get(&parent).and_then(|p| p.parent);
            }
            false
        }).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_sequence_does_not_fold_at_the_control_file_packing_boundary() {
        const FIRST_WRAPPED_CGID: u64 = 1 << 19;
        let mut tree = Tree::new();
        assert!(tree.mount_root());
        tree.next_id = FIRST_WRAPPED_CGID;
        let (id, _) = tree.create(ROOT, "high-id").expect("create high cgroup id");
        assert_eq!(id, FIRST_WRAPPED_CGID);
        let dir = tree.dir_ino(id).expect("high cgroup directory inode");
        let file = tree.file_ino(id, "cgroup.procs").expect("high cgroup file inode");
        assert_ne!(dir, file, "directory and control file retain separate nodes");
        assert_ne!(file, tree.file_ino(ROOT, "cgroup.procs").unwrap(),
            "a high cgroup id cannot reuse the root control-file inode");
    }
}
