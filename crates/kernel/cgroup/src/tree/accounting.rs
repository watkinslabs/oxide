use alloc::vec::Vec;

use super::types::{CpuGroup, MemoryEvents, MemoryKind, MemoryStats, ROOT, Tree};

impl Tree {
    /// Add a process to a cgroup (fork inheritance / explicit attach).
    /// Removes it from any prior cgroup first. Page-owned memory charges do
    /// not follow task membership: PageMeta holds their allocating memcg.
    /// # C: O(log n)
    pub fn add_proc(&mut self, cgid: u64, pid: u64) -> super::types::KResult<()> {
        if !self.nodes.contains_key(&cgid) { return Err(vfs::VfsError::Enodev); }
        let previous = self.proc_cgroup(pid);
        self.tasks.set(pid, cgid);
        let old = previous.unwrap_or(ROOT);
        if previous.is_some_and(|prior| prior == cgid) { return Ok(()); }
        if previous.is_some() {
            if let Some(n) = self.nodes.get_mut(&old) { n.procs.remove(&pid); }
        }
        let mut moved_threads = 0u64;
        for (&tid, &leader) in self.thread_leader.iter() {
            if leader == pid && self.tasks.get(tid) != Some(cgid) {
                self.tasks.set(tid, cgid);
                moved_threads += 1;
            }
        }
        if old != cgid {
            if let Some(n) = self.nodes.get_mut(&old) {
                n.threads = n.threads.saturating_sub(moved_threads);
            }
            if let Some(n) = self.nodes.get_mut(&cgid) { n.threads += moved_threads; }
        }
        if let Some(n) = self.nodes.get_mut(&cgid) { n.procs.insert(pid); }
        self.update_pids_peak(cgid);
        Ok(())
    }

    /// Cgroup of `pid` when it is a tracked process leader. # C: O(log n)
    fn proc_cgroup(&self, pid: u64) -> Option<u64> {
        if self.thread_leader.contains_key(&pid) { return None; }
        self.tasks.get(pid)
    }

    /// Drop a process on exit. Resident and swapped pages retain their
    /// allocating memcg until their respective page/slot release paths.
    /// # C: O(log n)
    pub fn remove_proc(&mut self, pid: u64) {
        self.exited_procs.remove(&pid);
        if let Some(old) = self.proc_cgroup(pid) {
            self.tasks.remove(pid);
            if let Some(n) = self.nodes.get_mut(&old) { n.procs.remove(&pid); }
        }
    }

    /// Charge a new thread `tid` to `parent_pid`'s cgroup (pids.current
    /// counts every task). Idempotent per tid.
    /// # C: O(log n)
    pub fn add_thread(&mut self, parent_pid: u64, tid: u64) {
        if self.thread_leader.contains_key(&tid) { return; }
        let leader = self.thread_leader.get(&parent_pid).copied().unwrap_or(parent_pid);
        let cg = self.tasks.get(parent_pid).unwrap_or(ROOT);
        self.thread_leader.insert(tid, leader);
        self.tasks.set(tid, cg);
        if let Some(n) = self.nodes.get_mut(&cg) { n.threads += 1; }
        self.update_pids_peak(cg);
    }

    /// Charge a prepared thread to its pinned destination. # C: O(log n)
    pub(super) fn add_thread_into(&mut self, cgid: u64, parent_pid: u64, tid: u64) {
        if self.thread_leader.contains_key(&tid) { return; }
        let leader = self.thread_leader.get(&parent_pid).copied().unwrap_or(parent_pid);
        self.thread_leader.insert(tid, leader);
        self.tasks.set(tid, cgid);
        self.nodes.get_mut(&cgid).unwrap().threads += 1;
        self.update_pids_peak(cgid);
    }

    /// Uncharge a thread on exit.
    /// # C: O(log n)
    pub fn remove_thread(&mut self, tid: u64) {
        if self.thread_leader.remove(&tid).is_some() {
            let cg = self.tasks.get(tid).unwrap_or(ROOT);
            self.tasks.remove(tid);
            if let Some(n) = self.nodes.get_mut(&cg) { n.threads = n.threads.saturating_sub(1); }
        }
    }

    /// Drop one task while retaining process membership until its final
    /// thread exits. Returns the cgroup only when `populated` may transition.
    /// # C: O(threads)
    pub fn exit_task(&mut self, tid: u64, tgid: u64) -> Option<u64> {
        let cgid = self.cgroup_of(tid);
        if tid == tgid {
            if self.thread_leader.values().any(|leader| *leader == tgid) {
                self.exited_procs.insert(tgid);
                None
            } else {
                self.remove_proc(tgid);
                Some(cgid)
            }
        } else {
            self.remove_thread(tid);
            let has_threads = self.thread_leader.values().any(|leader| *leader == tgid);
            if !has_threads && self.exited_procs.remove(&tgid) {
                self.remove_proc(tgid);
                Some(cgid)
            } else {
                None
            }
        }
    }

    /// The cgroup id a process leader or thread belongs to (root if untracked).
    /// # C: O(chain)
    pub fn cgroup_of(&self, pid: u64) -> u64 { self.tasks.get(pid).unwrap_or(ROOT) }

    /// Whether canonical membership contains this process or thread. # C: O(chain)
    pub fn contains_task(&self, tid: u64) -> bool { self.tasks.get(tid).is_some() }

    /// Move one thread only. This hierarchy currently contains domain
    /// cgroups, so Linux permits the write only when source and destination
    /// share that same domain (the no-op case). # C: O(log n)
    pub fn move_thread(&mut self, cgid: u64, tid: u64) -> super::types::KResult<u64> {
        if !self.nodes.contains_key(&cgid) { return Err(vfs::VfsError::Enodev); }
        let src = self.cgroup_of(tid);
        if src != cgid { return Err(vfs::VfsError::Eopnotsupp); }
        Ok(src)
    }

    /// Process leaders directly present in one cgroup. # C: O(members)
    pub fn direct_procs(&self, cgid: u64) -> super::types::KResult<Vec<u64>> {
        let node = self.nodes.get(&cgid).ok_or(vfs::VfsError::Enoent)?;
        Ok(node.procs.iter().copied().collect())
    }

    /// Every live task directly present in one cgroup. # C: O(tasks)
    pub fn direct_threads(&self, cgid: u64) -> super::types::KResult<Vec<u64>> {
        if !self.nodes.contains_key(&cgid) { return Err(vfs::VfsError::Enoent); }
        let mut tids = Vec::new();
        if let Some(node) = self.nodes.get(&cgid) {
            tids.extend(node.procs.iter()
                .filter(|pid| !self.exited_procs.contains(pid)).copied());
        }
        tids.extend(self.thread_leader.keys()
            .filter(|tid| self.tasks.get(**tid) == Some(cgid)).copied());
        tids.sort_unstable();
        Ok(tids)
    }

    /// pids.current for a node = every TASK (procs + threads) in its whole
    /// subtree (Linux pids controller counts threads, not just leaders).
    pub(super) fn subtree_proc_count(&self, id: u64) -> u64 {
        let n = match self.nodes.get(&id) { Some(n) => n, None => return 0 };
        let live_leaders = n.procs.iter()
            .filter(|pid| !self.exited_procs.contains(pid)).count() as u64;
        let mut c = live_leaders + n.threads;
        for &child in n.children.values() { c += self.subtree_proc_count(child); }
        c
    }

    /// True iff the node's subtree has any member process.
    /// # C: O(subtree)
    pub fn populated(&self, id: u64) -> bool { self.subtree_proc_count(id) > 0 }

    /// memory.current for a node: the hierarchical usage its counter owns.
    /// # C: O(log n)
    pub fn subtree_mem(&self, id: u64) -> u64 { self.nodes.get(&id).map_or(0, |n| n.memcg.usage()) }

    /// `memory.swap.current` for a node: hierarchical swap-slot usage.
    /// # C: O(log n)
    pub fn subtree_swap(&self, id: u64) -> u64 { self.nodes.get(&id).map_or(0, |n| n.memcg.swap_usage()) }

    /// Direct memory-stat snapshot for this node and its descendants.
    /// # C: O(subtree)
    pub fn subtree_memory_stats(&self, id: u64) -> MemoryStats {
        let n = match self.nodes.get(&id) { Some(n) => n, None => return MemoryStats::default() };
        let mut out = n.memcg.local_stats();
        for &child in n.children.values() {
            let next = self.subtree_memory_stats(child);
            for kind in [
                MemoryKind::Anon, MemoryKind::File, MemoryKind::Shmem, MemoryKind::KernelStack,
                MemoryKind::SlabReclaimable, MemoryKind::SlabUnreclaimable, MemoryKind::PageTables,
                MemoryKind::PerCpu, MemoryKind::Sock, MemoryKind::Vmalloc,
            ] { out.add(kind, next.get(kind)); }
        }
        out
    }

    /// This cgroup's OWN memory events, with no descendant contribution — what
    /// `memory.events.local` always reports, and what `memory.events` reports
    /// under `memory_localevents`. # C: O(log n)
    pub fn local_memory_events(&self, id: u64) -> MemoryEvents {
        self.nodes.get(&id).map(|n| n.memcg.local_events()).unwrap_or_default()
    }

    /// Direct memory-event snapshot for this node and its descendants.
    /// # C: O(subtree)
    pub fn subtree_memory_events(&self, id: u64) -> MemoryEvents {
        let n = match self.nodes.get(&id) { Some(n) => n, None => return MemoryEvents::default() };
        let mut out = n.memcg.local_events();
        for &child in n.children.values() {
            let next = self.subtree_memory_events(child);
            out.low = out.low.saturating_add(next.low);
            out.high = out.high.saturating_add(next.high);
            out.max = out.max.saturating_add(next.max);
            out.oom = out.oom.saturating_add(next.oom);
            out.oom_kill = out.oom_kill.saturating_add(next.oom_kill);
        }
        out
    }

    /// Charge a completed block I/O to `pid`'s cgroup (io.stat). `bytes`
    /// transferred; `is_write` selects the r/w counters. Cumulative (io
    /// is not "freed").
    /// # C: O(log n)
    pub fn charge_io(&mut self, pid: u64, bytes: u64, is_write: bool) {
        let cg = self.cgroup_of(pid);
        if let Some(n) = self.nodes.get_mut(&cg) {
            if is_write { n.io_wbytes += bytes; n.io_wios += 1; }
            else        { n.io_rbytes += bytes; n.io_rios += 1; }
        }
    }

    /// Subtree io totals `(rbytes, wbytes, rios, wios)` = this node + all
    /// descendants (io.stat rolls up hierarchically, like memory.current).
    /// # C: O(subtree)
    pub fn subtree_io(&self, id: u64) -> (u64, u64, u64, u64) {
        let n = match self.nodes.get(&id) { Some(n) => n, None => return (0,0,0,0) };
        let (mut rb, mut wb, mut ri, mut wi) = (n.io_rbytes, n.io_wbytes, n.io_rios, n.io_wios);
        for &c in n.children.values() {
            let (a,b,c2,d) = self.subtree_io(c);
            rb += a; wb += b; ri += c2; wi += d;
        }
        (rb, wb, ri, wi)
    }

    /// Snapshot of every cgroup that has a `cpu.max` quota set, for the
    /// bandwidth scanner: `(cgid, quota_ns, period_ns, base, period_start,
    /// throttled, member_pids)`. cpu.max quota/period are in microseconds
    /// (Linux); converted to ns here so the scanner compares against
    /// `sum_exec_runtime_ns`.
    /// # C: O(N nodes + N members)
    pub fn cpu_quota_groups(&self) -> Vec<CpuGroup> {
        let mut out = Vec::new();
        for (&id, n) in self.nodes.iter() {
            if let Some(q_us) = n.cpu_quota {
                let mut pids = Vec::new();
                self.collect_pids(id, &mut pids);
                out.push(CpuGroup {
                    cgid: id,
                    quota_ns: q_us.saturating_mul(1000),
                    period_ns: n.cpu_period.saturating_mul(1000),
                    base_ns: n.cpu_runtime_base_ns,
                    period_start_ns: n.cpu_period_start_ns,
                    throttled: n.cpu_throttled,
                    pids,
                });
            }
        }
        out
    }

    /// Commit a bandwidth-scan decision: set throttled flag and, on a
    /// period refill, re-baseline runtime + period start.
    /// # C: O(log n)
    pub fn set_cpu_state(&mut self, cgid: u64, throttled: bool, base_ns: u64, period_start_ns: u64) {
        if let Some(n) = self.nodes.get_mut(&cgid) {
            n.cpu_throttled = throttled;
            n.cpu_runtime_base_ns = base_ns;
            n.cpu_period_start_ns = period_start_ns;
        }
    }

    /// All member pids in a node's subtree — for cgroup.kill / freeze.
    /// # C: O(subtree)
    pub fn subtree_pids(&self, id: u64) -> Vec<u64> {
        let mut out = Vec::new();
        self.collect_pids(id, &mut out);
        out
    }

    /// All live tasks in a node's subtree — process leaders and threads.
    /// # C: O(subtree + tasks)
    pub fn subtree_tids(&self, id: u64) -> Vec<u64> {
        let mut out = Vec::new();
        self.collect_tids(id, &mut out);
        out
    }

    fn collect_pids(&self, id: u64, out: &mut Vec<u64>) {
        if let Some(n) = self.nodes.get(&id) {
            out.extend(n.procs.iter().copied());
            for &c in n.children.values() { self.collect_pids(c, out); }
        }
    }

    fn collect_tids(&self, id: u64, out: &mut Vec<u64>) {
        if let Some(n) = self.nodes.get(&id) {
            out.extend(n.procs.iter()
                .filter(|pid| !self.exited_procs.contains(pid)).copied());
            out.extend(self.thread_leader.keys()
                .filter(|tid| self.tasks.get(**tid) == Some(id)).copied());
            for &c in n.children.values() { self.collect_tids(c, out); }
        }
    }

    /// Set the freezer flag on a node.
    /// # C: O(log n)
    pub fn set_frozen(&mut self, id: u64, v: bool) {
        if let Some(n) = self.nodes.get_mut(&id) { n.frozen = v; }
    }
}
