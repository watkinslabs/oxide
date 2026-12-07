//! `/proc/sysvipc/{shm,sem,msg}` bodies: a fixed header line, then one line
//! per live object of the reader's IPC namespace in identifier-index order.
//! Column widths are the ABI `ipcs(1)` and other censuses parse; 64-bit
//! layout (sizes and rss/swap in 21-wide columns). Ungated so the layout is
//! hosted-tested; procfs only binds the files.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// `/proc/sysvipc/shm` header.
pub const SHM_HEADER: &str = "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n";
/// `/proc/sysvipc/sem` header.
pub const SEM_HEADER: &str = "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n";
/// `/proc/sysvipc/msg` header.
pub const MSG_HEADER: &str = "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n";

/// Owner and creator ids plus the mode word (`kern_ipc_perm`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PermRow { pub key: i32, pub id: i32, pub mode: u32, pub uid: u32, pub gid: u32, pub cuid: u32, pub cgid: u32 }

/// One shared-memory segment. `rss`/`swap` are bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ShmRow {
    pub perm: PermRow, pub size: u64, pub cpid: u32, pub lpid: u32, pub nattch: u64,
    pub atime: i64, pub dtime: i64, pub ctime: i64, pub rss: u64, pub swap: u64,
}

/// One semaphore set.
#[derive(Debug, Clone, Copy, Default)]
pub struct SemRow { pub perm: PermRow, pub nsems: u64, pub otime: i64, pub ctime: i64 }

/// One message queue.
#[derive(Debug, Clone, Copy, Default)]
pub struct MsgRow {
    pub perm: PermRow, pub cbytes: u64, pub qnum: u64, pub lspid: u32, pub lrpid: u32,
    pub stime: i64, pub rtime: i64, pub ctime: i64,
}

impl PermRow {
    /// Snapshot of a sem/msg perm block. # C: O(1)
    pub fn of(p: &super::perm::IpcPerm) -> Self {
        use core::sync::atomic::Ordering::Acquire;
        Self { key: p.key, id: p.id, mode: p.mode.load(Acquire), uid: p.uid.load(Acquire),
               gid: p.gid.load(Acquire), cuid: p.cuid, cgid: p.cgid }
    }
}

/// `/proc/sysvipc/shm` for the reader's IPC namespace. # C: O(segments)
pub fn sysvipc_shm() -> Vec<u8> {
    let rows = crate::ipc_namespace::current_key().map(crate::sysv_shm::proc_rows).unwrap_or_default();
    shm_body(&rows)
}

/// `/proc/sysvipc/sem` for the reader's IPC namespace. # C: O(sets)
pub fn sysvipc_sem() -> Vec<u8> {
    let rows = crate::ipc_namespace::current_key().map(super::sem::model::proc_rows).unwrap_or_default();
    sem_body(&rows)
}

/// `/proc/sysvipc/msg` for the reader's IPC namespace. # C: O(queues)
pub fn sysvipc_msg() -> Vec<u8> {
    let rows = crate::ipc_namespace::current_key().map(super::msg::model::proc_rows).unwrap_or_default();
    msg_body(&rows)
}

/// Times render unsigned (`%10llu`).
fn t(v: i64) -> u64 { v as u64 }

/// # C: O(rows)
pub fn shm_body(rows: &[ShmRow]) -> Vec<u8> {
    let mut s = String::from(SHM_HEADER);
    for r in rows {
        let p = &r.perm;
        let _ = write!(s, "{:>10} {:>10}  {:>4o} {:>21} {:>5} {:>5}  {:>5} {:>5} {:>5} {:>5} {:>5} {:>10} {:>10} {:>10} {:>21} {:>21}\n",
            p.key, p.id, p.mode, r.size, r.cpid, r.lpid, r.nattch, p.uid, p.gid, p.cuid, p.cgid,
            t(r.atime), t(r.dtime), t(r.ctime), r.rss, r.swap);
    }
    s.into_bytes()
}

/// # C: O(rows)
pub fn sem_body(rows: &[SemRow]) -> Vec<u8> {
    let mut s = String::from(SEM_HEADER);
    for r in rows {
        let p = &r.perm;
        let _ = write!(s, "{:>10} {:>10}  {:>4o} {:>10} {:>5} {:>5} {:>5} {:>5} {:>10} {:>10}\n",
            p.key, p.id, p.mode, r.nsems, p.uid, p.gid, p.cuid, p.cgid, t(r.otime), t(r.ctime));
    }
    s.into_bytes()
}

/// # C: O(rows)
pub fn msg_body(rows: &[MsgRow]) -> Vec<u8> {
    let mut s = String::from(MSG_HEADER);
    for r in rows {
        let p = &r.perm;
        let _ = write!(s, "{:>10} {:>10}  {:>4o}  {:>10} {:>10} {:>5} {:>5} {:>5} {:>5} {:>5} {:>5} {:>10} {:>10} {:>10}\n",
            p.key, p.id, p.mode, r.cbytes, r.qnum, r.lspid, r.lrpid, p.uid, p.gid, p.cuid, p.cgid,
            t(r.stime), t(r.rtime), t(r.ctime));
    }
    s.into_bytes()
}

#[cfg(test)]
#[path = "proc_show/tests.rs"]
mod tests;
