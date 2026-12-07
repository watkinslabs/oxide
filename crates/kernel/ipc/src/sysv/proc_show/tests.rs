// Expected bodies were read from a running Linux `/proc/sysvipc/*` for the same
// objects (segment key 42 mode 0640 4096 bytes one page touched; set key 43
// three semaphores; queue key -5 holding one 7-byte message), so the column
// widths, the double spaces and the octal mode are checked byte for byte.

use super::*;

const NOW: i64 = 1796616307;

fn perm(key: i32, id: i32, mode: u32) -> PermRow {
    PermRow { key, id, mode, uid: 1000, gid: 1000, cuid: 1000, cgid: 1000 }
}

#[test]
fn shm_line_matches_linux() {
    let body = shm_body(&[ShmRow {
        perm: perm(42, 2490413, 0o640), size: 4096, cpid: 431772, lpid: 431772, nattch: 1,
        atime: NOW, dtime: 0, ctime: NOW, rss: 4096, swap: 0,
    }]);
    assert_eq!(core::str::from_utf8(&body).unwrap(), concat!(
        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
        "        42    2490413   640                  4096 431772 431772      1  1000  1000  1000  1000 1796616307          0 1796616307                  4096                     0\n"));
}

#[test]
fn sem_line_matches_linux() {
    let body = sem_body(&[SemRow { perm: perm(43, 32815, 0o600), nsems: 3, otime: 0, ctime: NOW }]);
    assert_eq!(core::str::from_utf8(&body).unwrap(), concat!(
        "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
        "        43      32815   600          3  1000  1000  1000  1000          0 1796616307\n"));
}

#[test]
fn msg_line_matches_linux() {
    let body = msg_body(&[MsgRow {
        perm: perm(-5, 32789, 0o660), cbytes: 7, qnum: 1, lspid: 431772, lrpid: 0,
        stime: NOW, rtime: 0, ctime: NOW,
    }]);
    assert_eq!(core::str::from_utf8(&body).unwrap(), concat!(
        "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
        "        -5      32789   660           7          1 431772     0  1000  1000  1000  1000 1796616307          0 1796616307\n"));
}

/// An empty namespace still reads the header line.
#[test]
fn empty_namespace_is_header_only() {
    assert_eq!(shm_body(&[]), SHM_HEADER.as_bytes());
    assert_eq!(sem_body(&[]), SEM_HEADER.as_bytes());
    assert_eq!(msg_body(&[]), MSG_HEADER.as_bytes());
}
