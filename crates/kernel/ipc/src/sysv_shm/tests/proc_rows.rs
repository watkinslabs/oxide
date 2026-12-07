// `/proc/sysvipc/shm` reads the live registry: a created segment appears with
// its key, size and mode, and an `IPC_RMID` while attached keeps the row with
// the private key and the `SHM_DEST` bit in the mode.
use super::*;

#[test]
fn created_segment_is_listed_with_key_size_and_mode() {
    let _shm = crate::sysv_shm::test_claim::claim_shm();
    let id = shmget(0x51, 3 * 4096, IPC_CREAT | 0o640, cred(10, 20, &[], false));
    assert!(id > 0);
    let body = alloc::string::String::from_utf8(crate::sysv::proc_show::sysvipc_shm()).unwrap();
    let mut lines = body.lines();
    assert!(lines.next().unwrap().trim_start().starts_with("key      shmid perms"));
    let row: Vec<&str> = lines.find(|l| l.split_whitespace().nth(1) == Some(&*alloc::format!("{id}")))
        .expect("segment row").split_whitespace().collect();
    assert_eq!(&row[..4], ["81", &*alloc::format!("{id}"), "640", "12288"]);
    assert_eq!(row[4], "77", "cpid");
    assert_eq!(row[7..11], ["10", "20", "10", "20"], "uid gid cuid cgid");
}

#[test]
fn removed_while_attached_row_shows_private_key_and_dest() {
    let _shm = crate::sysv_shm::test_claim::claim_shm();
    let obj = backing();
    let made = obj.clone();
    let id = shmget_with_backing_cred(0x52, 4096, IPC_CREAT | 0o600, 77, cred(0, 0, &[], true),
        move |_| Ok(made)) as i32;
    assert!(id > 0);
    shm_vma_open(&obj);
    assert_eq!(sys_shmctl(&syscall::SyscallArgs { a0: id as u64, a1: 0, ..Default::default() }), 0);
    let body = alloc::string::String::from_utf8(crate::sysv::proc_show::sysvipc_shm()).unwrap();
    let row: Vec<&str> = body.lines().find(|l| l.split_whitespace().nth(1) == Some(&*alloc::format!("{id}")))
        .expect("doomed segment still listed").split_whitespace().collect();
    assert_eq!(row[0], "0", "IPC_RMID makes the key private");
    assert_eq!(row[2], "1600", "SHM_DEST shows in the mode");
    assert_eq!(row[6], "1", "nattch");
}
