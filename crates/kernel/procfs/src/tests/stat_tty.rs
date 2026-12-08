//! `/proc/<pid>/stat` fields 7 (`tty_nr`) and 8 (`tpgid`). A shutdown
//! broadcast follows SIGTERM with SIGHUP only to processes whose `tty_nr` is
//! nonzero, so a shell holding a terminal (it ignores SIGTERM) must report one.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use sched::{SchedClass, Task};
use vfs::{default_file_ops, default_inode_ops, mk_mode, Devt, FileType, InodeBuilder};

/// Serial line `ttyS0`: major 4, minor 64.
const SERIAL_MAJOR: u32 = 4;
const SERIAL0_MINOR: u32 = 64;
/// `new_encode_dev(4:64)`: minor low byte | major << 8.
const SERIAL0_TTY_NR: &str = "1088";
const TTY_PERM: u16 = 0o620;
const TTY_INO: u64 = 9_001;

fn fields(tid: u32) -> Vec<String> {
    let body = String::from_utf8(crate::pid_stat::body(tid, true)).expect("ASCII stat");
    body.split_whitespace().map(String::from).collect()
}

#[test]
fn stat_reports_the_controlling_terminal_device() {
    let _g = super::registry_guard();
    sched::registry::clear_for_tests();
    let task = Arc::new(Task::new(930, "sh", SchedClass::Normal { weight: 1024 }));
    sched::registry::insert(&task);
    let f = fields(task.tid);
    assert_eq!((f[6].as_str(), f[7].as_str()), ("0", "-1"), "no terminal: tty_nr 0, tpgid -1");
    let tty = InodeBuilder::new(TTY_INO, mk_mode(FileType::CharDev, TTY_PERM), default_inode_ops(), default_file_ops())
        .rdev(Devt::new(SERIAL_MAJOR, SERIAL0_MINOR).raw()).build();
    task.set_ctty(Some(tty));
    let f = fields(task.tid);
    assert_eq!(f[6], SERIAL0_TTY_NR, "tty_nr is the terminal's encoded device number");
    assert_eq!(f.len(), 52, "field count unchanged");
    task.set_ctty(None);
    assert_eq!(fields(task.tid)[6], "0");
    sched::registry::clear_for_tests();
}
