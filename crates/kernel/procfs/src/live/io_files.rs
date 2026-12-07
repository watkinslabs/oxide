use alloc::vec::Vec;

use vfs::InodeRef;

const IO_BODY: &[u8] = b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n";

/// `/proc/<pid>/io` (`whole`) or `/proc/<pid>/task/<tid>/io`. # C: O(1)
pub fn io_body_for_task(t: &sched::Task, whole: bool) -> Vec<u8> {
    crate::io_render::render(&crate::io_render::io_for(t, whole))
}

fn self_io_body() -> Vec<u8> {
    match sched::live::current() {
        Some(t) => io_body_for_task(t, true),
        None    => IO_BODY.to_vec(),
    }
}

/// `/proc/self/io` inode. # C: O(1)
pub fn make_proc_self_io() -> InodeRef { crate::dyn_file::make_gen_file(crate::ids::SELF_IO, self_io_body) }
