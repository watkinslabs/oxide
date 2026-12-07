// `/proc/sysvipc/{shm,sem,msg}` — world-readable generator files rendered per
// read for the reader's IPC namespace. The bodies belong to the ipc crate
// (`ipc::sysv::proc_show`); this module only binds them.
#![cfg(any(target_os = "oxide-kernel", test))]

use vfs::InodeRef;

use crate::dyn_file::make_gen_file;

/// `/proc/sysvipc` directory name.
pub const DIR: &str = "sysvipc";

/// The three files, with their paths and generators.
pub fn files() -> [(&'static str, InodeRef); 3] {
    [
        ("/proc/sysvipc/shm", make_gen_file(crate::ids::SYSVIPC_SHM, ipc::sysv::proc_show::sysvipc_shm)),
        ("/proc/sysvipc/sem", make_gen_file(crate::ids::SYSVIPC_SEM, ipc::sysv::proc_show::sysvipc_sem)),
        ("/proc/sysvipc/msg", make_gen_file(crate::ids::SYSVIPC_MSG, ipc::sysv::proc_show::sysvipc_msg)),
    ]
}

/// Register the files under `/proc/sysvipc`. # C: O(1)
pub fn register() {
    for (path, inode) in files() { crate::reg::register(path, inode); }
}
