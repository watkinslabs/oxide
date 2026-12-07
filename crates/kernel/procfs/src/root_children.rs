//! Static registry-backed children held directly by the `/proc` root.

use alloc::collections::BTreeMap;
use alloc::string::String;
use vfs::InodeRef;

/// Insert the registry directories that `/proc` must expose in its own child
/// map. A registry-only directory resolves by name but is absent from readdir.
/// # C: O(1)
pub(crate) fn insert(children: &mut BTreeMap<String, InodeRef>) {
    use alloc::string::ToString;

    let reg = crate::reg::proc_reg();
    reg.ensure_dir_path("sys");
    reg.ensure_dir_path("net");
    children.insert("sys".to_string(), alloc::sync::Arc::clone(&reg.lookup_path("sys").unwrap()));
    children.insert("net".to_string(), alloc::sync::Arc::clone(&reg.lookup_path("net").unwrap()));
    // `/proc/sysvipc` exists wherever its file bindings are built.
    #[cfg(any(target_os = "oxide-kernel", test))]
    {
        reg.ensure_dir_path(crate::sysvipc::DIR);
        children.insert(crate::sysvipc::DIR.to_string(),
                        alloc::sync::Arc::clone(&reg.lookup_path(crate::sysvipc::DIR).unwrap()));
    }
    children.insert("fs".to_string(), alloc::sync::Arc::clone(&crate::fs_dir::proc_fs_inode()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_root_holds_every_registry_backed_static_directory() {
        let mut children = BTreeMap::new();
        insert(&mut children);

        assert_eq!(children.keys().map(String::as_str).collect::<alloc::vec::Vec<_>>(),
                   ["fs", "net", "sys", "sysvipc"]);
    }
}

#[cfg(test)]
mod sysvipc_tests {
    /// `/proc/sysvipc/{shm,sem,msg}` resolve through the registry and are
    /// world-readable generator files whose first line is the census header.
    #[test]
    fn sysvipc_files_resolve_and_read_their_headers() {
        crate::sysvipc::register();
        let reg = crate::reg::proc_reg();
        for (name, header) in [("shm", ipc::sysv::proc_show::SHM_HEADER),
                               ("sem", ipc::sysv::proc_show::SEM_HEADER),
                               ("msg", ipc::sysv::proc_show::MSG_HEADER)] {
            let inode = reg.lookup_path(&alloc::format!("sysvipc/{name}")).expect("registered");
            assert_eq!(inode.i_mode() & 0o777, 0o444, "{name} is world readable");
            let file = vfs::File::new(alloc::sync::Arc::clone(&inode),
                vfs::Dentry::new_root(alloc::sync::Arc::clone(&inode)), vfs::OpenFlags::O_RDONLY);
            file.open_hook().unwrap();
            let mut buf = alloc::vec![0u8; 4096];
            let n = file.read(&mut buf).unwrap();
            assert!(buf[..n].starts_with(header.as_bytes()), "{name} starts with its header");
        }
    }
}
