//! A process's runtime record (`31e§5`): the module catalog (runtime module
//! and API-set schema), the runtime module's file, the native side and its
//! Unix environment, the Unix library search order and the registry
//! connection. A parentless start reads it from the system layout; a child
//! takes its creator's, with a registry connection of its own.

use alloc::{string::String, sync::Arc, vec::Vec};

pub(crate) struct ProcessRuntime {
    pub catalog: Arc<pe::catalog::ModuleCatalog>,
    pub runtime_file: Option<vfs::FileRef>,
    /// The file the runtime module's bytes are, whose pages its view maps.
    pub runtime_pages: Option<vfs::FileRef>,
    pub bootstrap: Arc<sched::nt_bootstrap::NtBootstrap>,
    pub unixlib: Arc<elf::UnixlibSearch>,
    pub registry: Option<Arc<sched::nt_object::NtRegistryEndpoint>>,
}

impl ProcessRuntime {
    /// The record a child of `creator` runs with: the creator's runtime and
    /// a new connection to its registry service. # Sleeps: yes
    pub(crate) fn inherit(creator: &sched::Task) -> Result<Self, u64> {
        let group = &creator.thread_group;
        let registry = match group.nt_registry_endpoint() {
            Some(endpoint) => Some(crate::nt_registry_connect::for_child(&endpoint)?),
            None => None,
        };
        Ok(Self {
            catalog: group.nt_module_catalog().ok_or_else(|| crate::nt_process_create::refused(b"runtime-catalog"))?,
            runtime_file: group.nt_runtime_file.lock().clone(),
            runtime_pages: group.nt_runtime_pages.lock().clone(),
            bootstrap: group.nt_bootstrap().ok_or_else(|| crate::nt_process_create::refused(b"runtime-bootstrap"))?,
            unixlib: group.nt_unixlib_search().ok_or_else(|| crate::nt_process_create::refused(b"runtime-unixlib"))?,
            registry,
        })
    }

    /// The record of a parentless start: the runtime and schema modules from
    /// the system folder, the native side from its fixed path, the Unix
    /// library search order, and the account's registry endpoint. A missing
    /// endpoint leaves the process without a registry (`31ac§3`).
    /// # Sleeps: yes
    pub(crate) fn from_layout(cur: &sched::Task, unix_environ: Vec<u8>) -> Result<Self, i64> {
        let enoexec = || -(syscall::errno::Errno::Enoexec.as_i32() as i64);
        let mut catalog = pe::catalog::ModuleCatalog::new();
        let (mut runtime_file, mut runtime_pages) = (None, None);
        for name in [winlayout::RUNTIME_MODULE, winlayout::SCHEMA_MODULE] {
            let (bytes, file, pages) = system_module(name).ok_or_else(|| refused(name))?;
            if name == winlayout::RUNTIME_MODULE { runtime_file = Some(file); runtime_pages = Some(pages); }
            catalog.add(name.as_bytes(), &bytes).map_err(|_| refused(name))?;
        }
        let host = vfs::read_abs(winlayout::NT_HOST).map_err(|_| refused(winlayout::NT_HOST))?;
        let library_dirs: Vec<&[u8]> = core::iter::once(winlayout::UNIXLIB_DIR).chain(winlayout::SYSTEM_LIBRARY_DIRS)
            .filter(|dir| vfs::resolve_abs(dir).is_ok_and(|inode| inode.file_type() == vfs::FileType::Directory))
            .map(str::as_bytes).collect();
        let unixlib = elf::UnixlibSearch::new(winlayout::UNIXLIB_DIR.as_bytes(), &library_dirs).map_err(|_| enoexec())?;
        Ok(Self {
            catalog: Arc::new(catalog), runtime_file, runtime_pages,
            bootstrap: Arc::new(sched::nt_bootstrap::NtBootstrap { image: host.into_boxed_slice(), unix_environ: unix_environ.into_boxed_slice() }),
            unixlib: Arc::new(unixlib), registry: account_registry(cur),
        })
    }

    /// Publish this record on the process it was built for. # C: O(1)
    pub(crate) fn install(self, group: &sched::thread_group::ThreadGroup) {
        *group.nt_runtime_file.lock() = self.runtime_file;
        *group.nt_runtime_pages.lock() = self.runtime_pages;
        group.set_nt_module_catalog(self.catalog);
        group.set_nt_unixlib_search(Some(self.unixlib));
        group.set_nt_bootstrap(Some(self.bootstrap));
        group.set_nt_registry_endpoint(self.registry);
    }
}

/// One system-folder module's image bytes, as an image section over the file
/// lays them out (`nt_section_image`'s builtin rule), its open file, and the
/// file the bytes are.
fn system_module(name: &str) -> Option<(Vec<u8>, vfs::FileRef, vfs::FileRef)> {
    let mut path = String::from(winlayout::SYSTEM32);
    path.push('/');
    path.push_str(name);
    let vp = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, crate::nt_path::windows_lookup_flags()).ok()?;
    let file = crate::execve_common::image_file(&vp).ok()?;
    let bytes = crate::pathresolve::read_exec_inode(vp.inode()).ok()?;
    let unixlib = elf::UnixlibSearch::new(winlayout::UNIXLIB_DIR.as_bytes(), &[]).ok()?;
    let (bytes, pages) = crate::nt_image_section::select_image_bytes(bytes, &file, path.as_bytes(), Some(&unixlib), false).ok()?;
    Some((bytes, file, pages))
}

/// Connect the registry endpoint of the caller's account (`winlayout`). A
/// service that is not listening leaves the process without a registry.
/// # Sleeps: yes
fn account_registry(cur: &sched::Task) -> Option<Arc<sched::nt_object::NtRegistryEndpoint>> {
    // The token's user is the effective uid of the starting task.
    let uid = cur.security.creds.euid.load(core::sync::atomic::Ordering::Acquire);
    let mut buf = [0u8; 64];
    let len = winlayout::account_registry_socket(uid, &mut buf);
    let service = buf[..len].to_vec();
    let file = crate::nt_registry_connect::connect_service(&service).ok()?;
    Some(Arc::new(sched::nt_object::NtRegistryEndpoint::new(file, service)))
}

fn refused(what: &str) -> i64 {
    klog::write_raw(b"[WINDOWS-PE-REFUSED] stage=runtime-layout path=");
    klog::write_raw(what.as_bytes());
    klog::write_raw(b"\n");
    -(syscall::errno::Errno::Enoexec.as_i32() as i64)
}
