//! Executable selection on the mounted root for the boot PID 1 task.

/// Desktop images provide /init; other roots may install only the distro executable.
const FALLBACKS: &[&[u8]] = &[b"/init", b"/lib/systemd/systemd", b"/sbin/init"];

pub(crate) fn select<'a, T>(requested: Option<&'a [u8]>, mut lookup: impl FnMut(&[u8]) -> Option<T>)
    -> Option<(&'a [u8], T)>
{
    requested.into_iter().chain(FALLBACKS.iter().copied())
        .find_map(|path| lookup(path).map(|image| (path, image)))
}

/// Select and read the configured PID 1 executable or the first available fallback.
/// # C: O(path resolution + executable size) per candidate
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn from_rootfs() -> Option<(&'static [u8], &'static [u8])> {
    select(cmdline::init_path(), lookup_blob_by_path)
}

/// Read a boot executable through the mounted namespace. PID 1 and its script
/// interpreter retain their image bytes for the lifetime of the boot loader.
/// # C: O(path resolution + executable size)
#[cfg(target_os = "oxide-kernel")]
pub fn lookup_blob_by_path(path: &[u8]) -> Option<&'static [u8]> {
    let bytes = vfs::read_abs(core::str::from_utf8(path).ok()?).ok()?;
    Some(alloc::boxed::Box::leak(bytes.into_boxed_slice()))
}
