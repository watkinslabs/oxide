//! Load order of one image section's module (`31p§3`, `nt_load_order`): the
//! process's Unix environment and its HKCU overrides keys, read on the
//! process's own registry connection.

use super::*;
use crate::nt_load_order::{LoadOrder, RegistryOverrides};

/// The overrides keys of the calling process, opened on first use.
struct Keys { transport: Option<Arc<dyn sched::nt_object::NtRegistryTransport>>, app: Option<Option<u64>>, standard: Option<Option<u64>>, app_name: Option<alloc::string::String> }

impl Keys {
    fn open(&self, path: &str) -> Option<u64> {
        let transport = Arc::clone(self.transport.as_ref()?);
        match lookup::open_internal_on(transport, syscall::registry_path::ROOT_CURRENT_USER, NameStr::new(path), KEY_QUERY_VALUE).ok()? {
            Reply::Handle { handle, .. } => Some(handle),
            _ => None,
        }
    }
    fn query(&self, key: Option<u64>, name: &str) -> Option<LoadOrder> {
        let reply = decode_reply(&self.transport.as_ref()?.transact(&frame_query(key?, NameStr::new(name)))?)?;
        let Reply::Value { kind, data } = reply else { return None };
        if kind != registry_wire::REG_SZ && kind != registry_wire::REG_EXPAND_SZ { return None; }
        let units: Vec<u16> = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0).collect();
        Some(crate::nt_load_order::parse(&alloc::string::String::from_utf16_lossy(&units)))
    }
    fn close(&self) {
        for key in [self.app, self.standard].into_iter().flatten().flatten() {
            if let Some(transport) = self.transport.as_ref() { let _ = transport.transact(&frame_key(registry_wire::CLOSE, key)); }
        }
    }
}

impl RegistryOverrides for Keys {
    fn app(&mut self, module: &str) -> Option<LoadOrder> {
        if self.app.is_none() {
            let path = self.app_name.as_ref().map(|app| alloc::format!("{}\\{app}\\DllOverrides", crate::nt_load_order::APP_DEFAULTS_KEY));
            self.app = Some(path.and_then(|path| self.open(&path)));
        }
        self.query(self.app.flatten(), module)
    }
    fn standard(&mut self, module: &str) -> Option<LoadOrder> {
        if self.standard.is_none() { self.standard = Some(self.open(crate::nt_load_order::STANDARD_KEY)); }
        self.query(self.standard.flatten(), module)
    }
}

/// Configured order of the module whose file is `unix_path`, for the calling
/// process; `None` when nothing is configured or the caller is not an NT
/// process. # C: up to six registry exchanges; # Sleeps: yes
pub(crate) fn configured(unix_path: &[u8]) -> Option<LoadOrder> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let windows = core::str::from_utf8(unix_path).ok().and_then(crate::nt_path::render_windows_path)?;
    let system_dir = crate::nt_builtin_image::in_system_directory(windows.as_bytes());
    let env = cur.thread_group.nt_bootstrap()
        .and_then(|bootstrap| syscall::nt_unix_environ::get(&bootstrap.unix_environ, crate::nt_load_order::OVERRIDES_VARIABLE).map(<[u8]>::to_vec))
        .map(|value| crate::nt_load_order::EnvOverrides::parse(&alloc::string::String::from_utf8_lossy(&value)))
        .unwrap_or_default();
    // The application key is named by the main image's file name.
    let app_name = cur.exe_path().map(|path| alloc::string::String::from(crate::nt_load_order::base_name(&path)));
    let mut keys = Keys { transport: current_transport(), app: None, standard: None, app_name };
    let mut nt_path = alloc::string::String::from("\\??\\");
    nt_path.push_str(&windows);
    let order = crate::nt_load_order::configured(&nt_path, system_dir, &env, &mut keys);
    keys.close();
    order
}

/// Whether Image File Execution Options has no key for a process image.
/// The lookup uses the creator's canonical registry endpoint, matching the
/// registry view available to the native process-creation transaction.
/// # C: one registry exchange; # Sleeps: yes
#[cfg(target_arch = "x86_64")]
pub(crate) fn image_key_missing(image_path: &str) -> bool {
    let Some(transport) = current_transport() else { return true };
    let name = crate::nt_load_order::base_name(image_path);
    let path = alloc::format!("Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{name}");
    let Ok(Reply::Handle { handle, .. }) = lookup::open_internal_on(
        Arc::clone(&transport), syscall::registry_path::ROOT_MACHINE, NameStr::new(&path), KEY_QUERY_VALUE) else {
        return true;
    };
    let _ = transport.transact(&frame_key(registry_wire::CLOSE, handle));
    false
}
