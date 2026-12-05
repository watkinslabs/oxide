//! Registry layer of a parentless process's environment (`31e§5`), read on
//! the registry connection the new process will own, as the caller's token.

use super::*;
use crate::nt_process_start::environment::{RegistrySource, RegistryValue};

/// Registry view over one endpoint. # Sleeps: yes
pub(crate) struct EndpointSource(Arc<dyn sched::nt_object::NtRegistryTransport>);

impl EndpointSource {
    /// # C: O(1)
    pub(crate) fn new(endpoint: &Arc<sched::nt_object::NtRegistryEndpoint>) -> Self {
        Self(Arc::new(KernelRegistryTransport(Arc::clone(endpoint))))
    }
}

impl RegistrySource for EndpointSource {
    fn values(&mut self, root: u8, key: &str) -> Option<Vec<RegistryValue>> {
        let reply = lookup::open_internal_on(Arc::clone(&self.0), root, NameStr::new(key), KEY_QUERY_VALUE).ok()?;
        let Reply::Handle { handle, .. } = reply else { return None; };
        let values = match decode_reply(&self.0.transact(&frame_key(registry_wire::ENUM_VALUES, handle))?) {
            Some(Reply::Values(values)) => Some(values.into_iter().map(|(name, kind, data)| RegistryValue { name: name.to_string_lossy(), kind, data }).collect()),
            _ => None,
        };
        let _ = self.0.transact(&frame_key(registry_wire::CLOSE, handle));
        values
    }
}
