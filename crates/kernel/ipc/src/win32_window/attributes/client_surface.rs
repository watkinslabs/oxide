//! Client surfaces bound to a window (`31gb§2`): native display windows a
//! Vulkan WSI presents into, each placed by the display over the window's
//! client area. The window record is their one owner; destruction forgets
//! them with the other attributes.
use super::*;

/// Surfaces one window may hold at once; one per live `VkSurfaceKHR`.
pub const MAX_CLIENT_SURFACES: usize = 8;

/// Why a binding change was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClientSurfaceError {
    NoSuchWindow,
    /// Zero is no display window.
    NullSurface,
    /// The display window is already bound, to this or another window.
    InUse,
    /// The window holds no such surface.
    Unbound,
    /// The window holds `MAX_CLIENT_SURFACES` already.
    Limit,
    NoMemory,
}

impl WindowManager {
    /// Bind display window `xid` to window `id`. # C: O(N_windows * MAX_CLIENT_SURFACES)
    pub fn bind_client_surface(&mut self, id: WindowId, xid: u32) -> Result<(), ClientSurfaceError> {
        if xid == 0 { return Err(ClientSurfaceError::NullSurface); }
        self.get(id).ok_or(ClientSurfaceError::NoSuchWindow)?;
        if self.attributes.iter().any(|(_, entry)| entry.client_surfaces.contains(&xid)) { return Err(ClientSurfaceError::InUse); }
        let entry = self.attributes_mut(id).map_err(|_| ClientSurfaceError::NoMemory)?;
        if entry.client_surfaces.len() >= MAX_CLIENT_SURFACES { return Err(ClientSurfaceError::Limit); }
        entry.client_surfaces.try_reserve(1).map_err(|_| ClientSurfaceError::NoMemory)?;
        entry.client_surfaces.push(xid);
        Ok(())
    }

    /// Release display window `xid` from window `id`. # C: O(N_windows)
    pub fn unbind_client_surface(&mut self, id: WindowId, xid: u32) -> Result<(), ClientSurfaceError> {
        self.get(id).ok_or(ClientSurfaceError::NoSuchWindow)?;
        let Some(entry) = self.attributes.iter_mut().find(|(window, _)| *window == id).map(|(_, entry)| entry) else {
            return Err(ClientSurfaceError::Unbound);
        };
        let index = entry.client_surfaces.iter().position(|bound| *bound == xid).ok_or(ClientSurfaceError::Unbound)?;
        entry.client_surfaces.remove(index);
        Ok(())
    }

    /// Display windows bound to window `id`, in binding order. # C: O(N_windows)
    pub fn client_surfaces(&self, id: WindowId) -> &[u32] {
        self.attributes(id).map_or(&[], |entry| entry.client_surfaces.as_slice())
    }

    /// Where the window's client area lies in the window's own coordinates:
    /// the rectangle a bound surface covers. # C: O(N_windows)
    pub fn client_surface_rect(&self, id: WindowId) -> Option<WindowRect> {
        let (window, client) = (self.rect(id)?, self.client_rect_raw(id)?);
        let (left, top) = super::super::nonclient_create::client_origin(window, client);
        let width = client.right.checked_sub(client.left)?.max(0);
        let height = client.bottom.checked_sub(client.top)?.max(0);
        Some(WindowRect { left, top, right: left.checked_add(width)?, bottom: top.checked_add(height)? })
    }
}
