//! Map acceptance and retained-frame replay share the backend's ordered X connection.
use super::{Backend,BackendError,ffi};
impl Backend {
    /// `first_frame::may_map` against this window's current record. # C: O(log N_windows)
    pub(super) fn mappable(&self,hwnd:u32)->bool{
        self.windows.get(&hwnd).is_some_and(|w|crate::first_frame::may_map(w.parent==self.root,w.requested_visible,w.width,w.height,
            w.surface.as_ref().is_some_and(|s|!s.areas().is_empty())))
    }
    /// A shown top level's first frame maps it; the caller puts that frame
    /// on the window next, in the same request stream. # C: O(log N_windows)
    pub(super) fn map_first_frame(&mut self,hwnd:u32)->Result<(),BackendError>{
        self.map_paint(hwnd)?;
        let Some(window)=self.windows.get(&hwnd) else{return Ok(());};
        super::trace::request(hwnd,window.xid,"map",format_args!("first-frame"));
        self.stamp_map_user_time(hwnd);
        // SAFETY: map_first_frame passes the live backend connection and an XID it created.
        unsafe{ffi::xcb_map_window(self.conn,window.xid);}
        Ok(())
    }
    pub(super) fn show(&mut self,hwnd:u32)->Result<(),BackendError>{
        let window=self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        window.requested_visible=true;
        if window.width==0||window.height==0{return Ok(());}
        // A top level with nothing presented is mapped by its first frame.
        if !self.mappable(hwnd){let xid=self.windows.get(&hwnd).map_or(0,|w|w.xid);super::trace::request(hwnd,xid,"map-deferred",format_args!(""));return Ok(());}
        self.map_paint(hwnd)?;
        let window=self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        super::trace::request(hwnd,window.xid,"map",format_args!(""));
        self.stamp_map_user_time(hwnd);
        let error=unsafe{ffi::xcb_request_check(self.conn,ffi::xcb_map_window_checked(self.conn,window.xid))};
        if !error.is_null(){unsafe{libc::free(error as *mut _);}return Err(BackendError::X11);}
        // Rendering into an unmapped window does not retain its server pixels.
        // Replay before acknowledgement; a WM-delayed map still repaints on Expose.
        let window=self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if let Some(surface)=window.surface.as_ref().filter(|s|s.width==window.width&&s.height==window.height){
            for area in surface.areas(){self.repaint(hwnd,*area)?;}
        }
        Ok(())
    }
}
