//! Map acceptance and retained-frame replay share the backend's ordered X connection.
use super::{Backend,BackendError,ffi};
impl Backend {
    /// `first_frame::may_map` against this window's current record. # C: O(log N_windows)
    /// A placed client surface's rectangle counts as drawn: its pixels are
    /// the window's (`31gb§2`). # C: O(areas + surfaces)
    pub(super) fn mappable(&self,hwnd:u32)->bool{
        self.windows.get(&hwnd).is_some_and(|w|{
            let mut owned=crate::coverage::Coverage::default();
            if let Some(s)=w.surface.as_ref().filter(|s|(s.width,s.height)==(w.width,w.height)){for area in s.areas(){owned.cover(*area);}}
            for rect in self.client_surface_cover(hwnd){owned.cover(rect);}
            let whole=super::Rect{left:0,top:0,right:w.width as i32,bottom:w.height as i32};
            crate::first_frame::may_map(w.parent==self.root,w.requested_visible,w.width,w.height,
                crate::first_frame::complete(!owned.is_empty(),owned.holds(whole),w.committed))
        })
    }
    /// The one place a window is mapped: its map-time background is prepared,
    /// the map requested, and everything retained for it and its visible
    /// descendants replayed, because rendering into an unmapped window does
    /// not retain its server pixels. A manager-delayed map still repaints on
    /// Expose. # C: O(subtree pixels + windows^2)
    pub(super) fn map_now(&mut self,hwnd:u32)->Result<(),BackendError>{
        self.map_paint(hwnd)?;
        let window=self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        super::trace::request(hwnd,window.xid,"map",format_args!(""));
        self.stamp_map_user_time(hwnd);
        // SAFETY: map_now passes the live backend connection and an XID it created; the checked error is freed once.
        let error=unsafe{ffi::xcb_request_check(self.conn,ffi::xcb_map_window_checked(self.conn,window.xid))};
        if !error.is_null(){unsafe{libc::free(error as *mut _);}return Err(BackendError::X11);}
        let window=self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        let whole=super::Rect{left:0,top:0,right:window.width as i32,bottom:window.height as i32};
        if window.parent==self.root{return self.replay_subtree(hwnd,whole);}
        if let Some(surface)=window.surface.as_ref().filter(|s|s.width==window.width&&s.height==window.height){
            for area in surface.areas(){self.repaint(hwnd,*area)?;}
        }
        Ok(())
    }
    /// The kernel ended the paint burst: what the surface holds is the whole
    /// window, and a top level waiting for that is mapped. # C: O(subtree pixels)
    pub(super) fn commit(&mut self,hwnd:u32)->Result<(),BackendError>{
        let was_mappable=self.mappable(hwnd);
        self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?.committed=true;
        if !was_mappable&&self.mappable(hwnd){self.map_now(hwnd)?;}
        Ok(())
    }
    pub(super) fn show(&mut self,hwnd:u32)->Result<(),BackendError>{
        let window=self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        window.requested_visible=true;
        if window.width==0||window.height==0{return Ok(());}
        // A top level without a complete picture is mapped when it has one.
        if !self.mappable(hwnd){let xid=self.windows.get(&hwnd).map_or(0,|w|w.xid);super::trace::request(hwnd,xid,"map-deferred",format_args!(""));return Ok(());}
        self.map_now(hwnd)
    }
}
