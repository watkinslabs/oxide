//! Canonical control geometry serialized into the drawing callback record.
use ipc::win32_gdi::ScrollLayout;
use ipc::win32_window::{WindowRect, SB_CTL};
use ipc::win32_window::scroll_track::{self as track, ScrollHit, TrackingInfo};
use super::proc_abi::*;

/// What one tracking draw names; absent, the process tracker's own record.
#[derive(Copy, Clone)]
pub(crate) struct Tracked { pub hit: ScrollHit, pub info: TrackingInfo, pub moving: bool }

/// # C: O(processes + windows² + scrollbar layout)
pub(super) fn record(hwnd:u64,dc:u64,arrows:bool,interior:bool,tracked:Option<Tracked>)->Option<[u8;DRAW_BYTES]>{
    let geometry=super::control_geometry::for_current(hwnd)?;
    let rect=geometry.rect;
    if !geometry.drawable||rect.left>=rect.right||rect.top>=rect.bottom{return None;}
    let size_box=geometry.style&(SBS_SIZEBOX|SBS_SIZEGRIP)!=0;
    let vertical=!size_box&&geometry.style&SBS_VERT!=0;
    let tracker=geometry.tracker;
    let Tracked{hit,info,moving}=tracked.unwrap_or(Tracked{hit:tracker.info.hit,info:tracker.info,moving:tracker.moving_thumb});
    let mut layout=if size_box{ScrollLayout{arrow_size:0,thumb_pos:0,thumb_size:0}}else{geometry.layout};
    let bar=track::BarGeometry{rect:WindowRect{left:rect.left,top:rect.top,right:rect.right,bottom:rect.bottom},vertical,
        arrow_size:layout.arrow_size,thumb_pos:layout.thumb_pos,thumb_size:layout.thumb_size};
    if !size_box{layout.thumb_pos=track::drawn_thumb_pos(&bar,info,moving,geometry.window,SB_CTL);}
    Some(draw_record(hwnd,dc,rect,layout,geometry.flags,vertical,arrows,interior,(hit,info)))
}
