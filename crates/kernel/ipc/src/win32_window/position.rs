//! Canonical position transaction; window vector order is bottom-to-top.
use super::*;
use super::styles::{WS_CHILD, WS_POPUP, WS_MINIMIZE, WS_MAXIMIZE, WS_EX_TOPMOST};
const NOCLIENTSIZE:u32=0x0800;
const NOCLIENTMOVE:u32=0x1000;
const STATECHANGED:u32=0x8000;
const SIZE_RESTORED:u64=0;
const SIZE_MINIMIZED:u64=1;
const SIZE_MAXIMIZED:u64=2;

/// Whether `r` is in the sibling set named by `parent` and `message`; the
/// desktop's two roots parent the top-level and message-only sets and are in
/// neither. # C: O(1)
fn in_set(r:&WindowRecord,parent:Option<WindowId>,message:bool)->bool { r.parent==parent&&(parent.is_some()||r.message_only==message&&!r.is_root()) }

/// Translate one rectangle, answering nothing on overflow. # C: O(1)
fn offset_rect(r:WindowRect,delta:(i32,i32))->Option<WindowRect> {
    Some(WindowRect { left:r.left.checked_add(delta.0)?, top:r.top.checked_add(delta.1)?,
        right:r.right.checked_add(delta.0)?, bottom:r.bottom.checked_add(delta.1)? })
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PositionOrder { Top,Bottom,Topmost,NotTopmost,After(WindowId) }
#[derive(Clone,Copy,Debug)]
pub struct WindowPosition {
    pub window:WindowId,pub rect:WindowRect,pub client:Option<WindowRect>,
    pub order:Option<PositionOrder>,pub visible:Option<bool>,pub flags:u32,
}

impl WindowManager {
    /// Read class flags from the canonical class identity; unclassified HWNDs have zero flags. # C: O(windows + classes)
    pub fn position_class_style(&self,id:WindowId)->Option<u32>{
        self.get(id)?;Some(self.window_class(id).map_or(0,|c|c.style))
    }
    /// Creation-time ownership of a top-level window. A child named as owner
    /// stands for its top-level ancestor: the walk climbs parents while the
    /// window is an effective child whose parent is not the desktop. The
    /// desktop as owner means no owner. A child window is never owned; cycles
    /// are refused before mutation. # C: O(windows²)
    pub fn set_popup_owner(&mut self,id:WindowId,owner:Option<WindowId>)->Result<(),WindowError> {
        let record=self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.style&(WS_CHILD|WS_POPUP)==WS_CHILD{return Err(WindowError::InvalidParent);}
        let owner=match owner {
            Some(owner) if self.get(owner).ok_or(WindowError::NoSuchWindow)?.is_root()=>None,
            Some(owner)=>Some(self.top_level_owner(owner)?), None=>None };
        self.set_window_owner(id,owner).map(|_|()).map_err(|error|if error==WindowError::InvalidParameter{WindowError::InvalidParent}else{error})
    }
    /// The window that owns on behalf of `owner`. # C: O(windows²)
    fn top_level_owner(&self,mut owner:WindowId)->Result<WindowId,WindowError> {
        for _ in 0..=self.windows.len(){
            let r=self.get(owner).ok_or(WindowError::NoSuchWindow)?;
            if r.style&(WS_CHILD|WS_POPUP)!=WS_CHILD{return Ok(owner);}
            match r.parent { Some(parent) if !self.get(parent).is_some_and(|p|p.is_root())=>owner=parent, _=>return Ok(owner) }
        }
        Err(WindowError::InvalidParent)
    }
    /// The owner link itself: refused when `id` is in the new owner's own
    /// owner chain. Answers the previous owner. # C: O(windows²)
    pub fn set_window_owner(&mut self,id:WindowId,owner:Option<WindowId>)->Result<Option<WindowId>,WindowError> {
        self.get(id).ok_or(WindowError::NoSuchWindow)?;
        let mut cursor=owner;
        for _ in 0..=self.windows.len(){
            let Some(next)=cursor else{break;};if next==id{return Err(WindowError::InvalidParameter);}
            cursor=self.get(next).ok_or(WindowError::NoSuchWindow)?.owner;
        }
        if cursor.is_some(){return Err(WindowError::InvalidParameter);}
        let entry=&mut self.windows.iter_mut().find(|(window,_)|*window==id).ok_or(WindowError::NoSuchWindow)?.1;
        Ok(core::mem::replace(&mut entry.owner,owner))
    }
    /// Windows `owner` owns as its destruction finds them, top-to-bottom:
    /// those of thread `tid`, destroyed first, and those of other threads,
    /// whose owner link is cleared instead. # C: O(windows)
    pub fn owned_for_destroy(&self,owner:WindowId,tid:u64)->(Vec<WindowId>,Vec<WindowId>) {
        let (mut mine,mut other)=(Vec::new(),Vec::new());
        for (id,r) in self.windows.iter().rev() {
            if r.owner!=Some(owner)||*id==owner {continue;}
            if r.owner_tid==tid {mine.push(*id);} else {other.push(*id);}
        }
        (mine,other)
    }
    /// Enumerate canonical siblings bottom-to-top; no secondary order registry. # C: O(windows)
    /// `None` names the desktop's top-level windows; message-only windows are
    /// never among them.
    pub fn position_siblings(&self,parent:Option<WindowId>)->Vec<WindowId> {
        self.windows.iter().filter_map(|(id,r)|in_set(r,parent,false).then_some(*id)).collect()
    }
    /// The sibling set `id` belongs to, bottom-to-top, itself included. # C: O(windows)
    pub fn sibling_set_of(&self,id:WindowId)->Vec<WindowId> {
        let Some(record)=self.get(id) else {return Vec::new();};
        if record.is_root() {return alloc::vec![id];}
        let (parent,message)=(record.parent,record.message_only);
        self.windows.iter().filter_map(|(id,r)|in_set(r,parent,message).then_some(*id)).collect()
    }
    /// Message-only windows, bottom-to-top. # C: O(windows)
    pub fn message_windows(&self)->Vec<WindowId> {
        self.windows.iter().filter_map(|(id,r)|in_set(r,None,true).then_some(*id)).collect()
    }
    /// Apply admitted state and notification changes under the canonical owner's exclusive lock.
    /// Callback-capable callers deliver WINDOWPOSCHANGED themselves after publication.
    /// # C: O(windows² + queues); # Sleeps: no
    /// The preserved bits are the reference default: the client extent both
    /// rectangles share, anchored top-left.
    pub fn apply_position(&mut self,tid:u64,p:WindowPosition)->Result<(),WindowError> {
        self.commit_position(tid,p,None)
    }
    /// Apply caller-computed NCCALCSIZE destination/source preservation without losing pending damage.
    /// Absent `valid` preserves no bits. # C: O(windows² + queues + region operations); # Sleeps: no
    pub fn apply_position_preserving(&mut self,tid:u64,p:WindowPosition,valid:Option<[WindowRect;2]>)->Result<(),WindowError> {
        self.commit_position(tid,p,Some(valid.map(|[destination,_]|destination)))
    }
    /// `valid` absent derives the default preserved destination. # C: as `apply_position_preserving`
    fn commit_position(&mut self,tid:u64,p:WindowPosition,valid:Option<Option<WindowRect>>)->Result<(),WindowError> {
        let id=p.window;
        let record=self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.owner_tid!=tid {return Err(WindowError::WrongThread);}
        let old=self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        p.rect.right.checked_sub(p.rect.left).filter(|v|*v>=0).ok_or(WindowError::InvalidParent)?;
        p.rect.bottom.checked_sub(p.rect.top).filter(|v|*v>=0).ok_or(WindowError::InvalidParent)?;
        if let Some(client)=p.client {
            if client.right.checked_sub(client.left).filter(|n|*n>=0).is_none()
                ||client.bottom.checked_sub(client.top).filter(|n|*n>=0).is_none() {return Err(WindowError::InvalidParent);}
        }
        if let Some(PositionOrder::After(after))=p.order {
            let sibling=self.get(after).ok_or(WindowError::NoSuchWindow)?;
            if sibling.parent!=record.parent {return Err(WindowError::InvalidParent);}
        }
        let visible=p.visible.unwrap_or(record.is_visible());
        // A move carries the client rectangle with it: the nonclient insets do
        // not change, so a request that names no client rectangle offsets the
        // stored one by the same delta.
        let delta=(p.rect.left.checked_sub(old.left).ok_or(WindowError::InvalidParent)?,
            p.rect.top.checked_sub(old.top).ok_or(WindowError::InvalidParent)?);
        let old_client=record.client_rect.unwrap_or(old);
        let carried=match record.client_rect { Some(c)=>Some(offset_rect(c,delta).ok_or(WindowError::InvalidParent)?), None=>None };
        let client=p.client.or(carried).unwrap_or(p.rect);
        let valid=match valid { Some(given)=>given, None=>expose::default_valid(old_client,client,p.flags) };
        let exposure=self.position_snapshot(id,p.visible==Some(true))?;
        if let Some(order)=p.order {self.position_reorder(id,record.parent,order)?;}
        self.set_rect(id,p.rect)?;
        let target=&mut self.windows.iter_mut().find(|(window,_)|*window==id).ok_or(WindowError::NoSuchWindow)?.1;
        if visible {target.style|=WS_VISIBLE;}else{target.style&=!WS_VISIBLE;}
        if let Some(client)=p.client {target.client_rect=Some(client);}
        // Committed geometry stands even if exposure cannot allocate.
        let _=self.position_redraw(id,exposure,p.flags,valid);
        Ok(())
    }
    /// The z-order a new window takes once its client area is computed: a
    /// child below its siblings, so creation order is GW_CHILD/GW_HWNDNEXT
    /// order (dialog tab and mnemonic walks); any other window on top.
    /// # C: O(windows^2) via owned-popup ordering
    pub fn link_created(&mut self,id:WindowId)->Result<(),WindowError> {
        let record=self.get(id).ok_or(WindowError::NoSuchWindow)?;
        let order=if record.style&WS_CHILD!=0 {PositionOrder::Bottom} else {PositionOrder::Top};
        self.position_reorder(id,record.parent,order)
    }
    fn position_reorder(&mut self,id:WindowId,parent:Option<WindowId>,order:PositionOrder)->Result<(),WindowError> {
        if order==PositionOrder::After(id) {return Ok(());}
        if order==PositionOrder::NotTopmost&&self.get(id).is_some_and(|r|r.ex_style&WS_EX_TOPMOST==0){return Ok(());}
        let index=self.windows.iter().position(|(window,_)|*window==id).ok_or(WindowError::NoSuchWindow)?;
        let message=self.windows[index].1.message_only;
        let mut item=self.windows.remove(index);
        match order {
            PositionOrder::Topmost=>item.1.ex_style|=WS_EX_TOPMOST,
            PositionOrder::Bottom|PositionOrder::NotTopmost=>item.1.ex_style&=!WS_EX_TOPMOST,
            PositionOrder::After(after)=>{
                if self.get(after).is_some_and(|r|r.ex_style&WS_EX_TOPMOST==0) {item.1.ex_style&=!WS_EX_TOPMOST;}
                else {
                    let below=self.windows.iter().position(|(window,_)|*window==after)
                        .and_then(|index|self.windows[..index].iter().rev().find(|(_,r)|in_set(r,parent,message)));
                    if below.is_some_and(|(_,r)|r.ex_style&WS_EX_TOPMOST!=0){item.1.ex_style|=WS_EX_TOPMOST;}
                }
            }
            PositionOrder::Top=>{}
        }
        let slot=match order {
            PositionOrder::After(after)=>self.windows.iter().position(|(window,_)|*window==after).unwrap_or(index.min(self.windows.len())),
            PositionOrder::Bottom=>self.windows.iter().position(|(_,r)|in_set(r,parent,message)).unwrap_or(self.windows.len()),
            _=>{
                let topmost=item.1.ex_style&WS_EX_TOPMOST!=0;
                if !topmost {self.windows.iter().position(|(_,r)|in_set(r,parent,message)&&r.ex_style&WS_EX_TOPMOST!=0)
                    .unwrap_or_else(||self.windows.iter().rposition(|(_,r)|in_set(r,parent,message)).map_or(self.windows.len(),|n|n+1))}
                else {self.windows.iter().rposition(|(_,r)|in_set(r,parent,message)).map_or(self.windows.len(),|n|n+1)}
            }
        };
        self.windows.insert(slot,item);
        self.position_owned_order();Ok(())
    }
    fn position_owned_order(&mut self) {
        // Visit upper popups first so lifting a group retains its internal sibling order.
        let ids:Vec<_>=self.windows.iter().rev().map(|(id,_)|*id).collect();
        for _ in 0..self.windows.len(){
            let mut changed=false;
            for id in &ids {
                let Some(record)=self.get(*id)else{continue;};let Some(owner)=record.owner else{continue;};
                let Some(oi)=self.windows.iter().position(|(id,_)|*id==owner)else{continue;};
                let Some(wi)=self.windows.iter().position(|(candidate,_)|candidate==id)else{continue;};
                if wi<=oi {
                    let mut item=self.windows.remove(wi);let index=self.windows.iter().position(|(id,_)|*id==owner).unwrap();
                    if self.windows[index].1.ex_style&WS_EX_TOPMOST!=0{item.1.ex_style|=WS_EX_TOPMOST;}
                    self.windows.insert(index+1,item);changed=true;
                }
            }
            if !changed{break;}
        }
    }
}

#[cfg(test)]
#[path="tests/position.rs"]
mod tests;

/// The `WM_SIZE`/`WM_MOVE` pair one window is told its client geometry with:
/// the client rectangle in its parent's coordinates and the `SIZE_*` kind.
/// Sent, never posted: by window creation, by the first show of a window
/// still owed its size, and by the default `WM_WINDOWPOSCHANGED`.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct SizeMessages { pub size_wparam:u64, pub size_lparam:i64, pub move_lparam:i64 }

impl SizeMessages {
    /// Which of the pair a committed position's `SWP_*` flags call for:
    /// (`WM_MOVE`, `WM_SIZE`). # C: O(1)
    pub const fn for_flags(flags:u32)->(bool,bool) {
        (flags&NOCLIENTMOVE==0, flags&NOCLIENTSIZE==0||flags&STATECHANGED!=0)
    }
}

impl WindowManager {
    /// Client geometry one window reports through `WM_SIZE`/`WM_MOVE`. A
    /// minimized window reports `SIZE_MINIMIZED` with no extent. # C: O(N_windows)
    pub fn size_messages(&self, id: WindowId) -> Option<SizeMessages> {
        let record = self.get(id)?;
        let client = self.client_rect_raw(id)?;
        let move_lparam = mouse_lparam(client.left, client.top);
        if record.style & WS_MINIMIZE != 0 { return Some(SizeMessages { size_wparam: SIZE_MINIMIZED, size_lparam: 0, move_lparam }); }
        let size_wparam = if record.style & WS_MAXIMIZE != 0 { SIZE_MAXIMIZED } else { SIZE_RESTORED };
        let size_lparam = mouse_lparam(client.right.saturating_sub(client.left), client.bottom.saturating_sub(client.top));
        Some(SizeMessages { size_wparam, size_lparam, move_lparam })
    }
    /// Mark a new window as owed its size until its first show: an overlapped
    /// window (neither child nor popup) learns its size there, every other
    /// window from creation itself. Answers whether the mark was set.
    /// # C: O(N_windows)
    pub fn mark_need_size(&mut self, id: WindowId) -> bool {
        let Some((_, target)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return false; };
        target.need_size = target.style & (WS_CHILD | WS_POPUP) == 0;
        target.need_size
    }
    /// Take the owed-size mark; true exactly once after `mark_need_size` set it.
    /// # C: O(N_windows)
    pub fn take_need_size(&mut self, id: WindowId) -> bool {
        let Some((_, target)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return false; };
        core::mem::replace(&mut target.need_size, false)
    }
}

#[cfg(test)]
impl WindowManager {
    const NOACTIVATE:u32=0x0010;
    const HIDEWINDOW:u32=0x0080;
    /// Tests change visibility the way a show does: through the position
    /// commit, size, position, stack and activation kept. Answers the
    /// previous visibility. # C: as `apply_position`
    pub(crate) fn show(&mut self,tid:u64,id:WindowId,visible:bool)->Result<bool,WindowError> {
        let previous=self.get(id).ok_or(WindowError::NoSuchWindow)?.is_visible();
        let rect=self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let flags=0x0001|0x0002|0x0004|Self::NOACTIVATE|if visible{0x0040}else{Self::HIDEWINDOW};
        self.apply_position(tid,WindowPosition{window:id,rect,client:None,order:None,visible:Some(visible),flags})?;
        Ok(previous)
    }
}
