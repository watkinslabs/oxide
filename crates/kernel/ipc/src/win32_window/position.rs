//! Canonical position transaction; window vector order is bottom-to-top.
use super::*;
#[path="position/damage.rs"]mod damage;
const NOREDRAW:u32=0x0008;
const NOACTIVATE:u32=0x0010;
const FRAMECHANGED:u32=0x0020;
const HIDEWINDOW:u32=0x0080;
const NOCOPYBITS:u32=0x0100;
use super::styles::{WS_CHILD, WS_POPUP, WS_MINIMIZE, WS_MAXIMIZE, WS_EX_TOPMOST};
const NOCLIENTSIZE:u32=0x0800;
const NOCLIENTMOVE:u32=0x1000;
const STATECHANGED:u32=0x8000;
const SIZE_RESTORED:u64=0;
const SIZE_MINIMIZED:u64=1;
const SIZE_MAXIMIZED:u64=2;
const WM_CHILDACTIVATE:u32=0x0022;

/// Whether `r` is in the sibling set named by `parent` and `message`. # C: O(1)
fn in_set(r:&WindowRecord,parent:Option<WindowId>,message:bool)->bool { r.parent==parent&&(parent.is_some()||r.message_only==message) }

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
        let record=self.get(id)?;Some(record.class_atom.and_then(|atom|self.classes.iter().find(|c|c.atom==atom)).map_or(0,|c|c.style))
    }
    /// Popup ownership is distinct from child parentage; reject cycles before mutation. # C: O(windows²)
    pub fn set_popup_owner(&mut self,id:WindowId,owner:Option<WindowId>)->Result<(),WindowError> {
        let record=self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.style&(WS_CHILD|WS_POPUP)==WS_CHILD{return Err(WindowError::InvalidParent);}
        let mut cursor=owner;
        for _ in 0..=self.windows.len(){
            let Some(next)=cursor else{break;};
            let r=self.get(next).ok_or(WindowError::NoSuchWindow)?;
            if r.style&(WS_CHILD|WS_POPUP)==WS_CHILD{return Err(WindowError::InvalidParent);}
            cursor=r.owner;
        }
        self.set_window_owner(id,owner).map(|_|()).map_err(|error|if error==WindowError::InvalidParameter{WindowError::InvalidParent}else{error})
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
    /// Enumerate canonical siblings bottom-to-top; no secondary order registry. # C: O(windows)
    /// `None` names the desktop's top-level windows; message-only windows are
    /// never among them.
    pub fn position_siblings(&self,parent:Option<WindowId>)->Vec<WindowId> {
        self.windows.iter().filter_map(|(id,r)|in_set(r,parent,false).then_some(*id)).collect()
    }
    /// The sibling set `id` belongs to, bottom-to-top, itself included. # C: O(windows)
    pub fn sibling_set_of(&self,id:WindowId)->Vec<WindowId> {
        let Some(record)=self.get(id) else {return Vec::new();};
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
    pub fn apply_position(&mut self,tid:u64,p:WindowPosition)->Result<(),WindowError> {
        self.apply_position_preserving(tid,p,None)
    }
    /// Apply caller-computed NCCALCSIZE destination/source preservation without losing pending damage.
    /// # C: O(windows² + queues + region operations); # Sleeps: no
    pub fn apply_position_preserving(&mut self,tid:u64,p:WindowPosition,valid:Option<[WindowRect;2]>)->Result<(),WindowError> {
        let id=p.window;
        let record=self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.owner_tid!=tid {return Err(WindowError::WrongThread);}
        let old=self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let width=p.rect.right.checked_sub(p.rect.left).filter(|v|*v>=0).ok_or(WindowError::InvalidParent)?;
        let height=p.rect.bottom.checked_sub(p.rect.top).filter(|v|*v>=0).ok_or(WindowError::InvalidParent)?;
        if let Some(client)=p.client {
            if client.right.checked_sub(client.left).filter(|n|*n>=0).is_none()
                ||client.bottom.checked_sub(client.top).filter(|n|*n>=0).is_none() {return Err(WindowError::InvalidParent);}
        }
        if let Some(PositionOrder::After(after))=p.order {
            let sibling=self.get(after).ok_or(WindowError::NoSuchWindow)?;
            if sibling.parent!=record.parent {return Err(WindowError::InvalidParent);}
        }
        let resized=(old.right as i64-old.left as i64,old.bottom as i64-old.top as i64)!=(width as i64,height as i64);
        let visible=p.visible.unwrap_or(record.is_visible());
        let child=record.style&(WS_CHILD|WS_POPUP)==WS_CHILD;
        let activate=p.flags&(NOACTIVATE|HIDEWINDOW)==0&&record.style&WS_MINIMIZE==0;
        // A move carries the client rectangle with it: the nonclient insets do
        // not change, so a request that names no client rectangle offsets the
        // stored one by the same delta. Leaving it at the old position makes
        // the window rectangle and the client rectangle name different spaces,
        // and every later child invalidation crops to nothing against them.
        let delta=(p.rect.left.checked_sub(old.left).ok_or(WindowError::InvalidParent)?,
            p.rect.top.checked_sub(old.top).ok_or(WindowError::InvalidParent)?);
        let carried=match record.client_rect { Some(c)=>Some(offset_rect(c,delta).ok_or(WindowError::InvalidParent)?), None=>None };
        let client=p.client.or(carried).unwrap_or(p.rect);
        // The client changed only if it did not follow the window's own move.
        let followed=match carried { Some(c)=>c, None=>offset_rect(old,delta).ok_or(WindowError::InvalidParent)? };
        let repaint=p.flags&NOREDRAW==0&&visible&&width>0&&height>0&&client.right>client.left&&client.bottom>client.top
            &&(resized||client!=followed||p.flags&FRAMECHANGED!=0||!record.is_visible()||p.flags&NOCOPYBITS!=0);
        let damage=if repaint{Some(self.position_damage(id,p,valid)?)}else{None};
        if repaint&&!self.dirty.iter().any(|(window,_)|*window==id){self.dirty.try_reserve(1).map_err(|_|WindowError::NoMemory)?;}
        // WM_PAINT is synthesized from the dirty set and takes no queue slot:
        // only the posted WM_CHILDACTIVATE needs room.
        let messages=usize::from(activate&&child);
        self.check_message_capacity(id,messages)?;
        // Activation can notify both old/new thread queues and their top-level windows.
        // Admission covers that complete bounded batch before any position mutation.
        if activate&&!child||!visible&&self.active==Some(id) {
            let bound=self.windows.len().checked_mul(2).and_then(|n|n.checked_add(8)).ok_or(WindowError::QueueFull)?;
            for (owner,_) in &self.queues {
                let needed=bound+if *owner==tid {messages}else{0};
                if !self.queue_has_capacity(*owner,needed) {return Err(WindowError::QueueFull);}
            }
        }
        let exposure=if p.flags&NOREDRAW==0 {Some(self.visible_snapshot(id)?)}else{None};
        if let Some(order)=p.order {self.position_reorder(id,record.parent,order)?;}
        self.set_rect(id,p.rect)?;
        let target=&mut self.windows.iter_mut().find(|(window,_)|*window==id).ok_or(WindowError::NoSuchWindow)?.1;
        if visible {target.style|=WS_VISIBLE;}else{target.style&=!WS_VISIBLE;}
        if let Some(client)=p.client {target.client_rect=Some(client);}
        if let Some(damage)=damage{
            let before=self.paint_obligations(id);
            if let Some(index)=self.dirty.iter().position(|(window,_)|*window==id){
                if damage.pending(){self.dirty[index].1=damage;}else{self.dirty.remove(index);}
            }else if damage.pending(){self.dirty.push((id,damage));}
            self.note_paint_change(id,before);
        }
        // Committed geometry stands even if exposure cannot allocate.
        if let Some(old)=exposure {let _=self.expose_window(id,&old,true);}
        if activate {
            if child {self.post_to_window(id,WinMessage {hwnd:Some(id),message:WM_CHILDACTIVATE,wparam:0,lparam:0})?;}
            else {self.compositor_focus(id,true)?;}
        }else if !visible&&self.active==Some(id) {self.compositor_focus(id,false)?;}
        Ok(())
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
    /// Tests change visibility the way a show does: through the position
    /// commit, size, position, stack and activation kept. Answers the
    /// previous visibility. # C: as `apply_position`
    pub(crate) fn show(&mut self,tid:u64,id:WindowId,visible:bool)->Result<bool,WindowError> {
        let previous=self.get(id).ok_or(WindowError::NoSuchWindow)?.is_visible();
        let rect=self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let flags=0x0001|0x0002|0x0004|NOACTIVATE|if visible{0x0040}else{HIDEWINDOW};
        self.apply_position(tid,WindowPosition{window:id,rect,client:None,order:None,visible:Some(visible),flags})?;
        Ok(previous)
    }
}
