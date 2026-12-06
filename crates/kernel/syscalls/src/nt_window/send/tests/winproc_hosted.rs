// Hosted window-procedure boundary: the real marshalling, a recorded procedure.
#![allow(dead_code)]
#[path="../../winproc/uapi.rs"]pub mod uapi;
#[path="../../winproc/memory.rs"]pub mod memory;
#[path="../../winproc/size.rs"]pub mod size;
#[path="../../winproc/pack.rs"]pub mod pack;
#[path="../../winproc/result.rs"]pub mod result;
#[path="../../winproc/cross.rs"]pub mod cross;
/// Each thread's client memory: disjoint regions, any access outside one faults.
pub struct UserMemory;
thread_local!{pub static REGIONS:std::cell::RefCell<Vec<(u64,Vec<u8>)>>=const{std::cell::RefCell::new(Vec::new())};}
fn region<R>(address:u64,len:usize,f:impl FnOnce(&mut [u8])->R)->Option<R>{REGIONS.with(|regions|{
    regions.borrow_mut().iter_mut().find_map(|(base,bytes)|{let start=address.checked_sub(*base)? as usize;bytes.get_mut(start..start.checked_add(len)?)}).map(f)})}
impl memory::Memory for UserMemory {
    fn read(&mut self,address:u64,out:&mut [u8])->bool{region(address,out.len(),|bytes|out.copy_from_slice(bytes)).is_some()}
    fn write(&mut self,address:u64,input:&[u8])->bool{region(address,input.len(),|bytes|bytes.copy_from_slice(input)).is_some()}
}
// The receiving procedure of another process's packed send: it is handed
// the packed record, and `PACKED_REPLY` is what it writes into its copy.
thread_local!{pub static PACKED_REPLY:std::cell::RefCell<Vec<u8>>=const{std::cell::RefCell::new(Vec::new())};}
pub static PACKED:std::sync::Mutex<Vec<(u64,u64,u32,Vec<u8>,bool)>>=std::sync::Mutex::new(Vec::new());
pub fn call_packed(hwnd:u64,msg:u32,wparam:u64,packed:&[u8],reply_size:usize,_extra:Option<&[u8]>,ansi:bool)->(u64,Vec<u8>){
    crate::GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));
    let tid=crate::live::current().unwrap().tid;
    PACKED.lock().unwrap().push((tid,hwnd,msg,packed.to_vec(),ansi));
    let mut reply=packed.to_vec();
    PACKED_REPLY.with(|text|{let text=text.borrow();reply[..text.len()].copy_from_slice(&text);});
    let body=crate::PROC.with(|p|p.borrow_mut().take());
    let result=body.map_or(0,|mut body|{let result=body(msg);crate::PROC.with(|p|*p.borrow_mut()=Some(body));result});
    let _=wparam;reply.truncate(reply_size);(result,reply)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum MessageType{Unicode,OtherProcess}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum CharMapping{SendMessage,RecvMessage}
pub enum LParam<'a>{Value(u64),Kernel(&'a mut [u8])}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct CallKind{pub message:MessageType,pub same_thread:bool,pub mapping:CharMapping,pub ansi_dst:bool}
/// The window procedure runs on the calling thread with no GUI lock held.
pub fn call_window_proc(hwnd:u64,msg:u32,wparam:u64,lparam:LParam<'_>,how:CallKind)->u64{
    crate::GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));
    let lparam=match lparam{LParam::Value(lparam)=>lparam,LParam::Kernel(record)=>{crate::RECORDS.lock().unwrap().push(record.to_vec());crate::KERNEL_RECORD}};
    let tid=crate::live::current().unwrap().tid;
    crate::CALLS.lock().unwrap().push((tid,hwnd,msg as u64,wparam,lparam));crate::KINDS.lock().unwrap().push(how);
    let body=crate::PROC.with(|p|p.borrow_mut().take());
    let Some(mut body)=body else{return 0;};
    let result=body(msg);
    crate::PROC.with(|p|{let mut p=p.borrow_mut();if p.is_none(){*p=Some(body);}});result
}

