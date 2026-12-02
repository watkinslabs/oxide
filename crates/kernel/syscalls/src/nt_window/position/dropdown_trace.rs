//! Bounded drop-down diagnostics: one boot names where a keyboard-opened
//! drop-down list stops - the key reaching its target, the focus the dialog
//! mnemonic set, the list's show or hide, its capture, and any geometry that
//! repeats. Each category owns its budget, so a repeating one cannot starve
//! the others; past its budget a category reports every 128th event with its
//! running count.
use core::sync::atomic::{AtomicU32,Ordering};
use ipc::win32_window::WindowRect;

const FULL:u32=48;
const SAMPLE:u32=128;
static INPUT:AtomicU32=AtomicU32::new(0);
static VISIBILITY:AtomicU32=AtomicU32::new(0);
static SIZE:AtomicU32=AtomicU32::new(0);
const INPUT_LIMIT:u32=128;
const SWP_NOSIZE:u32=0x1;
const SWP_SHOWWINDOW:u32=0x40;
const SWP_HIDEWINDOW:u32=0x80;
const VK_MENU:u64=0x12;
const VK_UP:u64=0x26;
const VK_DOWN:u64=0x28;
const VK_F4:u64=0x73;
const WM_SYSCHAR:u32=0x106;

/// Full lines up to `FULL`, then one per `SAMPLE`; answers the event ordinal to print. # C: O(1)
fn sampled(counter:&AtomicU32)->Option<u32>{
    let n=counter.fetch_add(1,Ordering::Relaxed);
    (n<FULL||(n-FULL)%SAMPLE==SAMPLE-1).then_some(n)
}
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn line(kind:&'static [u8],n:u32,hwnd:u64,a:u64,b:u64,c:u64){
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-DROPDOWN] ");klog::write_raw(kind);
        klog::write_raw(b" n=");klog::write_hex_u64(n as u64);
        klog::write_raw(b" hwnd=");klog::write_hex_u64(hwnd);
        klog::write_raw(b" a=");klog::write_hex_u64(a);
        klog::write_raw(b" b=");klog::write_hex_u64(b);
        klog::write_raw(b" c=");klog::write_hex_u64(c);
        klog::write_raw(b"\n");
    }
}
fn input(kind:&'static [u8],hwnd:u64,a:u64,b:u64,c:u64){
    let n=INPUT.fetch_add(1,Ordering::Relaxed);
    if n<INPUT_LIMIT{line(kind,n,hwnd,a,b,c);}
}

/// A queued key transition the drop-down keys depend on: a=message, b=vkey, c=lParam|posted<<63. # C: O(1)
pub(crate) fn key(target:u64,message:u32,vkey:u64,lparam:u64,posted:bool){
    if matches!(vkey,VK_MENU|VK_UP|VK_DOWN|VK_F4)||message&!1==0x104{input(b"key",target,message as u64,vkey,lparam|(posted as u64)<<63);}
}
/// A system character, which drives dialog mnemonics: a=unit. It arms the
/// walk trace, which records the dialog's mnemonic search that follows.
/// # C: O(1)
pub(crate) fn sys_char(target:u64,message:u32,unit:u64){
    if message!=WM_SYSCHAR{return;}
    input(b"syschar",target,unit,0,0);
    WALK.store(WALK_LINES,Ordering::Relaxed);
}
static WALK:AtomicU32=AtomicU32::new(0);
const WALK_LINES:u32=160;
/// While armed by a system character: one window-relation query
/// (a=relationship, c=answer) or message call (a=message, b=lParam, c=result).
/// # C: O(1)
pub(crate) fn walk(kind:&'static [u8],hwnd:u64,a:u64,b:u64,c:u64){
    let left=WALK.load(Ordering::Relaxed);
    if left==0||WALK.compare_exchange(left,left-1,Ordering::Relaxed,Ordering::Relaxed).is_err(){return;}
    line(kind,WALK_LINES-left,hwnd,a,b,c);
}
/// NtUserSetFocus: a=previous focus answered (0 = refused). # C: O(1)
pub(crate) fn focus(hwnd:u64,previous:u64){input(b"focus",hwnd,previous,0,0);}
/// NtUserSetCapture: a=previous capture, b=1 when accepted. # C: O(1)
pub(crate) fn capture(hwnd:u64,answer:Option<u64>){input(b"capture",hwnd,answer.unwrap_or(0),answer.is_some() as u64,0);}
/// NtUserReleaseCapture: a=1 when accepted. # C: O(1)
pub(crate) fn release_capture(done:bool){input(b"release-capture",0,done as u64,0,0);}

/// A position request that shows or hides its window: a=flags|display<<32,
/// b=left|top<<32, c=right|bottom<<32; step names request or commit. # C: O(1)
pub(crate) fn show(step:&'static [u8],hwnd:u64,flags:u32,display:bool,rect:WindowRect){
    if flags&(SWP_SHOWWINDOW|SWP_HIDEWINDOW)==0{return;}
    if let Some(n)=sampled(&VISIBILITY){line(step,n,hwnd,flags as u64|(display as u64)<<32,pack(rect.left,rect.top),pack(rect.right,rect.bottom));}
}
/// A position request that changes its window's size: a=flags|display<<32,
/// b=old width|height<<32, c=new width|height<<32. # C: O(1)
pub(crate) fn resize(hwnd:u64,flags:u32,display:bool,old:WindowRect,next:WindowRect){
    if flags&SWP_NOSIZE!=0{return;}
    let (ow,oh)=(old.right.wrapping_sub(old.left),old.bottom.wrapping_sub(old.top));
    let (nw,nh)=(next.right.wrapping_sub(next.left),next.bottom.wrapping_sub(next.top));
    if (ow,oh)==(nw,nh){return;}
    if let Some(n)=sampled(&SIZE){line(b"resize",n,hwnd,flags as u64|(display as u64)<<32,pack(ow,oh),pack(nw,nh));}
}
fn pack(low:i32,high:i32)->u64{(low as u32 as u64)|((high as u32 as u64)<<32)}
