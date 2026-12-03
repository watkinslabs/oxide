use super::*;
use ipc::win32_gdi::{GdiManager,Rect};
use syscall::nt_compositor::{self as wire,Damage,Header,Opcode,FRAME_HEADER_BYTES,HEADER_LEN};
use crate::nt_compositor::Queue;

const HWND:u32=0xa00001;
const BODY:u32=0x00336699;
const TITLE:u32=0x00cc8800;
const TITLE_ROWS:i32=20;
/// Window extents a live resize reported, in order, while the desktop was
/// still drawing the first of them (measured on a Puzzles window).
const SIZES:[(i32,i32);18]=[(383,396),(393,401),(407,406),(433,418),(441,421),(461,429),(472,433),(479,436),(504,444),
    (531,454),(535,456),(538,458),(540,459),(550,464),(562,470),(568,473),(574,476),(590,483)];

/// One pump pass for the window, as the process flush runs it.
fn flush(g:&mut GdiManager,q:&mut Queue,dc:u32,supersede:bool){
    let withdrawn=if supersede{q.withdraw_frames(u64::from(HWND))}else{None};
    let (token,record)=capture_replacing(g,HWND,dc,withdrawn).unwrap().expect("painted output is pending");
    q.enqueue_unawaited(record).unwrap();assert!(g.finish_output(token,true));
}

/// The application's answer to one size: its client paint, then the caption.
fn paint(g:&mut GdiManager,dc:u32,(w,h):(i32,i32)){
    g.resize_dc(dc,w,h).unwrap();
    g.fill_rect(dc,Rect{left:0,top:0,right:w,bottom:h},BODY).unwrap();
}

fn resize_burst(supersede:bool)->(Queue,Vec<Vec<u8>>){
    let mut g=GdiManager::new();let dc=g.acquire_window_dc(HWND,353,372).unwrap();let mut q=Queue::new();
    paint(&mut g,dc,(353,372));flush(&mut g,&mut q,dc,supersede);
    // The desktop has this frame and is slow to finish with it.
    let (first,_)=q.take_send().unwrap();
    for size in SIZES{
        paint(&mut g,dc,size);flush(&mut g,&mut q,dc,supersede);
        g.fill_rect(dc,Rect{left:0,top:0,right:size.0,bottom:TITLE_ROWS},TITLE).unwrap();flush(&mut g,&mut q,dc,supersede);
    }
    let mut unsent=Vec::new();while let Some((_,bytes))=q.take_send(){unsent.push(bytes);}
    assert!(q.sent(first).is_ok(),"a frame already handed to the socket is never taken back");
    (q,unsent)
}

fn pixel(payload:&[u8],x:usize,y:usize)->u32{
    let stride=wire::u32_at(payload,8).unwrap() as usize;
    wire::u32_at(payload,FRAME_HEADER_BYTES+y*stride+x*4).unwrap()&0x00ff_ffff
}

#[test]
fn a_live_resize_while_the_desktop_drains_leaves_one_frame_of_the_latest_size(){
    // Measured: every intermediate size reached the desktop, two frames each,
    // ever further behind the window, and the final size never arrived before
    // the window closed. The desktop is owed the window's pixels, not their history.
    let (_,unsent)=resize_burst(true);
    assert_eq!(unsent.len(),1,"one frame waits for the socket per window");
    let header=Header::decode(&unsent[0][..HEADER_LEN]).unwrap();assert_eq!((header.opcode,header.hwnd),(Opcode::Frame,u64::from(HWND)));
    let payload=&unsent[0][HEADER_LEN..];
    assert_eq!((wire::u32_at(payload,0).unwrap(),wire::u32_at(payload,4).unwrap()),(590,483),"the latest extent");
    assert_eq!(Damage::decode(&payload[16..32]).unwrap(),Damage{left:0,top:0,right:590,bottom:483},
        "covers everything the frames it replaced would have");
    assert_eq!(pixel(payload,589,0),TITLE);assert_eq!(pixel(payload,589,482),BODY);
}

#[test]
fn without_supersession_the_queue_is_the_resize_history(){
    // Positive control for the test above: the same burst, appended.
    let (_,unsent)=resize_burst(false);
    assert_eq!(unsent.len(),SIZES.len()*2);
}

#[test]
fn withdrawal_leaves_other_windows_frames_in_place(){
    let mut g=GdiManager::new();let dc=g.acquire_window_dc(HWND,4,4).unwrap();let other=g.acquire_window_dc(9,4,4).unwrap();
    let mut q=Queue::new();
    g.fill_rect(dc,Rect{left:0,top:0,right:1,bottom:1},BODY).unwrap();flush(&mut g,&mut q,dc,true);
    g.fill_rect(other,Rect{left:0,top:0,right:4,bottom:4},BODY).unwrap();
    let (token,record)=capture_replacing(&mut g,9,other,None).unwrap().unwrap();q.enqueue_unawaited(record).unwrap();assert!(g.finish_output(token,true));
    g.fill_rect(dc,Rect{left:3,top:3,right:4,bottom:4},TITLE).unwrap();flush(&mut g,&mut q,dc,true);
    let order:Vec<_>=core::iter::from_fn(||q.take_send()).map(|(_,bytes)|{
        let payload=&bytes[HEADER_LEN..];(Header::decode(&bytes[..HEADER_LEN]).unwrap().hwnd,Damage::decode(&payload[16..32]).unwrap())}).collect();
    assert_eq!(order,[(9,Damage{left:0,top:0,right:4,bottom:4}),(u64::from(HWND),Damage{left:0,top:0,right:4,bottom:4})],
        "the other window's frame stays; the replacement carries both partial damages");
}
