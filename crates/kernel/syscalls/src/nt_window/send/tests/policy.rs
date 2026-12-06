use super::*;
#[test]
fn timeout_flags_and_deadline_follow_the_client_record(){
    assert_eq!(timeout_wait(0,0,100),Wait::default(),"zero waits without a deadline");
    assert_eq!(timeout_wait(0,u32::MAX,100).deadline_ns,0,"INFINITE waits without a deadline");
    assert_eq!(timeout_wait(0,5,100).deadline_ns,100+5_000_000);
    assert_eq!(timeout_wait(0,0x8000_0000,100).deadline_ns,100,"a negative timeout counts as zero milliseconds");
    let wait=timeout_wait(SMTO_BLOCK|SMTO_ABORTIFHUNG,1,0);
    assert!(wait.block&&wait.abort_if_hung&&wait.deadline_ns!=0);
}
#[test]
fn broadcast_targets_and_messages(){
    assert!(is_broadcast(HWND_BROADCAST)&&is_broadcast(HWND_TOPMOST)&&!is_broadcast(0xfffe));
    assert!(broadcastable(0x001a)&&broadcastable(0xc123)&&!broadcastable(0x0400)&&!broadcastable(0xbfff));
    assert!(broadcast_reaches(0)&&broadcast_reaches(0x8000_0000)&&broadcast_reaches(0xc000_0000)&&!broadcast_reaches(0x4000_0000));
}
