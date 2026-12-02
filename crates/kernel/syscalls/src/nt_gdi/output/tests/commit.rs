//! The flush owner ends a paint burst with a commit per window that sent
//! output during it; a display that shows a window only when whole maps on it.
use super::*;
use syscall::nt_compositor::Opcode;

#[test]
fn only_the_idle_pass_commits_and_each_window_once_after_its_frames(){
    let mut pump=OutputPump::default();
    for hwnd in [7,9,7]{pump.sent(hwnd);}
    let mut published=std::vec::Vec::new();
    // A busy flush is a burst still being painted: nothing is committed and
    // the windows stay owed.
    let owed=commit_owed(false,pump.take_owed(),|_|true,|record|{published.push(record);true});
    assert!(published.is_empty());assert_eq!(owed,[7,9]);
    pump.restore_owed(owed);
    let refused=commit_owed(true,pump.take_owed(),|_|true,|record|{published.push(record);true});
    assert!(refused.is_empty());
    let committed:std::vec::Vec<(Opcode,u64,usize)>=published.iter().map(|r|(r.header.opcode,r.header.hwnd,r.payload.len())).collect();
    assert_eq!(committed,[(Opcode::Commit,7,0),(Opcode::Commit,9,0)]);
    assert!(pump.take_owed().is_empty(),"a committed burst owes nothing");
}

#[test]
fn a_destroyed_window_owes_nothing_and_a_refused_commit_stays_owed(){
    let mut pump=OutputPump::default();
    for hwnd in [3,4,5]{pump.sent(hwnd);}
    let refused=commit_owed(true,pump.take_owed(),|hwnd|hwnd!=4,|record|record.header.hwnd!=5);
    assert_eq!(refused,[5]);
    pump.restore_owed(refused);
    assert_eq!(pump.take_owed(),[5]);
}
