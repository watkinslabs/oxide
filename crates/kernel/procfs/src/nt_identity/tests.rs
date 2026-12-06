use super::*;
use alloc::sync::Arc;

fn task(tid: u32) -> Arc<sched::Task> { Arc::new(sched::Task::new(tid, "nt-identity", sched::SchedClass::Normal { weight: 1024 })) }

#[test]
fn a_linux_task_reports_its_personality_and_no_nt_ids() {
    let body = render(of_task(&task(0x1867_0001)));
    let text = core::str::from_utf8(&body).unwrap();
    assert!(text.starts_with("Personality:\tlinux\nNtProcessId:\t0\nNtThreadId:\t0\n"), "{text}");
    assert!(text.contains(&alloc::format!("KernelRelease:\t{}\n", syscall::uts::UTS_RELEASE)));
}

#[test]
fn an_nt_task_reports_its_client_ids_not_its_linux_ids() {
    let t = task(0x1867_0002);
    t.set_nt_personality(true);
    let tid = sched::nt_cid::assign_thread(&t);
    let pid = sched::nt_cid::process_id(&t.thread_group);
    let id = of_task(&t);
    assert_eq!(id, NtIdentity { nt: true, process_id: pid, thread_id: tid });
    assert_ne!(id.process_id, id.thread_id);
    let text = alloc::string::String::from_utf8(render(id)).unwrap();
    assert!(text.contains(&alloc::format!("Personality:\tnt\nNtProcessId:\t{pid}\nNtThreadId:\t{tid}\n")), "{text}");
}
