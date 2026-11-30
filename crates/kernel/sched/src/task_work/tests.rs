use super::*;
use crate::SchedClass;
use std::sync::{Barrier, Mutex, Weak};

fn task(tid: u32) -> Arc<Task> {
    Arc::new(Task::new(tid, "task-work", SchedClass::Normal { weight: 1024 }))
}

struct Record {
    owner: Weak<Task>,
    events: Arc<Mutex<std::vec::Vec<u8>>>,
    id: u8,
    requeue: bool,
}

impl Callback for Record {
    fn run(self: Arc<Self>, task: &Task, token: TaskWork) {
        let owner = self.owner.upgrade().unwrap();
        assert!(core::ptr::eq(task, owner.as_ref()));
        self.events.lock().unwrap().push(self.id);
        if self.requeue {
            let next = Arc::new(Record {
                owner: self.owner.clone(), events: self.events.clone(), id: 3, requeue: false,
            });
            assert!(add(&owner, token, next).is_ok());
        }
    }
}

fn record(owner: &Arc<Task>, events: &Arc<Mutex<std::vec::Vec<u8>>>, id: u8) -> Arc<Record> {
    Arc::new(Record { owner: Arc::downgrade(owner), events: events.clone(), id, requeue: id == 2 })
}

#[test]
fn owner_runs_detached_lifo_then_requeued_work_without_clearing_worker_wakeup() {
    let owner = task(23001);
    let events = Arc::new(Mutex::new(std::vec::Vec::new()));
    for id in [1, 2] {
        assert!(add(&owner, TaskWork::try_new().unwrap(), record(&owner, &events, id)).is_ok());
    }
    owner.set_worker_notify();
    owner.clear_worker_notify();
    assert!(pending(&owner), "worker consumed callback wakeup");
    owner.set_worker_notify();
    dispatch_as(&owner, &owner, false);
    assert_eq!(*events.lock().unwrap(), [2, 1, 3]);
    assert!(!pending(&owner));
    assert!(owner.notified(), "dispatcher consumed worker wakeup");
    owner.clear_worker_notify();
    assert!(!owner.notified());
}

#[test]
#[should_panic(expected = "task work requires its owner")]
fn foreign_task_cannot_dispatch_another_tasks_work() {
    dispatch_as(&task(23002), &task(23003), false);
}

#[test]
fn final_close_linearizes_remote_admission_and_returns_rejected_payload() {
    let owner = task(23004);
    let events = Arc::new(Mutex::new(std::vec::Vec::new()));
    assert!(add(&owner, TaskWork::try_new().unwrap(), record(&owner, &events, 1)).is_ok());
    let barrier = Barrier::new(2);
    let accepted = std::thread::scope(|group| {
        let remote = group.spawn(|| {
            let payload = record(&owner, &events, 4);
            let token = TaskWork::try_new().unwrap();
            barrier.wait();
            match add(&owner, token, payload.clone()) {
                Ok(()) => true,
                Err((_token, rejected)) => {
                    assert!(Arc::ptr_eq(&payload, &rejected));
                    false
                }
            }
        });
        barrier.wait();
        dispatch_as(&owner, &owner, true);
        remote.join().unwrap()
    });
    let after = record(&owner, &events, 5);
    let (_token, rejected) = add(&owner, TaskWork::try_new().unwrap(), after.clone()).err().unwrap();
    assert!(Arc::ptr_eq(&after, &rejected));
    let mut seen = events.lock().unwrap().clone();
    seen.sort_unstable();
    assert_eq!(seen, if accepted { std::vec![1, 4] } else { std::vec![1] });
    assert!(!pending(&owner));
}

#[test]
fn resume_work_rejects_kernel_threads_and_closed_tasks_and_runs_accepted_work() {
    let owner = task(23006);
    let events = Arc::new(Mutex::new(std::vec::Vec::new()));
    let work = record(&owner, &events, 1);
    let (token, retained) = add_resume(&owner, TaskWork::try_new().unwrap(), work.clone()).err().unwrap();
    assert!(Arc::ptr_eq(&work, &retained));
    owner.kernel_thread.store(false, Ordering::Release);
    assert!(add_resume(&owner, token, retained).is_ok());
    assert!(pending(&owner));
    dispatch_as(&owner, &owner, true);
    assert_eq!(*events.lock().unwrap(), [1]);
    let (_, rejected) = add_resume(&owner, TaskWork::try_new().unwrap(), work.clone()).err().unwrap();
    assert!(Arc::ptr_eq(&work, &rejected));
}
