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
    const PRODUCERS: u8 = 6;
    let barrier = Barrier::new(usize::from(PRODUCERS) + 1);
    owner.set_worker_notify();
    let mut expected = std::vec![1];
    std::thread::scope(|group| {
        let publish = |id| {
            let payload = record(&owner, &events, id);
            let token = TaskWork::try_new().unwrap();
            let original = core::ptr::from_ref(token.0.as_ref());
            barrier.wait();
            match add(&owner, token, payload.clone()) {
                Ok(()) => Some(id),
                Err((token, rejected)) => {
                    assert!(Arc::ptr_eq(&payload, &rejected));
                    assert!(core::ptr::eq(original, token.0.as_ref()));
                    None
                }
            }
        };
        let workers: std::vec::Vec<_> = (4..4 + PRODUCERS)
            .map(|id| group.spawn(move || publish(id))).collect();
        barrier.wait();
        dispatch_as(&owner, &owner, true);
        for worker in workers { expected.extend(worker.join().unwrap()); }
    });
    let after = record(&owner, &events, 100);
    let (_token, rejected) = add(&owner, TaskWork::try_new().unwrap(), after.clone()).err().unwrap();
    assert!(Arc::ptr_eq(&after, &rejected));
    assert!(owner.notified(), "closing consumed the independent worker reason");
    owner.clear_worker_notify();
    assert!(!owner.notified(), "a closed empty queue is quiescent");
    let mut seen = events.lock().unwrap().clone();
    seen.sort_unstable();
    expected.sort_unstable();
    assert_eq!(seen, expected);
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

#[cfg(feature = "debug-lockdep")]
#[test]
fn current_resume_under_socket_bh_lock_takes_no_task_list_lock() {
    use core::cell::Cell;
    use sync::lock_order::Event;

    std::thread_local! {
        static TRACKING: Cell<bool> = const { Cell::new(false) };
        static SOCKET: Cell<bool> = const { Cell::new(false) };
        static TASK_LIST: Cell<bool> = const { Cell::new(false) };
    }
    fn observe(event: Event) {
        if let Event::Acquire { name, .. } = event {
            if TRACKING.get() {
                if name == "Socket" { SOCKET.set(true); }
                if name == "TaskList" { TASK_LIST.set(true); }
            }
        }
    }

    let _guard = crate::tests::common::hosted_global_test_lock();
    let owner = task(23008);
    owner.kernel_thread.store(false, Ordering::Release);
    let events = Arc::new(Mutex::new(std::vec::Vec::new()));
    let token = TaskWork::try_new().unwrap();
    let payload = record(&owner, &events, 1);
    let socket = sync::Spinlock::<(), sync::Socket>::new(());
    sync::lock_order::set_hook(observe);
    TRACKING.set(true);
    let result = {
        let _socket = socket.lock_bh::<crate::bh::SchedBh>();
        let result = add_resume(&owner, token, payload);
        TRACKING.set(false);
        result
    };
    crate::preempt::install_lockdep();
    assert!(result.is_ok());
    assert!(SOCKET.get(), "the real socket lock acquisition must be observed");
    assert!(!TASK_LIST.get(), "current task-work publication acquired TaskList");
    dispatch_as(&owner, &owner, false);
    assert_eq!(*events.lock().unwrap(), [1]);
}
