use super::*;

fn lock(held: &mut Held, graph: &Graph<512, 8>, class: u16, addr: usize, mode: Mode, trylock: bool) -> bool {
    matches!(held.update(graph, Event::Acquire { class, addr, mode, trylock, site: core::panic::Location::caller(), name: "test" }, Ctx::Process), Some(Issue::Cycle(..)))
}

fn unlock(held: &mut Held, graph: &Graph<512, 8>, class: u16, addr: usize) {
    held.update(graph, Event::Release { class, addr }, Ctx::Process);
}

#[test]
fn different_tasks_and_instances_close_a_transitive_class_cycle() {
    let graph = Graph::<512, 8>::new();
    let mut task = Held::new();
    assert!(!lock(&mut task, &graph, 1, 10, Mode::Read, false));
    assert!(!lock(&mut task, &graph, 2, 20, Mode::Write, false));
    unlock(&mut task, &graph, 1, 10); // legal release out of acquisition order
    assert!(!lock(&mut task, &graph, 3, 30, Mode::Write, false));
    let mut thread = Held::new();
    assert!(!lock(&mut thread, &graph, 3, 31, Mode::Write, false));
    assert!(lock(&mut thread, &graph, 1, 11, Mode::Write, false));
}

#[test]
fn shared_recursive_cycles_do_not_deadlock_but_writer_waiting_rwsems_can() {
    for mode in [Mode::RecursiveRead, Mode::Read] {
        let graph = Graph::<512, 8>::new();
        let mut a = Held::new();
        let mut b = Held::new();
        assert!(!lock(&mut a, &graph, 1, 101, mode, false));
        assert!(!lock(&mut a, &graph, 2, 102, mode, false));
        assert!(!lock(&mut b, &graph, 2, 103, mode, false));
        assert_eq!(lock(&mut b, &graph, 1, 104, mode, false), mode == Mode::Read);
    }
}

#[test]
fn trylock_has_no_incoming_edge_but_constrains_later_blocking_acquisitions() {
    let graph = Graph::<512, 8>::new();
    let mut task = Held::new();
    lock(&mut task, &graph, 1, 1, Mode::Write, false);
    lock(&mut task, &graph, 2, 2, Mode::Write, true);
    unlock(&mut task, &graph, 1, 1);
    assert!(!lock(&mut task, &graph, 1, 1, Mode::Write, false), "try did not wait on 2");
    unlock(&mut task, &graph, 2, 2);
    assert!(lock(&mut task, &graph, 2, 2, Mode::Write, false), "holding 2 then waiting on 1 formed an edge");
}

#[test]
fn interrupted_and_interrupt_contexts_do_not_create_task_nesting_edges() {
    let graph = Graph::<512, 8>::new();
    let mut held = Held::new();
    lock(&mut held, &graph, 1, 10, Mode::Write, false);
    let ev = Event::Acquire { class: 2, site: core::panic::Location::caller(), name: "irq", addr: 20, mode: Mode::Write, trylock: false };
    held.update(&graph, ev, Ctx::Hardirq);
    held.update(&graph, Event::Release { class: 2, addr: 20 }, Ctx::Hardirq);
    unlock(&mut held, &graph, 1, 10);
    lock(&mut held, &graph, 2, 20, Mode::Write, false);
    assert!(!lock(&mut held, &graph, 1, 10, Mode::Write, false));
}

#[test]
fn task_capacity_failure_is_explicit() {
    let graph = Graph::<512, 8>::new();
    let mut held = Held::new();
    for addr in 0..DEPTH { lock(&mut held, &graph, 1, addr, Mode::Write, true); }
    let overflow = held.update(&graph, Event::Acquire { class: 1, site: core::panic::Location::caller(), name: "full", addr: DEPTH, mode: Mode::Write, trylock: true }, Ctx::Process);
    assert!(matches!(overflow, Some(Issue::Capacity)));
    assert!(held.disabled);
}

#[test]
fn guard_entry_points_balance_blocking_and_successful_try_acquisitions() {
    use crate::{Buddy, NoopBh, NoopIrq, RwLock, Spinlock};
    use std::cell::RefCell;
    std::thread_local! { static EVENTS: RefCell<Option<std::vec::Vec<Event>>> = const { RefCell::new(None) }; }
    set_hook(|event| EVENTS.with(|events| {
        if let Some(events) = &mut *events.borrow_mut() { events.push(event); }
    }));
    EVENTS.with(|events| *events.borrow_mut() = Some(std::vec::Vec::new()));
    let lock = Spinlock::<_, Buddy>::new(0);
    let held = lock.lock();
    assert!(lock.try_lock().is_none());
    drop(held);
    drop(lock.try_lock().unwrap());
    drop(lock.lock_irqsave::<NoopIrq>());
    drop(lock.lock_bh::<NoopBh>());
    let rw = RwLock::<_, Buddy>::new(0);
    drop(rw.read());
    drop(rw.write());
    let events = EVENTS.with(|events| events.borrow_mut().take().unwrap());
    assert_eq!(events.len(), 12);
    let modes = [(Mode::Write, false), (Mode::Write, true), (Mode::Write, false),
        (Mode::Write, false), (Mode::RecursiveRead, false), (Mode::Write, false)];
    for (pair, expected) in events.chunks_exact(2).zip(modes) {
        let Event::Acquire { addr, mode, trylock, .. } = pair[0] else { panic!("missing acquire"); };
        assert_eq!((mode, trylock), expected);
        assert!(matches!(pair[1], Event::Release { addr: released, .. } if addr == released));
    }
}

#[test]
fn a_suspended_task_keeps_its_dependency_stack_when_resumed_on_another_cpu() {
    use alloc::sync::Arc;
    let task = Arc::new(TaskLocks::new());
    let acquire = |class, addr| Event::Acquire {
        class, addr, mode: Mode::Write, trylock: false, name: "migration-test",
        site: core::panic::Location::caller(),
    };
    let left = task.clone();
    std::thread::spawn(move || left.observe(acquire(240, 1), Ctx::Process)).join().unwrap();
    let right = task.clone();
    std::thread::spawn(move || {
        right.observe(acquire(241, 2), Ctx::Process);
        right.observe(Event::Release { class: 241, addr: 2 }, Ctx::Process);
        right.observe(Event::Release { class: 240, addr: 1 }, Ctx::Process);
    }).join().unwrap();
    let other = TaskLocks::new();
    let before = cycle_count();
    other.observe(acquire(241, 3), Ctx::Process);
    other.observe(acquire(240, 4), Ctx::Process);
    assert!(cycle_count() > before, "opposite order needs the edge spanning the CPU migration");
}
