use super::*;
extern crate std;

struct Task(FaultState);
impl AsRef<FaultState> for Task {
    fn as_ref(&self) -> &FaultState { &self.0 }
}

const TOP: u64 = 0x40_0000;

#[test]
fn sleeping_fault_follows_task_across_workers_and_retires_on_destination() {
    let first = Arc::new(Task(FaultState::new()));
    let second = Arc::new(Task(FaultState::new()));
    let guard = Owner::Task(first.clone()).enter(0, TOP).unwrap();
    let other = Owner::Task(second.clone()).enter(0, TOP).unwrap();
    std::thread::scope(|scope| scope.spawn(|| {
        assert!(Owner::Task(first.clone()).enter(0, TOP - 512).is_err());
        let nested = Owner::Task(first.clone()).enter(1, TOP - 512).unwrap();
        drop(nested);
        drop(guard);
        let _next = Owner::Task(first.clone()).enter(0, TOP - 1024).unwrap();
        assert!(Owner::Task(second.clone()).enter(0, TOP - 256).is_err());
    }).join().unwrap());
    drop(other);
    assert_eq!(Arc::strong_count(&first), 1);
}

#[test]
fn bounded_nesting_preserves_live_records_when_an_inner_claim_fails() {
    let task = Arc::new(Task(FaultState::new()));
    let guards: [Guard; DEPTH] = core::array::from_fn(|i| {
        Owner::Task(task.clone()).enter(i as u64, TOP - i as u64 * 64).unwrap()
    });
    assert!(Owner::Task(task.clone()).enter(8, TOP - 1024).is_err());
    assert!(Owner::Task(task.clone()).enter(0, TOP - 1024).is_err());
    drop(guards);
    assert!(Owner::Task(task.clone()).enter(0, TOP - 1024).is_ok());
}

#[test]
fn independent_stack_can_resolve_the_same_address() {
    let task = Arc::new(Task(FaultState::new()));
    let _outer = Owner::Task(task.clone()).enter(123, TOP).unwrap();
    let other_top = TOP - 2 * crate::KERNEL_STACK_BYTES as u64;
    let _other = Owner::Task(task.clone()).enter(123, other_top).unwrap();
    assert!(Owner::Task(task.clone()).enter(123, other_top - 64).is_err());
}

#[test]
fn active_record_pins_owner_until_it_is_retired() {
    let task = Arc::new(Task(FaultState::new()));
    let weak = Arc::downgrade(&task);
    let guard = Owner::Task(task).enter(8, TOP).unwrap();
    assert!(weak.upgrade().is_some());
    drop(guard);
    assert!(weak.upgrade().is_none());
}

#[test]
fn boot_guard_retires_against_the_state_it_claimed() {
    fn boot_cpu() -> usize { 33 }
    let outer = enter(boot_cpu, 0, TOP).unwrap();
    assert!(enter(boot_cpu, 0, TOP - 32).is_err());
    drop(outer);
    assert!(enter(boot_cpu, 0, TOP - 32).is_ok());
}

#[test]
fn atomic_usercopy_disable_is_nested_and_retires_with_its_owner() {
    fn boot_cpu() -> usize { 7 }
    assert!(!usercopy_faults_disabled(boot_cpu));
    let outer = disable_usercopy_faults(boot_cpu);
    assert!(usercopy_faults_disabled(boot_cpu));
    {
        let _inner = disable_usercopy_faults(boot_cpu);
        assert!(usercopy_faults_disabled(boot_cpu));
    }
    assert!(usercopy_faults_disabled(boot_cpu));
    drop(outer);
    assert!(!usercopy_faults_disabled(boot_cpu));
}
