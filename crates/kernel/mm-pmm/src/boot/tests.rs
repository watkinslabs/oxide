// Heap growth from interrupt context is charged to the root memcg, not to
// whichever task the interrupt landed on (KI-2092).

use sched::preempt::{in_task, preempt_count_add, preempt_count_sub, HARDIRQ_OFFSET, SOFTIRQ_OFFSET};

use super::heap_growth_memcg;

const TASK_MEMCG: u64 = 7;

#[test]
fn task_context_growth_charges_the_context_memcg() {
    assert!(in_task());
    assert_eq!(heap_growth_memcg(TASK_MEMCG, in_task()), TASK_MEMCG);
}

#[test]
fn hardirq_growth_charges_root() {
    preempt_count_add(HARDIRQ_OFFSET);
    let got = heap_growth_memcg(TASK_MEMCG, in_task());
    preempt_count_sub(HARDIRQ_OFFSET);
    assert_eq!(got, cgroup::ROOT_CGROUP);
}

#[test]
fn softirq_growth_charges_root() {
    preempt_count_add(SOFTIRQ_OFFSET);
    let got = heap_growth_memcg(TASK_MEMCG, in_task());
    preempt_count_sub(SOFTIRQ_OFFSET);
    assert_eq!(got, cgroup::ROOT_CGROUP);
}
