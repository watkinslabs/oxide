#[test]
fn production_syscall_return_has_no_timer_walk_or_ungated_diag_ring() {
    let dispatch = include_str!("dispatch/core.rs");
    assert!(!dispatch.contains("fire_due_timers"));
    assert!(!dispatch.contains("service_current_timers"));
    assert!(dispatch.contains("#[cfg(any(feature = \"debug-taskdump\", feature = \"debug-polktrace\"))]\n    sched::diag::record_syscall"));
}

#[test]
fn disabled_syscall_tracepoints_stop_at_the_per_task_work_test() {
    let dispatch = include_str!("dispatch/core.rs");
    assert!(dispatch.contains(
        "if work & sched::syscall_work::TRACEPOINT == 0 { return; }\n    syscall::tracepoint::fire_sys_enter"));
    assert!(dispatch.contains(
        "if work & sched::syscall_work::TRACEPOINT == 0 { return; }\n    syscall::tracepoint::fire_sys_exit"));
    assert!(dispatch.contains(
        "let entry_work = if is_nt_entry { 0 } else { sched::syscall_work::snapshot(dispatch_task) };"));
    assert!(dispatch.contains(
        "let exit_work = if is_nt_entry { 0 } else { sched::syscall_work::snapshot(dispatch_task) };"));
    assert_eq!(dispatch.matches("syscall::tracepoint::fire_sys_enter").count(), 1,
        "entry firing has no bypass around the work-bit owner");
    assert_eq!(dispatch.matches("syscall::tracepoint::fire_sys_exit").count(), 1,
        "exit firing has no bypass around the work-bit owner");
}

#[test]
fn periodic_timer_rearm_is_owned_by_the_timer_mutation_path() {
    let runtime = include_str!("../../sched/src/timers/runtime.rs");
    assert!(!runtime.contains("pub fn fire_due_timers"));
    let rearm = runtime.split("pub fn posixtimer_rearm")
        .nth(1).expect("posixtimer_rearm exists")
        .split("fn cpu_clock_runs_for").next().expect("rearm body");
    assert!(rearm.contains("sync_wall_locked"));
    assert!(rearm.contains("reprogram_posix_timers"));
}

#[test]
fn syscost_profiler_does_not_enable_serial_workload_traces() {
    let manifest = include_str!("../../kmain/Cargo.toml");
    assert!(manifest.contains("debug-syscost = [\"syscalls/debug-syscost\", \"pmm/debug-syscost\", \"vfs/debug-resolve-cost\", \"ext4/debug-resolve-cost\"]"));
    assert!(manifest.contains("debug-syscost-trace = [\"fs/debug-syscost\", \"net/debug-syscost\", \"syscalls/debug-syscost-trace\"]"));
    let poll = include_str!("007_poll.rs");
    assert!(poll.contains("#[cfg(feature = \"debug-syscost-trace\")]"));
    assert!(!poll.contains("#[cfg(feature = \"debug-syscost\")]"));
}

#[test]
fn syscall_process_irqs_close_before_return_work() {
    let dispatch = include_str!("dispatch/core.rs");
    assert!(!dispatch.contains("record_syscall_snapshot"), "entry frame is the one syscall-state owner");
    let enable = dispatch.find("super::process_irq::ProcessIrqs::enable").expect("process IRQ guard");
    assert_eq!(dispatch.matches("ProcessIrqs::enable").count(), 1, "one IRQ enable on both architectures");
    let route = dispatch.find("dispatch_routed_syscall(entry, nr, &args)").expect("syscall routes");
    let close = dispatch.rfind("drop(process_irqs);").expect("IRQ guard close");
    // Match the call by receiver and leading arguments, not its whole signature:
    // a parameter added to the tail must not read as a missing call site. The
    // prefix still excludes the prose above the call, which names the function
    // without opening an argument list.
    let exit = dispatch.find("exit_to_user_mode_loop(regs, Some(rv)").expect("return work");
    assert!(enable < route, "IRQs enabled before ordinary syscall work");
    assert!(route < close, "IRQs stay enabled through syscall work");
    assert!(close < exit, "IRQs masked before return-work flag checks");
    assert!(!dispatch.contains("drop(process_irqs);\n        return rv;"),
        "user dispatch must retain the normal exit-to-user work loop");
    assert!(dispatch.contains("Some(rv) => (Some(rv), orig_nr)"),
        "a dispatched call skips its body through the ordinary skip outcome");
    assert!(dispatch.contains("user_dispatch_rolled_back(exit_work,\n        || super::user_dispatch::rolled_back_this_syscall(dispatch_task))"),
        "on_dispatch is consumed only under the task's syscall-work bit");
}

#[test]
fn zero_return_work_never_calls_the_slow_executor() {
    let source = include_str!("exit_to_user.rs");
    let front = source.split("pub unsafe fn exit_to_user_mode_loop")
        .nth(1).expect("inlined return-work front end")
        .split("/// The out-of-line executor").next().expect("front-end boundary");
    assert!(source.contains("#[inline(always)]\npub unsafe fn exit_to_user_mode_loop"),
        "the one-word gate must inline into syscall/IRQ return callers");
    let snapshot = front.find("sched::exit_to_user::snapshot").expect("one thread-flags read");
    let zero = front.find("if w & work::MASK == 0 && !restart").expect("zero-work branch");
    let slow = front.find("exit_to_user_mode_loop_slow").expect("cold executor call");
    assert!(snapshot < zero && zero < slow, "read once, branch, then call only for work");
    assert!(source.contains("#[inline(never)]\nunsafe fn exit_to_user_mode_loop_slow"),
        "large work executor must stay out of ordinary syscall instruction cache");
}

#[test]
fn shmget_name_allocation_is_owned_by_the_lazy_create_callback() {
    let source = include_str!("029_shmget.rs");
    let callback = source.find("|want| {").expect("lazy backing callback");
    let name = source.find("segment_file_name(key)").expect("segment name construction");
    assert!(callback < name,
        "lookup and error paths must not allocate a name for a backing file they never create");
}

#[test]
fn eventfd_reserves_its_descriptor_before_building_objects() {
    let source = include_str!("290_eventfd2.rs");
    let reserve = source.find("fdt.get_unused_fd_flags").expect("eventfd fd reservation");
    let inode = source.find("make_eventfd_inode").expect("eventfd inode construction");
    let publish = source.find("fdt.fd_install(fd, file)").expect("eventfd publication");
    assert!(reserve < inode && inode < publish, "reserve, construct, publish ordering");
}

#[test]
fn signed_pid_syscalls_share_the_signed_registry_owner() {
    for source in [include_str!("101_ptrace.rs"), include_str!("274_get_robust_list.rs"),
                   include_str!("312_kcmp.rs")] {
        assert!(source.contains("resolve_user_pid_signed"));
    }
}

#[test]
fn process_fault_stubs_inherit_saved_irq_state() {
    let x86 = include_str!("../../../arch/hal-x86_64/src/fault/stubs.rs");
    let vector = x86.find("cmp  qword ptr [rsp + 0x78], 14").expect("#PF classifier");
    let saved_if = x86.find("test qword ptr [rsp + 0x98], 0x200").expect("saved IF test");
    let enable = x86[saved_if..].find("\"    sti\"").expect("process IRQ enable") + saved_if;
    let call = x86.find("call oxide_fault_print_rust").expect("fault dispatch");
    let mask = x86[call..].find("\"    cli\"").expect("exit IRQ mask") + call;
    assert!(vector < saved_if && saved_if < enable && enable < call && call < mask);

    // The vector assembly is split by entry ownership; the synchronous-abort
    // entry that classifies and re-enables owns all five markers below.
    let arm = include_str!("../../../arch/hal-aarch64/src/vbar/asm/default.rs");
    let classify = arm.find("cmp  x9, #0x20").expect("abort classifier");
    let saved_i = arm.find("tbnz x9, #7, 9f").expect("saved DAIF.I test");
    let enable = arm[saved_i..].find("msr  daifclr, #2").expect("process IRQ enable") + saved_i;
    let call = arm.find("bl   oxide_fault_print_rust").expect("fault dispatch");
    let mask = arm[call..].find("msr  daifset, #2").expect("exit IRQ mask") + call;
    assert!(classify < saved_i && saved_i < enable && enable < call && call < mask);
}
