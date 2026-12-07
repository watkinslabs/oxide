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
        "if !sched::syscall_work::tracepoint_pending(task) { return; }\n    syscall::tracepoint::fire_sys_exit"));
    assert_eq!(dispatch.matches("syscall::tracepoint::fire_sys_enter").count(), 1,
        "entry firing has no bypass around the work-bit owner");
    assert_eq!(dispatch.matches("syscall::tracepoint::fire_sys_exit").count(), 1,
        "exit firing has no bypass around the work-bit owner");
}

#[test]
fn common_syscall_entry_branches_once_before_all_slow_work() {
    let dispatch = include_str!("dispatch/core.rs");
    assert_eq!(dispatch.matches("sched::syscall_work::entry_work(dispatch_task)").count(), 1);
    let load = dispatch.find("let entry_work = if is_nt_entry").expect("entry-work snapshot");
    let fast = dispatch[load..].find("if entry_work == 0 { (None, orig_nr) } else {")
        .expect("zero-work fast branch") + load;
    let user = dispatch[fast..].find("entry_work & sched::syscall_work::USER_DISPATCH")
        .expect("user-dispatch work bit") + fast;
    let rseq = dispatch[fast..].find("entry_work & sched::syscall_work::RSEQ_SLICE")
        .expect("rseq work bit") + fast;
    let slow = dispatch[fast..].find("syscall_entry_work(dispatch_task, entry_work")
        .expect("slow entry helper") + fast;
    let trace = dispatch[slow..].find("fire_sys_enter_if_armed(entry_work")
        .expect("entry tracepoint after slow decisions") + slow;
    assert!(load < fast && fast < user && user < rseq && rseq < slow && slow < trace);
}

#[test]
fn uncommon_entry_producers_publish_their_work_bits() {
    let ptrace = include_str!("101_ptrace.rs");
    let ptrace_stop = include_str!("101_ptrace/stop.rs");
    let ptrace_entry = include_str!("dispatch/ptrace.rs");
    assert!(ptrace.matches("sched::syscall_work::arm_ptrace").count() >= 2);
    assert!(ptrace_stop.contains("sched::syscall_work::arm_ptrace"));
    assert!(ptrace_entry.contains("sched::syscall_work::take_ptrace"));
    assert!(!ptrace.contains("ptrace_syscall_armed.store"));
    assert!(!ptrace_stop.contains("ptrace_syscall_armed.store"));
    assert!(!ptrace_entry.contains("ptrace_syscall_armed.swap"));

    let seccomp = include_str!("../../security/src/seccomp/entry.rs");
    assert_eq!(seccomp.matches("sched::syscall_work::set_seccomp").count(), 3);
    let rseq = include_str!("../../sched/src/rseq.rs");
    assert!(rseq.contains("crate::syscall_work::set_rseq_slice(cur, true)"));
    assert!(rseq.matches("crate::syscall_work::set_rseq_slice(cur, false)").count() >= 3);
    assert!(include_str!("../../sched/src/prctl/apply.rs")
        .contains("crate::syscall_work::set_user_dispatch(cur, cfg.on)"));
    assert!(include_str!("101_ptrace/info.rs")
        .contains("sched::syscall_work::set_user_dispatch(target, cfg.on)"));
    let exec = include_str!("execve_common.rs");
    assert!(exec.contains("sched::syscall_work::set_user_dispatch(cur, false)"));
    assert!(exec.contains("sched::syscall_work::set_rseq_slice(cur, false)"));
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
    let user = dispatch.find("user_dispatch_gate(orig_nr, a0)").expect("user-dispatch gate");
    let user_close = dispatch[user..].find("drop(process_irqs);").expect("user-dispatch IRQ close") + user;
    let user_return = dispatch[user_close..].find("return rv;").expect("user-dispatch return") + user_close;
    assert!(user < user_close && user_close < user_return,
        "early user-dispatch return closes the IRQ guard first");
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
