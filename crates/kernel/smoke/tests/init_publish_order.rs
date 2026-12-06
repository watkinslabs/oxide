fn assert_pid1_fully_built_before_wake(source: &str) {
    let build = source.find("sched::live::new_user_task_unpublished(")
        .expect("PID 1 must start unpublished");
    let body = &source[build..];
    let arm = body.find("sched::live::arm_user_entry(&task").expect("user entry arm");
    let fds = body.find("console::init_console_fd_table()").expect("console fd table");
    let install = body.find("task.replace_fd_table(Some(fdt))").expect("fd table install");
    let publish = body.find("sched::live::publish_new_task(&task)").expect("task publication");
    let wake = body.find("sched::live::wake_new_task(&task)").expect("task wakeup");
    assert!(arm < fds && fds < install && install < publish && publish < wake,
        "PID 1 must remain unpublished until entry and descriptor table are final");
}

#[test]
fn x86_pid1_is_complete_before_another_cpu_can_run_it() {
    assert_pid1_fully_built_before_wake(include_str!("../src/elf.rs"));
}

#[test]
fn arm_pid1_is_complete_before_another_cpu_can_run_it() {
    assert_pid1_fully_built_before_wake(include_str!("../src/elf_arm.rs"));
}
