use crate::{BootInfo, tick_poll_combined};
use super::entry::step;

#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
pub(crate) fn init_prefix(info: &BootInfo) {
    arch_irq::set_tick_poll_hook(tick_poll_combined);
    step("arch_irq::install_timer_deadline_hook", || arch_irq::install_timer_deadline_hook());
    step("arch_irq::install_diag_nmi_hook", || arch_irq::install_diag_nmi_hook());
    step("arch_irq::install_softirq_hooks", || arch_irq::install_softirq_hooks());

    step("console::static_console::install", console::static_console::install);
    tty::live::set_kbd_sink(console::kbd_input);
    // VT owns the canonical foreground console; sysfs only exposes it.
    sysfs::tty::set_active_vt_hook(vt::active);
    drv_serial::set_rx_prefilter(sched::diag::sysrq_rx);
    // Before any userspace `sysctl.d` can lower `kernel.sysrq` out from under
    // the one channel a wedged machine still answers on.
    sched::diag::set_sysrq_always_enabled(crate::boot_cmdline::sysrq_always_enabled());
    drv_serial::configure_probe(info.bsp_lapic_id as u8, smoke::device_map::KERNEL_DEVICE_BASE);
    step("install_drv_sysfs_hooks", install_drv_sysfs_hooks);
    step("init_serial_console", init_serial_console);
    step("init_ps2_keyboard", || init_ps2_keyboard(info));
    step("init_runtime_subsystems", init_runtime_subsystems);
    step("init_vt_and_drv_hooks", init_vt_and_drv_hooks);
    // The bootloader already owns a valid scanout. Publish it before PCI so
    // kernel and userspace status have a real `console=tty0` from this point;
    // a native display probe evicts this generic aperture before it modesets.
    step("init_simple_framebuffer", || init_simple_framebuffer(info));
    if drv_simplefb::present() {
        console::boot_progress::publish(console::boot_progress::Phase::GraphicalConsole);
    }
    // Wire the control-event notifier BEFORE any netdev registers. Linux
    // installs the rtnetlink notifier chain before device registration; here
    // `init_network_and_pci` probes virtio-net and emits eth0's boot-time
    // RTM_NEWLINK. Installing the notifier afterward (the old rootfs-phase
    // install) dropped that event on the floor (control_event.rs notifier=None).
    net::control_event::set_notifier(netlink::mcast::notify_control_event);
}

#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
pub(crate) fn init_suffix(info: &BootInfo) {
    console::boot_progress::publish(console::boot_progress::Phase::SecondaryCpus);
    step("init_x2apic_and_smp", || init_smp(info));
    // NB: the AP master page-table gets each device's MMIO mapping propagated
    // eagerly inside `mmio_map::map_pages` (resync per splice), so APs can't #PF
    // on a virtio notify/config VA mid-enumeration — no post-enum resync needed.
}

#[cfg(target_os = "oxide-kernel")]
const PLATFORM_BUS: &str = "platform";
#[cfg(target_os = "oxide-kernel")]
const SERIAL_PLATFORM_ADDR: &str = "serial0";
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
const I8042_PLATFORM_ADDR: &str = "i8042";
#[cfg(target_os = "oxide-kernel")]
const BOOT_PLATFORM_VENDOR_ID: u16 = 0;
#[cfg(target_os = "oxide-kernel")]
const BOOT_PLATFORM_DEVICE_ID: u16 = 0;
#[cfg(target_os = "oxide-kernel")]
const BOOT_PLATFORM_CLASS: u32 = 0;

#[cfg(target_os = "oxide-kernel")]
fn init_serial_console() {
    let uart_drv = drv_serial::uart_driver();
    let dev = platform_device_or_panic(SERIAL_PLATFORM_ADDR);
    drv::register_driver(uart_drv);
    // Register the serial printk console only if a `console=ttyS*/ttyAMA*` token
    // asked for it (Linux `register_console` per `console=`), not unconditionally.
    // The serial /dev/ttyS0 tty is installed regardless; this gates only klog
    // fan-out. No `console=` at all → default true (keep the sink).
    if dev.bound() == Some(drv::Driver::name(uart_drv)) && crate::boot_cmdline::console_classes().0 {
        klog::set_byte_sink(drv_serial::emit);
        klog::set_polled_hook(drv_serial::console_to_polled);
    }
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
fn init_ps2_keyboard(info: &BootInfo) {
    let ps2_drv = drv_ps2_keyboard::driver();
    drv_ps2_keyboard::configure_probe(info.bsp_lapic_id as u8, smoke::device_map::KERNEL_DEVICE_BASE);
    platform_device_or_panic(I8042_PLATFORM_ADDR);
    drv::register_driver(ps2_drv);
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
fn init_ps2_keyboard(_info: &BootInfo) {}

#[cfg(target_os = "oxide-kernel")]
fn init_smp(info: &BootInfo) {
    let _ = info; // only the x86_64 arm threads BootInfo through
    #[cfg(target_arch = "x86_64")]
    {
        let _ = arch_irq::lapic::enable_x2apic(iommu::x2apic_interrupt_remapping_capable());
        // SAFETY: kernel_main post-init, post-ACPI-MADT walk; single-CPU with IRQs masked, so the BSP is the sole writer of the trampoline page and every per-AP data block.
        let started = unsafe { arch_irq::smp_x86::bring_up_aps_x86(info) };
        debug_boot! {
            klog::write_raw(b"[INFO]  smp: cpus=");
            klog::write_dec_u64(cpu::count() as u64);
            klog::write_raw(b" aps_started=");
            klog::write_dec_u64(started as u64);
            klog::write_raw(b"\n");
        }
        // SAFETY: the BSP is the sole writer of these global slots and the APs
        // it just started install their own runqueues in the AP init hook, so
        // no CPU can observe a half-installed runqueue or IPI hook.
        unsafe {
            sched::live::install_default_runqueue();
            sched::live::set_send_resched_ipi_hook(arch_irq::lapic::send_resched_ipi);
            arch_irq::call_fn::install();
        }
        sched::live::rcu_wait::install();
        if started > 0 { smp_ipi_smoke(); }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: BSP boot path is the sole writer before scheduler workers
        // are spawned; APs install their own runqueues in the AP init hook.
        unsafe { sched::live::install_default_runqueue(); }
        sched::live::rcu_wait::install();
        arch_irq::smp_arm::install_hooks();
        arch_irq::smp_arm::publish_madt_mpidrs();
        hal_aarch64::smp::set_percpu_alloc_hook(pmm::setup::alloc_percpu_page);
        // SAFETY: BSP boot path, sole writer of the AP entry state, and the
        // per-CPU alloc hook the APs need was installed on the line above.
        let _started = unsafe { hal_aarch64::smp::bring_up_aps_psci() };
        // SAFETY: every online PE enabled the call-function SGI during its
        // GIC bring-up, so this one-time hook publication cannot expose a
        // queue with no receiving transport.
        unsafe { arch_irq::call_fn::install(); }
        debug_boot! {
            klog::write_raw(b"[INFO]  smp: aps_started=");
            klog::write_dec_u64(_started as u64);
            klog::write_raw(b"\n");
        }
    }
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
fn smp_ipi_smoke() {
    // CPU count comes from the ACPI MADT topology, not the handoff: no
    // supported x86_64 bootloader surfaces a CPU table (`36§3`).
    let target = cpu::count() as u32;
    let mut spins = 0u32;
    while cpu::smp::online_count() < target && spins < 1_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }
    // SAFETY: BSP holds boot context; LAPIC enabled; cpu_topology populated by ACPI walk.
    unsafe {
        let n = cpu::count() as usize;
        let bsp = cpu::smp::boot_cpu_id();
        for i in 0..n {
            if let Some((id, _)) = cpu::get(i) {
                if id != bsp {
                    let _ = arch_irq::lapic::send_resched_ipi(i as u32);
                }
            }
        }
    }
    for _ in 0..1_000_000u32 { core::hint::spin_loop(); }
    debug_boot! {
        use core::sync::atomic::Ordering;
        klog::write_raw(b"[INFO]  smp: ipi_smoke: online=");
        klog::write_dec_u64(cpu::smp::online_count() as u64);
        klog::write_raw(b" resched_ipis_received=");
        klog::write_dec_u64(arch_irq::lapic::RESCHED_IPI_COUNT.load(Ordering::Relaxed));
        klog::write_raw(b"\n");
    }
}

#[cfg(target_os = "oxide-kernel")]
fn init_runtime_subsystems() {
    // SAFETY: both are boot-path-only one-shot inits (pre-init, IRQ-off,
    // single-CPU per their contracts) and this fn runs exactly once from
    // `runtime::init` on the boot CPU.
    let _ = step("power::init", || unsafe { power::init() });
    // `panic=<n>` cannot restart the machine without a way to restart it, and
    // the panic handler is a dependency-thin shim that cannot reach the power
    // subsystem directly. Installing the callback here is what turns the
    // parameter from a printed intention into an actual reboot.
    klog::oops::set_restart_hook(|| {
        // SAFETY: the panic path is the sole caller and it never returns; by
        // construction it runs with the machine already unusable, which is
        // `restart`'s "no concurrent user of the reset path" precondition.
        unsafe { power::machine::restart() }
    });
    // Same shape, same reason: the panic handler cannot reach the image
    // loader, so the crash boot is a callback installed from here. Without it
    // a machine that reserved a region and staged an image for the panic
    // would still only halt, and the reservation would be memory spent for
    // nothing.
    // The image slots live behind a lock the panic path may not wait on, so the
    // entry point that consults them is installed here too. Without it the
    // panic hook above is reached and finds nothing to call.
    kexec::crashk::panic::set_crash_boot_hook(kexec::crash_kexec_now);
    klog::oops::set_crash_kexec_hook(kexec::crashk::panic::crash_kexec);
    // SAFETY: same boot-path, single-CPU, called-once window as `power::init`.
    let _ = step("firmware::init", || unsafe { firmware::init() });
    #[cfg(target_arch = "aarch64")]
    step("firmware::fdt::providers::init", || { let _ = firmware::fdt::providers::init(); });
    // Every sleeping rwsem records the running task as its owner, which a
    // blocked waiter hands the hung-task report.
    sync::rwsem_owner::set_current_id_hook(sched::live::inode_wait::current_owner_id);
    vmm::set_mmap_rwsem_wait_hooks(
        sched::live::inode_wait::park_rwsem,
        sched::live::inode_wait::schedule_after_park,
        sched::live::inode_wait::wake_rwsem,
    );
    // RCU CPU-topology hooks. WITHOUT these, `sync::rcu` runs its documented
    // effectively-UP defaults — `online()` returns 1 (boot CPU only) and
    // `cur_cpu()` returns 0 for EVERY caller. On an SMP boot that is a
    // use-after-free generator: an AP's `note_qs()` (one per context switch,
    // via `oxide_finish_task_switch`) bumps CPU 0's quiescent counter, so a
    // grace period completes as soon as EITHER cpu passes a QS — while the
    // other cpu may still be inside an RCU read-side critical section holding
    // raw dentry/inode pointers. `call_rcu` then frees them under it.
    //
    // That is the aarch64 SMP=2 boot fault: it dies ~11s guest with wild
    // pointers (a branch into a kernel heap page, a near-null deref) and a
    // healthy stack. Bisected by experiment — an AP that is online and taking
    // interrupts but has NO runqueue (so it never schedules, so it never calls
    // `note_qs`) boots to basic.target clean; giving that same AP a runqueue
    // reintroduces the fault even with task migration disabled.
    sync::set_cpu_hooks(
        || {
            use hal::CpuOps;
            #[cfg(target_arch = "x86_64")]
            { (hal_x86_64::X86CpuOps::current_cpu() as usize).min(cpu::MAX_CPUS - 1) }
            #[cfg(target_arch = "aarch64")]
            { (hal_aarch64::ArmCpuOps::current_cpu() as usize).min(cpu::MAX_CPUS - 1) }
        },
        cpu::smp::online_transport_mask,
    );
    let _ = kalloc::replace_global_context(kalloc::AllocationContext::memcg(cgroup::kernel_context_memcg()));
    ::sched::set_allocation_context_hook(|task, kernel| {
        let memcg = if kernel { cgroup::kernel_context_memcg() }
        else { cgroup::cgroup_of(task.tid as u64) };
        let _ = kalloc::replace_global_context(kalloc::AllocationContext::memcg(memcg));
    });
    // Robust-futex exit walk lives in `ipc`; wire it into the sched exit hook so
    // the crash/fatal-fault exit paths (zombies, SIGSEGV terminate) recover a
    // dying thread's held robust mutexes. Body: ipc::live::futex::exit_robust_list.
    sched::live::set_robust_exit_hook(ipc::live::futex::exit_robust_list);
    sched::task::set_io_uring_cancel_hook(syscalls::io_uring::cancel_task);
    // Software-counter sample emission (`perf_sw_event` -> PERF_RECORD_SAMPLE)
    // lives in `fs::perf`, above the counter sites that charge it; the hook is
    // how the fault path reaches it.
    fs::perf::emit::init();
    // SysV SEM_UNDO exit walk, same arrangement: a process killed by a fatal
    // fault must still have its registered semaphore adjustments applied, or
    // peers blocked on those semaphores never run again.
    sched::live::set_sysvsem_exit_hook(ipc::sysv::sem::undo::exit_sem);
    // PI-futex ownership handoff, same arrangement: a thread killed by a fatal
    // fault while owning a PTHREAD_PRIO_INHERIT mutex must hand it to the next
    // waiter with FUTEX_OWNER_DIED, or every waiter blocks on a dead owner.
    sched::live::set_pi_exit_hook(ipc::live::futex::exit_pi_state_list);
    // Controlling-terminal disassociation, same arrangement: resolving a
    // terminal inode to its console / devpts device is above `sched` in the
    // crate graph, so the exit paths reach it through this hook. Without it a
    // session leader's death leaves its terminal owned by a dead session.
    sched::live::set_disassociate_ctty_hook(syscalls::tty_hangup::disassociate_ctty_on_exit);
    // Keyring `exit_creds` and `key_fsuid_changed`/`key_fsgid_changed`, same
    // arrangement: the key store lives in `fs`, which is above `sched`, so the
    // exit paths and the credential commit point reach it through these hooks.
    // Without them a dead tid's session keyring outlives it — and a recycled
    // tid inherits it — and a task that moves its fsuid strands its `@t` under
    // the old owner.
    sched::live::set_keyring_exit_hook(fs::keyring::exit_keys);
    sched::live::set_fsids_changed_hook(fs::keyring::fsids_changed);
    // NT desktop detach, same arrangement: a desktop's display connections
    // live in `syscalls`; the group-dead transition of either exit path
    // releases the process's attachment and, at the last one, the display.
    sched::live::set_desktop_detach_hook(syscalls::nt_desktop_detach);
    // Linux `shm_vm_ops`: shm_nattch follows VMA lifetime, not shmat/shmdt.
    vmm::set_shm_vm_ops(ipc::sysv_shm::shm_vma_open, ipc::sysv_shm::shm_vma_close);
    // SAFETY: boot-path-only one-shot init (pre-init, single-CPU per its
    // contract), reached once from `runtime::init` on the boot CPU.
    let _ = step("nscg::init", || unsafe { nscg::init() });
    sched::cgroup::install();
    cgroup::set_notify_hook(fs::inotify::fire_modify);
    debug_cgroup! { cgroup::selftest::run(); }
    // SAFETY: boot-path-only one-shot init (pre-init, single-CPU per its
    // contract), reached once from `runtime::init` on the boot CPU.
    let _ = step("security::init", || unsafe { security::init() });
    // SAFETY: same boot-path, single-CPU, called-once window; the sysfs and
    // bind hooks the driver model publishes into are installed before it.
    let _ = step("drv::init", || unsafe { drv::init() });
    power::set_driver_shutdown_hook(drv::shutdown_all);
    power::set_machine_shutdown_hook(crate::kmain::suspend_wiring::stop_secondary_cpus_terminal);
    // System sleep (`32a`): the scheduler-side freeze passes and the
    // suspend-to-idle block. The device-model and CPU halves install
    // separately, from the layers that own them.
    power::suspend::boot::init();
    crate::kmain::suspend_wiring::init();
    crate::kmain::hibernate_wiring::install();
}

#[cfg(target_os = "oxide-kernel")]
fn init_vt_and_drv_hooks() {
    // SAFETY: boot-path-only one-shot init on the boot CPU, before any user
    // task can open a console, so no concurrent VT user exists.
    let _ = step("vt::init", || unsafe { vt::init() });
    vt::set_signal_hook(|pid, signo| {
        // VT_SETMODE's acquire/release signals are kernel-generated and
        // PROCESS-directed (Linux `vt_ioctl` -> `kill_pid(..., priv = 1)`), and
        // the bit-only post this replaced never woke the console owner.
        if let Some(t) = sched::live::registry::lookup_by_vpid(pid) {
            if sched::bit_for(signo as u32).is_some() {
                sched::live::send_sig_priv_group(&t, signo as u32);
            }
        }
    });
    vt::set_owner_alive_hook(|vpid, tid| {
        sched::live::registry::lookup_by_vpid(vpid).map(|t| t.tid == tid).unwrap_or(false)
    });
    vt::set_switch_hook(|_n| {
        syscalls::ioctl::vt_switch_wake();
        sysfs::tty::notify_active_vt();
    });
    debug_boot! { klog::kinfo!("boot: kernel ready, halting"); }
}

#[cfg(target_os = "oxide-kernel")]
fn install_drv_sysfs_hooks() {
    drv::set_sysfs_hook(crate::sysfs::bus::publish_device_cb);
    drv::set_sysfs_remove_hook(crate::sysfs::bus::remove_device_cb);
    drv::set_driver_hook(crate::sysfs::bus::publish_driver_cb);
    drv::set_bind_hook(crate::sysfs::bus::bind_device_cb);
}

#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
pub(crate) fn init_network_and_pci() {
    console::boot_progress::publish(console::boot_progress::Phase::DeviceProbe);
    init_network_sockets();
    // PCI enumeration owns its own phase logging. Avoid retaining `step`'s
    // formatting closure across firmware AML evaluation on the BSP stack.
    crate::pci_boot::enumerate_and_log();
    // Register the platform-described policy before scheduler utilisation
    // begins, so no cpufreq tree exists without its hardware transition path.
    #[cfg(target_arch = "x86_64")]
    step("firmware::acpi::cpufreq::init", || { let _ = firmware::acpi::cpufreq::init(); });
    #[cfg(target_arch = "aarch64")]
    step("firmware::fdt::scmi::set_completion_irq_installer", || {
        firmware::fdt::scmi::set_completion_irq_installer(install_scmi_completion_irq);
    });
    #[cfg(target_arch = "aarch64")]
    step("firmware::fdt::scmi::init", || { let _ = firmware::fdt::scmi::init(); });
    #[cfg(target_arch = "aarch64")]
    step("firmware::fdt::cpufreq::init", || { let _ = firmware::fdt::cpufreq::init(); });
    // The AML namespace is built by PCI routing above, so the ACPI power and
    // display devices can be published now. A machine that describes none
    // registers none, which is the same answer Linux gives on the same
    // firmware.
    step("firmware::acpi::init_devices", publish_acpi_devices);
    // RTC alarm interrupt first, so the class publishes each clock with its
    // final feature set.
    step("rtc::init", super::rtc_irq::init);
    // The virtual capture device. A machine with no camera on any bus still
    // presents `/dev/video0`, so the whole V4L2 path — negotiation, buffers,
    // controls, events — is real rather than machinery with no caller.
    step("v4l2::vivid", drv_vivid::init);
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
fn install_scmi_completion_irq(intid: u32, level: bool) -> bool {
    if arch_irq::request_arm_irq_line_handler(intid, scmi_completion_irq).is_err() { return false; }
    // SAFETY: GIC init completed before runtime device probing, and this SCMI
    // transport owns the decoded FDT INTID until the boot-lifetime provider ends.
    unsafe {
        if level { arch_irq::gic::enable_intid_level(intid); }
        else { arch_irq::gic::enable_intid(intid); }
    }
    true
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
fn scmi_completion_irq(intid: u32) -> arch_irq::IrqReport {
    let ret = if firmware::fdt::scmi::handle_completion_irq(intid) { arch_irq::IrqRet::Handled }
    else { arch_irq::IrqRet::NotMine };
    arch_irq::IrqReport::hard(ret)
}

/// Publish the ACPI-described power supplies and backlights, reporting what
/// the firmware actually described. # C: O(namespace + AML)
#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
fn publish_acpi_devices() {
    let counts = firmware::acpi::init_devices();
    if counts.any() {
        klog::write_raw(b"[BOOT]  acpi devices: adapters=");
        klog::write_dec_u64(counts.adapters as u64);
        klog::write_raw(b" batteries=");
        klog::write_dec_u64(counts.batteries as u64);
        klog::write_raw(b" backlights=");
        klog::write_dec_u64(counts.backlights as u64);
        klog::write_raw(b" processor-cooling=");
        klog::write_dec_u64(counts.processor_cooling as u64);
        klog::write_raw(b" thermal-zones=");
        klog::write_dec_u64(counts.thermal_zones as u64);
        klog::write_raw(b"\n");
    }
    #[cfg(target_arch = "x86_64")]
    {
        super::acpi_sci::install_fixed_events();
        firmware::acpi::events::set_sci_installer(super::acpi_sci::install);
        let gpes = firmware::acpi::events::init();
        klog::write_raw(b"[BOOT]  acpi event GPEs=");
        klog::write_dec_u64(gpes as u64);
        klog::write_raw(b" fixed=");
        klog::write_dec_u64(firmware::acpi::events::fixed_events_enabled() as u64);
        klog::write_raw(b"\n");
    }
}

#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
fn init_network_sockets() {
    // SAFETY: boot-path-only one-shot init on the boot CPU, before any task can
    // create a socket, so the protocol tables have no concurrent reader.
    step("net::sock::init", || unsafe { net::sock::init() });
}

#[cfg(target_os = "oxide-kernel")]
fn init_simple_framebuffer(info: &BootInfo) {
    if fbdev::count() != 0 { return; }
    let fb = info.framebuffer;
    let Some((base, end)) = fb.aperture() else { return };
    drv_simplefb::configure_probe(fb);
    let candidate = alloc::sync::Arc::new(
        drv::Device::new(
            PLATFORM_BUS,
            alloc::string::String::from(drv_simplefb::device_addr()),
            BOOT_PLATFORM_VENDOR_ID,
            BOOT_PLATFORM_DEVICE_ID,
            BOOT_PLATFORM_CLASS,
        ).with_resources(alloc::vec![drv::Resource {
            bar: 0,
            start: base,
            end,
            flags: drv::IORESOURCE_MEM | drv::IORESOURCE_PREFETCH,
        }]),
    );
    let dev = match drv::try_device_add(alloc::sync::Arc::clone(&candidate)) {
        Ok(dev) => dev,
        Err(_) => return,
    };
    let simplefb = drv_simplefb::driver();
    drv::register_driver(simplefb);
    // A boot framebuffer that was published by the handoff and then failed to
    // bind is a broken expectation, not a normal outcome: the display stays
    // dark and nothing else reports why.
    klog::warn::warn_on(dev.bound() != Some(drv::Driver::name(simplefb)),
                        "simplefb: boot framebuffer published but platform probe failed");
}

/// Publish a boot-discovered platform device through the driver model.
/// Repeated boot wiring may reuse an identical model identity, but a conflicting
/// platform object is a kernel model error and must not be hidden.
/// # C: O(N_devices)
#[cfg(target_os = "oxide-kernel")]
fn platform_device_or_panic(addr: &'static str) -> alloc::sync::Arc<drv::Device> {
    let candidate = alloc::sync::Arc::new(drv::Device::new(
        PLATFORM_BUS,
        alloc::string::String::from(addr),
        BOOT_PLATFORM_VENDOR_ID,
        BOOT_PLATFORM_DEVICE_ID,
        BOOT_PLATFORM_CLASS,
    ));
    match drv::try_device_add(alloc::sync::Arc::clone(&candidate)) {
        Ok(dev) => dev,
        Err(drv::Error::Busy) => {
            if let Some(existing) = drv::find_matching_device_identity(&candidate) {
                existing
            } else {
                panic_platform_device_conflict(addr);
            }
        }
        Err(_) => panic_platform_device_failure(addr),
    }
}

#[cfg(target_os = "oxide-kernel")]
fn panic_platform_device_conflict(addr: &'static str) -> ! {
    klog::write_raw(b"[ERR] platform device conflict: ");
    klog::write_raw(addr.as_bytes());
    klog::write_raw(b"\n");
    panic!("conflicting platform device registration");
}

#[cfg(target_os = "oxide-kernel")]
fn panic_platform_device_failure(addr: &'static str) -> ! {
    klog::write_raw(b"[ERR] platform device add failed: ");
    klog::write_raw(addr.as_bytes());
    klog::write_raw(b"\n");
    panic!("platform device registration failed");
}
