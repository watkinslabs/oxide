use crate::{BootInfo, GLOBAL_ALLOC, zerotrap_tid};
#[cfg(target_os = "oxide-kernel")]
mod pmm_boot;
#[cfg(target_os = "oxide-kernel")]
mod firmware_clock;
#[cfg(target_os = "oxide-kernel")]
mod boot_cpu;
#[cfg(target_os = "oxide-kernel")]
mod boot_diag;
#[cfg(all(target_os = "oxide-kernel", feature = "debug-sched"))]
use crate::kthread;

/// Owner identity for the klog console lock.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn klog_cpu_id() -> u32 {
    use hal::CpuOps;
    #[cfg(target_arch = "x86_64")] { hal_x86_64::X86CpuOps::current_cpu() }
    #[cfg(target_arch = "aarch64")] { hal_aarch64::ArmCpuOps::current_cpu() }
}

/// Mask local interrupts for klog's record-store and console-owner sections.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn klog_irq_save() -> u64 {
    // SAFETY: klog pairs every save with `klog_irq_restore` on the same CPU
    // inside one non-migrating critical section (`klog::irq::IrqOff`).
    unsafe { hal::local_irq::save_disable() }
}

/// Restore the interrupt state `klog_irq_save` returned. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn klog_irq_restore(flags: u64) {
    // SAFETY: `flags` comes from the matching klog_irq_save on this CPU; klog
    // drops its guard on the CPU that created it with interrupts still masked.
    unsafe { hal::local_irq::restore(flags) }
}

/// Linux `printk_caller_id()`: the task pid in task
/// context, `CALLER_ID_MASK + cpu` in interrupt context. klog's line assembly
/// only joins a fragment to a pending line when this matches, so a hard IRQ
/// that logs while task context is mid-line starts its own line instead of
/// splicing into it.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn klog_caller_id() -> u32 {
    /// Caller-identity mask: high bit set marks a non-task caller, so an
    /// interrupt identity can never collide with a tid.
    const CALLER_ID_MASK: u32 = 0x8000_0000;
    if sched::preempt::in_interrupt() { return CALLER_ID_MASK | klog_cpu_id(); }
    match sched::live::current() { Some(c) => c.tid, None => CALLER_ID_MASK | klog_cpu_id() }
}

/// Early boot bring-up before runtime device and filesystem init.
///
/// Out of line (Linux `noinline_for_stack`): kernel_main is this phase's only
/// caller, so LLVM inlines it by default and every early-boot local stays
/// reserved in kernel_main's prologue for the whole boot — underneath the
/// deepest chain in the kernel. The phases run strictly in sequence, so their
/// frames must overlap rather than sum.
/// # SAFETY: caller must satisfy `kernel_main` boot-entry contract.
/// # C: not measured (one-shot init)
#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
pub unsafe fn init(info: &BootInfo) {
    boot_cpu::init();

    // `page_poison=` is an early PMM policy: it must be installed before the
    // allocator seeds or recycles its first free frame, just as Linux parses
    // PAGE_POISONING before the buddy allocator becomes available.
    pmm::set_page_poison(cmdline::printk::page_poison(crate::boot_cmdline::get()));
    GLOBAL_ALLOC.set_slub_debug_poison(
        cmdline::printk::slub_debug_poison(crate::boot_cmdline::get()));

    fs::init();
    // SAFETY: kernel_main is called once per boot from a single CPU
    // with IRQs off; `STATIC_HEAP` is BSS-resident, exclusively owned
    // by `kalloc`, and not yet referenced by anything else.
    unsafe { GLOBAL_ALLOC.init_static() };
    // Boot performs kernel-owned allocation before any task can run. This scope
    // ends before scheduler/userspace handoff; syscall/task boundaries install
    // and restore their own contexts later.
    let _boot_alloc = GLOBAL_ALLOC.enter_context(kalloc::AllocationContext::memcg(cgroup::kernel_context_memcg()));
    klog::set_clock_fn(syscalls::vvar::monotonic_now_ns);
    // Console serialisation needs an owner identity to detect same-CPU
    // reentrancy; until this is installed every CPU reports "unknown" and the
    // lock simply always engages (correct — we are still UP here).
    klog::set_cpu_fn(klog_cpu_id);
    // …and an identity for the LINE, so a multi-call trace line cannot be
    // spliced by another caller's fragments (Linux `prb_reserve_in_last`).
    klog::set_caller_fn(klog_caller_id);
    // Record store and console owner run with interrupts masked, so a holder
    // is never preempted or re-entered by an IRQ on its own CPU (KI-2078).
    klog::set_irq_fns(klog_irq_save, klog_irq_restore);

    boot_diag::log(info);
    pmm_boot::init(info);
    kalloc_smoke();
    debug_sched_smokes();
    debug_pf_smoke();

    // SAFETY: PMM, MMU/HHDM and page-table allocation are live; the retained
    // FDT extent remains reserved for kernel life.
    unsafe { firmware_clock::init(info); }
    #[cfg(target_arch = "aarch64")]
    let fdt_boot_cpu_id = hal_aarch64::mpidr_affinity();
    #[cfg(target_arch = "x86_64")]
    let fdt_boot_cpu_id = u64::from(info.bsp_lapic_id);
    let _ = firmware::fdt::populate_cpu_topology(fdt_boot_cpu_id);
    #[cfg(target_arch = "aarch64")]
    // PSCI CPU-on and every later terminal call use this one firmware-selected
    // conduit; it must be installed before SMP can issue its first PSCI call.
    let _ = firmware::psci::init(info.rsdp_pa != 0);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: ACPI and DT CPU producers have both populated the shared table;
    // this complete MPIDR identifies the boot CPU's logical slot.
    unsafe { cpu::smp::set_boot_cpu_id(fdt_boot_cpu_id); }
    // Attach the persistent store to the region reserved above: enumerate
    // whatever the previous boot left there, then start recording. After the
    // direct map, because that is how the region is reached.
    // SAFETY: after `pstore::boot::reserve` and after the direct-map offset is
    // published; single-CPU boot path; runs once.
    unsafe { pstore::boot::init(); }
    // SAFETY: PMM up; HHDM offset just published; one-shot.
    unsafe { syscalls::vvar::init(); }
    // The one NT shared page every Windows process maps; same boot contract.
    // SAFETY: PMM, heap and HHDM are up on this single-CPU boot path; one-shot init of the NT shared frame.
    unsafe { elf_load::process_env::init_user_shared_data(timekeeper::boottime_ns(), timekeeper::realtime_ns()); }
    // The ONE return-to-user work loop (Linux `exit_to_user_mode_loop`). Must
    // be installed before the first interrupt that can be taken from user
    // mode; the IRQ and exception exit paths call through the registry, since
    // `arch-irq` sits below the crate that owns signal delivery.
    // SAFETY: boot path, single CPU, before any user task exists.
    unsafe { syscalls::exit_to_user::install(); }
    procfs::hooks::set_boot_unix_secs_hook(syscalls::time::boot_unix_seconds);
    procfs::hooks::set_hostname_hooks(syscalls::hostname::snapshot_current, syscalls::hostname::set_current);
    procfs::hooks::set_domainname_hooks(syscalls::hostname::domain_snapshot_current, syscalls::hostname::domain_set_current);
    procfs::hooks::set_cmdline_hook(crate::boot_cmdline::get);
    fs::coredump::register_core_hooks();
    fs::coredump::register_limit_hooks();
    fs::acct::register_sysctl_hooks();
    fs::keyring::register_procfs_hooks();
    // Mint `.fs-verity` and bind it in as the verity trust store, before any
    // filesystem that could hold a signed file is mounted.
    fs::keyring::init_verity_keyring();
    hal::zerotrap::set_tid_hook(zerotrap_tid);
    ::devfs::set_current_hooks(sched::live::current_mount_ns, sched::live::current_chroot_root);
    drv::set_devtmpfs_hook(devfs::add_device_node);
    drv::set_devtmpfs_del_hook(devfs::del_device_node);
    // DRM syncobj eventfd registration resolves eventfds owned by `fs`.
    drm::syncobj::set_eventfd_fdget(fs::pipe::eventfd::eventfd_fdget);
    // SAFETY: boot-only single-writer, pre-userspace; install_arch_default is idempotent (no-op if the slot is set) and cannot race a procfs reader here.
    unsafe { crate::boot_cmdline::install_arch_default(); }
    // Linux sizes printk after its early allocator is available, preserving
    // bootstrap records while moving them into the requested boot-time ring.
    // The leaked slice is kernel-lifetime storage owned by klog.
    if let Some(bytes) = cmdline::printk::log_buf_len(crate::boot_cmdline::get()) {
        let mut storage = alloc::vec::Vec::new();
        if storage.try_reserve_exact(bytes).is_ok() {
            storage.resize(bytes, 0);
            let storage = alloc::boxed::Box::leak(storage.into_boxed_slice());
            let _ = klog::install_ring_storage(storage);
        } else {
            klog::write_raw(b"log_buf_len: requested storage unavailable; keeping default\n");
        }
    }
    boot_diag::log_cmdline();
    // The security server, once the command line it reads is installed and
    // before the first user process needs a label (`62§10`). Installed even
    // when the command line disables the module: userspace reads its state to
    // decide what to do, and an absent interface reads as a broken kernel.
    selinux_runtime::boot::init();
    // The security server stores no per-task label — `sched` owns it — so the
    // subject side of every check is read back through these two readers. A
    // second copy there could answer a check with a label the task no longer
    // carries.
    selinux_runtime::task::set_current_sid_source(sched::selinux_label::current_sid);
    selinux_runtime::task::set_fscreate_sid_source(sched::selinux_label::current_fscreate_sid);
    selinux_runtime::network::set_sockcreate_sid_source(
        sched::selinux_label::current_sockcreate_sid);
    // Sockets take their labels from here on. Installed BEFORE any socket is
    // created: a socket created earlier would carry no label and report none for
    // its peers, and a session bus refuses every connection whose label it
    // cannot read.
    pmm::kassert!(net::selinux_glue::init(), "socket labelling installed exactly once");
    console::register_devnodes(); ::devfs::boot::populate_defaults(); procfs::init();
    syscalls::init_wall_clock_from_rtc();
    fs::tmpfs::init(); fs::fuse::register(); tracefs::init();
    // Publish link-kind handlers before userspace can issue RTM_NEWLINK. The
    // netlink registry is the single dispatch owner for VLAN and bond kinds.
    pmm::kassert!(vlan::link_kind::init(), "vlan link kind registered once");
    pmm::kassert!(bonding::link_kind::init(), "bond link kind registered once");
    drv_virtio_input::devfs::init();
    drv_virtio_input::procfs::init();
    // `/proc/asound` and its top-level files exist before any card probes.
    sound::proc_init();
    fbdev::devfs::init(); devpts::init();
    // Publishes /dev/vhci, through which a process presents a Bluetooth
    // controller to the host stack (`docs/62§4`). Failure is not fatal: the
    // rest of the machine boots without a Bluetooth transport.
    let _ = drv_vhci::node::register();
    debug_boot_smokes();
}

#[cfg(target_os = "oxide-kernel")]
fn init_pmm_and_arch(info: &BootInfo) {
    // SAFETY: kernel_main fn-contract; single-CPU, IRQs off, info
    // outlives the call.
    let pmm = unsafe { pmm::setup::init_from_boot_info(info) };
    #[cfg(feature = "debug-zram-lifecycle")]
    if pmm.is_ok() { klog::write_raw(b"[KALLOC] pmm-ready\n"); }
    #[cfg(feature = "debug-zram-lifecycle")]
    if pmm.is_err() { klog::write_raw(b"[KALLOC] pmm-unavailable\n"); }
    #[cfg(target_arch = "x86_64")]
    if pmm.is_ok() { arch_irq::smp_x86::reserve_trampoline_page(); }
    // The persistent-store region, reserved HERE for the same reason as the
    // trampoline page: `reserve_early` silently skips a page already handed
    // out, so the reservation must precede the first allocation. It is
    // EXCLUDED from the allocator rather than allocated from it — an
    // allocation lands wherever allocator state puts it, which is not the same
    // place after the reboot its contents have to survive.
    // SAFETY: PMM just initialised, single-CPU, before any allocation from it.
    if pmm.is_ok() { unsafe { pstore::boot::reserve(info); } }
    // The crash-kernel region, reserved for the same reason and at the same
    // point: `reserve_early` silently skips a page already handed out, so a
    // region taken after the first allocation would overlap live kernel
    // memory — and the overlap would only be discovered by the crash kernel
    // relocating over it, during the one boot that had to work.
    // SAFETY: PMM just initialised, single-CPU, before any allocation from it.
    if pmm.is_ok() { unsafe { kexec::crashk::boot::reserve(); } }
    if pmm.is_ok() {
        power::hibernate::settings::init(pmm::watermark::tunables::total_managed_pages());
        // `init_from_boot_info` has already reserved and published the PMM's
        // canonical struct-page array directly from the boot map. Only now
        // may a heap-growth allocation receive PMM frames.
        GLOBAL_ALLOC.set_grow_hook(pmm::boot::kalloc_grow);
        #[cfg(any(feature = "debug-heappoison", feature = "debug-dealloc-diag"))]
        kalloc::set_corruption_probe_hook(pmm::boot::corruption_probe);
        // B1347: name the running context at an EARLY-detected free-list
        // corruption (periodic_validate_diag), to separate the stale-pointer
        // WRITER's syscall/IRQ context from the later zram-disksize stumble.
        #[cfg(any(feature = "debug-heappoison", feature = "debug-dealloc-diag"))]
        kalloc::set_current_ctx_hook(kalloc_current_ctx);
        // B1347: surface the hard-IRQ arrival counter+vector to kalloc so a
        // detection can tell whether an IRQ fired in the write window (hard IRQs
        // don't set preempt_count's hardirq bits, so ctx.in_irq can't see them).
        #[cfg(all(target_arch = "x86_64", any(feature = "debug-heappoison", feature = "debug-dealloc-diag")))]
        kalloc::set_irq_info_hook(kalloc_irq_info);
        // Kalloc corruption hunt: wire kalloc's just-freed-block hook to the
        // x86_64 DR0/DR1 watchpoint arming bridge so a stray write to a freed
        // HoleHdr #DB-traps and hal-x86_64 prints the writer rip ([HWWP]).
        #[cfg(all(target_arch = "x86_64", feature = "debug-hw-watchpoint"))]
        kalloc::set_watchpoint_hook(pmm::boot::watchpoint_arm);
        #[cfg(all(target_arch = "x86_64", feature = "debug-hw-watchpoint"))]
        kalloc::set_watchpoint_disarm_hook(pmm::boot::watchpoint_disarm);
        #[cfg(feature = "debug-zram-lifecycle")]
        klog::write_raw(b"[KALLOC] growth-hook-installed\n");
    }
    if pmm.is_ok() { GLOBAL_ALLOC.install_global(); }
    // Make the heap IRQ-atomic: IRQ-context allocators exist (the timer-ISR
    // deferred wake pushes to a per-CPU Vec that can realloc), so alloc/dealloc
    // must disable IRQs across the whole op — else the plain hole-list Spinlock
    // deadlocks (ISR spins on the mainline-held lock) or re-enters in the grow
    // window. Installed after IRQs are set up; safe (IRQs are still off now).
    if pmm.is_ok() {
        use hal::CpuOps;
        use sync::IrqGate;
        #[cfg(target_arch = "x86_64")]
        GLOBAL_ALLOC.set_context_cpu_hook(|| hal_x86_64::X86CpuOps::current_cpu() as u16);
        #[cfg(target_arch = "x86_64")]
        GLOBAL_ALLOC.set_irq_gate(
            // SAFETY: privileged CLI/STI-class ops, legal at CPL=0; the pair is
            // save/restore-balanced by the allocator, which calls `restore`
            // exactly once with the flags this `save_disable` returned.
            || unsafe { hal_x86_64::X86IrqGate::save_disable() },
            // SAFETY: `f` is the flags word produced by the paired
            // `save_disable` above, so this restores the caller's own IRQ state.
            |f| unsafe { hal_x86_64::X86IrqGate::restore(f) },
        );
        #[cfg(target_arch = "aarch64")]
        GLOBAL_ALLOC.set_context_cpu_hook(|| hal_aarch64::ArmCpuOps::current_cpu() as u16);
        #[cfg(target_arch = "aarch64")]
        GLOBAL_ALLOC.set_irq_gate(
            // SAFETY: privileged DAIF ops, legal at EL1; the pair is
            // save/restore-balanced by the allocator, which calls `restore`
            // exactly once with the flags this `save_disable` returned.
            || unsafe { hal_aarch64::ArmIrqGate::save_disable() },
            // SAFETY: `f` is the flags word produced by the paired
            // `save_disable` above, so this restores the caller's own IRQ state.
            |f| unsafe { hal_aarch64::ArmIrqGate::restore(f) },
        );
        GLOBAL_ALLOC.require_context_for_growth();
    }
    if pmm.is_ok() {
        pmm::install_memcg_pressure_policy();
        // PMM is the sole physical zspage owner. zram device publication is
        // later than early PMM setup, so it cannot fall back to heap storage.
        pmm::kassert!(drv_zram::install_page_provider(drv_zram::PageProvider::new_movable(
            pmm::setup::alloc_object_frame, pmm::setup::release_object_frame,
            pmm::setup::frame_ptr, pmm::setup::try_lock_page, pmm::setup::unlock_page,
            pmm::movable::register, pmm::movable::unregister, pmm::setup::alloc_movable_object_frame,
            pmm::setup::release_movable_object_frame,
        )).is_ok(), "zram PMM page-provider installation");
        pmm::kassert!(pmm::shrinker::register_shrinker(pmm::shrinker::Shrinker {
            class: pmm::shrinker::ShrinkerClass::Independent,
            count_objects: drv_zram::reclaimable_pages,
            scan_objects: drv_zram::reclaim_pages,
        }).is_ok(), "zram shrinker registration");
        // The file page cache under memory pressure (`17§4.4`). Reclaim walks
        // the inactive half of its LRU, writes back a dirty page rather than
        // dropping it, and frees only clean idle ones. Its pages sit on its own
        // two-list LRU, not on the PMM file LRU, so its count is independent.
        pmm::kassert!(pmm::shrinker::register_shrinker(pmm::shrinker::Shrinker {
            class: pmm::shrinker::ShrinkerClass::Independent,
            count_objects: block::pagecache::reclaimable_pages,
            scan_objects: block::pagecache::shrink,
        }).is_ok(), "page cache shrinker registration");
    }
    debug_boot! {
        match &pmm {
            Ok(_)                                       => klog::kinfo!("pmm: ready"),
            Err(pmm::setup::SetupError::NoMemmap)        => klog::kinfo!("pmm: skip (no memmap)"),
            Err(pmm::setup::SetupError::NoHhdm)          => klog::kinfo!("pmm: skip (no hhdm)"),
            Err(pmm::setup::SetupError::NoUsableRegion)  => klog::kerror!("pmm: no usable region"),
            Err(pmm::setup::SetupError::NoSpaceForBitmaps) => klog::kerror!("pmm: pool too big"),
            Err(pmm::setup::SetupError::NoSpaceForPageMeta) => klog::kerror!("pmm: struct-page pool too big"),
            Err(pmm::setup::SetupError::TooManyTopologyRegions) => klog::kerror!("pmm: too many topology regions"),
            Err(pmm::setup::SetupError::OverlappingTopology) => klog::kerror!("pmm: overlapping topology"),
            Err(pmm::setup::SetupError::TooManyRegions)  => klog::kerror!("pmm: too many regions"),
            Err(pmm::setup::SetupError::PmmInit(_))      => klog::kerror!("pmm: Pmm::init refused"),
            Err(pmm::setup::SetupError::AlreadyInit)     => klog::kerror!("pmm: already init"),
        }
    }
    if let Ok(_p) = pmm {
        debug_pmm! { smoke::pmm::run(_p); }
        #[cfg(feature = "debug-memtest")]
        smoke::memtest::run(_p);
        static PT_FRAMES: hal::table_frames::FrameOps = hal::table_frames::FrameOps {
            alloc: pmm::setup::alloc_page_table_frame,
            free: pmm::setup::free_one_frame,
        };
        hal::table_frames::install_frames(&PT_FRAMES);
        // SAFETY: single boot CPU with IRQs off and no task yet scheduled, so
        // these one-shot HAL installs (HHDM base, PT-frame allocator, IST
        // stacks + gates) have no concurrent reader of the state they publish.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            hal_x86_64::mmu_ops::set_hhdm_offset(info.hhdm_offset);
            hal_x86_64::setup_ist_stacks(0);
            hal_x86_64::install_ist_gates();
        }
        // SAFETY: same single-boot-CPU, no-concurrent-reader window as the
        // x86_64 arm above.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            hal_aarch64::mmu_ops::set_hhdm_offset(info.hhdm_offset);
        }
        // C213: arm the electric-fence guard arena. Must follow set_hhdm_offset
        // + hal::table_frames::install_frames (MmuOps::map needs both) and the heap being global;
        // still early — before the heavy allocation burst + first user fork, so
        // early small objects get fenced and the arena's kernel-half PT entries
        // land in the master every later AS copies. No-op unless debug-efence.
        efence::init();
        // C213: arm guard-paged kernel stacks before
        // ANY task spawn. sched can't depend on pmm (pmm depends on sched), so
        // it takes the physical frames via this hook; page mapping uses the HAL
        // MmuOps sched already has. An overflow now #PFs on the guard page
        // instead of silently scribbling the adjacent heap block.
        // SAFETY: the free hook only ever receives a `pa` that kstack obtained
        // from the paired `alloc_raw_frame` and has already unmapped, which is
        // `free_one_frame`'s not-currently-mapped precondition.
        ::sched::kstack::init(pmm::setup::alloc_raw_frame_nowait, pmm::setup::alloc_raw_frame, |pa| unsafe { pmm::setup::free_one_frame(pa) });
        // debug-armctx: arm the aarch64 register-corruption post-mortem (fatal-
        // fault dump of kstack-slot ownership + arch_ctx + the switch ring).
        #[cfg(all(target_arch = "aarch64", feature = "debug-armctx"))]
        ::sched::live::schedule::ctxprobe::install();
        // A spinning lock's owner must not be descheduled inside its critical
        // section. Installed here: per-CPU is up (the count needs it) and no
        // reschedule has happened yet, so no lock can span the installation.
        ::sched::preempt::install_spinlock_gate();
        #[cfg(feature = "debug-lockdep")]
        ::sched::preempt::install_lockdep();
        // F699: arm the BSP's per-CPU IRQ stack (guard-paged, leaked) so the
        // IRQ handler + do_softirq re-entry relocate off the interrupted task
        // kstack once IRQs run in kernel context — the overflow fix. The
        // guard-paged allocator is live (just inited); gs/TPIDR were set in
        // init_boot_percpu; IRQs are still masked this early. `None` (frame
        // exhaustion) leaves the slot 0 ⇒ dispatcher stays on the interrupted
        // stack (pre-fix behavior, no crash).
        match ::sched::kstack::alloc_leaked_top_with(pmm::setup::alloc_raw_frame_nowait) {
            Some(top) => {
                #[cfg(target_arch = "x86_64")]
                // SAFETY: BSP gs base set in init_boot_percpu; `top` outlives the kernel.
                unsafe { hal_x86_64::init_percpu_hardirq_stack(top); }
                #[cfg(target_arch = "aarch64")]
                {
                    hal_aarch64::set_irq_stack_top(top);
                    // BSP re-arm: `install_default` ran before `init_boot_percpu`
                    // set TPIDR_EL1, so the exception-entry guard's overflow
                    // stack is still unpublished on CPU 0 (APs arm theirs in
                    // `ap_main`). Without this the guard is inert on the BSP.
                    hal_aarch64::arm_overflow_stack();
                }
            }
            None => klog::write_raw(b"[IRQSTK] BSP hardirq stack alloc failed; on task stack\n"),
        }

        // Teach the fault printer to NAME the stack an address belongs to. A
        // guard-page hit otherwise prints a raw `rsp` on a slot boundary, which
        // cannot distinguish an interrupt stack from a task stack — they are
        // slots of one allocator window.
        #[cfg(target_arch = "x86_64")]
        // SAFETY: installed once, pre-SMP, with a fn that lives for the kernel's lifetime and takes no locks.
        unsafe { hal_x86_64::install_stack_name_hook(stack_name_for_fault); }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: installed once, pre-SMP; the fn is 'static, lock-free, and returns only mapped slots.
        unsafe { hal_x86_64::stack_info::install_stack_bounds_hook(stack_bounds_for_unwind); }
        // Same report on the other arch: the entry asm's `__bad_stack` path
        // states the SP comparison, and this states what the scheduler owns —
        // the slot's kind, the preempt fields, the chain still on the stack.
        // The hook existed with no caller, so every aarch64 overflow so far was
        // diagnosed from registers alone.
        #[cfg(target_arch = "aarch64")]
        // SAFETY: installed once, pre-SMP, with a 'static fn matching BadStackProbe that takes no locks.
        unsafe { hal_aarch64::install_badstack_probe(::sched::kstack::badstack::report); }
        #[cfg(target_arch = "x86_64")]
        smoke::device_map::smoke_device_map_x86(info.hhdm_offset);
        // CPU topology (`20§2.6`): the MADT's APIC IDs give the package
        // count the TSC trust rules read; the boot CPU links first.
        #[cfg(target_arch = "x86_64")]
        arch_irq::smp_x86::init_topology();
        // Clocksources and the tick device (`20§12`), after the HPET/LAPIC
        // mappings and the ACPI walk, before any AP or timer interrupt.
        #[cfg(target_arch = "x86_64")]
        // SAFETY: BSP boot, IRQs masked, LAPIC just enabled, HPET just mapped.
        unsafe { arch_irq::clockevent::init_time(smoke::device_map::hpet_va()); }
        #[cfg(target_arch = "aarch64")]
        smoke::device_map::smoke_device_map_arm(info.hhdm_offset);
        // SAFETY: the four debug-vmm smokes each require an initialised MmuOps
        // (HHDM offset + PT-frame allocator, both installed above) on the single
        // boot CPU with no user address space live yet.
        #[cfg(all(target_arch = "x86_64", feature = "debug-vmm"))]
        unsafe { smoke::mmuops::run::<hal_x86_64::mmu_ops::X86Mmu>(); }
        // SAFETY: same initialised-MmuOps, boot-CPU-only window as above,
        // through the aarch64 walker.
        #[cfg(all(target_arch = "aarch64", feature = "debug-vmm"))]
        unsafe { smoke::mmuops::run::<hal_aarch64::mmu_ops::ArmMmu>(); }
        // SAFETY: same initialised-MmuOps, boot-CPU-only window as above, for
        // the user-map smoke on the x86_64 walker.
        #[cfg(all(target_arch = "x86_64", feature = "debug-vmm"))]
        unsafe { smoke::user_map::run::<hal_x86_64::mmu_ops::X86Mmu>(); }
        // SAFETY: same initialised-MmuOps, boot-CPU-only window as above, for
        // the user-map smoke on the aarch64 walker.
        #[cfg(all(target_arch = "aarch64", feature = "debug-vmm"))]
        unsafe { smoke::user_map::run::<hal_aarch64::mmu_ops::ArmMmu>(); }

        // The global user address space is created only after the selected
        // architecture has published its HHDM and page-table-frame hooks and
        // after the shared kernel-stack window has been installed.  Its
        // constructor clones the live kernel half; running it before those
        // hooks made the first root allocation return without publishing an
        // address space, leaving later PE tasks to build roots from a
        // different mapping state.
        // SAFETY: PMM, HHDM, page-table allocation, and the shared kstack
        // mapping are live; this remains single-CPU pre-scheduler init.
        unsafe { pmm::user_as::init(info.hhdm_offset); }
    }
}

#[cfg(target_os = "oxide-kernel")]
mod diagnostics;
#[cfg(target_os = "oxide-kernel")] use diagnostics::kalloc_smoke;
#[cfg(target_os = "oxide-kernel")] use diagnostics::debug_sched_smokes;
#[cfg(target_os = "oxide-kernel")] use diagnostics::debug_pf_smoke;
#[cfg(all(target_os = "oxide-kernel", any(feature = "debug-heappoison", feature = "debug-dealloc-diag")))]
use diagnostics::kalloc_current_ctx;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", any(feature = "debug-heappoison", feature = "debug-dealloc-diag")))]
use diagnostics::kalloc_irq_info;
#[cfg(target_os = "oxide-kernel")] use diagnostics::debug_boot_smokes;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))] use diagnostics::{stack_bounds_for_unwind, stack_name_for_fault};
