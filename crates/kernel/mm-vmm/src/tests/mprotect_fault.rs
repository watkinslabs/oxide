use super::*;

#[test]
fn fault_does_not_publish_write_after_mprotect() {
    reset();
    let root = 0x1000;
    let va = 0x90_0000;
    let addr = UserVirtAddr::new(va).unwrap();
    let mm = AddressSpace::new(root).unwrap();
    mm.mmap(Some(addr), PG as usize, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    activate_root(root);
    // Allocation runs after the production fault path captured its VMA.
    let result = unsafe {
        mm.handle_page_fault_cow_rmap::<MultiMmu, _, _, _, _, _, _, _, _, _>(
            addr, FaultKind::NotPresent { access: FaultAccess::Read }, 0, false,
            || {
                mm.mprotect(addr, PG as usize, VmaProt::READ).unwrap();
                Some(fresh_pa())
            },
            rc_get_u32, rc_dec, |_p, _av, _i| {}, rc_inc, |_p| false,
            || Ok(()), || {}, |_p| {},
        )
    };
    if let Some((_, flags)) = MultiMmu::translate(Va(va)) {
        assert!(!flags.contains(PageFlags::WRITE), "fault published stale writable permissions");
    }
    assert!(result.is_ok());
    fault(&mm, root, va, RD);
    let (_, flags) = MultiMmu::translate(Va(va)).expect("read retry installs the page");
    assert!(!flags.contains(PageFlags::WRITE));
}

#[test]
fn write_fault_does_not_restore_stale_writable_permissions() {
    reset();
    let root = 0x1000;
    let va = 0x91_0000;
    let addr = UserVirtAddr::new(va).unwrap();
    let mm = AddressSpace::new(root).unwrap();
    mm.mmap(Some(addr), PG as usize, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    fault(&mm, root, va, RD);
    let pa = cur_pa(root, va);
    // SAFETY: the hosted page-table model owns this aligned mapping and frame.
    unsafe { MultiMmu::map(Va(va), Pa(pa), PageFlags::USER | PageFlags::READ, PageSize::P4K); }
    // SAFETY: hosted callbacks operate on the live test frame and page table.
    let result = unsafe {
        mm.handle_page_fault_cow_rmap::<MultiMmu, _, _, _, _, _, _, _, _, _>(
            addr, FaultKind::Protection { access: FaultAccess::Write }, 0, false,
            || { mm.mprotect(addr, PG as usize, VmaProt::READ).unwrap(); fresh_pa_opt() },
            rc_get_u32, rc_dec, |_p, _av, _i| {}, rc_inc, |_p| false,
            || Ok(()), || {}, |_p| {},
        )
    };
    assert!(result.is_ok());
    let (_, flags) = MultiMmu::translate(Va(va)).expect("mapping remains");
    assert!(!flags.contains(PageFlags::WRITE), "write fault restored stale permissions");
}

#[test]
fn registered_mapping_can_complete_first_touch() {
    struct Monitor;
    impl crate::uffd::UffdContext for Monitor {
        fn fault(&self, _: u64, _: crate::uffd::UffdFaultKind, _: bool, _: bool) -> bool { true }
    }
    reset();
    let root = 0x1000;
    let va = 0x92_0000;
    let addr = UserVirtAddr::new(va).unwrap();
    let mm = AddressSpace::new(root).unwrap();
    mm.mmap(Some(addr), PG as usize, VmaProt::READ,
        VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    mm.set_uffd(va, va + PG, alloc::sync::Arc::new(Monitor), VmaFlags::UFFD_WP);
    fault(&mm, root, va, RD);
    assert!(MultiMmu::translate(Va(va)).is_some(), "read fault must install a readable leaf");
}

#[test]
fn prefault_populates_the_destination_even_when_another_root_is_active() {
    reset();
    let active = 0x1000;
    let target = 0x2000;
    let va = 0x93_0000;
    let addr = UserVirtAddr::new(va).unwrap();
    let mm = AddressSpace::new(target).unwrap();
    mm.mmap(Some(addr), PG as usize, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    activate_root(active);
    // SAFETY: the test model provides independent page tables and aligned host frames.
    unsafe {
        mm.handle_page_fault_cow_rmap::<MultiMmu, _, _, _, _, _, _, _, _, _>(
            addr, FaultKind::NotPresent { access: FaultAccess::Write }, 0, false,
            fresh_pa_opt, rc_get_u32, rc_dec, |_p, _av, _i| {}, rc_inc, |_p| false,
            || Ok(()), || {}, |_p| {},
        ).unwrap();
    }
    assert!(MultiMmu::translate(Va(va)).is_none(), "prefault populated the running root");
    activate_root(target);
    assert!(MultiMmu::translate(Va(va)).unwrap().1.contains(PageFlags::WRITE));
}

#[test]
fn cache_fault_vma_lookup_includes_holes_before_the_last_mapping() {
    let mm = AddressSpace::new(0).unwrap();
    let va = |n| UserVirtAddr::new(n).unwrap();
    let base = 0x4000_0000;
    assert!(!mm.has_vma_at_or_above(va(0)));
    mm.mmap(Some(va(base)), PG as usize, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    for offset in [0, 1, PG - 1] { assert!(mm.has_vma_at_or_above(va(base + offset))); }
    assert!(mm.has_vma_at_or_above(va(base - 1)));
    assert!(!mm.has_vma_at_or_above(va(base + PG)));
}
