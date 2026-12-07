use super::*;
extern crate std;

#[test]
fn nested_dispatch_and_worker_handoff_keep_the_original_trap_registers() {
    fn resolve(regs: &mut PtRegs, address: u64) -> bool {
        assert_eq!(regs.rcx, address);
        if regs.vector == 14 {
            let mut nested = PtRegs { rcx: address + 1, vector: 13, ..PtRegs::default() };
            // Resume the outer work on a distinct worker while a different
            // frame from the same task is dispatched on the original one.
            std::thread::scope(|scope| {
                let resume = scope.spawn(|| assert_eq!(regs.rsp, 0x1234));
                assert!(dispatch(&mut nested, address + 1));
                resume.join().unwrap();
            });
            assert_eq!(regs.rcx, address);
        }
        true
    }
    let mut outer = PtRegs { rcx: 0x56, rsp: 0x1234, vector: 14, ..PtRegs::default() };
    // SAFETY: only this hosted test installs a handler, both functions are static.
    let previous = unsafe { install_fault_handler(resolve) };
    assert!(dispatch(&mut outer, 0x56));
    // SAFETY: every invocation completed and the saved handler is static.
    unsafe { install_fault_handler(previous); }
}

#[test]
fn page_fault_entry_snapshots_cr2_before_interrupt_enable() {
    let asm = include_str!("stubs.rs");
    let capture = asm.find("call oxide_fault_capture_cr2").unwrap();
    let forward = capture + asm[capture..].find("mov  rsi, rax").unwrap();
    let sti = forward + asm[forward..].find("    sti").unwrap();
    let dispatch = sti + asm[sti..].find("call oxide_fault_print_rust").unwrap();
    assert!(capture < forward && forward < sti && sti < dispatch);
}
