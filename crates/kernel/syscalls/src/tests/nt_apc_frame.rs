use super::*;

/// Execute the encoded continuation against `stack` (based at `base`) with
/// RSP just past the popped return address: every load is
/// `mov reg, [rsp + disp]`, ending in `jmp r11`. Returns the register file.
fn run_continuation(stack: &[u8], base: u64, rsp: u64) -> [u64; 16] {
    let code = pe::nt_stub::encode_x64_apc_continuation();
    let mut regs = [0u64; 16];
    regs[4] = rsp;
    let mut at = 0;
    while at < code.len() {
        if code[at..].starts_with(&[0x41, 0xff, 0xe3]) { assert_eq!(at + 3, code.len()); return regs; }
        let (rex, op, modrm, sib) = (code[at], code[at + 1], code[at + 2], code[at + 3]);
        assert!(rex == 0x48 || rex == 0x4c, "64-bit load");
        assert_eq!((op, sib), (0x8b, 0x24), "mov reg, [rsp + disp]");
        let reg = usize::from((modrm >> 3) & 7) + if rex == 0x4c { 8 } else { 0 };
        let disp = match modrm >> 6 {
            1 => { let d = i64::from(code[at + 4] as i8); at += 5; d }
            2 => { let d = i64::from(i32::from_le_bytes(code[at + 4..at + 8].try_into().unwrap())); at += 8; d }
            _ => panic!("unexpected addressing mode"),
        };
        let address = regs[4].wrapping_add(disp as u64);
        let offset = address.checked_sub(base).expect("load below the stack image") as usize;
        regs[reg] = u64::from_le_bytes(stack[offset..offset + 8].try_into().unwrap());
    }
    panic!("continuation does not end in jmp r11");
}

#[test]
fn the_continuation_restores_every_saved_register_and_resumes_at_rip() {
    let rsp = 0x7fff_1234_5678u64;
    let cb = callback_rsp(rsp).unwrap();
    assert_eq!(cb % 16, 8, "entry RSP as after a call");
    assert!(cb + IMAGE_BYTES as u64 <= rsp, "the image stays below the interrupted RSP");
    let saved: [u64; 14] = core::array::from_fn(|index| 0x1111_0000 + index as u64);
    let rip = 0x1400_0abc;
    let frame = image(0xdead_0000, saved, rip, rsp);
    // Stack memory from 0x100 below the routine's entry RSP: the routine is
    // free to scribble below its own RSP before it returns.
    let base = cb - 0x100;
    let mut stack = alloc::vec![0xccu8; 0x100 + frame.len()];
    stack[0x100..].copy_from_slice(&frame);
    assert_eq!(u64::from_le_bytes(stack[0x100..0x108].try_into().unwrap()), 0xdead_0000, "return address");
    let regs = run_continuation(&stack, base, cb + 8);
    for ((reg, _), value) in X64_APC_RESTORE.iter().zip(saved) { assert_eq!(regs[*reg as usize], value, "register {reg}"); }
    assert_eq!(regs[11], rip, "jump target");
    assert_eq!(regs[4], rsp, "stack pointer");
}

#[test]
fn rax_carries_the_value_the_interrupted_context_resumes_with() {
    let rsp = 0x7000_0000u64;
    let cb = callback_rsp(rsp).unwrap();
    let mut saved = [0u64; 14];
    saved[0] = 0xc0;
    let frame = image(1, saved, 2, rsp);
    let regs = run_continuation(&frame, cb, cb + 8);
    assert_eq!(regs[0], 0xc0, "STATUS_USER_APC survives the routine");
}
