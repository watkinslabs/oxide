//! Native NT callback registrations and the synchronous callback chain.
//!
//! Module manifest: `chain.rs` is the synchronous callback chain (`31fd`).

#[path = "nt_callback/chain.rs"]
pub mod chain;


/// Process-owned native callback registration. The variant carries the
/// schedule contract instead of exposing an untyped positional tuple to ABI
/// adapters.
pub enum RegistrationKind {
    Wait { object: u64, timeout_ms: u32, flags: u32 },
    TimerQueue,
    Timer { queue: u64, due_ms: u32, period_ms: u32, flags: u32, armed: bool },
    Pool { min_threads: u32, max_threads: u32, stack_reserve: u64, stack_commit: u64 },
    CleanupGroup,
    Work { pool: u64, environment: u64, queued: bool },
    Callback,
    NativeThreadFactory { return_entry: u64, pe_return: u64 },
}

pub struct Registration {
    pub token: u64,
    pub callback: u64,
    pub context: u64,
    pub kind: RegistrationKind,
}

/// Bytes of callee-saved SIMD/FP state kept across a callback: x86-64 keeps
/// xmm6-xmm15, MXCSR and the x87 control word; AArch64 keeps v8-v15, FPCR
/// and FPSR. The layout inside is the arch owner's contract.
pub const FP_BYTES: usize = 176;
