//! Small native NT power-information adapter.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};
use core::sync::atomic::{AtomicU32, Ordering};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const SYSTEM_BATTERY_STATE: u32 = 5;
const PROCESSOR_INFORMATION: u32 = 11;
const SYSTEM_EXECUTION_STATE: u32 = 16;
const BATTERY_STATE_BYTES: u32 = 28;
const PROCESSOR_POWER_BYTES: u32 = 24;
const ES_SYSTEM_REQUIRED: u32 = 1;
const ES_DISPLAY_REQUIRED: u32 = 2;
const ES_USER_PRESENT: u32 = 4;
const ES_CONTINUOUS: u32 = 0x8000_0000;
static THREAD_EXECUTION_STATE: AtomicU32 = AtomicU32::new(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED | ES_USER_PRESENT);

/// Handle the compact execution-state query without changing Linux power
/// policy. Other power levels remain owned by the future NT power adapter.
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::SetThreadExecutionState {
        return Some(set_thread_execution_state(call.args.a0 as u32, call.args.a1));
    }
    if call.service != NtService::PowerInformation { return None; }
    Some(power_information(call.args.a0 as u32, call.args.a1, call.args.a2 as u32,
        call.args.a3, call.args.a4 as u32))
}

fn set_thread_execution_state(new_state: u32, old_state: u64) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || old_state == 0 { return STATUS_INVALID_PARAMETER; }
    let previous = THREAD_EXECUTION_STATE.load(Ordering::Acquire);
    if uaccess::put_user_u32(old_state, previous).is_err() { return STATUS_INVALID_PARAMETER; }
    if previous & ES_CONTINUOUS == 0 || new_state & ES_CONTINUOUS != 0 {
        THREAD_EXECUTION_STATE.store(new_state, Ordering::Release);
    }
    STATUS_SUCCESS
}

fn power_information(level: u32, input: u64, input_size: u32, output: u64, output_size: u32) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || input != 0 || input_size != 0 { return STATUS_INVALID_PARAMETER; }
    match level {
        SYSTEM_BATTERY_STATE => battery_state(output, output_size),
        PROCESSOR_INFORMATION => processor_information(output, output_size),
        SYSTEM_EXECUTION_STATE => {
            if output == 0 { return STATUS_INVALID_PARAMETER; }
            if output_size < core::mem::size_of::<u32>() as u32 { return STATUS_BUFFER_TOO_SMALL; }
            if uaccess::put_user_u32(output, ES_USER_PRESENT).is_err() { return STATUS_INVALID_PARAMETER; }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// No battery device is exposed by the current Oxide platform. Windows and
/// Wine still answer this query successfully with an absent battery record.
fn battery_state(output: u64, output_size: u32) -> u64 {
    if output == 0 { return STATUS_INVALID_PARAMETER; }
    if output_size < BATTERY_STATE_BYTES { return STATUS_BUFFER_TOO_SMALL; }
    let state = [0u8; BATTERY_STATE_BYTES as usize];
    if uaccess::copy_to_user(output, &state).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

/// Publish one fixed record per PE-visible processor. # C: O(processors)
fn processor_information(output: u64, output_size: u32) -> u64 {
    if output == 0 { return STATUS_INVALID_PARAMETER; }
    let count = elf_load::process_env::processor_count().max(1);
    let required = count.saturating_mul(PROCESSOR_POWER_BYTES);
    if output_size < required { return STATUS_BUFFER_TOO_SMALL; }
    for number in 0..count {
        let mut record = [0u8; PROCESSOR_POWER_BYTES as usize];
        record[..4].copy_from_slice(&number.to_le_bytes());
        for at in [4usize, 8, 12] { record[at..at + 4].copy_from_slice(&1000u32.to_le_bytes()); }
        if uaccess::copy_to_user(output + u64::from(number) * u64::from(PROCESSOR_POWER_BYTES), &record).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}
