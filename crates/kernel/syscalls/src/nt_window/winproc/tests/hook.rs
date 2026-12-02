use super::support::*;
use super::super::hook::*;

fn call(module: &[u16]) -> HookCall<'_> {
    HookCall { proc: 0x1111, handle: 7, id: 4, code: 0, wparam: 1, lparam: 0, prev_unicode: true, next_unicode: false, module }
}

#[test]
fn bare_hook_record_ends_after_its_empty_module() {
    let bytes = payload(&call(&[]), &[], &[]).unwrap();
    assert_eq!(bytes.len(), 58);
    assert_eq!((u64_at(&bytes, 0), u64_at(&bytes, 8)), (0x1111, 7));
    assert_eq!((u32_at(&bytes, 16), u32_at(&bytes, 20)), (0, 0), "runs in the calling thread");
    assert_eq!((u32_at(&bytes, 24), u32_at(&bytes, 28)), (4, 0));
    assert_eq!((u64_at(&bytes, 32), u64_at(&bytes, 40)), (1, 0));
    assert_eq!((u32_at(&bytes, 48), u32_at(&bytes, 52)), (1, 0));
}

#[test]
fn bare_hook_record_carries_the_callers_lparam() {
    let next = HookCall { lparam: 0xfeed_0000_1234, ..call(&[]) };
    let bytes = payload(&next, &[], &[]).unwrap();
    assert_eq!(u64_at(&bytes, 40), 0xfeed_0000_1234);
}

#[test]
fn module_record_and_message_are_each_16_byte_aligned() {
    let module: Vec<u16> = "ab".encode_utf16().chain([0, 0x55]).collect();
    let record = cwp(0x20, 0x0046, 1, 0x9000);
    let bytes = payload(&call(&module), &record, &[0xee; 40]).unwrap();
    assert_eq!(&bytes[56..62], &wide("ab")[..], "module stops at its terminator");
    assert_eq!(&bytes[64..96], &record[..]);
    assert_eq!(&bytes[96..], &[0xee; 40][..]);
    let ret = cwpret(0x77, 0x20, 0x0046, 1, 0x9000);
    let bytes = payload(&call(&module), &ret, &[0xee; 40]).unwrap();
    assert_eq!(&bytes[64..104], &ret[..]);
    assert_eq!(&bytes[112..], &[0xee; 40][..]);
}

#[test]
fn procedure_hook_records_match_their_layouts() {
    let record = cwp(0x20, 0x0046, 1, 0x9000);
    assert_eq!((u64_at(&record, 0), u64_at(&record, 8), u32_at(&record, 16), u64_at(&record, 24)), (0x9000, 1, 0x46, 0x20));
    let ret = cwpret(0x77, 0x20, 0x0046, 1, 0x9000);
    assert_eq!((u64_at(&ret, 0), u64_at(&ret, 8), u64_at(&ret, 16), u32_at(&ret, 24), u64_at(&ret, 32)), (0x77, 0x9000, 1, 0x46, 0x20));
}

#[test]
fn hook_recursion_stops_at_25() {
    assert!(admit_hook(24));
    assert!(!admit_hook(25));
}

#[test]
fn a_message_without_a_record_sits_at_the_first_aligned_offset() {
    // HCBT_CREATEWND: the packed WM_CREATE CREATESTRUCT is where a record
    // would be, so the receiver points lParam at it.
    let bytes = payload(&call(&[]), &[], &[0xee; 8]).unwrap();
    assert_eq!(bytes.len(), 64 + 8);
    assert_eq!(&bytes[64..], &[0xee; 8]);
}
