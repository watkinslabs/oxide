use super::*;

#[test]
fn extend_frame_service_is_a_tagged_entry_carrying_signed_margins() {
    let args = SyscallArgs { a0: 0x44, a1: 0, a2: 0, a3: 34, a4: (-1i32) as u32 as u64, a5: 0 };
    let call = decode_entry(NtService::DwmExtendFrame.entry(), args).unwrap();
    assert_eq!(call.service, NtService::DwmExtendFrame);
    assert_eq!(decode_window(call), Ok(NtWindowCall::ExtendFrame { hwnd: 0x44, left: 0, right: 0, top: 34, bottom: -1 }));
}

#[test]
fn extend_frame_selector_is_the_word_the_runtime_patch_issues() {
    // tools/wine-patches/0003-dwm-extended-frame.patch hard-codes this word.
    assert_eq!(NtService::DwmExtendFrame.entry(), 0x4e54_0000_0000_025b);
}
