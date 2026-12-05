// Provenance: ALSA xrun_debug reports. An XRUN logs "XRUN: pcmC<c>D<d><p|c>:<s>";
// a pointer diagnostic logs "ALSA: PCM: [Q|P] <reason>: (<fields>)" with Q
// for a period-elapsed update and P for a query.

use super::*;

#[test]
fn xrun_line_names_the_substream() {
    assert_eq!(xrun_line(1, 0, false), "ALSA: XRUN: pcmC1D0p:0\n");
    assert_eq!(name(0, 2, true), "pcmC0D2c:0");
}

#[test]
fn pointer_lines_carry_the_reason_and_positions() {
    assert_eq!(ptr_line(&PtrError::Lost { delta: 2048, new: 6144, old: 4096 }, true, false),
        "ALSA: PCM: [Q] Lost interrupts?: (stream=0, delta=2048, new_hw_ptr=6144, old_hw_ptr=4096)\n");
    assert_eq!(ptr_line(&PtrError::Unexpected { pos: 10, new: 9000, old: 10 }, false, true),
        "ALSA: PCM: [P] Unexpected hw_ptr: (stream=1, pos=10, new_hw_ptr=9000, old_hw_ptr=10)\n");
    assert_eq!(ptr_line(&PtrError::Skipping { pos: 3000, delta: 3000, period: 1024, jdelta_ms: 21, delta_ms: 62, periods: 0, old: 0, new: 0 }, true, false),
        "ALSA: PCM: [Q] hw_ptr skipping: (pos=3000, delta=3000, period=1024, jdelta=21/62/0, hw_ptr=0/0)\n");
}
