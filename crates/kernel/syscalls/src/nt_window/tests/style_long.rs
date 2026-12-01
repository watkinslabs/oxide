use super::*;
use alloc::vec::Vec;
use ipc::win32_window::styles::{WS_CAPTION, WS_CLIPSIBLINGS, WS_EX_TOPMOST, WS_EX_WINDOWEDGE, WS_THICKFRAME};

#[derive(Default)]
struct Fake { window: Option<Window>, sends: Vec<(Phase, u64, [u8; 8])>, rewrite: Option<u32>, destroy: bool, commits: Vec<(bool, u32)>, republished: u32 }

impl Host for Fake {
    fn window(&mut self) -> Option<Window> { self.window }
    fn send(&mut self, phase: Phase, wparam: u64, record: &mut [u8; 8]) {
        self.sends.push((phase, wparam, *record));
        if phase == Phase::Changing {
            if let Some(value) = self.rewrite { record[4..].copy_from_slice(&value.to_le_bytes()); }
            if self.destroy { self.window = None; }
        }
    }
    fn commit(&mut self, ex: bool, value: u32) -> Option<u32> {
        let window = self.window.as_mut()?;
        self.commits.push((ex, value));
        let slot = if ex { &mut window.ex_style } else { &mut window.style };
        Some(core::mem::replace(slot, value))
    }
    fn republish(&mut self) { self.republished += 1; }
}

fn words(record: [u8; 8]) -> (u32, u32) {
    (u32::from_le_bytes(record[..4].try_into().unwrap()), u32::from_le_bytes(record[4..].try_into().unwrap()))
}

#[test]
fn a_style_set_sends_changing_then_commits_the_fixed_value_then_changed() {
    let mut host = Fake { window: Some(Window { style: WS_CAPTION, ex_style: 0, top_level: true }), ..Fake::default() };
    assert_eq!(set_style(&mut host, GWL_STYLE, WS_VISIBLE), Ok(u64::from(WS_CAPTION)));
    assert_eq!(host.sends.len(), 2);
    assert_eq!((host.sends[0].0, host.sends[0].1), (Phase::Changing, GWL_STYLE as i64 as u64));
    assert_eq!(words(host.sends[0].2), (WS_CAPTION, WS_VISIBLE));
    assert_eq!(host.commits, [(false, WS_VISIBLE | WS_CLIPSIBLINGS)]);
    assert_eq!(host.sends[1].0, Phase::Changed);
    assert_eq!(words(host.sends[1].2), (WS_CAPTION, WS_VISIBLE | WS_CLIPSIBLINGS));
    assert_eq!(host.republished, 1, "a visibility flip republishes");
}

#[test]
fn the_procedure_rewrites_the_requested_style_through_the_changing_record() {
    let mut host = Fake { window: Some(Window { style: 0, ex_style: 0, top_level: false }), rewrite: Some(WS_THICKFRAME), ..Fake::default() };
    assert_eq!(set_style(&mut host, GWL_STYLE, WS_CAPTION), Ok(0));
    assert_eq!(host.commits, [(false, WS_THICKFRAME)]);
    assert_eq!(host.republished, 0);
}

#[test]
fn an_ex_style_set_keeps_topmost_and_refits_the_edge() {
    let mut host = Fake { window: Some(Window { style: WS_THICKFRAME, ex_style: WS_EX_TOPMOST, top_level: true }), ..Fake::default() };
    assert_eq!(set_style(&mut host, GWL_EXSTYLE, 0), Ok(u64::from(WS_EX_TOPMOST)));
    assert_eq!(host.commits, [(true, WS_EX_TOPMOST | WS_EX_WINDOWEDGE)]);
    assert_eq!(words(host.sends[0].2), (WS_EX_TOPMOST, 0));
    assert_eq!(host.sends[0].1, GWL_EXSTYLE as i64 as u64);
}

#[test]
fn a_window_destroyed_by_changing_answers_zero_without_commit_or_changed() {
    let mut host = Fake { window: Some(Window { style: WS_CAPTION, ex_style: 0, top_level: true }), destroy: true, ..Fake::default() };
    assert_eq!(set_style(&mut host, GWL_STYLE, 0), Ok(0));
    assert!(host.commits.is_empty());
    assert_eq!(host.sends.len(), 1);
    assert_eq!(set_style(&mut Fake::default(), GWL_STYLE, 0), Err(LongPtrError::InvalidWindow));
}

#[test]
fn only_the_style_and_parent_slots_are_claimed() {
    assert!(claims(GWL_STYLE) && claims(GWL_EXSTYLE) && claims(GWLP_HWNDPARENT));
    assert!(!claims(-21) && !claims(0) && !claims(-4));
}
