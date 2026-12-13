use super::*;
use crate::win32_gdi::Font;

#[test]
fn object_types_are_encoded_in_the_canonical_handle() {
    let mut state = GdiManager::new();
    let dc = state.create_dc(2, 2).unwrap();
    let font = state.create_font(Font::sized(16, 0, 400, false)).unwrap();
    assert_eq!(dc, super::TYPE_MEMDC | FIRST_DYNAMIC_SLOT);
    assert_eq!(font, TYPE_FONT | (FIRST_DYNAMIC_SLOT + 1));
    assert_eq!(dc & 0x1f0000, TYPE_DC);
    assert_eq!(state.select_font(dc, font), Ok(crate::win32_gdi::DEFAULT_DC_FONT_HANDLE));
    state.delete_object(dc).unwrap();
    let next = state.create_dc(2, 2).unwrap();
    assert_ne!(next, dc);
    assert_ne!(next & SLOT_MASK, font & SLOT_MASK);
}

#[test]
fn handle_exhaustion_never_wraps_into_stock_or_existing_slots() {
    let mut state = GdiManager::new();
    state.slots.next = SLOT_LIMIT - 1;
    let dc = state.create_dc(1, 1).unwrap();
    assert_eq!(dc & SLOT_MASK, SLOT_LIMIT - 1);
    assert_eq!(state.create_dc(1, 1), Err(GdiError::HandleLimit));
    assert_eq!(state.create_font(Font::sized(16, 0, 400, false)), Err(GdiError::HandleLimit));
    assert_eq!(state.pixels(dc).unwrap(), &[0]);
}

/// One drawing pass a colour-sweep test repeats thousands of times: a pen, a
/// mono bitmap, its pattern brush and a memory DC, each deleted again. Live
/// objects stay bounded, so the process never runs out of handles however
/// many passes it makes.
#[test]
fn deleted_objects_return_their_slots_for_reuse() {
    let mut state = GdiManager::new();
    let dc = state.create_dc(16, 16).unwrap();
    for _ in 0..SLOT_LIMIT {
        let pen = state.create_pen(0, 1, 0x123456).unwrap();
        let previous = state.select_pen(dc, pen).unwrap();
        state.select_pen(dc, previous).unwrap();
        state.delete_pen(pen).unwrap();
        let bitmap = state.create_bitmap(16, 8, 1, 1, None).unwrap();
        let brush = state.create_pattern_brush(bitmap).unwrap();
        state.delete_brush(brush).unwrap();
        let memdc = state.create_dc(1, 1).unwrap();
        state.select_bitmap(memdc, bitmap).unwrap();
        state.delete_object(bitmap).unwrap();
        state.delete_dc_object(memdc).unwrap();
    }
    assert!(state.slots.next < FIRST_DYNAMIC_SLOT + 16);
}

/// A reused slot carries a new generation: the retired handle no longer names
/// any object, and the generation stays below bit 31.
#[test]
fn a_reused_slot_never_answers_to_its_retired_handle() {
    let mut state = GdiManager::new();
    let first = state.create_pen(0, 1, 0).unwrap();
    state.delete_pen(first).unwrap();
    let second = state.create_pen(0, 1, 0).unwrap();
    assert_eq!(second & SLOT_MASK, first & SLOT_MASK);
    assert_eq!(second & HANDLE_TYPE_MASK, first & HANDLE_TYPE_MASK);
    assert_ne!(second, first);
    assert!(!state.contains_object(first) && state.contains_object(second));
    assert_eq!(state.delete_pen(first), Err(GdiError::NoSuchObject));
    state.delete_pen(second).unwrap();
    for _ in 0..300 {
        let pen = state.create_pen(0, 1, 0).unwrap();
        assert!(pen < 0x8000_0000 && pen >> 24 != 0, "{pen:#x}");
        state.delete_pen(pen).unwrap();
    }
}

#[test]
fn retirement_distinguishes_retained_selections_and_new_generations() {
    let mut state = GdiManager::new();
    let dc = state.create_dc(4,4).unwrap();
    let pen = state.create_pen(0,1,0).unwrap();
    let old = state.select_pen(dc,pen).unwrap();
    let client = state.create_client_obj(0x0046_0000).unwrap();
    let before = state.live_handles();
    assert!(before.iter().all(|h| state.contains_object(*h)));
    assert!(!state.contains_object(pen & SLOT_MASK));
    state.delete_pen(pen).unwrap();
    assert!(state.retired_handles(before.clone()).is_empty());
    state.select_pen(dc,old).unwrap();
    let next = state.create_pen(0,1,0).unwrap();
    assert_eq!(next & SLOT_MASK, pen & SLOT_MASK);
    state.delete_client_obj(client).unwrap();
    let removed = state.retired_handles(before);
    assert_eq!(removed.len(),2);
    assert!(removed.contains(&pen) && removed.contains(&client));
    assert!(state.contains_object(next));
    assert!(!state.contains_object(pen));
}
