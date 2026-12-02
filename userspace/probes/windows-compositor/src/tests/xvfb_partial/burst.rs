//! A popup's paint burst arrives as several partial frames - a border, then
//! the body in pieces. Mapping it on the first of them shows the rest of the
//! window as the server's black fill until the next frame lands. The popup
//! reaches the screen only on a complete picture: when its frames cover all
//! of it, or when the kernel commits the burst.
use super::*;

/// Pixels of the window that are the server's black fill.
fn black(displayed: &[u32]) -> usize { displayed.iter().filter(|p| **p & 0x00ff_ffff == 0).count() }

#[test]
fn a_popup_painted_in_pieces_reaches_the_screen_whole() {
    let mut f = Fixture::open(W, H);
    let pieces = [Rect { left: 0, top: 0, right: W as i32, bottom: 1 }, Rect { left: 0, top: 1, right: 25, bottom: H as i32 },
        Rect { left: 25, top: 1, right: W as i32, bottom: H as i32 }];
    for (index, piece) in pieces.iter().enumerate() {
        f.present(W, H, *piece, if index % 2 == 0 { FIRST } else { SECOND });
        f.backend.flush();
        let last = index + 1 == pieces.len();
        if !last { assert_ne!(unsafe { map_state(f.conn, f.xid) }, VIEWABLE, "on screen after piece {index} of the burst"); }
    }
    assert_eq!(unsafe { map_state(f.conn, f.xid) }, VIEWABLE, "the frame completing the window maps it");
    let (displayed, _, _) = f.displayed_and_retained(W, H);
    assert_eq!(black(&displayed), 0, "the popup reached the screen with black pixels");
}

#[test]
fn a_burst_that_leaves_pixels_unpainted_is_shown_at_its_commit() {
    let mut f = Fixture::open(W, H);
    let body = Rect { left: 0, top: 0, right: W as i32, bottom: H as i32 - 2 };
    f.present(W, H, body, FIRST);
    f.backend.flush();
    assert_ne!(unsafe { map_state(f.conn, f.xid) }, VIEWABLE, "on screen before the burst ended");
    f.commit();
    assert_eq!(unsafe { map_state(f.conn, f.xid) }, VIEWABLE, "the committed burst is the window");
    let (displayed, _, _) = f.displayed_and_retained(W, H);
    assert!(displayed[..(W * (H - 2)) as usize].iter().all(|p| p & 0x00ff_ffff == FIRST), "the committed pixels reached the screen");
}
