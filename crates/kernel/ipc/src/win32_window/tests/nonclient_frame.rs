//! What a window's own frame takes off its rectangle, and what it draws
//! there. The numbers are the documented frame of each style combination, so
//! a control that loses its sunken border or a dialog that loses its frame
//! fails here rather than on a screen someone is watching.
use super::*;
use super::super::nonclient_menu::{HTHSCROLL, HTMENU, HTSIZE, HTVSCROLL};

/// The metric owner's own defaults for the frame dimensions.
const M: FrameMetrics = FrameMetrics { frame: 4, dlg_frame: 3, edge: 2, padded_border: 0 };

const WS_CHILD: u32 = 0x4000_0000;

#[test]
fn a_plain_child_has_no_frame_and_every_border_style_takes_its_own_band() {
    assert_eq!(client_inset(WS_CHILD, 0, M), 0);
    // A bordered control: one line.
    assert_eq!(client_inset(WS_CHILD | WS_BORDER, 0, M), 1);
    // An edit control's sunken client edge: two pixels of edge on top of it.
    assert_eq!(client_inset(WS_CHILD | WS_BORDER, WS_EX_CLIENTEDGE, M), 3);
    assert_eq!(client_inset(WS_CHILD, WS_EX_CLIENTEDGE, M), 2);
    // A static edge is one pixel and replaces nothing else.
    assert_eq!(client_inset(WS_CHILD, WS_EX_STATICEDGE, M), 1);
    // A dialog frame: the raised outer edge, the frame itself, and its line.
    assert_eq!(client_inset(WS_DLGFRAME, 0, M), 3);
    // A sizing frame carries the resize border beyond the dialog frame.
    assert_eq!(client_inset(WS_THICKFRAME | WS_BORDER, 0, M), 2 + (M.frame - M.dlg_frame) + 1);
    // A minimised window has no client area to inset.
    assert_eq!(client_inset(WS_MINIMIZE | WS_THICKFRAME | WS_CAPTION, 0, M), 0);
}

/// A window server that decorates what it manages draws the title bar and the
/// resize border itself. The window draws the rest, and reserves exactly what
/// it draws: a dialog whose frame the server drew and whose client area was
/// inset for it again shows a band of nothing where the frame was counted
/// twice.
#[test]
fn a_decorated_window_keeps_only_the_frame_its_server_does_not_draw() {
    let (style, ex) = own_styles(WS_CAPTION | WS_THICKFRAME | WS_BORDER, WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE, true);
    assert_eq!(style & (WS_CAPTION | WS_THICKFRAME | WS_BORDER), 0);
    assert_eq!(ex, WS_EX_CLIENTEDGE);
    assert_eq!(client_inset(style, ex, M), M.edge);
    // Undecorated, the same window draws and reserves its whole frame.
    let (style, ex) = own_styles(WS_CAPTION | WS_THICKFRAME, WS_EX_DLGMODALFRAME, false);
    assert_eq!(client_inset(style, ex, M), 2 + (M.frame - M.dlg_frame) + 1);
    // A child is never decorated by anyone, whatever the flag says.
    assert_eq!(own_styles(WS_CHILD | WS_BORDER, WS_EX_CLIENTEDGE, false), (WS_CHILD | WS_BORDER, WS_EX_CLIENTEDGE));
}

/// A bordered control draws one band of the window-frame colour around its
/// whole rectangle, and the rectangle it leaves is the one its client area
/// starts at.
#[test]
fn a_bordered_control_draws_one_band_and_leaves_the_client_rectangle() {
    let rect = MenuRect { left: 0, top: 0, right: 20, bottom: 10 };
    let mut ops = Vec::new();
    let left = frame_ops(rect, WS_CHILD | WS_BORDER, 0, true, M, &mut ops);
    assert_eq!(left, MenuRect { left: 1, top: 1, right: 19, bottom: 9 });
    assert_eq!(ops.len(), 4, "a border is four bands and nothing else");
    for op in &ops {
        let MenuDrawOp::Fill { color, .. } = op else { panic!("a frame draws fills") };
        assert_eq!(*color, SystemColor::WindowFrame);
    }
    assert_eq!(ops[0], MenuDrawOp::Fill { rect: MenuRect { left: 0, top: 0, right: 20, bottom: 1 }, color: SystemColor::WindowFrame });
    assert_eq!(ops[3], MenuDrawOp::Fill { rect: MenuRect { left: 19, top: 0, right: 20, bottom: 10 }, color: SystemColor::WindowFrame });
}

/// An edit control's sunken client edge is drawn after everything else takes
/// its band, in the two colours a sunken edge is drawn in on each side.
#[test]
fn a_client_edge_draws_a_sunken_edge_inside_whatever_the_frame_left() {
    let rect = MenuRect { left: 2, top: 2, right: 18, bottom: 8 };
    let mut ops = Vec::new();
    let left = client_edge_ops(rect, WS_EX_CLIENTEDGE, &mut ops);
    assert_eq!(left, MenuRect { left: 4, top: 4, right: 16, bottom: 6 });
    assert!(!ops.is_empty());
    let colors: Vec<SystemColor> = ops.iter().map(|op| match op { MenuDrawOp::Fill { color, .. } => *color, _ => panic!("an edge draws fills") }).collect();
    assert!(colors.contains(&SystemColor::ButtonShadow), "the top and left of a sunken edge are shadowed");
    assert!(colors.contains(&SystemColor::ButtonHighlight), "the bottom and right of a sunken edge are highlit");
    // Without the style nothing is drawn and nothing is taken.
    let mut none = Vec::new();
    assert_eq!(client_edge_ops(rect, 0, &mut none), rect);
    assert!(none.is_empty());
}

/// A dialog frame is a raised outer edge with the frame colour inside it, and
/// a sizing frame puts the resize border between the two. The rectangle left
/// over is what the client inset names, so the frame drawn and the band
/// reserved are one answer.
#[test]
fn what_the_frame_draws_and_what_the_client_inset_reserves_agree() {
    for (style, ex) in [(WS_DLGFRAME, 0), (WS_THICKFRAME | WS_BORDER, 0), (WS_CHILD | WS_BORDER, WS_EX_CLIENTEDGE),
        (WS_CHILD, WS_EX_STATICEDGE), (WS_CHILD, WS_EX_CLIENTEDGE), (0, WS_EX_DLGMODALFRAME)] {
        let rect = MenuRect { left: 0, top: 0, right: 60, bottom: 40 };
        let mut ops = Vec::new();
        let left = client_edge_ops(frame_ops(rect, style, ex, true, M, &mut ops), ex, &mut ops);
        assert_eq!(left.left - rect.left, client_inset(style, ex, M), "style {style:#x}/{ex:#x} draws a frame the client inset does not reserve");
        assert_eq!(rect.right - left.right, client_inset(style, ex, M), "style {style:#x}/{ex:#x} draws a right band the client inset does not reserve");
        assert!(!ops.is_empty() || client_inset(style, ex, M) == 0);
    }
}

/// A sizing frame's border follows activation: the two colours are what tells
/// a user which window their keystrokes go to.
#[test]
fn a_sizing_border_is_drawn_in_the_activation_colour() {
    let rect = MenuRect { left: 0, top: 0, right: 40, bottom: 40 };
    for (active, want) in [(true, SystemColor::ActiveBorder), (false, SystemColor::InactiveBorder)] {
        let mut ops = Vec::new();
        frame_ops(rect, WS_THICKFRAME, 0, active, M, &mut ops);
        let colors: Vec<SystemColor> = ops.iter().map(|op| match op { MenuDrawOp::Fill { color, .. } => *color, _ => panic!("a frame draws fills") }).collect();
        assert!(colors.contains(&want), "a {} sizing border is drawn in its own colour", if active { "focused" } else { "background" });
    }
}

const BARS: ScrollBand = ScrollBand { cx: 16, cy: 16 };
const NO_MENU: fn(i32) -> i32 = |_| 0;

/// Notepad's edit control: a child with a sunken client edge and both bars.
/// The edge comes off first, then each bar's band, so the bars sit inside the
/// edge and the client area ends where they start.
#[test]
fn default_size_calculation_reserves_the_edge_then_each_styled_bar() {
    let rect = MenuRect { left: 10, top: 20, right: 210, bottom: 170 };
    let style = WS_CHILD | WS_VSCROLL | WS_HSCROLL;
    assert_eq!(default_client_rect(rect, style, WS_EX_CLIENTEDGE, M, BARS, false, NO_MENU),
        MenuRect { left: 12, top: 22, right: 192, bottom: 152 });
    // The vertical band moves to the left edge for a left scroll bar.
    assert_eq!(default_client_rect(rect, style, WS_EX_CLIENTEDGE, M, BARS, true, NO_MENU),
        MenuRect { left: 28, top: 22, right: 208, bottom: 152 });
    // A border line comes off before the edge; no style reserves nothing.
    assert_eq!(default_client_rect(rect, WS_CHILD | WS_BORDER | WS_VSCROLL, 0, M, BARS, false, NO_MENU),
        MenuRect { left: 11, top: 21, right: 193, bottom: 169 });
    assert_eq!(default_client_rect(rect, WS_CHILD, 0, M, BARS, false, NO_MENU), rect);
    // The menu bar is measured on the width the frame left, and its band
    // comes off before the client edge.
    let mut measured = 0;
    let client = default_client_rect(rect, WS_BORDER, WS_EX_CLIENTEDGE, M, BARS, false, |width| { measured = width; 19 });
    assert_eq!(measured, 198);
    assert_eq!(client, MenuRect { left: 13, top: 42, right: 207, bottom: 167 });
}

/// Each band is taken only while room for it is left; what remains is never
/// turned inside out, and a minimised window has no client area.
#[test]
fn default_size_calculation_skips_bands_without_room_and_collapses_when_minimised() {
    let style = WS_CHILD | WS_VSCROLL | WS_HSCROLL;
    // Four pixels wide: no room for two edges either way, nor for a bar.
    let thin = MenuRect { left: 0, top: 0, right: 4, bottom: 100 };
    assert_eq!(default_client_rect(thin, style, WS_EX_CLIENTEDGE, M, BARS, false, NO_MENU), MenuRect { left: 0, top: 0, right: 4, bottom: 84 });
    // Exactly the bar's width still takes the vertical bar; exactly its
    // height does not take the horizontal one.
    let exact = MenuRect { left: 0, top: 0, right: 16, bottom: 16 };
    assert_eq!(default_client_rect(exact, style, 0, M, BARS, false, NO_MENU), MenuRect { left: 0, top: 0, right: 0, bottom: 16 });
    let rect = MenuRect { left: 5, top: 6, right: 50, bottom: 60 };
    assert_eq!(default_client_rect(rect, style | WS_MINIMIZE, 0, M, BARS, false, NO_MENU), MenuRect { left: 5, top: 6, right: 5, bottom: 6 });
}

/// The size box fills the corner both bars leave, from one pixel past each
/// band's start, on the side the vertical bar is on.
#[test]
fn the_size_box_fills_the_corner_only_with_both_bars() {
    let inside = MenuRect { left: 2, top: 2, right: 200, bottom: 150 };
    let both = WS_CHILD | WS_VSCROLL | WS_HSCROLL;
    assert_eq!(size_box(inside, both, 0, BARS), Some(MenuRect { left: 185, top: 135, right: 200, bottom: 150 }));
    assert_eq!(size_box(inside, both, WS_EX_LEFTSCROLLBAR, BARS), Some(MenuRect { left: 2, top: 135, right: 19, bottom: 150 }));
    assert_eq!(size_box(inside, WS_CHILD | WS_VSCROLL, 0, BARS), None);
    assert_eq!(size_box(inside, WS_CHILD | WS_HSCROLL, 0, BARS), None);
}

const HM: HitMetrics = HitMetrics { frame: (4, 4), dlg_frame: (3, 3), border: (1, 1), size: (18, 18) };
fn wr(left: i32, top: i32, right: i32, bottom: i32) -> WindowRect { WindowRect { left, top, right, bottom } }

/// A sizing border answers the edge or corner a drag would resize; the
/// corners reach the caption-button size along each edge.
#[test]
fn a_sizing_border_answers_each_edge_and_corner() {
    let (window, client) = (wr(0, 0, 100, 80), wr(10, 10, 90, 70));
    let hit = |x, y| border_hit(window, client, WS_THICKFRAME, 0, HM, x, y);
    assert_eq!(hit(50, 1), Some(HTTOP));
    assert_eq!(hit(5, 1), Some(HTTOPLEFT));
    assert_eq!(hit(95, 1), Some(HTTOPRIGHT));
    assert_eq!(hit(50, 78), Some(HTBOTTOM));
    assert_eq!(hit(1, 78), Some(HTBOTTOMLEFT));
    assert_eq!(hit(99, 79), Some(HTBOTTOMRIGHT));
    assert_eq!(hit(1, 40), Some(HTLEFT));
    assert_eq!(hit(1, 10), Some(HTTOPLEFT));
    assert_eq!(hit(98, 40), Some(HTRIGHT));
    assert_eq!(hit(98, 70), Some(HTBOTTOMRIGHT));
    assert_eq!(hit(6, 40), None, "inside the frame and outside the client area");
    assert_eq!(hit(50, 40), Some(HTCLIENT));
    assert_eq!(hit(100, 40), Some(HTNOWHERE));
    // A dialog frame without WS_BORDER makes the thick frame fixed.
    assert_eq!(border_hit(window, client, WS_THICKFRAME | WS_DLGFRAME, 0, HM, 0, 40), Some(HTBORDER));
    assert_eq!(border_hit(window, client, WS_THICKFRAME | WS_DLGFRAME, 0, HM, 1, 40), None);
}

/// A bordered child's line and a dialog frame are a border; a child without
/// either has none, so its whole nonclient ring is answered further on.
#[test]
fn a_thin_or_dialog_frame_is_a_border_and_a_bare_child_has_none() {
    let (window, client) = (wr(0, 0, 100, 80), wr(10, 10, 90, 70));
    assert_eq!(border_hit(window, client, WS_CHILD | WS_BORDER, 0, HM, 0, 40), Some(HTBORDER));
    assert_eq!(border_hit(window, client, WS_CHILD | WS_BORDER, 0, HM, 1, 40), None);
    assert_eq!(border_hit(window, client, WS_CHILD, WS_EX_DLGMODALFRAME, HM, 2, 40), Some(HTBORDER));
    assert_eq!(border_hit(window, client, WS_CHILD, WS_EX_DLGMODALFRAME, HM, 3, 40), None);
    assert_eq!(border_hit(window, client, WS_CHILD, 0, HM, 0, 40), None);
    // An overlapped window always has the thin frame.
    assert_eq!(border_hit(window, client, 0, 0, HM, 0, 40), Some(HTBORDER));
}

/// The default hit test answers exactly what the default nonclient paint
/// draws: the edit control's border line, its client edge (nothing), each
/// scroll bar and the size box between them.
#[test]
fn the_nonclient_hit_test_names_what_the_nonclient_paint_draws() {
    let style = WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL;
    let window = MenuRect { left: 0, top: 0, right: 200, bottom: 150 };
    let c = default_client_rect(window, style, WS_EX_CLIENTEDGE, M, BARS, false, NO_MENU);
    let client = wr(c.left, c.top, c.right, c.bottom);
    let hit = |x, y| nonclient_hit(wr(0, 0, 200, 150), client, style, WS_EX_CLIENTEDGE, false, HM, BARS, x, y);
    assert_eq!(hit(0, 50), HTBORDER);
    assert_eq!(hit(1, 50), HTNOWHERE, "the client edge is drawn but answers nothing");
    assert_eq!(hit(50, 50), HTCLIENT);
    assert_eq!(hit(c.right, 50), HTVSCROLL);
    assert_eq!(hit(c.right + 15, c.top), HTVSCROLL);
    assert_eq!(hit(50, c.bottom), HTHSCROLL);
    assert_eq!(hit(c.right + 1, c.bottom + 1), HTSIZE);
    assert_eq!(hit(200, 50), HTNOWHERE);
    // A menu band above the client area is tested before the bars.
    let menu = nonclient_hit(wr(0, 0, 200, 150), wr(1, 20, 183, 133), WS_BORDER | WS_VSCROLL, 0, true, HM, BARS, 50, 5);
    assert_eq!(menu, HTMENU);
}
